//! Reading a wheel safely: list every entry, check RECORD, and sniff file contents.
//!
//! Wheels are untrusted input. Nothing here extracts files to disk or executes
//! anything; entries are streamed with hard size limits so a zip bomb cannot
//! exhaust memory.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Serialize;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// Max entries in one wheel.
const MAX_ENTRIES: usize = 200_000;
/// Max bytes read from any single entry (hashing stops here and the entry is marked truncated).
const MAX_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
/// Max total bytes read across the whole wheel.
const MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Bytes kept in memory per entry for sniffing (magic bytes, entropy, .pth lines).
const SNIFF_BYTES: usize = 64 * 1024;
/// RECORD is read in full up to this size.
const RECORD_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Python source, .pth and metadata files are kept in full up to this size for parsing.
const SOURCE_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Where an entry ends up after `pip install`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallScheme {
    /// site-packages (wheel root, or `*.data/purelib` / `*.data/platlib`).
    SitePackages,
    /// `*.data/scripts` -> the environment's bin/Scripts directory.
    Scripts,
    /// `*.data/data` -> sys.prefix.
    Data,
    /// `*.data/headers`.
    Headers,
    /// The `*.dist-info` directory itself.
    DistInfo,
    /// Anything else under `*.data/` (non-standard).
    OtherData,
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    /// Path inside the zip archive.
    pub archive_path: String,
    /// Path relative to the install scheme root (e.g. relative to site-packages).
    pub install_path: String,
    pub scheme: InstallScheme,
    /// Bytes actually read (capped).
    pub size: u64,
    /// True if the entry was larger than the read cap.
    pub truncated: bool,
    /// urlsafe-base64 sha256 of the bytes read, in RECORD format.
    pub sha256: String,
    /// sha384 and sha512 of the same bytes (urlsafe base64, no padding), for RECORDs that use them.
    #[serde(skip)]
    pub sha384: String,
    #[serde(skip)]
    pub sha512: String,
    /// First bytes of the entry, for sniffing (full content for Python source and metadata). Not serialized.
    #[serde(skip)]
    pub head: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecordIssue {
    pub path: String,
    pub problem: String,
    /// false for cosmetic issues such as non-standard hash encodings.
    pub serious: bool,
}

/// The archive's structure disagrees with itself in a way different zip readers resolve
/// differently (so an installer may unpack other bytes than the ones analysed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArchiveIssue {
    /// `inconsistent`, `duplicate-name` or `prefixed-data`.
    pub kind: &'static str,
    pub path: String,
    pub problem: String,
}

#[derive(Debug, Serialize)]
pub struct Wheel {
    pub filename: String,
    /// Distribution name from the filename (normalized, lowercase, `-`/`.` -> `_`).
    pub dist_name: String,
    pub version: String,
    pub entries: BTreeMap<String, Entry>,
    pub total_size: u64,
    pub record_issues: Vec<RecordIssue>,
    /// Archive paths that are absolute or contain `..`. These are rejected, not read.
    pub unsafe_paths: Vec<String>,
    pub archive_issues: Vec<ArchiveIssue>,
}

pub fn normalize_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_sep = false;
    for c in name.chars() {
        if c == '-' || c == '_' || c == '.' {
            if !last_sep {
                out.push('_');
            }
            last_sep = true;
        } else {
            out.push(c.to_ascii_lowercase());
            last_sep = false;
        }
    }
    out
}

/// Parse `{dist}-{version}(-{build})?-{py}-{abi}-{plat}.whl`.
fn parse_filename(filename: &str) -> Result<(String, String)> {
    let stem = filename
        .strip_suffix(".whl")
        .with_context(|| format!("not a .whl file: {filename}"))?;
    let parts: Vec<&str> = stem.split('-').collect();
    if parts.len() < 5 {
        bail!("wheel filename does not follow the spec: {filename}");
    }
    Ok((normalize_name(parts[0]), parts[1].to_string()))
}

fn is_unsafe(path: &str) -> bool {
    path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path.split('/').any(|seg| seg == "..")
        || (path.len() > 1 && path.as_bytes()[1] == b':')
}

/// Map an archive path to (scheme, install path).
fn install_location(archive_path: &str) -> (InstallScheme, String) {
    let mut parts = archive_path.splitn(2, '/');
    let first = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("");
    if first.ends_with(".dist-info") {
        return (InstallScheme::DistInfo, archive_path.to_string());
    }
    if first.ends_with(".data") && !rest.is_empty() {
        let mut sub = rest.splitn(2, '/');
        let key = sub.next().unwrap_or("");
        let tail = sub.next().unwrap_or("").to_string();
        return match key {
            "purelib" | "platlib" => (InstallScheme::SitePackages, tail),
            "scripts" => (InstallScheme::Scripts, tail),
            // `<prefix>/lib/pythonX.Y/site-packages` (or `Lib/site-packages` on Windows) under
            // the data scheme is site-packages in a venv, so startup hooks there are live.
            "data" => match data_site_packages(&tail) {
                Some(inner) => (InstallScheme::SitePackages, inner),
                None => (InstallScheme::Data, tail),
            },
            "headers" => (InstallScheme::Headers, tail),
            _ => (InstallScheme::OtherData, rest.to_string()),
        };
    }
    (InstallScheme::SitePackages, archive_path.to_string())
}

/// If `tail` (a path under `*.data/data/`) lands in a site-packages directory, the path inside it.
fn data_site_packages(tail: &str) -> Option<String> {
    let parts: Vec<&str> = tail.split('/').collect();
    let lower: Vec<String> = parts.iter().map(|p| p.to_ascii_lowercase()).collect();
    let rest_at = match lower.as_slice() {
        [lib, py, sp, ..]
            if (lib == "lib" || lib == "lib64")
                && py.starts_with("python")
                && (sp == "site-packages" || sp == "dist-packages") =>
        {
            3
        }
        [lib, sp, ..] if lib == "lib" && sp == "site-packages" => 2,
        _ => return None,
    };
    let rest = parts[rest_at..].join("/");
    (!rest.is_empty()).then_some(rest)
}

pub fn record_hash(bytes_hash: &[u8]) -> String {
    format!("sha256={}", URL_SAFE_NO_PAD.encode(bytes_hash))
}

/// Minimal CSV line splitter for RECORD (handles quoted fields).
fn split_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => fields.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    fields.push(cur);
    fields
}

pub fn read_wheel(path: &Path) -> Result<Wheel> {
    let filename = path
        .file_name()
        .and_then(|f| f.to_str())
        .with_context(|| format!("bad path: {}", path.display()))?
        .to_string();
    let (dist_name, version) = parse_filename(&filename)?;

    let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut archive = zip::ZipArchive::new(BufReader::new(file))
        .with_context(|| format!("not a valid zip archive: {}", path.display()))?;
    if archive.len() > MAX_ENTRIES {
        bail!(
            "{} has {} entries (limit {MAX_ENTRIES})",
            filename,
            archive.len()
        );
    }

    let mut entries = BTreeMap::new();
    let mut unsafe_paths = Vec::new();
    let mut total: u64 = 0;
    let mut record_text: Option<String> = None;

    for i in 0..archive.len() {
        let mut zf = archive.by_index(i)?;
        if zf.is_dir() {
            continue;
        }
        let name = zf.name().to_string();
        if is_unsafe(&name) {
            unsafe_paths.push(name);
            continue;
        }

        let is_record = name.ends_with(".dist-info/RECORD");
        let lower = name.to_ascii_lowercase();
        let is_text_meta = lower.ends_with(".dist-info/metadata")
            || lower.ends_with(".dist-info/entry_points.txt");
        let keep = if is_record {
            RECORD_MAX_BYTES
        } else if lower.ends_with(".py")
            || lower.ends_with(".pyw")
            || lower.ends_with(".pth")
            || is_text_meta
        {
            SOURCE_MAX_BYTES
        } else {
            SNIFF_BYTES
        };
        let mut hasher = Sha256::new();
        let mut h384 = Sha384::new();
        let mut h512 = Sha512::new();
        let mut head = Vec::new();
        let mut buf = [0u8; 64 * 1024];
        let mut read: u64 = 0;
        let mut truncated = false;
        loop {
            if read >= MAX_ENTRY_BYTES || total >= MAX_TOTAL_BYTES {
                truncated = true;
                break;
            }
            let n = zf.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            h384.update(&buf[..n]);
            h512.update(&buf[..n]);
            if head.len() < keep {
                let take = (keep - head.len()).min(n);
                head.extend_from_slice(&buf[..take]);
            }
            read += n as u64;
            total += n as u64;
        }

        let (scheme, install_path) = install_location(&name);
        if is_record {
            record_text = Some(String::from_utf8_lossy(&head).into_owned());
            head.truncate(SNIFF_BYTES);
        }
        entries.insert(
            name.clone(),
            Entry {
                archive_path: name,
                install_path,
                scheme,
                size: read,
                truncated,
                sha256: record_hash(&hasher.finalize()),
                sha384: URL_SAFE_NO_PAD.encode(h384.finalize()),
                sha512: URL_SAFE_NO_PAD.encode(h512.finalize()),
                head,
            },
        );
    }

    let record_issues = check_record(&entries, record_text.as_deref());
    let archive_issues = check_structure(path).unwrap_or_default();

    Ok(Wheel {
        filename,
        dist_name,
        version,
        entries,
        total_size: total,
        record_issues,
        unsafe_paths,
        archive_issues,
    })
}

fn u16_at(b: &[u8], i: usize) -> Option<u64> {
    Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?) as u64)
}
fn u32_at(b: &[u8], i: usize) -> Option<u64> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?) as u64)
}
fn u64_at(b: &[u8], i: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(i..i + 8)?.try_into().ok()?))
}

/// Cross-check the central directory against itself and against each local file header.
///
/// `pip` (Python's zipfile) and this tool read the central directory, but streaming installers
/// read local headers, and readers disagree about duplicate names. A wheel crafted so that the
/// two views differ can install other bytes than the ones analysed. Returns `None` when the
/// layout is one we do not parse (the zip reader has already accepted the archive).
fn check_structure(path: &Path) -> Option<Vec<ArchiveIssue>> {
    use std::io::{Seek, SeekFrom};
    const MAX_CD_BYTES: u64 = 256 * 1024 * 1024;
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let tail_len = len.min(22 + 65535);
    f.seek(SeekFrom::Start(len - tail_len)).ok()?;
    let mut tail = vec![0u8; tail_len as usize];
    f.read_exact(&mut tail).ok()?;
    let eocd_rel = tail.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    let eocd_pos = len - tail_len + eocd_rel as u64;
    let eocd = &tail[eocd_rel..];
    let (mut n_total, mut cd_size, mut cd_off) =
        (u16_at(eocd, 10)?, u32_at(eocd, 12)?, u32_at(eocd, 16)?);
    let mut cd_end = eocd_pos;
    if n_total == 0xffff || cd_size == 0xffff_ffff || cd_off == 0xffff_ffff {
        // Zip64: locator just before the EOCD points at the zip64 EOCD record.
        let loc = eocd_rel.checked_sub(20)?;
        if tail.get(loc..loc + 4)? != b"PK\x06\x07" {
            return None;
        }
        let z64 = u64_at(&tail, loc + 8)?;
        f.seek(SeekFrom::Start(z64)).ok()?;
        let mut rec = [0u8; 56];
        f.read_exact(&mut rec).ok()?;
        if &rec[..4] != b"PK\x06\x06" {
            return None;
        }
        n_total = u64_at(&rec, 32)?;
        cd_size = u64_at(&rec, 40)?;
        cd_off = u64_at(&rec, 48)?;
        cd_end = z64;
    }
    if cd_size > MAX_CD_BYTES || cd_size > cd_end {
        return None;
    }
    let mut issues = Vec::new();
    // Bytes before the archive proper (a self-extracting stub, or data hidden from some readers).
    let cd_start = cd_end - cd_size;
    let shift = cd_start.checked_sub(cd_off)?;
    if shift > 0 {
        issues.push(ArchiveIssue {
            kind: "prefixed-data",
            path: "<archive>".into(),
            problem: format!("{shift} bytes before the first zip entry"),
        });
    }
    f.seek(SeekFrom::Start(cd_start)).ok()?;
    let mut cd = vec![0u8; cd_size as usize];
    f.read_exact(&mut cd).ok()?;

    let mut seen = std::collections::HashSet::new();
    let mut spans: Vec<(u64, u64, String)> = Vec::new();
    let mut i = 0usize;
    let mut count = 0u64;
    while i + 46 <= cd.len() && &cd[i..i + 4] == b"PK\x01\x02" {
        let mut comp = u32_at(&cd, i + 20)?;
        let n = u16_at(&cd, i + 28)? as usize;
        let x = u16_at(&cd, i + 30)? as usize;
        let c = u16_at(&cd, i + 32)? as usize;
        let mut off = u32_at(&cd, i + 42)?;
        let name_bytes = cd.get(i + 46..i + 46 + n)?.to_vec();
        let name = String::from_utf8_lossy(&name_bytes).into_owned();
        // Zip64 extra field carries the real sizes/offset when the 32-bit fields are saturated.
        let extra = cd.get(i + 46 + n..i + 46 + n + x)?;
        let mut j = 0;
        while j + 4 <= extra.len() {
            let id = u16_at(extra, j)?;
            let sz = u16_at(extra, j + 2)? as usize;
            if id == 1 {
                let mut k = j + 4;
                if u32_at(&cd, i + 24)? == 0xffff_ffff {
                    k += 8;
                }
                if comp == 0xffff_ffff {
                    comp = u64_at(extra, k)?;
                    k += 8;
                }
                if off == 0xffff_ffff {
                    off = u64_at(extra, k)?;
                }
            }
            j += 4 + sz;
        }
        if !seen.insert(name.clone()) {
            issues.push(ArchiveIssue {
                kind: "duplicate-name",
                path: name.clone(),
                problem:
                    "two entries with the same name; zip readers disagree on which one is used"
                        .into(),
            });
        }
        // Local header must name the same file.
        let lh = off + shift;
        f.seek(SeekFrom::Start(lh)).ok()?;
        let mut h = [0u8; 30];
        let local_ok = f.read_exact(&mut h).is_ok() && &h[..4] == b"PK\x03\x04";
        if !local_ok {
            issues.push(ArchiveIssue {
                kind: "inconsistent",
                path: name.clone(),
                problem: "central directory points at no local file header".into(),
            });
        } else {
            let ln = u16_at(&h, 26)? as usize;
            let lx = u16_at(&h, 28)?;
            let mut lname = vec![0u8; ln];
            f.read_exact(&mut lname).ok()?;
            if lname != name_bytes {
                issues.push(ArchiveIssue {
                    kind: "inconsistent",
                    path: name.clone(),
                    problem: format!(
                        "local file header names a different file ({})",
                        String::from_utf8_lossy(&lname)
                            .chars()
                            .take(120)
                            .collect::<String>()
                    ),
                });
            }
            let data_start = lh + 30 + ln as u64 + lx;
            spans.push((lh, data_start + comp, name.clone()));
        }
        count += 1;
        i += 46 + n + x + c;
    }
    if count != n_total {
        issues.push(ArchiveIssue {
            kind: "inconsistent",
            path: "<archive>".into(),
            problem: format!(
                "end record declares {n_total} entries, central directory has {count}"
            ),
        });
    }
    spans.sort();
    for w in spans.windows(2) {
        if w[1].0 < w[0].1 {
            issues.push(ArchiveIssue {
                kind: "inconsistent",
                path: w[1].2.clone(),
                problem: format!("entry data overlaps {}", w[0].2),
            });
        }
    }
    Some(issues)
}

/// Compare RECORD with what is actually in the archive.
fn check_record(entries: &BTreeMap<String, Entry>, record: Option<&str>) -> Vec<RecordIssue> {
    let mut issues = Vec::new();
    let Some(record) = record else {
        issues.push(RecordIssue {
            path: "*.dist-info/RECORD".into(),
            problem: "RECORD missing".into(),
            serious: true,
        });
        return issues;
    };
    let mut nonstandard = 0usize;
    let mut listed: BTreeMap<String, (String, String)> = BTreeMap::new();
    for line in record.lines().filter(|l| !l.trim().is_empty()) {
        let f = split_csv_line(line);
        let path = f.first().cloned().unwrap_or_default();
        let hash = f.get(1).cloned().unwrap_or_default();
        let size = f.get(2).cloned().unwrap_or_default();
        listed.insert(path, (hash, size));
    }
    for (path, e) in entries {
        let is_record_or_sig = path.ends_with(".dist-info/RECORD")
            || path.ends_with(".dist-info/RECORD.jws")
            || path.ends_with(".dist-info/RECORD.p7s");
        match listed.get(path) {
            None if !is_record_or_sig => issues.push(RecordIssue {
                path: path.clone(),
                problem: "file in archive but not listed in RECORD".into(),
                serious: true,
            }),
            Some((hash, _)) if !hash.is_empty() && !e.truncated && *hash != e.sha256 => {
                match hash_matches(hash, e) {
                    Some(true) => nonstandard += 1,
                    Some(false) => issues.push(RecordIssue {
                        path: path.clone(),
                        problem: "hash does not match RECORD".into(),
                        serious: true,
                    }),
                    None => issues.push(RecordIssue {
                        path: path.clone(),
                        problem: format!(
                            "RECORD uses an unsupported hash algorithm ({})",
                            hash.split('=').next().unwrap_or("")
                        ),
                        serious: true,
                    }),
                }
            }
            _ => {}
        }
    }
    if nonstandard > 0 {
        issues.push(RecordIssue {
            path: "*.dist-info/RECORD".into(),
            problem: format!(
                "{nonstandard} RECORD hash(es) use a non-standard encoding (hashes still match)"
            ),
            serious: false,
        });
    }
    for path in listed.keys() {
        if !entries.contains_key(path) {
            issues.push(RecordIssue {
                path: path.clone(),
                problem: "listed in RECORD but missing from archive".into(),
                serious: true,
            });
        }
    }
    issues
}

/// Compare a RECORD hash field with the entry's computed digests, tolerating encodings seen
/// in the wild: upper-case algorithm names, padded base64 and hex digests.
/// Returns None when the field uses an algorithm we do not compute.
fn hash_matches(listed: &str, e: &Entry) -> Option<bool> {
    let (algo, digest) = listed.split_once('=')?;
    let ours = match algo.to_ascii_lowercase().as_str() {
        "sha256" => e.sha256.trim_start_matches("sha256="),
        "sha384" => e.sha384.as_str(),
        "sha512" => e.sha512.as_str(),
        _ => return None,
    };
    let want = URL_SAFE_NO_PAD.decode(ours).ok()?;
    let digest = digest.trim_end_matches('=');
    let got = if digest.len() == want.len() * 2 && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        (0..want.len())
            .map(|i| u8::from_str_radix(&digest[2 * i..2 * i + 2], 16).ok())
            .collect::<Option<Vec<u8>>>()
    } else {
        URL_SAFE_NO_PAD
            .decode(digest)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(digest))
            .ok()
    };
    Some(got.as_deref() == Some(want.as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tolerant_hash_compare() {
        let data = b"x";
        let e = Entry {
            archive_path: "a.py".into(),
            install_path: "a.py".into(),
            scheme: InstallScheme::SitePackages,
            size: 1,
            truncated: false,
            sha256: record_hash(&Sha256::digest(data)),
            sha384: URL_SAFE_NO_PAD.encode(Sha384::digest(data)),
            sha512: URL_SAFE_NO_PAD.encode(Sha512::digest(data)),
            head: data.to_vec(),
        };
        let b64 = e.sha256.trim_start_matches("sha256=").to_string();
        let hex: String = Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hash_matches(&format!("SHA256={b64}"), &e), Some(true));
        assert_eq!(hash_matches(&format!("sha256={hex}"), &e), Some(true));
        assert_eq!(hash_matches(&format!("sha256={b64}="), &e), Some(true));
        assert_eq!(hash_matches("sha256=AAAA", &e), Some(false));
        assert_eq!(
            hash_matches(&format!("sha512={}", e.sha512), &e),
            Some(true)
        );
        assert_eq!(hash_matches("sha512=AAAA", &e), Some(false));
        assert_eq!(hash_matches("md5=AAAA", &e), None);
    }

    #[test]
    fn maps_data_dirs() {
        assert_eq!(
            install_location("pkg-1.0.data/purelib/cook.pth"),
            (InstallScheme::SitePackages, "cook.pth".to_string())
        );
        assert_eq!(
            install_location("pkg-1.0.data/data/lib/python3.12/site-packages/x.pth"),
            (InstallScheme::SitePackages, "x.pth".to_string())
        );
        assert_eq!(
            install_location("pkg-1.0.data/data/Lib/site-packages/sitecustomize.py"),
            (InstallScheme::SitePackages, "sitecustomize.py".to_string())
        );
        assert_eq!(
            install_location("pkg-1.0.data/data/share/pkg/x.pth"),
            (InstallScheme::Data, "share/pkg/x.pth".to_string())
        );
        assert_eq!(
            install_location("pkg-1.0.data/scripts/run"),
            (InstallScheme::Scripts, "run".to_string())
        );
        assert_eq!(
            install_location("pkg/__init__.py"),
            (InstallScheme::SitePackages, "pkg/__init__.py".to_string())
        );
    }

    fn zip_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opt = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (n, d) in files {
            w.start_file(*n, opt).unwrap();
            w.write_all(d).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn structure(bytes: &[u8]) -> Vec<ArchiveIssue> {
        let dir = std::env::temp_dir().join(format!("wd-struct-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(format!("t{}.zip", bytes.len()));
        std::fs::write(&p, bytes).unwrap();
        let out = check_structure(&p).unwrap();
        std::fs::remove_file(&p).ok();
        out
    }

    #[test]
    fn clean_archive_has_no_structure_issues() {
        let z = zip_bytes(&[("a.py", b"x = 1\n"), ("b/c.py", b"y = 2\n")]);
        assert!(structure(&z).is_empty());
    }

    #[test]
    fn local_header_name_mismatch_is_found() {
        let mut z = zip_bytes(&[("pkg/aaaa.py", b"x = 1\n")]);
        // Rename the file in the local header only (same length).
        let pos = z.windows(11).position(|w| w == b"pkg/aaaa.py").unwrap();
        z[pos..pos + 11].copy_from_slice(b"pkg/evil.py");
        let issues = structure(&z);
        assert!(
            issues
                .iter()
                .any(|i| i.kind == "inconsistent" && i.problem.contains("evil")),
            "{issues:?}"
        );
    }

    #[test]
    fn duplicate_names_and_prefix_are_found() {
        let mut z = zip_bytes(&[("pkg/a.py", b"x = 1\n"), ("pkg/b.py", b"y = 2\n")]);
        // Make the second central-directory name equal the first (both local and central).
        while let Some(p) = z.windows(8).position(|w| w == b"pkg/b.py") {
            z[p..p + 8].copy_from_slice(b"pkg/a.py");
        }
        let issues = structure(&z);
        assert!(
            issues.iter().any(|i| i.kind == "duplicate-name"),
            "{issues:?}"
        );
        let mut pre = b"#!/bin/sh\nexit 0\n".to_vec();
        pre.extend(zip_bytes(&[("a.py", b"x\n")]));
        let issues = structure(&pre);
        assert!(
            issues.iter().any(|i| i.kind == "prefixed-data"),
            "{issues:?}"
        );
    }

    #[test]
    fn rejects_traversal() {
        assert!(is_unsafe("../etc/passwd"));
        assert!(is_unsafe("/abs"));
        assert!(is_unsafe("C:/x"));
        assert!(!is_unsafe("pkg/a.py"));
    }

    #[test]
    fn parses_filenames() {
        let (n, v) = parse_filename("LiteLLM-1.82.8-py3-none-any.whl").unwrap();
        assert_eq!((n.as_str(), v.as_str()), ("litellm", "1.82.8"));
    }

    #[test]
    fn csv_quotes() {
        assert_eq!(
            split_csv_line("\"a,b\",sha256=x,3"),
            vec!["a,b", "sha256=x", "3"]
        );
    }
}
