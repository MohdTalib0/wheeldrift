//! Classify each wheel entry into a kind that matters for capability drift.

use serde::Serialize;

use crate::wheel::{Entry, InstallScheme};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Kind {
    /// `.pth` at the site-packages root. Lines starting with `import` run at every interpreter start.
    PthFile { import_lines: Vec<String> },
    /// PEP 829 `.start` file at the site-packages root: entry points called at every interpreter start.
    StartFile { entry_points: Vec<String> },
    /// `sitecustomize` / `usercustomize` module or package at the site-packages root.
    Customize,
    /// Compiled native code (.so, .pyd, .dylib, .dll, .exe, or an ELF/Mach-O/PE header).
    NativeCode,
    /// A native executable or library under an extension that claims something else
    /// (e.g. a Windows DLL named `_build.py`).
    DisguisedNative { format: String, ext: String },
    /// Shipped Python bytecode (.pyc, .pyo).
    Bytecode,
    /// Non-Python file whose content looks executable or packed (pickle, compressed, high entropy).
    OpaqueData { reason: String },
    /// Installed into the environment's bin/Scripts directory.
    Script,
    /// Python source.
    Python,
    /// dist-info metadata.
    Metadata,
    /// Anything else.
    Other,
}

const NATIVE_EXTS: &[&str] = &[".so", ".pyd", ".dylib", ".dll", ".exe"];
/// Extensions that claim reviewable source, text or media; native code under one of these
/// is disguised.
const CLAIMS_NOT_NATIVE: &[&str] = &[
    ".py", ".pyw", ".pyi", ".pth", ".txt", ".md", ".rst", ".json", ".toml", ".cfg", ".ini",
    ".yaml", ".yml", ".csv", ".xml", ".html", ".css", ".js", ".png", ".jpg", ".jpeg", ".gif",
    ".svg", ".ico", ".typed",
];

/// Executable formats recognised by header: ELF, Mach-O (thin and fat) and PE.
pub fn native_magic(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(b"\x7fELF") {
        return Some("ELF");
    }
    if head.len() >= 4 {
        match &head[..4] {
            [0xfe, 0xed, 0xfa, 0xce | 0xcf] | [0xce | 0xcf, 0xfa, 0xed, 0xfe] => {
                return Some("Mach-O")
            }
            // Also the Java class magic; a fat binary has a small architecture count next.
            [0xca, 0xfe, 0xba, 0xbe] if head.len() >= 8 => {
                let n = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
                if (1..30).contains(&n) {
                    return Some("Mach-O");
                }
            }
            _ => {}
        }
    }
    if head.starts_with(b"MZ") && head.len() >= 0x40 {
        let off = u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as usize;
        if head.len() >= off + 4 && &head[off..off + 4] == b"PE\0\0" {
            return Some("PE");
        }
    }
    None
}
const PLAIN_TEXT_EXTS: &[&str] = &[
    ".txt", ".md", ".rst", ".json", ".toml", ".cfg", ".ini", ".yaml", ".yml", ".html", ".css",
    ".js", ".csv", ".typed", ".pyi", ".xml", ".svg", ".sh", ".bat", ".in", ".lock",
];

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn is_root(path: &str) -> bool {
    !path.contains('/')
}

fn ext_lower(path: &str) -> String {
    let name = file_name(path);
    match name.rfind('.') {
        Some(i) if i > 0 => name[i..].to_ascii_lowercase(),
        _ => String::new(),
    }
}

fn is_native(path: &str) -> bool {
    let name = file_name(path).to_ascii_lowercase();
    NATIVE_EXTS.iter().any(|e| name.ends_with(e)) || name.contains(".so.")
}

/// Split `.pth` content into lines the way any supported CPython would.
///
/// Up to 3.12 `site.py` reads the file in text mode (universal newlines: `\n`, `\r`, `\r\n`);
/// from 3.13 it decodes the whole file (`utf-8-sig`, so a leading BOM is dropped) and calls
/// `str.splitlines()`, which also splits on `\x0b`, `\x0c`, `\x1c`-`\x1e`, `\x85`, U+2028 and
/// U+2029. We split on the union, so a line hidden behind any of these is still seen.
pub fn pth_lines(content: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(content);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(std::mem::take(&mut cur));
            }
            '\n' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}'
            | '\u{2029}' => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// `site.py` executes a `.pth` line if it starts with `import` followed by a space or tab.
pub fn pth_import_lines(content: &[u8]) -> Vec<String> {
    pth_lines(content)
        .into_iter()
        .filter(|l| l.starts_with("import ") || l.starts_with("import\t"))
        .map(|l| l.chars().take(200).collect())
        .collect()
}

fn start_entry_points(content: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(content)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.chars().take(200).collect())
        .collect()
}

/// Shannon entropy in bits per byte.
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let n = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Recognize packed or serialized content by magic bytes, then by entropy.
pub fn sniff_opaque(head: &[u8]) -> Option<String> {
    let magic: &[(&[u8], &str)] = &[
        (b"\x1f\x8b", "gzip"),
        (b"BZh", "bzip2"),
        (b"\xfd7zXZ\x00", "xz"),
        (b"PK\x03\x04", "zip"),
        (b"\x28\xb5\x2f\xfd", "zstd"),
    ];
    for (m, name) in magic {
        if head.starts_with(m) {
            return Some(format!("{name} data"));
        }
    }
    if head.len() >= 2 && head[0] == 0x78 && matches!(head[1], 0x01 | 0x5e | 0x9c | 0xda) {
        return Some("zlib data".into());
    }
    if head.len() >= 2 && head[0] == 0x80 && (2..=5).contains(&head[1]) {
        return Some("pickle data".into());
    }
    // Payloads often sit behind a short header, so also look a little way in.
    if let Some(i) = head
        .windows(2)
        .take(64)
        .position(|w| w[0] == 0x78 && matches!(w[1], 0x9c | 0xda))
    {
        if i > 0 && head.len() >= 512 && entropy(&head[i..]) > 7.0 {
            return Some(format!("zlib data at offset {i}"));
        }
    }
    if head.len() >= 512 {
        let e = entropy(head);
        if e > 7.2 {
            return Some(format!("high entropy ({e:.2} bits/byte)"));
        }
    }
    None
}

pub fn classify(e: &Entry) -> Kind {
    let path = e.install_path.as_str();
    match e.scheme {
        InstallScheme::DistInfo => return Kind::Metadata,
        InstallScheme::Scripts => return Kind::Script,
        _ => {}
    }
    let name = file_name(path);
    let ext = ext_lower(path);

    if e.scheme == InstallScheme::SitePackages {
        if is_root(path) && ext == ".pth" {
            return Kind::PthFile {
                import_lines: pth_import_lines(&e.head),
            };
        }
        if is_root(path) && ext == ".start" {
            return Kind::StartFile {
                entry_points: start_entry_points(&e.head),
            };
        }
        let top = path.split('/').next().unwrap_or("");
        let top_mod = top.strip_suffix(".py").unwrap_or(top);
        if top_mod == "sitecustomize" || top_mod == "usercustomize" {
            return Kind::Customize;
        }
    }
    if let Some(format) = native_magic(&e.head) {
        if CLAIMS_NOT_NATIVE.contains(&ext.as_str()) {
            return Kind::DisguisedNative {
                format: format.to_string(),
                ext,
            };
        }
        return Kind::NativeCode;
    }
    if is_native(path) {
        return Kind::NativeCode;
    }
    if ext == ".pyc" || ext == ".pyo" {
        return Kind::Bytecode;
    }
    if ext == ".py" || ext == ".pyw" {
        return Kind::Python;
    }
    if !PLAIN_TEXT_EXTS.contains(&ext.as_str()) || name.is_empty() {
        if let Some(reason) = sniff_opaque(&e.head) {
            return Kind::OpaqueData { reason };
        }
    } else if let Some(reason) = sniff_opaque(&e.head) {
        // A "text" extension holding binary/packed content is itself suspicious.
        return Kind::OpaqueData {
            reason: format!("{reason} in a {ext} file"),
        };
    }
    Kind::Other
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pth_import_detection() {
        let lines = pth_import_lines(b"/some/path\nimport os; os.system('x')\nimportlib\n");
        assert_eq!(lines, vec!["import os; os.system('x')"]);
    }

    #[test]
    fn pth_lines_split_like_cpython() {
        // Separators that Rust's str::lines ignores but CPython's site.py splits on.
        for sep in [
            "\r", "\r\n", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\u{85}", "\u{2028}", "\u{2029}",
        ] {
            let s = format!("/some/path{sep}import evil");
            assert_eq!(
                pth_import_lines(s.as_bytes()),
                vec!["import evil"],
                "{sep:?}"
            );
        }
        // utf-8-sig: a BOM before the first line does not hide it.
        assert_eq!(
            pth_import_lines("\u{feff}import evil\n".as_bytes()),
            vec!["import evil"]
        );
        assert!(pth_import_lines(b"/a/path\n# import nope\n").is_empty());
    }

    #[test]
    fn sniffs_pickle_and_zlib() {
        assert_eq!(
            sniff_opaque(&[0x80, 0x04, 0x95]).as_deref(),
            Some("pickle data")
        );
        assert_eq!(
            sniff_opaque(&[0x78, 0x9c, 0x01]).as_deref(),
            Some("zlib data")
        );
        assert_eq!(sniff_opaque(b"hello world"), None);
    }

    #[test]
    fn native_headers() {
        assert_eq!(native_magic(b"\x7fELF\x02\x01\x01"), Some("ELF"));
        assert_eq!(
            native_magic(&[0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1]),
            Some("Mach-O")
        );
        assert_eq!(
            native_magic(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]),
            Some("Mach-O")
        );
        assert_eq!(native_magic(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61]), None); // Java class
        let mut pe = vec![0u8; 0x90];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c] = 0x80;
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert_eq!(native_magic(&pe), Some("PE"));
        assert_eq!(native_magic(b"MZ is a text file that happens to start like this, padded out well past sixty four bytes."), None);
    }

    #[test]
    fn entropy_bounds() {
        assert!(entropy(&[0u8; 100]) < 0.01);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }
}
