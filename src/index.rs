//! Find and download wheels from a PEP 691 (JSON Simple API) package index, e.g. PyPI or a
//! private mirror. Downloads are verified against the index's sha256 and cached by hash.
//! Nothing downloaded is ever extracted or executed.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::version::Version;

const MAX_WHEEL_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct IndexFile {
    pub filename: String,
    pub url: String,
    pub sha256: String,
    pub yanked: bool,
    pub version: String,
}

/// Which binary wheel to choose when a release has no pure-Python wheel.
#[derive(Debug, Clone)]
pub struct WheelPrefs {
    /// e.g. "cp312"
    pub python_tag: String,
    /// Substrings that must all appear in the platform tag, e.g. ["manylinux", "x86_64"].
    pub platform: Vec<String>,
}

impl WheelPrefs {
    pub fn new(python: &str, platform: &str) -> Result<Self> {
        let python_tag = format!("cp{}", python.replace('.', ""));
        let platform = match platform {
            "manylinux_x86_64" => vec!["manylinux", "x86_64"],
            "manylinux_aarch64" => vec!["manylinux", "aarch64"],
            "musllinux_x86_64" => vec!["musllinux", "x86_64"],
            "macosx_arm64" => vec!["macosx", "arm64"],
            "macosx_x86_64" => vec!["macosx", "x86_64"],
            "win_amd64" => vec!["win_amd64"],
            other => bail!("unknown --platform {other}"),
        };
        Ok(WheelPrefs {
            python_tag,
            platform: platform.into_iter().map(String::from).collect(),
        })
    }

    fn score(&self, filename: &str) -> Option<u32> {
        let stem = filename.strip_suffix(".whl")?;
        let parts: Vec<&str> = stem.split('-').collect();
        if parts.len() < 5 {
            return None;
        }
        let (py, abi, plat) = (
            parts[parts.len() - 3],
            parts[parts.len() - 2],
            parts[parts.len() - 1],
        );
        if abi == "none" && plat == "any" {
            return Some(100);
        }
        if !self.platform.iter().all(|p| plat.contains(p.as_str())) {
            return None;
        }
        if py.split('.').any(|t| t == self.python_tag) && abi != "abi3" {
            return Some(90);
        }
        if abi == "abi3" {
            let want: u32 = self.python_tag[2..].parse().unwrap_or(0);
            let ok = py.split('.').any(|t| {
                t.strip_prefix("cp")
                    .and_then(|n| n.parse::<u32>().ok())
                    .is_some_and(|n| n <= want)
            });
            if ok {
                return Some(80);
            }
        }
        if abi == "none" && py.starts_with("py3") {
            return Some(70);
        }
        None
    }

    /// Best wheel for this environment. With `pure`, prefer the same flavour as the other side.
    pub fn pick<'a>(&self, files: &'a [IndexFile], pure: Option<bool>) -> Option<&'a IndexFile> {
        files
            .iter()
            .filter(|f| !f.yanked)
            .filter_map(|f| self.score(&f.filename).map(|s| (s, f)))
            .max_by_key(|(s, f)| {
                let same = pure.is_none_or(|p| p == f.filename.ends_with("-none-any.whl"));
                (same, *s)
            })
            .map(|(_, f)| f)
    }
}

pub struct Index {
    agent: ureq::Agent,
    simple: String,
    cache: PathBuf,
}

fn version_from_wheel(filename: &str) -> Option<String> {
    let mut parts = filename.strip_suffix(".whl")?.split('-');
    parts.next()?;
    parts.next().map(String::from)
}

pub fn default_cache_dir() -> PathBuf {
    if let Ok(d) = std::env::var("WHEELDRIFT_CACHE") {
        return PathBuf::from(d);
    }
    let base = std::env::var("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|_| std::env::var("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(|_| std::env::temp_dir());
    base.join("wheeldrift")
}

impl Index {
    pub fn new(simple_url: &str, cache: PathBuf) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(600)))
            .user_agent(concat!("wheeldrift/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Index {
            agent,
            simple: simple_url.trim_end_matches('/').to_string(),
            cache,
        }
    }

    fn absolute(&self, url: &str) -> String {
        let url = url.split('#').next().unwrap_or(url);
        if url.contains("://") {
            url.to_string()
        } else if let Some(rest) = url.strip_prefix('/') {
            let origin: String = self
                .simple
                .splitn(4, '/')
                .take(3)
                .collect::<Vec<_>>()
                .join("/");
            format!("{origin}/{rest}")
        } else {
            format!("{}/{url}", self.simple)
        }
    }

    /// All wheel files of a project.
    pub fn files(&self, project: &str) -> Result<Vec<IndexFile>> {
        let name = crate::wheel::normalize_name(project).replace('_', "-");
        let url = format!("{}/{name}/", self.simple);
        let mut resp = self
            .agent
            .get(&url)
            .header("Accept", "application/vnd.pypi.simple.v1+json")
            .call()
            .map_err(|e| anyhow!("{url}: {e}"))?;
        let body = resp
            .body_mut()
            .with_config()
            .limit(256 * 1024 * 1024)
            .read_to_string()?;
        let v: serde_json::Value = serde_json::from_str(&body)
            .with_context(|| format!("{url} did not return PEP 691 JSON"))?;
        let mut out = Vec::new();
        for f in v["files"].as_array().into_iter().flatten() {
            let filename = f["filename"].as_str().unwrap_or("").to_string();
            let Some(version) = version_from_wheel(&filename) else {
                continue;
            };
            let yanked = match &f["yanked"] {
                serde_json::Value::Bool(b) => *b,
                serde_json::Value::String(_) => true,
                _ => false,
            };
            out.push(IndexFile {
                url: self.absolute(f["url"].as_str().unwrap_or("")),
                sha256: f["hashes"]["sha256"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase(),
                filename,
                yanked,
                version,
            });
        }
        Ok(out)
    }

    /// Release versions that have at least one non-yanked wheel, oldest first.
    pub fn versions(files: &[IndexFile]) -> Vec<Version> {
        let mut vs: Vec<Version> = files
            .iter()
            .filter(|f| !f.yanked)
            .map(|f| Version::parse(&f.version))
            .collect();
        vs.sort();
        vs.dedup();
        vs
    }

    /// The newest final release older than `version`.
    pub fn previous_release(files: &[IndexFile], version: &str) -> Option<String> {
        let v = Version::parse(version);
        Self::versions(files)
            .into_iter()
            .filter(|x| x.is_final() && *x < v)
            .max()
            .map(|x| x.raw)
    }

    pub fn wheels_for(files: &[IndexFile], version: &str) -> Vec<IndexFile> {
        let v = Version::parse(version);
        files
            .iter()
            .filter(|f| Version::parse(&f.version) == v)
            .cloned()
            .collect()
    }

    /// Download (or reuse from cache) and verify a wheel. Returns its local path.
    pub fn download(&self, f: &IndexFile) -> Result<PathBuf> {
        if f.sha256.len() != 64 {
            bail!(
                "index gave no sha256 for {}; refusing to download unverified",
                f.filename
            );
        }
        let dir = self.cache.join("wheels").join(&f.sha256);
        let dest = dir.join(&f.filename);
        if dest.exists() && sha256_file(&dest)? == f.sha256 {
            return Ok(dest);
        }
        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        let resp = self
            .agent
            .get(&f.url)
            .call()
            .map_err(|e| anyhow!("{}: {e}", f.url))?;
        let mut reader = resp
            .into_body()
            .into_with_config()
            .limit(MAX_WHEEL_BYTES)
            .reader();
        let tmp = dir.join(format!("{}.part", f.filename));
        let mut out = std::fs::File::create(&tmp)?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            out.write_all(&buf[..n])?;
        }
        let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if got != f.sha256 {
            let _ = std::fs::remove_file(&tmp);
            bail!(
                "sha256 mismatch for {}: index says {}, got {got}",
                f.filename,
                f.sha256
            );
        }
        std::fs::rename(&tmp, &dest)?;
        Ok(dest)
    }
}

pub fn sha256_file(p: &Path) -> Result<String> {
    crate::provenance::sha256_hex(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(name: &str) -> IndexFile {
        IndexFile {
            filename: name.into(),
            url: String::new(),
            sha256: String::new(),
            yanked: false,
            version: version_from_wheel(name).unwrap(),
        }
    }

    #[test]
    fn picks_wheels() {
        let p = WheelPrefs::new("3.12", "manylinux_x86_64").unwrap();
        let files = vec![
            f("numpy-2.5.5-cp311-cp311-manylinux_2_28_x86_64.whl"),
            f("numpy-2.5.5-cp312-cp312-manylinux_2_28_x86_64.whl"),
            f("numpy-2.5.5-cp312-cp312-macosx_14_0_arm64.whl"),
            f("numpy-2.5.5-cp312-cp312-win_amd64.whl"),
        ];
        assert_eq!(
            p.pick(&files, None).unwrap().filename,
            "numpy-2.5.5-cp312-cp312-manylinux_2_28_x86_64.whl"
        );
        let abi3 = vec![f(
            "cryptography-51.0.1-cp311-abi3-manylinux_2_34_x86_64.whl",
        )];
        assert!(p.pick(&abi3, None).is_some());
        let pure = vec![f("requests-2.34.2-py3-none-any.whl")];
        assert!(p.pick(&pure, Some(false)).is_some());
        let mac = WheelPrefs::new("3.12", "macosx_arm64").unwrap();
        assert_eq!(
            mac.pick(&files, None).unwrap().filename,
            "numpy-2.5.5-cp312-cp312-macosx_14_0_arm64.whl"
        );
    }

    #[test]
    fn previous() {
        let files = vec![
            f("x-1.0-py3-none-any.whl"),
            f("x-1.1rc1-py3-none-any.whl"),
            f("x-1.1-py3-none-any.whl"),
            f("x-1.2-py3-none-any.whl"),
        ];
        assert_eq!(
            Index::previous_release(&files, "1.2").as_deref(),
            Some("1.1")
        );
        assert_eq!(
            Index::previous_release(&files, "1.1").as_deref(),
            Some("1.0")
        );
        assert_eq!(Index::previous_release(&files, "1.0"), None);
    }
}
