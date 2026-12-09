//! Read pinned versions from lockfiles and diff two revisions of one.
//!
//! Supported: `uv.lock`, `pylock.toml` / `pylock.*.toml` (PEP 751), `poetry.lock`, `pdm.lock`,
//! and pinned `requirements*.txt` (`name==version`). Only packages from a package index are
//! compared; git, path, URL and editable sources are reported as skipped.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use anyhow::{anyhow, bail, Context, Result};

use crate::version::Version;
use crate::wheel::normalize_name;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockKind {
    Uv,
    Pylock,
    Poetry,
    Pdm,
    Requirements,
}

impl LockKind {
    pub fn detect(path: &Path) -> Result<LockKind> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        Ok(match name.as_str() {
            "uv.lock" => LockKind::Uv,
            "poetry.lock" => LockKind::Poetry,
            "pdm.lock" => LockKind::Pdm,
            n if n == "pylock.toml" || (n.starts_with("pylock.") && n.ends_with(".toml")) => LockKind::Pylock,
            n if n.ends_with(".txt") || n.ends_with(".in") => LockKind::Requirements,
            _ => bail!("unrecognised lockfile {}: expected uv.lock, pylock.toml, poetry.lock, pdm.lock or requirements*.txt", path.display()),
        })
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Locked {
    /// Normalised name -> pinned versions (several when markers fork the resolution).
    pub packages: BTreeMap<String, BTreeSet<String>>,
    /// Normalised names whose source is not a package index.
    pub skipped: BTreeSet<String>,
}

fn str_of<'a>(t: &'a toml::Table, k: &str) -> Option<&'a str> {
    t.get(k).and_then(|v| v.as_str())
}

fn add(l: &mut Locked, name: &str, version: Option<&str>, from_index: bool) {
    let n = normalize_name(name);
    match (from_index, version) {
        (true, Some(v)) => {
            l.packages.entry(n).or_default().insert(v.to_string());
        }
        _ => {
            l.skipped.insert(n);
        }
    }
}

fn tables<'a>(doc: &'a toml::Table, key: &str) -> impl Iterator<Item = &'a toml::Table> {
    doc.get(key)
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_table())
}

pub fn parse(kind: LockKind, text: &str) -> Result<Locked> {
    let mut l = Locked::default();
    match kind {
        LockKind::Requirements => {
            let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
            for raw in joined.lines() {
                let line = raw.split(" #").next().unwrap_or("").trim();
                if line.is_empty()
                    || line.starts_with('#')
                    || line.starts_with('-')
                    || line.contains("://")
                    || line.starts_with('.')
                    || line.starts_with('/')
                {
                    continue;
                }
                let spec = line
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                if let Some((name, ver)) = spec.split_once("==") {
                    let name = name.split('[').next().unwrap_or(name).trim();
                    let ver = ver.trim().trim_start_matches('=');
                    if !name.is_empty() && !ver.is_empty() && !ver.contains('*') {
                        add(&mut l, name, Some(ver), true);
                    }
                } else if let Some(name) = spec
                    .split(|c: char| "<>=!~[ ".contains(c))
                    .next()
                    .filter(|n| !n.is_empty())
                {
                    // Not pinned: cannot know the exact version.
                    l.skipped.insert(normalize_name(name));
                }
            }
        }
        _ => {
            let doc: toml::Table = toml::from_str(text).context("parse lockfile TOML")?;
            match kind {
                LockKind::Uv => {
                    for p in tables(&doc, "package") {
                        let Some(name) = str_of(p, "name") else {
                            continue;
                        };
                        let src = p.get("source").and_then(|s| s.as_table());
                        let from_index = src.is_some_and(|s| s.contains_key("registry"));
                        add(&mut l, name, str_of(p, "version"), from_index);
                    }
                }
                LockKind::Pylock => {
                    for p in tables(&doc, "packages") {
                        let Some(name) = str_of(p, "name") else {
                            continue;
                        };
                        let non_index = ["vcs", "directory", "archive"]
                            .iter()
                            .any(|k| p.contains_key(*k));
                        let has_dists = p.contains_key("wheels") || p.contains_key("sdist");
                        add(&mut l, name, str_of(p, "version"), has_dists && !non_index);
                    }
                }
                LockKind::Poetry | LockKind::Pdm => {
                    for p in tables(&doc, "package") {
                        let Some(name) = str_of(p, "name") else {
                            continue;
                        };
                        let src_type = p
                            .get("source")
                            .and_then(|s| s.as_table())
                            .and_then(|s| str_of(s, "type"));
                        let non_index =
                            matches!(src_type, Some("git" | "directory" | "file" | "url"))
                                || p.contains_key("git")
                                || p.contains_key("path")
                                || p.contains_key("url")
                                || p.get("editable").and_then(|e| e.as_bool()) == Some(true);
                        add(&mut l, name, str_of(p, "version"), !non_index);
                    }
                }
                LockKind::Requirements => unreachable!(),
            }
        }
    }
    for n in l.packages.keys() {
        l.skipped.remove(n);
    }
    Ok(l)
}

/// One upgrade (or downgrade) to analyse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub package: String,
    /// None for a package new to the lockfile.
    pub old: Option<String>,
    pub new: String,
}

pub fn changes(old: &Locked, new: &Locked) -> Vec<Change> {
    let mut out = Vec::new();
    for (name, new_versions) in &new.packages {
        let before = old.packages.get(name).cloned().unwrap_or_default();
        for nv in new_versions.difference(&before) {
            let nvp = Version::parse(nv);
            let baseline = before
                .iter()
                .map(|v| Version::parse(v))
                .filter(|v| *v < nvp)
                .max()
                .or_else(|| before.iter().map(|v| Version::parse(v)).max())
                .map(|v| v.raw);
            out.push(Change {
                package: name.clone(),
                old: baseline,
                new: nv.clone(),
            });
        }
    }
    out
}

/// Read a file as of a git revision (`git show REV:PATH`).
pub fn read_at_rev(path: &Path, rev: &str) -> Result<String> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file = path
        .file_name()
        .ok_or_else(|| anyhow!("bad path {}", path.display()))?;
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .arg("show")
        .arg(format!("{rev}:./{}", file.to_string_lossy()))
        .output()
        .context("run git")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("does not exist") || err.contains("exists on disk, but not in") {
            return Ok(String::new()); // lockfile added in this change
        }
        bail!("git show {rev}:{}: {}", path.display(), err.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uv_lock() {
        let t = r#"
version = 1
[[package]]
name = "Requests"
version = "2.34.1"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "mylib"
version = "0.1.0"
source = { editable = "." }
[[package]]
name = "numpy"
version = "2.5.4"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "numpy"
version = "1.26.4"
source = { registry = "https://pypi.org/simple" }
"#;
        let l = parse(LockKind::Uv, t).unwrap();
        assert_eq!(
            l.packages["requests"],
            ["2.34.1".to_string()].into_iter().collect()
        );
        assert_eq!(l.packages["numpy"].len(), 2);
        assert!(l.skipped.contains("mylib"));
    }

    #[test]
    fn requirements() {
        let t = "# c\nrequests==2.34.2 \\\n    --hash=sha256:abc\nNumPy[extra]==2.5.5 ; python_version >= '3.10'\nflask>=3\n-e .\ngit+https://x/y.git\n";
        let l = parse(LockKind::Requirements, t).unwrap();
        assert_eq!(
            l.packages.keys().collect::<Vec<_>>(),
            vec!["numpy", "requests"]
        );
        assert!(l.skipped.contains("flask"));
    }

    #[test]
    fn pylock_and_poetry() {
        let p = "lock-version = \"1.0\"\ncreated-by = \"x\"\n[[packages]]\nname = \"idna\"\nversion = \"3.10\"\nwheels = [{ url = \"https://x/idna.whl\", hashes = { sha256 = \"00\" } }]\n[[packages]]\nname = \"local\"\ndirectory = { path = \".\" }\n";
        let l = parse(LockKind::Pylock, p).unwrap();
        assert!(l.packages.contains_key("idna") && l.skipped.contains("local"));
        let q = "[[package]]\nname = \"attrs\"\nversion = \"25.1.0\"\n[[package]]\nname = \"g\"\nversion = \"1\"\n[package.source]\ntype = \"git\"\nurl = \"https://x\"\n";
        let l = parse(LockKind::Poetry, q).unwrap();
        assert!(l.packages.contains_key("attrs") && l.skipped.contains("g"));
    }

    #[test]
    fn change_pairs() {
        let mk = |v: &[(&str, &str)]| {
            let mut l = Locked::default();
            for (n, ver) in v {
                l.packages
                    .entry(n.to_string())
                    .or_default()
                    .insert(ver.to_string());
            }
            l
        };
        let old = mk(&[("a", "1.0"), ("b", "2.0")]);
        let new = mk(&[("a", "1.1"), ("b", "2.0"), ("c", "0.1")]);
        let c = changes(&old, &new);
        assert_eq!(
            c,
            vec![
                Change {
                    package: "a".into(),
                    old: Some("1.0".into()),
                    new: "1.1".into()
                },
                Change {
                    package: "c".into(),
                    old: None,
                    new: "0.1".into()
                },
            ]
        );
    }
}
