//! Parse wheel METADATA and entry_points.txt, and report drift between two versions.

use std::collections::{BTreeMap, BTreeSet};

use crate::wheel::{InstallScheme, Wheel};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Meta {
    /// Normalised dependency name -> (raw requirement, is extra-only).
    pub requires: BTreeMap<String, (String, bool)>,
    /// (group, name) -> target, e.g. ("console_scripts", "foo") -> "pkg.cli:main".
    pub entry_points: BTreeMap<(String, String), String>,
    /// Author, maintainer, home page and project URLs, as "Key: value" lines.
    pub identity: BTreeSet<String>,
}

fn dist_info_file<'a>(w: &'a Wheel, file: &str) -> Option<&'a [u8]> {
    w.entries
        .values()
        .find(|e| {
            e.scheme == InstallScheme::DistInfo
                && e.install_path
                    .split_once('/')
                    .is_some_and(|(_, f)| f.eq_ignore_ascii_case(file))
        })
        .map(|e| e.head.as_slice())
}

fn req_name(req: &str) -> String {
    let end = req
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
        .unwrap_or(req.len());
    crate::wheel::normalize_name(&req[..end])
}

pub fn parse(w: &Wheel) -> Meta {
    let mut m = Meta::default();
    if let Some(raw) = dist_info_file(w, "METADATA") {
        let text = String::from_utf8_lossy(raw);
        // Headers end at the first blank line; the rest is the long description.
        for line in text.lines().take_while(|l| !l.is_empty()) {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            match k.to_ascii_lowercase().as_str() {
                "requires-dist" => {
                    let extra_only = v.contains("extra ==") || v.contains("extra==");
                    let name = req_name(v);
                    let entry = m
                        .requires
                        .entry(name)
                        .or_insert((v.to_string(), extra_only));
                    entry.1 &= extra_only;
                }
                "author" | "author-email" | "maintainer" | "maintainer-email" | "home-page"
                | "project-url" | "download-url" => {
                    m.identity.insert(format!("{k}: {v}"));
                }
                _ => {}
            }
        }
    }
    if let Some(raw) = dist_info_file(w, "entry_points.txt") {
        let text = String::from_utf8_lossy(raw);
        let mut group = String::new();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                group = line[1..line.len() - 1].trim().to_string();
            } else if let Some((k, v)) = line.split_once('=') {
                m.entry_points
                    .insert((group.clone(), k.trim().to_string()), v.trim().to_string());
            }
        }
    }
    m
}

/// Entry-point groups whose plugins other tools import automatically.
pub const AUTOLOAD_GROUPS: &[&str] = &["pytest11", "sitecustomize", "jupyter_server.extensions"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn req_names() {
        assert_eq!(req_name("Requests[socks] (>=2); extra == 'x'"), "requests");
        assert_eq!(req_name("typing_extensions>=4"), "typing_extensions");
    }
}
