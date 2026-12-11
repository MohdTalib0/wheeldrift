//! Compare the Python code in a wheel with the project's tagged source (`--source-match`).
//!
//! A release published with stolen index credentials usually contains code that is not in the
//! project's repository at the release tag, however that code is written. This check reports
//! files that newly stopped matching the tag. It is a drift signal, like the rest of
//! wheeldrift: files that already did not match in the previous release (generated version
//! files, build output) are left to the wheel-to-wheel comparison.
//!
//! The repository is taken from the previous release's metadata, never from the release under
//! test, whose metadata the publisher controls. Source archives are read in memory and never
//! extracted or executed.
//!
//! Limits: a tag is a mutable name, so someone with write access to the repository can make
//! any release match; compiled extensions and data files are not compared.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::diff::{Finding, Severity};
use crate::pycap::{self, Cap, Scope};
use crate::wheel::{normalize_name, InstallScheme, Wheel};

/// Largest compressed source archive read.
const MAX_ARCHIVE_BYTES: u64 = 400 * 1024 * 1024;
/// Largest single source file kept.
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Largest total of source files kept in memory.
const MAX_KEPT_BYTES: u64 = 600 * 1024 * 1024;
/// Largest tag listing read.
const MAX_REFS_BYTES: u64 = 64 * 1024 * 1024;
/// Notices listed one by one before they are summarised.
const MAX_NOTICES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Repo {
    /// `github.com` or `gitlab.com`.
    pub host: String,
    /// `owner/name` (GitLab: may include subgroups), lower case.
    pub path: String,
}

impl std::fmt::Display for Repo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.host, self.path)
    }
}

/// What the check did, for the report.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SourceMatch {
    /// `compared`, or why the comparison could not run.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_tag: Option<String>,
    /// Python files of the new wheel that were compared, and how many were byte-identical.
    pub compared: usize,
    pub identical: usize,
    /// Files that do not match the tag now and did not match in the previous release either.
    pub already_mismatching: usize,
    /// There was no previous release, so the repository was named by the release under
    /// test: a match only says the wheel agrees with a repository of its own choosing.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub repository_unverified: bool,
}

/// Python and `.pth` files of a source tree, by path relative to the repository root.
#[derive(Debug, Default)]
pub struct Tree {
    pub files: HashMap<String, Vec<u8>>,
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

// ---------------------------------------------------------------------------------------------
// Repository and tag
// ---------------------------------------------------------------------------------------------

/// Parse a repository out of a URL: `https://github.com/owner/name/...`.
pub fn parse_repo_url(url: &str) -> Option<Repo> {
    let u = url.trim().trim_start_matches("git+");
    let rest = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"))
        .or_else(|| u.strip_prefix("git://"))
        .or_else(|| u.strip_prefix("ssh://git@"))?;
    let rest = rest.split(['?', '#']).next().unwrap_or(rest);
    let (host, path) = rest.split_once('/')?;
    let host = host.trim_start_matches("www.").to_ascii_lowercase();
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let clean = |s: &str| s.trim_end_matches(".git").to_ascii_lowercase();
    let ok = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    match host.as_str() {
        "github.com" => {
            let [owner, name, ..] = segs[..] else {
                return None;
            };
            const NOT_OWNERS: &[&str] = &["sponsors", "orgs", "users", "apps", "marketplace"];
            if NOT_OWNERS.contains(&owner) || !ok(owner) || !ok(&clean(name)) {
                return None;
            }
            Some(Repo {
                host,
                path: format!("{}/{}", owner.to_ascii_lowercase(), clean(name)),
            })
        }
        "gitlab.com" => {
            // Subgroups are allowed; the project path ends at `/-/`.
            let end = segs.iter().position(|s| *s == "-").unwrap_or(segs.len());
            let parts: Vec<String> = segs[..end].iter().map(|s| clean(s)).collect();
            if parts.len() < 2 || !parts.iter().all(|s| ok(s)) {
                return None;
            }
            Some(Repo {
                host,
                path: parts.join("/"),
            })
        }
        _ => None,
    }
}

/// The repository a wheel's METADATA names, preferring links labelled as the source.
pub fn repo_from_metadata(w: &Wheel) -> Option<Repo> {
    let meta = crate::metadata::parse(w);
    let mut best: Option<(u8, Repo)> = None;
    for line in &meta.identity {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (rank, url) = match key.trim().to_ascii_lowercase().as_str() {
            "project-url" => {
                let (label, url) = value.split_once(',').unwrap_or(("", value));
                let l = label.trim().to_ascii_lowercase();
                let rank = if ["source", "repository", "code", "github", "gitlab"]
                    .iter()
                    .any(|k| l.contains(k))
                {
                    0
                } else if l.contains("home") {
                    1
                } else if [
                    "issue", "bug", "tracker", "change", "release", "doc", "fund", "sponsor",
                ]
                .iter()
                .any(|k| l.contains(k))
                {
                    3
                } else {
                    2
                };
                (rank, url)
            }
            "home-page" => (1, value),
            "download-url" => (3, value),
            _ => continue,
        };
        if let Some(repo) = parse_repo_url(url) {
            if best.as_ref().is_none_or(|(r, _)| rank < *r) {
                best = Some((rank, repo));
            }
        }
    }
    best.map(|(_, r)| r)
}

/// Tag names in a git smart-HTTP ref advertisement.
pub fn parse_tags(body: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(body);
    let mut out = BTreeSet::new();
    for line in text.lines() {
        if let Some(at) = line.find(" refs/tags/") {
            let name = &line[at + " refs/tags/".len()..];
            let name = name.split('\0').next().unwrap_or(name);
            let name = name.trim_end_matches("^{}").trim();
            if !name.is_empty() {
                out.insert(name.to_string());
            }
        }
    }
    out.into_iter().collect()
}

fn same_version(a: &str, b: &str) -> bool {
    let a = a.trim_start_matches(['v', 'V']);
    let b = b.trim_start_matches(['v', 'V']);
    a.eq_ignore_ascii_case(b)
        || (a.starts_with(|c: char| c.is_ascii_digit())
            && crate::version::Version::parse(a) == crate::version::Version::parse(b))
}

/// The tag for a release of `name`, or None. Tags that carry another package's name
/// (monorepos) are not accepted.
pub fn find_tag(tags: &[String], name: &str, version: &str) -> Option<String> {
    let norm = normalize_name(name).replace('_', "-");
    let has = |t: &str| tags.iter().find(|x| x.as_str() == t).cloned();
    for cand in [
        format!("v{version}"),
        version.to_string(),
        format!("{norm}-{version}"),
        format!("{norm}-v{version}"),
        format!("{norm}/v{version}"),
        format!("{norm}/{version}"),
        format!("{norm}=={version}"),
        format!("{norm}@{version}"),
    ] {
        if let Some(t) = has(&cand) {
            return Some(t);
        }
    }
    const GENERIC: &[&str] = &["", "release", "rel", "version", "ver", "releases", "stable"];
    let mut found: Vec<&String> = tags
        .iter()
        .filter(|t| {
            // Split into a prefix and a trailing version.
            let Some(start) = t
                .char_indices()
                .find(|(i, c)| {
                    c.is_ascii_digit()
                        && (*i == 0 || !t[..*i].ends_with(|p: char| p.is_ascii_digit() || p == '.'))
                        && same_version(&t[*i..], version)
                })
                .map(|(i, _)| i)
            else {
                return false;
            };
            let prefix = t[..start]
                .trim_end_matches(['v', 'V'])
                .trim_end_matches(['-', '_', '/', '@', '=', '.']);
            let p = normalize_name(prefix).replace('_', "-");
            GENERIC.contains(&p.as_str()) || p == norm
        })
        .collect();
    found.sort_by_key(|t| t.len());
    found.first().map(|t| t.to_string())
}

// ---------------------------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------------------------

pub struct Client {
    agent: ureq::Agent,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    pub fn new() -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(600)))
            .user_agent(concat!("wheeldrift/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Client { agent }
    }

    pub fn tags(&self, repo: &Repo) -> Result<Vec<String>> {
        let url = format!(
            "https://{}/{}.git/info/refs?service=git-upload-pack",
            repo.host, repo.path
        );
        let mut resp = self
            .agent
            .get(&url)
            .call()
            .map_err(|e| anyhow!("{repo}: cannot list tags: {e}"))?;
        let mut body = Vec::new();
        resp.body_mut()
            .as_reader()
            .take(MAX_REFS_BYTES)
            .read_to_end(&mut body)?;
        Ok(parse_tags(&body))
    }

    pub fn tree(&self, repo: &Repo, tag: &str) -> Result<Tree> {
        let url = match repo.host.as_str() {
            "github.com" => format!(
                "https://codeload.github.com/{}/tar.gz/refs/tags/{tag}",
                repo.path
            ),
            _ => {
                let name = repo.path.rsplit('/').next().unwrap_or("");
                format!(
                    "https://{}/{}/-/archive/{tag}/{name}-{}.tar.gz",
                    repo.host,
                    repo.path,
                    tag.replace('/', "-")
                )
            }
        };
        let mut resp = self
            .agent
            .get(&url)
            .call()
            .map_err(|e| anyhow!("{repo}@{tag}: cannot download source: {e}"))?;
        let body = resp.body_mut().as_reader().take(MAX_ARCHIVE_BYTES + 1);
        read_tree(body)
    }
}

fn wanted(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.ends_with(".py") || p.ends_with(".pyw") || p.ends_with(".pth")
}

/// Read the Python and `.pth` files of a gzipped tar archive whose members sit under one
/// top-level directory. Nothing is written to disk.
pub fn read_tree(gz: impl Read) -> Result<Tree> {
    let mut counted = Counted { inner: gz, n: 0 };
    let mut tree = Tree::default();
    let mut kept = 0u64;
    {
        let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(&mut counted));
        for entry in ar.entries()? {
            let mut entry = entry?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let path = entry.path()?.to_string_lossy().into_owned();
            let Some((_, rel)) = path.split_once('/') else {
                continue;
            };
            if !wanted(rel) || entry.size() > MAX_FILE_BYTES {
                continue;
            }
            kept += entry.size();
            if kept > MAX_KEPT_BYTES {
                bail!("source archive holds more Python code than the size limit");
            }
            let mut data = Vec::with_capacity(entry.size() as usize);
            entry.read_to_end(&mut data)?;
            tree.files.insert(rel.to_string(), data);
        }
    }
    if counted.n > MAX_ARCHIVE_BYTES {
        bail!("source archive is larger than the size limit");
    }
    Ok(tree)
}

struct Counted<R> {
    inner: R,
    n: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.n += n as u64;
        Ok(n)
    }
}

// ---------------------------------------------------------------------------------------------
// Comparison
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Absent,
    Different,
}

struct Mismatch<'t> {
    kind: Kind,
    /// The file at the tag, when it exists there with other content.
    tag_bytes: Option<&'t [u8]>,
}

struct Compared<'t> {
    compared: usize,
    identical: usize,
    /// install path -> mismatch
    mismatches: BTreeMap<String, Mismatch<'t>>,
}

/// Wheel files the check covers: `(install path, bytes)` of Python source and `.pth` files
/// that were read in full and are not blank.
fn wheel_files(w: &Wheel) -> Vec<(&str, &[u8])> {
    w.entries
        .values()
        .filter(|e| e.scheme != InstallScheme::DistInfo && wanted(&e.install_path))
        .filter(|e| !e.truncated && e.size as usize <= e.head.len())
        .filter(|e| !e.head.iter().all(u8::is_ascii_whitespace))
        .map(|e| (e.install_path.as_str(), e.head.as_slice()))
        .collect()
}

/// Directories of the repository that hold the wheel's packages, most likely first. Every
/// repository path that ends with a wheel path votes for what precedes it, which covers the
/// root, `src/` and monorepo subdirectories.
fn prefixes(tree: &Tree, files: &[(&str, &[u8])]) -> Vec<String> {
    let mut by_base: HashMap<&str, Vec<&str>> = HashMap::new();
    for p in tree.files.keys() {
        by_base
            .entry(p.rsplit('/').next().unwrap_or(p))
            .or_default()
            .push(p);
    }
    let mut votes: HashMap<&str, usize> = HashMap::new();
    for (path, _) in files {
        let base = path.rsplit('/').next().unwrap_or(path);
        for r in by_base.get(base).map_or(&[][..], |v| &v[..]) {
            if let Some(prefix) = r.strip_suffix(path) {
                if prefix.is_empty() || prefix.ends_with('/') {
                    *votes.entry(prefix).or_default() += 1;
                }
            }
        }
    }
    let mut v: Vec<(&str, usize)> = votes.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.len().cmp(&b.0.len())));
    v.into_iter().take(8).map(|(p, _)| p.to_string()).collect()
}

fn compare_tree<'t>(w: &Wheel, tree: &'t Tree) -> Compared<'t> {
    let files = wheel_files(w);
    let prefixes = prefixes(tree, &files);
    let mut out = Compared {
        compared: files.len(),
        identical: 0,
        mismatches: BTreeMap::new(),
    };
    for (path, bytes) in files {
        let h = sha(bytes);
        let mut other: Option<&[u8]> = None;
        let mut same = false;
        for p in &prefixes {
            if let Some(src) = tree.files.get(&format!("{p}{path}")) {
                if sha(src) == h {
                    same = true;
                    break;
                }
                other.get_or_insert(src.as_slice());
            }
        }
        if same {
            out.identical += 1;
        } else {
            out.mismatches.insert(
                path.to_string(),
                Mismatch {
                    kind: if other.is_some() {
                        Kind::Different
                    } else {
                        Kind::Absent
                    },
                    tag_bytes: other,
                },
            );
        }
    }
    out
}

/// Capabilities that matter in code that is not in the repository.
fn strong(c: Cap) -> bool {
    !matches!(c, Cap::Env | Cap::Decode)
}

fn caps_of(bytes: &[u8]) -> BTreeSet<(Cap, Scope)> {
    pycap::extract(&String::from_utf8_lossy(bytes))
        .set()
        .into_iter()
        .filter(|(c, _)| strong(*c))
        .collect()
}

/// What the file in the wheel can do that the file at the tag cannot.
fn unexplained(path: &str, bytes: &[u8], m: &Mismatch) -> Vec<(String, Scope)> {
    if path.to_ascii_lowercase().ends_with(".pth") {
        let runs = String::from_utf8_lossy(bytes)
            .lines()
            .any(|l| l.starts_with("import ") || l.starts_with("import\t"));
        return if runs {
            vec![("startup code".to_string(), Scope::ImportTime)]
        } else {
            Vec::new()
        };
    }
    let mut have = caps_of(bytes);
    if let Some(t) = m.tag_bytes {
        let at_tag = caps_of(t);
        have.retain(|x| !at_tag.contains(x));
    }
    have.into_iter()
        .map(|(c, s)| (c.as_str().to_string(), s))
        .collect()
}

fn describe(kind: Kind) -> &'static str {
    match kind {
        Kind::Absent => "is not in the tagged source",
        Kind::Different => "differs from the tagged source",
    }
}

/// Findings for the new wheel against its tagged source. `old` is the previous release
/// compared with its own tag, when that could be done.
pub fn findings(
    new_w: &Wheel,
    new_tree: &Tree,
    old: Option<(&Wheel, &Tree)>,
    at: &str,
    info: &mut SourceMatch,
) -> Vec<Finding> {
    let new_c = compare_tree(new_w, new_tree);
    info.compared = new_c.compared;
    info.identical = new_c.identical;
    if new_c.compared == 0 {
        info.status = "the wheel has no Python files to compare".into();
        return Vec::new();
    }
    if new_c.identical == 0 {
        // Nothing lines up: the tag is for something else, or the layout was not found.
        info.status = "no file of the wheel matches the tagged source; not compared".into();
        return Vec::new();
    }
    info.status = "compared".into();
    let old_c = old.map(|(w, t)| compare_tree(w, t));
    // Without a usable comparison of the previous release there is no baseline.
    let baseline = old_c.as_ref().filter(|c| c.identical > 0);
    let old_stable: BTreeSet<String> = match (baseline, old) {
        (Some(b), Some((ow, _))) => b
            .mismatches
            .keys()
            .map(|p| crate::diff::strip_version(p, &ow.version))
            .collect(),
        _ => BTreeSet::new(),
    };
    let bytes: HashMap<&str, &[u8]> = wheel_files(new_w).into_iter().collect();
    let mut out = Vec::new();
    let mut notices = Vec::new();
    for (path, m) in &new_c.mismatches {
        // Paths that carry the version (`pkg-1.2-py3.12-nspkg.pth`) are the same file.
        let stable = crate::diff::strip_version(path, &new_w.version);
        if old_stable.contains(&stable) {
            info.already_mismatching += 1;
            continue;
        }
        let gained = unexplained(path, bytes[path.as_str()], m);
        // With no baseline, only code that runs on import is reported.
        let reportable: Vec<&(String, Scope)> = gained
            .iter()
            .filter(|(_, s)| baseline.is_some() || *s == Scope::ImportTime)
            .collect();
        if !reportable.is_empty() {
            let caps: BTreeSet<&str> = reportable.iter().map(|(c, _)| c.as_str()).collect();
            let caps: Vec<&str> = caps.into_iter().collect();
            let history = if baseline.is_some() {
                "the previous release had no such mismatch at this path"
            } else {
                "the previous release could not be compared"
            };
            out.push(Finding {
                severity: Severity::High,
                rule: "source.mismatch.capability".into(),
                path: path.clone(),
                message: format!(
                    "{} ({at}) and uses {}; {history}",
                    describe(m.kind),
                    caps.join(", ")
                ),
            });
        } else if baseline.is_some() {
            notices.push((path, m.kind));
        }
    }
    if notices.len() > MAX_NOTICES {
        out.push(Finding {
            severity: Severity::Medium,
            rule: "source.mismatch".into(),
            path: "<source>".into(),
            message: format!(
                "{} files newly differ from or are missing in the tagged source ({at}), e.g. {}",
                notices.len(),
                notices
                    .iter()
                    .take(3)
                    .map(|(p, _)| p.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        });
    } else {
        for (path, kind) in notices {
            out.push(Finding {
                severity: Severity::Medium,
                rule: "source.mismatch".into(),
                path: path.clone(),
                message: format!(
                    "{} ({at}); the previous release had no such mismatch at this path",
                    describe(kind)
                ),
            });
        }
    }
    out
}

/// Run the check for a release, given the previous one.
pub fn check(client: &Client, old_w: Option<&Wheel>, new_w: &Wheel) -> (Vec<Finding>, SourceMatch) {
    let mut info = SourceMatch::default();
    let mut out = Vec::new();
    let new_repo = repo_from_metadata(new_w);
    // The previous release says where the source lives; the new one only if there is none.
    let repo = match old_w {
        Some(o) => repo_from_metadata(o),
        None => new_repo.clone(),
    };
    let Some(repo) = repo else {
        info.status = match old_w {
            Some(_) => "the previous release names no GitHub or GitLab repository".into(),
            None => "the release names no GitHub or GitLab repository".into(),
        };
        return (out, info);
    };
    info.repository = Some(repo.to_string());
    info.repository_unverified = old_w.is_none();
    if let (Some(_), Some(n)) = (old_w, &new_repo) {
        if *n != repo {
            out.push(Finding {
                severity: Severity::Medium,
                rule: "source.repository-changed".into(),
                path: "<source>".into(),
                message: format!(
                    "metadata now names {n} as the repository; the previous release named {repo}, which is what was compared"
                ),
            });
        }
    }
    let tags = match client.tags(&repo) {
        Ok(t) => t,
        Err(e) => {
            info.status = format!("{e:#}");
            return (out, info);
        }
    };
    let name = &new_w.dist_name;
    info.new_tag = find_tag(&tags, name, &new_w.version);
    info.old_tag = old_w.and_then(|o| find_tag(&tags, name, &o.version));
    let Some(new_tag) = info.new_tag.clone() else {
        info.status = format!("no tag for {} in {repo}", new_w.version);
        if let (Some(o), Some(ot)) = (old_w, &info.old_tag) {
            out.push(Finding {
                severity: Severity::Medium,
                rule: "source.no-tag".into(),
                path: "<source>".into(),
                message: format!(
                    "{repo} has no tag for {}; {} was tagged {ot}",
                    new_w.version, o.version
                ),
            });
        }
        return (out, info);
    };
    let new_tree = match client.tree(&repo, &new_tag) {
        Ok(t) => t,
        Err(e) => {
            info.status = format!("{e:#}");
            return (out, info);
        }
    };
    let old_tree = match (old_w, &info.old_tag) {
        (Some(_), Some(t)) => client.tree(&repo, t).ok(),
        _ => None,
    };
    let old = old_w.zip(old_tree.as_ref());
    let at = format!("{repo} at tag {new_tag}");
    out.extend(findings(new_w, &new_tree, old, &at, &mut info));
    (out, info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_urls() {
        let r = |u| parse_repo_url(u).map(|r| r.to_string());
        assert_eq!(
            r("https://github.com/Psf/Requests"),
            Some("github.com/psf/requests".into())
        );
        assert_eq!(
            r("https://github.com/psf/requests/tree/main/docs#readme"),
            Some("github.com/psf/requests".into())
        );
        assert_eq!(
            r("git+https://github.com/a/b.git"),
            Some("github.com/a/b".into())
        );
        assert_eq!(
            r("https://gitlab.com/group/sub/proj/-/issues"),
            Some("gitlab.com/group/sub/proj".into())
        );
        assert_eq!(r("https://github.com/sponsors/someone"), None);
        assert_eq!(r("https://example.org/a/b"), None);
        assert_eq!(r("https://github.com/onlyowner"), None);
    }

    #[test]
    fn tag_listing() {
        let body = b"001e# service=git-upload-pack\n0000\
            00a0aaaa HEAD\0multi_ack side-band-64k\n\
            003faaaa refs/heads/main\n\
            003ebbbb refs/tags/v1.0.0\n\
            0041cccc refs/tags/v1.0.0^{}\n\
            003edddd refs/tags/demo-2.0\n0000";
        assert_eq!(parse_tags(body), vec!["demo-2.0", "v1.0.0"]);
    }

    #[test]
    fn tags_for_versions() {
        let tags: Vec<String> = [
            "v1.2.0",
            "1.3.0",
            "demo-1.4.0",
            "other-pkg-v1.5.0",
            "demo-v1.5.0",
            "release-1.6",
            "11.7.0",
            "v2.0.0rc1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let f = |v| find_tag(&tags, "Demo", v);
        assert_eq!(f("1.2.0"), Some("v1.2.0".into()));
        assert_eq!(f("1.3.0"), Some("1.3.0".into()));
        assert_eq!(f("1.4.0"), Some("demo-1.4.0".into()));
        // Another package's tag in a monorepo is not ours.
        assert_eq!(f("1.5.0"), Some("demo-v1.5.0".into()));
        assert_eq!(find_tag(&tags, "third", "1.5.0"), None);
        assert_eq!(f("1.6"), Some("release-1.6".into()));
        // 1.7.0 is not the tail of 11.7.0.
        assert_eq!(f("1.7.0"), None);
        assert_eq!(f("2.0.0rc1"), Some("v2.0.0rc1".into()));
        assert_eq!(f("9.9.9"), None);
    }

    #[test]
    fn source_archive_is_read_in_memory() {
        let mut tarball = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tarball, flate2::Compression::fast());
            let mut b = tar::Builder::new(gz);
            for (p, data) in [
                ("demo-1.0/src/demo/__init__.py", &b"x = 1\n"[..]),
                ("demo-1.0/README.md", b"hello"),
                ("demo-1.0/demo.pth", b"import demo\n"),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, p, data).unwrap();
            }
            b.into_inner().unwrap().finish().unwrap();
        }
        let t = read_tree(&tarball[..]).unwrap();
        let mut names: Vec<&String> = t.files.keys().collect();
        names.sort();
        assert_eq!(names, ["demo.pth", "src/demo/__init__.py"]);
        assert_eq!(t.files["src/demo/__init__.py"], b"x = 1\n");
    }
}
