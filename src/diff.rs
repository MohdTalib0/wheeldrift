//! Compare two wheels and report capability drift as findings.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::classify::{classify, Kind};
use crate::pycap::{self, Cap, FileCaps, Scope};
use crate::wheel::{Entry, InstallScheme, Wheel};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    /// Stable rule id, e.g. `startup-hook.pth-import`.
    pub rule: String,
    /// Archive path in the new wheel (or a pseudo-path for wheel-level findings).
    pub path: String,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub tool: &'static str,
    pub tool_version: &'static str,
    /// Version of the rule set, so results from different releases can be compared.
    pub ruleset_version: &'static str,
    pub old: Option<WheelSummary>,
    pub new: WheelSummary,
    pub findings: Vec<Finding>,
    /// PEP 740 provenance of (old, new), when looked up with `--provenance`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<(crate::provenance::Provenance, crate::provenance::Provenance)>,
    /// Findings suppressed by a `wheeldrift.toml` accept entry (not counted for --fail-on).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub accepted: Vec<Accepted>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Accepted {
    #[serde(flatten)]
    pub finding: Finding,
    pub reason: String,
}

impl Report {
    pub fn add_findings(&mut self, extra: Vec<Finding>) {
        self.findings.extend(extra);
        self.findings
            .sort_by(|x, y| y.severity.cmp(&x.severity).then(x.path.cmp(&y.path)));
    }
}

#[derive(Debug, Serialize)]
pub struct WheelSummary {
    pub filename: String,
    pub dist_name: String,
    pub version: String,
    pub files: usize,
    pub total_size: u64,
}

pub const RULESET_VERSION: &str = "2026.12.2";

fn summary(w: &Wheel) -> WheelSummary {
    WheelSummary {
        filename: w.filename.clone(),
        dist_name: w.dist_name.clone(),
        version: w.version.clone(),
        files: w.entries.len(),
        total_size: w.total_size,
    }
}

/// Strip the content hash that auditwheel/delocate add to vendored libraries,
/// e.g. `libscipy_openblas64_-f48b354e.so` -> `libscipy_openblas64_.so`.
pub fn strip_lib_hash(path: &str) -> String {
    let (dir, name) = match path.rfind('/') {
        Some(i) => (&path[..=i], &path[i + 1..]),
        None => ("", path),
    };
    if let Some(dash) = name.rfind('-') {
        let rest = &name[dash + 1..];
        let hex_len = rest.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
        if hex_len == 8 && rest[hex_len..].starts_with('.') {
            return format!("{dir}{}{}", &name[..dash + 1], &rest[hex_len..]);
        }
    }
    path.to_string()
}

/// Key that is stable across versions (archive paths of `.data`/`.dist-info` dirs embed the version).
/// Some files embed the package's own version in their name,
/// e.g. `google_cloud_aiplatform-2.9.0-py3.12-nspkg.pth`.
fn strip_version(path: &str, version: &str) -> String {
    if version.is_empty() {
        path.to_string()
    } else {
        path.replace(version, "{version}")
    }
}

fn stable_key(e: &Entry, version: &str) -> String {
    match e.scheme {
        InstallScheme::DistInfo => {
            let file = e.install_path.split_once('/').map_or("", |x| x.1);
            format!("dist-info:{file}")
        }
        _ => format!(
            "{:?}:{}",
            e.scheme,
            strip_lib_hash(&strip_version(&e.install_path, version))
        ),
    }
}

/// A capability *kind* within a top-level directory, e.g. ("numpy", "native") or ("botocore", "opaque:gzip").
/// A new file of a kind the package already had is much less interesting than a new kind.
fn capability_tag(e: &Entry, kind: &Kind) -> Option<(String, String)> {
    let top = e.install_path.split('/').next().unwrap_or("");
    // auditwheel/delocate vendor libraries into `<pkg>.libs/` or `<pkg>/.dylibs/`.
    let top = top.strip_suffix(".libs").unwrap_or(top).to_string();
    let tag = match kind {
        Kind::NativeCode => "native".to_string(),
        Kind::Bytecode => "bytecode".to_string(),
        Kind::OpaqueData { reason } => {
            format!("opaque:{}", reason.split_whitespace().next().unwrap_or(""))
        }
        _ => return None,
    };
    Some((top, tag))
}

fn top_level(e: &Entry, version: &str) -> Option<String> {
    if e.scheme != InstallScheme::SitePackages {
        return None;
    }
    let path = strip_version(&e.install_path, version);
    let top = path.split('/').next()?;
    Some(top.strip_suffix(".py").unwrap_or(top).to_string())
}

fn push(out: &mut Vec<Finding>, severity: Severity, rule: &str, path: &str, message: String) {
    out.push(Finding {
        severity,
        rule: rule.into(),
        path: path.into(),
        message,
    });
}

/// Findings for one entry that is new, or whose kind got riskier, relative to the old wheel.
/// `known_kind` is true when the old wheel already shipped this capability kind in the same top-level directory.
fn entry_findings(
    e: &Entry,
    kind: &Kind,
    old_kind: Option<&Kind>,
    known_kind: bool,
    old_pth_lines: &BTreeSet<String>,
    out: &mut Vec<Finding>,
) {
    let p = e.archive_path.as_str();
    if known_kind && old_kind.is_none() {
        if let Some((top, tag)) = capability_tag(e, kind) {
            push(
                out,
                Severity::Low,
                "known-kind.new-file",
                p,
                format!("new file of a kind already shipped in {top}/ ({tag})"),
            );
            return;
        }
    }
    match kind {
        Kind::PthFile { import_lines } => {
            let old_imports = match old_kind {
                Some(Kind::PthFile { import_lines }) => import_lines.clone(),
                _ => Vec::new(),
            };
            let added: Vec<&String> = import_lines
                .iter()
                // Matched by content too: setuptools nspkg .pth names embed version and
                // Python tag, so the same shim reappears under a new file name.
                .filter(|l| !old_imports.contains(l) && !old_pth_lines.contains(*l))
                .collect();
            if !added.is_empty() {
                push(
                    out,
                    Severity::Critical,
                    "startup-hook.pth-import",
                    p,
                    format!(
                        ".pth file runs code at every Python start: {}",
                        added
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(" | ")
                    ),
                );
            } else if old_kind.is_none() && import_lines.is_empty() {
                push(
                    out,
                    Severity::Medium,
                    "startup-hook.pth-path",
                    p,
                    "new .pth file extends sys.path at every Python start".into(),
                );
            }
        }
        Kind::StartFile { entry_points } if old_kind != Some(kind) => {
            push(
                out,
                Severity::Critical,
                "startup-hook.start-file",
                p,
                format!(
                    "PEP 829 .start file calls entry points at every Python start: {}",
                    entry_points.join(" | ")
                ),
            );
        }
        Kind::Customize if old_kind.is_none() => {
            push(
                out,
                Severity::Critical,
                "startup-hook.customize",
                p,
                "new sitecustomize/usercustomize runs at every Python start".into(),
            );
        }
        Kind::DisguisedNative { format, ext } if old_kind != Some(kind) => {
            push(
                out,
                Severity::Critical,
                "native-code.disguised",
                p,
                format!("{format} native code in a {ext} file"),
            );
        }
        Kind::NativeCode if old_kind.is_none() => {
            push(
                out,
                Severity::High,
                "native-code.new",
                p,
                "new compiled native code (opaque to source review)".into(),
            );
        }
        Kind::Bytecode if old_kind.is_none() => {
            push(
                out,
                Severity::High,
                "bytecode.new",
                p,
                "new shipped Python bytecode (not reviewable as source)".into(),
            );
        }
        Kind::OpaqueData { reason } if !matches!(old_kind, Some(Kind::OpaqueData { .. })) => {
            // Entropy alone also matches ML models, fonts and images; magic bytes identify
            // formats that are commonly decoded and executed (pickle, zlib, ...).
            if reason.starts_with("high entropy") {
                push(
                    out,
                    Severity::Medium,
                    "opaque-data.high-entropy",
                    p,
                    format!("new opaque data file: {reason}"),
                );
            } else {
                push(
                    out,
                    Severity::High,
                    "opaque-data.new",
                    p,
                    format!("new opaque data file: {reason}"),
                );
            }
        }
        Kind::Script if old_kind.is_none() => {
            push(
                out,
                Severity::Medium,
                "scripts.new",
                p,
                "new file installed into the environment's bin/Scripts".into(),
            );
        }
        _ => {}
    }
    if old_kind.is_none()
        && matches!(
            e.scheme,
            InstallScheme::Data | InstallScheme::OtherData | InstallScheme::Headers
        )
    {
        push(
            out,
            Severity::Medium,
            "install-location.outside-site-packages",
            p,
            format!("new file installed outside site-packages ({:?})", e.scheme),
        );
    }
}

/// Compare `new` against `old`. With `old = None`, every capability in `new` is reported
/// (useful for first releases and brand-new packages).
fn is_python_source(e: &Entry) -> bool {
    if e.scheme == InstallScheme::DistInfo {
        return false;
    }
    let p = e.install_path.to_ascii_lowercase();
    p.ends_with(".py") || p.ends_with(".pyw")
}

/// Test modules are not imported by normal use of a package (only by test runners).
fn is_test_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name == "conftest.py"
        || name.starts_with("test_")
        || name.ends_with("_test.py")
        || path
            .split('/')
            .any(|d| d == "tests" || d == "test" || d == "testing")
}

fn file_caps(e: &Entry) -> FileCaps {
    pycap::extract(&String::from_utf8_lossy(&e.head))
}

/// Capabilities that matter when they newly appear in import-time code.
fn import_time_severity(cap: Cap) -> Severity {
    match cap {
        Cap::DecodeExec => Severity::Critical,
        Cap::EncodedCode => Severity::High,
        Cap::Network
        | Cap::Process
        | Cap::DynamicExec
        | Cap::Deserialize
        | Cap::NativeFfi
        | Cap::IpUrl => Severity::High,
        // A path string alone is common in tooling; with network use it becomes critical below.
        Cap::CredentialPath => Severity::Medium,
        Cap::Env | Cap::Decode => Severity::Low,
    }
}

/// Diff code capabilities file by file. A capability is reported when a file gains it.
/// Severity depends on scope (import time vs inside a function) and on whether the
/// package already had that capability elsewhere.
fn code_findings(old: Option<&Wheel>, new: &Wheel, out: &mut Vec<Finding>) {
    let mut old_files: BTreeMap<String, (&Entry, FileCaps)> = BTreeMap::new();
    let mut pkg_import_time: BTreeSet<Cap> = BTreeSet::new();
    let mut pkg_any: BTreeSet<Cap> = BTreeSet::new();
    if let Some(o) = old {
        for e in o.entries.values().filter(|e| is_python_source(e)) {
            let fc = file_caps(e);
            for (cap, scope) in fc.set() {
                pkg_any.insert(cap);
                if scope == Scope::ImportTime {
                    pkg_import_time.insert(cap);
                }
            }
            old_files.insert(stable_key(e, &o.version), (e, fc));
        }
    }

    for e in new.entries.values().filter(|e| is_python_source(e)) {
        let prev = old_files.get(&stable_key(e, &new.version));
        if let Some((oe, _)) = prev {
            if oe.sha256 == e.sha256 {
                continue;
            }
        }
        let fc = file_caps(e);
        let before = prev.map(|(_, c)| c.set()).unwrap_or_default();
        let mut gained_import_time = BTreeSet::new();
        for h in &fc.hits {
            if before.contains(&(h.cap, h.scope)) {
                continue;
            }
            let loc = format!("{}:{}", e.archive_path, h.line);
            let cap = h.cap.as_str();
            match h.scope {
                Scope::ImportTime => {
                    gained_import_time.insert(h.cap);
                    let mut sev = import_time_severity(h.cap);
                    let mut note = "";
                    if h.cap != Cap::DecodeExec
                        && sev == Severity::High
                        && pkg_import_time.contains(&h.cap)
                    {
                        sev = Severity::Low;
                        note = " (package already does this at import time elsewhere)";
                    }
                    if h.cap != Cap::DecodeExec && is_test_file(&e.install_path) {
                        sev = Severity::Low;
                        note = " (test module, not imported by normal use)";
                    }
                    push(
                        out,
                        sev,
                        &format!("code.import-time.{cap}"),
                        &loc,
                        format!(
                            "file gains {cap} in code that runs on import: {}{note}",
                            h.evidence
                        ),
                    );
                }
                Scope::Deferred => {
                    let (sev, why) = match h.cap {
                        Cap::DecodeExec => (Some(Severity::High), "decoded data is executed"),
                        Cap::EncodedCode => (
                            Some(Severity::Medium),
                            "Python code hidden in an encoded string",
                        ),
                        Cap::CredentialPath | Cap::IpUrl if !pkg_any.contains(&h.cap) => {
                            (Some(Severity::Medium), "first time in this package")
                        }
                        Cap::Network
                        | Cap::Process
                        | Cap::DynamicExec
                        | Cap::Deserialize
                        | Cap::NativeFfi
                            if old.is_some() && !pkg_any.contains(&h.cap) =>
                        {
                            (Some(Severity::Medium), "first time in this package")
                        }
                        _ => (None, ""),
                    };
                    let sev = if is_test_file(&e.install_path) && h.cap != Cap::DecodeExec {
                        sev.map(|_| Severity::Low)
                    } else {
                        sev
                    };
                    if let Some(sev) = sev {
                        push(
                            out,
                            sev,
                            &format!("code.new-capability.{cap}"),
                            &loc,
                            format!("file gains {cap} inside a function ({why}): {}", h.evidence),
                        );
                    }
                }
            }
        }
        // Reading secrets and talking to the network, both at import time, with at least one new.
        let it: BTreeSet<Cap> = fc
            .set()
            .into_iter()
            .filter(|(_, s)| *s == Scope::ImportTime)
            .map(|(c, _)| c)
            .collect();
        if it.contains(&Cap::Network)
            && (it.contains(&Cap::Env) || it.contains(&Cap::CredentialPath))
            && (gained_import_time.contains(&Cap::Network)
                || gained_import_time.contains(&Cap::CredentialPath))
        {
            // Same test-module cap as the individual capabilities above.
            let (sev, note) = if is_test_file(&e.install_path) {
                (Severity::Low, " (test module, not imported by normal use)")
            } else {
                (Severity::Critical, "")
            };
            push(
                out,
                sev,
                "code.import-time.secrets-and-network",
                &e.archive_path,
                format!(
                    "code that runs on import now reads secrets or environment and uses the network{note}"
                ),
            );
        }
    }
}

fn metadata_findings(old: &Wheel, new: &Wheel, out: &mut Vec<Finding>) {
    let (a, b) = (crate::metadata::parse(old), crate::metadata::parse(new));
    let meta_path = format!("{}-{}.dist-info/METADATA", new.dist_name, new.version);
    for (name, (raw, extra_only)) in &b.requires {
        if !a.requires.contains_key(name) {
            let (sev, kind) = if *extra_only {
                (Severity::Low, "optional")
            } else {
                (Severity::Medium, "required")
            };
            push(
                out,
                sev,
                "metadata.new-dependency",
                &meta_path,
                format!("new {kind} dependency: {raw}"),
            );
        }
    }
    let ep_path = format!(
        "{}-{}.dist-info/entry_points.txt",
        new.dist_name, new.version
    );
    let old_groups: BTreeSet<&String> = a.entry_points.keys().map(|(g, _)| g).collect();
    for ((group, name), target) in &b.entry_points {
        if a.entry_points.contains_key(&(group.clone(), name.clone())) {
            continue;
        }
        let (sev, rule) = if crate::metadata::AUTOLOAD_GROUPS.contains(&group.as_str()) {
            (Severity::High, "metadata.new-autoload-plugin")
        } else if group == "console_scripts" || group == "gui_scripts" {
            (Severity::Medium, "metadata.new-command")
        } else if !old_groups.contains(group) {
            (Severity::Low, "metadata.new-entry-point-group")
        } else {
            continue;
        };
        push(
            out,
            sev,
            rule,
            &ep_path,
            format!("new [{group}] entry point {name} = {target}"),
        );
    }
    let removed: Vec<&String> = a.identity.difference(&b.identity).collect();
    let added: Vec<&String> = b.identity.difference(&a.identity).collect();
    if !added.is_empty() && !removed.is_empty() {
        push(
            out,
            Severity::Low,
            "metadata.identity-changed",
            &meta_path,
            format!(
                "author/maintainer/URL metadata changed: removed {:?}, added {:?}",
                removed, added
            ),
        );
    }
}

/// File-level rules that can fire once per file; many hits in one directory become one finding.
const GROUPABLE: &[&str] = &[
    "opaque-data.new",
    "opaque-data.high-entropy",
    "native-code.new",
    "bytecode.new",
    "known-kind.new-file",
    "install-location.outside-site-packages",
    "scripts.new",
];
const GROUP_MIN: usize = 4;

fn group_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let dir = |p: &str| {
        p.rsplit_once('/')
            .map(|(d, _)| format!("{d}/"))
            .unwrap_or_default()
    };
    let mut counts: BTreeMap<(String, Severity, String), Vec<String>> = BTreeMap::new();
    for f in &findings {
        if GROUPABLE.contains(&f.rule.as_str()) {
            counts
                .entry((f.rule.clone(), f.severity, dir(&f.path)))
                .or_default()
                .push(f.path.clone());
        }
    }
    let mut out = Vec::new();
    let mut emitted = BTreeSet::new();
    for f in findings {
        let key = (f.rule.clone(), f.severity, dir(&f.path));
        match counts.get(&key) {
            Some(paths) if paths.len() >= GROUP_MIN && !key.2.is_empty() => {
                if emitted.insert(key.clone()) {
                    let names: Vec<&str> = paths
                        .iter()
                        .take(3)
                        .map(|p| p.rsplit('/').next().unwrap_or(p))
                        .collect();
                    out.push(Finding {
                        severity: f.severity,
                        rule: f.rule.clone(),
                        path: key.2.clone(),
                        message: format!(
                            "{} files: {} (e.g. {}{})",
                            paths.len(),
                            f.message,
                            names.join(", "),
                            if paths.len() > 3 { ", ..." } else { "" }
                        ),
                    });
                }
            }
            _ => out.push(f),
        }
    }
    out
}

pub fn diff(old: Option<&Wheel>, new: &Wheel) -> Report {
    let mut findings = Vec::new();

    let old_by_key: BTreeMap<String, (&Entry, Kind)> = old
        .map(|w| {
            w.entries
                .values()
                .map(|e| (stable_key(e, &w.version), (e, classify(e))))
                .collect()
        })
        .unwrap_or_default();
    let old_tops: BTreeSet<String> = old
        .map(|w| {
            w.entries
                .values()
                .filter_map(|e| top_level(e, &w.version))
                .collect()
        })
        .unwrap_or_default();
    let old_tags: BTreeSet<(String, String)> = old_by_key
        .values()
        .filter_map(|(e, k)| capability_tag(e, k))
        .collect();
    let old_pth_lines: BTreeSet<String> = old_by_key
        .values()
        .filter_map(|(_, k)| match k {
            Kind::PthFile { import_lines } => Some(import_lines.clone()),
            _ => None,
        })
        .flatten()
        .collect();

    let mut new_tops_reported = BTreeSet::new();
    for e in new.entries.values() {
        let kind = classify(e);
        let old_kind = old_by_key.get(&stable_key(e, &new.version)).map(|(_, k)| k);
        let known_kind = capability_tag(e, &kind).is_some_and(|t| old_tags.contains(&t));
        entry_findings(
            e,
            &kind,
            old_kind,
            known_kind,
            &old_pth_lines,
            &mut findings,
        );

        if let (Some(_), Some(top)) = (old, top_level(e, &new.version)) {
            if !old_tops.contains(&top) && new_tops_reported.insert(top.clone()) {
                push(
                    &mut findings,
                    Severity::Medium,
                    "install-location.new-top-level",
                    &e.archive_path,
                    format!("new top-level name in site-packages: {top}"),
                );
            }
        }
    }

    code_findings(old, new, &mut findings);
    if let Some(o) = old {
        metadata_findings(o, new, &mut findings);
    }

    for path in &new.unsafe_paths {
        push(
            &mut findings,
            Severity::Critical,
            "archive.unsafe-path",
            path,
            "absolute or parent-directory path in archive".into(),
        );
    }
    for issue in &new.record_issues {
        let metadata_only = issue.path.ends_with(".dist-info/METADATA");
        let (sev, rule) = if issue.serious && metadata_only {
            // METADATA is not installed code; build tools sometimes rewrite it after RECORD.
            (Severity::Medium, "record.metadata-mismatch")
        } else if issue.serious {
            (Severity::High, "record.mismatch")
        } else {
            (Severity::Low, "record.nonstandard")
        };
        push(&mut findings, sev, rule, &issue.path, issue.problem.clone());
    }

    if let Some(o) = old {
        let (a, b) = (o.total_size, new.total_size);
        if b > a.saturating_mul(2) && b - a > 1024 * 1024 {
            push(
                &mut findings,
                Severity::Medium,
                "size.jump",
                &new.filename,
                format!("unpacked size grew from {a} to {b} bytes"),
            );
        }
    }

    let mut findings = group_findings(findings);
    findings.sort_by(|x, y| y.severity.cmp(&x.severity).then(x.path.cmp(&y.path)));
    Report {
        tool: "wheeldrift",
        tool_version: env!("CARGO_PKG_VERSION"),
        ruleset_version: RULESET_VERSION,
        old: old.map(summary),
        new: summary(new),
        findings,
        provenance: None,
        accepted: Vec::new(),
    }
}
