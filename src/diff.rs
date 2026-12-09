//! Compare two wheels and report capability drift as findings.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::classify::{classify, Kind};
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
}

#[derive(Debug, Serialize)]
pub struct WheelSummary {
    pub filename: String,
    pub dist_name: String,
    pub version: String,
    pub files: usize,
    pub total_size: u64,
}

pub const RULESET_VERSION: &str = "2026.12.0";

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
    let top = e.install_path.split('/').next().unwrap_or("").to_string();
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
                .filter(|l| !old_imports.contains(l))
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
            } else if old_kind.is_none() {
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

    let mut new_tops_reported = BTreeSet::new();
    for e in new.entries.values() {
        let kind = classify(e);
        let old_kind = old_by_key.get(&stable_key(e, &new.version)).map(|(_, k)| k);
        let known_kind = capability_tag(e, &kind).is_some_and(|t| old_tags.contains(&t));
        entry_findings(e, &kind, old_kind, known_kind, &mut findings);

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
        let (sev, rule) = if issue.serious {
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

    findings.sort_by(|x, y| y.severity.cmp(&x.severity).then(x.path.cmp(&y.path)));
    Report {
        tool: "wheeldrift",
        tool_version: env!("CARGO_PKG_VERSION"),
        ruleset_version: RULESET_VERSION,
        old: old.map(summary),
        new: summary(new),
        findings,
    }
}
