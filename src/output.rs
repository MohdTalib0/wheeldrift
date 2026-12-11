//! Render results as text, JSON, SARIF 2.1.0, GitHub workflow commands or Markdown.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;
use serde_json::json;

use crate::diff::{Finding, Report, Severity};

/// Everything one invocation produced.
#[derive(Debug, Default, Serialize)]
pub struct Run {
    pub reports: Vec<Report>,
    /// Packages that could not be analysed: (package and version, reason).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_checked: Vec<(String, String)>,
    /// Packages added to the lockfile with no previous version (use --inspect-new to analyse them).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub new_packages: Vec<String>,
    /// Lockfile entries not from a package index (git, path, URL, editable).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_sources: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// File the findings are attributed to in SARIF / GitHub output (the lockfile, if any).
    #[serde(skip)]
    pub anchor: Option<String>,
}

fn sev(s: Severity) -> String {
    format!("{s:?}").to_lowercase()
}

fn title(r: &Report) -> String {
    match &r.old {
        Some(o) => format!("{} {} → {}", r.new.dist_name, o.version, r.new.version),
        None => format!("{} {} (no baseline)", r.new.dist_name, r.new.version),
    }
}

pub fn text(run: &Run) -> String {
    let mut s = String::new();
    for r in &run.reports {
        let _ = writeln!(
            s,
            "wheeldrift {}",
            match &r.old {
                Some(o) => format!("{} -> {}", o.filename, r.new.filename),
                None => format!("inspect {}", r.new.filename),
            }
        );
        if r.findings.is_empty() {
            let _ = writeln!(s, "  no findings");
        }
        for f in &r.findings {
            let _ = writeln!(
                s,
                "  [{:<8}] {:<40} {}",
                sev(f.severity).to_uppercase(),
                f.rule,
                f.path
            );
            let _ = writeln!(s, "             {}", f.message);
        }
        if let Some(m) = &r.source_match {
            let _ = writeln!(
                s,
                "  source match: {}{}",
                m.status,
                match (&m.repository, &m.new_tag) {
                    (Some(repo), Some(tag)) if m.status == "compared" => format!(
                        " with {repo} at {tag}: {} of {} Python files identical, {} already differed in the previous release",
                        m.identical, m.compared, m.already_mismatching
                    ),
                    _ => String::new(),
                }
            );
            if m.repository_unverified {
                let _ = writeln!(
                    s,
                    "  source match: the repository is named by this release itself (no previous release to take it from), so a match proves little"
                );
            }
        }
        if !r.accepted.is_empty() {
            let _ = writeln!(s, "  {} accepted by wheeldrift.toml", r.accepted.len());
        }
        let _ = writeln!(s, "  {} finding(s)", r.findings.len());
    }
    tail(run, &mut s, "");
    s
}

fn tail(run: &Run, s: &mut String, bullet: &str) {
    for (p, why) in &run.not_checked {
        let _ = writeln!(s, "{bullet}NOT CHECKED {p}: {why}");
    }
    if !run.new_packages.is_empty() {
        let _ = writeln!(
            s,
            "{bullet}new packages without a baseline (not analysed; use --inspect-new): {}",
            run.new_packages.join(", ")
        );
    }
    if !run.skipped_sources.is_empty() {
        let _ = writeln!(
            s,
            "{bullet}skipped non-index sources: {}",
            run.skipped_sources.join(", ")
        );
    }
    for w in &run.warnings {
        let _ = writeln!(s, "{bullet}warning: {w}");
    }
}

pub fn json(run: &Run, single: bool) -> String {
    let v = if single
        && run.reports.len() == 1
        && run.not_checked.is_empty()
        && run.warnings.is_empty()
    {
        serde_json::to_value(&run.reports[0])
    } else {
        serde_json::to_value(run)
    };
    serde_json::to_string_pretty(&v.unwrap_or_default()).unwrap_or_default()
}

fn level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

fn security_severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.0",
        Severity::Low => "2.0",
    }
}

pub fn sarif(run: &Run) -> String {
    let mut rules: BTreeMap<String, Severity> = BTreeMap::new();
    let mut results = Vec::new();
    for r in &run.reports {
        for f in &r.findings {
            let e = rules.entry(f.rule.clone()).or_insert(f.severity);
            *e = (*e).max(f.severity);
            let uri = run.anchor.clone().unwrap_or_else(|| r.new.filename.clone());
            results.push(json!({
                "ruleId": f.rule,
                "level": level(f.severity),
                "message": { "text": format!("{}: {} ({})", title(r), f.message, f.path) },
                "locations": [{
                    "physicalLocation": { "artifactLocation": { "uri": uri } },
                    "logicalLocations": [{ "name": r.new.dist_name, "kind": "package" }]
                }],
                "partialFingerprints": {
                    "wheeldrift/v1": format!("{}|{}|{}|{}", r.new.dist_name, r.new.version, f.rule, crate::config::finding_file(f))
                },
                "properties": {
                    "severity": sev(f.severity),
                    "package": r.new.dist_name,
                    "oldVersion": r.old.as_ref().map(|o| o.version.clone()),
                    "newVersion": r.new.version,
                    "pathInWheel": f.path,
                }
            }));
        }
    }
    let rules: Vec<_> = rules
        .iter()
        .map(|(id, s)| json!({
            "id": id,
            "shortDescription": { "text": id },
            "helpUri": "https://github.com/MohdTalib0/wheeldrift#what-it-detects",
            "defaultConfiguration": { "level": level(*s) },
            "properties": { "security-severity": security_severity(*s), "tags": ["security", "supply-chain"] }
        }))
        .collect();
    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "wheeldrift",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/MohdTalib0/wheeldrift",
                "rules": rules
            }},
            "results": results
        }]
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

fn gh_escape_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn gh_escape_prop(s: &str) -> String {
    gh_escape_data(s).replace(':', "%3A").replace(',', "%2C")
}

/// GitHub Actions workflow commands (annotations). GitHub shows at most 10 per step, so
/// findings are ordered by severity and only medium and above are annotated.
pub fn github(run: &Run) -> String {
    let mut s = String::new();
    let mut all: Vec<(&Report, &Finding)> = run
        .reports
        .iter()
        .flat_map(|r| r.findings.iter().map(move |f| (r, f)))
        .collect();
    all.sort_by_key(|x| std::cmp::Reverse(x.1.severity));
    for (r, f) in all.iter().filter(|(_, f)| f.severity >= Severity::Medium) {
        let cmd = if f.severity >= Severity::High {
            "error"
        } else {
            "warning"
        };
        let file = run
            .anchor
            .as_deref()
            .map(|a| format!("file={},", gh_escape_prop(a)))
            .unwrap_or_default();
        let title = gh_escape_prop(&format!("wheeldrift {}: {}", sev(f.severity), f.rule));
        let msg = gh_escape_data(&format!("{}: {} ({})", title_plain(r), f.message, f.path));
        let _ = writeln!(s, "::{cmd} {file}title={title}::{msg}");
    }
    for (p, why) in &run.not_checked {
        let _ = writeln!(
            s,
            "::warning title=wheeldrift%3A not checked::{}",
            gh_escape_data(&format!("{p}: {why}"))
        );
    }
    s
}

fn title_plain(r: &Report) -> String {
    title(r).replace('→', "->")
}

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// Markdown for a job summary or PR comment.
pub fn markdown(run: &Run) -> String {
    let mut s = String::new();
    let count = |min: Severity| {
        run.reports
            .iter()
            .flat_map(|r| &r.findings)
            .filter(|f| f.severity >= min)
            .count()
    };
    let (high, medium) = (
        count(Severity::High),
        count(Severity::Medium) - count(Severity::High),
    );
    let accepted: usize = run.reports.iter().map(|r| r.accepted.len()).sum();
    let _ = writeln!(
        s,
        "<!-- wheeldrift-report -->\n### wheeldrift: capability drift in {} package update(s)\n",
        run.reports.len()
    );
    if high == 0 && medium == 0 && run.not_checked.is_empty() {
        let _ = writeln!(s, "No new capabilities at medium or above.");
    } else {
        let _ = writeln!(
            s,
            "**{high}** high or critical, **{medium}** medium{}.\n",
            if accepted > 0 {
                format!(", {accepted} accepted by `wheeldrift.toml`")
            } else {
                String::new()
            }
        );
        let _ = writeln!(
            s,
            "| Severity | Package | Rule | Where | Detail |\n|---|---|---|---|---|"
        );
        let mut rows: Vec<(&Report, &Finding)> = run
            .reports
            .iter()
            .flat_map(|r| r.findings.iter().map(move |f| (r, f)))
            .filter(|(_, f)| f.severity >= Severity::Medium)
            .collect();
        rows.sort_by_key(|x| std::cmp::Reverse(x.1.severity));
        for (r, f) in rows {
            let _ = writeln!(
                s,
                "| {} | {} | `{}` | `{}` | {} |",
                sev(f.severity),
                md_cell(&title(r)),
                f.rule,
                md_cell(&f.path),
                md_cell(&f.message)
            );
        }
    }
    let lows: Vec<(&Report, &Finding)> = run
        .reports
        .iter()
        .flat_map(|r| r.findings.iter().map(move |f| (r, f)))
        .filter(|(_, f)| f.severity == Severity::Low)
        .collect();
    if !lows.is_empty() {
        let _ = writeln!(
            s,
            "\n<details><summary>{} low-severity note(s)</summary>\n",
            lows.len()
        );
        for (r, f) in lows {
            let _ = writeln!(
                s,
                "- {} `{}` `{}`: {}",
                md_cell(&title(r)),
                f.rule,
                md_cell(&f.path),
                md_cell(&f.message)
            );
        }
        let _ = writeln!(s, "\n</details>");
    }
    if !run.not_checked.is_empty()
        || !run.new_packages.is_empty()
        || !run.skipped_sources.is_empty()
        || !run.warnings.is_empty()
    {
        let _ = writeln!(s);
        tail(run, &mut s, "- ");
    }
    let _ = writeln!(s, "\n<sub>wheeldrift {} reports changes in what packages can do; it does not prove a package is safe. To accept a reviewed change, add it to `wheeldrift.toml` (`--accept \"reason\"`).</sub>", env!("CARGO_PKG_VERSION"));
    s
}
