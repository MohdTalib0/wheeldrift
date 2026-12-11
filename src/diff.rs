//! Compare two wheels and report capability drift as findings.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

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
    /// Result of comparing the wheel with its tagged source (`--source-match`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_match: Option<crate::srcmatch::SourceMatch>,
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

pub const RULESET_VERSION: &str = "2026.12.9";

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
pub(crate) fn strip_version(path: &str, version: &str) -> String {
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

/// The module a reported call belongs to: `subprocess` for `subprocess.run`.
fn call_module(evidence: &str) -> &str {
    evidence.split('.').next().unwrap_or(evidence)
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

/// Capabilities of every Python file in a wheel, following import-time calls between the
/// package's own modules (`from ._b import boot; boot()` makes `boot` import-time code in
/// `_b`).
fn wheel_caps(w: &Wheel) -> (HashMap<String, FileCaps>, HashSet<String>) {
    struct Src<'w> {
        entry: &'w Entry,
        text: String,
        module: Option<(String, bool)>,
    }
    let files: Vec<Src> = w
        .entries
        .values()
        .filter(|e| is_python_source(e))
        .map(|e| {
            let module = (e.scheme == InstallScheme::SitePackages)
                .then(|| module_name(&e.install_path))
                .flatten();
            Src {
                entry: e,
                text: String::from_utf8_lossy(&e.head).into_owned(),
                module,
            }
        })
        .collect();
    let own_roots: HashSet<String> = files
        .iter()
        .filter_map(|f| f.module.as_ref())
        .map(|(m, _)| m.split('.').next().unwrap_or(m).to_string())
        .collect();
    let by_module: HashMap<&str, usize> = files
        .iter()
        .enumerate()
        .filter_map(|(i, f)| f.module.as_ref().map(|(m, _)| (m.as_str(), i)))
        .collect();
    let mut seeds: Vec<HashSet<String>> = vec![HashSet::new(); files.len()];
    let run = |f: &Src, seeds: &HashSet<String>, subst: &HashMap<String, String>| match &f.module {
        Some((m, is_pkg)) => pycap::extract_module(
            &f.text,
            &pycap::ModuleCtx {
                module: m,
                is_pkg: *is_pkg,
                own_roots: &own_roots,
                seeds,
                subst,
            },
        ),
        None => pycap::ModuleInfo {
            caps: pycap::extract(&f.text),
            calls: Default::default(),
            defs: Default::default(),
            reexports: Default::default(),
            lib_aliases: Default::default(),
            own_stars: Default::default(),
        },
    };
    let no_subst = HashMap::new();
    let no_seeds = HashSet::new();
    let mut infos: Vec<pycap::ModuleInfo> =
        files.iter().map(|f| run(f, &no_seeds, &no_subst)).collect();
    // Names a module imports from a library, as seen from the rest of the package.
    let mut subst: HashMap<String, String> = HashMap::new();
    for (f, info) in files.iter().zip(&infos) {
        if let Some((m, _)) = &f.module {
            for (bound, lib) in &info.lib_aliases {
                subst.insert(format!("{m}.{bound}"), lib.clone());
            }
        }
    }
    // Re-analyse the modules that import such a name.
    for i in 0..files.len() {
        let uses = infos[i].reexports.values().any(|v| {
            subst.contains_key(v)
                || by_module.contains_key(v.as_str())
                    && !infos[by_module[v.as_str()]].lib_aliases.is_empty()
        });
        if uses {
            infos[i] = run(&files[i], &no_seeds, &subst);
        }
    }
    // Test-named modules that normal code imports are not test-only.
    let mut imported: HashSet<usize> = HashSet::new();
    loop {
        let before = imported.len();
        for (i, (info, f)) in infos.iter().zip(&files).enumerate() {
            if is_test_file(&f.entry.install_path) && !imported.contains(&i) {
                continue;
            }
            for v in info.reexports.values().chain(info.own_stars.iter()) {
                let mut name = v.as_str();
                loop {
                    if let Some(&j) = by_module.get(name) {
                        if is_test_file(&files[j].entry.install_path) {
                            imported.insert(j);
                        }
                        break;
                    }
                    match name.rsplit_once('.') {
                        Some((head, _)) => name = head,
                        None => break,
                    }
                }
            }
        }
        if imported.len() == before {
            break;
        }
    }
    // `pkg.mod.name` -> (file index, name), following re-exports.
    let target = |infos: &[pycap::ModuleInfo], dotted: &str| -> Option<(usize, String)> {
        let mut dotted = dotted.to_string();
        for _ in 0..6 {
            let (i, name) = dotted.match_indices('.').rev().find_map(|(at, _)| {
                let i = *by_module.get(&dotted[..at])?;
                let name = dotted[at + 1..].split('.').next()?.to_string();
                Some((i, name))
            })?;
            if infos[i].defs.contains(&name) {
                return Some((i, name));
            }
            dotted = infos[i].reexports.get(&name)?.clone();
        }
        None
    };
    for _ in 0..8 {
        let mut changed = Vec::new();
        // Test modules are not imported by normal use, so their calls do not count.
        for (i, (info, f)) in infos.iter().zip(&files).enumerate() {
            if is_test_file(&f.entry.install_path) && !imported.contains(&i) {
                continue;
            }
            for c in &info.calls {
                if let Some((i, name)) = target(&infos, c) {
                    if seeds[i].insert(name) {
                        changed.push(i);
                    }
                }
            }
        }
        if changed.is_empty() {
            break;
        }
        changed.sort_unstable();
        changed.dedup();
        for i in changed {
            infos[i] = run(&files[i], &seeds[i], &subst);
        }
    }
    let imported_tests = imported
        .iter()
        .map(|&i| files[i].entry.archive_path.clone())
        .collect();
    let caps = files
        .iter()
        .zip(infos)
        .map(|(f, i)| (f.entry.archive_path.clone(), i.caps))
        .collect();
    (caps, imported_tests)
}

/// `pkg/sub.py` -> (`pkg.sub`, false); `pkg/__init__.py` -> (`pkg`, true).
fn module_name(install_path: &str) -> Option<(String, bool)> {
    let stem = install_path
        .strip_suffix(".py")
        .or_else(|| install_path.strip_suffix(".pyw"))?;
    let (stem, is_pkg) = match stem.strip_suffix("/__init__") {
        Some(p) => (p, true),
        None => (stem, false),
    };
    let ok = stem
        .split('/')
        .all(|p| !p.is_empty() && p.chars().all(|c| c.is_alphanumeric() || c == '_'));
    ok.then(|| (stem.replace('/', "."), is_pkg))
}

/// Capabilities that matter when they newly appear in import-time code.
fn import_time_severity(cap: Cap) -> Severity {
    match cap {
        Cap::DecodeExec => Severity::Critical,
        Cap::EncodedCode | Cap::ObfuscatedCall => Severity::High,
        Cap::Network
        | Cap::Process
        | Cap::DynamicExec
        | Cap::Deserialize
        | Cap::NativeFfi
        | Cap::IpUrl => Severity::High,
        // A path string alone is common in tooling; with network use it becomes critical below.
        Cap::CredentialPath => Severity::Medium,
        // Import-time code the analysis cannot explain. A capability function kept as a value
        // and a computed attribute that is then called are rare in normal releases (0 and 1 of
        // 2,621 upgrades); computed imports and dispatch tables are common, so they stay medium.
        Cap::CapabilityRef | Cap::ComputedAttrCall | Cap::RunDropped => Severity::High,
        Cap::ComputedCall | Cap::ComputedImport => Severity::Medium,
        Cap::Env | Cap::Decode => Severity::Low,
    }
}

/// Diff code capabilities file by file. A capability is reported when a file gains it.
/// Severity depends on scope (import time vs inside a function) and on whether the
/// package already had that capability elsewhere.
fn code_findings(old: Option<&Wheel>, new: &Wheel, out: &mut Vec<Finding>) {
    let mut old_files: BTreeMap<String, (&Entry, FileCaps)> = BTreeMap::new();
    // What the previous release already called at import time, by capability and the module
    // the call belongs to (`subprocess`, `os`, `ctypes`, ...).
    let mut pkg_import_time: BTreeSet<(Cap, String)> = BTreeSet::new();
    let mut pkg_any: BTreeSet<Cap> = BTreeSet::new();
    let (mut new_caps, imported_tests) = wheel_caps(new);
    // A test-named module that normal code imports is treated as normal code.
    let is_test =
        |e: &Entry| is_test_file(&e.install_path) && !imported_tests.contains(&e.archive_path);
    if let Some(o) = old {
        let (mut old_caps, _) = wheel_caps(o);
        for e in o.entries.values().filter(|e| is_python_source(e)) {
            let fc = old_caps.remove(&e.archive_path).unwrap_or_default();
            for h in &fc.hits {
                pkg_any.insert(h.cap);
                if h.scope == Scope::ImportTime {
                    pkg_import_time.insert((h.cap, call_module(&h.evidence).to_string()));
                }
            }
            old_files.insert(stable_key(e, &o.version), (e, fc));
        }
    }

    for e in new.entries.values().filter(|e| is_python_source(e)) {
        let prev = old_files.get(&stable_key(e, &new.version));
        let fc = new_caps.remove(&e.archive_path).unwrap_or_default();
        let before = prev.map(|(_, c)| c.set()).unwrap_or_default();
        // An unchanged file is skipped unless what it does at import changed: another module
        // may now call one of its functions when the package is imported.
        if let Some((oe, _)) = prev {
            if oe.sha256 == e.sha256 && fc.set() == before {
                continue;
            }
        }
        // Code we could not fully analyse hides whatever it contains.
        if !is_test(e) {
            let truncated = e.size as usize > e.head.len();
            let was_clean =
                prev.is_some_and(|(oe, oc)| !oc.partial && oe.size as usize <= oe.head.len());
            // Reported for a new file, or when a file that analysed cleanly no longer does.
            if (fc.partial || truncated) && (prev.is_none() || was_clean) {
                let what = if truncated {
                    "is too large to analyse fully"
                } else {
                    "does not parse as Python"
                };
                let (sev, why) = if was_clean {
                    (Severity::Medium, "; the previous version analysed cleanly")
                } else {
                    (Severity::Low, "")
                };
                push(
                    out,
                    sev,
                    "code.unanalysable",
                    &e.archive_path,
                    format!("Python file {what}{why}; capabilities in it may be missed"),
                );
            }
        }
        let mut gained_import_time = BTreeSet::new();
        for h in &fc.hits {
            // Moving from import-time code into a function is not a gain.
            if before.contains(&(h.cap, h.scope))
                || (h.scope == Scope::Deferred && before.contains(&(h.cap, Scope::ImportTime)))
            {
                continue;
            }
            let loc = format!("{}:{}", e.archive_path, h.line);
            let cap = h.cap.as_str();
            match h.scope {
                Scope::ImportTime => {
                    gained_import_time.insert(h.cap);
                    let mut sev = import_time_severity(h.cap);
                    let mut note = "";
                    if !matches!(
                        h.cap,
                        Cap::DecodeExec
                            | Cap::RunDropped
                            | Cap::ObfuscatedCall
                            | Cap::CapabilityRef
                            | Cap::ComputedAttrCall
                    ) && sev == Severity::High
                        // Only through the same module: a package that runs `subprocess.run`
                        // at import does not explain a new `os.system`.
                        && pkg_import_time
                            .contains(&(h.cap, call_module(&h.evidence).to_string()))
                    {
                        sev = Severity::Low;
                        note = " (package already does this at import time elsewhere, through the same module)";
                    }
                    if h.cap != Cap::DecodeExec && is_test(e) {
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
                        Cap::RunDropped => (
                            Some(Severity::High),
                            "makes a file executable and starts a process",
                        ),
                        Cap::EncodedCode => (
                            Some(Severity::Medium),
                            "Python code hidden in an encoded string",
                        ),
                        Cap::ObfuscatedCall => (
                            Some(Severity::Medium),
                            "call target name assembled at runtime",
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
                    let sev = if is_test(e) && h.cap != Cap::DecodeExec {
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
            let (sev, note) = if is_test(e) {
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

    let old_archive_kinds: BTreeSet<&str> = old
        .map(|w| w.archive_issues.iter().map(|i| i.kind).collect())
        .unwrap_or_default();
    for issue in &new.archive_issues {
        // Some build tools always produce an odd layout; only a change is drift.
        if old_archive_kinds.contains(issue.kind) {
            continue;
        }
        let sev = match issue.kind {
            "inconsistent" => Severity::Critical,
            "duplicate-name" => Severity::High,
            _ => Severity::Medium,
        };
        push(
            &mut findings,
            sev,
            &format!("archive.{}", issue.kind),
            &issue.path,
            issue.problem.clone(),
        );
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
        source_match: None,
        accepted: Vec::new(),
    }
}
