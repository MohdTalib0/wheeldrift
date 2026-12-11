use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use wheeldrift::config::Config;
use wheeldrift::diff::{diff, Report, Severity};
use wheeldrift::index::{default_cache_dir, Index, IndexFile, WheelPrefs};
use wheeldrift::lock::{self, LockKind};
use wheeldrift::output::{self, Run};
use wheeldrift::provenance;
use wheeldrift::srcmatch;
use wheeldrift::wheel::read_wheel;

/// Report what a new Python package release can do that the previous one could not.
///
/// Exit codes: 0 = nothing at or above --fail-on, 1 = drift found, 2 = error.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Compare two local wheel files of the same package.
    Diff {
        /// Last known-good wheel.
        old: PathBuf,
        /// Candidate wheel.
        new: PathBuf,
        #[command(flatten)]
        opts: Opts,
    },
    /// Report every capability in a single local wheel (no baseline).
    Inspect {
        wheel: PathBuf,
        #[command(flatten)]
        opts: Opts,
    },
    /// Download two releases of a package from the index and compare them.
    ///
    /// `check requests 2.34.2` compares with the previous final release;
    /// `check requests 2.34.1 2.34.2` compares the two given versions.
    Check {
        package: String,
        /// One version (compare with the release before it) or two (OLD NEW).
        #[arg(num_args = 1..=2, required = true)]
        versions: Vec<String>,
        #[command(flatten)]
        opts: Opts,
        #[command(flatten)]
        net: Net,
    },
    /// Compare every package upgraded in a lockfile between two git revisions.
    ///
    /// Supports uv.lock, pylock.toml, poetry.lock, pdm.lock and pinned requirements*.txt.
    LockDiff {
        /// Lockfile (default: the first of uv.lock, pylock.toml, poetry.lock, pdm.lock,
        /// requirements.txt in the current directory).
        lockfile: Option<PathBuf>,
        /// Git revision holding the known-good lockfile.
        #[arg(long, default_value = "HEAD")]
        base: String,
        /// Git revision with the candidate lockfile (default: the working tree).
        #[arg(long)]
        head: Option<String>,
        /// Also inspect packages new to the lockfile (no baseline; noisier).
        #[arg(long)]
        inspect_new: bool,
        /// Parallel downloads.
        #[arg(long, default_value_t = 4)]
        jobs: usize,
        #[command(flatten)]
        opts: Opts,
        #[command(flatten)]
        net: Net,
    },
}

#[derive(clap::Args)]
struct Opts {
    /// Output format for stdout.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Exit 1 if any finding is at or above this severity. `never` = audit only.
    #[arg(long, value_enum, default_value_t = FailOn::High)]
    fail_on: FailOn,
    /// Also compare PEP 740 Trusted Publisher provenance (network).
    #[arg(long)]
    provenance: bool,
    /// Also compare the Python files with the project's tagged source on GitHub or GitLab
    /// (network). The repository is taken from the previous release's metadata.
    #[arg(long)]
    source_match: bool,
    /// PyPI-compatible JSON/Integrity API base, used by --provenance.
    #[arg(long, default_value = "https://pypi.org")]
    pypi_url: String,
    /// Accepted-changes file. Used if it exists; --accept creates it.
    #[arg(long, default_value = "wheeldrift.toml")]
    config: PathBuf,
    /// Record every finding at or above --fail-on (medium if `never`) as accepted in the
    /// config file, with this reason, for the versions seen. Review the diff before committing.
    #[arg(long, value_name = "REASON")]
    accept: Option<String>,
    /// lock-diff only: `base` (default) applies only the entries of the accepted-changes file
    /// already present at --base, so a change cannot accept its own findings; `head` applies
    /// every entry and warns about findings accepted by entries added since --base.
    #[arg(long, value_enum, default_value_t = AcceptFrom::Base)]
    accept_from: AcceptFrom,
    /// Also write a SARIF 2.1.0 file (for GitHub code scanning).
    #[arg(long, value_name = "PATH")]
    sarif: Option<PathBuf>,
    /// Also append a Markdown summary to this file (e.g. "$GITHUB_STEP_SUMMARY").
    #[arg(long, value_name = "PATH")]
    summary: Option<PathBuf>,
    /// Treat packages that could not be checked as failures.
    #[arg(long)]
    strict: bool,
}

#[derive(clap::Args)]
struct Net {
    /// PEP 691 Simple API index to download from.
    #[arg(long, default_value = "https://pypi.org/simple")]
    index_url: String,
    /// Python version used to pick binary wheels.
    #[arg(long, default_value = "3.12")]
    python: String,
    /// Platform used to pick binary wheels: manylinux_x86_64, manylinux_aarch64,
    /// musllinux_x86_64, macosx_arm64, macosx_x86_64, win_amd64.
    #[arg(long, default_value = "manylinux_x86_64")]
    platform: String,
    /// Download cache (default: $WHEELDRIFT_CACHE or ~/.cache/wheeldrift).
    #[arg(long)]
    cache_dir: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
    /// GitHub Actions annotations.
    Github,
    Markdown,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    Never,
    Low,
    Medium,
    High,
    Critical,
}

impl FailOn {
    fn threshold(self) -> Option<Severity> {
        match self {
            FailOn::Never => None,
            FailOn::Low => Some(Severity::Low),
            FailOn::Medium => Some(Severity::Medium),
            FailOn::High => Some(Severity::High),
            FailOn::Critical => Some(Severity::Critical),
        }
    }
}

/// Compare two local wheels (or inspect one), optionally with provenance.
#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum AcceptFrom {
    Head,
    Base,
}

/// Optional network checks.
#[derive(Default)]
struct Checks {
    prov: Option<provenance::Client>,
    source: Option<srcmatch::Client>,
}

impl Checks {
    fn new(opts: &Opts) -> Checks {
        Checks {
            prov: opts
                .provenance
                .then(|| provenance::Client::new(&opts.pypi_url)),
            source: opts.source_match.then(srcmatch::Client::new),
        }
    }
}

fn analyse(old: Option<&Path>, new: &Path, checks: &Checks) -> Result<Report> {
    let new_w = read_wheel(new)?;
    let old_w = old.map(read_wheel).transpose()?;
    if let Some(o) = &old_w {
        if o.dist_name != new_w.dist_name {
            bail!("different packages: {} vs {}", o.dist_name, new_w.dist_name);
        }
    }
    let mut report = diff(old_w.as_ref(), &new_w);
    if let Some(client) = &checks.source {
        let (found, info) = srcmatch::check(client, old_w.as_ref(), &new_w);
        report.add_findings(found);
        report.source_match = Some(info);
    }
    if let (Some(client), Some(o), Some(op)) = (&checks.prov, &old_w, old) {
        let po = client.lookup(
            &o.dist_name,
            &o.version,
            &o.filename,
            &provenance::sha256_hex(op)?,
        );
        let pn = client.lookup(
            &new_w.dist_name,
            &new_w.version,
            &new_w.filename,
            &provenance::sha256_hex(new)?,
        );
        report.add_findings(provenance::compare(&po, &pn, &new_w.filename));
        report.provenance = Some((po, pn));
    }
    Ok(report)
}

struct Fetcher {
    index: Index,
    prefs: WheelPrefs,
}

impl Fetcher {
    fn new(net: &Net) -> Result<Fetcher> {
        Ok(Fetcher {
            index: Index::new(
                &net.index_url,
                net.cache_dir.clone().unwrap_or_else(default_cache_dir),
            ),
            prefs: WheelPrefs::new(&net.python, &net.platform)?,
        })
    }

    /// Download the wheels for `old` (or the previous release) and `new` of a package.
    fn fetch(
        &self,
        package: &str,
        old: Option<&str>,
        new: &str,
        need_old: bool,
    ) -> Result<(Option<PathBuf>, PathBuf)> {
        let files = self.index.files(package)?;
        let pick = |version: &str, pure: Option<bool>| -> Result<IndexFile> {
            let candidates = Index::wheels_for(&files, version);
            if candidates.is_empty() {
                bail!("{package} {version}: no wheels on the index (sdist-only releases are not analysed)");
            }
            self.prefs.pick(&candidates, pure).cloned().ok_or_else(|| {
                anyhow!(
                    "{package} {version}: no wheel for {} on {}",
                    self.prefs.python_tag,
                    self.prefs.platform.join("_")
                )
            })
        };
        let new_f = pick(new, None)?;
        let old_version = match old {
            Some(v) => Some(v.to_string()),
            None if need_old => Some(Index::previous_release(&files, new).ok_or_else(|| {
                anyhow!("{package} {new}: no earlier release with wheels to compare against")
            })?),
            None => None,
        };
        let old_path = match old_version {
            Some(v) => {
                let f = pick(&v, Some(new_f.filename.ends_with("-none-any.whl")))?;
                Some(self.index.download(&f)?)
            }
            None => None,
        };
        Ok((old_path, self.index.download(&new_f)?))
    }
}

fn find_lockfile() -> Result<PathBuf> {
    for name in [
        "uv.lock",
        "pylock.toml",
        "poetry.lock",
        "pdm.lock",
        "requirements.txt",
    ] {
        let p = PathBuf::from(name);
        if p.exists() {
            return Ok(p);
        }
    }
    bail!("no lockfile found in the current directory; pass one explicitly")
}

fn lock_diff(
    lockfile: Option<PathBuf>,
    base: &str,
    head: Option<&str>,
    inspect_new: bool,
    jobs: usize,
    net: &Net,
    checks: &Checks,
) -> Result<Run> {
    let path = match lockfile {
        Some(p) => p,
        None => find_lockfile()?,
    };
    let kind = LockKind::detect(&path)?;
    let old_text = lock::read_at_rev(&path, base)?;
    let new_text = match head {
        Some(rev) => lock::read_at_rev(&path, rev)?,
        None => {
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?
        }
    };
    let (old_l, new_l) = (lock::parse(kind, &old_text)?, lock::parse(kind, &new_text)?);
    let changes = lock::changes(&old_l, &new_l);
    let fetcher = Fetcher::new(net)?;

    let mut run = Run {
        anchor: Some(path.to_string_lossy().into_owned()),
        ..Run::default()
    };
    run.skipped_sources = new_l
        .skipped
        .iter()
        .filter(|n| !old_l.skipped.contains(*n))
        .cloned()
        .collect();
    let mut todo = Vec::new();
    for c in changes {
        if c.old.is_none() && !inspect_new {
            run.new_packages.push(format!("{} {}", c.package, c.new));
        } else {
            todo.push(c);
        }
    }

    let results = Mutex::new(Vec::new());
    let next = Mutex::new(0usize);
    std::thread::scope(|s| {
        for _ in 0..jobs.clamp(1, 16) {
            s.spawn(|| loop {
                let i = {
                    let mut n = next.lock().unwrap();
                    *n += 1;
                    *n - 1
                };
                let Some(c) = todo.get(i) else { break };
                let label = match &c.old {
                    Some(o) => format!("{} {} -> {}", c.package, o, c.new),
                    None => format!("{} {}", c.package, c.new),
                };
                let r = fetcher
                    .fetch(&c.package, c.old.as_deref(), &c.new, false)
                    .and_then(|(o, n)| analyse(o.as_deref(), &n, checks));
                results.lock().unwrap().push((i, label, r));
            });
        }
    });
    let mut results = results.into_inner().unwrap();
    results.sort_by_key(|(i, _, _)| *i);
    for (_, label, r) in results {
        match r {
            Ok(rep) => run.reports.push(rep),
            Err(e) => run.not_checked.push((label, format!("{e:#}"))),
        }
    }
    Ok(run)
}

fn emit(run: &Run, opts: &Opts, single: bool) -> Result<()> {
    let out = match opts.format {
        Format::Text => output::text(run),
        Format::Json => output::json(run, single),
        Format::Sarif => output::sarif(run),
        Format::Github => output::github(run),
        Format::Markdown => output::markdown(run),
    };
    print!("{out}");
    if !out.ends_with('\n') {
        println!();
    }
    if let Some(p) = &opts.sarif {
        std::fs::write(p, output::sarif(run)).with_context(|| format!("write {}", p.display()))?;
    }
    if let Some(p) = &opts.summary {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .with_context(|| format!("open {}", p.display()))?;
        f.write_all(output::markdown(run).as_bytes())?;
    }
    Ok(())
}

fn run(cli: Cli) -> Result<bool> {
    // The revision the change is compared with (lock-diff only).
    let mut base_rev: Option<String> = None;
    let (mut run, opts, single) = match cli.cmd {
        Cmd::Diff { old, new, opts } => {
            let checks = Checks::new(&opts);
            let r = analyse(Some(&old), &new, &checks)?;
            (
                Run {
                    reports: vec![r],
                    ..Run::default()
                },
                opts,
                true,
            )
        }
        Cmd::Inspect { wheel, opts } => {
            let r = analyse(None, &wheel, &Checks::new(&opts))?;
            (
                Run {
                    reports: vec![r],
                    ..Run::default()
                },
                opts,
                true,
            )
        }
        Cmd::Check {
            package,
            versions,
            opts,
            net,
        } => {
            let checks = Checks::new(&opts);
            let (old, new) = match versions.as_slice() {
                [n] => (None, n.as_str()),
                [o, n] => (Some(o.as_str()), n.as_str()),
                _ => unreachable!(),
            };
            let (op, np) = Fetcher::new(&net)?.fetch(&package, old, new, true)?;
            let r = analyse(op.as_deref(), &np, &checks)?;
            (
                Run {
                    reports: vec![r],
                    ..Run::default()
                },
                opts,
                true,
            )
        }
        Cmd::LockDiff {
            lockfile,
            base,
            head,
            inspect_new,
            jobs,
            opts,
            net,
        } => {
            let checks = Checks::new(&opts);
            base_rev = Some(base.clone());
            let run = lock_diff(
                lockfile,
                &base,
                head.as_deref(),
                inspect_new,
                jobs,
                &net,
                &checks,
            )?;
            (run, opts, false)
        }
    };

    let config = if opts.config.exists() {
        Config::load(&opts.config)?
    } else {
        Config::default()
    };
    let today = wheeldrift::config::today();
    // Entries added by the change under review are the change accepting its own findings.
    let (config, added) = match &base_rev {
        Some(rev) => {
            let text = lock::read_at_rev(&opts.config, rev).unwrap_or_default();
            let base_cfg = if text.trim().is_empty() {
                Config::default()
            } else {
                Config::parse(&text, &opts.config)?
            };
            config.split_by(&base_cfg)
        }
        None => (config, Config::default()),
    };
    for r in &mut run.reports {
        let w = config.apply(r, &today);
        run.warnings.extend(w);
    }
    if !added.accept.is_empty() {
        if opts.accept_from == AcceptFrom::Base {
            run.warnings.push(format!(
                "{} accept entr{} in {} added since {} not applied: merge {} in a separate reviewed change, or pass --accept-from head",
                added.accept.len(),
                if added.accept.len() == 1 { "y" } else { "ies" },
                opts.config.display(),
                base_rev.as_deref().unwrap_or(""),
                if added.accept.len() == 1 { "it" } else { "them" }
            ));
        } else {
            let mut n = 0;
            for r in &mut run.reports {
                let before = r.accepted.len();
                let w = added.apply(r, &today);
                run.warnings.extend(w);
                n += r.accepted.len() - before;
            }
            if n > 0 {
                run.warnings.push(format!(
                    "{n} finding(s) accepted by entries added to {} in this change: review them (--accept-from head)",
                    opts.config.display()
                ));
            }
        }
    }
    if let Some(reason) = &opts.accept {
        if reason.trim().is_empty() {
            bail!("--accept needs a non-empty reason");
        }
        let min = opts.fail_on.threshold().unwrap_or(Severity::Medium);
        let entries = Config::entries_for(&run.reports, min, reason);
        if !entries.is_empty() {
            Config::append(&opts.config, &entries)?;
            eprintln!(
                "wheeldrift: wrote {} accept entr{} to {}",
                entries.len(),
                if entries.len() == 1 { "y" } else { "ies" },
                opts.config.display()
            );
            let config = Config::load(&opts.config)?;
            for r in &mut run.reports {
                config.apply(r, &today);
            }
        }
    }
    run.warnings.sort();
    run.warnings.dedup();
    emit(&run, &opts, single)?;

    let failed = opts.fail_on.threshold().is_some_and(|t| {
        run.reports
            .iter()
            .flat_map(|r| &r.findings)
            .any(|f| f.severity >= t)
    });
    Ok(failed || (opts.strict && !run.not_checked.is_empty()))
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(false) => ExitCode::from(0),
        Ok(true) => ExitCode::from(1),
        Err(e) => {
            eprintln!("wheeldrift: error: {e:#}");
            ExitCode::from(2)
        }
    }
}
