use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use wheeldrift::diff::{diff, Report, Severity};
use wheeldrift::wheel::read_wheel;

/// Report what a new Python wheel can do that the previous one could not.
///
/// Exit codes: 0 = no findings at or above --fail-on, 1 = drift found, 2 = error.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Compare a new wheel against the last known-good wheel of the same package.
    Diff {
        /// Last known-good wheel.
        old: PathBuf,
        /// Candidate wheel.
        new: PathBuf,
        #[command(flatten)]
        opts: Opts,
    },
    /// Report every capability in a single wheel (no baseline; for first releases and new packages).
    Inspect {
        wheel: PathBuf,
        #[command(flatten)]
        opts: Opts,
    },
}

#[derive(clap::Args)]
struct Opts {
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Exit 1 if any finding is at or above this severity. Use `never` for audit-only mode.
    #[arg(long, value_enum, default_value_t = FailOn::High)]
    fail_on: FailOn,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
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

fn print_text(r: &Report) {
    match &r.old {
        Some(o) => println!("wheeldrift {} -> {}", o.filename, r.new.filename),
        None => println!("wheeldrift inspect {}", r.new.filename),
    }
    if r.findings.is_empty() {
        println!("  no findings");
        return;
    }
    for f in &r.findings {
        let sev = format!("{:?}", f.severity).to_uppercase();
        println!("  [{sev:<8}] {:<40} {}", f.rule, f.path);
        println!("             {}", f.message);
    }
    println!("  {} finding(s)", r.findings.len());
}

fn run(cli: Cli) -> anyhow::Result<bool> {
    let (report, opts) = match cli.cmd {
        Cmd::Diff { old, new, opts } => {
            let old_w = read_wheel(&old)?;
            let new_w = read_wheel(&new)?;
            if old_w.dist_name != new_w.dist_name {
                anyhow::bail!(
                    "different packages: {} vs {}",
                    old_w.dist_name,
                    new_w.dist_name
                );
            }
            (diff(Some(&old_w), &new_w), opts)
        }
        Cmd::Inspect { wheel, opts } => (diff(None, &read_wheel(&wheel)?), opts),
    };
    match opts.format {
        Format::Text => print_text(&report),
        Format::Json => println!("{}", serde_json::to_string_pretty(&report)?),
    }
    let failed = opts
        .fail_on
        .threshold()
        .is_some_and(|t| report.findings.iter().any(|f| f.severity >= t));
    Ok(failed)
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
