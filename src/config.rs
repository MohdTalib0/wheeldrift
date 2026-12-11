//! `wheeldrift.toml`: a committed list of accepted capability changes.
//!
//! ```toml
//! [[accept]]
//! package = "torch"
//! rule = "code.import-time.process"     # exact id, a prefix like "code.*", or "*"
//! path = "torch/_vendor/quack/"          # optional: file, or directory prefix ending in "/"
//! version = "2.15.0"                     # optional: only this new version
//! reason = "nvidia-smi probe in the compile pool, reviewed by @alice"
//! expires = "2027-03-01"                 # optional: stops applying after this date
//! ```
//!
//! An entry without `version` keeps accepting that rule/path in future releases, so prefer
//! pinning versions for code findings. Expired entries are ignored and reported.

use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::diff::{Accepted, Finding, Report, Severity};

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accept: Vec<Accept>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Accept {
    pub package: String,
    pub rule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
}

/// Path inside the wheel without the `:line` suffix code findings carry.
pub fn finding_file(f: &Finding) -> &str {
    match f.path.rsplit_once(':') {
        Some((p, line)) if line.chars().all(|c| c.is_ascii_digit()) && !line.is_empty() => p,
        _ => &f.path,
    }
}

impl Accept {
    fn matches(&self, package: &str, version: &str, f: &Finding) -> bool {
        let norm = crate::wheel::normalize_name;
        if self.package != "*" && norm(&self.package) != norm(package) {
            return false;
        }
        let rule_ok = self.rule == "*"
            || self.rule == f.rule
            || self
                .rule
                .strip_suffix('*')
                .is_some_and(|p| f.rule.starts_with(p));
        if !rule_ok {
            return false;
        }
        if let Some(v) = &self.version {
            if crate::version::Version::parse(v) != crate::version::Version::parse(version) {
                return false;
            }
        }
        match &self.path {
            None => true,
            Some(p) if p.ends_with('/') => finding_file(f).starts_with(p.as_str()),
            Some(p) => finding_file(f) == p,
        }
    }

    fn expired(&self, today: &str) -> bool {
        self.expires.as_deref().is_some_and(|d| d < today)
    }
}

/// Today's date as YYYY-MM-DD (UTC), without a date library.
pub fn today() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // Howard Hinnant's days-to-civil algorithm.
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn valid_date(d: &str) -> bool {
    let b = d.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && d.chars()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Config::parse(&text, path)
    }

    /// Split into the entries that are also in `base` and those that are not.
    pub fn split_by(self, base: &Config) -> (Config, Config) {
        let (old, new) = self
            .accept
            .into_iter()
            .partition(|a| base.accept.contains(a));
        (Config { accept: old }, Config { accept: new })
    }

    pub fn parse(text: &str, path: &Path) -> Result<Config> {
        let c: Config =
            toml::from_str(text).with_context(|| format!("parse {}", path.display()))?;
        for a in &c.accept {
            if a.reason.trim().is_empty() {
                bail!(
                    "{}: accept entry for {} / {} has an empty reason",
                    path.display(),
                    a.package,
                    a.rule
                );
            }
            if let Some(d) = &a.expires {
                if !valid_date(d) {
                    bail!("{}: expires = {d:?} is not YYYY-MM-DD", path.display());
                }
            }
        }
        Ok(c)
    }

    /// Move accepted findings out of `report.findings`. Returns warnings (expired entries).
    pub fn apply(&self, report: &mut Report, today: &str) -> Vec<String> {
        let mut warnings = Vec::new();
        let (pkg, ver) = (report.new.dist_name.clone(), report.new.version.clone());
        let mut keep = Vec::new();
        for f in std::mem::take(&mut report.findings) {
            let hit = self.accept.iter().find(|a| a.matches(&pkg, &ver, &f));
            match hit {
                Some(a) if a.expired(today) => {
                    warnings.push(format!(
                        "accept entry for {} / {} expired on {}; not applied",
                        a.package,
                        a.rule,
                        a.expires.as_deref().unwrap_or("")
                    ));
                    keep.push(f);
                }
                Some(a) => report.accepted.push(Accepted {
                    finding: f,
                    reason: a.reason.clone(),
                }),
                None => keep.push(f),
            }
        }
        report.findings = keep;
        warnings.sort();
        warnings.dedup();
        warnings
    }

    /// Entries that would accept every finding at or above `min` in these reports.
    pub fn entries_for(reports: &[Report], min: Severity, reason: &str) -> Vec<Accept> {
        let mut out: Vec<Accept> = Vec::new();
        for r in reports {
            for f in r.findings.iter().filter(|f| f.severity >= min) {
                let a = Accept {
                    package: r.new.dist_name.clone(),
                    rule: f.rule.clone(),
                    path: Some(finding_file(f).to_string()),
                    version: Some(r.new.version.clone()),
                    reason: reason.to_string(),
                    expires: None,
                };
                if !out.iter().any(|b| {
                    b.package == a.package
                        && b.rule == a.rule
                        && b.path == a.path
                        && b.version == a.version
                }) {
                    out.push(a);
                }
            }
        }
        out
    }

    /// Append entries to the file (creating it), keeping existing content and comments.
    pub fn append(path: &Path, entries: &[Accept]) -> Result<()> {
        let mut text = std::fs::read_to_string(path).unwrap_or_default();
        for e in entries {
            let one = Config {
                accept: vec![e.clone()],
            };
            if !text.is_empty() && !text.ends_with("\n\n") {
                text.push_str(if text.ends_with('\n') { "\n" } else { "\n\n" });
            }
            text.push_str(&toml::to_string(&one)?);
        }
        std::fs::write(path, text).with_context(|| format!("write {}", path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_added_since_base_are_split_off() {
        let p = Path::new("wheeldrift.toml");
        let old = "[[accept]]\npackage = \"a\"\nrule = \"r\"\nreason = \"ok\"\n";
        let new = format!("{old}[[accept]]\npackage = \"b\"\nrule = \"r\"\nreason = \"mine\"\n");
        let base = Config::parse(old, p).unwrap();
        let (kept, added) = Config::parse(&new, p).unwrap().split_by(&base);
        assert_eq!(kept.accept.len(), 1);
        assert_eq!(kept.accept[0].package, "a");
        assert_eq!(added.accept.len(), 1);
        assert_eq!(added.accept[0].package, "b");
        // An edited entry (wider scope, new reason) counts as added.
        let edited = old.replace("\"ok\"", "\"wider\"");
        let (kept, added) = Config::parse(&edited, p).unwrap().split_by(&base);
        assert!(kept.accept.is_empty());
        assert_eq!(added.accept.len(), 1);
    }

    fn finding(rule: &str, path: &str) -> Finding {
        Finding {
            severity: Severity::High,
            rule: rule.into(),
            path: path.into(),
            message: String::new(),
        }
    }

    #[test]
    fn matching() {
        let a = Accept {
            package: "Torch".into(),
            rule: "code.*".into(),
            path: Some("torch/_vendor/".into()),
            version: Some("2.15.0".into()),
            reason: "ok".into(),
            expires: None,
        };
        assert!(a.matches(
            "torch",
            "2.15",
            &finding("code.import-time.process", "torch/_vendor/q.py:45")
        ));
        assert!(!a.matches(
            "torch",
            "2.16.0",
            &finding("code.import-time.process", "torch/_vendor/q.py:45")
        ));
        assert!(!a.matches(
            "torch",
            "2.15.0",
            &finding("native-code.new", "torch/_vendor/q.so")
        ));
        assert!(!a.matches("numpy", "2.15.0", &finding("code.x", "torch/_vendor/q.py")));
    }

    #[test]
    fn dates() {
        let t = today();
        assert!(valid_date(&t) && t.as_str() > "2026-01-01", "{t}");
        let a = Accept {
            package: "*".into(),
            rule: "*".into(),
            path: None,
            version: None,
            reason: "r".into(),
            expires: Some("2000-01-01".into()),
        };
        assert!(a.expired(&t));
    }

    #[test]
    fn roundtrip() {
        let c: Config =
            toml::from_str("[[accept]]\npackage = \"x\"\nrule = \"*\"\nreason = \"why\"\n")
                .unwrap();
        assert_eq!(c.accept.len(), 1);
        assert!(toml::from_str::<Config>(
            "[[accept]]\npackage = \"x\"\nrule = \"*\"\nreason = \"w\"\ntypo = 1\n"
        )
        .is_err());
    }
}
