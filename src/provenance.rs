//! PEP 740 provenance drift: did the new release lose the Trusted Publisher attestation the
//! previous release had, or was it published from a different repository or workflow?
//!
//! Uses PyPI's Integrity API: `GET /integrity/<project>/<version>/<filename>/provenance`
//! (404 = no provenance). Before trusting the answer, the local wheel's sha256 is checked
//! against the index's digest for that filename, so the attestation is about *this* file.
//! The Sigstore bundle itself is not re-verified: PyPI verifies it on upload, and the
//! useful signal is the publisher identity.

use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::diff::{Finding, Severity};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Publisher {
    pub kind: String,
    pub repository: String,
    pub workflow: String,
    pub environment: String,
}

impl Publisher {
    fn describe(&self) -> String {
        let env = if self.environment.is_empty() {
            String::new()
        } else {
            format!(", environment {}", self.environment)
        };
        format!(
            "{} {} via {}{}",
            self.kind, self.repository, self.workflow, env
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Provenance {
    Attested {
        publishers: Vec<Publisher>,
    },
    None,
    /// Could not be determined (file not on the index, hash differs, network error).
    Unknown {
        reason: String,
    },
}

pub struct Client {
    agent: ureq::Agent,
    base: String,
}

fn project_url_name(name: &str) -> String {
    crate::wheel::normalize_name(name).replace('_', "-")
}

pub fn sha256_hex(path: &std::path::Path) -> Result<String> {
    let mut f = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

impl Client {
    pub fn new(base: &str) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .user_agent(concat!("wheeldrift/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Client {
            agent,
            base: base.trim_end_matches('/').to_string(),
        }
    }

    fn get(&self, url: &str) -> Result<Option<String>> {
        match self.agent.get(url).call() {
            Ok(mut r) => Ok(Some(r.body_mut().read_to_string()?)),
            Err(ureq::Error::StatusCode(404)) => Ok(None),
            Err(e) => Err(anyhow!("{url}: {e}")),
        }
    }

    /// Look up provenance for a local wheel that should exist on the index.
    pub fn lookup(
        &self,
        name: &str,
        version: &str,
        filename: &str,
        local_sha256_hex: &str,
    ) -> Provenance {
        match self.lookup_inner(name, version, filename, local_sha256_hex) {
            Ok(p) => p,
            Err(e) => Provenance::Unknown {
                reason: format!("{e:#}"),
            },
        }
    }

    fn lookup_inner(
        &self,
        name: &str,
        version: &str,
        filename: &str,
        local: &str,
    ) -> Result<Provenance> {
        let project = project_url_name(name);
        let meta = self
            .get(&format!("{}/pypi/{project}/{version}/json", self.base))?
            .ok_or_else(|| anyhow!("{project} {version} not found on the index"))?;
        let meta: serde_json::Value = serde_json::from_str(&meta)?;
        let file = meta["urls"]
            .as_array()
            .and_then(|a| a.iter().find(|u| u["filename"] == filename))
            .ok_or_else(|| {
                anyhow!("{filename} is not a file of {project} {version} on the index")
            })?;
        let remote = file["digests"]["sha256"].as_str().unwrap_or("");
        if !remote.eq_ignore_ascii_case(local) {
            return Ok(Provenance::Unknown {
                reason: format!(
                    "local {filename} differs from the index copy (sha256 {local} vs {remote})"
                ),
            });
        }
        let url = format!(
            "{}/integrity/{project}/{version}/{filename}/provenance",
            self.base
        );
        match self.get(&url)? {
            None => Ok(Provenance::None),
            Some(body) => Ok(parse_provenance(&body)?),
        }
    }
}

pub fn parse_provenance(body: &str) -> Result<Provenance> {
    let v: serde_json::Value = serde_json::from_str(body)?;
    let s = |x: &serde_json::Value| x.as_str().unwrap_or("").to_string();
    let mut publishers: Vec<Publisher> = v["attestation_bundles"]
        .as_array()
        .map(|bundles| {
            bundles
                .iter()
                .map(|b| {
                    let p = &b["publisher"];
                    Publisher {
                        kind: s(&p["kind"]),
                        repository: s(&p["repository"]),
                        workflow: s(&p["workflow"]),
                        environment: s(&p["environment"]),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    publishers.sort();
    publishers.dedup();
    if publishers.is_empty() {
        return Ok(Provenance::None);
    }
    Ok(Provenance::Attested { publishers })
}

/// Compare the provenance of the previous (known-good) and new wheel.
pub fn compare(old: &Provenance, new: &Provenance, new_filename: &str) -> Vec<Finding> {
    let f = |severity, rule: &str, message: String| Finding {
        severity,
        rule: rule.into(),
        path: new_filename.into(),
        message,
    };
    match (old, new) {
        (Provenance::Attested { publishers: a }, Provenance::None) => vec![f(
            Severity::High,
            "provenance.lost",
            format!(
                "previous release was published with a Trusted Publisher attestation ({}); this one has none, \
                 so it may have been uploaded with a token outside CI",
                a.iter().map(Publisher::describe).collect::<Vec<_>>().join("; ")
            ),
        )],
        (Provenance::Attested { publishers: a }, Provenance::Attested { publishers: b }) => {
            let set = |v: &[Publisher], key: fn(&Publisher) -> String| {
                v.iter().map(key).collect::<std::collections::BTreeSet<_>>()
            };
            let repo = |p: &Publisher| format!("{}:{}", p.kind, p.repository);
            let wf = |p: &Publisher| format!("{}:{}:{}", p.kind, p.repository, p.workflow);
            let was = a.iter().map(Publisher::describe).collect::<Vec<_>>().join("; ");
            let now = b.iter().map(Publisher::describe).collect::<Vec<_>>().join("; ");
            let owner = |p: &Publisher| {
                format!("{}:{}", p.kind, p.repository.split('/').next().unwrap_or(""))
            };
            if set(a, owner) != set(b, owner) {
                vec![f(
                    Severity::High,
                    "provenance.repository-changed",
                    format!("published from a repository with a different owner: was {was}, now {now}"),
                )]
            } else if set(a, repo) != set(b, repo) {
                vec![f(
                    Severity::Medium,
                    "provenance.repository-moved",
                    format!("published from a different repository of the same owner: was {was}, now {now}"),
                )]
            } else if set(a, wf) != set(b, wf) {
                vec![f(
                    Severity::Medium,
                    "provenance.workflow-changed",
                    format!("same repository, different publishing workflow: was {was}, now {now}"),
                )]
            } else if a != b {
                vec![f(
                    Severity::Low,
                    "provenance.environment-changed",
                    format!("same repository and workflow, different deployment environment: was {was}, now {now}"),
                )]
            } else {
                vec![]
            }
        }
        (Provenance::None, Provenance::None) => vec![f(
            Severity::Low,
            "provenance.never-attested",
            "neither release has a Trusted Publisher attestation, so publisher drift cannot be checked".into(),
        )],
        (Provenance::None, Provenance::Attested { publishers: b }) => vec![f(
            Severity::Low,
            "provenance.gained",
            format!(
                "now published with a Trusted Publisher attestation ({})",
                b.iter().map(Publisher::describe).collect::<Vec<_>>().join("; ")
            ),
        )],
        (Provenance::Unknown { reason }, _) | (_, Provenance::Unknown { reason }) => vec![f(
            Severity::Medium,
            "provenance.unavailable",
            format!("provenance could not be checked: {reason}"),
        )],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn att(repo: &str, wf: &str, env: &str) -> Provenance {
        Provenance::Attested {
            publishers: vec![Publisher {
                kind: "GitHub".into(),
                repository: repo.into(),
                workflow: wf.into(),
                environment: env.into(),
            }],
        }
    }

    fn rules(v: Vec<Finding>) -> Vec<(Severity, String)> {
        v.into_iter().map(|f| (f.severity, f.rule)).collect()
    }

    #[test]
    fn parses_integrity_response() {
        let body = r#"{"version":1,"attestation_bundles":[{"publisher":{"kind":"GitHub","repository":"psf/requests","workflow":"publish.yml","environment":"publish","claims":null},"attestations":[]}]}"#;
        assert_eq!(
            parse_provenance(body).unwrap(),
            att("psf/requests", "publish.yml", "publish")
        );
    }

    #[test]
    fn lost_and_changed() {
        let a = att("org/pkg", "release.yml", "pypi");
        assert_eq!(rules(compare(&a, &a, "x.whl")), vec![]);
        assert_eq!(
            rules(compare(&a, &Provenance::None, "x.whl")),
            vec![(Severity::High, "provenance.lost".into())]
        );
        let fork = att("attacker/pkg", "release.yml", "pypi");
        assert_eq!(
            rules(compare(&a, &fork, "x.whl")),
            vec![(Severity::High, "provenance.repository-changed".into())]
        );
        let moved = att("org/pkg-release", "release.yml", "pypi");
        assert_eq!(
            rules(compare(&a, &moved, "x.whl")),
            vec![(Severity::Medium, "provenance.repository-moved".into())]
        );
        let wf = att("org/pkg", "deploy.yml", "pypi");
        assert_eq!(
            rules(compare(&a, &wf, "x.whl")),
            vec![(Severity::Medium, "provenance.workflow-changed".into())]
        );
        let env = att("org/pkg", "release.yml", "");
        assert_eq!(
            rules(compare(&a, &env, "x.whl")),
            vec![(Severity::Low, "provenance.environment-changed".into())]
        );
        assert_eq!(
            rules(compare(&Provenance::None, &a, "x.whl")),
            vec![(Severity::Low, "provenance.gained".into())]
        );
    }

    #[test]
    fn project_names() {
        assert_eq!(
            project_url_name("Google_Cloud.AIPlatform"),
            "google-cloud-aiplatform"
        );
    }
}
