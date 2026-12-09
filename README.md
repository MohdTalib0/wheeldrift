# wheeldrift

**What can this new Python wheel do that the last one couldn't?**

wheeldrift compares a new release of a PyPI package with the last version you trusted. It reports newly added ways to run code or hide behaviour:

- startup hooks (`.pth` files, autoload entry points)
- code that runs on import and gains network, process, exec, decode or credential access
- native code, including native code disguised under another extension
- opaque data files, new install locations, RECORD mismatches and publisher changes

It is meant to run in CI before an upgrade lands.

Of 32 known hijacked releases from 2024–2026 with a clean earlier release (litellm, telnyx, xinference, lightning, durabletask, the Hades wave and others), 30 added something on this list. The other two, ultralytics 8.3.41 and 8.3.42, changed code that already had those capabilities. See [Evaluation](#evaluation).

> wheeldrift reports **changes**. It does not prove a wheel is safe, and it is not a sandbox.

## Usage

```bash
# Check a release by name: downloads both wheels from PyPI (hash-verified, cached)
wheeldrift check requests 2.34.2            # vs the previous final release
wheeldrift check requests 2.34.1 2.34.2     # two given versions

# Check every package upgraded in a lockfile since a git revision
# (uv.lock, pylock.toml, poetry.lock, pdm.lock, pinned requirements*.txt)
wheeldrift lock-diff --base origin/main

# Local files
wheeldrift diff demo-1.0-py3-none-any.whl demo-1.1-py3-none-any.whl
wheeldrift inspect demo-1.1-py3-none-any.whl --format json

# Also compare Trusted Publisher provenance (queries pypi.org)
wheeldrift check requests 2.34.2 --provenance

# Audit-only: report, never fail
wheeldrift lock-diff --fail-on never
```

Options shared by all commands:

| Option | Purpose |
|---|---|
| `--format text\|json\|sarif\|github\|markdown` | stdout format (`github` = workflow annotations) |
| `--sarif PATH`, `--summary PATH` | also write SARIF 2.1.0 / append a Markdown summary (e.g. `$GITHUB_STEP_SUMMARY`) |
| `--fail-on LEVEL` | exit 1 at or above `low`, `medium`, `high` (default), `critical`; `never` = audit only |
| `--strict` | also fail when a package could not be checked (e.g. sdist-only) |
| `--index-url`, `--python`, `--platform` | index and wheel selection for `check` / `lock-diff` |

### Accepting reviewed changes (`wheeldrift.toml`)

When a finding is expected, record it so the gate passes again:

```bash
wheeldrift lock-diff --accept "duckdb 2.0 moved its extension module; reviewed"
```

This appends entries like the one below to `wheeldrift.toml` (commit it with the lockfile). Each entry needs a `reason`; `version` pins it to the reviewed release, and `expires` makes it lapse. Expired entries stop applying and print a warning.

```toml
[[accept]]
package = "duckdb"
rule = "native-code.new"        # exact, prefix "code.*", or "*"
path = "_duckdb.abi3.so"        # file, or a directory ending in "/"
version = "2.0.0"               # optional
reason = "duckdb 2.0 moved its extension module; reviewed"
expires = "2027-03-01"          # optional
```

### GitHub Action

```yaml
- uses: actions/checkout@<sha>
- uses: MohdTalib0/wheeldrift@<sha>   # pin to a release commit SHA
  with:
    fail-on: high
    sarif: wheeldrift.sarif        # optional; upload with github/codeql-action/upload-sarif
```

On pull requests it compares the lockfile with the PR base branch, annotates findings, writes a job summary and fails at `fail-on`. The action downloads a release binary, checks its SHA-256 and verifies its build attestation. See [examples/github-workflow.yml](examples/github-workflow.yml).

Exit codes:

| Code | Meaning |
|---|---|
| `0` | No findings at or above `--fail-on` (default `high`) |
| `1` | Drift found |
| `2` | Error |

## What it detects

### Code capabilities

Each changed `.py` file is parsed with Ruff's parser; nothing is executed. The tool reports capabilities the file gains: network, process, dynamic exec, decode, deserialize (pickle/marshal), ctypes, environment reads, credential paths and raw-IP URLs.

Base64, zlib and gzip literals are decoded recursively, and any Python found inside them is analysed too.

"Code that runs on import" means module-level code, plus the bodies of module-level functions that module-level code calls, directly, through other functions, or as a `threading.Thread`, `Timer`, `multiprocessing.Process` or `atexit` target. Code under `if __name__ == "__main__":` is not counted.

| Rule | Severity |
|---|---|
| `code.import-time.decode-exec` (e.g. `exec(b64decode(...))` on import) | critical |
| `code.import-time.secrets-and-network` | critical |
| `code.import-time.<capability>`, new in code that runs on import, and the package never did it on import before | high |
| `code.import-time.encoded-code` | high |
| `code.new-capability.<capability>`, inside a function, and the package never had it | medium |
| `metadata.new-autoload-plugin` (e.g. `pytest11`) | high |
| `metadata.new-dependency` / `metadata.new-command` | medium |

Test modules (`tests/`, `test_*.py`, `conftest.py`) are capped at low, because normal imports don't load them.

### Publisher provenance (`--provenance`, network)

This looks up each wheel's PEP 740 Trusted Publisher attestation through PyPI's Integrity API. It first checks that the local file is byte-identical to the copy on the index.

| Rule | Severity |
|---|---|
| `provenance.lost` (previous release attested, this one not) | high |
| `provenance.repository-changed` | high |
| `provenance.workflow-changed` (same repository) | medium |
| `provenance.unavailable` (file not on the index, hash differs, network error) | medium |
| `provenance.environment-changed`, `provenance.gained`, `provenance.never-attested` | low |

This only helps packages that already attest: about 35–43% of release pairs in our samples.

### File-level rules

| Rule | Severity | Catches |
|---|---|---|
| `startup-hook.pth-import` | critical | A `.pth` file with an `import` line that wasn't there before (runs at every Python start) |
| `startup-hook.start-file` | critical | A new or changed PEP 829 `.start` file (Python 3.15+) |
| `startup-hook.customize` | critical | A new `sitecustomize` or `usercustomize` |
| `native-code.new` | high | New native code: `.so`, `.pyd`, `.dylib`, `.dll`, `.exe`, or any file with an ELF, Mach-O or PE header |
| `native-code.disguised` | critical | Native code under an extension that claims source, text or media (e.g. a DLL named `_build.py`) |
| `bytecode.new` | high | New `.pyc` or `.pyo` files |
| `opaque-data.new` | high | New non-Python files containing pickle, compressed or high-entropy data |
| `record.mismatch` | high | Files missing from RECORD, or with the wrong hash |
| `archive.unsafe-path` | critical | Absolute or `..` paths |
| `install-location.new-top-level` | medium | A new top-level name in site-packages (including via `*.data/purelib`) |
| `install-location.outside-site-packages` | medium | New files under `*.data/data`, `*.data/headers` or similar |
| `scripts.new` | medium | New files installed into `bin/` or `Scripts/` |
| `startup-hook.pth-path` | medium | A new path-only `.pth` file |
| `size.jump` | medium | Unpacked size more than doubled, by more than 1 MB |

Files are matched across versions by install location, not by archive path, so `*.data` and `*.dist-info` directory names changing with the version do not cause noise.

## Evaluation

The rules are tuned on one set of benign release pairs, then frozen before being measured on sets they have never seen. Each pair is two consecutive releases of a top PyPI package.

| Set | Pairs | High or above, content rules | Including `--provenance` |
|---|---|---|---|
| Tuning: top 500 | 1,431 | 0.21% | n/a |
| Held-out: ranks 501–1,000 | 1,282 | 0.31% | about 1.1% |
| Fresh: ranks 1,001–1,500 | 1,339 | 0.67% | 0.82% |

Every high finding reviewed so far was a real change in what the package does or who publishes it.

**Known-malicious releases** (Experiment 4, Datadog malware dataset, analysed statically in a disposable VM): on 27 hijacked releases of legitimate packages, such as litellm, telnyx, mistralai and ultralytics, each compared with its last good version, the frozen v0.2.1 rules failed the default gate on **18 (67%)**. The rules after that experiment (ruleset 2026.12.2) fail it on 25 (93%) with no new benign false alarms. That second figure was tuned on the same samples. Without a baseline (`inspect` on 2,467 samples of new malicious packages), critical findings catch 12.8% at a 0.3% benign rate. Most new-package malware attacks through `setup.py`, which wheel installs never run. **Compared on the same data** (Experiment 5): GuardDog 3.2.0 rates 22 of the 27 hijacks high-risk, but also 6.3% of the normal upgrades and 12 of the 27 clean releases before the hijacks. chaincanary 0.2.0 flags 18 hijacks and 20.5% of normal upgrades. On 5 hijacks from the June 2026 Hades wave that were not used for tuning, ruleset 2026.12.2 flags all 5.

Method, per-finding review and threats to validity are in [docs/evaluation.md](docs/evaluation.md), and the study design is in [docs/study-plan.md](docs/study-plan.md).

## Citing

See [CITATION.cff](CITATION.cff).

## Safety

Wheels are treated as untrusted zip archives. wheeldrift never extracts, installs, imports or executes anything. It streams entries with hard limits per entry and per archive, so zip bombs can't exhaust memory, and it rejects path-traversal entries.

## Status

v0.3.0 (ruleset 2026.12.2), on [PyPI](https://pypi.org/project/wheeldrift/) and [GitHub Releases](https://github.com/MohdTalib0/wheeldrift/releases). Apache-2.0. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

Planned next:
- comparing a wheel with its tagged source, for attacks that add no new capability (ultralytics 8.3.41);
- sdist and `setup.py` support;
- an opt-in pull-request comment.
