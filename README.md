# wheeldrift

**What can this new Python wheel do that the last one couldn't?**

wheeldrift compares a new release of a PyPI package with the last version you trusted. It reports newly added ways to run code or hide behaviour:

- startup hooks
- native code
- opaque data files
- new install locations

It is meant to run in CI before an upgrade lands.

The 2026 PyPI compromises (litellm 1.82.8, litellm 1.107.0, the DevGating packages) all added something on this list. None of them needed a code review to spot.

> wheeldrift reports **changes**. It does not prove a wheel is safe, and it is not a sandbox.

## Usage

```bash
# Compare a candidate wheel with the last known-good one
wheeldrift diff demo-1.0-py3-none-any.whl demo-1.1-py3-none-any.whl

# Inspect a single wheel (first releases, brand-new packages)
wheeldrift inspect demo-1.1-py3-none-any.whl --format json

# Also compare Trusted Publisher provenance (queries pypi.org)
wheeldrift diff old.whl new.whl --provenance

# Audit-only: report, never fail
wheeldrift diff old.whl new.whl --fail-on never
```

Exit codes:

| Code | Meaning |
|---|---|
| `0` | No findings at or above `--fail-on` (default `high`) |
| `1` | Drift found |
| `2` | Error |

## What it detects

### Code capabilities (v0.2)

Each changed `.py` file is parsed with Ruff's parser; nothing is executed. The tool reports capabilities the file gains: network, process, dynamic exec, decode, deserialize (pickle/marshal), ctypes, environment reads, credential paths and raw-IP URLs.

Base64, zlib and gzip literals are decoded recursively, and any Python found inside them is analysed too.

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

### File-level rules (v0.1)

| Rule | Severity | Catches |
|---|---|---|
| `startup-hook.pth-import` | critical | A `.pth` file with an `import` line that wasn't there before (runs at every Python start) |
| `startup-hook.start-file` | critical | A new or changed PEP 829 `.start` file (Python 3.15+) |
| `startup-hook.customize` | critical | A new `sitecustomize` or `usercustomize` |
| `native-code.new` | high | New `.so`, `.pyd`, `.dylib` or `.dll` files |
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

## Safety

Wheels are treated as untrusted zip archives. wheeldrift never extracts, installs, imports or executes anything. It streams entries with hard limits per entry and per archive, so zip bombs can't exhaust memory, and it rejects path-traversal entries.

## Status

v0.1 (pre-release), Apache-2.0.

Planned next:
- recursive base64/zlib decoding
- code-level checks: network, subprocess, credential paths, `pickle.loads`, decode-then-exec
- a GitHub Action
- a measurement study of how often normal releases gain these capabilities
