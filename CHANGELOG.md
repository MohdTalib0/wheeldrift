# Changelog

Release dates refer to tags. Versions before a tag are development milestones.

## 0.2.1 (2026-12-09)

GitHub Action fixes; the CLI is unchanged apart from the version.

- New `working-directory` input, for lockfiles outside the repository root.
- The checksum check works on macOS runners that lack `sha256sum`.
- The action works when used from a local path (`uses: ./`).
- Self-test workflow that runs the action on a benign and a drifting lockfile on Linux x86_64, Linux ARM64 and macOS ARM.

## 0.2.0 (2026-12-09)

- `check PKG [OLD] NEW`: downloads wheels by name from a PEP 691 index, verifies their hashes and caches them.
- `lock-diff`: compares `uv.lock`, `pylock.toml`, `poetry.lock`, `pdm.lock` or pinned `requirements*.txt` between git revisions.
- Output formats: SARIF 2.1.0, GitHub annotations and Markdown summaries.
- `wheeldrift.toml` accepted-change entries with a reason, optional version pin and expiry; the `--accept` flag.
- Python code capability diff (import-time vs deferred), metadata drift, recursive decoding of encoded payloads.
- PEP 740 provenance comparison (`--provenance`).
- Repeated file-level findings in one directory are grouped.
- Composite GitHub Action; maturin `bin` packaging.
- Ruleset 2026.12.1.

## 0.1.0 (development milestone)

- File-level capability drift: `.pth` and `.start` startup hooks, `sitecustomize`, native code, opaque data, install locations and RECORD integrity.
