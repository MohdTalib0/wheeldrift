# Changelog

Release dates refer to tags. Versions before a tag are development milestones.

## 0.3.1 (2026-12-10)

Action metadata only; the CLI and ruleset are unchanged.

- Shorter `action.yml` description, within the GitHub Marketplace limit of 125 characters.
- README opening rewritten around the measured results, with each figure qualified as in docs/evaluation.md; package, crate and action descriptions updated to match.

## 0.3.0 (2026-12-10)

Ruleset 2026.12.2, from Experiment 4 (known-malicious releases):

- Functions called from module-level code (directly, transitively, or as a thread, timer, process or `atexit` target) are analysed as import-time code.
- Native code is recognised by its ELF, Mach-O or PE header, not only by extension; `.exe` counts as native.
- New rule `native-code.disguised` (critical): native code under an extension that claims source, text or media.
- `getattr(module, "name")` resolves like `module.name`.
- Names not bound by an import are no longer treated as modules (fixes a false `network` finding for a local variable called `requests`).
- `code.import-time.secrets-and-network` in test modules is capped at low, like the other code rules.
- `scripts/malicious_eval.py`: the Experiment 4 harness.
- `scripts/compare_tools.py`: runs wheeldrift, GuardDog and chaincanary on the same release pairs (Experiment 5).
- `scripts/watch.py`: checks new releases of a fixed set of popular packages as they appear.
- Evaluation: Experiment 5 (unseen hijacks, comparison with GuardDog and chaincanary) and a release-by-release record of known hijacks.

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
