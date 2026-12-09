# wheeldrift roadmap (research synthesis, 9 Dec 2026)

Based on four research passes and spot checks:
- a teardown of competing tools
- detection techniques and Rust crates
- CI and lockfile integration
- a coverage matrix of 2024–2026 attacks

The claims marked "verified" were checked directly.

## Where v0.1 stands

**Catches about 7 known incidents**, all through startup-hook rules:
- litellm 1.82.8
- litellm 1.107.0
- agent-framework 1.26.x
- Hades (`*-setup.pth`)
- the September 2026 `.pth` typosquats
- DevGating colook (`.pth`) and basic-crypt (native code)

**Misses the most common attack family:** payloads injected into **existing `.py` files** that run at import time. That covers about 8 incidents:
- litellm 1.82.7
- telnyx 4.87.x
- mistralai 2.4.6
- durabletask 1.4.x
- the PyTorch Lightning `__init__` edit
- probably Ultralytics

**Closest competitor:** pipguard (verified: 9 stars, last push in March 2026). It scans for `.pth` and startup hooks, but it does not diff versions. No other tool found compares two wheels of the same package. That is a negative search result, not proof.

## Provenance: useful, but narrower than it looks

PyPI's Integrity API (`/integrity/<pkg>/<ver>/<file>/provenance`) returns the Trusted Publisher identity: repository, workflow and environment.

**Verified:** requests, urllib3 and certifi have it.

**Also verified:** litellm 1.82.4–1.82.6 and telnyx 4.86–4.87.0 had **no** attestations. So an "attested → unattested" check would **not** have caught the March 2026 attacks.

That check only helps packages that already attest. A third-party survey puts that at about 39% of the top 1,000. Unattested packages are a growing share, so the check is still worth shipping, but it can't be the headline.

## Build plan

The ranking weighs attacks caught against false-alarm risk and effort. After each step, re-run the benign evaluation on the top-500 set and the held-out set. Every PR must report its effect on the false-alarm rate.

### Phase 1: detection engine (to 23 Dec)

1. **Python code-capability diff. Effort: L. Closes the biggest gap.**
   - Use `ruff_python_parser` (verified on crates.io, 0.0.23, MIT, published weekly). Pin it exactly and wrap it behind our own visitor.
   - For each `.py` file, extract capabilities:
     - network (socket, urllib, http, requests)
     - process (subprocess, `os.system`, `os.popen`)
     - dynamic code (`exec`, `eval`, `compile`, `__import__`)
     - decoding (base64, zlib, marshal)
     - deserialisation (`pickle.loads`)
     - native calls (ctypes)
     - environment and credential paths (`.aws`, `.ssh`, `.env`)
     - URL and IP literals
     - writes to `/tmp` or `.pyz` files
   - Record each capability's scope: module top level, function body, or `__init__`.
   - Severity:
     - **High:** a capability is new to a file, *and* it runs at import time (module top level, `__init__`, a `.pth` target, or a startup file).
     - **Critical:** a decode→exec chain, or env/credential reads combined with network, appearing new.
     - **Low:** a new capability inside a function body in a package that already has it.
   - Do not compare raw counts. Capslock and deps.dev report that under 2–3% of Go updates add a new capability, which suggests diffing capability sets will stay quiet.
2. **Metadata drift. Effort: S.**
   - Check `entry_points.txt` for new console scripts and new entry-point groups.
   - Check `Requires-Dist` for new dependencies.
   - Check for changes to project URLs, author or maintainer.
3. **Fix known gaps. Effort: S–M.**
   - Verify sha384 and sha512 RECORD hashes; today they are silently skipped.
   - Normalise hashed library names ending in `.so.N` (sentencepiece).
   - Add a built-in `.pth` allowlist for `distutils-precedence.pth` and the nspkg pattern.
   - Recursively decode long base64 literals, up to 3–5 layers, and rescan the result.
4. **Provenance drift. Effort: M.**
   - **High:** the previous release was attested and the new one is not.
   - **High:** the publisher repository or workflow changed.
   - **Info:** the package has never attested.
   - Optional: flag a release with no matching git tag. That check would have caught telnyx and Lightning 2.6.3; it needs GitHub API calls.

### Phase 2: workflow (late Dec to mid Jan)

**Status (2026-12-09): implemented locally, not published.** `check`, `lock-diff` (uv, pylock, poetry, pdm, requirements), SARIF / GitHub / Markdown output, `wheeldrift.toml` with `--accept` (a flag, not a separate command), the composite action, CI and release workflows, and maturin `bin` packaging. Not yet done: Homebrew, the updating PR comment, and the auditor noise mode. Repeated file-level findings in one directory (e.g. 11 test pickles) are now grouped into one finding.

5. **`wheeldrift check PKG OLD NEW`. Effort: S.** Downloads both wheels from PyPI by name, verifies their hashes and caches them. No local files needed.
6. **`wheeldrift lock-diff --base REF`. Effort: M.**
   - Parse `uv.lock`, `pylock.toml` (PEP 751, final) and hashed `requirements.txt` at both git refs.
   - Diff versions per package, then run `check` on each changed package.
   - Use the PEP 691 JSON Simple API, so private indexes work too.
7. **CI outputs. Effort: S.** SARIF, `--format github` annotations, and a markdown job summary.
8. **`wheeldrift.toml` and `accept`. Effort: M.**
   - A committed file of accepted capabilities per package. Each entry needs a `reason` and can carry an `expires` date, as in cargo-deny and OSV-Scanner.
   - `wheeldrift accept` records an expected change, so the gate passes again.
   - Two noise levels: a quiet default and an auditor mode.
9. **GitHub Action. Effort: M.**
   - A composite action that downloads a SHA-pinned release binary and checks its checksum.
   - Writes the job summary, plus optional SARIF and an optional PR comment that updates in place.
   - The exit code is the gate.
10. **Distribution. Effort: M.**
    - Build PyPI wheels with maturin `bin` bindings, so `uvx wheeldrift` works, the way ruff and uv ship.
    - Release binaries and a Homebrew formula with `dist`.
    - Publish via Trusted Publishing with attestations, so we pass our own provenance check.

### Phase 3: later

- Diff wheel contents against the sdist and the tagged source. This would have caught litellm 1.107.0 from another angle. Effort: L.
- Diff the imported symbols of existing native binaries using the `object` crate (verified: 0.41.1). Effort: M.
- An optional yara-x rule pack behind a feature flag (verified: 1.25.0, BSD-3). Effort: M.
- Static rules for sdist `setup.py` and build backends.
- A shared dataset of results keyed by wheel hash.
- Maybe a pip/uv wrapper. Research advises staying a CI check for now.

## Explicitly not doing

- **No install-time proxy or firewall.** That space is crowded (Socket sfw, scfw, Aikido safe-chain) and wheeldrift can't see the previous version from there.
- **No "safe" verdicts.** wheeldrift reports changes, with evidence and file locations.
