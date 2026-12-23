# wheeldrift

**What can this new Python wheel do that the last one couldn't?**

A hijacked release has to do something the last release couldn't. wheeldrift fails CI when a dependency upgrade gains that ability.

It compares each upgraded wheel with the version you already trusted. It flags a new `.pth` startup hook that runs on every Python start, network or process use on import, and native code. With `--provenance` (on in the Action), it also flags a change of publisher for packages that publish attestations. It reads the wheels and never installs or runs them.

```yaml
# .github/workflows/wheeldrift.yml (full example: examples/github-workflow.yml)
on: pull_request
jobs:
  wheeldrift:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - uses: MohdTalib0/wheeldrift@v0.4.0   # pin to the release commit SHA in production
```

```bash
pipx install wheeldrift
wheeldrift lock-diff --base origin/main    # locally: every package your branch upgrades
```

## Why compare releases

A hijacked release ships under a name you already trust, so allow-lists and reputation checks pass it. In 32 public hijacked releases (18 packages, 2024 to September 2026) with a clean earlier release, 30 gained a capability the clean release lacked. The two that did not were ultralytics 8.3.41 and 8.3.42.

Scanners that judge one release at a time don't use this signal. On the same 27 hijacks, GuardDog 3.2.0 flags 22, but it also flags the clean release before the hijack in 12 of the 27 pairs, and 6.3% of normal upgrades.¹

| Public data; tuned figures are marked | Result |
|---|---|
| Hijacked releases that fail CI (high or above, the default), rules frozen before the samples were analysed (v0.2.1) | 18 of 27 |
| Same releases, current ruleset 2026.12.9 (tuned on these samples) | 27 of 27 |
| Further releases from the June 2026 Hades campaign, collected after the freeze (3 packages; the campaign is also in the 27; v0.2.1 also catches all 5) | 5 of 5 |
| Normal upgrades that fail CI, unseen packages ranked 501–1,500, rules frozen before each set² | 0.31–0.67% (0.82–1.1% with `--provenance`) |
| New releases not looked at before ruleset 2026.12.9 was frozen (top 1,500 packages, 9–22 Dec 2026)³ | 6 of 801 (0.75%) |
| Analysis time per upgrade (median, excluding download) | about 10 ms |

¹ GuardDog is built for new packages, and most of these samples were first found by GuardDog, which favours it. Read as a change in its label between releases, GuardDog flags 11 of 27 hijacks and 0.27% of normal upgrades (7 of 2,621); a first run gave 10 and 0.04%, before a cache problem that made its scans time out was fixed.
² Measured with earlier frozen rule versions. Ruleset 2026.12.9 gives 0.46% (12 of 2,621), but was not frozen for those sets.
³ 95% interval 0.3–1.6%. The six releases are gcsfs 2026.12.0, pyopengl 4.0.0, huggingface-hub 2.8.0, torch 2.16.0, ddtrace-internal 0.5.0 and mlflow-skinny 3.19.0; what triggered each is in [docs/evaluation.md](docs/evaluation.md). We read the flagged code and found nothing malicious, so we count all six as false alarms. Data: `paper/data/watch/`. <!-- release sweep: update with the final replay -->

Method, per-sample results and threats to validity: [docs/evaluation.md](docs/evaluation.md).

> wheeldrift reports **changes**. It does not prove a wheel is safe, and it is not a sandbox. It does not analyse sdists or `setup.py`. An attack that only edits code which already had these capabilities passes (ultralytics 8.3.41). `--provenance` makes network calls to PyPI.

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

A pull request that upgrades a package can also add the entry that accepts the finding. `lock-diff` compares `wheeldrift.toml` with the copy at `--base`. By default only entries already on the base revision apply, so a change cannot accept its own findings: a new entry has to be merged on its own, in a reviewed change, before the upgrade it covers. An edited entry counts as new, and so does every entry the first time the file is added. With `--accept-from head` (`accept-from: head` in the Action) entries added by the change apply too, and a warning says how many findings they accepted.

### GitHub Action

```yaml
- uses: actions/checkout@<sha>
- uses: MohdTalib0/wheeldrift@<sha>   # pin to a release commit SHA
  with:
    fail-on: high
    sarif: wheeldrift.sarif        # optional; upload with github/codeql-action/upload-sarif
```

On pull requests it compares the lockfile with the PR base branch, annotates findings, writes a job summary and fails at `fail-on`. The action downloads a release binary, checks its SHA-256 and verifies its build attestation with the `gh` CLI. The checksum comes from the same release as the binary, so the attestation is the check that matters: the step fails if `gh` is missing, unless you set `verify-attestation: "false"`. See [examples/github-workflow.yml](examples/github-workflow.yml).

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


### Source match (`--source-match`, network, experimental)

```bash
wheeldrift check requests 2.34.2 --source-match
```

Compares every `.py` and `.pth` file in the wheel with the project's source at the release tag on GitHub or GitLab. A release uploaded with stolen index credentials usually contains code that is not in the repository, however that code is written, so this check does not depend on recognising what the code does.

- The repository comes from the **previous** release's metadata, never from the release under test.
- `source.mismatch.capability` (high): a file that is missing from the tag or differs from it, did not mismatch in the previous release, and has a capability (network, process, dynamic execution, native code, ...) that the tagged file lacks.
- `source.mismatch` (medium): the same without a capability.
- `source.no-tag` (medium): no tag for this version, although the previous version was tagged.
- `source.repository-changed` (medium): the metadata now names a different repository.

Files that already did not match in the previous release (generated version files, build output) are not reported here; the wheel-to-wheel comparison still covers them.

On 200 ordinary upgrades (one per package, drawn at random) the comparison ran on 152 (76%). None was reported at high (0 of 152, 95% upper bound 2.5%); 2 got a `source.mismatch` notice, 4 `source.no-tag`, 1 `source.repository-changed`. Data: `paper/data/source-match/measure_200.json`.

On the 27 real hijacked releases (run statically in a disposable VM; data: `paper/data/source-match/hijacks_27.json`):

| Outcome | Releases |
|---|---|
| Compared, `source.mismatch.capability` (high) | 2 (gpsea 0.9.14, telnyx 4.87.1) |
| Compared, every file identical to the tag (the payload is in the repository) | 1 (memoryos 2.0.34) |
| `source.no-tag` (medium): no tag for the hijacked version, the previous one was tagged | 16 |
| No tag, and the previous version was not tagged either: nothing reported | 3 |
| No repository in the previous release's metadata | 4 (3 of them only because the sample had to be rebuilt from a source tree) |
| Tags could not be listed | 1 |

So the file comparison itself ran on 3 of 27 and alarmed on 2. For most hijacks there is no tag to compare with, and the signal is the missing tag, which is medium and also appears on 4 of 200 ordinary upgrades. Together with the content rules (25 of 27 at high), every one of the 27 gets at least one finding; the two the content rules miss (ultralytics 8.3.41, 8.3.42) get `source.no-tag` only. These tags were read in December 2026, after the incidents: a maintainer may have deleted a tag since, so the missing-tag count may be higher than it was on the day.

Limits: a tag is a mutable name, so the check says nothing when the attacker can write to the repository; compiled extensions and data files are not compared; it needs a GitHub or GitLab URL in the previous release's metadata and a tag for the version. Source archives are read in memory and never extracted or executed. The check is a command-line flag only; the Action has no input for it.

### Behavioural trace (`scripts/trace_diff.py`, research script)

This is not part of the `wheeldrift` binary or the Action, and it is not a supported gate. It is the script behind the behavioural results in the evaluation, published so they can be reproduced.

Unlike everything else here, it **executes** the wheels: each release is installed and imported in its own container (no network, read-only, unprivileged, resource limits) under a Python audit hook, and a new process start, network use or dynamic code execution in the new release is reported.

```bash
python3 scripts/trace_diff.py pair old.whl new.whl --deps
```

On three sets of synthetic evasions written without knowledge of the tool it reported 35 of 42, 38 of 40 and 39 of 40, with no tuning, and none of 99 ordinary upgrades that imported in both releases. It has not been run on real malware.

Limits: a container shares the host kernel, so a kernel exploit escapes it. Use `--runtime runsc` (gVisor) where available, and run it only on a machine without credentials, such as a throwaway CI runner, never on a workstation. `--deps` installs the release's dependencies from PyPI by the wheel's own metadata. It sees only what runs at import, within a short wait: a payload that waits for a call, an input or a date is invisible, and so is code written to detect the recorder.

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

## Known limitations

- **It reports new capabilities, not malice.** A hijack that adds nothing new is not reported. ultralytics 8.3.41 and 8.3.42 hid the payload in a module that already started processes; the current ruleset catches them only through a rule written after reading them.
- **Code that runs only when called is usually rated medium, so it passes the default gate.** A payload inside an ordinary library function, with nothing at import, is the main known gap. Of 66 releases of new malicious packages built that way (28 package names, each compared with an empty package), 7 were rated high or critical. These were not hijacked releases, so this is not a hijack detection rate. One real hijack, zotero-mcp-server 0.18.1 (10 Dec 2026), called its loader from `main()` in a file that already used `subprocess`; rebuilt from the project's public history, it gets no finding.
- **The static rules can be evaded.** Against evasions written without knowledge of the tool they reported 40–69% at first sight, and fixes for one round did not carry over to the next (data: [paper/data/evasion](paper/data/evasion/README.md)).
- **Wheels only.** sdists and `setup.py` are not analysed; a package that could not be checked passes unless `--strict` is set.
- **Analysis errors fail open** without `--strict`: a wheel that cannot be downloaded or parsed is a warning, not a failure.
- **Provenance helps only packages that already attest**, about 35–43% of release pairs in our samples.
- **Source match rarely has a tag to compare with** (3 of 27 real hijacks), and a tag is a mutable name: it says nothing when the attacker can write to the repository.
- **The behavioural trace is a research script**, shares the host kernel, and sees only import-time behaviour.
- **The detection figures are small and partly tuned.** 27 of 27 is tuned on those samples; the untuned figure is 18 of 27. No result here is on an attack campaign the rules had not seen.

## Evaluation

The rules are tuned on one set of benign release pairs, then frozen before being measured on sets they have never seen. Each pair is two consecutive releases of a top PyPI package.

| Set | Pairs | High or above, content rules | Including `--provenance` |
|---|---|---|---|
| Tuning: top 500 | 1,431 | 0.21% | n/a |
| Held-out: ranks 501–1,000 | 1,282 | 0.31% | about 1.1% |
| Fresh: ranks 1,001–1,500 | 1,339 | 0.67% | 0.82% |

Every high finding reviewed so far was a real change in what the package does or who publishes it.

**Known-malicious releases** (Experiment 4, Datadog malware dataset, analysed statically in a disposable VM): on 27 hijacked releases of legitimate packages, such as litellm, telnyx, mistralai and ultralytics, each compared with its last good version, the frozen v0.2.1 rules failed the default gate on **18 (67%)**. The rules after that experiment (ruleset 2026.12.2) fail it on 25 (93%) with no new false alarms on the benign sets. That second figure was tuned on the same samples, so it is optimistic. The current ruleset, 2026.12.9, fails all 27 (also tuned; the last two through a rule written after reading them) and 0.46% of the 2,621 benign upgrades. Without a baseline (`inspect` on 2,467 samples of new malicious packages), critical findings catch 12.8% at a 0.3% benign rate. Most new-package malware attacks through `setup.py`, which wheel installs never run. **Compared on the same data** (Experiment 5): GuardDog 3.2.0 rates 22 of the 27 hijacks `high_risk`, but also the clean release before the hijack in 12 of the 27 pairs, and 6.3% of normal upgrades. chaincanary 0.2.0 flags 18 hijacks and 20.5% of normal upgrades. On 5 further releases from the June 2026 Hades campaign (3 packages), collected after the freeze, both v0.2.1 and ruleset 2026.12.2 flag all 5; that campaign is also represented in the 27, so these are unseen releases, not an unseen attack.

Method, per-finding review and threats to validity are in [docs/evaluation.md](docs/evaluation.md), and the study design is in [docs/study-plan.md](docs/study-plan.md).

## Citing

See [CITATION.cff](CITATION.cff).

## Safety

Wheels are treated as untrusted zip archives. wheeldrift never extracts, installs, imports or executes anything. It streams entries with hard limits per entry and per archive, so zip bombs can't exhaust memory, and it rejects path-traversal entries.

## Status

v0.4.0 (ruleset 2026.12.9, frozen 11 Dec 2026), on [PyPI](https://pypi.org/project/wheeldrift/) and [GitHub Releases](https://github.com/MohdTalib0/wheeldrift/releases). Apache-2.0. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

Planned next:
- source match against the commit named in the release's attestation, instead of a tag;
- a stronger sandbox for the behavioural trace (gVisor or a microVM);
- sdist and `setup.py` support;
- an opt-in pull-request comment.
