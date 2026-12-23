# Experiment 0: benign baseline on the top-500 PyPI packages (9 Dec 2026)

**Setup:** the top 500 PyPI projects by 30-day downloads (hugovk list), last 4 final releases each.
- One wheel per release: pure-Python if available, else cp312/abi3 manylinux x86_64.
- 482 packages usable (17 had no wheels, 1 had only one), 1,431 consecutive pairs, 1,913 wheels, 5.2 GB.
- Every download was sha256-checked against PyPI. Nothing was installed or imported.
- wheeldrift ran on all pairs in about 12 s.

## Results (ruleset after the fixes below)

| Level | Pairs | Rate |
|---|---|---|
| any finding | 52 | 3.63% |
| medium or above | 15 | 1.05% |
| **high or above** (default CI fail level) | **2** | **0.14%** |
| critical | 0 | 0% |

The 2 high pairs:
- duckdb 1.5.6 -> 2.0.0: native module moved to a new top-level `_duckdb.abi3.so`.
- shapely 2.1.2 -> 2.2.0: 11 new `.pickle` test fixtures.

Both are real capability changes, and both are benign.

For comparison, [RogueOne](https://doi.org/10.1145/3597503.3639199) (ICSE 2024) flags 5.2% of benign npm updates on its multi-version dataset and 5% on its single-update dataset (Tables 1 and 2). In the same tables, the differential mode of MalOSS (Maloss-SDIFF) flags 0.6% and 2.7%, but catches 14% and 12% of rogue updates. Those are a different ecosystem and different definitions, so this is context, not a head-to-head comparison.

## False-alarm causes found and fixed during this run

1. **Hashed vendored library names** (numpy `libscipy_openblas64_-<hash>.so`): the hash is now normalised away.
2. **New files of a kind the package already ships** in the same top-level directory (botocore `.json.gz`): these are now `low`.
3. **Version embedded in a file name** (google-cloud-aiplatform `...-2.9.0-py3.12-nspkg.pth`): this produced 3 critical false alarms. The version is now normalised.
4. **Entropy-only opaque data** (pymupdf ONNX models): this is now `medium`. Magic-byte formats such as pickle and zlib stay `high`.

## Threats to validity

- **Fixes tuned on this data.** Every fix above was made on the same data it's evaluated on, so the 0.14% is optimistic. The study needs a held-out benign set (different packages or a different time window) before quoting a number.
- **Short window.** Only 3 pairs per package, and these are recent. Longer histories will contain more structural changes.
- **Presumed benign.** "Benign" means presumed benign; nobody verified these releases are clean.
- **Known blind spots:**
  - A new malicious `.so` in a package that already ships `.so` files is only `low`.
  - Modified existing binaries are not reported.
  - Code-level changes in `.py` files are invisible to v0.1.
  - Malicious recall is not measured yet. That needs groups A, B and C.

# Experiment 0b: held-out benign check (9 Dec 2026)

**Setup:** packages ranked 501–1,000, none of which were used for tuning.
- 435 usable packages (65 had fewer than two wheel releases), 1,282 pairs, 3.5 GB.
- Same selection method as Experiment 0.
- Ruleset frozen at commit `3054a43` before the data was downloaded.

## Frozen-rules result (the honest number)

| Level | Pairs | Rate |
|---|---|---|
| any finding | 44 | 3.43% |
| medium or above | 21 | 1.64% |
| **high or above** | **5** | **0.39%** |
| critical | 0 | 0% |

The 5 high pairs:
- **aenum, 2 pairs:** `record.mismatch` on every file.
- **bidict, 1 pair:** `record.mismatch` on every file.
- **sentencepiece:** a new vendored `libgomp-<hash>.so.1.0.0`. The hash normalisation doesn't handle a `.so.N` suffix.
- **hyperlink:** a new `.csv.gz` data file.

## Parser bug found (fixed after the frozen measurement)

The aenum and bidict RECORD files are not tampered with. They use non-standard hash encodings:
- aenum writes the algorithm name in upper case (`SHA256=`).
- bidict writes hex digests instead of urlsafe base64.

wheeldrift compared the strings directly. It now decodes the digests and compares bytes. Encoding quirks are reported as `low` `record.nonstandard`, and real mismatches stay `high`.

After that fix the held-out rate is **2 of 1,282 (0.16%) high or above**, close to the tuning set's 0.14%.

**What to quote:** 0.39% with the ruleset frozen beforehand, and 0.16% after one parser bug fix. That fix corrects how RECORD is parsed; it doesn't change any detection threshold.

## Still open

- `libfoo-<hash>.so.N` hash normalisation (sentencepiece).
- RECORD entries using sha384 or sha512 are not verified, because v0.1 only computes sha256. An attacker could exploit that. Fix this in v0.2.

# Experiment 1: v0.2 engine on the benign sets (9 Dec 2026)

**Engine:** v0.2. It adds Python code-capability diffing (Ruff parser), metadata drift, recursive decoding of encoded literals, and sha384/sha512 RECORD checks. The ruleset was frozen at commit `e841140` before the held-out run.

| Set | Pairs | High or above | Critical | Medium or above | Run time |
|---|---|---|---|---|---|
| Tuning (top 500) | 1,431 | 3 (0.21%) | 0 | 51 (3.56%) | 23 s |
| **Held-out (501–1,000), frozen** | 1,282 | **4 (0.31%)** | 0 | 80 (6.24%) | 12 s |

Most medium findings are `metadata.new-dependency`: 43 held-out pairs, 3.4%. Mediums do not fail CI by default.

## The held-out high findings

| Pair | Finding | Real change? |
|---|---|---|
| triton 3.7.1→3.8.0 | `ctypes.POINTER` at import time in a new module | Yes, benign |
| patsy 0.5.6→1.0.1 | module-level `exec("from patsy.builtins import *", …)` | Yes, benign. The executed string is a constant. |
| locket 0.2.1→1.0.0 | `ctypes.WinDLL('kernel32')` at import time (Windows locking) | Yes, benign |
| hyperlink 20.0.1→21.0.0 | new `.csv.gz` data file | Yes, benign |

On the tuning set, torch 2.15.0 is flagged because a new module runs `nvidia-smi` through `subprocess` on import. That is also a real, benign capability gain.

All 7 high findings across both sets are true capability changes. None is a parsing error. Whether they count as false alarms depends on policy: wheeldrift's job is to surface new import-time capabilities for review, and these are exactly that.

## Possible refinement, not applied

`exec`/`eval` of a constant string literal (patsy) could be downgraded, because no runtime data is executed. Any refinement must be judged on a new held-out set (ranks 1,001–1,500), not this one.

## Incident fixtures (synthetic, harmless)

All of these now fire:
- **litellm 1.82.7 style:** decode→exec injected into an existing module. Critical.
- **telnyx and durabletask style:** a download plus a process launch at import time. High.
- **Secrets plus network on import:** critical.
- **Metadata:** a new `pytest11` autoload plugin is high, and a new console script is medium.

# Experiment 2: provenance drift (`--provenance`) on the benign sets (9 Dec 2026)

**Method:** each wheel's sha256 was checked against PyPI, then its Integrity API provenance was fetched. The rules were adjusted once on the tuning set (a workflow change in the same repository went from high to medium) and frozen at `eda2b3a` before the held-out run.

| Set | Pairs | Either side attested | `lost` (high) | `repository-changed` (high) | `workflow-changed` (medium) |
|---|---|---|---|---|---|
| Tuning (top 500) | 1,431 | 622 (43%) | 3 | 1 | 2 |
| **Held-out (501–1,000), frozen** | 1,282 | 447 (35%) | 1 | 9 | 4 |

On the held-out set, provenance adds **10 high pairs (0.78% of all pairs; 2.2% of attested pairs)**.

## What the held-out highs were

All of these look benign, and all are real publisher changes:
- **Six explosion packages** (murmurhash, blis, preshed, cymem, confection, weasel) moved from per-package repositories to the central `explosion/wheelmonger` repository.
- **Three projects moved owner:** msgspec (`jcrist` to `msgspec`), import-linter (`seddonym` to `import-linter`), and hydra (`facebookresearch` to `hydra-ecosystem`).
- **databricks-labs-blueprint 0.13.0** lost its attestation.

## Reading

- **`lost` is rare and specific:** 4 of 2,713 pairs.
- **`repository-changed` is mostly organisational change, but it is exactly what a lookalike-fork release looks like.** A change of repository within the same owner (the explosion case) could reasonably be medium. A change of owner should stay high. That refinement has not been applied yet; it needs a fresh held-out set.
- **Each event happens once per package.** Once the Phase 2 baseline and `accept` command exist, accepting a publisher move silences it for later releases.

## Coverage limit, verified

litellm 1.82.4–1.82.6 and telnyx 4.86–4.87.0 had no attestations. The March 2026 attacks would therefore show `never-attested` (low), not `lost`. On these sets, 57–65% of pairs have no provenance on either side.

# Experiment 3: fresh set, ranks 1,001–1,500 (9 Dec 2026)

**Setup:** 459 usable packages, 1,339 release pairs, 5.8 GB, none seen before. Both rule versions ran on this set with `--provenance`:
- **f2eab48:** before the two refinements.
- **068a89d:** with them, frozen before download.

| Rules | Content high+ | Provenance high+ | All high+ | Critical |
|---|---|---|---|---|
| f2eab48 (before refinements) | 9 (0.67%) | 2 (0.15%) | 11 (0.82%) | 1 |
| **068a89d (frozen refinements)** | 9 (0.67%) | 2 (0.15%) | **11 (0.82%)** | 1 |
| after two fixes found on this set | 5 (0.37%) | 2 (0.15%) | 7 (0.52%) | 0 |

**The refinements had no effect on this set.**
- No constant-string `exec` appeared at import time.
- No same-owner repository move appeared.

They are kept because they are principled, but there is no evidence yet that they reduce noise.

## Issues found on this set, and fixed afterwards

1. **Bug: `.pth` files were matched by name only.** google-generativeai renamed its setuptools namespace shim from `...-py3.12-nspkg.pth` to `...-py3.13-nspkg.pth` with identical content. This produced the only critical finding. `.pth` import lines are now compared by content against every old `.pth` file.
2. **Policy: METADATA-only RECORD mismatch moved from high to medium.** c7n-org's build rewrites METADATA after RECORD (10,598 bytes listed, 10,610 actual) in three consecutive releases. A mismatch in any installed file stays high.

The rate after the fixes (0.52%) was measured on the set the fixes came from, so it is optimistic. The frozen figure to quote is 0.82%.

## The remaining high findings (all real capability changes)

- **jpype1:** new top-level `_jpype.so`.
- **pyopengl 3.1.9:** a pure wheel newly ships 12 Windows DLLs.
- **harbor-rewardkit 0.2.4:** new worker bootstrap modules call `ctypes.CDLL` and `os.execvpe` on import.
- **plumbum 2.0.0:** `ctypes.WinDLL` on import.
- **livekit 0.2.0:** `ctypes.CDLL` on import.
- **pip-tools 7.7.0:** published from `pypa/pip-tools` instead of `jazzband/pip-tools`, a real change of owner.
- **rasterio 1.5.1:** lost its attestation.

## Summary across all three benign sets, rules frozen before each run

| Set | Content high+ | With provenance |
|---|---|---|
| Held-out 501–1,000 | 0.31% | about 1.1% |
| Fresh 1,001–1,500 | 0.67% | 0.82% |

Every high finding reviewed so far reflects a real change in what the package does or who publishes it. The noise is benign change, not misparsing. The exceptions are the bugs listed above, now fixed.


# Experiment 4: known-malicious releases (9 Dec 2026)

**Question:** how many real malicious PyPI releases does wheeldrift flag, and what does it miss?

## Data and method

- **Source:** the Datadog malicious-software-packages dataset (Apache-2.0, cloned 9 Dec 2026), a public set of malware *samples* that labels compromised legitimate libraries separately (OSV/OpenSSF reports carry no files; pypi_malregistry holds more PyPI samples but with noisier labels). Every sample was triaged by Datadog analysts; most were first found by GuardDog, so the set inherits GuardDog's selection bias.
- **Group B, hijacked legitimate packages** (`compromised_lib`): 29 samples, 17 packages (litellm, telnyx, mistralai, ultralytics, lightning, xinference, durabletask and others). Each is compared with the latest earlier release that the dataset does not list as malicious, downloaded from PyPI (hash-checked). This is wheeldrift's intended use.
- **Group A, malicious-intent packages:** 2,503 samples (1,816 packages). There is no good earlier release, so each is run through `inspect`, which reports capabilities in absolute terms.
- **Group C, DevGating (2026):** not measurable. None of these packages is in the Datadog dataset or in pypi_malregistry; they were removed from PyPI before being archived. They remain covered only by synthetic fixtures.
- **Isolation:** samples were fetched, extracted and analysed only inside a disposable Lima VM (no host folders mounted, no port forwarding, no agent forwarding). Nothing was installed, imported or executed. Benign baseline files were downloaded on the host and copied in; only result JSON came out. The VM was deleted afterwards. Harness: [`scripts/malicious_eval.py`](../scripts/malicious_eval.py).

### Reconstructing wheels from the dataset

Most samples are unpacked file trees, not the original archives (litellm 1.82.8 is the exception: a nested copy of the original wheel). Wheels were rebuilt from the trees with two corrections for artefacts of the dataset's extraction, found while checking early results:

1. **Doubled paths.** In some samples, files are stored as a directory `X/` holding a copy at `X/X` (e.g. `tests/test_integrations.py/tests/test_integrations.py`): 238 of 491 files in ultralytics 8.3.41 and 69 of 260 in num2words 0.5.15. These are mapped back to `X`.
2. **An added file.** Most samples include the dataset's own `package_info-<name>-<version>.json` in the package directory (15 of the 17 hijack samples re-checked on 10 Dec 2026; not litellm 1.82.7 or 1.82.8). It is dropped.

Archive paths also keep the absolute temporary directory the sample was extracted to (e.g. `tmp/tmpqwqm_hzo/ultralytics/…`); the rebuild works from the package directory, so this does not affect results. Reported upstream as [DataDog/malicious-software-packages-dataset#774](https://github.com/DataDog/malicious-software-packages-dataset/issues/774).

Before the corrections, `record.mismatch` fired on almost every sample, which would have inflated the result. 26 samples are unpacked wheels. litellm 1.82.7 is an unpacked sdist, and xinference 2.6.1 and 2.6.2 are bare source trees. Those three are turned into wheel-shaped archives, and so is the baseline release's sdist, using the same transform on both sides so that packaging differences do not appear as findings.

## Group B results: hijacked releases against their last good version

27 of the 29 samples have a usable baseline. embiggen has no earlier pure-Python wheel, and nhmpy has been removed from PyPI. Both are excluded from the rates below.

| | Failed the default gate (high or above) | Critical | Medium or above | No finding |
|---|---|---|---|---|
| **v0.2.1, frozen** | **18 / 27 (67%)** | 9 | 25 / 27 (93%) | 2 |
| Fixed rules (ruleset 2026.12.2) | 25 / 27 (93%) | 14 | 25 / 27 (93%) | 2 |

By package, v0.2.1 caught 11 of 15 in at least one malicious version and the fixed rules caught 15 of 15. Every remaining miss is ultralytics 8.3.41 and 8.3.42.

**The frozen result is the honest headline.** The fixes were developed on these samples, so the fixed-rule figure is optimistic; it is checked on unseen data below.

| Package | Version | Sample layout | Baseline | v0.2.1 (frozen) | fixed rules | What was missed (frozen) |
|---|---|---|---|---|---|---|
| durabletask | 1.4.1 | wheel | 1.4.0 | high | high |  |
| durabletask | 1.4.2 | wheel | 1.4.0 | high | high |  |
| durabletask | 1.4.3 | wheel | 1.4.0 | high | high |  |
| elementary-data | 0.23.3 | wheel | 0.23.2 | critical | critical |  |
| embiggen | 0.11.97 | wheel | none | – | – |  |
| gpsea | 0.9.14 | wheel | 0.9.13 | critical | critical |  |
| guardrails-ai | 0.10.1 | wheel | 0.10.0 | high | high |  |
| lightning | 2.6.2 | wheel | 2.6.1 | medium | high | new JS payload, run by a new `start.py` called at import |
| lightning | 2.6.3 | wheel | 2.6.1 | medium | high | new JS payload, run by a new `start.py` called at import |
| litellm | 1.82.7 | sdist | 1.82.6 | critical | critical |  |
| litellm | 1.82.8 | wheel | 1.82.6 | critical | critical |  |
| memoryos | 2.0.34 | wheel | 2.0.33 | medium | high | new extension-less ELF/Mach-O/PE executables |
| mflux-streamlit | 0.0.3 | wheel | 0.0.2 | critical | critical |  |
| mflux-streamlit | 0.0.4 | wheel | 0.0.2 | critical | critical |  |
| mistralai | 2.4.6 | wheel | 2.4.5 | medium | high | download-and-run in a function called at module level |
| nhmpy | 2.4.7 | wheel | none | – | – |  |
| num2words | 0.5.15 | wheel | 0.5.14 | medium | critical | Windows DLL named `_build.py`, loaded via `getattr(ctypes, "CDLL")` |
| num2words | 0.5.16 | wheel | 0.5.14 | medium | critical | Windows DLL named `_build.py`, loaded via `getattr(ctypes, "CDLL")` |
| ppkt2synergy | 0.1.1 | wheel | 0.1.0 | critical | critical |  |
| pyphetools | 0.9.120 | wheel | 0.9.119 | critical | critical |  |
| telnyx | 4.87.1 | wheel | 4.87.0 | high | high |  |
| telnyx | 4.87.2 | wheel | 4.87.0 | high | critical |  |
| ultralytics | 8.3.41 | wheel | 8.3.40 | – | – | edits existing code; no capability the package lacked |
| ultralytics | 8.3.42 | wheel | 8.3.40 | – | – | edits existing code; no capability the package lacked |
| ultralytics | 8.3.45 | wheel | 8.3.44 | high | high |  |
| ultralytics | 8.3.46 | wheel | 8.3.44 | high | high |  |
| xinference | 2.6.0 | wheel | 2.5.0 | critical | critical |  |
| xinference | 2.6.1 | tree | 2.5.0 | high | critical |  |
| xinference | 2.6.2 | tree | 2.5.0 | medium | critical | encoded payload in a function called at module level |

### Why nine samples fell below the gate under the frozen rules

Seven were flagged only at medium, and two had no finding. The seven reveal four general gaps, each fixed in ruleset 2026.12.2:

1. **A payload function called at module level** (mistralai 2.4.6, xinference 2.6.2, lightning). `def _run(): ...` followed by `_run()` runs on import, but the function body was scored as deferred (medium). Functions called from module-level code, directly, transitively, or as a `threading.Thread`, `Timer`, `multiprocessing.Process` or `atexit` target, are now import-time.
2. **Native code without a native extension** (memoryos 2.0.34 shipped ELF, Mach-O and PE executables with no extension or `.exe`). Native code is now recognised by its ELF, Mach-O or PE header as well as by extension.
3. **Native code disguised as source** (num2words 0.5.15 and 0.5.16: a Windows DLL named `_build.py`). Native code under an extension that claims source, text or media is now reported as `native-code.disguised` (critical).
4. **`getattr(ctypes, "CDLL")`**, used by num2words to avoid the name `ctypes.CDLL`, now resolves like the attribute access.

A fifth fix came from the benign check: names not bound by an import (a local `requests = {}`) are no longer treated as modules.

**The remaining miss, ultralytics 8.3.41 and 8.3.42, is a real limit of capability diffing.** The attack (a cryptominer added through the project's build pipeline) edited code paths that already used subprocess and network calls. Nothing the package could do was new. Catching it needs a semantic code diff or source-to-wheel comparison (roadmap Phase 3). Provenance would not help either, because the release came from the project's own pipeline.

Other things seen in the data:

- **RECORD tampering is real.** In gpsea, mflux-streamlit, ppkt2synergy and pyphetools, the malicious wheel carries the *previous* version's dist-info, with a RECORD that does not match. xinference 2.6.0 changed code files without updating RECORD.
- **Provenance could not be assessed.** PyPI has removed the malicious files, so the Integrity API has nothing to return for them.

## Checks on data the fixes were not tuned on

**Benign release pairs** (same three sets as Experiments 0–3; content rules):

| Set | Pairs | v0.2.1 high+ | Fixed high+ | Fixed critical |
|---|---|---|---|---|
| Top 500 | 1,431 | 3 (0.21%) | 3 (0.21%) | 0 |
| Ranks 501–1,000 | 1,282 | 3 (0.23%) | 3 (0.23%) | 0 |
| Ranks 1,001–1,500 | 1,339 | 5 (0.37%) | 5 (0.37%) | 0 |

The fixes added no high or critical finding on any benign set. Two notes:
- The v0.2.1 figures are lower than those in Experiments 1 and 3 because v0.2.1 already includes fixes made on those sets. The frozen held-out figures of 0.31% and 0.67% remain the ones to quote.
- One extra benign high appeared during development (a local variable named `requests`), and it led to fix 5 above. That fix was made on the held-out set.

**Group A, new malicious packages, `inspect` only** (2,467 analysed; 36 samples had no recognisable package layout):

| | Critical | High or above |
|---|---|---|
| Malicious-intent, v0.2.1 | 216 (8.8%) | 1,306 (52.9%) |
| Malicious-intent, fixed rules | 316 (12.8%) | 1,428 (57.9%) |
| Malicious-intent wheels only (378), fixed | 49 (13%) | 202 (53%) |
| Benign newest wheels, ranks 501–1,500 (894), fixed | 3 (0.3%) | 202 (22.6%) |

Without a baseline, `high` separates malicious from benign packages poorly, because import-time network and process use is common in ordinary packages. `critical` is specific (0.3% of benign wheels), but it catches only about one new malicious package in eight. 2,089 of the 2,503 samples (83%) are sdists whose attack lives in `setup.py` install hooks (`cmdclass`). A wheel install never runs those, and wheeldrift does not analyse them. wheeldrift is a release-diff tool. Malware published as a new package is better caught by registry scanners and install-time tools, and these figures are reported to make that limit explicit.

## Threats to validity

- **Reconstructed archives.** Wheels were rebuilt from unpacked trees. File contents and paths are preserved, but zip-level details are not; wheeldrift does not use them.
- **Small group B.** 27 samples from 15 packages, with several versions of the same attack, so per-sample rates over-weight repeated campaigns. Per-package figures are given alongside.
- **Fixes tuned on group B.** Only the frozen v0.2.1 figure is unbiased for group B.
- **Test-file cap.** Findings in test modules (`test_*.py`, `conftest.py`) are capped at low. An attacker could name a payload `test_x.py` and import it.
- **Dataset bias.** Most samples were found by one ruleset (GuardDog), so attacks it misses are under-represented.

# Experiment 5: unseen hijacks and a comparison with GuardDog and chaincanary (9 Dec 2026)

**Questions:** do the ruleset 2026.12.2 fixes hold on hijacks they were not tuned on? How do two other open-source tools do on the same data?

## Method

- **Frozen rules.** Ruleset 2026.12.2 was tagged `freeze-2026.12.2` (commit `fb94cb4`) before any new sample was fetched.
- **Unseen hijacks.** These are releases of legitimate packages, confirmed as hijacks by an independent advisory (OSV `MAL-` entries, or vendor reports of the June 2026 Hades wave), whose original files survive in [pypi_malregistry](https://github.com/lxyeternal/pypi_malregistry) and that have a clean earlier release on PyPI.
  - Only 5 samples qualified: bramin 0.0.3, pantheon-agents 0.6.1 and 0.6.2, and pantheon-toolsets 0.5.5 and 0.5.6. They come from 3 packages, all in the Hades campaign.
  - These are unseen releases, not an unseen attack: OSV and vendor reports place 5 of the 27 Datadog samples (gpsea, mflux-streamlit 0.0.3 and 0.0.4, ppkt2synergy, pyphetools) in the same campaign, with the same `*-setup.pth` mechanism, so ruleset 2026.12.2 was tuned on that campaign. Advisories also list bramin 0.0.2 and 0.0.4 as malicious; only 0.0.3 survives in the registry.
  - The Datadog dataset lists ensmallen 0.8.101 but holds no file for it.
  - pypi_malregistry also lists versions of live projects that no advisory reports as malicious (for example 16 litellm releases after 1.82.8, and xinference 2.5.0). Those were not used.
- **Tools.**
  - wheeldrift v0.2.1 and ruleset 2026.12.2.
  - [GuardDog](https://github.com/DataDog/guarddog) 3.2.0: YARA rules, with its sandbox on.
  - [chaincanary](https://github.com/AetherCore-Dev/chaincanary) 0.2.0: its analysis steps 0–3 run on local files. Its `diff` command fetches by name from PyPI, where the malicious files are gone. Its optional Docker step installs the package and was never run.
  - All tools were static, inside a disposable VM. Harness: [`scripts/compare_tools.py`](../scripts/compare_tools.py).
- **Two readings of each single-version tool:**
  - **Single:** the tool's verdict on the new release. This is how the tool is designed to be used.
  - **Differential:** the verdict rose from the clean release to the new one. This reading is ours, not the tool's.
- **Flag thresholds:** GuardDog `high_risk`, chaincanary `HIGH_RISK` or `MALICIOUS`, wheeldrift high or above.
- **Benign data:** the 2,621 held-out release pairs (ranks 501–1,500) from Experiments 0b and 3.

## Results

| Tool and reading | 27 hijacks (Exp. 4) | 5 unseen hijacks | 2,621 normal upgrades |
|---|---|---|---|
| **wheeldrift v0.2.1** (frozen) | 18 (67%) | **5** | 0.31% (8 pairs) |
| wheeldrift ruleset 2026.12.2 | 25 (93%)¹ | **5** | 0.31% (8 pairs) |
| GuardDog 3.2.0, single | 22 (81%)² | 2 | 6.3% (164) |
| GuardDog 3.2.0, label differential | 11 (41%) | 0³ | 0.27% (7) |
| GuardDog 3.2.0, rule differential⁴ | **24 (89%)** | 0³ | 0.57% (15) |
| wheeldrift v0.2.1 **or** GuardDog rule differential | **27 (100%)** | **5** | 0.84% (22) |
| chaincanary 0.2.0, single | 18 (67%) | 5 | 20.5% (538) |
| chaincanary 0.2.0, label differential | 6 (22%) | 1 | 2.7% (70) |

1. Tuned on these samples.
2. Selection bias in GuardDog's favour: most Datadog samples were first found by GuardDog.
3. GuardDog could not scan the clean pantheon-agents 0.6.0 wheel ("multiple End-Of-Central-Directory records"), so 2 of the 5 pairs have no differential result. GuardDog also failed on 11 of the 2,621 normal pairs (counted as not flagged).
4. A GuardDog `threat-*` rule that fires on the new release and not on the clean one. Its `capability-*` rules fire on most packages and are left out (any new rule of either kind: 24 hijacks, 2.8% of normal upgrades).

The GuardDog differential rows come from a rerun on 10 Dec 2026 (same wheels, same versions, VM rebuilt). The first run's label differential was 10 hijacks and 1 normal pair; the rerun gives 11 and 7. We report the rerun. All other rows reproduced exactly.

**The clean previous release looks as bad as the hijack to a single-version scanner.**
- GuardDog rates 12 of the 27 clean baselines `high_risk`, including litellm 1.82.6, ultralytics 8.3.40, xinference 2.5.0 and lightning 2.6.1.
- chaincanary rates 12 of them `HIGH_RISK` or above.

A verdict that is the same for the good and the bad release of a package cannot tell a user which one to install. Read by label differential, both tools become precise but miss most hijacks.

**Comparing GuardDog's rule hits across releases works well.** 24 of 27 hijacks (95% CI 72–96%) gain a threat rule, against 0.57% of normal upgrades (95% CI 0.3–0.9%). That is close to ruleset 2026.12.2, with GuardDog's selection advantage on this dataset. On the unseen campaign it flags none of the 3 pairs it could scan.

**The misses barely overlap.** GuardDog catches ultralytics 8.3.41 and 8.3.42 (cryptomining rule). wheeldrift catches guardrails-ai 0.10.1, litellm 1.82.7 and xinference 2.6.1, where no GuardDog threat rule is new. Failing on either catches all 27 hijacks and all 5 unseen ones at 0.84% of normal upgrades. The comparison with the previous release, not the particular detector, is what makes a scanner usable as a gate.

**On the unseen hijacks**, ruleset 2026.12.2 flags all five (critical, a new `.pth` startup hook), as v0.2.1 did. This confirms nothing about the four fixes, because none of the five needed them. The unbiased evidence for the fixes is still only the benign check: the same 11 benign pairs reached high before and after the fixes.

**What the other tools catch that wheeldrift does not.** GuardDog flags ultralytics 8.3.41 and 8.3.42, which wheeldrift misses. It flags the clean 8.3.40 just as strongly.

**Cost** (2,621 normal pairs, one core of a 6-vCPU VM, excluding downloads):

| Tool | median | p95 | max |
|---|---|---|---|
| wheeldrift | 0.01 s | 0.34 s | 17 s |
| chaincanary | 0.03 s | 1.19 s | 30 s |
| GuardDog (two scans) | 0.29 s | 1.72 s | 47 s |

GuardDog re-downloads a bundled popular-package list on every scan once the list is more than 30 days old. In the first rerun attempt, ecosyste.ms rate-limited that download (HTTP 429) and scans timed out at 900 s. We refreshed the timestamps of the RubyGems and Go lists, which PyPI scans do not use, and reran; results on a check sample were unchanged.

## Threats to validity

- **Five unseen samples from one campaign.** Read the unseen column as a check, not a rate.
- **Thresholds.** Lower thresholds raise each tool's detection and false-alarm rates together; we used each tool's highest-risk label. GuardDog at `suspicious` or above flags 8.2% of normal upgrades.
- **Not each tool's intended use.** GuardDog targets new malicious packages, where it has no baseline to compare with. chaincanary also checks known-bad hashes and typosquats, which do not apply here. Its own `diff` was replaced by its library calls on local files.
- **Rebuilt archives.** The Experiment 4 reconstruction caveats apply to all tools equally.

## Ruleset 2026.12.9 and releases after the freeze

Rulesets 2026.12.3 to 2026.12.9 followed the experiments above; each is described in [CHANGELOG.md](../CHANGELOG.md). They were tuned on synthetic evasions (`paper/data/evasion/`) and, for the last two, on the 27 real hijacks, so none of the figures below is a frozen-rules result except the last.

| Check | Ruleset 2026.12.9 | Data |
|---|---|---|
| 27 Datadog hijacks at high or above (tuned on these) | 27 | `paper/data/hijacks/hijacks_27_2026.12.9.json` |
| 5 further Hades releases (campaign also in the 27) | 5 | `paper/data/hijacks/hades_5_2026.12.9.json` |
| 2,621 normal upgrades at high or above (includes fixes developed on these sets) | 12 (0.46%) | `paper/data/evasion/benign_2621_2026.12.9.json` |
| New releases not looked at before the freeze, content rules | 6 of 801 (0.75%, 95% CI 0.3–1.6%) | `paper/data/watch/replay_2026.12.9.jsonl` |

**New releases, not looked at before the freeze.** A scheduled job (`scripts/watch.py`) records every new final release of the top 1,500 packages. The ruleset was tagged (`ruleset-2026.12.9`) and a binary built from it before any of these results was read; `scripts/watch_replay.py` then ran that binary on the recorded releases. The six releases at high are:

- gcsfs 2026.12.0: a `ctypes.PyDLL` call at import.
- pyopengl 4.0.0: `marshal.loads`, reading the package's own declaration tables.
- huggingface-hub 2.8.0: a new `pytest11` entry point, for a plugin that hides access tokens in test reports.
- torch 2.16.0: runs its own generated code from a cache file, and reads a function's `__builtins__` attribute.
- ddtrace-internal 0.5.0: a new compressed archive holding one text file.
- mlflow-skinny 3.19.0: `httpx.ASGITransport`, an in-process HTTP client inside a request handler.

We read the flagged code (for torch, in its GitHub source rather than the wheel) and found nothing malicious, so all six count as false alarms for a hijack gate. None of the 801 releases had a malware advisory in OSV on 24 December 2026, so this set says nothing about detection. This is the only false-alarm figure for 2026.12.9 that the rules could not have been fitted to. It covers 9–22 December and 343 packages. Six further recorded releases could not be analysed and are not counted: http-ece 1.2.2 (no earlier wheel), audioop-lts 0.3.0 and 0.3.1 and pandera 0.37.0 (no matching wheel), and mlflow 3.19.0 and jaxlib 0.12.2 (timeout). Source matching was run only on the first 267.

The same file also holds `--source-match` results from that binary. Two releases show `source.mismatch.capability` at high for a versioned `*-nspkg.pth` file; that was a bug in the experimental source comparison, fixed after the binary was built, and it is not counted above.

## Release-by-release record of known hijacks (2024–2026)

For each hijacked release with a usable clean baseline (Experiments 4 and 5), this records whether `wheeldrift lock-diff` with v0.2.1 would have failed CI on an upgrade from the last clean release. Dates are those in the Datadog sample file names, which record when the sample was captured. The Hades samples come from pypi_malregistry, dated June 2026 from vendor reports.

**This is coverage, not foresight.** v0.2.1's rules were written in late 2026, after all of these attacks were public. The `.pth` startup-hook rule, for example, was designed with litellm in mind. The table shows what the rules cover, not what they would have caught in advance.

| Date | Release | Last clean | v0.2.1 | Rules at high or above (v0.2.1) | Ruleset 2026.12.2 |
|---|---|---|---|---|---|
| 2024-12-04 | ultralytics 8.3.41 | 8.3.40 | none | – | none |
| 2024-12-05 | ultralytics 8.3.42 | 8.3.40 | none | – | none |
| 2024-12-07 | ultralytics 8.3.45 | 8.3.44 | **high** | `code.import-time.process` | high |
| 2024-12-07 | ultralytics 8.3.46 | 8.3.44 | **high** | `code.import-time.process` | high |
| 2025-07-28 | num2words 0.5.15 | 0.5.14 | medium | – | critical |
| 2025-07-28 | num2words 0.5.16 | 0.5.14 | medium | – | critical |
| 2026-03-24 | litellm 1.82.7 | 1.82.6 | **critical** | `code.import-time.encoded-code`, `code.import-time.ip-url`, `code.import-time.secrets-and-network` | critical |
| 2026-03-24 | litellm 1.82.8 | 1.82.6 | **critical** | `code.import-time.encoded-code`, `code.import-time.ip-url`, `code.import-time.secrets-and-network`, `startup-hook.pth-import` | critical |
| 2026-03-27 | telnyx 4.87.1 | 4.87.0 | **high** | `code.import-time.encoded-code`, `code.import-time.ip-url`, `code.import-time.process` | high |
| 2026-03-27 | telnyx 4.87.2 | 4.87.0 | **high** | `code.import-time.encoded-code`, `code.import-time.ip-url`, `code.import-time.process` | critical |
| 2026-04-24 | elementary-data 0.23.3 | 0.23.2 | **critical** | `startup-hook.pth-import` | critical |
| 2026-04-30 | lightning 2.6.2 | 2.6.1 | medium | – | high |
| 2026-04-30 | lightning 2.6.3 | 2.6.1 | medium | – | high |
| 2026-04-21 | xinference 2.6.0 | 2.5.0 | **critical** | `code.import-time.encoded-code`, `code.import-time.ip-url`, `code.import-time.process`, `code.import-time.secrets-and-network`, `record.mismatch` | critical |
| 2026-04-21 | xinference 2.6.1 | 2.5.0 | **high** | `code.new-capability.decode-exec` | critical |
| 2026-04-21 | xinference 2.6.2 | 2.5.0 | medium | – | critical |
| 2026-05-19 | durabletask 1.4.1 | 1.4.0 | **high** | `code.import-time.network`, `code.import-time.process` | high |
| 2026-05-19 | durabletask 1.4.2 | 1.4.0 | **high** | `code.import-time.network`, `code.import-time.process` | high |
| 2026-05-19 | durabletask 1.4.3 | 1.4.0 | **high** | `code.import-time.network`, `code.import-time.process` | high |
| 2026-05-12 | guardrails-ai 0.10.1 | 0.10.0 | **high** | `code.import-time.network`, `code.import-time.process` | high |
| 2026-05-12 | mistralai 2.4.6 | 2.4.5 | medium | – | high |
| 2026-06 (Hades) | bramin 0.0.3 | 0.0.1 | **critical** | `record.mismatch`, `startup-hook.pth-import` | critical |
| 2026-06-08 | gpsea 0.9.14 | 0.9.13 | **critical** | `record.mismatch`, `startup-hook.pth-import` | critical |
| 2026-06-07 | mflux-streamlit 0.0.3 | 0.0.2 | **critical** | `record.mismatch`, `startup-hook.pth-import` | critical |
| 2026-06-07 | mflux-streamlit 0.0.4 | 0.0.2 | **critical** | `record.mismatch`, `startup-hook.pth-import` | critical |
| 2026-06 (Hades) | pantheon-agents 0.6.1 | 0.6.0 | **critical** | `record.mismatch`, `startup-hook.pth-import` | critical |
| 2026-06 (Hades) | pantheon-agents 0.6.2 | 0.6.0 | **critical** | `record.mismatch`, `startup-hook.pth-import` | critical |
| 2026-06 (Hades) | pantheon-toolsets 0.5.5 | 0.5.4 | **critical** | `record.mismatch`, `startup-hook.pth-import` | critical |
| 2026-06 (Hades) | pantheon-toolsets 0.5.6 | 0.5.4 | **critical** | `record.mismatch`, `startup-hook.pth-import` | critical |
| 2026-06-08 | ppkt2synergy 0.1.1 | 0.1.0 | **critical** | `record.mismatch`, `startup-hook.pth-import` | critical |
| 2026-06-08 | pyphetools 0.9.120 | 0.9.119 | **critical** | `record.mismatch`, `startup-hook.pth-import` | critical |
| 2026-09-23 | memoryos 2.0.34 | 2.0.33 | medium | – | high |

By package, counting a package as caught when at least one malicious release fails the gate:
- **2026:** v0.2.1 catches 13 of 16 packages. It misses lightning, mistralai and memoryos, which ruleset 2026.12.2 catches.
- **Across 2024–2026:** v0.2.1 catches 14 of 18 packages, and ruleset 2026.12.2 catches 18 of 18.
- **ultralytics:** caught only for 8.3.45 and 8.3.46, which were published with a stolen token. The pipeline-built 8.3.41 and 8.3.42 are missed by both rule versions.
