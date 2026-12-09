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

For comparison, RogueOne's npm benign false-positive rate is about 5%, and Maloss-SDIFF's is 0.6–2.7%. Those are different ecosystems and different definitions, so this is context, not a head-to-head comparison.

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
