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
