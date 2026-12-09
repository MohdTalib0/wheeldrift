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
