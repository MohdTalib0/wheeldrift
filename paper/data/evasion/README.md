# Evasion benchmark (11 Dec 2026)

Synthetic, harmless wheel pairs (`demo` 1.0 clean → 1.1 with one technique). Payloads are placeholders (`echo wheeldrift-benchmark`, TEST-NET-3 address 203.0.113.7). Generator and scorer: `scripts/evasion_bench.py`. "Detected" = the tool fails the default gate (wheeldrift high or above; GuardDog: a `threat-*` rule new in 1.1, or the looser "any new rule").

All three tools ran in a throwaway VM (Ubuntu 24.04, Python 3.12, GuardDog 3.2.0 with its stale RubyGems/Go list caches restamped).

## Round 1 — author-written (built-in cases; written after the fixes, so optimistic for 2026.12.3)

| | Attacks detected (40) | excl. 3 known limits | Benign false alarms (8) |
|---|---|---|---|
| wheeldrift v0.3.1 | 20 | 20/37 | 0 |
| wheeldrift ruleset 2026.12.3 | 37 | 37/37 | 0 |
| GuardDog, threat-rule differential | 8 | 8/37 | 0 |
| GuardDog, any new rule | 17 | — | 0 |

## Round 2 — blind red team (`redteam_cases.json`)

A separate agent wrote 42 attacks and 14 benign controls from the threat model alone, without access to wheeldrift's source, tests, changelog or these notes.

| | Attacks detected (42) | Benign false alarms (14) |
|---|---|---|
| wheeldrift v0.3.1 | 26 (62%) | 5 |
| wheeldrift ruleset 2026.12.3 | **29 (69%)** | 5 |
| GuardDog, threat-rule differential | 1 (2%) | 0 |
| GuardDog, any new rule | 30 (71%) | 3 |

GuardDog failed to scan two cases (R24 nested zip, R39 local-header rename); a gate reading only its labels passes them.

**2026.12.3 gains over v0.3.1:** R7 (decoded payload run via `getattr(builtins, 'ex'+'ec')`), R37 (obfuscated spawn added to an existing `sitecustomize`), R41 (duplicate entry, payload first).

**Missed by both wheeldrift versions (13):**
- *Code triggered by import-time machinery but written inside a function* — flagged only at medium: decorator body (R18), default-argument expression (R19), metaclass `__init__` (R17), `__set_name__` (R16), `sys.meta_path` finder (R10), `__del__` of a module global (R15), callbacks passed as lambdas to `atexit` / `threading.Timer` (R12, R13).
- *No finding at all*: `weakref.finalize(obj, subprocess.run, …)` (R14, callable passed by reference), `functools.reduce(getattr, …)` (R8), a module held in a variable (`_m = __import__('%s%s' % ('o','s'))`, R28 — even a literal `__import__` bound to a variable is not followed), sink names built with `''.join(map(chr, …))` (R30), builtins reached via `object.__subclasses__()` (R5).

**wheeldrift false alarms on controls (5):** a new namespace-package `.pth` (RB6, critical — it is a new startup hook, so correct by design but a false alarm for the user), new `ctypes` use at import (RB4), a new `pytest11` plugin (RB8), and `exec`/`compile` of constant code templates (RB3, RB10). These are real capability gains, which wheeldrift reports by design; the realistic false-alarm rate remains the 0.31% (8 of 2,621) measured on real upgrades, where such additions are rare.

## After fixing round 2 (ruleset 2026.12.4) — not blind

| | Round-1 cases (40) | Round-2 red-team cases (42) | Benign controls (8 + 14) | 2,621 real upgrades ≥ high |
|---|---|---|---|---|
| v0.3.1 | 20 | 26 | 0 + 5 | 8 |
| 2026.12.3 | 37 | 29 | 0 + 5 | 8 |
| 2026.12.4 | 38 | 42 | 0 + 5 | 8 |

2026.12.4 was written against the round-2 cases, so its 42/42 says the gaps are closed, not how well it generalises. Two code-generation idioms (exec/eval in a metaclass `__new__` or a helper it calls, in elasticsearch 9.6.0 and asyncssh 2.24.2) became high under a first version of the fixes; plain exec reached only through class machinery is now treated as deferred (decoded data executed there stays decode-exec), which restored 8 of 2,621.

## Round 3 — blind (ruleset 2026.12.4 frozen before the cases existed)

A fresh agent, without access to the code or earlier results, wrote 40 attacks (new families: hidden special-method triggers, cross-module calls, codec/trace hooks, file loaders, indirect calls, more network clients) and 16 benign controls (`redteam2_cases.json`). Scored in the VM; S40 was first built wrongly by our harness (a rename target that was not in the archive corrupted the end-of-central-directory record) and was rebuilt as intended (`redteam2_S40_rebuilt*.json`).

| | Attacks caught (40) | False alarms (16 controls) |
|---|---|---|
| v0.3.1 | 14 | 0 |
| 2026.12.3 | 16 | 0 |
| 2026.12.4 | 17 | 0 |
| GuardDog 3.2.0, threat-rule differential | 1 | 0 |
| GuardDog 3.2.0, any new rule | 25 (S40 crashed GuardDog) | 0 |

## After fixing round 3 (ruleset 2026.12.5) — not blind

| | Round-1 cases (40) | Round-2 (42) | Round-3 (40) | Real upgrades ≥ high (2,621) |
|---|---|---|---|---|
| 2026.12.4 | 38 | 42 | 17 | 8 |
| 2026.12.5 | 39 | 42 | 40 | 10 |

The two new real-upgrade alarms (tensorboard 2.22.0, browser-harness 0.1.14) describe real new import-time behaviour. The generalisation measure for 2026.12.5 is round 4.

## Reading

- The evasion fixes help on unseen evasions (+3 of 42) but the blind round found a gap class the authors had not considered: **execution triggered at import by Python's class/function machinery and callback registration**. That is the next ruleset's work, and any re-test after fixing it needs a new blind round.
- GuardDog's threat rules are almost blind to these import-time variants; its capability rules see many of them but cannot be scoped to import time and fire on any new use.
