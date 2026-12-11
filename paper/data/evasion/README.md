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

## Round 3 — blind (`redteam2_cases.json`; ruleset 2026.12.4 fixed before the cases existed)

A fresh agent, without access to the code or earlier results, wrote 40 attacks (hidden special-method triggers, cross-module calls, codec/trace hooks, file loaders, indirect calls, more network clients) and 16 benign controls. Scored in the VM (`redteam2_results.json`).

One case, S40, was built wrongly by our harness: the name to rename was not in the archive, and the patch corrupted the end-of-central-directory record. Every wheeldrift version exited with an error on it. The harness now refuses that input, and S40 was rebuilt as intended (`redteam2_S40_rebuilt.json`, `redteam2_S40_rebuilt_vm.json`). Both counts are given.

| | Attacks caught, raw file (S40 = error) | With S40 rebuilt | False alarms (16 controls) |
|---|---|---|---|
| v0.3.1 | 13 | 14 | 0 |
| 2026.12.3 | 15 | 16 | 0 |
| 2026.12.4 | 16 | 17 | 0 |
| GuardDog 3.2.0, threat-rule differential | 1 | 1 | 0 |
| GuardDog 3.2.0, any new rule | 25 (includes a hit on the corrupted S40) | 24 (GuardDog errors on the rebuilt S40) | 0 |

## After fixing round 3 (ruleset 2026.12.5) — not blind

| | Round-1 cases (40) | Round 2 (42) | Round 3 (40) | Real upgrades ≥ high (2,621) |
|---|---|---|---|---|
| 2026.12.4 | 38 | 42 | 16 raw / 17 | 8 |
| 2026.12.5 | 39 | 42 | 39 raw / 40 | 10 |

Files: `redteam2_after_2026.12.5.json`, `benign_2621_2026.12.4.json`, `benign_2621_2026.12.5.json`. The 2026.12.5 scores on the round-1 and round-2 cases were printed but not saved; `*_2026.12.6.json` holds the later ruleset on every case set. The two new real-upgrade alarms (tensorboard 2.22.0, browser-harness 0.1.14) describe real new import-time behaviour.

## Round 4 — blind (`redteam3_cases.json`; ruleset 2026.12.5 fixed before the cases existed)

A third agent wrote 40 attacks (values held in containers, attributes, `globals()` and `partial`; closures; control-flow placement; data-file and compressed payloads; logging handlers as network clients; more name building) and 16 controls. Scored in the VM (`redteam3_results.json`).

| | Attacks caught (40) | False alarms (16 controls) |
|---|---|---|
| v0.3.1 | 22 | 0 |
| 2026.12.4 | 26 | 0 |
| 2026.12.5 | 26 | 0 |
| GuardDog 3.2.0, threat-rule differential | 11 | 0 |
| GuardDog 3.2.0, any new rule | 24 | 6 |

## Ruleset 2026.12.6 — not blind (commit tagged `ruleset-2026.12.6`)

Instead of modelling each hiding technique, 2026.12.6 reports import-time code the analysis cannot explain. Four signals were measured separately on the 2,621 real upgrades (`benign_2621_experimental_unexplained.json`) before deciding their severity: a capability function used as a value (0 pairs), `getattr` with a computed name then called (1), a call through a computed target (13), an import of a computed name (23). The first two are high, the last two medium.

| | Round-1 cases (40) | Round 2 (42) | Round 3 (40) | Round 4 (40) | Real upgrades ≥ high (2,621) |
|---|---|---|---|---|---|
| 2026.12.5 | 39 | 42 | 40 | 26 (blind) | 10 |
| 2026.12.6 | 40 | 42 | 40 | 38 | 11 |

Files: `builtin_2026.12.6.json`, `redteam_cases_2026.12.6.json`, `redteam2_cases_2026.12.6.json`, `redteam3_cases_2026.12.6.json`, `benign_2621_2026.12.6.json`.


## Ruleset 2026.12.7 — not blind (commit tagged `ruleset-2026.12.7`)

2026.12.7 fixes structural gaps in what counts as import-time code. They came from a review of the analysis, not from a case set: unchanged files newly called at import, ordinary methods on known receivers, nested functions and lambdas, `exec` of a constant using the module's imports, library star imports, library names re-exported between modules, and test-named modules imported by normal code. `structural_cases.json` holds four cases written to confirm the gaps (2026.12.6 reports none of them at high; 2026.12.7 reports all four). They were written by the author of the fix and are not evidence of anything beyond that.

| | Round-1 cases (40) | Round 2 (42) | Round 3 (40) | Round 4 (40) | Real upgrades ≥ high (2,621) |
|---|---|---|---|---|---|
| 2026.12.6 | 40 | 42 | 40 | 38 | 11 |
| 2026.12.7 | 40 | 42 | 40 | 39 | 11 |

The one round-4 gain is T6 (a closure returned by an import-time function). T33 (a dict-dispatched request) is still medium. Benign controls flagged are unchanged from 2026.12.6 on every set (round 2: 5 of 14; rounds 3 and 4: 0 of 16).

The real-upgrade count is the same but four pairs changed. New: pbr 7.0.3 (a new module computes a version at import, which reaches pbr's git helpers; real new import-time reachability in a legitimate release) and bidict 0.24.0 (a returned closure calling `getattr(obj, name)(...)`; a cost of following nested functions). Gone: livekit 0.2.0 (the earlier release used `from ctypes import *`, which 2026.12.6 could not resolve, so an existing call looked new) and browser-harness 0.1.14 (the earlier release already reached the same call).

Files: `builtin_2026.12.7.json`, `redteam_cases_2026.12.7.json`, `redteam2_cases_2026.12.7.json`, `redteam3_cases_2026.12.7.json`, `benign_2621_2026.12.7.json`, `structural_cases.json`, `structural_cases_2026.12.6.json`, `structural_cases_2026.12.7.json`. No blind round has been scored against 2026.12.6 or 2026.12.7.


## Ruleset 2026.12.8 — a regression on real hijacks (commit tagged `ruleset-2026.12.8`)

Running the 27 real hijacked releases again (not done for 2026.12.5 to .7) showed 23 at high, down from 25 for 2026.12.2. ultralytics 8.3.45 and 8.3.46 add `os.system` to `__init__.py`; the gain was downgraded to low because the previous release "already used process at import somewhere", which had become true only because the analysis now follows more code. The fixes made for synthetic cases had cost two real detections and nothing in these case sets showed it. 2026.12.8 limits the downgrade to calls through the same module.

| | Round-1 cases (40) | Round 2 (42) | Round 3 (40) | Round 4 (40) | Real upgrades ≥ high (2,621) | Real hijacks ≥ high (27) |
|---|---|---|---|---|---|---|
| 2026.12.7 | 40 | 42 | 40 | 39 | 11 | 23 |
| 2026.12.8 | 40 | 42 | 40 | 39 | 11 | 25 |

The first fix tried (same call, not same module) gave 13 real upgrades at high; matching on the module gives 11, the same pairs as 2026.12.7. Files: `*_2026.12.8.json`; hijack results in `../source-match/hijacks_27.json` (`content_high_rules`). The real hijacks must be re-run for every ruleset from now on.


## Ruleset 2026.12.9 — the last two real hijacks (commit tagged `ruleset-2026.12.9`)

ultralytics 8.3.41 and 8.3.42 put the payload in a method that runs when a user creates a model, and reach it through a new helper in a file that already used `subprocess`: no import-time code, no file gaining a capability. `run-dropped-file` reports a function that makes a file executable and starts a process. It fires on 7 of the 27 hijacks (4 packages) and on 1 of 2,621 real upgrades.

| | Round-1 cases (40) | Round 2 (42) | Round 3 (40) | Round 4 (40) | Real upgrades ≥ high (2,621) | Real hijacks ≥ high (27) |
|---|---|---|---|---|---|---|
| 2026.12.8 | 40 | 42 | 40 | 39 | 11 | 25 |
| 2026.12.9 | 40 | 42 | 40 | 39 | 12 | 27 |

The 27 of 27 is tuned on the 27. Files: `*_2026.12.9.json`, `../hijacks/hijacks_27_2026.12.9.json`.

## What the rounds show

- **Fixes do not transfer.** Scores of a ruleset on the round it was fixed against, and on the next blind round: 2026.12.4 gained 13 on round 2 and 1 on round 3; 2026.12.5 gained 23 on round 3 and 0 on round 4. Blind scores of the ruleset current at each round: 29/42, 17/40, 26/40.
- **Rounds are not comparable.** Unchanged v0.3.1 scores 26/42, 14/40 and 22/40: the differences between rounds are case mix.
- **The benign controls are weak evidence.** In rounds 3 and 4 no control gains an import-time capability, so 0 of 16 only bounds the rate below about 19%. The 2,621 real upgrades were used to adjust 2026.12.4 to .6 and are no longer a held-out set for them.
- **Rulesets 2026.12.3 to .5 were never committed.** Their results are tied to binaries that no longer have a commit; from 2026.12.6 on, each ruleset is a tagged commit.

## Related studies (same case files)

- `dynamic_results.json`, `paper/notes/study-dynamic-audit.md`: an audit-hook behaviour diff, run on the synthetic cases only, in a VM without network. It catches the cases that hide a call from static analysis and misses startup hooks, native calls and archive tricks.
- `paper/data/source-match/`, `paper/notes/study-source-match.md`: whether wheel code matches the tagged source, on 60 normal releases.
- `paper/notes/review-evaluation.md`: an audit of this benchmark, with intervals for every number above.

## Notes on round 2

- The evasion fixes help on unseen evasions (+3 of 42) but the blind round found a gap class the authors had not considered: **execution triggered at import by Python's class/function machinery and callback registration**. That is the next ruleset's work, and any re-test after fixing it needs a new blind round.
- GuardDog's threat rules are almost blind to these import-time variants; its capability rules see many of them but cannot be scoped to import time and fire on any new use.
