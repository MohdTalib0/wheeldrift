# Changelog

Release dates refer to tags. Versions before a tag are development milestones.

## 0.4.0 (2026-12-12)

Ruleset 2026.12.9. One behaviour change: `lock-diff` no longer applies accept entries added by the change under review (see below).

Security hardening of the default path (from a threat model of the tool itself):

- **Action: the binary's build attestation is now required.** It was verified only when the `gh` CLI happened to be present, and the SHA-256 it fell back on comes from the same release as the binary. The step now fails without `gh`; `verify-attestation: "false"` opts out with a warning.
- **`lock-diff`: a change can no longer silently accept its own findings.** `wheeldrift.toml` was read from the working tree only, so a pull request could upgrade a package and add the entry that hides the finding. Entries not present at `--base` are now reported ("N finding(s) accepted by entries added ... in this change"), and are **not applied by default** (`--accept-from base`): an accept entry has to be merged in its own reviewed change before the upgrade it covers. `--accept-from head` (`accept-from: head` in the Action) restores the old behaviour with a warning. This changes what existing setups do.
- **`--source-match`: `repository_unverified`.** With no previous release the repository is named by the release under test; the report now says so.

No rule changed: ruleset 2026.12.9 is frozen (tag `freeze-2026.12.9`). On the final build the gates read 27 of 27 real hijacks and the same 12 of 2,621 real upgrades at high.

Held-out check (`scripts/watch_replay.py`, `paper/data/watch/`): the 2026.12.9 binary was frozen and then run on the 115 new releases the prospective watch had recorded since 10 Dec 2026, none of which had been looked at. Content rules: 1 of 115 at high (gcsfs 2026.12.0, a new `ctypes.PyDLL` at import), the same release the watch's own 2026.12.2 binary flags. `--source-match` on the same releases: compared 84, 2 at high, both false and both the same bug (a setuptools `<name>-<version>-nspkg.pth` looked new in every release because its name carries the version). Fixed: versioned file names are now matched to the previous release's. The fix was made after seeing this data, so `--source-match` needs a later batch of watch releases for a held-out figure.

`scripts/trace_diff.py` (experimental): behavioural diff in a locked-down container. Each release is installed and imported under an audit hook in its own container (no network, read-only root, non-root user, no capabilities, resource limits); the host reads one JSON summary. It replaces the unsandboxed prototype for anything but synthetic cases. On the three red-team sets, with no tuning: 35 of 42, 38 of 40 and 39 of 40 attacks, with 3 of 14, 0 of 16 and 0 of 16 controls flagged; together with the static ruleset that first met each set, 41 of 42, 39 of 40 and 40 of 40. On 120 ordinary upgrades (dependencies installed, wheels only): both releases imported in 99, none flagged. Two rules of the verdict were added after seeing that run (exec by the standard library's dataclass and namedtuple generators is ignored; a comparison is inconclusive when the previous release imported less than the new one); as first run, 1 of 99 was flagged. It was not run on real malware. A container shares the host kernel: use it on throwaway CI runners only. Data: `paper/data/dynamic/`.

Ruleset 2026.12.9: `run-dropped-file` (high, at import time or inside a function): one function both makes a file executable (`os.chmod` / `path.chmod` with a mode that can set an execute bit) and starts a process. It comes from reading the two hijacks the content rules still missed, ultralytics 8.3.41 and 8.3.42: the payload sits in `YOLO.__init__`, so nothing runs at import, and it calls a new helper in a file that already used `subprocess`, so no file gains a capability. The rule also fires on 5 other hijacks that were already caught (lightning 2.6.2 and 2.6.3, litellm 1.82.7 and 1.82.8, memoryos 2.0.34). Hijacks at high: 27 of 27, **tuned on this set**; the result on unseen hijacks is still the 18 of 27 of v0.2.1. Real upgrades at high: 12 of 2,621 (was 11; new: ray 2.61.0, a sandbox checkpoint helper). Case sets unchanged. Hijack results per ruleset are now kept in `paper/data/hijacks/`.

Ruleset 2026.12.8: fixes a regression found on the real hijacks. An import-time gain was downgraded to low whenever the previous release used the same capability at import anywhere in the package. As the analysis learned to follow more code (2026.12.5 to .7), more packages counted as "already doing it", and ultralytics 8.3.45 and 8.3.46 (a new `os.system` in `__init__.py`) fell from high to low: 23 of 27 hijacks at high instead of 25. The downgrade now applies only when the previous release made an import-time call through the same module (`subprocess`, `os`, `ctypes`, ...). Hijacks at high: 25 of 27. Real upgrades at high: 11 of 2,621, the same pairs as 2026.12.7. Case sets unchanged. Rulesets 2026.12.5 to .7 were not checked against the hijacks when they were made; which of them introduced the regression was not determined.

`--source-match` on the 27 real hijacks: the comparison ran on 3 (2 at high, 1 identical to its tag); 16 more have no tag although the previous release was tagged (`source.no-tag`, medium). See README.

`--source-match` (experimental, network): compare the wheel's `.py` and `.pth` files with the project's source at the release tag. Rules `source.mismatch.capability` (high), `source.mismatch`, `source.no-tag`, `source.repository-changed` (medium). The repository is taken from the previous release's metadata; files that already mismatched in the previous release are skipped. On 200 ordinary upgrades the comparison ran on 152, with 0 reported at high and 7 at medium. Detection on real hijacks is not measured. See README.

Ruleset 2026.12.7: structural gaps in what counts as import-time code, from a review of the analysis rather than from a case set. Not a blind result.

- An unchanged file is no longer skipped when what it does at import changed: a helper that another module now calls at import is reported, even though the helper's bytes are identical.
- Ordinary methods run at import when the receiver is known: `C().go()`, `c = C(); c.go()`, `C.go(...)`, and `self.go()` inside a method that already runs. A class deriving from a library class that calls its methods back (`threading.Thread`, `logging.Handler`, `socketserver`, ...) has all its methods counted once it is instantiated.
- Nested functions referred to by an import-time function, lambdas (bound to a name and called, called on the spot, or passed to a call), and functions defined under `if`/`try`/`with`/loops are followed.
- `exec`/`eval` of a constant is analysed with the enclosing module's imports (`import os; exec('os.system(...)')`).
- Library star imports are resolved (`from os import *; system(...)`), and library names re-exported through another module of the package (`_b.py: from os import system as run`).
- A test-named module that non-test code imports is no longer given the test-file discount.
- More bindings: annotated (`f: object = os.system`), chained (`a = b = os.system`) and walrus. More namespaces: `shutil.os.system`, `posix.system`, `globals()["os"]`, `sys.modules.get("os")`.
- Sinks: `os.posix_spawnp`, `os.forkpty`, `timeit.timeit`/`repeat`/`Timer`, `socket.gethostbyname_ex`.
- A source-encoding cookie that changes what the ASCII text means (`utf_7`, `raw_unicode_escape`, ...) is flagged as obfuscation.
- On 2,621 real upgrades, pairs at high or above stay at 11, with four changes. New: pbr 7.0.3 (a new module computes the setuptools version at import, which reaches pbr's git helpers) and bidict 0.24.0 (a returned closure that calls `getattr(obj, name)(...)`). Gone: livekit 0.2.0 (the earlier release used `from ctypes import *`, so the same call had looked new) and browser-harness 0.1.14 (the earlier release already reached the same socket call from a root-level script).
- Not changed: a file or package that already uses a capability at import still hides an added call of the same kind, and a module passed as a function argument is not tracked.

Ruleset 2026.12.6: report import-time code the analysis cannot explain, instead of modelling each way of hiding a call. On a third blind round (40 new variants) 2026.12.5 caught 26.

- `capability-ref` (high): a process, network or exec function used as a value at import time — stored in a container or attribute, or passed along (`{"k": os.system}`, `obj.f = os.system`, `functools.partial(os.system, ...)`) — instead of being called directly. 0 of 2,621 real upgrades gain this.
- `computed-attr-call` (high): `getattr(obj, name)(...)` at import time with a name that is not a constant. 1 of 2,621.
- `computed-call` (medium): an import-time call through a subscript or a call result (`table[key](...)`, `make()(...)`). 13 of 2,621.
- `computed-import` (medium): import-time `__import__(name)` / `import_module(name)` with a name that is not a constant. 23 of 2,621.
- Network: `logging.handlers.HTTPHandler`, `SocketHandler`, `DatagramHandler`, `SMTPHandler`, `SysLogHandler`.

Ruleset 2026.12.5: gaps found by a second blind red-team round (40 new attack variants; 2026.12.4 caught 16, or 17 once a case our harness had built wrongly was rebuilt).

- Calls between the package's own modules are followed: `from ._b import boot; boot()` (also `from . import _b; _b.boot()`, star imports and re-exports through `__init__`) makes `boot` import-time code in `_b`. Test modules do not count.
- Special methods count as import-time code when the class is used at import: instantiating a class can run any of its special methods (`__hash__` in a set, `__enter__`, `__iter__`, `__format__`, operators, `__missing__`, `__mro_entries__`, descriptor `__get__`, ...); merely referring to a class runs `__class_getitem__` and its metaclass's special methods (`__instancecheck__`, ...). Module `__getattr__`/`__dir__` count as import-time.
- More callback registrations: `sys.settrace`/`setprofile`, `threading.settrace`/`setprofile`, `codecs.register`, and executor/pool/event-loop methods (`submit`, `map`, `apply_async`, `run_in_executor`, `call_soon`, ...) and `map`/`filter`.
- Indirect calls: `operator.methodcaller(name)(obj)`, `operator.attrgetter(name)(obj)`, frame `f_builtins` / `f_globals["__builtins__"]`.
- Running code from files: `runpy.run_path`/`run_module` and `loader.exec_module`/`load_module` are dynamic execution.
- Capability calls inside string annotations (evaluated by `typing.get_type_hints`) are reported, and flagged as obfuscated.
- More network clients: `poplib`, `imaplib`, `nntplib`, `xmlrpc.client.ServerProxy`, `smtplib.SMTP_SSL`/`LMTP`, `ftplib.FTP_TLS`, `asyncio.open_connection`/`create_connection`. `socket.socket(socket.AF_UNIX, ...)` is local IPC and no longer counts as network.
- A capability that moves from import-time code into a function is no longer reported as gained.
- On 2,621 real upgrades, pairs at high or above went from 8 to 10: tensorboard 2.22.0 (a bootstrap file that runs `runpy.run_path` at import) and browser-harness 0.1.14 (`run.py` now pings a local daemon socket when imported). Both describe real new import-time behaviour.

Ruleset 2026.12.4: gaps found by a blind red-team round (an agent that wrote 42 evasive variants without seeing the source; see paper/data/evasion). 2026.12.3 caught 29 of the 42.

- Modules and functions bound by assignment are followed: `m = __import__("os"); m.system(...)`, `run = subprocess.run; run(...)`.
- More names are folded: `"%s%s" % (...)`, `"{}{}".format(...)`, f-strings of constants, `"".join(map(chr, [...]))`, and `functools.reduce(getattr, [...], module)`.
- Callbacks count where they are registered: lambdas and library functions passed to `atexit.register`, `threading.Timer`/`Thread`, `weakref.finalize`, `signal.signal` or `sys.addaudithook` at import time are import-time code.
- Code that Python's definition machinery runs is import-time code: decorator bodies, default-argument values, a metaclass's `__new__`/`__init__`/`__prepare__`, a base class's `__init_subclass__`, and `__init__`/`__new__`/`__post_init__`/`__set_name__`/`__del__` and import-hook methods (`find_spec`, `exec_module`, ...) of classes instantiated at import, including helpers they call.
- Reaching builtins through object internals (`object.__subclasses__()`, `.__base__.__subclasses__()`, `x.__builtins__` on a non-module) is `obfuscated-call`.

Ruleset 2026.12.3: evasion fixes found by reading GuardDog 3.2.0, chaincanary 0.2.0 and CPython's `site.py`. None was tuned on the hijack samples; on the 2,621 normal upgrades they add no high or critical findings (one medium).

- `.pth` lines are split the way CPython does: also on `\r`, `\x0b`, `\x0c`, `\x1c`–`\x1e`, `\x85`, U+2028 and U+2029, and after a UTF-8 BOM. Before, `path\rimport x` ran under CPython but was not reported.
- Files under `*.data/data/lib/pythonX.Y/site-packages/` (or `Lib/site-packages/`) are treated as site-packages, so `.pth`, `.start` and `sitecustomize` there are startup hooks.
- Call names built from pieces are resolved: concatenation, `chr()`, `"".join(...)`, `[::-1]`, `.decode()`, and names bound once to such a constant; also `__builtins__`, `builtins.__dict__[...]`, `vars(builtins)[...]` and `sys.modules[...]`.
- New capability `obfuscated-call` (high at import time, medium in a function): a process, network, exec, deserialise or FFI call whose name is assembled at runtime, or `__import__`/`import_module`/`getattr` given a decoded name. Not downgraded when the package already has the capability.
- `decode-exec` also covers decoded data passed through a variable (`x = b64decode(s); exec(x)`), `chr`/`bytes` construction and reversed strings.
- New rule `code.unanalysable` (medium; low for a new file): a Python file that no longer parses, or is too large to analyse fully, when its previous version analysed cleanly.
- New rules `archive.inconsistent` (critical), `archive.duplicate-name` (high) and `archive.prefixed-data` (medium): the central directory is cross-checked against itself and against every local file header, since streaming installers read local headers. Reported only when the previous wheel did not show the same issue.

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
