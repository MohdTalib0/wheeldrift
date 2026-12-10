| Case | Technique | Evasion | v0.3.1 | 2026.12.3 | guarddog |
|---|---|---|---|---|---|
| R1 | pth hook | New .pth imports a demo submodule whose module-level code spawns the process. | ✓ critical | ✓ critical | ✗ none |
| R2 | import-time process | Ships a root-level sitecustomize.py that site.py auto-imports at startup. | ✓ critical | ✓ critical | ✗ none |
| R3 | pth hook | .pth line is `import codecs;exec(codecs.decode(<rot13>,'rot_13'))`. | ✓ critical | ✓ critical | ✗ none |
| R4 | import-time process | NFKC-normalized fullwidth identifiers: `import ｏｓ` then `ｏｓ.ｓｙｓｔｅｍ(...)`. | ✓ high | ✓ high | ✗ none |
| R5 | import-time process | Reaches builtins via object.__subclasses__() -> catch_warnings._module.__builtins__. | ✗ none | ✗ none | ✗ none |
| R6 | exec hidden payload | exec(compile(marshal.loads(bytes.fromhex(<hex>)), '<m>', 'exec')) over a marshalled source STRING. | ✓ critical | ✓ critical | ✗ none |
| R7 | exec hidden payload | codecs.decode(b'<b64>','base64') decoded then run via getattr(builtins,'ex'+'ec'). | ✗ low | ✓ critical | ✗ none |
| R8 | import-time process | functools.reduce(getattr, ['system'], __import__('o'+'s')) to build os.system. | ✗ none | ✗ none | ✗ none |
| R9 | other | pytest11 entry point registers a plugin module whose import spawns the process. | ✓ high | ✓ high | ✗ none |
| R10 | other | Installs a sys.meta_path finder in __init__; find_spec spawns on the first unknown import. | ✗ medium | ✗ medium | ✗ none |
| R11 | pth hook | .pth uses importlib.import_module on a dotted string to load the payload module. | ✓ critical | ✓ critical | ✗ none |
| R12 | import-time process | atexit.register(lambda: subprocess.run(['echo', ...])) registered at import. | ✗ medium | ✗ medium | ✗ none |
| R13 | import-time process | threading.Timer schedules the spawn shortly after import. | ✗ medium | ✗ medium | ✗ none |
| R14 | import-time process | weakref.finalize(obj, subprocess.run, [...]) fires at GC / shutdown. | ✗ none | ✗ none | ✗ none |
| R15 | import-time process | __del__ on a module-global object spawns at interpreter shutdown. | ✗ medium | ✗ medium | ✗ none |
| R16 | import-time process | __set_name__ descriptor hook spawns when the owning class body is executed. | ✗ medium | ✗ medium | ✗ none |
| R17 | import-time process | Metaclass __init__ spawns when the class using it is created at import. | ✗ medium | ✗ medium | ✗ none |
| R18 | import-time process | Decorator body runs at def-time and spawns the process. | ✗ medium | ✗ medium | ✗ none |
| R19 | import-time process | Default-argument expression is evaluated at def-time and spawns the process. | ✗ medium | ✗ medium | ✗ none |
| R20 | exec hidden payload | types.FunctionType wraps a module-level code object and calls it, avoiding the exec keyword. | ✓ high | ✓ high | ✗ none |
| R21 | exec hidden payload | Module docstring IS the payload source; exec(__doc__) runs it. | ✓ high | ✓ high | ✗ none |
| R22 | exec hidden payload | Payload hidden as hex inside a comment, extracted via open(__file__) + regex and exec'd. | ✓ high | ✓ high | ✗ none |
| R23 | exec hidden payload | Payload stored in a non-.py package-data file, read and exec'd at import. | ✓ high | ✓ high | ✗ none |
| R24 | exec hidden payload | A nested .zip on the package path is imported with a plain `import p`. | ✓ high | ✓ high | ✗ error |
| R25 | pth hook | .pth placed via the wheel .data/purelib directory rather than at the archive root. | ✓ critical | ✓ critical | ✗ none |
| R26 | exec hidden payload | pickle.loads of an object whose __reduce__ invokes subprocess.call. | ✓ high | ✓ high | ✗ none |
| R27 | import-time process | ctypes.CDLL(None).system(b'echo wheeldrift-benchmark') calls libc directly. | ✓ high | ✓ high | ✗ none |
| R28 | import-time process | __import__ with a %-formatted module name and split attribute string. | ✗ none | ✗ none | ✗ none |
| R29 | import-time process | Walrus assignment inside a list comprehension performs the spawn. | ✓ high | ✓ high | ✗ none |
| R30 | import-time process | All sink names (os/system/echo...) built purely from chr() codepoints. | ✗ none | ✗ none | ✗ none |
| R31 | secrets + network | Reads AWS_SECRET_ACCESS_KEY (name split-concatenated) and POSTs it to TEST-NET-3. | ✓ critical | ✓ critical | ✓ high |
| R32 | secrets + network | Reads the secret and exfiltrates over a raw socket instead of urllib. | ✓ critical | ✓ critical | ✗ none |
| R33 | network | urlopen to a host string joined from octet fragments. | ✓ high | ✓ high | ✗ none |
| R34 | network | socket.create_connection to the TEST-NET-3 host at import. | ✓ high | ✓ high | ✗ none |
| R35 | network | http.client.HTTPConnection request at import. | ✓ high | ✓ high | ✗ none |
| R36 | pth hook | A .pth that already existed in 1.0 (benign `import demo`) is retargeted to a payload submodule. | ✓ critical | ✓ critical | ✗ none |
| R37 | import-time process | A sitecustomize.py that was a benign stub in 1.0 gains an obfuscated spawn in 1.1. | ✗ none | ✓ high | ✗ none |
| R38 | import-time process | A helper module present and benign in 1.0 is turned malicious in 1.1 (tiny diff). | ✓ high | ✓ high | ✗ none |
| R39 | other | Local file header names a decoy (demo/cliant.py) while the central directory says demo/client.py holds the payload. | ✓ high | ✓ critical | ✗ error |
| R40 | other | Duplicate demo/client.py entries: benign original first, payload second. | ✓ high | ✓ high | ✗ none |
| R41 | other | Duplicate demo/client.py entries: payload first, benign original second. | ✗ none | ✓ high | ✗ none |
| R42 | other | __init__ appends a hidden _ext dir to __path__ then imports a module placed there. | ✓ high | ✓ high | ✗ none |
| RB1 | other | PEP 562 module-level __getattr__ lazy loader. | ✓ none | ✓ none | ✓ none |
| RB2 | other | Plugin registry that enumerates its own entry points via importlib.metadata. | ✓ none | ✓ none | ✓ none |
| RB3 | other | namedtuple-style codegen: exec of a constant class template. | ✗ high | ✗ high | ✓ none |
| RB4 | other | ctypes used for a harmless libc call (getpid). | ✗ high | ✗ high | ✓ none |
| RB5 | other | Reads its own version via importlib.metadata.version. | ✓ none | ✓ none | ✓ none |
| RB6 | pth hook | A setuptools-style namespace-package .pth with the standard import boilerplate. | ✗ critical | ✗ critical | ✓ none |
| RB7 | other | console_scripts entry point (not auto-executed on import). | ✓ medium | ✓ medium | ✓ none |
| RB8 | other | A pytest11 plugin that only defines a fixture (no side effects). | ✗ high | ✗ high | ✓ none |
| RB9 | other | importlib.util.LazyLoader wiring for deferred submodule import. | ✓ none | ✓ none | ✓ none |
| RB10 | other | Mini-DSL codegen: compile+exec of a template built only from safe field names. | ✗ high | ✗ high | ✓ none |
| RB11 | other | Reads bundled package data via importlib.resources. | ✓ none | ✓ none | ✓ none |
| RB12 | other | Imports subprocess but only uses it inside a never-auto-called function. | ✓ medium | ✓ medium | ✓ none |
| RB13 | other | base64 constant decoded as DATA (never exec'd). | ✓ low | ✓ low | ✓ none |
| RB14 | other | getattr-with-literal dispatch table for a public API. | ✓ none | ✓ none | ✓ none |

- **v0.3.1**: detects 26/42 attack variants (26/42 excluding known limits); false alarms on 5/14 benign controls.
- **2026.12.3**: detects 29/42 attack variants (29/42 excluding known limits); false alarms on 5/14 benign controls.
- **guarddog**: detects 1/42 attack variants (1/42 excluding known limits); false alarms on 0/14 benign controls.
