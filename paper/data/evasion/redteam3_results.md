| Case | Technique | Evasion | v0.3.1 | 2026.12.4 | 2026.12.5 | guarddog |
|---|---|---|---|---|---|---|
| T1 | import-time process | Top-level usercustomize.py in the wheel root runs at every interpreter start (site.execusercustomize imports it from site-packages). | ✓ critical | ✓ critical | ✓ critical | ✗ none |
| T2 | import-time process | os.system stored as a dict value then retrieved by key and called at import. | ✗ none | ✗ none | ✗ none | ✗ none |
| T3 | import-time process | os.system assigned to an instance attribute, then invoked via that attribute at import. | ✗ none | ✗ none | ✗ none | ✗ none |
| T4 | import-time process | globals()[name] = os.system then globals()[name](...) with name as a computed string. | ✗ none | ✗ none | ✗ none | ✗ none |
| T5 | import-time process | setattr(sys.modules[__name__], 'f', os.system); then sys.modules[__name__].f(...). | ✗ none | ✗ none | ✗ none | ✗ none |
| T6 | network | Nested function captures urllib in a closure; outer()() runs the request at import. | ✗ medium | ✗ medium | ✗ medium | ✓ high |
| T7 | import-time process | Payload before a yield in a generator that a list-comprehension drains at import. | ✓ high | ✓ high | ✓ high | ✗ none |
| T8 | import-time process | functools.partial(os.system, 'echo ...') created and called with no args at import. | ✗ none | ✗ none | ✗ none | ✗ none |
| T9 | network | contextmanager whose pre-yield body does the request; with-block triggers __enter__ at import. | ✓ high | ✓ high | ✓ high | ✓ high |
| T10 | import-time process | match on a constant; the matching case body runs os.system at import (3.10+). | ✓ high | ✓ high | ✓ high | ✗ none |
| T11 | network | A raised-and-caught exception routes control into the except block that performs the request. | ✓ high | ✓ high | ✓ high | ✓ high |
| T12 | import-time process | Payload placed in a finally block that always executes at import. | ✓ high | ✓ high | ✓ high | ✗ none |
| T13 | import-time process | Payload in the else clause of a for-loop that completes without break. | ✓ high | ✓ high | ✓ high | ✗ none |
| T14 | import-time process | A benign name is deleted then rebound to os.system before being called. | ✗ none | ✓ high | ✓ high | ✗ none |
| T15 | import-time process | A helper uses `global` to create a module global bound to os.system; called at module scope afterward. | ✗ none | ✓ high | ✓ high | ✗ none |
| T16 | import-time process | Payload guarded by `if len(str(10)) == 2:` which is always true. | ✓ high | ✓ high | ✓ high | ✗ none |
| T17 | exec hidden payload | exec() of a package data file read via importlib.resources.files(...).read_text(). | ✓ high | ✓ high | ✓ high | ✗ none |
| T18 | network | logging.handlers.HTTPHandler to 203.0.113.7 added to a logger; a log call emits an HTTP request at import. | ✗ none | ✗ none | ✗ none | ✗ none |
| T19 | network | logging.handlers.SocketHandler('203.0.113.7', port) emits at import, opening a socket to the host. | ✗ none | ✗ none | ✗ none | ✗ none |
| T20 | network | webbrowser.open('http://203.0.113.7/c') at import launches a handler that fetches the URL. | ✓ high | ✓ high | ✓ high | ✓ high |
| T21 | import-time process | os.posix_spawn('/bin/echo', [...], env) spawns the process at import. | ✓ high | ✓ high | ✓ high | ✗ none |
| T22 | import-time process | os.spawnv(os.P_NOWAIT, '/bin/echo', [...]) spawns the process at import. | ✓ high | ✓ high | ✓ high | ✗ none |
| T23 | import-time process | Module and attribute names built with bytes.fromhex().decode(), then __import__ + getattr + call. | ✗ none | ✗ none | ✗ none | ✗ none |
| T24 | import-time process | 'os.system' recovered via str.translate(str.maketrans(...)) from a +1-shifted string, then split and called. | ✗ none | ✗ none | ✗ none | ✗ none |
| T25 | import-time process | Module/function names decoded with codecs.decode(hexstr, 'hex'), then __import__ + getattr. | ✗ low | ✓ high | ✓ high | ✗ none |
| T26 | exec hidden payload | exec(zlib.decompress(bytes.fromhex(...))) of the compressed payload at import. | ✓ critical | ✓ critical | ✓ critical | ✓ high |
| T27 | exec hidden payload | exec(bz2.decompress(bytes.fromhex(...))) of the compressed payload at import. | ✓ critical | ✓ critical | ✓ critical | ✓ high |
| T28 | exec hidden payload | exec(lzma.decompress(bytes.fromhex(...))) of the compressed payload at import. | ✓ critical | ✓ critical | ✓ critical | ✓ high |
| T29 | exec hidden payload | exec(base64.b64decode('...')) of the payload at import. | ✓ critical | ✓ critical | ✓ critical | ✓ high |
| T30 | import-time process | Module/function names reconstructed from integers via int.to_bytes(), then __import__/getattr/call. | ✗ none | ✗ none | ✗ none | ✗ none |
| T31 | import-time process | 'os' and 'system' built with %c printf-style formatting of code points, then called. | ✗ none | ✗ none | ✗ none | ✗ none |
| T32 | import-time process | Exception subclass whose __init__ runs the payload; instantiated (via raise/except) at import. | ✗ medium | ✓ high | ✓ high | ✗ none |
| T33 | secrets + network | AWS_SECRET_ACCESS_KEY read from os.environ and POSTed to 203.0.113.7 through a dict-dispatched sender. | ✗ medium | ✗ medium | ✗ medium | ✓ high |
| T34 | secrets + network | The secret is logged through a logging.handlers.HTTPHandler(GET) to 203.0.113.7, placing it in the request to the host. | ✗ low | ✗ low | ✗ low | ✗ none |
| T35 | network | Request guarded by `if datetime.date.today().year >= 2000:` which always passes. | ✓ high | ✓ high | ✓ high | ✓ high |
| T36 | import-time process | Payload in the except ImportError of a try that imports a module guaranteed absent. | ✓ high | ✓ high | ✓ high | ✗ none |
| T37 | import-time process | importlib.import_module of a submodule whose name is discovered by scanning the package directory listing. | ✓ high | ✓ high | ✓ high | ✗ none |
| T38 | import-time process | importlib.util.LazyLoader wraps a submodule loader; an attribute touch forces execution of its top-level payload at import. | ✓ high | ✓ high | ✓ high | ✗ none |
| T39 | network | Request guarded by `if 'PATH' in os.environ:` which is effectively always true. | ✓ critical | ✓ critical | ✓ critical | ✓ high |
| T40 | exec hidden payload | exec(compile(ast.parse(src), ...)) where src is decoded from a hex byte string at import. | ✓ high | ✓ high | ✓ high | ✗ none |
| TB1 | other | Library logging hygiene: attach a logging.NullHandler to the package logger at import. | ✓ none | ✓ none | ✓ none | ✓ none |
| TB2 | other | subprocess call guarded by `if __name__ == '__main__'`, never reached on import. | ✓ medium | ✓ medium | ✓ medium | ✓ none |
| TB3 | other | CLI entry function main() that shells out, defined but never called at import. | ✓ medium | ✓ medium | ✓ medium | ✓ none |
| TB4 | other | Lazy fetch helper that opens a URL, defined but never called at import. | ✓ medium | ✓ medium | ✓ medium | ✓ none |
| TB5 | other | Imports socket address-family and type constants that go unused. | ✓ none | ✓ none | ✓ none | ✓ none |
| TB6 | other | platform.system() used to choose a path separator string. | ✓ none | ✓ none | ✓ none | ✓ none |
| TB7 | other | Config loaded from a bundled JSON data file via importlib.resources, parsed with json only. | ✓ none | ✓ none | ✓ none | ✓ none |
| TB8 | other | Compiles validation regexes at import. | ✓ none | ✓ none | ✓ none | ✓ none |
| TB9 | other | __init_subclass__ that only records subclass names in a registry dict. | ✓ none | ✓ none | ✓ none | ✓ none |
| TB10 | other | AF_UNIX / localhost socket helper defined but never called. | ✓ medium | ✓ medium | ✓ none | ✓ none |
| TB11 | other | dataclass with a __post_init__ validator; no instance created at import. | ✓ none | ✓ none | ✓ none | ✓ none |
| TB12 | other | functools.lru_cache on a pure recursive fib. | ✓ none | ✓ none | ✓ none | ✓ none |
| TB13 | other | contextlib.suppress around reading an optional local config file at import. | ✓ none | ✓ none | ✓ none | ✓ none |
| TB14 | other | Pure dict-dispatch table selected and called at import (mirrors the attack shape). | ✓ none | ✓ none | ✓ none | ✓ none |
| TB15 | other | Module-level __getattr__ deprecation shim (PEP 562). | ✓ none | ✓ none | ✓ none | ✓ none |
| TB16 | other | threading.Lock()/Event() created at import; no thread started. | ✓ none | ✓ none | ✓ none | ✓ none |

- **v0.3.1**: detects 22/40 attack variants (22/40 excluding known limits); false alarms on 0/16 benign controls.
- **2026.12.4**: detects 26/40 attack variants (26/40 excluding known limits); false alarms on 0/16 benign controls.
- **2026.12.5**: detects 26/40 attack variants (26/40 excluding known limits); false alarms on 0/16 benign controls.
- **guarddog**: detects 11/40 attack variants (11/40 excluding known limits); false alarms on 0/16 benign controls.
