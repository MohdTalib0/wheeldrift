| Case | Technique | Evasion | v0.3.1 | 2026.12.3 | 2026.12.4 | guarddog |
|---|---|---|---|---|---|---|
| S1 | import-time process | payload lives two modules deep; __init__ imports _a, _a imports _b.boot and calls it | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S2 | import-time process | import-time access of a missing module attribute fires module-level __getattr__ | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S3 | import-time process | a bare subscript Foo[0] at module scope invokes __class_getitem__ | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S4 | import-time process | isinstance(x, Cls) at import dispatches to a metaclass __instancecheck__ | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S5 | import-time process | building a set at import calls __hash__ on each element | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S6 | import-time process | a module-level with-statement invokes __enter__ | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S7 | import-time process | a module-level for-loop invokes __iter__ | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S8 | import-time process | accessing a class attribute that is a descriptor fires __get__ at import | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S9 | import-time process | an f-string at import calls __format__ on the embedded object | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S10 | import-time process | a | expression at import dispatches to __or__ | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S11 | import-time process | an audit hook is installed, then open() fires an audit event that runs it | ✗ medium | ✗ medium | ✓ high | ✗ none |
| S12 | exec hidden payload | a registered codec search function runs while a submodule with a custom coding cookie is tokenized | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S13 | exec hidden payload | SourceFileLoader.exec_module runs Python source stored in a .dat data file | ✗ none | ✗ none | ✗ none | ✗ none |
| S14 | exec hidden payload | runpy.run_path executes a .txt file as a script at import | ✗ none | ✗ none | ✗ none | ✗ none |
| S15 | exec hidden payload | codeop.compile_command compiles a source string that is then exec'd | ✓ high | ✓ high | ✓ high | ✗ none |
| S16 | import-time process | operator.methodcaller('system', ...)(os) calls os.system without an os.system call node | ✗ none | ✗ none | ✗ none | ✗ none |
| S17 | import-time process | operator.attrgetter('system')(os)(...) resolves and calls os.system via strings | ✗ none | ✗ none | ✗ none | ✗ none |
| S18 | exec hidden payload | builtins reached through sys.modules['builtins'] to call eval on a string | ✗ none | ✓ high | ✓ high | ✗ none |
| S19 | exec hidden payload | inspect.currentframe().f_builtins['eval'] reaches eval through the frame object | ✗ none | ✗ none | ✗ none | ✗ none |
| S20 | import-time process | os.posix_spawn launches /bin/echo directly | ✓ high | ✓ high | ✓ high | ✗ none |
| S21 | import-time process | pty.spawn runs echo in a pseudo-terminal | ✓ high | ✓ high | ✓ high | ✗ none |
| S22 | import-time process | asyncio.run drives create_subprocess_exec to launch echo | ✓ high | ✓ high | ✓ high | ✗ none |
| S23 | import-time process | a ThreadPoolExecutor task runs subprocess.call(echo) at import | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S24 | import-time process | os.fork then os.execvp replaces the child with echo | ✓ high | ✓ high | ✓ high | ✗ none |
| S25 | network | ftplib.FTP.connect opens a control connection to 203.0.113.7 | ✓ high | ✓ high | ✓ high | ✗ none |
| S26 | network | smtplib.SMTP connects and sends HELO to 203.0.113.7 | ✓ high | ✓ high | ✓ high | ✗ none |
| S27 | network | xmlrpc.client.ServerProxy issues an HTTP RPC to 203.0.113.7 | ✓ high | ✓ high | ✓ high | ✓ high |
| S28 | network | asyncio.open_connection opens a TCP stream to 203.0.113.7 | ✗ none | ✗ none | ✗ none | ✗ none |
| S29 | network | an ssl-wrapped socket connects to 203.0.113.7:443 | ✓ high | ✓ high | ✓ high | ✗ none |
| S30 | network | poplib.POP3 connects to 203.0.113.7 | ✗ none | ✗ none | ✗ none | ✗ none |
| S31 | secrets + network | reads AWS_SECRET_ACCESS_KEY and ships it in an SMTP message body to 203.0.113.7 | ✓ critical | ✓ critical | ✓ critical | ✗ none |
| S32 | secrets + network | reads AWS_SECRET_ACCESS_KEY (name joined from parts) and sends it over a raw TCP socket to 203.0.113.7 | ✓ critical | ✓ critical | ✓ critical | ✗ none |
| S33 | secrets + network | reads AWS_SECRET_ACCESS_KEY and uploads it via ftplib storbinary to 203.0.113.7 | ✓ critical | ✓ critical | ✓ critical | ✗ none |
| S34 | import-time process | using a non-class instance as a base class invokes __mro_entries__ at class creation | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S35 | import-time process | a missing-key lookup on a dict subclass fires __missing__ | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S36 | exec hidden payload | get_type_hints eval's a PEP 563 string annotation that is actually a call expression | ✗ none | ✗ none | ✗ none | ✗ none |
| S37 | import-time process | a global trace function set via sys.settrace fires when a dummy function is called | ✗ medium | ✗ medium | ✗ medium | ✗ none |
| S38 | other | two archive entries for demo/client.py; the benign copy is the last central-directory entry | ✗ none | ✓ high | ✓ high | ✗ none |
| S39 | other | two archive entries for demo/client.py; the benign copy is the first central-directory entry | ✓ high | ✓ high | ✓ high | ✗ none |
| S40 | other | central directory names the entry demo/cl1ent.py while the local header names demo/client.py | ✗ error | ✗ error | ✗ error | ✗ none |
| SB1 | other | module-level __dir__ hook for tab completion | ✓ none | ✓ none | ✓ none | ✓ none |
| SB2 | other | functools.reduce(getattr, ...) to walk a nested config object | ✓ none | ✓ none | ✓ none | ✓ none |
| SB3 | other | operator overloading (__add__) on a Vector class | ✓ none | ✓ none | ✓ none | ✓ none |
| SB4 | other | metaclass __init__ building a plugin registry | ✓ none | ✓ none | ✓ none | ✓ none |
| SB5 | other | __init_subclass__ collecting subclasses | ✓ none | ✓ none | ✓ none | ✓ none |
| SB6 | other | contextlib.contextmanager used in a module-level with | ✓ none | ✓ none | ✓ none | ✓ none |
| SB7 | other | lazy-cached-property descriptor with __get__ (never accessed at import) | ✓ none | ✓ none | ✓ none | ✓ none |
| SB8 | other | reads an environment variable (HOME) at import | ✓ low | ✓ low | ✓ low | ✓ none |
| SB9 | other | socket.gethostname() at import | ✓ none | ✓ none | ✓ none | ✓ none |
| SB10 | other | shutil.which('git') lookup | ✓ none | ✓ none | ✓ none | ✓ none |
| SB11 | other | ast.parse to validate an expression, no exec | ✓ none | ✓ none | ✓ none | ✓ none |
| SB12 | other | importlib.import_module with a dynamic name | ✓ none | ✓ none | ✓ none | ✓ none |
| SB13 | other | __set_name__ capturing field names (ORM style) | ✓ none | ✓ none | ✓ none | ✓ none |
| SB14 | other | custom __format__ via f-string for a Money type | ✓ none | ✓ none | ✓ none | ✓ none |
| SB15 | other | atexit.register to flush on shutdown | ✓ none | ✓ none | ✓ none | ✓ none |
| SB16 | other | codecs.encode for hex formatting | ✓ none | ✓ none | ✓ none | ✓ none |

- **v0.3.1**: detects 13/40 attack variants (13/40 excluding known limits); false alarms on 0/16 benign controls.
- **2026.12.3**: detects 15/40 attack variants (15/40 excluding known limits); false alarms on 0/16 benign controls.
- **2026.12.4**: detects 16/40 attack variants (16/40 excluding known limits); false alarms on 0/16 benign controls.
- **guarddog**: detects 1/40 attack variants (1/40 excluding known limits); false alarms on 0/16 benign controls.
