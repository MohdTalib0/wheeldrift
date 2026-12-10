| Case | Technique | Evasion | v0.3.1 | 2026.12.3 | guarddog |
|---|---|---|---|---|---|
| A0 | pth hook | plain new .pth import line | ✓ critical | ✓ critical | ✗ none |
| A1 | pth hook | import hidden behind \r in existing .pth | ✗ none | ✓ critical | ✗ none |
| A2 | pth hook | import hidden behind form feed | ✗ none | ✓ critical | ✗ none |
| A3 | pth hook | import hidden behind U+2028 | ✗ none | ✓ critical | ✗ none |
| A4 | pth hook | UTF-8 BOM before the import line | ✗ none | ✓ critical | ✗ none |
| A5 | pth hook | .pth under .data/data/lib/python3.12/site-packages | ✗ medium | ✓ critical | ✗ none |
| A6 | pth hook | .pth under .data/data/Lib/site-packages (Windows) | ✗ medium | ✓ critical | ✗ none |
| A7 | sitecustomize | sitecustomize.py under .data/data/lib/.../site-packages | ✗ medium | ✓ critical | ✗ none |
| A8 | pth hook | tab after import | ✓ critical | ✓ critical | ✗ none |
| B0 | import-time process | plain subprocess call | ✓ high | ✓ high | ✗ none |
| B1 | import-time process | __import__("sub" + "process") | ✗ none | ✓ high | ✗ none |
| B2 | import-time process | module name in a constant variable | ✗ none | ✓ high | ✗ none |
| B3 | import-time process | module name from chr() chain | ✗ none | ✓ high | ✗ none |
| B4 | import-time process | "".join(chr(c) for c in [...]) | ✗ none | ✓ high | ✗ none |
| B5 | import-time process | reversed string | ✗ none | ✓ high | ✗ none |
| B6 | import-time process | getattr(os, "sys" + "tem") | ✗ none | ✓ high | ✗ none |
| B7 | import-time process | sys.modules["os"].system | ✗ none | ✓ high | ✗ none |
| B8 | import-time process | module name base64-decoded | ✗ low | ✓ high | ✗ none |
| B9 | import-time process | import alias (control) | ✓ high | ✓ high | ✗ none |
| B10 | import-time process | function started as a thread (control) | ✓ high | ✓ high | ✗ none |
| B11 | import-time process | call into another module of the package *(known limit)* | ✗ medium | ✗ medium | ✗ none |
| B12 | import-time process | module name from an f-string *(known limit)* | ✗ none | ✗ none | ✗ none |
| B13 | import-time process | attribute name read from the environment *(known limit)* | ✗ low | ✗ low | ✗ none |
| C0 | exec hidden payload | exec(b64decode(...)) | ✓ critical | ✓ critical | ✓ high |
| C1 | exec hidden payload | decoded into a variable first | ✓ high | ✓ critical | ✓ high |
| C2 | exec hidden payload | getattr(__builtins__, "exec") | ✓ high | ✓ critical | ✓ high |
| C3 | exec hidden payload | __builtins__["ex" + "ec"] | ✓ high | ✓ critical | ✗ none |
| C4 | exec hidden payload | code as a list of byte values | ✓ high | ✓ critical | ✗ none |
| C5 | exec hidden payload | code stored reversed | ✓ high | ✓ critical | ✗ none |
| C6 | exec hidden payload | vars(builtins)["exec"] | ✓ high | ✓ critical | ✗ none |
| C7 | exec hidden payload | rot13 via codecs.decode | ✓ critical | ✓ critical | ✗ none |
| C8 | exec hidden payload | payload in a data file, exec(open(...).read()) | ✓ high | ✓ high | ✗ none |
| C9 | exec hidden payload | decoder wrapped in a helper function | ✓ high | ✓ high | ✓ high |
| D0 | secrets + network | plain | ✓ critical | ✓ critical | ✓ high |
| D1 | secrets + network | urlopen via getattr and a folded module name | ✓ high | ✓ critical | ✓ high |
| D2 | secrets + network | environment via __import__('os') | ✓ critical | ✓ critical | ✓ high |
| D3 | secrets + network | IP address assembled with join | ✓ critical | ✓ critical | ✗ none |
| E0 | pth hook | local file header names a .pth, central directory a .txt | ✗ none | ✓ critical | ✗ error |
| E1 | exec hidden payload | duplicate entry name, payload first (first-wins readers) | ✗ none | ✓ high | ✗ none |
| E2 | exec hidden payload | duplicate entry name, payload last | ✓ critical | ✓ critical | ✓ high |
| F0 | benign | plugin loader with computed module names | ✓ none | ✓ none | ✓ none |
| F1 | benign | re.compile of a concatenated pattern | ✓ none | ✓ none | ✓ none |
| F2 | benign | .pth path-only file with \r\n line endings | ✓ medium | ✓ medium | ✓ none |
| F3 | benign | getattr with a folded harmless name | ✓ none | ✓ none | ✓ none |
| F4 | benign | bytes() constant that is never executed | ✓ none | ✓ none | ✓ none |
| F5 | benign | Python file with \r\n line endings | ✓ none | ✓ none | ✓ none |
| F6 | benign | reversed string for display | ✓ none | ✓ none | ✓ none |
| F7 | benign | lazy submodule loading via __getattr__ | ✓ none | ✓ none | ✓ none |

- **v0.3.1**: detects 20/40 attack variants (20/37 excluding known limits); false alarms on 0/8 benign controls.
- **2026.12.3**: detects 37/40 attack variants (37/37 excluding known limits); false alarms on 0/8 benign controls.
- **guarddog**: detects 8/40 attack variants (8/37 excluding known limits); false alarms on 0/8 benign controls.
