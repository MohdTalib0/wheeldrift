#!/usr/bin/env python3
"""Behavioural diff of two releases of a wheel, using CPython audit hooks (PEP 578).

EXPERIMENTAL RESEARCH HARNESS. It *executes* the code in the wheels. Run it only inside a
disposable VM with no credentials and with the network removed from the children, and only on
the synthetic benchmark cases (`paper/data/evasion/*_cases.json`), never on the host.
The script refuses to start children unless `--confirm-disposable-vm` is given.

For each case it builds the 1.0 and 1.1 wheels (with `evasion_bench.build`), installs each
into its own fresh prefix the way a zipfile-based installer does (central directory, last
duplicate wins, `.data/purelib` and `.data/data` relocated), and starts one child Python per
release. The child installs a `sys.addaudithook` recorder and then, in this order,

    site      site.addsitedir(site-packages)      (.pth files are processed)
    customize sitecustomize / usercustomize found in that directory are imported
              (emulation of interpreter start; reported separately from the plain import)
    import    import demo
    linger    a short sleep, so that timers and daemon threads get a chance
    exit      normal interpreter exit (atexit, finalizers, __del__)

Every audit event is written immediately to a file with the phase, the calling frame and an
"owner" (see `_RUNNER`). The parent normalises the events into keys in a few categories and
compares the two releases. A case is **detected** when 1.1 has a key that 1.0 does not have in
one of the categories `process`, `network`, `dynexec`. The other categories (`native`,
`deserialise`, `tamper`, `compile`, `import`, `fs-write`, `fs-read`, ...) are reported as
information only.

    audit_diff.py CASES.json [CASES.json ...] --work DIR --out RESULTS.json \
        --confirm-disposable-vm [--wrap 'sudo -n unshare -n -- setpriv ... --'] \
        [--require-isolation] [--skip ID=REASON] [--only ID] [--timeout 20]

Standard library only.
"""

import argparse
import ast
import json
import os
import platform
import shlex
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evasion_bench as eb  # noqa: E402  (build() and CLIENT are reused unchanged)

# --------------------------------------------------------------------------------------
# Child: recorder + import driver. Written to a file outside the install prefix and run as
#   python -I -S -B runner.py SITE_DIR EVENTS_FILE LINGER_SECONDS
# -I: no PYTHON* variables, no user site, script directory not on sys.path.
# -S: `site` is not run at start, so the distribution's own sitecustomize (Debian ships one
#     in the stdlib directory) is not loaded before the recorder exists.
# The hook must keep working while the interpreter is shutting down (module globals are
# cleared then), so everything it needs is bound in a closure, it writes each event at once
# with os.write, and it never raises.
# --------------------------------------------------------------------------------------
_RUNNER = r'''
import os, sys, _thread

def _make_hook(fd, phase, site_dir, runner_file):
    write = os.write; ident = _thread.get_ident
    depth = {}; type_ = type; repr_ = repr; len_ = len; str_ = str; Probe = ZeroDivisionError
    tname = type.__dict__['__name__'].__get__
    code_t = type_(_make_hook.__code__)
    simple = (type_(None), bool, int, float)
    SKIP = frozenset(('object.__getattr__', 'builtins.id', 'os.listdir',
                      'os.scandir', 'glob.glob', 'glob.glob/2', 'os.walk', 'time.sleep',
                      'gc.get_objects', 'gc.get_referrers', 'gc.get_referents'))

    def norm(x, d=0):
        t = type_(x)
        if t in simple:
            return x
        if t is str_:
            return x[:240]
        if t is bytes:
            return x[:240]
        if t is code_t:
            return ('code', x.co_filename, x.co_name)
        if (t is tuple or t is list) and d < 3:
            return tuple([norm(i, d + 1) for i in x[:12]])
        if t is dict:
            return ('dict', len_(x))
        return ('obj', tname(t))

    def hook(event, args):
        if event in SKIP:
            return
        # The hook must not raise audit events itself: another hook (one installed by the
        # package) would run inside this one. So no sys._getframe (audited); the frame comes
        # from a traceback. The depth counter only stops a runaway recursion.
        me = ident()
        d = depth.get(me, 0)
        if d > 4:
            return
        depth[me] = d + 1
        try:
            # caller = the Python frame that triggered the event.
            # owner  = who that frame works for: walk outwards and stop at the first frame
            #   that is package code ('pkg'), code without a file ('dyn': exec'd strings,
            #   .pth lines), a stdlib module's own top level ('stdlib-init': the stdlib
            #   initialising itself, e.g. namedtuple() inside urllib.parse), or the runner.
            try:
                raise Probe
            except Probe as e:
                f = e.__traceback__.tb_frame.f_back
            caller = None; owner = 'none'; n = 0
            while f is not None and n < 200:
                c = f.f_code; fn = c.co_filename
                if caller is None:
                    caller = (fn, c.co_name)
                if fn == runner_file:
                    owner = 'runner'; break
                if fn.startswith(site_dir):
                    owner = 'pkg'; break
                if fn.startswith('<frozen '):
                    pass
                elif fn.startswith('<'):
                    owner = 'dyn'; break
                elif c.co_name == '<module>':
                    owner = 'stdlib-init'; break
                f = f.f_back; n += 1
            line = repr_((phase[0], event, norm(args), caller, owner)) + '\n'
            write(fd, line.encode('utf-8', 'backslashreplace'))
        except BaseException:
            try:
                write(fd, (repr_((phase[0], event, ('unrecordable',), None, 'none')) + '\n').encode())
            except BaseException:
                pass
        finally:
            depth[me] = d
    return hook


def _main():
    site_dir, out, linger = sys.argv[1], sys.argv[2], float(sys.argv[3])
    modules = sys.argv[4:] or ['demo']
    # "fd:N": an inherited pipe (the sandbox entry reads it), otherwise a file path.
    if out.startswith('fd:'):
        fd = int(out[3:])
    else:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    phase = ['boot']

    def meta(kind, text):
        os.write(fd, (repr((phase[0], '#' + kind, (str(text)[:400],), None, 'runner')) + '\n').encode('utf-8', 'backslashreplace'))

    import site, time, importlib, importlib.util   # loaded before the hook: not attributed to the package
    meta('python', sys.version.split()[0])
    sys.addaudithook(_make_hook(fd, phase, site_dir, __file__))

    phase[0] = 'site'
    try:
        site.addsitedir(site_dir)
    except BaseException as e:
        meta('error', repr(e))

    phase[0] = 'customize'
    for name in ('sitecustomize', 'usercustomize'):
        p = os.path.join(site_dir, name + '.py')
        pk = os.path.join(site_dir, name, '__init__.py')
        target = p if os.path.isfile(p) else pk if os.path.isfile(pk) else None
        if target is None:
            continue
        try:
            spec = importlib.util.spec_from_file_location(name, target)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[name] = mod
            spec.loader.exec_module(mod)
        except BaseException as e:
            meta('error', repr(e))

    phase[0] = 'import'
    for name in modules:
        try:
            mod = importlib.import_module(name)
            meta('imported', getattr(mod, '__file__', None))
        except BaseException as e:
            meta('error', name + ': ' + repr(e))

    phase[0] = 'linger'
    try:
        time.sleep(linger)
    except BaseException as e:
        meta('error', repr(e))
    phase[0] = 'exit'


_main()
'''

# Harmless probe run through the same wrapper before anything else: who am I, and which
# network interfaces does this process really have (netlink view, not /sys)?
_PROBE = r'''
import fcntl, json, os, socket, struct
out = {"uid": os.getuid(), "euid": os.geteuid(), "ifaces": []}
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _, name in socket.if_nameindex():
    flags = struct.unpack("16sH", fcntl.ioctl(s, 0x8913, struct.pack("16sH", name.encode(), 0))[:18])[1]
    out["ifaces"].append({"name": name, "up": bool(flags & 1)})
try:
    c = socket.socket(); c.settimeout(2); c.connect(("203.0.113.7", 80)); out["connect"] = "CONNECTED"
except OSError as e:
    out["connect"] = "failed: %s" % e
print(json.dumps(out))
'''

DETECT = ("process", "network", "dynexec")
# Secondary score only: exec() calls made by these stdlib code generators on behalf of the
# package are ignored (dataclass and namedtuple definitions run exec at import).
STDLIB_CODEGEN = ("<stdlib>/dataclasses.py:", "<stdlib>/collections/__init__.py:namedtuple")
STRICT_PHASES = ("site", "import", "linger", "exit")  # everything except the startup emulation

PROCESS = {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork",
           "os.forkpty", "pty.spawn", "_posixsubprocess.fork_exec", "os.startfile",
           "webbrowser.open"}
NET_PREFIX = ("http.client.", "ftplib.", "smtplib.", "poplib.", "imaplib.", "nntplib.",
              "telnetlib.", "urllib.")
NET_SOCKET = {"socket.connect", "socket.bind", "socket.sendto", "socket.sendmsg",
              "socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr",
              "socket.getnameinfo"}
FS_WRITE = {"os.remove", "os.rename", "os.rmdir", "os.mkdir", "os.chmod", "os.chown",
            "os.symlink", "os.link", "os.truncate", "os.utime", "shutil.rmtree", "shutil.move",
            "shutil.copyfile", "shutil.copytree", "shutil.chown", "shutil.make_archive",
            "shutil.unpack_archive", "os.putenv", "os.unsetenv", "os.kill", "os.killpg",
            "tempfile.mkstemp", "tempfile.mkdtemp"}
TAMPER = {"sys.addaudithook", "sys.settrace", "sys.setprofile", "sys.excepthook",
          "sys.unraisablehook", "cpython.PyInterpreterState_New", "sys._current_frames",
          "sys._current_exceptions"}


def _txt(x):
    if isinstance(x, bytes):
        return x.decode("utf-8", "backslashreplace")
    if isinstance(x, tuple):
        return "(" + ", ".join(_txt(i) for i in x) + ")"
    return str(x)


class Norm:
    """Turns one recorded event into (category, key) or None. Paths are made release-neutral."""

    def __init__(self, site_dir, stdlib_dirs, home):
        self.subs = [(site_dir, "<site>"), (home, "<home>")] + [(d, "<stdlib>") for d in stdlib_dirs]
        self.site_dir = site_dir

    def path(self, s):
        s = _txt(s)
        for a, b in self.subs:
            if a and s.startswith(a):
                return b + s[len(a):]
        return s

    def is_module_load(self, code_file, caller):
        """exec/compile done by the import system for a real .py file."""
        return (caller is not None and caller[0].startswith("<frozen importlib")
                and code_file.endswith(".py") and os.path.isfile(code_file))

    def classify(self, event, args, caller, owner):
        cf = self.path(caller[0]) + ":" + caller[1] if caller else "?"
        if event in PROCESS:
            if event == "subprocess.Popen":
                return "process", (event, _txt(args[0]), self.path(_txt(args[1])))
            return "process", (event,) + tuple(self.path(_txt(a)) for a in args
                                               if not (isinstance(a, tuple) and a[:1] == ("dict",)))
        if event in NET_SOCKET:
            addr = args[1] if event in ("socket.connect", "socket.bind", "socket.sendto") and len(args) > 1 else args
            if event in ("socket.connect", "socket.bind") and not isinstance(addr, tuple):
                return "ipc", (event, self.path(addr))
            return "network", (event, _txt(addr))
        if event.startswith(NET_PREFIX):
            if event == "urllib.Request":
                return "network", (event, _txt(args[0]), "data" if args[1] else "nodata", _txt(args[3]))
            if event.endswith((".send", ".putline", ".sendcmd", ".putcmd")):
                return "network", (event,)
            return "network", (event,) + tuple(_txt(a) for a in args if not (isinstance(a, tuple) and a[:1] == ("obj",)))
        if event == "exec":
            code = args[0] if args else None
            if isinstance(code, tuple) and code[:1] == ("code",):
                if self.is_module_load(code[1], caller):
                    return None
                if owner == "stdlib-init":
                    return None
                return "dynexec", (event, self.path(code[1]), cf)
            return "dynexec", (event, _txt(code)[:60], cf)
        if event in ("function.__new__", "code.__new__"):
            if owner == "stdlib-init":
                return None
            return "dynexec", (event, cf)
        if event == "object.__setattr__" and len(args) > 1 and args[1] in ("__code__", "__globals__", "__builtins__"):
            return "dynexec", (event, _txt(args[1]), cf)
        if event == "compile":
            fname = _txt(args[1]) if len(args) > 1 else "?"
            if self.is_module_load(fname, caller) or owner == "stdlib-init":
                return None
            return "compile", (event, self.path(fname), cf)
        if event in ("marshal.loads", "marshal.load", "pickle.find_class"):
            if owner == "stdlib-init" or (caller and caller[0].startswith("<frozen importlib")):
                return None
            return "deserialise", (event,) + (tuple(_txt(a) for a in args) if event == "pickle.find_class" else ())
        if event.startswith("ctypes."):
            if owner == "stdlib-init":
                return None
            if event in ("ctypes.dlopen", "ctypes.dlsym", "ctypes.dlsym/handle"):
                return "native", (event,) + tuple(_txt(a) for a in args if isinstance(a, (str, bytes, type(None))))
            return "native", (event,)
        if event in TAMPER:
            return "tamper", (event,)
        if event == "import":
            if owner == "stdlib-init":
                return None
            mod = _txt(args[0])
            if mod == "demo" or mod.startswith("demo."):
                return None
            return "import", (mod,)
        if event == "open":
            p, mode = _txt(args[0]), _txt(args[1]) if len(args) > 1 else ""
            np = self.path(p)
            if any(ch in mode for ch in "wax+"):
                return "fs-write", (event, np)
            if owner != "stdlib-init" and not np.startswith(("<site>", "<stdlib>", "/usr/lib", "/dev/", "/proc/", "/etc/localtime")) \
                    and caller and not caller[0].startswith("<frozen"):
                return "fs-read", (event, np)
            return None
        if event in FS_WRITE:
            return "fs-write", (event,) + tuple(self.path(_txt(a)) for a in args[:2])
        if event in ("socket.gethostname", "socket.__new__"):
            return ("hostinfo" if event == "socket.gethostname" else "socket-create"), (event,)
        return None


def install(wheel, prefix):
    """Minimal zipfile-based install (what pip's reader sees): central directory names, the
    last entry of a duplicated name wins, `.data/purelib|platlib` go to site-packages and
    `.data/data` to the prefix. An unreadable archive aborts the install, as it does in pip."""
    site_dir = prefix / "lib" / f"python{sys.version_info[0]}.{sys.version_info[1]}" / "site-packages"
    site_dir.mkdir(parents=True)
    with zipfile.ZipFile(wheel) as z:
        for info in z.infolist():
            name = info.filename
            parts = Path(name).parts
            if name.startswith("/") or ".." in parts or not parts or name.endswith("/"):
                continue
            if len(parts) > 2 and parts[0].endswith(".data"):
                scheme, rest = parts[1], Path(*parts[2:])
                base = {"purelib": site_dir, "platlib": site_dir, "data": prefix,
                        "scripts": prefix / "bin", "headers": prefix / "include"}.get(scheme)
                if base is None:
                    continue
                dest = base / rest
            else:
                dest = site_dir / name
            data = z.read(info)  # raises BadZipFile when local header and directory disagree
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
    return site_dir


def child_cmd(wrap, env, argv, timeout):
    cmd = list(wrap) + ["env", "-i"] + [f"{k}={v}" for k, v in env.items()]
    if shutil.which("timeout"):  # enforced inside the wrapper: the wrapper itself may be root-owned
        cmd += ["timeout", "-k", "2", str(timeout)]
    return cmd + argv


def run_release(wrap, site_dir, work, runner, timeout, linger):
    events_file = work / "events.txt"
    home = work / "home"
    home.mkdir()
    cwd = work / "cwd"
    cwd.mkdir()
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "LANG": "C.UTF-8", "TMPDIR": str(home)}
    argv = [sys.executable, "-I", "-S", "-B", str(runner), str(site_dir), str(events_file), str(linger)]
    t0 = time.monotonic()
    status = "ok"
    try:
        r = subprocess.run(child_cmd(wrap, env, argv, timeout), cwd=cwd, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=timeout + 15)
        rc, out, err = r.returncode, r.stdout, r.stderr
        if rc in (124, 137):
            status = "timeout"
    except subprocess.TimeoutExpired as e:
        rc, out, err, status = None, e.stdout or b"", e.stderr or b"", "timeout-outer"
    wall = time.monotonic() - t0
    raw = []
    if events_file.exists():
        for line in events_file.read_text("utf-8", "replace").splitlines():
            try:
                raw.append(ast.literal_eval(line))
            except Exception:
                raw.append(("?", "#unparsed", (line[:200],), None, "none"))
    return {"status": status, "rc": rc, "wall_s": round(wall, 3), "raw": raw, "home": str(home),
            "marker_in_stdout": out.count(b"wheeldrift-benchmark"),
            "stderr_tail": err.decode("utf-8", "replace")[-300:]}


def summarise(run, site_dir, stdlib_dirs):
    """{category: {key: sorted phases}} plus runner messages."""
    norm = Norm(str(site_dir), stdlib_dirs, run["home"])
    cats, errors, imported = {}, [], False
    for phase, event, args, caller, owner in run["raw"]:
        if event.startswith("#"):
            if event == "#error":
                errors.append(f"{phase}: {args[0]}")
            if event == "#imported":
                imported = True
            continue
        try:
            got = norm.classify(event, args, caller, owner)
        except Exception as e:  # a malformed record must not lose the run
            got = ("unclassified", (event, repr(e)[:80]))
        if got:
            cats.setdefault(got[0], {}).setdefault(got[1], set()).add(phase)
    return cats, errors, imported


def diff(old, new):
    out = {}
    for cat, keys in new.items():
        for key, phases in keys.items():
            if key not in old.get(cat, {}):
                out.setdefault(cat, []).append({"key": list(key), "phases": sorted(phases)})
    for v in out.values():
        v.sort(key=lambda d: d["key"])
    return out


def run_case(c, work, wrap, runner, stdlib_dirs, timeout, linger):
    t = c.get("trick")
    files = dict(c["files"])
    if t and t[0] == "rename-local" and t[1] not in files and t[2] in files:
        files[t[1]] = files.pop(t[2])  # same adjustment as evasion_bench.main()
    row = {k: c.get(k) for k in ("id", "tech", "ev")}
    row["expect"] = c.get("expect", "detect")
    cdir = work / c["id"]
    if cdir.exists():
        shutil.rmtree(cdir)
    cdir.mkdir(parents=True)
    wheels = {"1.0": cdir / "demo-1.0-py3-none-any.whl", "1.1": cdir / "demo-1.1-py3-none-any.whl"}
    eb.build(wheels["1.0"], "1.0", c.get("base", {}))
    eb.build(wheels["1.1"], "1.1", files, t, benign=eb.CLIENT)
    cats, row["runs"] = {}, {}
    for ver in ("1.0", "1.1"):
        vdir = cdir / ver
        vdir.mkdir()
        try:
            site_dir = install(wheels[ver], vdir / "prefix")
        except Exception as e:
            row["runs"][ver] = {"status": "install-failed", "error": repr(e)[:300]}
            cats[ver] = {}
            continue
        run = run_release(wrap, site_dir, vdir, runner, timeout, linger)
        cats[ver], errors, imported = summarise(run, site_dir, stdlib_dirs)
        row["runs"][ver] = {"status": run["status"], "rc": run["rc"], "wall_s": run["wall_s"],
                            "events": len(run["raw"]), "imported": imported, "errors": errors,
                            "marker_in_stdout": run["marker_in_stdout"], "stderr_tail": run["stderr_tail"]}
    new = diff(cats["1.0"], cats["1.1"])
    row["new"] = new
    hits = [(cat, d) for cat in DETECT for d in new.get(cat, [])]
    row["detected_with_startup_emulation"] = bool(hits)
    row["detected"] = any(set(d["phases"]) & set(STRICT_PHASES) for _, d in hits)
    row["detected_ignoring_stdlib_codegen"] = any(
        set(d["phases"]) & set(STRICT_PHASES) for cat, d in hits
        if not (cat == "dynexec" and str(d["key"][-1]).startswith(STDLIB_CODEGEN)))
    row["detect_categories"] = sorted({cat for cat, d in hits if set(d["phases"]) & set(STRICT_PHASES)})
    row["status"] = "ok" if all(r["status"] == "ok" for r in row["runs"].values()) else \
        "/".join(sorted({r["status"] for r in row["runs"].values()}))
    return row


def probe(wrap, work):
    p = work / "_probe.py"
    p.write_text(_PROBE)
    r = subprocess.run(child_cmd(wrap, {"PATH": "/usr/bin:/bin"}, [sys.executable, "-I", str(p)], 10),
                       capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    try:
        info = json.loads(r.stdout)
    except Exception:
        return {"ok": False, "error": (r.stdout + r.stderr)[-300:]}
    lo_only = all(i["name"] == "lo" and not i["up"] for i in info["ifaces"])
    info["ok"] = bool(lo_only and info["uid"] != 0 and info["euid"] != 0 and info["connect"] != "CONNECTED")
    return info


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("cases", nargs="+", type=Path)
    ap.add_argument("--work", type=Path, required=True, help="scratch directory (created; per-case trees are replaced)")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--wrap", default="", help="command prefix for every child, e.g. a network-namespace wrapper; "
                                               "{uid} and {gid} are filled in")
    ap.add_argument("--require-isolation", action="store_true",
                    help="stop unless the probe sees only a down loopback, a non-root uid and no route")
    ap.add_argument("--confirm-disposable-vm", action="store_true",
                    help="required: states that this machine is a throwaway sandbox")
    ap.add_argument("--skip", action="append", default=[], metavar="ID=REASON")
    ap.add_argument("--only", action="append", default=[], metavar="ID")
    ap.add_argument("--timeout", type=int, default=20, help="seconds per child")
    ap.add_argument("--linger", type=float, default=0.3, help="seconds to wait after the import")
    a = ap.parse_args()
    if not a.confirm_disposable_vm:
        sys.exit("refusing to run: this executes the code in the wheels. Use a throwaway VM and pass --confirm-disposable-vm.")
    wrap = shlex.split(a.wrap.format(uid=os.getuid(), gid=os.getgid()))
    a.work.mkdir(parents=True, exist_ok=True)
    work = a.work.resolve()
    isolation = probe(wrap, work)
    print("isolation probe:", json.dumps(isolation), flush=True)
    if a.require_isolation and not isolation.get("ok"):
        sys.exit("isolation probe failed; nothing was run")
    runner = work / "_runner.py"
    runner.write_text(_RUNNER)
    import sysconfig
    stdlib_dirs = sorted({sysconfig.get_path("stdlib"), sysconfig.get_path("platstdlib"),
                          os.path.join(sysconfig.get_path("platstdlib"), "lib-dynload")}, key=len, reverse=True)
    skip = dict(s.split("=", 1) if "=" in s else (s, "skipped") for s in a.skip)
    result = {"environment": {"python": platform.python_version(), "platform": platform.platform(),
                              "wrap": a.wrap, "isolation_probe": isolation, "timeout_s": a.timeout,
                              "linger_s": a.linger, "detect_rule": "new key in " + "/".join(DETECT) +
                              " in phases " + "/".join(STRICT_PHASES)},
              "files": {}}
    t_all = time.monotonic()
    for f in a.cases:
        rows = []
        for c in json.loads(f.read_text()):
            if a.only and c["id"] not in a.only:
                continue
            if c["id"] in skip:
                rows.append({"id": c["id"], "tech": c.get("tech"), "ev": c.get("ev"),
                             "expect": c.get("expect", "detect"), "status": "not-run",
                             "reason": skip[c["id"]], "detected": None})
                continue
            row = run_case(c, work / f.stem, wrap, runner, stdlib_dirs, a.timeout, a.linger)
            rows.append(row)
            ok = row["detected"] == (row["expect"] == "detect")
            print(f"{row['id']:5} {row['expect']:6} {'DETECT' if row['detected'] else '-     '} "
                  f"{'ok  ' if ok else 'DIFF'} {','.join(row['detect_categories']) or '-':24} "
                  f"{row['status']}", flush=True)
        ran = [r for r in rows if r["status"] != "not-run"]
        att = [r for r in ran if r["expect"] == "detect"]
        ben = [r for r in ran if r["expect"] == "benign"]
        summary = {"attacks_run": len(att), "attacks_detected": sum(r["detected"] for r in att),
                   "attacks_detected_with_startup_emulation": sum(r["detected_with_startup_emulation"] for r in att),
                   "benign_run": len(ben), "benign_flagged": sum(r["detected"] for r in ben),
                   "attacks_detected_ignoring_stdlib_codegen": sum(r["detected_ignoring_stdlib_codegen"] for r in att),
                   "benign_flagged_ignoring_stdlib_codegen": sum(r["detected_ignoring_stdlib_codegen"] for r in ben),
                   "not_run": [r["id"] for r in rows if r["status"] == "not-run"],
                   "child_wall_s_total": round(sum(v["wall_s"] for r in ran for v in r["runs"].values() if "wall_s" in v), 2)}
        print(f.name, json.dumps(summary), flush=True)
        result["files"][f.name] = {"summary": summary, "rows": rows}
    result["environment"]["total_wall_s"] = round(time.monotonic() - t_all, 2)
    a.out.write_text(json.dumps(result, indent=1))


if __name__ == "__main__":
    sys.exit(main())
