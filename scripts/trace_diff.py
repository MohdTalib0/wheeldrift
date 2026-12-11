#!/usr/bin/env python3
"""Behavioural diff of two releases of a wheel, run inside a locked-down container.

EXPERIMENTAL. This tool *executes* the code in the wheels: each release is installed and
imported under a CPython audit hook (PEP 578) and the recorded behaviour of the new release
is compared with that of the previous one. A new process start, network use or dynamic code
execution is reported. It does not depend on how the code is written, which is what the
static rules of wheeldrift depend on.

Containment. Each release runs in its own container:

    --network none            no network interface except a down loopback
    --read-only, tmpfs /work  nothing on the host file system is writable or visible
    --user 65534, --cap-drop ALL, no-new-privileges, pids/memory/cpu limits, a timeout

Only the wheel and this tool's two scripts are mounted, read-only. The host never extracts,
imports or parses the wheel; it reads one JSON summary line from the container.

A container shares the host kernel. It is not a virtual machine: a kernel exploit escapes
it. Use `--runtime runsc` (gVisor) where available, and run untrusted releases only on a
machine without credentials, such as a throwaway CI runner. Do not run it on a workstation.

    trace_diff.py pair OLD.whl NEW.whl [--deps] [--json]
    trace_diff.py cases CASES.json [...] --out RESULTS.json        (synthetic benchmark)
    trace_diff.py pairs PAIRS.json ROOT --out RESULTS.json [--n N] [--deps]

`--deps` first installs the release's dependencies from PyPI, wheels only, in a separate
container that has network access but never imports anything; without it, an import that
needs a missing dependency stops there and the trace is shorter (reported as an error).

What it cannot see: code that needs an input, an environment or a date to run; anything
after the short wait; and code written to detect the recorder.
"""
import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
DETECT = ("process", "network", "dynexec")
IMAGE = "python:3.12-slim"

# Runs inside the container as PID 1's child: install, trace, summarise, print one line.
ENTRY = r'''
import json, os, subprocess, sys, sysconfig, threading, zipfile, ast
from pathlib import Path
sys.path.insert(0, "/wd")
import audit_diff as ad

def modules(wheel):
    """Top-level importable names of the wheel, from its file list."""
    tops, has_init, has_py = [], set(), set()
    with zipfile.ZipFile(wheel) as z:
        names = z.namelist()
    for n in names:
        parts = n.split("/")
        if parts[0].endswith(".data"):
            if len(parts) < 3 or parts[1] not in ("purelib", "platlib"):
                continue
            parts = parts[2:]
        if parts[0].endswith(".dist-info") or not parts[-1]:
            continue
        if len(parts) == 1:
            stem, _, ext = parts[0].partition(".")
            if ext in ("py",) or ext.endswith(".so") or ext.endswith(".pyd"):
                if stem not in ("sitecustomize", "usercustomize") and stem not in tops:
                    tops.append(stem)
        else:
            if parts[-1].endswith(".py"):
                has_py.add(parts[0])
            if len(parts) == 2 and parts[1] == "__init__.py":
                has_init.add(parts[0])
    for d in sorted(has_py):
        if d.isidentifier() and d not in tops and (d in has_init or True):
            tops.append(d)
    return [t for t in tops if t.isidentifier()][:12]

def main():
    wheel, timeout, linger, site_arg = sys.argv[1], float(sys.argv[2]), sys.argv[3], sys.argv[4]
    out = {"status": "ok", "errors": [], "imported": [], "cats": {}}
    try:
        mods = modules(wheel)
        if not mods:
            out["status"] = "no-modules"
            print("WDTRACE " + json.dumps(out)); return
        if site_arg:
            site_dir = Path(site_arg)          # installed with its dependencies beforehand
        else:
            site_dir = ad.install(Path(wheel), Path("/work/prefix"))
    except Exception as e:
        out["status"] = "install-failed"; out["errors"].append(repr(e)[:300])
        print("WDTRACE " + json.dumps(out)); return
    home = Path("/work/home"); home.mkdir(); cwd = Path("/work/cwd"); cwd.mkdir()
    runner = Path("/work/_runner.py"); runner.write_text(ad._RUNNER)
    r, w = os.pipe()
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(home), "LANG": "C.UTF-8", "TMPDIR": str(home)}
    p = subprocess.Popen([sys.executable, "-I", "-S", "-B", str(runner), str(site_dir), "fd:%d" % w, linger, *mods],
                         cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, pass_fds=(w,), start_new_session=True)
    os.close(w)
    buf = bytearray()
    def pump():
        while True:
            b = os.read(r, 65536)
            if not b:
                return
            if len(buf) < 64 * 1024 * 1024:
                buf.extend(b)
    t = threading.Thread(target=pump, daemon=True); t.start()
    try:
        out["rc"] = p.wait(timeout)
    except subprocess.TimeoutExpired:
        out["status"] = "timeout"
    try:
        os.killpg(p.pid, 9)                    # anything the release left running
    except OSError:
        pass
    t.join(5)
    raw = []
    for line in bytes(buf).decode("utf-8", "replace").splitlines():
        try:
            raw.append(ast.literal_eval(line))
        except Exception:
            raw.append(("?", "#unparsed", (line[:200],), None, "none"))
    stdlib = sorted({sysconfig.get_path("stdlib"), sysconfig.get_path("platstdlib")}, key=len, reverse=True)
    cats, errors, _ = ad.summarise({"raw": raw, "home": str(home)}, site_dir, stdlib)
    out["errors"] += errors
    out["imported"] = sum(1 for e in raw if e[1] == "#imported")
    out["modules"] = mods
    out["events"] = len(raw)
    out["cats"] = {c: [[list(map(str, k)) if isinstance(k, tuple) else [str(k)], sorted(ph)] for k, ph in keys.items()]
                   for c, keys in cats.items()}
    print("WDTRACE " + json.dumps(out))

main()
'''


def docker_base(a, name):
    cmd = ["docker", "run", "--rm", "--name", name, "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", "--pids-limit", "256",
           "--memory", "1g", "--memory-swap", "1g", "--cpus", "1"]
    if a.runtime:
        cmd += ["--runtime", a.runtime]
    return cmd


def install_deps(a, wheel, dest):
    """Wheels only, never imported: pip unpacks the release and its dependencies into dest.
    This container has network access and writes only to dest."""
    name = "wdtrace-deps-" + uuid.uuid4().hex[:12]
    cmd = docker_base(a, name) + [
        "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp", "--tmpfs", "/tmp:rw,size=256m,mode=1777",
        "-v", f"{wheel.parent}:/in:ro", "-v", f"{dest}:/site", a.image,
        "python", "-m", "pip", "install", "--quiet", "--only-binary=:all:", "--no-compile",
        "--disable-pip-version-check", "--no-cache-dir", "--no-warn-script-location",
        "--target", "/site", f"/in/{wheel.name}"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        return None if r.returncode == 0 else (r.stderr.strip().splitlines() or ["pip failed"])[-1][:300]
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True)
        return "dependency install timed out"


def trace(a, wheel, wd):
    """Run one release in the sandbox. Returns the summary dict printed by ENTRY."""
    wheel = Path(wheel).resolve()
    name = "wdtrace-" + uuid.uuid4().hex[:12]
    deps = None
    site_arg = ""
    mounts = ["-v", f"{wheel}:/in/{wheel.name}:ro", "-v", f"{wd}:/wd:ro"]
    if a.deps:
        deps = Path(tempfile.mkdtemp(prefix="wdtrace-site-"))
        err = install_deps(a, wheel, deps)
        if err:
            shutil.rmtree(deps, ignore_errors=True)
            return {"status": "deps-failed", "errors": [err], "cats": {}, "imported": 0}
        os.chmod(deps, 0o755)                  # the sandbox user is not the owner
        mounts += ["-v", f"{deps}:/site:ro"]
        site_arg = "/site"
    cmd = docker_base(a, name) + [
        "--network", "none", "--read-only", "--user", "65534:65534",
        "--tmpfs", "/work:rw,exec,nosuid,size=768m,mode=1777", "--tmpfs", "/tmp:rw,nosuid,size=64m,mode=1777",
        *mounts, a.image, "python", "-I", "-S", "-B", "/wd/entry.py",
        f"/in/{wheel.name}", str(a.timeout), str(a.linger), site_arg]
    t0 = time.monotonic()
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=a.timeout + 60)
        line = next((l for l in r.stdout.decode("utf-8", "replace").splitlines() if l.startswith("WDTRACE ")), None)
        out = json.loads(line[8:]) if line else {
            "status": "no-output", "errors": [r.stderr.decode("utf-8", "replace")[-300:]], "cats": {}, "imported": 0}
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True)
        out = {"status": "timeout-outer", "errors": [], "cats": {}, "imported": 0}
    finally:
        if deps:
            shutil.rmtree(deps, ignore_errors=True)
    out["wall_s"] = round(time.monotonic() - t0, 1)
    return out


def diff(old, new):
    """Keys the new release has and the old one lacks, by category."""
    out = {}
    for cat, keys in new.get("cats", {}).items():
        have = {tuple(k) for k, _ in old.get("cats", {}).get(cat, [])}
        for k, phases in keys:
            if tuple(k) not in have:
                out.setdefault(cat, []).append({"key": k, "phases": phases})
    return out


# exec() run by these standard-library code generators on the package's behalf is not a
# finding: every dataclass and namedtuple definition does it.
STDLIB_CODEGEN = ("<stdlib>/dataclasses.py:", "<stdlib>/collections/__init__.py:namedtuple")


def judge(old_run, new_run, new_keys):
    """(detected, inconclusive, categories). A comparison is inconclusive when the previous
    release got less far than the new one (a module failed to import in it and not in the
    new one): everything the new one did afterwards would look new."""
    cats = sorted(c for c in DETECT if any(
        not (c == "dynexec" and str(d["key"][-1]).startswith(STDLIB_CODEGEN)) for d in new_keys.get(c, [])))
    weaker_baseline = (old_run.get("imported") or 0) < (new_run.get("imported") or 0)
    return bool(cats) and not weaker_baseline, bool(cats) and weaker_baseline, cats


def compare(a, old, new, wd):
    o, n = trace(a, old, wd), trace(a, new, wd)
    new_keys = diff(o, n)
    detected, inconclusive, cats = judge(o, n, new_keys)
    return {
        "detected": detected,
        "inconclusive": inconclusive,
        "categories": cats,
        "new": new_keys,
        "runs": {k: {x: v.get(x) for x in ("status", "rc", "wall_s", "events", "imported", "modules", "errors")}
                 for k, v in (("old", o), ("new", n))},
    }


def prepare_wd():
    wd = Path(tempfile.mkdtemp(prefix="wdtrace-wd-"))
    for f in ("audit_diff.py", "evasion_bench.py"):
        shutil.copy(HERE / f, wd / f)
    (wd / "entry.py").write_text(ENTRY)
    os.chmod(wd, 0o755)
    for f in wd.iterdir():
        os.chmod(f, 0o644)
    return wd


def probe(a):
    """Check the sandbox really has no network and is not root before running anything."""
    code = ("import os,socket,json;o={'uid':os.getuid(),'ifaces':[n for _,n in socket.if_nameindex()]}\n"
            "try:\n s=socket.socket();s.settimeout(2);s.connect(('203.0.113.7',80));o['connect']='CONNECTED'\n"
            "except OSError as e:\n o['connect']='failed: %s'%e\n"
            "try:\n open('/probe','w');o['rootfs']='WRITABLE'\nexcept OSError:\n o['rootfs']='read-only'\n"
            "print(json.dumps(o))")
    cmd = docker_base(a, "wdtrace-probe-" + uuid.uuid4().hex[:8]) + [
        "--network", "none", "--read-only", "--user", "65534:65534", a.image, "python", "-I", "-c", code]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        sys.exit("sandbox probe failed: " + r.stderr.strip()[-300:])
    p = json.loads(r.stdout)
    if p["uid"] == 0 or p["connect"] == "CONNECTED" or p["rootfs"] != "read-only" or p["ifaces"] != ["lo"]:
        sys.exit(f"sandbox is not isolated as expected: {p}")
    return p


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--image", default=IMAGE)
    ap.add_argument("--runtime", help="container runtime, e.g. runsc (gVisor)")
    ap.add_argument("--timeout", type=float, default=60)
    ap.add_argument("--linger", type=float, default=0.3)
    ap.add_argument("--deps", action="store_true")
    ap.add_argument("--jobs", type=int, default=4)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pair"); p.add_argument("old"); p.add_argument("new"); p.add_argument("--json", action="store_true")
    p = sub.add_parser("cases"); p.add_argument("files", nargs="+"); p.add_argument("--out", required=True)
    p.add_argument("--skip", action="append", default=[])
    p = sub.add_parser("pairs"); p.add_argument("pairs"); p.add_argument("root"); p.add_argument("--out", required=True)
    p.add_argument("--n", type=int, default=100); p.add_argument("--seed", type=int, default=20261211)
    a = ap.parse_args()
    if not shutil.which("docker"):
        sys.exit("docker is required")
    info = probe(a)
    wd = prepare_wd()
    try:
        if a.cmd == "pair":
            r = compare(a, a.old, a.new, wd)
            if a.json:
                print(json.dumps(r, indent=1))
            else:
                print("new behaviour:" if r["detected"] else "no new process, network or dynamic-exec behaviour")
                for c in r["categories"]:
                    for d in r["new"][c]:
                        print(f"  [{c}] {' '.join(d['key'])[:200]}  ({', '.join(d['phases'])})")
                for k, v in r["runs"].items():
                    print(f"  {k}: {v['status']}, imported {v['imported']} of {len(v.get('modules') or [])} modules"
                          + (f", errors: {v['errors'][:2]}" if v["errors"] else ""))
            return 1 if r["detected"] else 0
        if a.cmd == "cases":
            sys.path.insert(0, str(HERE))
            import evasion_bench as eb
            skip = dict(s.split("=", 1) for s in a.skip)
            work = Path(tempfile.mkdtemp(prefix="wdtrace-cases-"))
            jobs = []
            for f in a.files:
                for c in json.load(open(f)):
                    jobs.append((Path(f).stem, c))

            def one(job):
                src, c = job
                row = {"set": src, "id": c["id"], "tech": c.get("tech"), "expect": c.get("expect", "detect")}
                if c["id"] in skip:
                    row["status"] = "skipped: " + skip[c["id"]]
                    return row
                t = c.get("trick")
                files = dict(c["files"])
                if t and t[0] == "rename-local" and t[1] not in files and t[2] in files:
                    files[t[1]] = files.pop(t[2])
                d = work / src / c["id"]
                d.mkdir(parents=True)
                old, new = d / "demo-1.0-py3-none-any.whl", d / "demo-1.1-py3-none-any.whl"
                try:
                    eb.build(old, "1.0", c.get("base", {}))
                    eb.build(new, "1.1", files, t, benign=eb.CLIENT)
                    row.update(compare(a, old, new, wd))
                    row["status"] = "/".join(sorted({v["status"] for v in row["runs"].values()}))
                except Exception as e:
                    row["status"] = "error: " + repr(e)[:200]
                return row
            with ThreadPoolExecutor(a.jobs) as ex:
                rows = list(ex.map(one, jobs))
            shutil.rmtree(work, ignore_errors=True)
            json.dump({"sandbox": info, "image": a.image, "rows": rows}, open(a.out, "w"), indent=1)
            for s in sorted({r["set"] for r in rows}):
                rs = [r for r in rows if r["set"] == s and "detected" in r]
                att = [r for r in rs if r["expect"] == "detect"]
                ben = [r for r in rs if r["expect"] != "detect"]
                print(f"{s}: attacks {sum(r['detected'] for r in att)}/{len(att)}, "
                      f"controls flagged {sum(r['detected'] for r in ben)}/{len(ben)}, "
                      f"not run {sum(1 for r in rows if r['set'] == s and 'detected' not in r)}")
            return 0
        if a.cmd == "pairs":
            def vkey(v):
                return [(int("".join(ch for ch in p if ch.isdigit()) or 0), p) for p in v.replace("-", ".").split(".")]
            newest = {}
            for p in json.load(open(a.pairs)):
                if p["package"] not in newest or vkey(p["version"]) > vkey(newest[p["package"]]["version"]):
                    newest[p["package"]] = p
            names = sorted(newest)
            random.Random(a.seed).shuffle(names)
            fix = lambda p: os.path.join(a.root, p[7:] if p.startswith("benign/") else p)

            def one(p):
                row = {"package": p["package"], "version": p["version"]}
                try:
                    row.update(compare(a, fix(p["base"]), fix(p["cand"]), wd))
                except Exception as e:
                    row["status"] = "error: " + repr(e)[:200]
                return row
            with ThreadPoolExecutor(a.jobs) as ex:
                rows = list(ex.map(one, [newest[n] for n in names[:a.n]]))
            json.dump({"sandbox": info, "image": a.image, "deps": a.deps, "rows": rows}, open(a.out, "w"), indent=1)
            ok = [r for r in rows if "detected" in r]
            ran = [r for r in ok if (r["runs"]["new"].get("imported") or 0) > 0 and (r["runs"]["old"].get("imported") or 0) > 0]
            print(f"{len(rows)} pairs; something imported in both releases: {len(ran)}; flagged {sum(r['detected'] for r in ran)}; "
                  f"every module imported in both: {sum(1 for r in ran if not r['runs']['new']['errors'] and not r['runs']['old']['errors'])}")
            return 0
    finally:
        shutil.rmtree(wd, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
