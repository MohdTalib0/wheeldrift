#!/usr/bin/env python3
"""Prospective watch: run `wheeldrift check` on every new final release of a fixed set
of popular PyPI packages, as it appears.

The package set and the binary are frozen at the first run, so the result is a
prospective measurement of alerts per week on releases nobody has seen. Nothing is
installed or imported: wheeldrift reads the wheels.

    python3 -I scripts/watch.py STATE_DIR --binary PATH [--top 1500] [--until 2027-01-08]

On macOS, keep STATE_DIR, the script and the binary outside ~/Downloads, ~/Documents
and ~/Desktop: a launchd job cannot read those folders.

STATE_DIR keeps state.json (package set, releases already seen), results.jsonl (one
line per checked release) and run.log. The wheel cache is emptied after each run.
"""

import argparse
import concurrent.futures as cf
import datetime as dt
import json
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

UA = {"User-Agent": "wheeldrift-research/0.1"}
TOP_URL = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"


def get_json(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        return json.load(r)


def is_final(v):
    return re.fullmatch(r"\d+(\.\d+)*", v) is not None


def now():
    return dt.datetime.now(dt.timezone.utc)


def releases(pkg):
    """Final, non-yanked releases with their first upload time."""
    try:
        d = get_json(f"https://pypi.org/pypi/{pkg}/json")
    except Exception as e:
        return pkg, None, str(e)[:80]
    out = {}
    for v, files in d.get("releases", {}).items():
        files = [f for f in files if not f.get("yanked")]
        if is_final(v) and files:
            out[v] = min(f["upload_time_iso_8601"] for f in files)
    return pkg, out, None


def check(binary, pkg, version, cache):
    t = now()
    r = subprocess.run(
        [binary, "check", pkg, version, "--provenance", "--format", "json",
         "--fail-on", "never", "--cache-dir", str(cache)],
        capture_output=True, text=True, timeout=1800,
    )
    rec = {"package": pkg, "version": version, "checked_at": t.isoformat(), "secs": round((now() - t).total_seconds(), 1)}
    if r.returncode != 0:
        rec["status"] = "error"
        rec["error"] = r.stderr.strip()[-300:]
        return rec
    rep = json.loads(r.stdout)
    sev = [f["severity"] for f in rep.get("findings", [])]
    order = ["low", "medium", "high", "critical"]
    rec["status"] = "ok"
    rec["max_severity"] = max(sev, key=order.index) if sev else None
    rec["findings"] = [{k: f.get(k) for k in ("rule", "severity", "path")} for f in rep.get("findings", [])]
    rec["old"] = rep.get("old", {}).get("version") if isinstance(rep.get("old"), dict) else rep.get("old")
    rec["ruleset"] = rep.get("ruleset_version") or rep.get("ruleset")
    rec["new_file"] = (rep.get("new") or {}).get("filename")
    rec["provenance"] = rep.get("provenance")
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("state_dir", type=Path)
    ap.add_argument("--binary", required=True)
    ap.add_argument("--top", type=int, default=1500)
    ap.add_argument("--until", default="2027-01-08", help="stop checking after this date (UTC)")
    a = ap.parse_args()
    a.state_dir.mkdir(parents=True, exist_ok=True)
    log = open(a.state_dir / "run.log", "a")

    def say(msg):
        print(f"{now().isoformat(timespec='seconds')} {msg}", file=log, flush=True)

    if now().date() > dt.date.fromisoformat(a.until):
        say("past --until; nothing to do")
        return
    state_path = a.state_dir / "state.json"
    first = not state_path.exists()
    if first:
        top = get_json(TOP_URL)["rows"][: a.top]
        state = {"started": now().isoformat(), "binary": a.binary, "packages": [r["project"] for r in top], "seen": {}}
    else:
        state = json.loads(state_path.read_text())

    with cf.ThreadPoolExecutor(8) as ex:
        found = list(ex.map(releases, state["packages"]))
    errors = sum(1 for _, rel, _ in found if rel is None)

    todo = []
    for pkg, rel, _ in found:
        if rel is None:
            continue
        seen = set(state["seen"].get(pkg, []))
        if pkg in state["seen"]:
            # new = not seen before and uploaded after the watch started
            todo += [(pkg, v, rel[v]) for v in rel if v not in seen and rel[v] >= state["started"]]
        state["seen"][pkg] = sorted(rel)
    say(f"{'initialised' if first else 'polled'} {len(found)} packages, {errors} index errors, {len(todo)} new releases")

    cache = a.state_dir / "cache"
    with open(a.state_dir / "results.jsonl", "a") as out:
        for pkg, v, uploaded in sorted(todo, key=lambda x: x[2]):
            try:
                rec = check(a.binary, pkg, v, cache)
            except Exception as e:  # record and continue
                rec = {"package": pkg, "version": v, "status": "error", "error": str(e)[:300]}
            rec["uploaded"] = uploaded
            out.write(json.dumps(rec) + "\n")
            out.flush()
            say(f"checked {pkg} {v}: {rec.get('status')} {rec.get('max_severity')}")
        shutil.rmtree(cache, ignore_errors=True)
    state_path.write_text(json.dumps(state))


if __name__ == "__main__":
    sys.exit(main())
