#!/usr/bin/env python3
"""Re-run a frozen wheeldrift binary on the releases the prospective watch has recorded.

The watch (scripts/watch.py) checks every new release with the binary frozen when it
started. To measure a later ruleset on the same releases, freeze that ruleset first (tag
the commit, build the binary), and only then run this. The releases were never seen while
the ruleset was written, so the result is held out, as long as nobody tunes on it afterwards.

    watch_replay.py WATCH_DIR --binary PATH --out OUT.jsonl [--jobs 4] [--source-match]

Nothing is installed or imported. OUT.jsonl gets one line per release; releases already in
OUT.jsonl are skipped, so the command can be repeated as the watch collects more.
"""
import argparse, concurrent.futures as cf, hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path


def run(binary, rec, extra):
    cache = tempfile.mkdtemp(prefix="wd-replay-")
    out = {"package": rec["package"], "version": rec["version"], "old": rec.get("old"),
           "uploaded": rec.get("uploaded"), "watch_ruleset": rec.get("ruleset"),
           "watch_max": rec.get("max_severity")}
    try:
        args = [binary, "check", rec["package"]] + ([rec["old"]] if rec.get("old") else []) + [rec["version"]]
        r = subprocess.run(args + ["--format", "json", "--fail-on", "never", "--cache-dir", cache, *extra],
                           capture_output=True, text=True, timeout=1800)
        if r.returncode != 0:
            out["status"], out["error"] = "error", r.stderr.strip()[-300:]
            return out
        rep = json.loads(r.stdout)
        sev = [f["severity"] for f in rep["findings"]]
        out["status"] = "ok"
        out["ruleset"] = rep.get("ruleset_version")
        out["max_severity"] = max(sev, key=["low", "medium", "high", "critical"].index) if sev else None
        out["findings"] = [{k: f[k] for k in ("severity", "rule", "path", "message")} for f in rep["findings"]]
        if rep.get("source_match"):
            out["source_match"] = rep["source_match"]
    except Exception as e:
        out["status"], out["error"] = "error", repr(e)[:300]
    finally:
        shutil.rmtree(cache, ignore_errors=True)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("watch_dir", type=Path)
    ap.add_argument("--binary", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--source-match", action="store_true")
    a = ap.parse_args()
    recs = [json.loads(l) for l in open(a.watch_dir / "results.jsonl") if l.strip()]
    recs = [r for r in recs if r.get("status") == "ok"]
    done = set()
    if a.out.exists():
        done = {(r["package"], r["version"]) for r in map(json.loads, open(a.out)) if r.get("status") == "ok"}
    todo = [r for r in recs if (r["package"], r["version"]) not in done]
    sha = hashlib.sha256(open(a.binary, "rb").read()).hexdigest()
    extra = ["--source-match"] if a.source_match else []
    with open(a.out, "a") as f, cf.ThreadPoolExecutor(a.jobs) as ex:
        for out in ex.map(lambda r: run(a.binary, r, extra), todo):
            out["binary_sha256"] = sha
            f.write(json.dumps(out) + "\n")
            f.flush()
    allr = [json.loads(l) for l in open(a.out)]
    ok = [r for r in allr if r["status"] == "ok"]
    high = [r for r in ok if r["max_severity"] in ("high", "critical")]
    print(f"{len(allr)} releases, {len(ok)} checked, {len(high)} at high or above; binary {sha[:16]}", file=sys.stderr)


if __name__ == "__main__":
    main()
