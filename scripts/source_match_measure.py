#!/usr/bin/env python3
"""Measure `wheeldrift diff --source-match` on ordinary upgrade pairs.

Every pair is a normal release, so every `source.*` finding at high is a false alarm.
Nothing is installed, imported or executed; the tool reads wheels and source archives only.

usage: source_match_measure.py ROOT BINARY PAIRS.json OUT.json [--n N] [--seed S] [--jobs J]

PAIRS.json is a list of {"package", "version", "base", "cand"}; paths are relative to ROOT
(a leading "benign/" is dropped). One pair per package is drawn: its newest.
"""
import argparse, json, os, random, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor


def vkey(v):
    out = []
    for part in v.replace("-", ".").split("."):
        digits = "".join(c for c in part if c.isdigit())
        out.append((int(digits) if digits else 0, part))
    return out


def run(root, binary, pair):
    fix = lambda p: os.path.join(root, p[7:] if p.startswith("benign/") else p)
    t = time.time()
    try:
        p = subprocess.run(
            [binary, "diff", fix(pair["base"]), fix(pair["cand"]), "--source-match",
             "--format", "json", "--fail-on", "never"],
            capture_output=True, text=True, timeout=1800)
        rep = json.loads(p.stdout)
        rep = rep[0] if isinstance(rep, list) else rep.get("reports", [rep])[0]
        sm = rep.get("source_match") or {"status": "not run"}
        found = [[f["severity"], f["rule"], f["path"], f["message"]]
                 for f in rep["findings"] if f["rule"].startswith("source.")]
    except Exception as e:  # timeout, crash, bad output
        sm, found = {"status": f"error: {type(e).__name__}"}, []
    return {"package": pair["package"], "version": pair["version"],
            "base": os.path.basename(pair["base"]), "cand": os.path.basename(pair["cand"]),
            "source_match": sm, "findings": found, "secs": round(time.time() - t, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root"); ap.add_argument("binary"); ap.add_argument("pairs"); ap.add_argument("out")
    ap.add_argument("--n", type=int, default=200)
    ap.add_argument("--seed", type=int, default=20261211)
    ap.add_argument("--jobs", type=int, default=6)
    a = ap.parse_args()
    newest = {}
    for p in json.load(open(a.pairs)):
        cur = newest.get(p["package"])
        if cur is None or vkey(p["version"]) > vkey(cur["version"]):
            newest[p["package"]] = p
    names = sorted(newest)
    random.Random(a.seed).shuffle(names)
    sample = [newest[n] for n in names[:a.n]]
    with ThreadPoolExecutor(a.jobs) as ex:
        res = list(ex.map(lambda p: run(a.root, a.binary, p), sample))
    json.dump(res, open(a.out, "w"), indent=1)
    ran = [r for r in res if r["source_match"].get("status") == "compared"]
    high = [r for r in ran if any(f[0] in ("high", "critical") for f in r["findings"])]
    note = [r for r in ran if any(f[1] == "source.mismatch" for f in r["findings"])]
    print(f"{len(res)} pairs ({len(newest)} packages available); compared {len(ran)}; "
          f"high {len(high)}; notice {len(note)}", file=sys.stderr)


if __name__ == "__main__":
    main()
