"""Run `wheeldrift diff` on every consecutive pair in samples/manifest.json and summarise.

    python3 -I scripts/run_pairs.py samples target/release/wheeldrift
"""

import collections
import json
import os
import subprocess
import sys
import time


def main():
    samples, binary = sys.argv[1], sys.argv[2]
    manifest = json.load(open(os.path.join(samples, "manifest.json")))
    results, per_rule = [], collections.Counter()
    pairs = flagged_high = 0
    t0 = time.time()
    for pkg, paths in manifest.items():
        for old, new in zip(paths, paths[1:]):
            out = subprocess.run([binary, "diff", "--format", "json", "--fail-on", "high", old, new],
                                 capture_output=True, text=True)
            if out.returncode == 2:
                print(f"ERROR {pkg}: {out.stderr.strip()}")
                continue
            rep = json.loads(out.stdout)
            pairs += 1
            sevs = [f["severity"] for f in rep["findings"]]
            if any(s in ("high", "critical") for s in sevs):
                flagged_high += 1
            for f in rep["findings"]:
                per_rule[(f["severity"], f["rule"])] += 1
            results.append({"package": pkg, "old": rep["old"]["version"], "new": rep["new"]["version"],
                            "findings": rep["findings"]})
    elapsed = time.time() - t0
    json.dump(results, open(os.path.join(samples, "results.json"), "w"), indent=2)
    print(f"pairs: {pairs}  flagged high+: {flagged_high}  time: {elapsed:.1f}s")
    for (sev, rule), n in sorted(per_rule.items(), key=lambda x: -x[1]):
        print(f"  {n:4d}  {sev:<8} {rule}")
    for r in results:
        for f in r["findings"]:
            print(f"  {r['package']} {r['old']}->{r['new']}: [{f['severity']}] {f['rule']} {f['path']} :: {f['message'][:120]}")


if __name__ == "__main__":
    main()
