"""Run `wheeldrift diff` on every consecutive pair in <samples>/manifest.json and summarise.

    python3 -I scripts/run_pairs.py samples500 target/release/wheeldrift

Writes <samples>/results.json (every finding) and <samples>/summary.json (rates).
"""

import collections
import concurrent.futures as cf
import json
import os
import subprocess
import sys
import time

SEV_ORDER = ["low", "medium", "high", "critical"]


def run_pair(binary, pkg, old, new):
    out = subprocess.run([binary, "diff", "--format", "json", "--fail-on", "never", old, new],
                         capture_output=True, text=True, timeout=600)
    if out.returncode != 0:
        return {"package": pkg, "old_file": os.path.basename(old), "new_file": os.path.basename(new),
                "error": out.stderr.strip()[:300]}
    rep = json.loads(out.stdout)
    return {"package": pkg, "old": rep["old"]["version"], "new": rep["new"]["version"],
            "pure": new.endswith("-none-any.whl"), "findings": rep["findings"]}


def max_sev(findings):
    return max((SEV_ORDER.index(f["severity"]) for f in findings), default=-1)


def main():
    samples, binary = sys.argv[1], sys.argv[2]
    manifest = json.load(open(os.path.join(samples, "manifest.json")))
    jobs = [(pkg, a, b) for pkg, paths in manifest.items() for a, b in zip(paths, paths[1:])]
    t0 = time.time()
    with cf.ThreadPoolExecutor(os.cpu_count() or 4) as ex:
        results = list(ex.map(lambda j: run_pair(binary, *j), jobs))
    elapsed = time.time() - t0

    ok = [r for r in results if "error" not in r]
    errors = [r for r in results if "error" in r]
    by_level = collections.Counter(max_sev(r["findings"]) for r in ok)
    rules_pairs = collections.Counter()
    for r in ok:
        for key in {(f["severity"], f["rule"]) for f in r["findings"]}:
            rules_pairs[key] += 1

    def rate(level):
        n = sum(c for lvl, c in by_level.items() if lvl >= level)
        return n, round(100 * n / max(len(ok), 1), 2)

    summary = {
        "pairs": len(ok), "errors": len(errors), "packages": len({r["package"] for r in ok}),
        "seconds": round(elapsed, 1),
        "pairs_with_any_finding": rate(0), "pairs_medium_plus": rate(1),
        "pairs_high_plus": rate(2), "pairs_critical": rate(3),
        "pure_pairs": sum(r["pure"] for r in ok),
        "high_plus_pure": sum(1 for r in ok if r["pure"] and max_sev(r["findings"]) >= 2),
        "high_plus_binary": sum(1 for r in ok if not r["pure"] and max_sev(r["findings"]) >= 2),
        "pairs_per_rule": {f"{s} {rule}": n for (s, rule), n in rules_pairs.most_common()},
    }
    json.dump(results, open(os.path.join(samples, "results.json"), "w"), indent=2)
    json.dump(summary, open(os.path.join(samples, "summary.json"), "w"), indent=2)
    print(json.dumps(summary, indent=2))
    for r in errors[:10]:
        print("ERROR", r["package"], r["error"])


if __name__ == "__main__":
    main()
