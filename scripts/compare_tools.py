#!/usr/bin/env python3
"""Run wheeldrift, GuardDog and chaincanary on the same (baseline, candidate) wheel pairs.

Every tool works statically on local files; nothing is installed, imported or
executed. chaincanary's optional Docker step is never called. Run inside a
disposable VM when the candidates are malware.

    compare_tools.py pairs.json out.json --wd-frozen BIN --wd-v021 BIN --guarddog BIN

pairs.json: [{"package", "version", "base", "cand"}, ...]
"""

import argparse
import json
import subprocess
import sys
import time
from functools import lru_cache
from pathlib import Path

ORDER = ["low", "medium", "high", "critical"]
GD_ORDER = ["no_risks_detected", "low", "suspicious", "high_risk"]
CC_ORDER = ["SAFE", "LOW_RISK", "HIGH_RISK", "MALICIOUS"]


def wheeldrift(binary, base, cand):
    r = subprocess.run(
        [binary, "diff", base, cand, "--format", "json", "--fail-on", "never"],
        capture_output=True, text=True, timeout=600,
    )
    if r.returncode != 0:
        return {"error": r.stderr.strip()[-300:]}
    rep = json.loads(r.stdout)
    sev = [f["severity"] for f in rep.get("findings", [])]
    return {
        "max": max(sev, key=ORDER.index) if sev else None,
        "rules": sorted({f["rule"] for f in rep["findings"] if f["severity"] in ("high", "critical")}),
    }


@lru_cache(maxsize=None)  # consecutive pairs share wheels
def guarddog_one(binary, path):
    r = subprocess.run(
        [binary, "pypi", "scan", path, "--output-format", "json"],
        capture_output=True, text=True, timeout=900,
    )
    try:
        d = json.loads(r.stdout)
    except json.JSONDecodeError:
        return {"error": (r.stderr or r.stdout).strip()[-300:]}
    rules = sorted(k for k, v in d.get("results", {}).items() if v)
    return {"label": d.get("risk_score", {}).get("label"), "score": d.get("risk_score", {}).get("score"),
            "issues": d.get("issues"), "rules": rules, "errors": bool(d.get("errors"))}


def guarddog(binary, base, cand):
    b, c = guarddog_one(binary, base), guarddog_one(binary, cand)
    if "error" in b or "error" in c:
        return {"cand": c, "base": b, "error": "scan error on " + ("baseline" if "error" in b else "candidate")}
    return {
        "cand": c, "base_label": b["label"],
        # differential reading: rules the candidate triggers that the baseline did not
        "new_rules": sorted(set(c["rules"]) - set(b["rules"])),
        "label_rose": GD_ORDER.index(c["label"]) > GD_ORDER.index(b["label"]),
    }


def chaincanary(package, base, cand):
    """chaincanary's own analysis steps 0-3 (engine.AnalysisEngine.analyze) on local
    wheels, offline, with the baseline given instead of downloaded. Step 4 (Docker
    install) is skipped."""
    from chaincanary.analyzer.differ import diff_from_static
    from chaincanary.analyzer.static import StaticAnalyzer
    from chaincanary.engine import check_dependency_confusion, check_typosquatting
    from chaincanary.models import Finding, RiskReport, Severity

    rep = RiskReport(package=package, version="")
    if check_typosquatting(package):
        rep.findings.append(Finding(rule_id="TYPOSQUATTING", severity=Severity.MEDIUM, title="", description="", source="static"))
    if check_dependency_confusion(package, internal_names=set()):
        rep.findings.append(Finding(rule_id="DEPENDENCY_CONFUSION", severity=Severity.MEDIUM, title="", description="", source="static"))
    st = StaticAnalyzer()
    rep.findings.extend(st.analyze_wheel(Path(cand), package))
    fd = diff_from_static(st.get_wheel_filelist(Path(base)), st.get_wheel_filelist(Path(cand)))
    if fd.get("new_pth_files") and not any(f.rule_id == "PTH_FILE_INSTALL" for f in rep.findings):
        rep.findings.append(Finding(rule_id="PTH_FILE_NEW_IN_VERSION", severity=Severity.CRITICAL, title="", description="", source="static"))
    if fd.get("new_suspicious_files"):
        rep.findings.append(Finding(rule_id="SUSPICIOUS_NEW_FILES", severity=Severity.HIGH, title="", description="", source="static"))
    rep.calculate_score()
    # the same single-version analysis of the baseline, for chaincanary's benign behaviour
    brep = RiskReport(package=package, version="")
    brep.findings.extend(st.analyze_wheel(Path(base), package))
    brep.calculate_score()
    return {"verdict": rep.verdict, "score": rep.score, "base_verdict": brep.verdict,
            "rules": sorted({f.rule_id for f in rep.findings if str(f.severity.value).lower() in ("high", "critical")})}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pairs", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--wd-frozen", required=True)
    ap.add_argument("--wd-v021")
    ap.add_argument("--guarddog", required=True)
    ap.add_argument("--skip", default="", help="comma list of tools to skip")
    a = ap.parse_args()
    skip = set(filter(None, a.skip.split(",")))
    out = []
    pairs = json.loads(a.pairs.read_text())
    for i, p in enumerate(pairs):
        rec = dict(p)
        for tool, fn in [
            ("wd_v021", lambda: wheeldrift(a.wd_v021, p["base"], p["cand"]) if a.wd_v021 else None),
            ("wd_frozen", lambda: wheeldrift(a.wd_frozen, p["base"], p["cand"])),
            ("guarddog", lambda: guarddog(a.guarddog, p["base"], p["cand"])),
            ("chaincanary", lambda: chaincanary(p["package"], p["base"], p["cand"])),
        ]:
            if tool in skip:
                continue
            t = time.time()
            try:
                rec[tool] = fn()
            except Exception as e:  # record and continue
                rec[tool] = {"error": f"{type(e).__name__}: {e}"[:300]}
            if isinstance(rec[tool], dict):
                rec[tool]["secs"] = round(time.time() - t, 2)
        out.append(rec)
        if i % 50 == 0:
            print(f"{i}/{len(pairs)}", file=sys.stderr, flush=True)
            a.out.write_text(json.dumps(out))
    a.out.write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
