import json, sys, statistics

SEV = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CC_FLAG = {"HIGH_RISK", "MALICIOUS"}
CCR = {"SAFE": 0, "LOW_RISK": 1, "HIGH_RISK": 2, "MALICIOUS": 3}
out = {}


def pct(xs, q):
    xs = sorted(xs)
    if not xs:
        return None
    k = (len(xs) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


for s in sys.argv[2:]:
    d = json.load(open(f"{sys.argv[1]}/{s}.json"))
    g = [x["guarddog"] for x in d]
    gok = [x for x in g if "new_rules" in x]
    r = {
        "n": len(d),
        "wd_v021_high": sum(SEV.get(x["wd_v021"]["max"], 0) >= 3 for x in d),
        "wd_frozen_high": sum(SEV.get(x["wd_frozen"]["max"], 0) >= 3 for x in d),
        "gd_errors": len(g) - len(gok),
        "gd_single_high": sum(x["cand"].get("label") == "high_risk" for x in g if "cand" in x),
        "gd_rose": sum(bool(x.get("label_rose")) for x in gok),
        "gd_new_any": sum(bool(x["new_rules"]) for x in gok),
        "gd_new_threat": sum(any(r.startswith("threat-") for r in x["new_rules"]) for x in gok),
        "cc_single": sum(x["chaincanary"].get("verdict") in CC_FLAG for x in d),
        "cc_rose": sum(x["chaincanary"].get("verdict") in CC_FLAG and CCR.get(x["chaincanary"].get("verdict"),0) > CCR.get(x["chaincanary"].get("base_verdict"),0) for x in d),
    }
    times = {}
    for t in ("wd_frozen", "wd_v021", "guarddog", "chaincanary"):
        xs = [x[t]["secs"] for x in d if isinstance(x.get(t), dict) and "secs" in x[t]]
        times[t] = {k: round(v, 3) for k, v in
                    (("p50", pct(xs, .5)), ("p95", pct(xs, .95)), ("max", max(xs)))}
    r["times"] = times
    nt = {}
    for x in gok:
        for rule in x["new_rules"]:
            if rule.startswith("threat-"):
                nt[rule] = nt.get(rule, 0) + 1
    r["new_threat_rules"] = dict(sorted(nt.items(), key=lambda kv: -kv[1]))
    out[s] = r
print(json.dumps(out, indent=1))
