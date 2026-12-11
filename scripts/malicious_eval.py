#!/usr/bin/env python3
"""Experiment 4: run wheeldrift on known-malicious PyPI releases (static only).

Run this ONLY inside a disposable VM. It extracts malware samples to disk; it never
installs, imports or executes them. Nothing here runs package code.

Input: a sparse checkout of DataDog/malicious-software-packages-dataset (samples are
encrypted zips, password "infected", containing an unpacked wheel or sdist tree).

For each sample of a compromised legitimate package (group B):
  * unpacked wheel  -> re-zip it as a .whl; baseline = the real wheel of the latest
                       earlier non-malicious release on PyPI, same tag where possible.
  * unpacked sdist  -> build a "pseudo-wheel" from the tree; baseline = the earlier
                       release's sdist from PyPI, transformed identically.
Then: wheeldrift diff (baseline -> sample) and wheeldrift inspect (sample alone).

For malicious-intent packages (group A/C): wheeldrift inspect only (no baseline).

Usage:
  VM:   malicious_eval.py DATASET WHEELDRIFT OUT --plan            -> OUT/needs.json
  host: malicious_eval.py prefetch needs.json CACHE_DIR            (benign PyPI files only)
  VM:   malicious_eval.py DATASET WHEELDRIFT OUT --group b --cache CACHE_DIR
  VM:   malicious_eval.py DATASET WHEELDRIFT OUT --group a [--limit N]
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

UA = {"User-Agent": "wheeldrift-research/0.2"}
PW = "infected"


def norm(n):
    return re.sub(r"[-_.]+", "_", n).lower()


def vkey(v):
    """Rough PEP 440 sort key: release tuple, then final > rc > b > a > dev."""
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        return ((), -9, v)
    rel = tuple(int(x) for x in m.group(1).split("."))
    rest = m.group(2).lower()
    rank = 0
    for tag, r in (("dev", -4), ("a", -3), ("b", -2), ("rc", -1), ("c", -1)):
        if re.match(rf"^[.-]?{tag}\d*", rest):
            rank = r
            break
    if rest.startswith((".post", "-post", "post")):
        rank = 1
    return (rel, rank, rest)


def is_final(v):
    return vkey(v)[1] in (0, 1)


def curl(url, dest, max_time):
    """Fetch with hard wall-clock limits; urllib can hang on a trickling connection."""
    subprocess.run(
        ["curl", "-fsSL", "--retry", "4", "--connect-timeout", "20",
         "--max-time", str(max_time), "-A", UA["User-Agent"], "-o", str(dest), url],
        check=True,
    )


CACHE = None  # set from --cache: holds meta/<name>.json and files/<filename>


def get_json(url):
    if CACHE:
        name = url.rstrip("/").split("/")[-2]
        hit = CACHE / "meta" / f"{name}.json"
        if hit.exists():
            return json.loads(hit.read_text())
    tmp = Path("/tmp/_wd_meta.json")
    curl(url, tmp, 120)
    return json.loads(tmp.read_text())


def download(url, dest, sha256):
    dest.parent.mkdir(parents=True, exist_ok=True)
    if CACHE:  # offline: only the prefetched, hash-checked files
        src = CACHE / "files" / dest.name
        if not src.exists():
            raise RuntimeError(f"{dest.name} not in offline cache")
        if hashlib.sha256(src.read_bytes()).hexdigest() != sha256:
            raise RuntimeError(f"hash mismatch for cached {dest.name}")
        shutil.copy(src, dest)
        return dest
    if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest() == sha256:
        return dest
    part = dest.with_suffix(dest.suffix + ".part")
    curl(url, part, 1800)
    if hashlib.sha256(part.read_bytes()).hexdigest() != sha256:
        part.unlink()
        raise RuntimeError(f"hash mismatch for {url}")
    part.rename(dest)
    return dest


def extract_sample(zpath, dest):
    """Unzip with the dataset password; unwrap a nested zip if that is all there is."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    subprocess.run(["unzip", "-q", "-o", "-P", PW, str(zpath), "-d", str(dest)], check=True)
    files = [p for p in dest.rglob("*") if p.is_file()]
    if len(files) == 1 and files[0].suffix == ".zip":
        inner = files[0]
        sub = dest / "_inner"
        sub.mkdir()
        r = subprocess.run(["unzip", "-q", "-o", "-P", PW, str(inner), "-d", str(sub)])
        if r.returncode not in (0, 1):
            subprocess.run(["unzip", "-q", "-o", str(inner), "-d", str(sub)], check=True)
        inner.unlink()
    return dest


def find_root(tree, name):
    """Return (kind, root): 'wheel' (dir holding X.dist-info/RECORD), 'sdist' (dir
    holding PKG-INFO, or pyproject/setup.py), or ('unknown', tree)."""
    n = norm(name)
    for rec in sorted(tree.rglob("*.dist-info/RECORD"), key=lambda p: len(p.parts)):
        if norm(rec.parent.name.split("-")[0]) == n:
            return "wheel", rec.parent.parent
    for marker in ("PKG-INFO", "pyproject.toml", "setup.py"):
        hits = sorted(tree.rglob(marker), key=lambda p: len(p.parts))
        if hits:
            return "sdist", hits[0].parent
    # A bare package directory: the shallowest dir named like the import package.
    for d in sorted((p for p in tree.rglob("*") if p.is_dir()), key=lambda p: len(p.parts)):
        if norm(d.name) == n and (d / "__init__.py").exists():
            return "tree", d.parent
    return "unknown", tree


def undo_extraction_artefacts(rel):
    """The dataset's extractor stores each file X as a directory X/ holding a copy at
    X/X (e.g. tests/conftest.py/tests/conftest.py). Map such paths back to X."""
    parts = rel.split("/")
    for k in range(1, len(parts) // 2 + 1):
        if len(parts) == 2 * k and parts[:k] == parts[k:]:
            return "/".join(parts[:k])
    return rel


def entries(root):
    """(archive path, file) pairs for a sample tree, with dataset artefacts removed:
    doubled paths collapsed and the dataset's own package_info-*.json dropped."""
    seen = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = undo_extraction_artefacts(p.relative_to(root).as_posix())
        if "/" not in rel and re.match(r"^package_info-.+\.json$", rel):
            continue
        seen.setdefault(rel, p)
    return sorted(seen.items())


def rezip(root, out):
    """Re-zip an unpacked wheel (used for wheel-layout samples)."""
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for rel, p in entries(root):
            z.write(p, rel)
    return out


def b64(data):
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def pseudo_wheel(root, name, version, out):
    """Turn a source tree into a wheel-shaped zip: every file maps to site-packages,
    with a synthetic dist-info whose RECORD is correct. Applied identically to the
    sample and its baseline, so only real content differences remain."""
    out.parent.mkdir(parents=True, exist_ok=True)
    di = f"{norm(name)}-{version}.dist-info"
    rows = []
    skip = {"PKG-INFO"}
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for rel, p in entries(root):
            if p.name in skip:
                continue
            if ".egg-info/" in rel or rel.startswith(".git/"):
                continue
            data = p.read_bytes()
            z.writestr(rel, data)
            rows.append(f"{rel},sha256={b64(data)},{len(data)}")
        meta = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n".encode()
        wheel = b"Wheel-Version: 1.0\nGenerator: wheeldrift-pseudo\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        for fn, data in (("METADATA", meta), ("WHEEL", wheel)):
            z.writestr(f"{di}/{fn}", data)
            rows.append(f"{di}/{fn},sha256={b64(data)},{len(data)}")
        rows.append(f"{di}/RECORD,,")
        z.writestr(f"{di}/RECORD", "\n".join(rows) + "\n")
    return out


def wheel_tag(root):
    for w in [*root.glob("*.dist-info/WHEEL"), *root.glob("*.dist-info/WHEEL/*.dist-info/WHEEL")]:
        if not w.is_file():
            continue
        for line in w.read_text(errors="replace").splitlines():
            if line.startswith("Tag:"):
                return line.split(":", 1)[1].strip()
    return "py3-none-any"


def pick_baseline(name, version, bad_versions, want):
    """Latest final release before `version`, not known-malicious, with a file of the
    wanted kind. Returns (baseline_version, file_info) or (None, reason)."""
    meta = get_json(f"https://pypi.org/pypi/{name}/json")
    cands = sorted(
        (v for v in meta["releases"] if vkey(v) < vkey(version) and v not in bad_versions and is_final(v)),
        key=vkey,
        reverse=True,
    )
    for v in cands:
        files = [f for f in meta["releases"][v] if not f.get("yanked")]
        if want == "sdist":
            sd = [f for f in files if f["packagetype"] == "sdist"]
            if sd:
                return v, sd[0]
        else:
            whls = [f for f in files if f["filename"].endswith(".whl")]
            exact = [f for f in whls if f["filename"].endswith(f"-{want}.whl")]
            pure = [f for f in whls if f["filename"].endswith("-none-any.whl")]
            for group in (exact, pure, whls):
                if group:
                    return v, group[0]
    return None, f"no earlier non-malicious release with a {want}"


def safe_untar(path, dest):
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    with tarfile.open(path) as t:
        t.extractall(dest, filter="data")
    return dest


# Extra arguments for `diff` only, e.g. WD_DIFF_ARGS=--source-match (needs network in the VM).
DIFF_ARGS = os.environ.get("WD_DIFF_ARGS", "").split()


def run_wd(binary, args):
    if args and args[0] == "diff":
        args = [*args, *DIFF_ARGS]
    r = subprocess.run([binary, *args, "--format", "json", "--fail-on", "never"], capture_output=True, text=True)
    if r.returncode != 0:
        return {"error": r.stderr.strip()[-500:]}
    return json.loads(r.stdout)


def summarise(report):
    if not report or "error" in report:
        return None
    sev = [f["severity"] for f in report.get("findings", [])]
    order = ["low", "medium", "high", "critical"]
    top = max(sev, key=order.index) if sev else None
    return {
        "max_severity": top,
        "n_findings": len(sev),
        "rules": sorted({f["rule"] for f in report["findings"] if f["severity"] in ("high", "critical")}),
    }


def group_b(ds, binary, out, limit):
    manifest = json.loads((ds / "samples/pypi/manifest.json").read_text())
    work = out / "work"
    results = []
    samples = sorted((ds / "samples/pypi/compromised_lib").glob("*/*/*.zip"))[: limit or None]
    for z in samples:
        name, version = z.parent.parent.name, z.parent.name
        rec = {"package": name, "version": version, "sample": z.name}
        print(f"[B] {name} {version}", flush=True)
        try:
            bad = set(manifest.get(name) or [])
            tree = extract_sample(z, work / "x" / name / version)
            kind, root = find_root(tree, name)
            rec["layout"] = kind
            if kind == "unknown":
                rec["status"] = "unrecognised layout"
                results.append(rec)
                continue
            if kind == "wheel":
                tag = wheel_tag(root)
                cand = rezip(root, work / "cand" / f"{norm(name)}-{version}-{tag.split('.')[0]}.whl")
                bv, f = pick_baseline(name, version, bad, tag)
                if bv is None:
                    rec["status"] = f
                else:
                    base = download(f["url"], work / "base" / f["filename"], f["digests"]["sha256"])
                    rec["baseline"] = {"version": bv, "file": f["filename"]}
                    rec["diff"] = run_wd(binary, ["diff", str(base), str(cand)])
            else:  # sdist or bare tree: same transform on both sides
                cand = pseudo_wheel(root, name, version, work / "cand" / f"{norm(name)}-{version}-py3-none-any.whl")
                bv, f = pick_baseline(name, version, bad, "sdist")
                if bv is None:
                    rec["status"] = f
                else:
                    sd = download(f["url"], work / "base" / f["filename"], f["digests"]["sha256"])
                    btree = safe_untar(sd, work / "bx" / name / bv)
                    _, broot = find_root(btree, name)
                    base = pseudo_wheel(broot, name, bv, work / "base" / f"{norm(name)}-{bv}-py3-none-any.whl")
                    rec["baseline"] = {"version": bv, "file": f["filename"], "transform": "pseudo-wheel"}
                    rec["diff"] = run_wd(binary, ["diff", str(base), str(cand)])
            rec["cand_path"] = str(cand)
            if "baseline" in rec:
                rec["base_path"] = str(base)
            rec["inspect"] = run_wd(binary, ["inspect", str(cand)])
            rec["diff_summary"] = summarise(rec.get("diff"))
            rec["inspect_summary"] = summarise(rec["inspect"])
            rec.setdefault("status", "ok")
        except Exception as e:  # record and continue
            rec["status"] = f"error: {e}"
        results.append(rec)
    return results


def plan_b(ds, out):
    """VM side, no network: list what baseline each group-B sample needs."""
    manifest = json.loads((ds / "samples/pypi/manifest.json").read_text())
    needs = []
    for z in sorted((ds / "samples/pypi/compromised_lib").glob("*/*/*.zip")):
        name, version = z.parent.parent.name, z.parent.name
        tree = extract_sample(z, out / "work" / "x" / name / version)
        kind, root = find_root(tree, name)
        want = wheel_tag(root) if kind == "wheel" else "sdist"
        needs.append({"package": name, "version": version, "kind": kind, "want": want,
                      "bad": sorted(manifest.get(name) or [])})
    (out / "needs.json").write_text(json.dumps(needs, indent=1))
    print(f"wrote {out / 'needs.json'} ({len(needs)} samples)")


def prefetch(needs_path, cache):
    """Host side: fetch PyPI metadata and benign baseline files. Never touches samples."""
    (cache / "meta").mkdir(parents=True, exist_ok=True)
    for n in json.loads(Path(needs_path).read_text()):
        if n["kind"] == "unknown":
            continue
        try:
            meta = get_json(f"https://pypi.org/pypi/{n['package']}/json")
        except subprocess.CalledProcessError:
            print(f"{n['package']} {n['version']}: project not on PyPI (removed)")
            continue
        (cache / "meta" / f"{n['package']}.json").write_text(json.dumps(meta))
        bv, f = pick_baseline(n["package"], n["version"], set(n["bad"]), n["want"])
        if bv is None:
            print(f"{n['package']} {n['version']}: {f}")
            continue
        download(f["url"], cache / "files" / f["filename"], f["digests"]["sha256"])
        print(f"{n['package']} {n['version']} -> baseline {bv} {f['filename']}", flush=True)


def group_a(ds, binary, out, limit):
    work = out / "work"
    results = []
    root = ds / "samples/pypi/malicious_intent"
    # Most samples are <name>/<version>/<file>.zip; some have no version folder.
    samples = sorted([*root.glob("*/*/*.zip"), *root.glob("*/*.zip")])[: limit or None]
    for i, z in enumerate(samples):
        if z.parent.parent == root:
            name, version = z.parent.name, "unknown"
        else:
            name, version = z.parent.parent.name, z.parent.name
        rec = {"package": name, "version": version, "sample": z.name}
        if i % 50 == 0:
            print(f"[A] {i}/{len(samples)}", flush=True)
        try:
            tree = extract_sample(z, work / "ax")
            kind, root = find_root(tree, name)
            rec["layout"] = kind
            v = re.sub(r"[^A-Za-z0-9.]+", "_", version) if version != "unknown" else "0"
            fname = work / "acand" / f"{norm(name)}-{v}-py3-none-any.whl"
            shutil.rmtree(work / "acand", ignore_errors=True)
            if kind == "wheel":
                cand = rezip(root, fname)
            elif kind in ("sdist", "tree"):
                cand = pseudo_wheel(root, name, v, fname)
            else:
                rec["status"] = "unrecognised layout"
                results.append(rec)
                continue
            rep = run_wd(binary, ["inspect", str(cand)])
            rec["inspect_summary"] = summarise(rep)
            rec["status"] = "ok" if "error" not in rep else f"error: {rep['error']}"
        except Exception as e:
            rec["status"] = f"error: {e}"
        results.append(rec)
    shutil.rmtree(work / "ax", ignore_errors=True)
    return results


ORDER = [None, "low", "medium", "high", "critical"]


def table(results_path):
    """Markdown table without evidence strings (safe to publish: no payload text, no IOCs)."""
    rows = json.loads(Path(results_path).read_text())
    print("| Package | Version | Layout | Baseline | Diff max | High+ rules (diff) | Inspect max |")
    print("|---|---|---|---|---|---|---|")
    for r in rows:
        ds = r.get("diff_summary") or {}
        ins = r.get("inspect_summary") or {}
        base = (r.get("baseline") or {}).get("version", "none")
        note = "" if r.get("status", "ok") == "ok" else f" ({r['status'][:50]})"
        print(f"| {r['package']} | {r['version']} | {r.get('layout', '?')} | {base}{note} | "
              f"{ds.get('max_severity') or '-'} | {', '.join(ds.get('rules', [])) or '-'} | {ins.get('max_severity') or '-'} |")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "table":
        return table(sys.argv[2])
    if len(sys.argv) > 1 and sys.argv[1] == "prefetch":
        return prefetch(sys.argv[2], Path(sys.argv[3]))
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset", type=Path)
    ap.add_argument("binary")
    ap.add_argument("out", type=Path)
    ap.add_argument("--group", choices=["b", "a"], default="b")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--cache", type=Path, help="offline cache from the prefetch step")
    ap.add_argument("--plan", action="store_true", help="only write needs.json (group b)")
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    global CACHE
    CACHE = a.cache
    if a.plan:
        return plan_b(a.dataset, a.out)
    res = (group_b if a.group == "b" else group_a)(a.dataset, a.binary, a.out, a.limit)
    path = a.out / f"group_{a.group}.json"
    path.write_text(json.dumps(res, indent=1))
    print(f"wrote {path} ({len(res)} samples)")


if __name__ == "__main__":
    sys.exit(main())
