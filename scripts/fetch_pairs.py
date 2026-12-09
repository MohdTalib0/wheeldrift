"""Download the last N consecutive releases of PyPI packages as wheels, for drift experiments.

Only downloads wheel files (never installs or imports them) and verifies each file's
sha256 against PyPI's JSON API.

    python3 -I scripts/fetch_pairs.py samples requests numpy "litellm<1.82.7"
    python3 -I scripts/fetch_pairs.py samples500 --top 500 --estimate
    python3 -I scripts/fetch_pairs.py samples500 --top 500

A spec like `litellm<1.82.7` limits versions to those strictly below the bound.
--top N uses hugovk's top-pypi-packages list (30-day downloads).
"""

import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import re
import urllib.request

UA = {"User-Agent": "wheeldrift-research/0.1"}
TOP_URL = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"


def get_json(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        return json.load(r)


def version_key(v):
    return [int(x) if x.isdigit() else x for x in re.split(r"[.+-]", v)]


def is_final(v):
    return re.fullmatch(r"\d+(\.\d+)*", v) is not None


def flavour(filename):
    return "any" if filename.endswith("-none-any.whl") else "binary"


def pick_wheel(files):
    """Prefer a pure-Python wheel; else a CPython 3.12 (or abi3) manylinux x86_64 wheel."""
    wheels = [f for f in files if f["filename"].endswith(".whl") and not f.get("yanked")]
    for f in wheels:
        if f["filename"].endswith("-none-any.whl"):
            return f
    for marker in ("-cp312-", "-abi3-"):
        for f in wheels:
            n = f["filename"]
            if marker in n and "manylinux" in n and "x86_64" in n:
                return f
    return None


def plan_package(spec, n_releases):
    name, _, upper = spec.partition("<")
    data = get_json(f"https://pypi.org/pypi/{name}/json")
    versions = sorted((v for v in data["releases"] if is_final(v)), key=version_key)
    if upper:
        versions = [v for v in versions if version_key(v) < version_key(upper)]
    chosen = []
    for v in reversed(versions):
        w = pick_wheel(data["releases"][v])
        if w and (not chosen or flavour(w["filename"]) == flavour(chosen[0][1]["filename"])):
            chosen.append((v, w))
        if len(chosen) == n_releases:
            break
    chosen.reverse()
    return name, chosen


def download(dest, w):
    if os.path.exists(dest):
        return
    with urllib.request.urlopen(urllib.request.Request(w["url"], headers=UA), timeout=600) as r:
        blob = r.read()
    if hashlib.sha256(blob).hexdigest() != w["digests"]["sha256"]:
        raise RuntimeError(f"hash mismatch for {w['filename']}")
    tmp = dest + ".part"
    with open(tmp, "wb") as fh:
        fh.write(blob)
    os.replace(tmp, dest)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("specs", nargs="*")
    ap.add_argument("--top", type=int, default=0)
    ap.add_argument("--offset", type=int, default=0, help="skip the first N packages of the top list")
    ap.add_argument("--releases", type=int, default=4, help="releases per package (pairs = releases - 1)")
    ap.add_argument("--estimate", action="store_true", help="only report sizes, download nothing")
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()

    specs = list(args.specs)
    if args.top:
        rows = get_json(TOP_URL)["rows"][args.offset : args.offset + args.top]
        specs += [r["project"] for r in rows]

    os.makedirs(args.out_dir, exist_ok=True)
    plans, errors = {}, {}
    with cf.ThreadPoolExecutor(args.workers) as ex:
        futs = {ex.submit(plan_package, s, args.releases): s for s in specs}
        for f in cf.as_completed(futs):
            try:
                name, chosen = f.result()
                if len(chosen) >= 2:
                    plans[name] = chosen
                else:
                    errors[futs[f]] = f"only {len(chosen)} usable wheel release(s)"
            except Exception as e:  # noqa: BLE001 - record and continue
                errors[futs[f]] = str(e)

    total = sum(w["size"] for c in plans.values() for _, w in c)
    pairs = sum(len(c) - 1 for c in plans.values())
    flav = {"any": 0, "binary": 0}
    for c in plans.values():
        flav[flavour(c[0][1]["filename"])] += 1
    print(f"packages usable: {len(plans)}  skipped: {len(errors)}  pairs: {pairs}  "
          f"wheels: {sum(len(c) for c in plans.values())}  download: {total / 1e9:.2f} GB  "
          f"pure: {flav['any']}  binary: {flav['binary']}", flush=True)
    biggest = sorted(((sum(w['size'] for _, w in c), n) for n, c in plans.items()), reverse=True)[:8]
    print("largest:", ", ".join(f"{n} {s / 1e6:.0f}MB" for s, n in biggest))
    json.dump(errors, open(os.path.join(args.out_dir, "skipped.json"), "w"), indent=2)
    if args.estimate:
        return

    manifest, dl_errors = {}, {}
    jobs = []
    for name, chosen in plans.items():
        pkg_dir = os.path.join(args.out_dir, name)
        os.makedirs(pkg_dir, exist_ok=True)
        manifest[name] = [os.path.join(pkg_dir, w["filename"]) for _, w in chosen]
        jobs += [(name, os.path.join(pkg_dir, w["filename"]), w) for _, w in chosen]
    with cf.ThreadPoolExecutor(args.workers) as ex:
        futs = {ex.submit(download, d, w): n for n, d, w in jobs}
        for i, f in enumerate(cf.as_completed(futs), 1):
            try:
                f.result()
            except Exception as e:  # noqa: BLE001
                dl_errors[futs[f]] = str(e)
            if i % 200 == 0:
                print(f"downloaded {i}/{len(jobs)}", flush=True)
    for n in dl_errors:
        manifest.pop(n, None)
    json.dump(manifest, open(os.path.join(args.out_dir, "manifest.json"), "w"), indent=2)
    json.dump(dl_errors, open(os.path.join(args.out_dir, "download_errors.json"), "w"), indent=2)
    print(f"done: {len(manifest)} packages, download errors: {len(dl_errors)}")


if __name__ == "__main__":
    main()
