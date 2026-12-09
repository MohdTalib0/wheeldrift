"""Download the last N consecutive releases of PyPI packages as wheels, for drift experiments.

Only downloads wheel files (never installs or imports them) and verifies each file's
sha256 against PyPI's JSON API. Usage:

    python3 -I scripts/fetch_pairs.py samples/ requests numpy litellm<1.82.7 ...

A spec like `litellm<1.82.7` limits versions to those strictly below the bound.
"""

import hashlib
import json
import os
import re
import sys
import urllib.request

UA = {"User-Agent": "wheeldrift-research/0.1"}
N_RELEASES = 4  # -> 3 consecutive pairs per package


def get_json(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        return json.load(r)


def version_key(v):
    return [int(x) if x.isdigit() else x for x in re.split(r"[.+-]", v)]


def is_final(v):
    return re.fullmatch(r"\d+(\.\d+)*", v) is not None


def pick_wheel(files):
    """Prefer a pure-Python wheel; else a CPython 3.12 manylinux x86_64 wheel."""
    wheels = [f for f in files if f["filename"].endswith(".whl") and not f.get("yanked")]
    for f in wheels:
        if f["filename"].endswith("-none-any.whl"):
            return f
    for f in wheels:
        n = f["filename"]
        if "-cp312-" in n and "manylinux" in n and "x86_64" in n:
            return f
    for f in wheels:
        n = f["filename"]
        if "-abi3-" in n and "manylinux" in n and "x86_64" in n:
            return f
    return None


def main():
    out_dir, specs = sys.argv[1], sys.argv[2:]
    manifest = {}
    for spec in specs:
        name, _, upper = spec.partition("<")
        data = get_json(f"https://pypi.org/pypi/{name}/json")
        versions = sorted((v for v in data["releases"] if is_final(v)), key=version_key)
        if upper:
            versions = [v for v in versions if version_key(v) < version_key(upper)]
        chosen = []
        for v in reversed(versions):
            w = pick_wheel(data["releases"][v])
            # keep the same wheel flavour across the series
            if w and (not chosen or w["filename"].endswith("-none-any.whl") == chosen[0][1]["filename"].endswith("-none-any.whl")):
                chosen.append((v, w))
            if len(chosen) == N_RELEASES:
                break
        chosen.reverse()
        pkg_dir = os.path.join(out_dir, name)
        os.makedirs(pkg_dir, exist_ok=True)
        paths = []
        for v, w in chosen:
            dest = os.path.join(pkg_dir, w["filename"])
            if not os.path.exists(dest):
                with urllib.request.urlopen(urllib.request.Request(w["url"], headers=UA), timeout=300) as r:
                    blob = r.read()
                if hashlib.sha256(blob).hexdigest() != w["digests"]["sha256"]:
                    raise SystemExit(f"hash mismatch for {w['filename']}")
                with open(dest, "wb") as fh:
                    fh.write(blob)
            paths.append(dest)
        manifest[name] = paths
        print(f"{name}: {[v for v, _ in chosen]}", flush=True)
    with open(os.path.join(out_dir, "manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=2)


if __name__ == "__main__":
    main()
