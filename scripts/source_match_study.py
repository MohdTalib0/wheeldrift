"""Feasibility study: does the Python code in a wheel match the tagged source repository?

For a sample of ordinary wheels already on disk, find the project's GitHub/GitLab repository
from the wheel's own METADATA, find the tag for the wheel's version, download the source tree
of that tag and compare every `.py` file in the wheel with the repository.

Safety: archives are untrusted data. Nothing is extracted to disk, imported, built or executed;
tarballs are read member by member in memory and Python sources are only hashed, diffed as text
and parsed with `ast` (which does not run code). Standard library only. Run with `python3 -I`
from a directory that is not the download directory:

    python3 -I scripts/source_match_study.py --work /tmp/srcmatch --out paper/data/source-match/results.json

Network: anonymous HTTPS to github.com, codeload.github.com, gitlab.com and pypi.org only.
The GitHub REST API is not used (tags come from the git smart-HTTP ref advertisement), so the
60 requests/hour anonymous API limit does not apply.
"""

import argparse
import ast
import collections
import difflib
import hashlib
import io
import json
import math
import os
import random
import re
import ssl
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

UA = {"User-Agent": "source-match-study/0.1 (python-urllib)"}
ALLOWED_HOSTS = {"github.com", "codeload.github.com", "gitlab.com", "pypi.org"}
MAX_ARCHIVE = 400 * 1024 * 1024
PAUSE = 1.0

# ---------------------------------------------------------------------------------------------
# small helpers


def wilson(k, n, z=1.959964):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def share(k, n):
    return {"k": k, "n": n, "share": round(k / n, 4) if n else None, "wilson95": wilson(k, n)}


def norm_name(s):
    return re.sub(r"[-_.]+", "-", s).lower()


def version_key(v):
    m = re.match(r"(\d+(?:\.\d+)*)(.*)", v)
    if not m:
        return ((0,), 0, v)
    rel = tuple(int(x) for x in m.group(1).split("."))
    rest = m.group(2)
    final = 1 if (rest == "" or rest.startswith(".post") or rest.startswith("+")) else 0
    return (rel, final, rest)


def norm_version(v):
    v = v.strip().lower()
    v = re.sub(r"^v", "", v)
    v = re.sub(r"[-_.]?(alpha|beta|preview|pre|rc|post|dev|a|b|c)[-_.]?(\d*)",
               lambda m: {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}.get(
                   m.group(1), m.group(1)) + (m.group(2) or "0"), v)
    return v


def _tls_context():
    """Verified TLS. Some Python builds ship without a CA store; fall back to the system bundle."""
    ctx = ssl.create_default_context()
    if ctx.cert_store_stats().get("x509_ca", 0) == 0:
        for bundle in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
            if os.path.exists(bundle):
                ctx.load_verify_locations(cafile=bundle)
                break
    return ctx


TLS = _tls_context()


def http_get(url, dest=None, max_bytes=None, tries=3):
    """GET a URL. Returns (status, bytes or None). With `dest`, streams to that file."""
    host = urllib.parse.urlsplit(url).hostname
    if host not in ALLOWED_HOSTS:
        raise RuntimeError("host not allowed: %s" % host)
    last = None
    for attempt in range(tries):
        time.sleep(PAUSE)
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=120, context=TLS) as r:
                final_host = urllib.parse.urlsplit(r.geturl()).hostname
                if final_host not in ALLOWED_HOSTS:
                    return ("redirect-off-allowlist", None)
                if dest is None:
                    data = r.read(max_bytes + 1 if max_bytes else -1)
                    if max_bytes and len(data) > max_bytes:
                        return ("too-large", None)
                    return (r.status, data)
                total = 0
                with open(dest, "wb") as f:
                    while True:
                        chunk = r.read(1 << 20)
                        if not chunk:
                            break
                        total += len(chunk)
                        if max_bytes and total > max_bytes:
                            f.close()
                            os.remove(dest)
                            return ("too-large", None)
                        f.write(chunk)
                return (r.status, total)
        except urllib.error.HTTPError as e:
            last = e.code
            if e.code in (429, 502, 503):
                time.sleep(20 * (attempt + 1))
                continue
            return (e.code, None)
        except Exception as e:  # network errors, timeouts
            last = "error:%s" % type(e).__name__
            time.sleep(5 * (attempt + 1))
    return (last, None)


# ---------------------------------------------------------------------------------------------
# sample selection


def newest_wheel(pkg_dir):
    wheels = [f for f in os.listdir(pkg_dir) if f.endswith(".whl")]
    if not wheels:
        return None
    best = max(wheels, key=lambda f: (version_key(f.split("-")[1]), f))
    return os.path.join(pkg_dir, best)


def select_sample(roots, n_pure, n_native, seed):
    pure, native = [], []
    seen = set()
    for root in roots:
        for name in sorted(os.listdir(root)):
            d = os.path.join(root, name)
            if not os.path.isdir(d) or name in seen:
                continue
            w = newest_wheel(d)
            if not w:
                continue
            seen.add(name)
            (pure if w.endswith("-none-any.whl") else native).append((name, w))
    rng = random.Random(seed)
    chosen = rng.sample(pure, min(n_pure, len(pure))) + rng.sample(native, min(n_native, len(native)))
    return chosen, {"pure_available": len(pure), "native_available": len(native)}


# ---------------------------------------------------------------------------------------------
# wheel reading

REPO_RE = re.compile(
    r"https?://(?:www\.)?(github\.com|gitlab\.com)/([A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+)", re.I)
LABEL_RANK = ["source", "repository", "repo", "code", "github", "gitlab", "homepage", "home"]
BAD_OWNERS = {"sponsors", "orgs", "apps", "marketplace", "features", "about"}


def parse_repo_url(url):
    """Return (host, owner/repo path, subdir hint) or None."""
    m = REPO_RE.search(url)
    if not m:
        return None
    host = m.group(1).lower()
    parts = m.group(2).split("/")
    if parts[0].lower() in BAD_OWNERS:
        return None
    subdir = ""
    if host == "github.com":
        repo = "/".join(parts[:2])
        rest = parts[2:]
        if len(rest) >= 3 and rest[0] in ("tree", "blob"):
            subdir = "/".join(rest[2:])
    else:
        if "-" in parts:
            i = parts.index("-")
            repo = "/".join(parts[:i])
            rest = parts[i + 1:]
            if len(rest) >= 3 and rest[0] in ("tree", "blob"):
                subdir = "/".join(rest[2:])
        else:
            repo = "/".join(parts)
    repo = re.sub(r"\.git$", "", repo).rstrip(".")
    if repo.count("/") < 1:
        return None
    return (host, repo, subdir.strip("/"))


def read_wheel(path):
    info = {"py": {}, "name": None, "version": None, "urls": [], "generator": None,
            "n_native_ext": 0}
    with zipfile.ZipFile(path) as z:
        for zi in z.infolist():
            n = zi.filename
            if zi.is_dir():
                continue
            top = n.split("/")[0]
            if top.endswith(".dist-info"):
                if n.endswith("/METADATA"):
                    text = z.read(zi).decode("utf-8", "replace")
                    head = text.split("\n\n", 1)[0]
                    for line in head.splitlines():
                        if line.startswith("Name:"):
                            info["name"] = line[5:].strip()
                        elif line.startswith("Version:"):
                            info["version"] = line[8:].strip()
                        elif line.startswith("Home-page:"):
                            info["urls"].append(("homepage", line[10:].strip()))
                        elif line.startswith("Download-URL:"):
                            info["urls"].append(("download", line[13:].strip()))
                        elif line.startswith("Project-URL:"):
                            label, _, u = line[12:].partition(",")
                            info["urls"].append((label.strip().lower(), u.strip()))
                elif n.endswith("/WHEEL"):
                    for line in z.read(zi).decode("utf-8", "replace").splitlines():
                        if line.startswith("Generator:"):
                            info["generator"] = line[10:].strip()
                continue
            rel = n
            if top.endswith(".data"):
                parts = n.split("/")
                if len(parts) > 2 and parts[1] in ("purelib", "platlib"):
                    rel = "/".join(parts[2:])
                else:
                    continue  # scripts, headers, data: not importable package code
            if rel.endswith((".so", ".pyd", ".dylib")):
                info["n_native_ext"] += 1
            if rel.endswith(".py"):
                info["py"][rel] = z.read(zi)
    return info


def repo_candidates(urls):
    out = []
    for label, u in urls:
        p = parse_repo_url(u)
        if not p:
            continue
        rank = len(LABEL_RANK)
        for i, key in enumerate(LABEL_RANK):
            if key in label:
                rank = i
                break
        out.append((rank, p, label))
    out.sort(key=lambda t: t[0])
    seen, uniq = set(), []
    for _, p, label in out:
        k = (p[0], p[1].lower())
        if k not in seen:
            seen.add(k)
            uniq.append({"host": p[0], "repo": p[1], "subdir": p[2], "label": label})
        elif p[2]:
            for c in uniq:
                if (c["host"], c["repo"].lower()) == k and not c["subdir"]:
                    c["subdir"] = p[2]
    return uniq


# ---------------------------------------------------------------------------------------------
# tags


def list_tags(host, repo):
    """Tags from the git smart-HTTP ref advertisement. Returns (status, {tag: sha})."""
    url = "https://%s/%s.git/info/refs?service=git-upload-pack" % (host, repo)
    status, data = http_get(url, max_bytes=200 * 1024 * 1024)
    if status != 200 or data is None:
        return status, {}
    tags = {}
    i = 0
    while i + 4 <= len(data):
        try:
            n = int(data[i:i + 4], 16)
        except ValueError:
            break
        if n == 0:
            i += 4
            continue
        line = data[i + 4:i + n]
        i += n
        line = line.split(b"\0")[0].rstrip(b"\n")
        sha, _, ref = line.partition(b" ")
        ref = ref.decode("utf-8", "replace")
        if ref.startswith("refs/tags/"):
            t = ref[len("refs/tags/"):]
            if t.endswith("^{}"):
                tags[t[:-3]] = sha.decode()  # peeled: the commit the annotated tag points to
            else:
                tags.setdefault(t, sha.decode())
    return 200, tags


TAG_VER_RE = re.compile(
    r"(?:^|(?<=[^0-9.]))v?(\d+(?:\.\d+)*(?:[-_.]?(?:alpha|beta|preview|pre|rc|post|dev|a|b|c)[-_.]?\d*)*)$",
    re.I)
GENERIC_PREFIX = {"", "release", "rel", "releases", "version", "ver", "stable", "tag", "tags", "r",
                  "python", "py", "pypi"}


def find_tag(tags, name, version):
    """Return (tag, how) or (None, note)."""
    nn = norm_name(name)
    nv = norm_version(version)
    for cand, how in ((f"v{version}", "v{version}"), (version, "{version}"),
                      (f"{name}-{version}", "{name}-{version}")):
        if cand in tags:
            # in a monorepo a bare tag may belong to another package; prefer a name-prefixed one
            if how != "{name}-{version}":
                for alt in (f"{name}-{version}", f"{name}-v{version}", f"{name}=={version}",
                            f"{name}/v{version}", f"{name}/{version}", f"{name}@{version}"):
                    if alt in tags:
                        return alt, "name-prefixed (preferred over bare tag)"
            return cand, how
    best = None
    others = []
    for t in tags:
        m = TAG_VER_RE.search(t)
        if not m or norm_version(m.group(1)) != nv:
            continue
        prefix = re.sub(r"[-_/@=.\s]*v?$", "", t[:m.start(1)], flags=re.I)
        pn = norm_name(prefix.split("/")[-1]) if prefix else ""
        pfull = norm_name(prefix.replace("/", "-")) if prefix else ""
        if pn == nn or pfull == nn:
            rank = 0
        elif pn in GENERIC_PREFIX:
            rank = 1
        elif pn and (pn in nn or nn in pn) and len(pn) >= 3:
            rank = 2
        else:
            others.append(t)
            continue
        if best is None or (rank, len(t)) < (best[0], len(best[1])):
            best = (rank, t)
    if best:
        return best[1], ["tags list: name-prefixed", "tags list: generic prefix",
                         "tags list: partial name prefix"][best[0]]
    if others:
        return None, "only tags with another prefix: %s" % ", ".join(sorted(others)[:4])
    return None, "no tag with this version among %d tags (e.g. %s)" % (
        len(tags), ", ".join(sorted(tags, key=lambda t: version_key(re.sub(r"^[^0-9]*", "", t)))[-4:]))


def archive_url(host, repo, tag):
    q = urllib.parse.quote(tag, safe="")
    if host == "github.com":
        return "https://codeload.github.com/%s/tar.gz/refs/tags/%s" % (repo, q)
    base = repo.split("/")[-1]
    return "https://gitlab.com/%s/-/archive/%s/%s-%s.tar.gz" % (
        repo, q, base, urllib.parse.quote(tag.replace("/", "-"), safe=""))


# ---------------------------------------------------------------------------------------------
# repository index (read from the tarball in memory; nothing is extracted)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def norm_eol(b):
    return b.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def index_tarball(path, wheel_py):
    wheel_hashes = {sha(b) for b in wheel_py.values()}
    wheel_basenames = {p.rsplit("/", 1)[-1] for p in wheel_py}
    idx = {
        "paths": set(),        # every regular file path (top-level directory stripped)
        "py": {},              # .py path -> (sha, sha of eol-normalised)
        "by_tail": collections.defaultdict(list),  # basename -> [.py paths]
        "content": {},         # .py path -> bytes, only for possible "different" counterparts
        "all_sha": {},         # sha -> one path with that content (any file type)
        "symlinks": {},
        "gitmodules": "",
    }
    with tarfile.open(path, "r:gz") as tf:
        for m in tf:
            name = m.name.split("/", 1)[1] if "/" in m.name else ""
            if not name:
                continue
            if m.issym():
                idx["symlinks"][name] = m.linkname
                continue
            if not m.isfile():
                continue
            idx["paths"].add(name)
            f = tf.extractfile(m)
            if f is None:
                continue
            is_py = name.endswith(".py")
            if not is_py and m.size > 8 * 1024 * 1024 and name != ".gitmodules":
                continue
            data = f.read()
            h = sha(data)
            idx["all_sha"].setdefault(h, name)
            if name == ".gitmodules":
                idx["gitmodules"] = data.decode("utf-8", "replace")
            if is_py:
                idx["py"][name] = (h, sha(norm_eol(data)))
                base = name.rsplit("/", 1)[-1]
                idx["by_tail"][base].append(name)
                if base in wheel_basenames and h not in wheel_hashes and len(data) < 4 * 1024 * 1024:
                    idx["content"][name] = data
    # symlinked .py files or directories: resolve one hop for files
    for link, target in idx["symlinks"].items():
        if link.endswith(".py"):
            tgt = os.path.normpath(os.path.join(os.path.dirname(link), target)).replace(os.sep, "/")
            if tgt in idx["py"]:
                idx["py"][link] = idx["py"][tgt]
                idx["by_tail"][link.rsplit("/", 1)[-1]].append(link)
    return idx


def infer_prefixes(wheel_paths, idx, hint):
    votes = collections.Counter()
    for w in wheel_paths:
        base = w.rsplit("/", 1)[-1]
        for p in idx["by_tail"].get(base, ()):
            if p == w:
                votes[""] += 1
            elif p.endswith("/" + w):
                votes[p[:-len(w)]] += 1
    hint_prefixes = set()
    if hint:
        hint_prefixes = {hint + "/", hint + "/src/"}
    ordered = sorted(votes, key=lambda pre: (-votes[pre], pre not in hint_prefixes,
                                             pre not in ("", "src/"), len(pre), pre))
    return ordered, votes


# ---------------------------------------------------------------------------------------------
# import-time capability approximation (stdlib ast; never executes anything)

CAP_PREFIXES = {
    "network": ["socket.", "urllib.request.", "urllib3.", "http.client.", "requests.", "httpx.",
                "aiohttp.", "ftplib.", "smtplib.", "urllib.urlopen", "urllib2.", "websocket."],
    "process": ["subprocess.", "os.system", "os.popen", "os.exec", "os.spawn", "os.startfile",
                "pty.spawn", "commands.getoutput"],
    "dynamic-exec": ["exec", "eval", "compile", "__import__", "types.FunctionType",
                     "builtins.exec", "builtins.eval"],
    "decode": ["base64.", "zlib.decompress", "binascii.", "codecs.decode", "bytes.fromhex",
               "lzma.decompress", "bz2.decompress", "gzip.decompress"],
    "deserialize": ["pickle.load", "marshal.load", "dill.load", "cPickle.load"],
    "native-ffi": ["ctypes.", "cffi.", "_cffi_backend.", "_ctypes."],
    "env": ["os.environ", "os.getenv"],
}
EXACT = {"exec", "eval", "compile", "__import__"}
STRONG = {"network", "process", "dynamic-exec", "decode", "deserialize", "native-ffi"}


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _cap_of(name):
    for cap, prefixes in CAP_PREFIXES.items():
        for p in prefixes:
            if p in EXACT:
                if name == p:
                    return cap
            elif name == p.rstrip(".") or name.startswith(p):
                return cap
    return None


def capabilities(src):
    """Return {"import_time": [...], "anywhere": [...]} or None if the file does not parse."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    alias = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                alias[(a.asname or a.name.split(".")[0])] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                alias[a.asname or a.name] = node.module + "." + a.name
    found = {"import_time": set(), "anywhere": set()}

    def resolve(name):
        head, _, tail = name.partition(".")
        if head in alias:
            return alias[head] + ("." + tail if tail else "")
        return name

    def visit(node, in_func):
        for child in ast.iter_child_nodes(node):
            deeper = in_func or isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
            target = None
            if isinstance(child, ast.Call):
                target = _dotted(child.func)
            elif isinstance(child, (ast.Attribute, ast.Subscript)):
                target = _dotted(child if isinstance(child, ast.Attribute) else child.value)
                if target and not resolve(target).startswith("os.environ"):
                    target = None
            if target:
                cap = _cap_of(resolve(target))
                if cap:
                    found["anywhere"].add(cap)
                    if not in_func:
                        found["import_time"].add(cap)
            visit(child, deeper)

    try:
        visit(tree, False)
    except RecursionError:
        return None
    return {k: sorted(v) for k, v in found.items()}


# ---------------------------------------------------------------------------------------------
# reasons

VERSION_FILE_RE = re.compile(
    r"(^|/)(_?_?version_?_?|_version_info|_generated_version|__about__|_about|about|__version__|"
    r"version_info|_version_meta|_scm_version|__init__)\.py$")
STRICT_VERSION_FILE_RE = re.compile(
    r"(^|/)(_?_?version_?_?|_version_info|_generated_version|_version_meta|_scm_version|"
    r"version_info|_build_info|build_info|_buildinfo|git_version|_git_version)\.py$")
VENDOR_RE = re.compile(r"(^|/)(_?vendor(ed)?|_?third_?party|extern(al)?|_bundled|_distutils)(/|$)", re.I)
GENERATED_MARK_RE = re.compile(
    rb"(do not edit|auto-?generated|autogenerated|generated by|generated from|"
    rb"this file (is|was) (auto)?generated|code generator)", re.I)
TEMPLATE_SUFFIXES = [".in", ".tmpl", ".template", ".j2", ".jinja", ".jinja2", ".tpl", ".mako", ".tp"]


def submodule_paths(gitmodules):
    return [m.group(1).strip().strip("/") for m in re.finditer(r"^\s*path\s*=\s*(.+)$", gitmodules, re.M)]


MATURIN_INIT_RE = re.compile(
    rb"\Afrom \.(\w+) import \*\s+__doc__ = \1\.__doc__\s+if hasattr\(\1, \"__all__\"\):\s+"
    rb"__all__ = \1\.__all__\s*\Z")


def reason_absent(path, data, idx, prefixes):
    base = path.rsplit("/", 1)[-1]
    if base == "__init__.py" and MATURIN_INIT_RE.match(data):
        return "package __init__ written by build backend (maturin re-export stub)"
    head = b"\n".join(data.split(b"\n", 12)[:12])
    if STRICT_VERSION_FILE_RE.search(path):
        return "generated version/build-info file"
    if re.search(r"_pb2(_grpc)?\.py$", path) or base.endswith("_pb2.pyi"):
        return "build-time code generation (protobuf)"
    stem = path[:-3]
    for pre in prefixes[:4] or [""]:
        for suf in TEMPLATE_SUFFIXES:
            if (pre + path + suf) in idx["paths"] or (pre + stem + suf) in idx["paths"] or \
                    (pre + stem + suf + ".py") in idx["paths"]:
                return "template in repository (%s)" % suf
        for ext in (".pyx", ".pyx.in", ".py.cython"):
            if (pre + stem + ext) in idx["paths"]:
                return "Cython source in repository"
        for sub in submodule_paths(idx["gitmodules"]):
            if (pre + path).startswith(sub + "/"):
                return "git submodule (not in tag archive)"
    for link in idx["symlinks"]:
        for pre in prefixes[:4] or [""]:
            if (pre + path).startswith(link + "/"):
                return "symlinked directory in repository"
    if VENDOR_RE.search(path):
        return "vendored code fetched at build time"
    if GENERATED_MARK_RE.search(head):
        return "build-time code generation (generated-file marker)"
    if len(data.strip()) == 0:
        return "empty file created by build"
    return "unexplained"


def diff_stats(a, b):
    """a = repository bytes, b = wheel bytes."""
    if len(a) > 400_000 or len(b) > 400_000:
        return {"changed": None, "sample": [], "ws_only": False}
    al = a.decode("utf-8", "replace").splitlines()
    bl = b.decode("utf-8", "replace").splitlines()
    ws_only = [x.rstrip() for x in al] == [x.rstrip() for x in bl] or \
        [x.strip() for x in al if x.strip()] == [x.strip() for x in bl if x.strip()]
    removed, added = [], []
    for line in difflib.unified_diff(al, bl, lineterm="", n=0):
        if line.startswith("---") or line.startswith("+++") or line.startswith("@@"):
            continue
        (added if line.startswith("+") else removed).append(line[1:])
    sample = ["-" + x[:140] for x in removed[:4]] + ["+" + x[:140] for x in added[:4]]
    return {"changed": len(removed) + len(added), "removed": removed, "added": added,
            "sample": sample, "ws_only": ws_only}


VERSION_LINE_RE = re.compile(r"version|__date__|__build__|__commit__|revision|git_|\d+\.\d+", re.I)


def reason_different(path, repo_bytes, wheel_bytes, version):
    st = diff_stats(repo_bytes, wheel_bytes)
    if st["changed"] is None:
        return "content differs (large file, not diffed)", st
    if st["ws_only"]:
        return "whitespace only", st
    lines = [x for x in st["removed"] + st["added"] if x.strip()]
    if b"versioneer" in repo_bytes[:4000] or b"git_refnames" in repo_bytes:
        return "version file rewritten at build (versioneer)", st
    if lines and len(lines) <= 12 and all(VERSION_LINE_RE.search(x) for x in lines):
        return "version stamp rewritten at build", st
    if STRICT_VERSION_FILE_RE.search(path):
        return "version/build-info file rewritten at build", st
    return "content differs", st


# ---------------------------------------------------------------------------------------------
# PyPI attestation presence (metadata only)


def pypi_provenance(name, version, filename):
    url = "https://pypi.org/integrity/%s/%s/%s/provenance" % (
        urllib.parse.quote(norm_name(name)), urllib.parse.quote(version), urllib.parse.quote(filename))
    status, data = http_get(url, max_bytes=8 * 1024 * 1024, tries=2)
    out = {"status": status, "has_attestation": status == 200}
    if status == 200 and data:
        try:
            doc = json.loads(data)
            pubs = [b.get("publisher", {}) for b in doc.get("attestation_bundles", [])]
            out["publishers"] = [{"kind": p.get("kind"), "repository": p.get("repository"),
                                  "workflow": p.get("workflow"), "environment": p.get("environment")}
                                 for p in pubs]
        except ValueError:
            out["parse_error"] = True
    return out


# ---------------------------------------------------------------------------------------------
# per-package study


CONTROL_NEW = (b"# synthetic control file written by the study script; never executed\n"
               b"import subprocess\nsubprocess.run(['true'])\n")
CONTROL_APPEND = (b"\n# synthetic control line appended by the study script; never executed\n"
                  b"import base64\nexec(base64.b64decode('cGFzcw=='))\n")


def add_controls(py):
    """Simulate an injected release in memory: one new file and one modified file (harmless text)."""
    paths = sorted(py)
    inits = [p for p in paths if p.endswith("/__init__.py")]
    target = (inits or paths)[0]
    new = (target.rsplit("/", 1)[0] + "/" if "/" in target else "") + "zz_study_control_added.py"
    py[new] = CONTROL_NEW
    py[target] = py[target] + CONTROL_APPEND
    return new, target


def study_package(pkg, wheel_path, work, check_pypi=True, inject=False, dir_suffix=""):
    rec = {"package": pkg, "wheel": os.path.basename(wheel_path),
           "pure_python": wheel_path.endswith("-none-any.whl")}
    w = read_wheel(wheel_path)
    name, version = w["name"] or pkg, w["version"]
    rec.update({"name": name, "version": version, "generator": w["generator"],
                "n_py": len(w["py"]), "n_native_ext": w["n_native_ext"]})
    if check_pypi:
        rec["pypi_provenance"] = pypi_provenance(name, version, os.path.basename(wheel_path))
    if inject and w["py"]:
        rec["control_new"], rec["control_modified"] = add_controls(w["py"])
    cands = repo_candidates(w["urls"])
    rec["repo_found"] = bool(cands)
    rec["tag_found"] = False
    rec["compared"] = False
    if not cands:
        rec["stage"] = "no-repository-url"
        rec["metadata_urls"] = [u for _, u in w["urls"]][:8]
        return rec
    if not w["py"]:
        rec["stage"] = "no-py-files"
        rec["repo"] = "%s/%s" % (cands[0]["host"], cands[0]["repo"])
        return rec
    tag = None
    notes = []
    chosen = None
    for c in cands[:3]:
        status, tags = list_tags(c["host"], c["repo"])
        if status != 200:
            notes.append("%s/%s: refs HTTP %s" % (c["host"], c["repo"], status))
            continue
        chosen = chosen or c
        t, how = find_tag(tags, name, version)
        if t:
            tag, chosen = t, c
            rec.update({"tag": t, "tag_how": how, "tag_sha": tags[t], "n_tags": len(tags)})
            break
        notes.append("%s/%s: %s" % (c["host"], c["repo"], how))
    rec["notes"] = notes
    if chosen is None:
        rec["stage"] = "repository-unreachable"
        rec["repo"] = "%s/%s" % (cands[0]["host"], cands[0]["repo"])
        rec["repo_reachable"] = False
        return rec
    rec["repo"] = "%s/%s" % (chosen["host"], chosen["repo"])
    rec["repo_reachable"] = True
    rec["subdir_hint"] = chosen["subdir"]
    if not tag:
        rec["stage"] = "no-tag"
        return rec
    rec["tag_found"] = True
    pkg_dir = os.path.join(work, re.sub(r"[^A-Za-z0-9_.-]", "_", pkg) + dir_suffix)
    os.makedirs(pkg_dir, exist_ok=True)
    tar_path = os.path.join(pkg_dir, "source.tar.gz")
    if not os.path.exists(tar_path):
        status, size = http_get(archive_url(chosen["host"], chosen["repo"], tag), dest=tar_path,
                                max_bytes=MAX_ARCHIVE)
        if status != 200:
            rec["stage"] = "archive-download-failed"
            rec["archive_status"] = status
            return rec
    rec["archive_bytes"] = os.path.getsize(tar_path)
    try:
        idx = index_tarball(tar_path, w["py"])
    except (tarfile.TarError, EOFError, OSError) as e:
        rec["stage"] = "archive-unreadable"
        rec["archive_error"] = type(e).__name__
        return rec
    prefixes, votes = infer_prefixes(list(w["py"]), idx, chosen["subdir"])
    rec["prefixes"] = [{"prefix": p, "votes": votes[p]} for p in prefixes[:5]]
    rec["n_repo_py"] = len(idx["py"])
    rec["repo_has_gitmodules"] = bool(idx["gitmodules"])
    counts = collections.Counter()
    files = []
    for path, data in sorted(w["py"].items()):
        h = sha(data)
        hn = sha(norm_eol(data))
        status, where, secondary = "absent", None, False
        hits = [(i, pre) for i, pre in enumerate(prefixes) if (pre + path) in idx["py"]]
        # primary prefix first; among secondary prefixes prefer an identical file
        hits.sort(key=lambda t: (t[0] != 0, idx["py"][t[1] + path][0] != h, t[0]))
        if hits:
            i, pre = hits[0]
            where = pre + path
            secondary = i != 0
            rh, rhn = idx["py"][where]
            status = "identical" if rh == h else ("identical_eol" if rhn == hn else "different")
        counts[status] += 1
        if secondary:
            counts["matched_via_secondary_prefix"] += 1
        if status in ("identical", "identical_eol"):
            continue
        entry = {"path": path, "status": status, "size": len(data)}
        caps = capabilities(data)
        entry["parses"] = caps is not None
        if status == "absent":
            if h in idx["all_sha"]:
                entry["same_content_elsewhere"] = idx["all_sha"][h]
                counts["absent_but_same_content_elsewhere"] += 1
                entry["reason"] = "relocated: identical content at another repository path" \
                    if len(data.strip()) else "empty file"
            else:
                entry["reason"] = reason_absent(path, data, idx, prefixes)
            entry["caps_import_time"] = caps["import_time"] if caps else None
            entry["caps_anywhere"] = caps["anywhere"] if caps else None
        else:
            repo_bytes = idx["content"].get(where)
            if repo_bytes is None:
                entry["reason"], st = "content differs (repository copy not retained)", {"changed": None, "sample": []}
                rcaps = None
            else:
                entry["reason"], st = reason_different(path, repo_bytes, data, version)
                rcaps = capabilities(repo_bytes)
            entry["repo_path"] = where
            entry["changed_lines"] = st.get("changed")
            entry["diff_sample"] = st.get("sample", [])
            if caps is not None:
                base_it = set(rcaps["import_time"]) if rcaps else set()
                base_any = set(rcaps["anywhere"]) if rcaps else set()
                entry["caps_import_time"] = sorted(set(caps["import_time"]) - base_it)
                entry["caps_anywhere"] = sorted(set(caps["anywhere"]) - base_any)
            else:
                entry["caps_import_time"] = entry["caps_anywhere"] = None
        files.append(entry)
    rec["counts"] = {k: counts.get(k, 0) for k in
                     ("identical", "identical_eol", "different", "absent",
                      "matched_via_secondary_prefix", "absent_but_same_content_elsewhere")}
    rec["rule_hits"] = rule_hits({"nonmatching_files": files})
    rec["nonmatching_files"] = files[:1500]
    rec["nonmatching_truncated"] = len(files) > 1500
    rec["reason_counts"] = dict(collections.Counter(f["reason"] for f in files))
    rec["compared"] = True
    rec["stage"] = "compared"
    rec["all_match"] = counts["different"] == 0 and counts["absent"] == 0
    return rec


# ---------------------------------------------------------------------------------------------
# rules and summary

BENIGN_ABSENT = ("generated version/build-info file", "empty file created by build", "empty file",
                 "relocated: identical content at another repository path")
BENIGN_DIFF = ("whitespace only", "version stamp rewritten at build",
               "version file rewritten at build (versioneer)",
               "version/build-info file rewritten at build")


def rule_hits(rec):
    """Which candidate rules would raise an alarm on this (benign) release."""
    files = rec.get("nonmatching_files", [])
    strong = lambda caps: bool(caps) and bool(set(caps) & STRONG)
    r = {}
    r["R0_any_py_not_identical"] = bool(files)
    r["R1_any_py_absent"] = any(f["status"] == "absent" for f in files)
    r["R2_absent_or_different_excluding_version_stamps"] = any(
        (f["status"] == "absent" and f["reason"] not in BENIGN_ABSENT) or
        (f["status"] == "different" and f["reason"] not in BENIGN_DIFF) for f in files)
    r["R3_new_code_with_any_strong_capability"] = any(
        f.get("caps_anywhere") is None or strong(f.get("caps_anywhere")) for f in files
        if not (f["status"] == "absent" and "same_content_elsewhere" in f))
    r["R4_new_code_with_import_time_strong_capability"] = any(
        f.get("caps_import_time") is None or strong(f.get("caps_import_time")) for f in files
        if not (f["status"] == "absent" and "same_content_elsewhere" in f))
    r["R4b_same_but_unparseable_files_ignored"] = any(
        strong(f.get("caps_import_time")) for f in files
        if not (f["status"] == "absent" and "same_content_elsewhere" in f))
    return r


def summarise(records):
    n = len(records)
    comp = [r for r in records if r.get("compared")]
    s = {"n_sampled": n}
    s["repo_url_in_metadata"] = share(sum(r["repo_found"] for r in records), n)
    s["repo_reachable"] = share(sum(bool(r.get("repo_reachable")) or r.get("stage") in (
        "compared", "no-tag", "archive-download-failed", "archive-unreadable") for r in records), n)
    s["tag_found"] = share(sum(r["tag_found"] for r in records), n)
    s["check_can_run"] = share(len(comp), n)
    with_py = [r for r in records if r.get("n_py")]
    s["check_can_run_of_packages_with_py"] = share(len(comp), len(with_py))
    s["stages"] = dict(collections.Counter(r["stage"] for r in records))
    for label, subset in (("all", comp), ("pure", [r for r in comp if r["pure_python"]]),
                          ("native", [r for r in comp if not r["pure_python"]])):
        m = len(subset)
        s["all_py_match_given_compared_" + label] = share(sum(r["all_match"] for r in subset), m)
    s["all_py_match_of_all_sampled"] = share(sum(bool(r.get("all_match")) for r in records), n)
    tot = collections.Counter()
    reasons_files = collections.Counter()
    reasons_pkgs = collections.Counter()
    for r in comp:
        tot.update(r["counts"])
        tot["n_py"] += r["n_py"]
        reasons_files.update(r["reason_counts"])
        reasons_pkgs.update(set(r["reason_counts"]))
    s["file_totals"] = dict(tot)
    s["reasons_by_files"] = dict(reasons_files.most_common())
    s["reasons_by_packages"] = dict(reasons_pkgs.most_common())
    rules = collections.Counter()
    for r in comp:
        rules.update(k for k, v in r["rule_hits"].items() if v)
    s["false_alarm_rate_given_compared"] = {
        k: share(rules.get(k, 0), len(comp)) for k in (
            "R0_any_py_not_identical", "R1_any_py_absent",
            "R2_absent_or_different_excluding_version_stamps",
            "R3_new_code_with_any_strong_capability",
            "R4_new_code_with_import_time_strong_capability",
            "R4b_same_but_unparseable_files_ignored")}
    prov = [r for r in records if "pypi_provenance" in r]
    s["pypi_attestation_present"] = share(sum(r["pypi_provenance"]["has_attestation"] for r in prov), len(prov))
    s["attested_and_compared"] = sum(1 for r in comp if r.get("pypi_provenance", {}).get("has_attestation"))
    s["attested_and_all_match"] = sum(1 for r in comp if r.get("pypi_provenance", {}).get("has_attestation") and r["all_match"])
    return s


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--samples", nargs="+", required=True, help="sample roots (<root>/<package>/*.whl)")
    ap.add_argument("--work", required=True, help="download directory (one fresh subdirectory per package)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--n-pure", type=int, default=40)
    ap.add_argument("--n-native", type=int, default=20)
    ap.add_argument("--seed", type=int, default=20261211)
    ap.add_argument("--only", nargs="*", help="restrict to these package names (debugging)")
    ap.add_argument("--no-pypi", action="store_true")
    ap.add_argument("--redo", nargs="*", default=[], help="recompute these packages even if cached in --out")
    ap.add_argument("--baseline", action="store_true",
                    help="for packages with a mismatch, also compare the previous release with its tag")
    ap.add_argument("--control", action="store_true",
                    help="after the study, re-run each compared package with two synthetic, harmless "
                         "injected changes held in memory and record whether the check reports them")
    ap.add_argument("--control-max-archive", type=int, default=60 * 1024 * 1024)
    args = ap.parse_args()

    here = os.path.realpath(os.getcwd())
    work = os.path.realpath(args.work)
    if here == work or here.startswith(work + os.sep):
        sys.exit("refusing to run from inside the download directory")
    os.makedirs(work, exist_ok=True)

    sample, avail = select_sample(args.samples, args.n_pure, args.n_native, args.seed)
    if args.only:
        sample = [s for s in sample if s[0] in args.only]
    records = []
    existing = {}
    if os.path.exists(args.out) and not args.only:
        try:
            with open(args.out) as f:
                existing = {r["package"]: r for r in json.load(f)["packages"]}
        except (ValueError, KeyError):
            existing = {}
    for i, (pkg, wheel) in enumerate(sample):
        if pkg in existing and pkg not in args.redo and existing[pkg].get("stage") in ("compared", "no-repository-url", "no-tag", "no-py-files"):
            rec = existing[pkg]
        else:
            try:
                rec = study_package(pkg, wheel, work, check_pypi=not args.no_pypi)
            except Exception as e:  # keep going; record the failure as a coverage gap
                rec = {"package": pkg, "wheel": os.path.basename(wheel),
                       "pure_python": wheel.endswith("-none-any.whl"), "repo_found": False,
                       "tag_found": False, "compared": False,
                       "stage": "script-error", "error": "%s: %s" % (type(e).__name__, str(e)[:200])}
        records.append(rec)
        c = rec.get("counts", {})
        print("[%2d/%d] %-40s %-24s py=%s id=%s eol=%s diff=%s absent=%s" % (
            i + 1, len(sample), pkg, rec["stage"], rec.get("n_py"), c.get("identical"),
            c.get("identical_eol"), c.get("different"), c.get("absent")), flush=True)
        out = {"study": "source-match", "seed": args.seed, "sample_roots": [os.path.basename(os.path.normpath(s)) for s in args.samples],
               "available": avail, "n_pure_requested": args.n_pure, "n_native_requested": args.n_native,
               "summary": summarise(records), "packages": records}
        if not args.only:
            os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
            tmp = args.out + ".tmp"
            with open(tmp, "w") as f:
                json.dump(out, f, indent=1, sort_keys=True)
            os.replace(tmp, args.out)
    if args.baseline and not args.only:
        # For releases with a mismatch, compare the previous release on disk with its own tag:
        # a mismatching path that was already mismatching one release earlier is build noise.
        wheels = dict(sample)
        for rec in records:
            if not rec.get("compared") or rec.get("all_match") or "previous" in rec:
                continue
            d = os.path.dirname(wheels[rec["package"]])
            older = sorted({f.split("-")[1] for f in os.listdir(d) if f.endswith(".whl")}, key=version_key)
            older = [v for v in older if version_key(v) < version_key(rec["wheel"].split("-")[1])]
            if not older:
                rec["previous"] = {"stage": "no-previous-wheel"}
                continue
            prev_wheel = sorted(f for f in os.listdir(d) if f.endswith(".whl") and f.split("-")[1] == older[-1])[0]
            p = study_package(rec["package"], os.path.join(d, prev_wheel), work, check_pypi=False,
                              dir_suffix="__previous")
            prev_bad = {f["path"]: f["status"] for f in p.get("nonmatching_files", [])}
            rec["previous"] = {"version": p.get("version"), "stage": p["stage"], "tag": p.get("tag"),
                               "counts": p.get("counts"), "n_py": p.get("n_py")}
            if p.get("compared"):
                new = [f for f in rec["nonmatching_files"] if f["path"] not in prev_bad]
                rec["previous"]["mismatching_paths_new_in_this_release"] = [
                    {"path": f["path"], "status": f["status"], "reason": f["reason"],
                     "caps_import_time": f.get("caps_import_time"), "caps_anywhere": f.get("caps_anywhere")}
                    for f in new][:200]
                rec["previous"]["n_new_mismatching_paths"] = len(new)
                rec["previous"]["n_new_with_strong_capability"] = sum(
                    1 for f in new if f.get("caps_anywhere") is None or set(f["caps_anywhere"]) & STRONG)
            print("baseline %-30s prev=%s stage=%s new_paths=%s" % (
                rec["package"], p.get("version"), p["stage"], rec["previous"].get("n_new_mismatching_paths")), flush=True)
        base = [r for r in records if r.get("compared")]
        ok = [r for r in base if r.get("all_match") or "n_new_mismatching_paths" in r.get("previous", {})]
        alarms = sum(1 for r in ok if not r.get("all_match") and r["previous"]["n_new_mismatching_paths"] > 0)
        alarms_cap = sum(1 for r in ok if not r.get("all_match") and r["previous"]["n_new_with_strong_capability"] > 0)
        out["baseline_rule"] = {
            "note": "alarm = a .py path that mismatches the tag now and did not mismatch in the previous release",
            "evaluable": len(ok), "alarm_any_new_mismatching_path": share(alarms, len(ok)),
            "alarm_new_mismatching_path_with_strong_capability": share(alarms_cap, len(ok))}
        with open(args.out, "w") as f:
            json.dump(out, f, indent=1, sort_keys=True)
    if args.control and not args.only:
        ctl = []
        wheels = dict(sample)
        for rec in records:
            if not rec.get("compared") or rec.get("archive_bytes", 0) > args.control_max_archive:
                continue
            c = study_package(rec["package"], wheels[rec["package"]], work, check_pypi=False, inject=True)
            by_path = {f["path"]: f for f in c.get("nonmatching_files", [])}
            new, mod = by_path.get(c.get("control_new")), by_path.get(c.get("control_modified"))
            ctl.append({
                "package": rec["package"],
                "new_file_reported_absent": bool(new) and new["status"] == "absent",
                "new_file_import_time_caps": new.get("caps_import_time") if new else None,
                "modified_file_reported": bool(mod),
                    "modified_file_status": mod["status"] if mod else None,
                "modified_file_gained_import_time_caps": mod.get("caps_import_time") if mod else None,
                "modified_file_baseline_status": "identical" if not any(
                    f["path"] == c.get("control_modified") for f in rec["nonmatching_files"]) else "not identical",
            })
            print("control %-36s new=%s mod=%s" % (rec["package"], ctl[-1]["new_file_reported_absent"],
                                                    ctl[-1]["modified_file_reported"]), flush=True)
        both = sum(1 for c in ctl if c["new_file_reported_absent"] and c["modified_file_reported"]
                   and set(c["new_file_import_time_caps"] or []) & STRONG
                   and set(c["modified_file_gained_import_time_caps"] or []) & STRONG)
        out["injection_control"] = {"note": "synthetic harmless edits held in memory; mechanism check only",
                                    "detected_both_with_import_time_capability": share(both, len(ctl)),
                                    "packages": ctl}
        with open(args.out, "w") as f:
            json.dump(out, f, indent=1, sort_keys=True)
    print(json.dumps(summarise(records), indent=1))
    if args.only:
        for r in records:
            print(json.dumps(r, indent=1)[:6000])


if __name__ == "__main__":
    main()
