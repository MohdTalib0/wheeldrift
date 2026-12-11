//! Extract coarse capabilities from Python source with Ruff's parser.
//!
//! The extractor is static and never runs code. Calls are resolved through the file's own import
//! aliases (`import base64 as b`, `from subprocess import run`), so `b.b64decode(...)` is
//! recognised as `base64.b64decode`. Each capability records its scope: code that runs at import
//! time (module or class body) is far more interesting than code inside a function.

use std::collections::{BTreeSet, HashMap, HashSet};

use ruff_python_ast::visitor::{walk_expr, walk_stmt, Visitor};
use ruff_python_ast::{Expr, PySourceType, Stmt};
use ruff_text_size::Ranged;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Cap {
    /// Opens network connections (socket, urllib, http.client, requests, httpx, ...).
    Network,
    /// Starts processes (subprocess, os.system, os.popen, os.exec*, ...).
    Process,
    /// Runs dynamically built code (exec, eval, compile, types.FunctionType).
    DynamicExec,
    /// Decodes or decompresses data (base64, zlib, codecs, binascii, bytes.fromhex).
    Decode,
    /// Deserialises objects that can run code (pickle, marshal, dill).
    Deserialize,
    /// Calls native code directly (ctypes, cffi).
    NativeFfi,
    /// Reads environment variables.
    Env,
    /// Mentions a credential or secret location (~/.aws/credentials, ~/.ssh/id_*, .pypirc, ...).
    CredentialPath,
    /// A URL whose host is a raw IP address.
    IpUrl,
    /// exec/eval/compile applied to decoded or deserialised data.
    DecodeExec,
    /// Python code hidden inside an encoded (base64 / zlib) string literal.
    EncodedCode,
    /// A sensitive call whose name is assembled at runtime (concatenation, `chr`, `join`,
    /// reversal, decoding) instead of written out, e.g. `__import__("sub" + "process")`.
    ObfuscatedCall,
    /// Import-time call whose target is computed (`table[key](...)`, `make()(...)`), so the
    /// analysis cannot say what runs.
    ComputedCall,
    /// Import-time `__import__(name)` / `import_module(name)` with a name that is not a constant.
    ComputedImport,
    /// Import-time `getattr(obj, name)(...)` with a name that is not a constant.
    ComputedAttrCall,
    /// A process, network or exec function used as a value at import time (stored in a
    /// container or attribute, or passed along) instead of being called directly.
    CapabilityRef,
    /// One function both makes a file executable (`os.chmod`) and starts a process: the shape
    /// of code that runs a file it has just written or downloaded.
    RunDropped,
}

impl Cap {
    pub fn as_str(self) -> &'static str {
        match self {
            Cap::Network => "network",
            Cap::Process => "process",
            Cap::DynamicExec => "dynamic-exec",
            Cap::Decode => "decode",
            Cap::Deserialize => "deserialize",
            Cap::NativeFfi => "native-ffi",
            Cap::Env => "env",
            Cap::CredentialPath => "credential-path",
            Cap::IpUrl => "ip-url",
            Cap::DecodeExec => "decode-exec",
            Cap::EncodedCode => "encoded-code",
            Cap::ObfuscatedCall => "obfuscated-call",
            Cap::ComputedCall => "computed-call",
            Cap::ComputedImport => "computed-import",
            Cap::ComputedAttrCall => "computed-attr-call",
            Cap::CapabilityRef => "capability-ref",
            Cap::RunDropped => "run-dropped-file",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    /// Runs when the module is imported (module body, class bodies, decorators).
    ImportTime,
    /// Inside a function, lambda or `if __name__ == "__main__":` block.
    Deferred,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hit {
    pub cap: Cap,
    pub scope: Scope,
    /// 1-based line of the first occurrence.
    pub line: u32,
    /// What matched, e.g. `subprocess.run` or a literal excerpt.
    pub evidence: String,
}

#[derive(Debug, Default, Clone)]
pub struct FileCaps {
    /// First hit per (cap, scope).
    pub hits: Vec<Hit>,
    /// The file had syntax errors; results are from error-tolerant parsing.
    pub partial: bool,
}

impl FileCaps {
    pub fn set(&self) -> BTreeSet<(Cap, Scope)> {
        self.hits.iter().map(|h| (h.cap, h.scope)).collect()
    }
    pub fn caps(&self) -> BTreeSet<Cap> {
        self.hits.iter().map(|h| h.cap).collect()
    }
}

const NETWORK: &[&str] = &[
    "socket.socket",
    "socket.create_connection",
    "socket.getaddrinfo",
    "socket.gethostbyname",
    "socket.gethostbyname_ex",
    "urllib.request.urlopen",
    "urllib.request.urlretrieve",
    "urllib.request.Request",
    "urllib.request.build_opener",
    "urllib2.urlopen",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
    "requests.",
    "httpx.",
    "aiohttp.ClientSession",
    "aiohttp.request",
    "urllib3.PoolManager",
    "urllib3.request",
    "urllib3.HTTPConnectionPool",
    "ftplib.FTP",
    "ftplib.FTP_TLS",
    "smtplib.SMTP",
    "smtplib.SMTP_SSL",
    "smtplib.LMTP",
    "poplib.POP3",
    "poplib.POP3_SSL",
    "imaplib.IMAP4",
    "imaplib.IMAP4_SSL",
    "nntplib.NNTP",
    "xmlrpc.client.ServerProxy",
    // Log handlers that send records over the network when a log call runs.
    "logging.handlers.HTTPHandler",
    "logging.handlers.SocketHandler",
    "logging.handlers.DatagramHandler",
    "logging.handlers.SMTPHandler",
    "logging.handlers.SysLogHandler",
    "asyncio.open_connection",
    "asyncio.create_connection",
    "telnetlib.Telnet",
    "websocket.",
    "websockets.connect",
    "paramiko.SSHClient",
    "dns.resolver.",
];
const PROCESS: &[&str] = &[
    "subprocess.",
    "os.system",
    "os.popen",
    "os.exec",
    "os.spawn",
    "os.posix_spawn",
    "os.posix_spawnp",
    "os.forkpty",
    "os.startfile",
    "pty.spawn",
    "commands.getoutput",
    "asyncio.create_subprocess_",
];
const DYNAMIC_EXEC: &[&str] = &[
    "exec",
    "eval",
    "compile",
    "builtins.exec",
    "builtins.eval",
    "builtins.compile",
    "types.FunctionType",
    "types.CodeType",
    "runpy.run_path",
    "runpy.run_module",
    "timeit.timeit",
    "timeit.repeat",
    "timeit.Timer",
];
const DECODE: &[&str] = &[
    "base64.b64decode",
    "base64.b32decode",
    "base64.b16decode",
    "base64.b85decode",
    "base64.a85decode",
    "base64.decodebytes",
    "base64.urlsafe_b64decode",
    "base64.decodestring",
    "zlib.decompress",
    "gzip.decompress",
    "bz2.decompress",
    "lzma.decompress",
    "codecs.decode",
    "binascii.a2b_base64",
    "binascii.unhexlify",
    "binascii.a2b_hex",
    "bytes.fromhex",
    "bytearray.fromhex",
];
const DESERIALIZE: &[&str] = &[
    "pickle.loads",
    "pickle.load",
    "pickle.Unpickler",
    "_pickle.loads",
    "cPickle.loads",
    "marshal.loads",
    "marshal.load",
    "dill.loads",
    "dill.load",
    "cloudpickle.loads",
];
const FFI: &[&str] = &["ctypes.", "_ctypes.", "cffi.FFI"];
const ENV: &[&str] = &["os.environ", "os.getenv", "os.environb", "os.putenv"];
/// Builtins that resolve without an import.
const BUILTINS: &[&str] = &[
    "exec",
    "eval",
    "compile",
    "__import__",
    "getattr",
    "breakpoint",
    "vars",
];
const CREDENTIAL_PATTERNS: &[&str] = &[
    ".aws/credentials",
    ".ssh/id_",
    "id_rsa",
    "id_ed25519",
    ".git-credentials",
    ".pypirc",
    ".npmrc",
    ".kube/config",
    ".docker/config.json",
    "/etc/shadow",
    ".config/gcloud",
    ".azure/",
    "Login Data",
    "wallet.dat",
    ".bash_history",
    ".zsh_history",
];

fn matches(name: &str, table: &[&str]) -> bool {
    table.iter().any(|p| {
        if let Some(prefix) = p.strip_suffix('.') {
            name.starts_with(p) || name == prefix
        } else if p.ends_with('_') {
            name.starts_with(p)
        } else {
            name == *p
                || (p.starts_with("os.exec") || p.starts_with("os.spawn")) && name.starts_with(p)
        }
    })
}

/// Classify a dotted call name. A sink reached through another module's namespace
/// (`shutil.os.system`, `six.moves.urllib.request.urlopen`) is tried by its dotted suffixes,
/// and `posix`/`nt` are `os`.
fn classify_call(name: &str) -> Option<Cap> {
    let os_name;
    let name = match name
        .strip_prefix("posix.")
        .or_else(|| name.strip_prefix("nt."))
    {
        Some(rest) => {
            os_name = format!("os.{rest}");
            os_name.as_str()
        }
        None => name,
    };
    if let Some(c) = classify_exact(name) {
        return Some(c);
    }
    let mut rest = name;
    while let Some((_, tail)) = rest.split_once('.') {
        if !tail.contains('.') {
            break;
        }
        // Only for standard-library roots: a package's own `ctypes` or `requests`
        // submodule is not the library.
        let root = tail.split('.').next().unwrap_or("");
        if matches!(root, "os" | "subprocess" | "socket" | "urllib" | "builtins") {
            if let Some(c) = classify_exact(tail) {
                return Some(c);
            }
        }
        rest = tail;
    }
    None
}

fn classify_exact(name: &str) -> Option<Cap> {
    if matches(name, DYNAMIC_EXEC) {
        Some(Cap::DynamicExec)
    } else if matches(name, DESERIALIZE) {
        Some(Cap::Deserialize)
    } else if matches(name, DECODE) {
        Some(Cap::Decode)
    } else if matches(name, PROCESS) {
        Some(Cap::Process)
    } else if matches(name, NETWORK) {
        Some(Cap::Network)
    } else if matches(name, FFI) {
        Some(Cap::NativeFfi)
    } else if matches(name, ENV) {
        Some(Cap::Env)
    } else {
        None
    }
}

fn is_ip_url(s: &str) -> bool {
    for scheme in ["http://", "https://", "tcp://", "ws://", "wss://"] {
        let mut rest = s;
        while let Some(i) = rest.find(scheme) {
            let host: String = rest[i + scheme.len()..]
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            let parts: Vec<&str> = host.split('.').collect();
            if parts.len() == 4
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.parse::<u16>().is_ok_and(|n| n < 256))
                && !host.starts_with("127.")
                && !host.starts_with("0.")
                && host != "255.255.255.255"
            {
                return true;
            }
            rest = &rest[i + scheme.len()..];
        }
    }
    false
}

struct Collector<'s> {
    src: &'s str,
    aliases: HashMap<String, String>,
    /// Module-level functions that run on import (see `import_time_functions`).
    import_fns: HashSet<String>,
    /// Nesting inside function and class bodies.
    nest: u32,
    deferred: u32,
    hits: Vec<Hit>,
    /// Nesting depth of decoded payloads being analysed.
    depth: u32,
    /// Names bound to a constant string anywhere in the file (`m = "sub" + "process"`).
    consts: HashMap<String, String>,
    /// Names assigned from decoded or deobfuscated data (`x = b64decode(s)`).
    decoded_vars: HashSet<String>,
    /// Set by `resolve` when a name had to be assembled from pieces.
    folded: std::cell::Cell<bool>,
    /// Names bound to a module or library function by assignment (`m = __import__("os")`).
    var_aliases: HashMap<String, String>,
    /// Methods of module-level classes that run on import (see `import_time_functions`).
    import_methods: HashSet<(String, String)>,
    /// Module-level class whose body is being visited.
    class_stack: Vec<String>,
    hook_fns: HashSet<String>,
    /// Inside code that runs on import only because class machinery calls it.
    in_hook: u32,
    /// Top-level package names of the wheel being analysed.
    own_roots: HashSet<String>,
    stars: Vec<String>,
    /// Functions and classes elsewhere in the package that import-time code here uses.
    cross: BTreeSet<String>,
    /// Names defined at module level.
    defs: HashSet<String>,
    /// For each enclosing import-time function: the names its body refers to.
    fn_refs: Vec<HashSet<String>>,
    /// Library modules star-imported (`from os import *`).
    lib_stars: Vec<String>,
    /// Per enclosing function (module level first): where it makes a file executable, and
    /// whether it starts a process.
    frames: Vec<(Option<u32>, bool)>,
    subst: HashMap<String, String>,
}

/// Names a call target can be looked up by at runtime.
const LOOKUPS: &[&str] = &[
    "getattr",
    "builtins.getattr",
    "__import__",
    "builtins.__import__",
    "importlib.import_module",
    "importlib.__import__",
];

fn is_dunder_import(f: &str) -> bool {
    matches!(
        f,
        "__import__" | "builtins.__import__" | "importlib.import_module" | "importlib.__import__"
    )
}

/// A `[::-1]` slice.
fn is_reverse_slice(e: &Expr) -> bool {
    match e {
        Expr::Slice(s) => {
            s.lower.is_none()
                && s.upper.is_none()
                && matches!(s.step.as_deref(), Some(Expr::UnaryOp(u))
                    if u.op == ruff_python_ast::UnaryOp::USub
                    && matches!(&*u.operand, Expr::NumberLiteral(n) if matches!(n.value, ruff_python_ast::Number::Int(ref i) if i.as_u8() == Some(1))))
        }
        _ => false,
    }
}

fn int_lit(e: &Expr) -> Option<u32> {
    match e {
        Expr::NumberLiteral(n) => match &n.value {
            ruff_python_ast::Number::Int(i) => i.as_usize().and_then(|v| u32::try_from(v).ok()),
            _ => None,
        },
        _ => None,
    }
}

/// Bare builtin called by name (not shadowed by an import alias).
fn bare_builtin<'e>(e: &'e Expr, aliases: &HashMap<String, String>) -> Option<&'e str> {
    match e {
        Expr::Name(n) if !aliases.contains_key(n.id.as_str()) => Some(n.id.as_str()),
        _ => None,
    }
}

/// Evaluate an expression to a constant string if it is built only from literals:
/// concatenation, `chr(n)`, `sep.join([...])` (also over `chr(x) for x in [...]`),
/// `.decode()`, `[::-1]`, and names bound to such constants. The flag is true when anything
/// beyond a single plain string literal was needed.
fn fold(
    e: &Expr,
    aliases: &HashMap<String, String>,
    consts: &HashMap<String, String>,
    depth: u32,
) -> Option<(String, bool)> {
    if depth > 16 {
        return None;
    }
    let f = |x: &Expr| fold(x, aliases, consts, depth + 1);
    match e {
        Expr::StringLiteral(s) => Some((s.value.to_str().to_string(), false)),
        Expr::BytesLiteral(b) => {
            let v: Vec<u8> = b.value.bytes().collect();
            Some((String::from_utf8(v).ok()?, false))
        }
        Expr::Name(n) => consts.get(n.id.as_str()).map(|v| (v.clone(), true)),
        Expr::BinOp(b) if b.op == ruff_python_ast::Operator::Add => {
            let (l, _) = f(&b.left)?;
            let (r, _) = f(&b.right)?;
            Some((l + &r, true))
        }
        Expr::Subscript(s) if is_reverse_slice(&s.slice) => {
            let (v, _) = f(&s.value)?;
            Some((v.chars().rev().collect(), true))
        }
        // "%s%s" % ("o", "s")
        Expr::BinOp(b) if b.op == ruff_python_ast::Operator::Mod => {
            let (fmt, _) = f(&b.left)?;
            let args: Vec<String> = match &*b.right {
                Expr::Tuple(t) => t
                    .elts
                    .iter()
                    .map(|x| f(x).map(|v| v.0))
                    .collect::<Option<_>>()?,
                other => vec![f(other)?.0],
            };
            let mut out = String::new();
            let mut it = args.into_iter();
            let mut rest = fmt.as_str();
            while let Some(i) = rest.find('%') {
                out.push_str(&rest[..i]);
                match rest[i + 1..].chars().next()? {
                    's' | 'r' => out.push_str(&it.next()?),
                    '%' => out.push('%'),
                    _ => return None,
                }
                rest = &rest[i + 2..];
            }
            out.push_str(rest);
            Some((out, true))
        }
        // f"{a}process"
        Expr::FString(fs) => {
            let mut out = String::new();
            for part in fs.value.iter() {
                match part {
                    ruff_python_ast::FStringPartRef::Literal(l) => out.push_str(l.value.as_ref()),
                    ruff_python_ast::FStringPartRef::FString(fstr) => {
                        for el in fstr.elements.iter() {
                            match el {
                                ruff_python_ast::InterpolatedStringElement::Literal(l) => {
                                    out.push_str(&l.value)
                                }
                                ruff_python_ast::InterpolatedStringElement::Interpolation(i) => {
                                    if i.format_spec.is_some() {
                                        return None;
                                    }
                                    out.push_str(&f(&i.expression)?.0);
                                }
                            }
                        }
                    }
                }
            }
            Some((out, true))
        }
        Expr::Call(c) => {
            if bare_builtin(&c.func, aliases) == Some("chr") {
                if let [arg] = &c.arguments.args[..] {
                    return Some((char::from_u32(int_lit(arg)?)?.to_string(), true));
                }
                return None;
            }
            let Expr::Attribute(a) = &*c.func else {
                return None;
            };
            match a.attr.as_str() {
                "decode" | "lower" | "strip" => {
                    let (v, folded) = f(&a.value)?;
                    let v = match a.attr.as_str() {
                        "lower" => v.to_lowercase(),
                        "strip" => v.trim().to_string(),
                        _ => v,
                    };
                    Some((v, folded || a.attr.as_str() != "decode"))
                }
                // "{}{}".format("o", "s")
                "format" => {
                    let (fmt, _) = f(&a.value)?;
                    let mut out = fmt;
                    for arg in &c.arguments.args {
                        let (v, _) = f(arg)?;
                        let i = out.find("{}")?;
                        out.replace_range(i..i + 2, &v);
                    }
                    Some((out, true))
                }
                "join" => {
                    let (sep, _) = f(&a.value)?;
                    let [arg] = &c.arguments.args[..] else {
                        return None;
                    };
                    let parts: Vec<String> = match arg {
                        // map(chr, [111, 115])
                        Expr::Call(m)
                            if bare_builtin(&m.func, aliases) == Some("map")
                                && m.arguments.args.len() == 2
                                && bare_builtin(&m.arguments.args[0], aliases) == Some("chr") =>
                        {
                            let elts = match &m.arguments.args[1] {
                                Expr::List(l) => &l.elts,
                                Expr::Tuple(t) => &t.elts,
                                _ => return None,
                            };
                            elts.iter()
                                .map(|x| char::from_u32(int_lit(x)?).map(|c| c.to_string()))
                                .collect::<Option<_>>()?
                        }
                        Expr::List(l) => l
                            .elts
                            .iter()
                            .map(|x| f(x).map(|v| v.0))
                            .collect::<Option<_>>()?,
                        Expr::Tuple(t) => t
                            .elts
                            .iter()
                            .map(|x| f(x).map(|v| v.0))
                            .collect::<Option<_>>()?,
                        Expr::Generator(g) => chr_comprehension(&g.elt, &g.generators, aliases)?,
                        Expr::ListComp(g) => chr_comprehension(&g.elt, &g.generators, aliases)?,
                        _ => return None,
                    };
                    Some((parts.join(&sep), true))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// `chr(x) for x in [104, 105]` -> ["h", "i"].
fn chr_comprehension(
    elt: &Expr,
    gens: &[ruff_python_ast::Comprehension],
    aliases: &HashMap<String, String>,
) -> Option<Vec<String>> {
    let [g] = gens else { return None };
    let Expr::Name(target) = &g.target else {
        return None;
    };
    let Expr::Call(c) = elt else { return None };
    if bare_builtin(&c.func, aliases) != Some("chr") {
        return None;
    }
    if !matches!(&c.arguments.args[..], [Expr::Name(n)] if n.id == target.id) {
        return None;
    }
    let elts = match &g.iter {
        Expr::List(l) => &l.elts,
        Expr::Tuple(t) => &t.elts,
        _ => return None,
    };
    elts.iter()
        .map(|x| char::from_u32(int_lit(x)?).map(|c| c.to_string()))
        .collect()
}

const MAX_DECODE_DEPTH: u32 = 3;
const MIN_ENCODED_LEN: usize = 200;
const MAX_DECODED_BYTES: u64 = 16 * 1024 * 1024;

fn looks_base64(b: &[u8]) -> bool {
    b.len() >= MIN_ENCODED_LEN
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"+/=_-\r\n ".contains(c))
}

/// Peel up to a few layers of base64 / zlib / gzip. Returns the result if at least one
/// layer was removed.
pub fn peel(input: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine;
    use std::io::Read;
    let mut cur = input.to_vec();
    let mut changed = false;
    for _ in 0..6 {
        let next = if looks_base64(&cur) {
            let clean: Vec<u8> = cur
                .iter()
                .copied()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            let clean = String::from_utf8_lossy(&clean)
                .trim_end_matches('=')
                .to_string();
            base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(&clean)
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&clean))
                .ok()
        } else if cur.len() > 2 && cur[0] == 0x78 && matches!(cur[1], 0x01 | 0x5e | 0x9c | 0xda) {
            let mut out = Vec::new();
            flate2::read::ZlibDecoder::new(&cur[..])
                .take(MAX_DECODED_BYTES)
                .read_to_end(&mut out)
                .ok()
                .map(|_| out)
        } else if cur.starts_with(&[0x1f, 0x8b]) {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(&cur[..])
                .take(MAX_DECODED_BYTES)
                .read_to_end(&mut out)
                .ok()
                .map(|_| out)
        } else {
            None
        };
        match next {
            Some(n) if !n.is_empty() => {
                cur = n;
                changed = true;
            }
            _ => break,
        }
    }
    changed.then_some(cur)
}

impl<'s> Collector<'s> {
    fn line(&self, offset: u32) -> u32 {
        let end = (offset as usize).min(self.src.len());
        1 + self.src.as_bytes()[..end]
            .iter()
            .filter(|&&b| b == b'\n')
            .count() as u32
    }

    fn scope(&self) -> Scope {
        if self.deferred > 0 {
            Scope::Deferred
        } else {
            Scope::ImportTime
        }
    }

    /// A capability function used as a value, not called: `{"k": os.system}`, `o.f = os.system`.
    fn cap_ref(&mut self, e: &Expr) {
        if self.scope() != Scope::ImportTime || !matches!(e, Expr::Name(_) | Expr::Attribute(_)) {
            return;
        }
        let Some(n) = self.resolve(e) else { return };
        let last = n.rsplit('.').next().unwrap_or(&n);
        let function_like = last.chars().next().is_some_and(|c| c.is_ascii_lowercase())
            && (n.contains('.') || matches!(n.as_str(), "exec" | "eval"));
        if function_like
            && matches!(
                classify_call(&n),
                Some(Cap::Process | Cap::Network | Cap::DynamicExec)
            )
        {
            self.hit(Cap::CapabilityRef, e.range().start().to_u32(), n);
        }
    }

    fn note_cross(&mut self, e: &Expr) {
        if self.scope() != Scope::ImportTime || self.own_roots.is_empty() {
            return;
        }
        match self.resolve(e) {
            Some(n)
                if n.split('.')
                    .next()
                    .is_some_and(|r| self.own_roots.contains(r)) =>
            {
                self.cross.insert(n);
            }
            None => {
                if let Expr::Name(n) = e {
                    if !self.defs.contains(n.id.as_str()) {
                        for s in &self.stars {
                            self.cross.insert(format!("{s}.{}", n.id.as_str()));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn hit(&mut self, cap: Cap, offset: u32, evidence: String) {
        // Metaclasses and decorators often generate code with exec/eval (namedtuple,
        // dataclass-style records, annotation evaluation); there, plain dynamic exec is
        // treated as deferred. Decoded data executed there is still decode-exec.
        if cap == Cap::Process {
            if let Some(f) = self.frames.last_mut() {
                f.1 = true;
            }
        }
        let scope = if cap == Cap::DynamicExec && self.in_hook > 0 {
            Scope::Deferred
        } else {
            self.scope()
        };
        if self.hits.iter().any(|h| h.cap == cap && h.scope == scope) {
            return;
        }
        let line = self.line(offset);
        let evidence = evidence.chars().take(120).collect();
        self.hits.push(Hit {
            cap,
            scope,
            line,
            evidence,
        });
    }

    /// Leave a function (or the module): report it if it both made a file executable and
    /// started a process.
    fn end_frame(&mut self) {
        if let Some((Some(at), true)) = self.frames.pop() {
            self.hit(
                Cap::RunDropped,
                at,
                "chmod and a process start in the same function".to_string(),
            );
        }
    }

    /// `os.chmod(path, mode)` / `path.chmod(mode)` that can set an execute bit.
    fn note_chmod(&mut self, call: &ruff_python_ast::ExprCall, at: u32) {
        let mode = match self.resolve(&call.func).as_deref() {
            Some("os.chmod" | "os.fchmod" | "os.lchmod") => call.arguments.args.get(1),
            _ => match &*call.func {
                Expr::Attribute(a) if a.attr.as_str() == "chmod" => call.arguments.args.first(),
                _ => return,
            },
        };
        let mode = mode.or_else(|| {
            call.arguments
                .keywords
                .iter()
                .find(|k| k.arg.as_ref().is_some_and(|a| a.as_str() == "mode"))
                .map(|k| &k.value)
        });
        // A constant mode with no execute bit (0o644) is not what we are looking for.
        if let Some(Expr::NumberLiteral(n)) = mode {
            if let ruff_python_ast::Number::Int(i) = &n.value {
                if i.as_u64().is_some_and(|v| v & 0o111 == 0) {
                    return;
                }
            }
        }
        if let Some(f) = self.frames.last_mut() {
            f.0.get_or_insert(at);
        }
    }

    /// Resolve an expression to a dotted name through the file's import aliases.
    fn resolve(&self, e: &Expr) -> Option<String> {
        match e {
            Expr::Name(n) => {
                // Only names bound by an import, or builtins, can be modules or library
                // functions; anything else is a local (`requests = {}` is not the library).
                let id = n.id.as_str();
                match self.aliases.get(id).or_else(|| self.var_aliases.get(id)) {
                    Some(full) => Some(full.clone()),
                    None if BUILTINS.contains(&id) => Some(id.to_string()),
                    // `__builtins__` is the builtins module (or its dict) in every module.
                    None if id == "__builtins__" => Some("builtins".to_string()),
                    // from os import *; system(...)
                    None => self
                        .lib_stars
                        .iter()
                        .map(|m| format!("{m}.{id}"))
                        .find(|n| !self.defs.contains(id) && classify_call(n).is_some()),
                }
            }
            // (f := os.system)(...)
            Expr::Named(n) => self.resolve(&n.value),
            // frame.f_builtins is the builtins dict, reached through a frame object.
            Expr::Attribute(a) if a.attr.as_str() == "f_builtins" => {
                self.note_folded(true);
                Some("builtins".to_string())
            }
            Expr::Attribute(a) => {
                let base = self.resolve(&a.value)?;
                let full = format!("{base}.{}", a.attr.as_str());
                // pkg._b.run where _b imported it from a library.
                Some(self.subst.get(&full).cloned().unwrap_or(full))
            }
            Expr::Call(c) => {
                // operator.attrgetter("system")(os) -> os.system
                if let Expr::Call(inner) = &*c.func {
                    if self.resolve(&inner.func).as_deref() == Some("operator.attrgetter") {
                        let (m, _) = self.fold(inner.arguments.args.first()?)?;
                        let obj = self.resolve(c.arguments.args.first()?)?;
                        self.note_folded(true);
                        return Some(format!("{obj}.{m}"));
                    }
                }
                // __import__("subprocess") / importlib.import_module("subprocess")
                let f = self.resolve(&c.func)?;
                // getattr(ctypes, "CDLL") is ctypes.CDLL spelled to dodge name matching.
                if f == "getattr" || f == "builtins.getattr" {
                    if let [obj, attr, ..] = &c.arguments.args[..] {
                        let (attr, folded) = self.fold(attr)?;
                        let base = self.resolve(obj)?;
                        self.note_folded(folded);
                        return Some(format!("{base}.{attr}"));
                    }
                }
                if is_dunder_import(&f) {
                    if let Some(arg) = c.arguments.args.first() {
                        let (m, folded) = self.fold(arg)?;
                        self.note_folded(folded);
                        return Some(m);
                    }
                }
                // functools.reduce(getattr, ["path", "system"], os) -> os.path.system
                if f == "functools.reduce" {
                    if let [g, names, base, ..] = &c.arguments.args[..] {
                        if matches!(
                            self.resolve(g).as_deref(),
                            Some("getattr" | "builtins.getattr")
                        ) {
                            let elts = match names {
                                Expr::List(l) => &l.elts,
                                Expr::Tuple(t) => &t.elts,
                                _ => return None,
                            };
                            let mut out = self.resolve(base)?;
                            for n in elts {
                                out = format!("{out}.{}", self.fold(n)?.0);
                            }
                            self.note_folded(true);
                            return Some(out);
                        }
                    }
                }
                // sys.modules.get("os")
                if f == "sys.modules.get" {
                    let (m, folded) = self.fold(c.arguments.args.first()?)?;
                    self.note_folded(folded);
                    return Some(m);
                }
                // vars(builtins) / builtins.__dict__ are looked up by subscript below.
                if f == "vars" {
                    if let [obj] = &c.arguments.args[..] {
                        return Some(format!("{}.__dict__", self.resolve(obj)?));
                    }
                }
                None
            }
            // __builtins__["exec"], builtins.__dict__["exec"], sys.modules["os"]
            Expr::Subscript(s) => {
                if let Expr::Attribute(a) = &*s.value {
                    if a.attr.as_str() == "f_globals"
                        && self.fold(&s.slice).is_some_and(|k| k.0 == "__builtins__")
                    {
                        self.note_folded(true);
                        return Some("builtins".to_string());
                    }
                }
                // globals()["os"], vars()["os"], locals()["os"]
                if let Expr::Call(c) = &*s.value {
                    if matches!(
                        bare_builtin(&c.func, &self.aliases),
                        Some("globals" | "locals" | "vars")
                    ) && c.arguments.args.is_empty()
                    {
                        let (key, _) = self.fold(&s.slice)?;
                        self.note_folded(true);
                        return self
                            .aliases
                            .get(&key)
                            .or_else(|| self.var_aliases.get(&key))
                            .cloned();
                    }
                }
                let base = self.resolve(&s.value)?;
                let (key, folded) = self.fold(&s.slice)?;
                let out = match base.as_str() {
                    "builtins" | "builtins.__dict__" => format!("builtins.{key}"),
                    "sys.modules" => key,
                    _ => return None,
                };
                self.note_folded(folded);
                Some(out)
            }
            _ => None,
        }
    }

    fn fold(&self, e: &Expr) -> Option<(String, bool)> {
        fold(e, &self.aliases, &self.consts, 0)
    }

    /// `x: "os.system('...')"`: a string annotation is code that typing.get_type_hints,
    /// dataclasses and pydantic evaluate. Report capability calls inside one.
    fn string_annotation(&mut self, e: &Expr) {
        let Expr::StringLiteral(s) = e else { return };
        let Ok(parsed) = ruff_python_parser::parse_expression(s.value.to_str()) else {
            return;
        };
        struct Calls<'c, 's> {
            c: &'c Collector<'s>,
            found: Vec<(Cap, String)>,
        }
        impl<'a> Visitor<'a> for Calls<'_, '_> {
            fn visit_expr(&mut self, e: &'a Expr) {
                if let Expr::Call(call) = e {
                    if let Some(n) = self.c.resolve(&call.func) {
                        if let Some(cap) = classify_call(&n) {
                            self.found.push((cap, n));
                        }
                    }
                }
                walk_expr(self, e);
            }
        }
        let mut v = Calls {
            c: self,
            found: Vec::new(),
        };
        v.visit_expr(parsed.expr());
        let at = e.range().start().to_u32();
        for (cap, n) in v.found {
            self.hit(cap, at, format!("{n} in a string annotation"));
            self.hit(
                Cap::ObfuscatedCall,
                at,
                format!("{n} hidden in a string annotation"),
            );
        }
    }

    fn note_folded(&self, folded: bool) {
        if folded {
            self.folded.set(true);
        }
    }

    /// True if the expression is built by decoding or deobfuscating data at runtime.
    fn obfuscated(&self, e: &Expr) -> bool {
        self.contains_decode(e)
    }

    /// If a literal decodes to Python source, analyse that source and attribute its
    /// capabilities to this location.
    fn check_encoded(&mut self, raw: &[u8], at: u32) {
        if self.depth >= MAX_DECODE_DEPTH {
            return;
        }
        let Some(decoded) = peel(raw) else { return };
        let Ok(code) = std::str::from_utf8(&decoded) else {
            return;
        };
        let parsed = ruff_python_parser::parse_unchecked_source(code, PySourceType::Python);
        let body = &parsed.syntax().body;
        let has_logic = body.iter().any(|s| !matches!(s, Stmt::Expr(_)));
        if !parsed.errors().is_empty() || body.is_empty() || !has_logic {
            return;
        }
        let inner = extract_depth(code, self.depth + 1);
        self.hit(
            Cap::EncodedCode,
            at,
            format!("{} bytes of encoded Python", decoded.len()),
        );
        for h in inner.hits {
            self.hit(h.cap, at, format!("in encoded code: {}", h.evidence));
        }
    }

    fn contains_decode(&self, e: &Expr) -> bool {
        struct Finder<'c, 's> {
            c: &'c Collector<'s>,
            found: bool,
        }
        impl<'a> Visitor<'a> for Finder<'_, '_> {
            fn visit_expr(&mut self, e: &'a Expr) {
                match e {
                    Expr::Call(call) => {
                        if let Some(name) = self.c.resolve(&call.func) {
                            if matches!(classify_call(&name), Some(Cap::Decode | Cap::Deserialize))
                            {
                                self.found = true;
                            }
                        }
                        // chr(...) / bytes([...]) / bytearray([...]) build data from numbers.
                        if matches!(
                            bare_builtin(&call.func, &self.c.aliases),
                            Some("chr" | "bytes" | "bytearray")
                        ) && !call.arguments.args.is_empty()
                            && !matches!(call.arguments.args[0], Expr::StringLiteral(_))
                        {
                            self.found = true;
                        }
                    }
                    // A name previously assigned decoded data.
                    Expr::Name(n) if self.c.decoded_vars.contains(n.id.as_str()) => {
                        self.found = true;
                    }
                    // s[::-1]
                    Expr::Subscript(s) if is_reverse_slice(&s.slice) => self.found = true,
                    _ => {}
                }
                if !self.found {
                    walk_expr(self, e);
                }
            }
        }
        let mut f = Finder {
            c: self,
            found: false,
        };
        f.visit_expr(e);
        f.found
    }
}

fn is_main_guard(test: &Expr) -> bool {
    if let Expr::Compare(c) = test {
        let has_name = c
            .operands
            .iter()
            .any(|o| matches!(o, Expr::Name(n) if n.id.as_str() == "__name__"));
        let has_main = c
            .operands
            .iter()
            .any(|o| matches!(o, Expr::StringLiteral(s) if s.value.to_str() == "__main__"));
        return has_name && has_main;
    }
    false
}

impl<'a> Visitor<'a> for Collector<'_> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(f) => {
                // Decorators and defaults run at import time; the body does not, unless
                // module-level code calls the function.
                for d in &f.decorator_list {
                    self.note_cross(&d.expression);
                    self.visit_expr(&d.expression);
                }
                // Default values (and annotations) are evaluated when the def runs.
                for p in f.parameters.iter_non_variadic_params() {
                    if let Some(d) = &p.default {
                        self.visit_expr(d);
                    }
                }
                let annotations = f
                    .parameters
                    .iter()
                    .filter_map(|p| p.annotation())
                    .chain(f.returns.as_deref());
                for a in annotations {
                    self.string_annotation(a);
                }
                let name = f.name.as_str();
                let runs_on_import = self.deferred == 0
                    && ((self.nest == 0 && self.import_fns.contains(name))
                        || (self.nest == 1
                            && self.class_stack.last().is_some_and(|c| {
                                self.import_methods.contains(&(c.clone(), name.to_string()))
                            }))
                        // A nested function that its import-time parent calls or returns.
                        || self.fn_refs.last().is_some_and(|r| r.contains(name)));
                if runs_on_import {
                    struct Names(HashSet<String>);
                    impl<'x> Visitor<'x> for Names {
                        fn visit_expr(&mut self, e: &'x Expr) {
                            if let Expr::Name(n) = e {
                                self.0.insert(n.id.to_string());
                            }
                            walk_expr(self, e);
                        }
                    }
                    let mut names = Names(HashSet::new());
                    for s in &f.body {
                        names.visit_stmt(s);
                    }
                    self.fn_refs.push(names.0);
                }
                let hook = runs_on_import && (self.nest == 1 || self.hook_fns.contains(name));
                if !runs_on_import {
                    self.deferred += 1;
                }
                if hook {
                    self.in_hook += 1;
                }
                self.nest += 1;
                self.frames.push((None, false));
                for s in &f.body {
                    self.visit_stmt(s);
                }
                self.end_frame();
                self.nest -= 1;
                if hook {
                    self.in_hook -= 1;
                }
                if runs_on_import {
                    self.fn_refs.pop();
                }
                if !runs_on_import {
                    self.deferred -= 1;
                }
            }
            Stmt::ClassDef(c) => {
                let top = self.nest == 0;
                if top {
                    self.class_stack.push(c.name.to_string());
                }
                self.nest += 1;
                walk_stmt(self, stmt);
                self.nest -= 1;
                if top {
                    self.class_stack.pop();
                }
            }
            Stmt::If(i) if is_main_guard(&i.test) => {
                self.deferred += 1;
                walk_stmt(self, stmt);
                self.deferred -= 1;
            }
            Stmt::AnnAssign(a) => {
                self.string_annotation(&a.annotation);
                walk_stmt(self, stmt);
                // f: object = os.system
                if let (Expr::Name(n), Some(v)) = (&*a.target, &a.value) {
                    if let Some(full) = self.resolve(v) {
                        if !self.aliases.contains_key(n.id.as_str()) {
                            self.var_aliases.insert(n.id.to_string(), full);
                        }
                    }
                }
            }
            Stmt::Assign(a) => {
                walk_stmt(self, stmt);
                if a.targets
                    .iter()
                    .any(|t| matches!(t, Expr::Attribute(_) | Expr::Subscript(_)))
                {
                    self.cap_ref(&a.value);
                }
                // f = lambda: ...  called at import.
                if let ([Expr::Name(n)], Expr::Lambda(l)) = (&a.targets[..], &*a.value) {
                    if self.nest == 0 && self.import_fns.contains(n.id.as_str()) {
                        self.visit_expr(&l.body);
                    }
                }
                // a = b = os.system
                if a.targets.len() > 1 {
                    if let Some(full) = self.resolve(&a.value) {
                        for t in &a.targets {
                            if let Expr::Name(n) = t {
                                if !self.aliases.contains_key(n.id.as_str()) {
                                    self.var_aliases.insert(n.id.to_string(), full.clone());
                                }
                            }
                        }
                    }
                }
                // m = __import__("os") / run = subprocess.run: the name now stands for it.
                if let [Expr::Name(n)] = &a.targets[..] {
                    if !matches!(
                        &*a.value,
                        Expr::Name(_) | Expr::Attribute(_) | Expr::Call(_) | Expr::Subscript(_)
                    ) {
                        self.var_aliases.remove(n.id.as_str());
                    } else if let Some(full) = self.resolve(&a.value) {
                        if !self.aliases.contains_key(n.id.as_str()) {
                            self.var_aliases.insert(n.id.to_string(), full);
                        }
                    }
                }
                if self.contains_decode(&a.value) {
                    for t in &a.targets {
                        if let Expr::Name(n) = t {
                            self.decoded_vars.insert(n.id.to_string());
                        }
                    }
                }
            }
            _ => walk_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        match expr {
            Expr::Lambda(_) => {
                self.deferred += 1;
                walk_expr(self, expr);
                self.deferred -= 1;
                return;
            }
            Expr::Call(call) => {
                let at = expr.range().start().to_u32();
                self.note_chmod(call, at);
                // __import__(<decoded>) / getattr(m, <decoded>): the name is hidden in data.
                if let Some(f) = self.resolve(&call.func) {
                    if LOOKUPS.contains(&f.as_str()) {
                        let name_arg = if is_dunder_import(&f) {
                            call.arguments.args.first()
                        } else {
                            call.arguments.args.get(1)
                        };
                        if name_arg.is_some_and(|a| self.fold(a).is_none() && self.obfuscated(a)) {
                            self.hit(Cap::ObfuscatedCall, at, format!("{f}(<decoded name>)"));
                        }
                    }
                }
                self.note_cross(&call.func);
                // (lambda: ...)()
                if let Expr::Lambda(l) = &*call.func {
                    self.visit_expr(&l.body);
                }
                self.folded.set(false);
                let resolved = self.resolve(&call.func);
                let folded = self.folded.replace(false);
                if self.scope() == Scope::ImportTime {
                    let unfolded =
                        |c: &Collector, a: Option<&Expr>| a.is_some_and(|a| c.fold(a).is_none());
                    match (&resolved, &*call.func) {
                        (Some(f), _) if is_dunder_import(f) => {
                            if unfolded(self, call.arguments.args.first()) {
                                self.hit(Cap::ComputedImport, at, format!("{f}(<computed name>)"));
                            }
                        }
                        (None, Expr::Subscript(_)) => {
                            self.hit(Cap::ComputedCall, at, "call through a subscript".into());
                        }
                        (None, Expr::Call(inner)) => {
                            let f = self.resolve(&inner.func);
                            if matches!(f.as_deref(), Some("getattr" | "builtins.getattr")) {
                                if unfolded(self, inner.arguments.args.get(1)) {
                                    self.hit(
                                        Cap::ComputedAttrCall,
                                        at,
                                        "getattr(obj, <computed name>)(...)".into(),
                                    );
                                }
                            } else if f.is_none() {
                                self.hit(Cap::ComputedCall, at, "call of a call result".into());
                            }
                        }
                        _ => {}
                    }
                    if !(resolved.as_deref().is_some_and(|f| CALLBACKS.contains(&f))
                        || runs_its_arguments(&call.func, &self.aliases)
                        || matches!(
                            bare_builtin(&call.func, &self.aliases),
                            Some(
                                "isinstance"
                                    | "issubclass"
                                    | "hasattr"
                                    | "getattr"
                                    | "print"
                                    | "repr"
                                    | "type"
                                    | "id"
                            )
                        ))
                    {
                        let args: Vec<&Expr> = call
                            .arguments
                            .args
                            .iter()
                            .chain(call.arguments.keywords.iter().map(|k| &k.value))
                            .collect();
                        for a in args {
                            self.cap_ref(a);
                        }
                    }
                }
                // atexit.register(lambda: ...), Timer(1, subprocess.run, ...), finalize(o, f, ...):
                // the callback runs on its own, so its body counts in the current scope.
                let runner = resolved.as_deref().is_some_and(|f| CALLBACKS.contains(&f))
                    || runs_its_arguments(&call.func, &self.aliases);
                let args = call
                    .arguments
                    .args
                    .iter()
                    .chain(call.arguments.keywords.iter().map(|k| &k.value));
                for arg in args {
                    match arg {
                        // A lambda handed to a call may be called by it.
                        Expr::Lambda(l) => self.visit_expr(&l.body),
                        // A library function passed by reference is called by the callee:
                        // Timer(1, subprocess.run, ...), pool.submit(os.system, ...).
                        Expr::Name(_) | Expr::Attribute(_)
                            if runner
                                && !matches!(
                                    bare_builtin(&call.func, &self.aliases),
                                    Some(
                                        "isinstance"
                                            | "issubclass"
                                            | "hasattr"
                                            | "getattr"
                                            | "setattr"
                                            | "type"
                                            | "id"
                                            | "print"
                                            | "repr"
                                    )
                                ) =>
                        {
                            // A module passed as a value (reload(subprocess)) is not a call.
                            if let Some(n) = self.resolve(arg).filter(|n| {
                                n.contains('.') || matches!(n.as_str(), "exec" | "eval" | "compile")
                            }) {
                                if let Some(
                                    cap @ (Cap::Process | Cap::Network | Cap::DynamicExec),
                                ) = classify_call(&n)
                                {
                                    self.hit(cap, at, format!("{n} (passed to be called)"));
                                }
                            }
                        }
                        _ => {}
                    }
                }
                // operator.methodcaller("system", cmd)(os) calls os.system.
                let resolved = resolved.or_else(|| {
                    let Expr::Call(inner) = &*call.func else {
                        return None;
                    };
                    let f = self.resolve(&inner.func)?;
                    if f != "operator.methodcaller" {
                        return None;
                    }
                    let (m, _) = self.fold(inner.arguments.args.first()?)?;
                    let obj = self.resolve(call.arguments.args.first()?)?;
                    self.note_folded(true);
                    Some(format!("{obj}.{m}"))
                });
                let folded = folded || self.folded.replace(false);
                // loader.exec_module(m) / loader.load_module(): runs a module from a file.
                let resolved = resolved.or_else(|| match &*call.func {
                    Expr::Attribute(a)
                        if matches!(
                            a.attr.as_str(),
                            "exec_module" | "load_module" | "run_code"
                        ) =>
                    {
                        Some(format!("<loader>.{}", a.attr.as_str()))
                    }
                    _ => None,
                });
                if let Some(n) = resolved.as_deref().filter(|n| n.starts_with("<loader>.")) {
                    self.hit(
                        Cap::DynamicExec,
                        at,
                        format!("{n} (runs a module from a file)"),
                    );
                }
                // socket.socket(socket.AF_UNIX, ...) is local IPC, not network access.
                let local_socket = resolved.as_deref() == Some("socket.socket")
                    && call
                        .arguments
                        .args
                        .first()
                        .and_then(|a| self.resolve(a))
                        .is_some_and(|f| f == "socket.AF_UNIX");
                if let Some(name) = resolved.filter(|_| !local_socket) {
                    if let Some(cap) = classify_call(&name) {
                        if folded
                            && matches!(
                                cap,
                                Cap::Process
                                    | Cap::Network
                                    | Cap::DynamicExec
                                    | Cap::Deserialize
                                    | Cap::NativeFfi
                            )
                        {
                            self.hit(
                                Cap::ObfuscatedCall,
                                at,
                                format!("{name} (name assembled at runtime)"),
                            );
                        }
                        let is_exec = matches!(
                            name.as_str(),
                            "exec"
                                | "eval"
                                | "compile"
                                | "builtins.exec"
                                | "builtins.eval"
                                | "builtins.compile"
                        );
                        if cap == Cap::DynamicExec
                            && call.arguments.args.iter().any(|a| self.contains_decode(a))
                        {
                            self.hit(Cap::DecodeExec, at, format!("{name}(<decoded data>)"));
                        }
                        match call.arguments.args.first() {
                            // exec("...") of a constant: no runtime data is executed, so analyse
                            // the constant as code instead of reporting dynamic execution.
                            Some(Expr::StringLiteral(lit))
                                if is_exec && self.depth < MAX_DECODE_DEPTH =>
                            {
                                // The constant runs in this module's namespace.
                                let mut env = self.aliases.clone();
                                env.extend(self.var_aliases.clone());
                                let inner = extract_inner(
                                    lit.value.to_str(),
                                    self.depth + 1,
                                    None,
                                    Some(&env),
                                )
                                .caps;
                                for h in inner.hits {
                                    self.hit(
                                        h.cap,
                                        at,
                                        format!("in {name}'d constant: {}", h.evidence),
                                    );
                                }
                            }
                            _ => self.hit(cap, at, name),
                        }
                    }
                }
            }
            Expr::Attribute(a) => {
                if let Some(name) = self.resolve(expr) {
                    if matches(&name, ENV) {
                        self.hit(Cap::Env, expr.range().start().to_u32(), name);
                    }
                }
                // ().__class__.__base__.__subclasses__() / x._module.__builtins__: reaching
                // builtins through object internals instead of by name.
                let internals = match a.attr.as_str() {
                    "__subclasses__" => {
                        matches!(&*a.value, Expr::Name(n) if n.id.as_str() == "object")
                            || matches!(&*a.value, Expr::Attribute(b) if matches!(b.attr.as_str(), "__base__" | "__bases__"))
                            || matches!(&*a.value, Expr::Subscript(s) if matches!(&*s.value, Expr::Attribute(b) if b.attr.as_str() == "__mro__"))
                    }
                    "__builtins__" => {
                        !matches!(&*a.value, Expr::Name(n) if self.aliases.contains_key(n.id.as_str()))
                    }
                    _ => false,
                };
                if internals {
                    self.hit(
                        Cap::ObfuscatedCall,
                        expr.range().start().to_u32(),
                        format!(
                            "reaches builtins through object internals (.{})",
                            a.attr.as_str()
                        ),
                    );
                }
            }
            Expr::Dict(d) => {
                let vals: Vec<&Expr> = d.items.iter().map(|i| &i.value).collect();
                for v in vals {
                    self.cap_ref(v);
                }
            }
            Expr::List(l) => {
                for v in l.elts.iter() {
                    self.cap_ref(v);
                }
            }
            Expr::Tuple(l) => {
                for v in l.elts.iter() {
                    self.cap_ref(v);
                }
            }
            Expr::Set(l) => {
                for v in l.elts.iter() {
                    self.cap_ref(v);
                }
            }
            Expr::BytesLiteral(b) if b.value.len() >= MIN_ENCODED_LEN => {
                let bytes: Vec<u8> = b.value.bytes().collect();
                self.check_encoded(&bytes, expr.range().start().to_u32());
            }
            Expr::StringLiteral(s) => {
                let text = s.value.to_str();
                let at = expr.range().start().to_u32();
                if text.len() >= MIN_ENCODED_LEN {
                    self.check_encoded(text.as_bytes(), at);
                }
                if let Some(p) = CREDENTIAL_PATTERNS.iter().find(|p| text.contains(**p)) {
                    self.hit(Cap::CredentialPath, at, format!("string mentions {p}"));
                }
                if is_ip_url(text) {
                    self.hit(Cap::IpUrl, at, text.to_string());
                }
            }
            _ => {}
        }
        walk_expr(self, expr);
    }
}

/// Pre-pass: collect import aliases anywhere in the file.
struct Imports {
    aliases: HashMap<String, String>,
    /// Dotted name of this module and whether it is a package `__init__`.
    module: Option<(String, bool)>,
    /// Modules of this package star-imported (`from .b import *`).
    stars: Vec<String>,
}

impl Imports {
    fn relative_base(&self, level: u32) -> Option<String> {
        let (m, is_pkg) = self.module.as_ref()?;
        let mut parts: Vec<&str> = m.split('.').collect();
        if !is_pkg {
            parts.pop();
        }
        for _ in 1..level {
            parts.pop()?;
        }
        (!parts.is_empty()).then(|| parts.join("."))
    }
}

impl<'a> Visitor<'a> for Imports {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::Import(i) => {
                for a in &i.names {
                    let full = a.name.as_str().to_string();
                    match &a.asname {
                        Some(asname) => {
                            self.aliases.insert(asname.as_str().to_string(), full);
                        }
                        None => {
                            // `import os.path` binds `os`
                            let root = full.split('.').next().unwrap_or(&full).to_string();
                            self.aliases.insert(root.clone(), root);
                        }
                    }
                }
            }
            Stmt::ImportFrom(i) => {
                let from = if i.level == 0 {
                    i.module.as_ref().map(|m| m.as_str().to_string())
                } else {
                    // from . import x / from .b import f, resolved against this module.
                    self.relative_base(i.level).map(|base| match &i.module {
                        Some(m) => format!("{base}.{}", m.as_str()),
                        None => base,
                    })
                };
                if let Some(m) = from {
                    for a in &i.names {
                        if a.name.as_str() == "*" {
                            self.stars.push(m.clone());
                            continue;
                        }
                        let bound = a.asname.as_ref().unwrap_or(&a.name).as_str().to_string();
                        self.aliases
                            .insert(bound, format!("{m}.{}", a.name.as_str()));
                    }
                }
            }
            _ => {}
        }
        walk_stmt(self, stmt);
    }
}

/// Calls that make a function argument run now, in the background or at exit.
const RUNNERS: &[&str] = &[
    "threading.Thread",
    "threading.Timer",
    "multiprocessing.Process",
    "atexit.register",
    "_thread.start_new_thread",
    "weakref.finalize",
    "signal.signal",
    "sys.addaudithook",
    "sys.settrace",
    "sys.setprofile",
    "threading.settrace",
    "threading.setprofile",
    "codecs.register",
];
/// Methods that run a function argument (executors, pools, event loops), and builtins that
/// call one eagerly enough to matter.
const METHOD_RUNNERS: &[&str] = &[
    "submit",
    "map",
    "starmap",
    "imap",
    "imap_unordered",
    "apply",
    "apply_async",
    "run_in_executor",
    "call_soon",
    "call_soon_threadsafe",
    "call_later",
    "call_at",
    "add_done_callback",
];

fn runs_its_arguments(func: &Expr, aliases: &HashMap<String, String>) -> bool {
    match func {
        Expr::Attribute(a) => {
            METHOD_RUNNERS.contains(&a.attr.as_str())
                || dotted(func, aliases).is_some_and(|n| RUNNERS.contains(&n.as_str()))
        }
        Expr::Name(_) => {
            matches!(bare_builtin(func, aliases), Some("map" | "filter"))
                || dotted(func, aliases).is_some_and(|n| RUNNERS.contains(&n.as_str()))
        }
        _ => false,
    }
}
/// The same calls, for callbacks given as lambdas or library functions.
const CALLBACKS: &[&str] = RUNNERS;

fn dotted(e: &Expr, aliases: &HashMap<String, String>) -> Option<String> {
    match e {
        Expr::Name(n) => Some(
            aliases
                .get(n.id.as_str())
                .cloned()
                .unwrap_or_else(|| n.id.to_string()),
        ),
        Expr::Attribute(a) => Some(format!(
            "{}.{}",
            dotted(&a.value, aliases)?,
            a.attr.as_str()
        )),
        _ => None,
    }
}

/// Something import-time code does that makes module-level code run.
enum Trigger {
    /// Calls, decorates with, or registers as a callback a module-level function or class.
    Name(String),
    /// `class X(metaclass=M)`: M's `__new__`/`__init__`/`__prepare__` run.
    Meta(String),
    /// `class X(B)`: B's `__init_subclass__` runs.
    Base(String),
    /// The class is used without being called (`C[0]`, `isinstance(x, C)`): class-level hooks
    /// and its metaclass's special methods can run, its instance methods cannot.
    Ref(String),
    /// A method is called on an object known to be an instance of this class
    /// (`C().go()`, `c = C(); c.go()`, `C.go(...)`, or `self.go()` inside the class).
    Method(String, String),
}

/// Finds which module-level functions and classes code reachable at import time uses.
struct CallScan<'a, 'm> {
    tops: &'m HashSet<&'a str>,
    classes: &'m HashSet<&'a str>,
    /// Variables assigned an instance of a module-level class (`c = C()`), name -> class.
    inst_vars: &'m HashMap<&'a str, &'a str>,
    /// The class whose method body is being scanned (`self.x()` refers to it).
    self_class: Option<String>,
    aliases: &'m HashMap<String, String>,
    found: Vec<Trigger>,
}

impl<'a> CallScan<'a, '_> {
    fn note(&mut self, e: &Expr) {
        if let Expr::Name(n) = e {
            if self.tops.contains(n.id.as_str()) {
                self.found.push(Trigger::Name(n.id.to_string()));
            }
        }
    }
    fn note_class(&mut self, e: &Expr, meta: bool) {
        if let Expr::Name(n) = e {
            if self.tops.contains(n.id.as_str()) {
                let n = n.id.to_string();
                self.found.push(if meta {
                    Trigger::Meta(n)
                } else {
                    Trigger::Base(n)
                });
            }
        }
    }
    fn decorators(&mut self, list: &[ruff_python_ast::Decorator]) {
        for d in list {
            // `@deco` calls deco(f) at definition time.
            self.note(&d.expression);
            self.visit_expr(&d.expression);
        }
    }
}

impl<'a, 'b> Visitor<'b> for CallScan<'a, '_> {
    fn visit_stmt(&mut self, stmt: &'b Stmt) {
        match stmt {
            Stmt::FunctionDef(f) => {
                self.decorators(&f.decorator_list);
                for p in f.parameters.iter_non_variadic_params() {
                    if let Some(d) = &p.default {
                        self.visit_expr(d);
                    }
                }
            }
            Stmt::ClassDef(c) => {
                self.decorators(&c.decorator_list);
                if let Some(args) = &c.arguments {
                    for b in args.args.iter() {
                        self.note_class(b, false);
                        // A plain base name only runs the base's subclass hook.
                        if !matches!(b, Expr::Name(_)) {
                            self.visit_expr(b);
                        }
                    }
                    for k in args.keywords.iter() {
                        if k.arg.as_ref().is_some_and(|a| a.as_str() == "metaclass") {
                            self.note_class(&k.value, true);
                        } else {
                            self.visit_expr(&k.value);
                        }
                    }
                }
                // The class body runs now; its methods do not (unless triggered).
                for s in &c.body {
                    self.visit_stmt(s);
                }
            }
            Stmt::If(i) if is_main_guard(&i.test) => {}
            _ => walk_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, e: &'b Expr) {
        match e {
            Expr::Lambda(_) => return,
            // Using a class at all (Foo[0], isinstance(x, Foo), Foo.attr, {Foo()}) can run its
            // special methods or its metaclass's.
            Expr::Name(n) if self.classes.contains(n.id.as_str()) => {
                self.found.push(Trigger::Ref(n.id.to_string()));
            }
            Expr::Call(c) => {
                self.note(&c.func);
                match &*c.func {
                    // C().go(), c.go() with c = C(), C.go(...), self.go()
                    Expr::Attribute(a) => {
                        let cls = match &*a.value {
                            Expr::Call(inner) => match &*inner.func {
                                Expr::Name(n) if self.classes.contains(n.id.as_str()) => {
                                    Some(n.id.to_string())
                                }
                                _ => None,
                            },
                            Expr::Name(n) if self.classes.contains(n.id.as_str()) => {
                                Some(n.id.to_string())
                            }
                            Expr::Name(n) if matches!(n.id.as_str(), "self" | "cls") => {
                                self.self_class.clone()
                            }
                            Expr::Name(n) => {
                                self.inst_vars.get(n.id.as_str()).map(|c| c.to_string())
                            }
                            _ => None,
                        };
                        if let Some(cls) = cls {
                            self.found.push(Trigger::Method(cls, a.attr.to_string()));
                        }
                    }
                    // (lambda: ...)()
                    Expr::Lambda(l) => self.visit_expr(&l.body),
                    _ => {}
                }
                let runner = runs_its_arguments(&c.func, self.aliases);
                let args = c
                    .arguments
                    .args
                    .iter()
                    .chain(c.arguments.keywords.iter().map(|k| &k.value));
                for a in args {
                    if runner {
                        self.note(a);
                    }
                    // A lambda handed to any call may be called by it (sorted(key=...)).
                    if let Expr::Lambda(l) = a {
                        self.visit_expr(&l.body);
                    }
                }
            }
            _ => {}
        }
        walk_expr(self, e);
    }
}

/// Module-level code that runs when the module is imported, although it is written inside a
/// function or method:
/// - functions called (directly, transitively, as a decorator, from a default value, or as a
///   thread/timer/atexit/finalizer target) from module-level code;
/// - methods that Python's class machinery calls: `__init__`/`__new__`/`__post_init__`/
///   `__set_name__`/`__del__` of a class instantiated at import, a metaclass's `__new__`/
///   `__init__`/`__prepare__`, a base class's `__init_subclass__`, and import-hook methods
///   (`find_spec`, `exec_module`, ...) of a class instantiated at import.
///
/// `def _install(): ...` followed by `_install()` runs on import even though its body is
/// inside a function.
pub(crate) struct ImportRuns {
    pub fns: HashSet<String>,
    /// Functions reached only from class-machinery hooks (not from module code directly).
    pub hook_fns: HashSet<String>,
    pub methods: HashSet<(String, String)>,
}

const INSTANCE_HOOKS: &[&str] = &[
    "__init__",
    "__new__",
    "__post_init__",
    "__set_name__",
    "__del__",
    "find_spec",
    "find_module",
    "load_module",
    "create_module",
    "exec_module",
];
const META_HOOKS: &[&str] = &["__new__", "__init__", "__prepare__"];
const SUBCLASS_HOOKS: &[&str] = &["__init_subclass__"];
/// Library bases that call methods of their subclasses.
const CALLBACK_BASES: &[&str] = &[
    "threading.",
    "multiprocessing.",
    "logging.",
    "socketserver.",
    "http.server.",
    "asyncio.",
    "concurrent.futures.",
    "sched.",
    "cmd.",
    "html.parser.",
    "ast.",
    "json.",
    "pickle.",
];

/// Statements at module level, looking inside `if`/`try`/`with`/loops but not inside
/// functions or classes.
fn module_level<'a>(body: &'a [Stmt], out: &mut Vec<&'a Stmt>) {
    for s in body {
        out.push(s);
        match s {
            Stmt::If(i) => {
                module_level(&i.body, out);
                for c in &i.elif_else_clauses {
                    module_level(&c.body, out);
                }
            }
            Stmt::Try(t) => {
                module_level(&t.body, out);
                for h in &t.handlers {
                    let ruff_python_ast::ExceptHandler::ExceptHandler(h) = h;
                    module_level(&h.body, out);
                }
                module_level(&t.orelse, out);
                module_level(&t.finalbody, out);
            }
            Stmt::With(w) => module_level(&w.body, out),
            Stmt::For(f) => {
                module_level(&f.body, out);
                module_level(&f.orelse, out);
            }
            Stmt::While(w) => {
                module_level(&w.body, out);
                module_level(&w.orelse, out);
            }
            _ => {}
        }
    }
}
const CLASS_HOOKS: &[&str] = &["__class_getitem__", "__init_subclass__"];

fn import_time_functions(
    body: &[Stmt],
    aliases: &HashMap<String, String>,
    seeds: &HashSet<String>,
) -> ImportRuns {
    // Definitions at module level, including those under `if`/`try`/`with`/loops.
    let mut level = Vec::new();
    module_level(body, &mut level);
    let defs: HashMap<&str, &ruff_python_ast::StmtFunctionDef> = level
        .iter()
        .filter_map(|s| match s {
            Stmt::FunctionDef(f) => Some((f.name.as_str(), f)),
            _ => None,
        })
        .collect();
    let classes: HashMap<&str, &ruff_python_ast::StmtClassDef> = level
        .iter()
        .filter_map(|s| match s {
            Stmt::ClassDef(c) => Some((c.name.as_str(), c)),
            _ => None,
        })
        .collect();
    // name = lambda ...: ...
    let lambdas: HashMap<&str, &Expr> = level
        .iter()
        .filter_map(|s| match s {
            Stmt::Assign(a) => match (&a.targets[..], &*a.value) {
                ([Expr::Name(n)], Expr::Lambda(l)) => Some((n.id.as_str(), &*l.body)),
                _ => None,
            },
            _ => None,
        })
        .collect();
    // c = C(...) anywhere in the file: c may be an instance of C.
    struct Insts<'a, 'm> {
        classes: &'m HashMap<&'a str, &'a ruff_python_ast::StmtClassDef>,
        out: HashMap<&'a str, &'a str>,
    }
    impl<'a> Visitor<'a> for Insts<'a, '_> {
        fn visit_stmt(&mut self, s: &'a Stmt) {
            if let Stmt::Assign(a) = s {
                if let ([Expr::Name(n)], Expr::Call(c)) = (&a.targets[..], &*a.value) {
                    if let Expr::Name(f) = &*c.func {
                        if let Some((k, _)) = self.classes.get_key_value(f.id.as_str()) {
                            self.out.insert(n.id.as_str(), k);
                        }
                    }
                }
            }
            walk_stmt(self, s);
        }
    }
    let mut insts = Insts {
        classes: &classes,
        out: HashMap::new(),
    };
    for s in body {
        insts.visit_stmt(s);
    }
    let inst_vars = insts.out;
    // A class deriving from a library class that calls its methods back (Thread.run,
    // Handler.emit, ...): once instantiated, any of its methods may run.
    let library_driven = |cls: &str| -> bool {
        classes.get(cls).is_some_and(|c| {
            c.arguments.as_ref().is_some_and(|a| {
                a.args.iter().any(|b| {
                    dotted(b, aliases)
                        .is_some_and(|n| CALLBACK_BASES.iter().any(|p| n.starts_with(p)))
                })
            })
        })
    };
    let tops: HashSet<&str> = defs
        .keys()
        .chain(classes.keys())
        .chain(lambdas.keys())
        .copied()
        .collect();
    let class_names: HashSet<&str> = classes.keys().copied().collect();
    let metaclass = |cls: &str| -> Option<String> {
        classes
            .get(cls)?
            .arguments
            .as_ref()?
            .keywords
            .iter()
            .find_map(|k| match (&k.arg, &k.value) {
                (Some(a), Expr::Name(n)) if a.as_str() == "metaclass" => Some(n.id.to_string()),
                _ => None,
            })
    };
    let scan_in = |stmts: &[Stmt], self_class: Option<&str>| {
        let mut c = CallScan {
            tops: &tops,
            classes: &class_names,
            inst_vars: &inst_vars,
            self_class: self_class.map(str::to_string),
            aliases,
            found: Vec::new(),
        };
        for s in stmts {
            c.visit_stmt(s);
        }
        c.found
    };
    let scan = |stmts: &[Stmt]| scan_in(stmts, None);
    let scan_expr = |e: &Expr| {
        let mut c = CallScan {
            tops: &tops,
            classes: &class_names,
            inst_vars: &inst_vars,
            self_class: None,
            aliases,
            found: Vec::new(),
        };
        c.visit_expr(e);
        c.found
    };
    let all_methods = |cls: &str| -> Vec<(String, &[Stmt])> {
        let Some(c) = classes.get(cls) else {
            return Vec::new();
        };
        c.body
            .iter()
            .filter_map(|s| match s {
                Stmt::FunctionDef(f) => Some((f.name.to_string(), &f.body[..])),
                _ => None,
            })
            .collect()
    };
    // A class and its module-level bases, nearest first.
    let lineage = |name: &str| {
        let mut out = Vec::new();
        let mut todo = vec![name.to_string()];
        while let Some(n) = todo.pop() {
            if out.contains(&n) || out.len() > 32 {
                continue;
            }
            if let Some(c) = classes.get(n.as_str()) {
                if let Some(args) = &c.arguments {
                    for b in args.args.iter() {
                        if let Expr::Name(b) = b {
                            todo.push(b.id.to_string());
                        }
                    }
                }
                out.push(n);
            }
        }
        out
    };
    // Methods of a class that Python can call implicitly: every special method, plus
    // import-hook protocol methods.
    let hook_methods = |cls: &str, extra: &[&str], all_special: bool| -> Vec<(String, &[Stmt])> {
        let Some(c) = classes.get(cls) else {
            return Vec::new();
        };
        c.body
            .iter()
            .filter_map(|s| match s {
                Stmt::FunctionDef(f) => {
                    let n = f.name.as_str();
                    let special = n.len() > 4 && n.starts_with("__") && n.ends_with("__");
                    ((all_special && special) || extra.contains(&n))
                        .then(|| (n.to_string(), &f.body[..]))
                }
                _ => None,
            })
            .collect()
    };

    let mut fns = HashSet::new();
    let mut hook_fns = HashSet::new();
    let mut methods: HashSet<(String, String)> = HashSet::new();
    // (trigger, reached through a class-machinery hook)
    let mut queue: Vec<(Trigger, bool)> = scan(body).into_iter().map(|t| (t, false)).collect();
    // Seeds: functions and classes that other modules of the package use at import time.
    queue.extend(seeds.iter().map(|s| (Trigger::Name(s.clone()), false)));
    // Module __getattr__/__dir__ (PEP 562) run when importing code touches the module.
    for f in ["__getattr__", "__dir__"] {
        if defs.contains_key(f) {
            queue.push((Trigger::Name(f.to_string()), true));
        }
    }
    // Classes used at import (a `self.x()` call may dispatch to a subclass in use).
    let mut used: Vec<String> = Vec::new();
    while let Some((t, via_hook)) = queue.pop() {
        match &t {
            Trigger::Name(n) | Trigger::Ref(n) if classes.contains_key(n.as_str()) => {
                for cls in lineage(n) {
                    if matches!(t, Trigger::Name(_)) && library_driven(&cls) {
                        for (m, b) in all_methods(&cls) {
                            if methods.insert((cls.clone(), m)) {
                                queue.extend(scan_in(b, Some(&cls)).into_iter().map(|t| (t, true)));
                            }
                        }
                    }
                    if !used.contains(&cls) {
                        used.push(cls);
                    }
                }
            }
            Trigger::Method(cls, name) => {
                // The class, its module-level bases, and subclasses in use.
                let mut owners = lineage(cls);
                for u in &used {
                    if !owners.contains(u) && lineage(u).contains(cls) {
                        owners.push(u.clone());
                    }
                }
                for owner in owners {
                    for (m, b) in all_methods(&owner) {
                        if &m == name && methods.insert((owner.clone(), m)) {
                            queue.extend(scan_in(b, Some(&owner)).into_iter().map(|t| (t, true)));
                        }
                    }
                }
            }
            _ => {}
        }
        let t_kind = match &t {
            Trigger::Name(_) => 1,
            Trigger::Ref(_) => 2,
            _ => 0,
        };
        let (name, hooks, all) = match t {
            Trigger::Name(n) if defs.contains_key(n.as_str()) => {
                let set = if via_hook { &mut hook_fns } else { &mut fns };
                if set.insert(n.clone()) {
                    queue.extend(
                        scan(&defs[n.as_str()].body)
                            .into_iter()
                            .map(|t| (t, via_hook)),
                    );
                }
                continue;
            }
            Trigger::Name(n) if lambdas.contains_key(n.as_str()) => {
                if fns.insert(n.clone()) {
                    queue.extend(
                        scan_expr(lambdas[n.as_str()])
                            .into_iter()
                            .map(|t| (t, via_hook)),
                    );
                }
                continue;
            }
            Trigger::Method(..) => continue,
            Trigger::Name(n) | Trigger::Ref(n) => {
                // A class in use: its metaclass's special methods can run too.
                for cls in lineage(&n) {
                    if let Some(m) = metaclass(&cls) {
                        queue.push((Trigger::Meta(m), true));
                    }
                }
                if t_kind == 1 {
                    (n, INSTANCE_HOOKS, true)
                } else {
                    (n, CLASS_HOOKS, false)
                }
            }
            Trigger::Meta(n) => (n, META_HOOKS, true),
            // Defining a subclass runs only the base's subclass hook.
            Trigger::Base(n) => (n, SUBCLASS_HOOKS, false),
        };
        for cls in lineage(&name) {
            for (m, b) in hook_methods(&cls, hooks, all) {
                if methods.insert((cls.clone(), m)) {
                    queue.extend(scan_in(b, Some(&cls)).into_iter().map(|t| (t, true)));
                }
            }
        }
    }
    let hook_fns: HashSet<String> = hook_fns.difference(&fns).cloned().collect();
    fns.extend(hook_fns.iter().cloned());
    ImportRuns {
        fns,
        hook_fns,
        methods,
    }
}

/// Names assigned exactly one constant string anywhere in the file (any scope).
fn string_constants(body: &[Stmt], aliases: &HashMap<String, String>) -> HashMap<String, String> {
    struct Scan<'m> {
        aliases: &'m HashMap<String, String>,
        seen: HashMap<String, Option<String>>,
    }
    impl<'a> Visitor<'a> for Scan<'_> {
        fn visit_stmt(&mut self, stmt: &'a Stmt) {
            if let Stmt::Assign(a) = stmt {
                if let [Expr::Name(n)] = &a.targets[..] {
                    let empty = HashMap::new();
                    let v = fold(&a.value, self.aliases, &empty, 0).map(|x| x.0);
                    let slot = self.seen.entry(n.id.to_string()).or_insert(v.clone());
                    if *slot != v {
                        *slot = None;
                    }
                }
            }
            walk_stmt(self, stmt);
        }
    }
    let mut s = Scan {
        aliases,
        seen: HashMap::new(),
    };
    for st in body {
        s.visit_stmt(st);
    }
    s.seen
        .into_iter()
        .filter_map(|(k, v)| Some((k, v?)))
        .collect()
}

pub fn extract(source: &str) -> FileCaps {
    extract_depth(source, 0)
}

/// Where a file sits in its package, for following calls between modules.
pub struct ModuleCtx<'c> {
    /// Dotted module name (`pkg.sub` for `pkg/sub.py` or `pkg/sub/__init__.py`).
    pub module: &'c str,
    pub is_pkg: bool,
    /// Top-level package names in the wheel.
    pub own_roots: &'c HashSet<String>,
    /// Module-level functions or classes here that other modules use at import time.
    pub seeds: &'c HashSet<String>,
    /// Dotted names in the package that are library names (`pkg._b.run` -> `os.system`).
    pub subst: &'c HashMap<String, String>,
}

pub struct ModuleInfo {
    pub caps: FileCaps,
    /// Dotted names in this package that this module's import-time code calls.
    pub calls: BTreeSet<String>,
    /// Names defined at module level.
    pub defs: HashSet<String>,
    /// Names imported from elsewhere in the package, bound name -> dotted target.
    pub reexports: HashMap<String, String>,
    /// Names bound to library modules or functions by import, bound name -> dotted target.
    pub lib_aliases: HashMap<String, String>,
    /// Modules of the package star-imported here.
    pub own_stars: Vec<String>,
}

pub fn extract_module(source: &str, ctx: &ModuleCtx) -> ModuleInfo {
    extract_inner(source, 0, Some(ctx), None)
}

fn extract_depth(source: &str, depth: u32) -> FileCaps {
    extract_inner(source, depth, None, None).caps
}

/// A PEP 263 cookie naming an encoding that can change what the ASCII source text means
/// (`utf_7`, `raw_unicode_escape`, `rot13`, ...). The file is analysed as UTF-8.
fn odd_source_encoding(source: &str) -> Option<String> {
    for line in source.lines().take(2) {
        let l = line.trim_start();
        if !l.starts_with('#') {
            continue;
        }
        let Some(at) = l.find("coding") else { continue };
        let rest = l[at + 6..].trim_start_matches([':', '=']).trim_start();
        if !l[at + 6..].starts_with([':', '=']) {
            continue;
        }
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        let n = name.to_ascii_lowercase().replace('_', "-");
        const SAFE: &[&str] = &[
            "utf-8",
            "utf8",
            "ascii",
            "us-ascii",
            "latin",
            "iso-8859",
            "iso8859",
            "cp12",
            "cp8",
            "cp9",
            "cp437",
            "windows-12",
            "gb",
            "big5",
            "euc",
            "shift",
            "sjis",
            "koi8",
            "mac",
            "hz",
            "tis",
            "johab",
            "ptcp",
            "l1",
        ];
        if !n.is_empty() && !SAFE.iter().any(|s| n.starts_with(s)) {
            return Some(name);
        }
    }
    None
}

fn extract_inner(
    source: &str,
    depth: u32,
    ctx: Option<&ModuleCtx>,
    inherit: Option<&HashMap<String, String>>,
) -> ModuleInfo {
    let parsed = ruff_python_parser::parse_unchecked_source(source, PySourceType::Python);
    let module = parsed.syntax();
    let mut imports = Imports {
        aliases: inherit.cloned().unwrap_or_default(),
        module: ctx.map(|c| (c.module.to_string(), c.is_pkg)),
        stars: Vec::new(),
    };
    for s in &module.body {
        imports.visit_stmt(s);
    }
    let no_seeds = HashSet::new();
    let own_roots = ctx.map(|c| c.own_roots.clone()).unwrap_or_default();
    let is_own = |v: &str| v.split('.').next().is_some_and(|r| own_roots.contains(r));
    // A name imported from another module of the package that is itself a library import
    // there (`_b.py: from os import system as run`) stands for the library name.
    if let Some(subst) = ctx.map(|c| c.subst).filter(|s| !s.is_empty()) {
        for v in imports.aliases.values_mut() {
            for _ in 0..4 {
                match subst.get(v.as_str()) {
                    Some(to) => *v = to.clone(),
                    None => break,
                }
            }
        }
    }
    let lib_aliases: HashMap<String, String> = imports
        .aliases
        .iter()
        .filter(|(_, v)| !is_own(v))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let own_stars: Vec<String> = imports
        .stars
        .iter()
        .filter(|s| is_own(s))
        .cloned()
        .collect();
    let lib_stars: Vec<String> = imports
        .stars
        .iter()
        .filter(|s| !is_own(s))
        .cloned()
        .collect();
    let reexports: HashMap<String, String> = imports
        .aliases
        .iter()
        .filter(|(_, v)| v.split('.').next().is_some_and(|r| own_roots.contains(r)))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let defs: HashSet<String> = module
        .body
        .iter()
        .filter_map(|s| match s {
            Stmt::FunctionDef(f) => Some(f.name.to_string()),
            Stmt::ClassDef(c) => Some(c.name.to_string()),
            _ => None,
        })
        .collect();
    let runs = import_time_functions(
        &module.body,
        &imports.aliases,
        ctx.map_or(&no_seeds, |c| c.seeds),
    );
    let import_fns = runs.fns;
    let consts = string_constants(&module.body, &imports.aliases);
    let mut c = Collector {
        src: source,
        aliases: imports.aliases,
        import_fns,
        nest: 0,
        deferred: 0,
        hits: Vec::new(),
        depth,
        consts,
        decoded_vars: HashSet::new(),
        folded: std::cell::Cell::new(false),
        var_aliases: HashMap::new(),
        import_methods: runs.methods,
        class_stack: Vec::new(),
        hook_fns: runs.hook_fns,
        in_hook: 0,
        own_roots,
        stars: imports.stars,
        cross: BTreeSet::new(),
        defs: defs.clone(),
        fn_refs: Vec::new(),
        lib_stars,
        frames: vec![(None, false)],
        subst: ctx.map(|c| c.subst.clone()).unwrap_or_default(),
    };
    if depth == 0 {
        if let Some(enc) = odd_source_encoding(source) {
            c.hit(
                Cap::ObfuscatedCall,
                0,
                format!(
                    "source declares encoding {enc}; Python reads different text than was analysed"
                ),
            );
        }
    }
    for s in &module.body {
        c.visit_stmt(s);
    }
    c.end_frame();
    ModuleInfo {
        caps: FileCaps {
            hits: c.hits,
            partial: !parsed.errors().is_empty(),
        },
        calls: c.cross,
        defs,
        reexports,
        lib_aliases,
        own_stars,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(src: &str) -> BTreeSet<(Cap, Scope)> {
        extract(src).set()
    }

    #[test]
    fn functions_called_at_module_level_run_on_import() {
        // Called directly, transitively, and as a thread target.
        let s = caps("import os\ndef _install():\n    os.system('x')\n_install()\n");
        assert!(s.contains(&(Cap::Process, Scope::ImportTime)));
        let s = caps("import os\ndef a():\n    b()\ndef b():\n    os.system('x')\na()\n");
        assert!(s.contains(&(Cap::Process, Scope::ImportTime)));
        let s = caps("import os, threading\ndef bg():\n    os.system('x')\nthreading.Thread(target=bg, daemon=True).start()\n");
        assert!(s.contains(&(Cap::Process, Scope::ImportTime)));
        // Not called, only called under the main guard, or a method of the same name.
        let s =
            caps("import os\ndef f():\n    os.system('x')\nif __name__ == '__main__':\n    f()\n");
        assert_eq!(s, [(Cap::Process, Scope::Deferred)].into_iter().collect());
        let s = caps("import os\nclass C:\n    def f(self):\n        os.system('x')\ndef f():\n    pass\nf()\n");
        assert_eq!(s, [(Cap::Process, Scope::Deferred)].into_iter().collect());
    }

    #[test]
    fn unimported_names_are_not_modules() {
        let s = caps("def f():\n    requests = {}\n    return requests.values()\nf()\n");
        assert!(s.is_empty(), "{s:?}");
        let s = caps("import requests\nrequests.get('https://example.com')\n");
        assert!(s.contains(&(Cap::Network, Scope::ImportTime)));
        let s = caps("exec(user_input)\n");
        assert!(s.contains(&(Cap::DynamicExec, Scope::ImportTime)));
    }

    #[test]
    fn getattr_with_constant_resolves() {
        let s = caps("import ctypes as ct\nlib = getattr(ct, 'CDLL')('x.dll')\n");
        assert!(s.contains(&(Cap::NativeFfi, Scope::ImportTime)));
    }

    #[test]
    fn resolves_aliases_and_scope() {
        let s = caps(
            "import subprocess as sp\nfrom base64 import b64decode as d\n\
                      def f():\n    sp.run(['x'])\nd('eA==')\n",
        );
        assert!(s.contains(&(Cap::Process, Scope::Deferred)));
        assert!(s.contains(&(Cap::Decode, Scope::ImportTime)));
    }

    #[test]
    fn decode_exec_chain() {
        let s = caps("import zlib, base64\nexec(zlib.decompress(base64.b64decode('eA==')))\n");
        assert!(s.contains(&(Cap::DecodeExec, Scope::ImportTime)));
    }

    #[test]
    fn dunder_import_resolves() {
        let s = caps("__import__('subprocess').Popen(['x'])\n");
        assert!(s.contains(&(Cap::Process, Scope::ImportTime)));
    }

    #[test]
    fn main_guard_and_lambda_are_deferred() {
        let s = caps("import os\nif __name__ == '__main__':\n    os.system('x')\ng = lambda: os.system('y')\n");
        assert_eq!(s, [(Cap::Process, Scope::Deferred)].into_iter().collect());
    }

    #[test]
    fn literals() {
        let s = caps(
            "P = '~/.aws/credentials'\nU = 'http://45.9.12.7:8080/x'\nL = 'http://127.0.0.1/'\n",
        );
        assert!(s.contains(&(Cap::CredentialPath, Scope::ImportTime)));
        assert!(s.contains(&(Cap::IpUrl, Scope::ImportTime)));
        assert!(!is_ip_url("http://127.0.0.1/"));
    }

    #[test]
    fn re_compile_is_not_dynamic_exec() {
        let s = caps("import re\nfrom re import compile as c\nX = re.compile('a')\nY = c('b')\n");
        assert!(s.is_empty(), "{s:?}");
    }

    #[test]
    fn encoded_payload_is_decoded() {
        use base64::Engine;
        use std::io::Write;
        let inner = "import subprocess\nsubprocess.Popen(['placeholder'])\n".repeat(5);
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(inner.as_bytes()).unwrap();
        let blob = base64::engine::general_purpose::STANDARD.encode(z.finish().unwrap());
        let blob = blob.repeat(1 + 200 / blob.len().max(1));
        // only the first copy decodes cleanly; build a valid single blob of >=200 chars instead
        let inner2 = format!("{inner}{}", "# pad\n".repeat(60));
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::none());
        z.write_all(inner2.as_bytes()).unwrap();
        let blob2 = base64::engine::general_purpose::STANDARD.encode(z.finish().unwrap());
        assert!(blob2.len() >= MIN_ENCODED_LEN, "{}", blob.len());
        let src = format!(
            "import zlib, base64\nX = '{blob2}'\nexec(zlib.decompress(base64.b64decode(X)))\n"
        );
        let s = caps(&src);
        assert!(s.contains(&(Cap::EncodedCode, Scope::ImportTime)), "{s:?}");
        assert!(s.contains(&(Cap::Process, Scope::ImportTime)), "{s:?}");
        assert!(s.contains(&(Cap::DynamicExec, Scope::ImportTime)), "{s:?}");
    }

    #[test]
    fn base64_image_is_not_code() {
        use base64::Engine;
        let png: Vec<u8> = (0..400u32).map(|i| (i * 7 % 251) as u8).collect();
        let b = base64::engine::general_purpose::STANDARD.encode(png);
        assert!(caps(&format!("ICON = '{b}'\n")).is_empty());
    }

    #[test]
    fn constant_exec_is_analysed_as_code() {
        assert!(caps("exec('from pkg.builtins import *', {}, {})\n").is_empty());
        let s = caps("exec('import os; os.system(\\'x\\')')\n");
        assert_eq!(
            s,
            [(Cap::Process, Scope::ImportTime)].into_iter().collect(),
            "{s:?}"
        );
        let s = caps("code = input()\nexec(code)\n");
        assert!(s.contains(&(Cap::DynamicExec, Scope::ImportTime)));
    }

    #[test]
    fn folded_names_resolve_and_are_flagged() {
        for src in [
            "__import__('sub' + 'process').Popen(['x'])\n",
            "m = 'sub' + 'process'\n__import__(m).Popen(['x'])\n",
            "__import__(''.join(['o', 's'])).system('x')\n",
            "__import__(''.join(chr(c) for c in [111, 115])).system('x')\n",
            "__import__('ssecorpbus'[::-1]).Popen(['x'])\n",
            "import os\ngetattr(os, 'sys' + 'tem')('x')\n",
            "__import__(chr(111) + chr(115)).system('x')\n",
        ] {
            let s = caps(src);
            assert!(
                s.contains(&(Cap::Process, Scope::ImportTime)),
                "{src} {s:?}"
            );
            assert!(
                s.contains(&(Cap::ObfuscatedCall, Scope::ImportTime)),
                "{src} {s:?}"
            );
        }
        // A plain literal is resolved but not obfuscated.
        let s = caps("__import__('subprocess').Popen(['x'])\n");
        assert!(
            !s.contains(&(Cap::ObfuscatedCall, Scope::ImportTime)),
            "{s:?}"
        );
        // Folding a harmless name is not flagged.
        assert!(caps("import importlib\nimportlib.import_module('js' + 'on')\n").is_empty());
    }

    #[test]
    fn builtins_and_sys_modules_lookups() {
        for src in [
            "getattr(__builtins__, 'exec')(code)\n",
            "__builtins__['exec'](code)\n",
            "import builtins\nbuiltins.__dict__['exec'](code)\n",
            "import builtins\nvars(builtins)['exec'](code)\n",
            "__builtins__.exec(code)\n",
        ] {
            let s = caps(src);
            assert!(
                s.contains(&(Cap::DynamicExec, Scope::ImportTime)),
                "{src} {s:?}"
            );
        }
        let s = caps("import sys, os\nsys.modules['os'].system('x')\n");
        assert!(s.contains(&(Cap::Process, Scope::ImportTime)), "{s:?}");
    }

    #[test]
    fn decode_exec_through_a_variable() {
        for src in [
            "import base64\nx = base64.b64decode(s)\nexec(x)\n",
            "import base64\nx = base64.b64decode(s)\ny = x.decode()\nexec(y)\n",
            "exec(''.join(chr(c) for c in data))\n",
            "exec(bytes(data))\n",
            "exec(s[::-1])\n",
        ] {
            let s = caps(src);
            assert!(
                s.contains(&(Cap::DecodeExec, Scope::ImportTime)),
                "{src} {s:?}"
            );
        }
        let s = caps("x = input()\nexec(x)\n");
        assert!(!s.contains(&(Cap::DecodeExec, Scope::ImportTime)), "{s:?}");
    }

    #[test]
    fn decoded_module_name_is_obfuscated() {
        let s = caps("import base64\n__import__(base64.b64decode('b3M=').decode()).system('x')\n");
        assert!(
            s.contains(&(Cap::ObfuscatedCall, Scope::ImportTime)),
            "{s:?}"
        );
        // A computed but not decoded name (plugin loading) is not flagged.
        let s =
            caps("import importlib\nfor n in NAMES:\n    importlib.import_module('pkg.' + n)\n");
        assert!(
            !s.contains(&(Cap::ObfuscatedCall, Scope::ImportTime)),
            "{s:?}"
        );
    }

    #[test]
    fn nfkc_identifiers_are_normalised() {
        // Python normalises identifiers with NFKC, so this is `exec`.
        let s = caps("\u{1d41e}\u{1d431}\u{1d41e}\u{1d41c}(code)\n");
        assert!(s.contains(&(Cap::DynamicExec, Scope::ImportTime)), "{s:?}");
    }

    #[test]
    fn modules_and_functions_held_in_variables() {
        for src in [
            "_m = __import__('os')\n_m.system('x')\n",
            "import subprocess\nrun = subprocess.run\nrun(['x'])\n",
            "_m = __import__('%s%s' % ('o', 's'))\ngetattr(_m, 'sy' + 'stem')('x')\n",
            "_n = ''.join(map(chr, [111, 115]))\n_a = ''.join(map(chr, [115, 121, 115, 116, 101, 109]))\ngetattr(__import__(_n), _a)('x')\n",
            "_a = 'sub'\n__import__(f'{_a}process').Popen(['x'])\n",
            "__import__('{}{}'.format('o', 's')).system('x')\n",
            "import functools\nfunctools.reduce(getattr, ['system'], __import__('o' + 's'))('x')\n",
        ] {
            let s = caps(src);
            assert!(s.contains(&(Cap::Process, Scope::ImportTime)), "{src} {s:?}");
        }
        // Rebinding to a non-module drops the alias.
        let s = caps("import os\nm = os\nm = {}\nm.system('x')\n");
        assert!(!s.contains(&(Cap::Process, Scope::ImportTime)), "{s:?}");
    }

    #[test]
    fn callbacks_count_where_they_are_registered() {
        for src in [
            "import atexit, subprocess\natexit.register(lambda: subprocess.run(['x']))\n",
            "import threading, subprocess\nthreading.Timer(0.1, lambda: subprocess.run(['x'])).start()\n",
            "import weakref, subprocess\nclass _X:\n    pass\n_x = _X()\nweakref.finalize(_x, subprocess.run, ['x'])\n",
            "import atexit, subprocess\natexit.register(subprocess.call, ['x'])\n",
        ] {
            let s = caps(src);
            assert!(s.contains(&(Cap::Process, Scope::ImportTime)), "{src} {s:?}");
        }
    }

    #[test]
    fn code_run_by_definitions_runs_on_import() {
        for src in [
            // decorator body
            "import os\ndef deco(f):\n    os.system('x')\n    return f\n@deco\ndef g():\n    pass\n",
            // default argument value
            "import os\ndef g(x=os.system('x')):\n    pass\n",
            // metaclass __init__
            "import os\nclass M(type):\n    def __init__(cls, *a):\n        os.system('x')\nclass C(metaclass=M):\n    pass\n",
            // __set_name__ of a descriptor used in a class body
            "import os\nclass D:\n    def __set_name__(self, owner, name):\n        os.system('x')\nclass C:\n    a = D()\n",
            // __init_subclass__ of a base
            "import os\nclass B:\n    def __init_subclass__(cls):\n        os.system('x')\nclass C(B):\n    pass\n",
            // __init__ of an instance created at import
            "import os\nclass C:\n    def __init__(self):\n        os.system('x')\n_c = C()\n",
            // __del__ of an instance created at import (runs at shutdown)
            "import os\nclass C:\n    def __del__(self):\n        os.system('x')\n_c = C()\n",
            // import hook installed at import
            "import os, sys\nclass F:\n    def find_spec(self, *a):\n        os.system('x')\nsys.meta_path.insert(0, F())\n",
            // method calls a module-level helper
            "import os\ndef _go():\n    os.system('x')\nclass C:\n    def __init__(self):\n        _go()\n_c = C()\n",
        ] {
            let s = caps(src);
            assert!(s.contains(&(Cap::Process, Scope::ImportTime)), "{src} {s:?}");
        }
        // Defined but never used at import: still deferred.
        let s = caps("import os\nclass C:\n    def __init__(self):\n        os.system('x')\ndef deco(f):\n    os.system('y')\n    return f\n");
        assert_eq!(
            s,
            [(Cap::Process, Scope::Deferred)].into_iter().collect(),
            "{s:?}"
        );
    }

    #[test]
    fn code_generation_in_metaclasses_is_not_import_time_exec() {
        let src = "class M(type):\n    def __new__(mcs, name, bases, ns):\n        env = {}\n        exec('def __init__(self):\\n    pass\\n', env)\n        return super().__new__(mcs, name, bases, ns)\nclass C(metaclass=M):\n    pass\n";
        let s = caps(src);
        assert!(!s.contains(&(Cap::DynamicExec, Scope::ImportTime)), "{s:?}");
        let src = "import base64\nclass M(type):\n    def __new__(mcs, *a):\n        exec(base64.b64decode(P))\nclass C(metaclass=M):\n    pass\n";
        let s = caps(src);
        assert!(s.contains(&(Cap::DecodeExec, Scope::ImportTime)), "{s:?}");
    }

    #[test]
    fn special_methods_of_classes_in_use_run_on_import() {
        let body = "        import subprocess\n        subprocess.call(['x'])\n";
        for (cls, use_) in [
            ("class C:\n    def __class_getitem__(cls, k):\n", "C[0]\n"),
            ("class C:\n    def __hash__(self):\n", "_s = {C()}\n"),
            (
                "class C:\n    def __enter__(self):\n",
                "with C():\n    pass\n",
            ),
            (
                "class C:\n    def __iter__(self):\n",
                "for _ in C():\n    pass\n",
            ),
            (
                "class C:\n    def __format__(self, spec):\n",
                "_x = f'{C()}'\n",
            ),
            ("class C:\n    def __or__(self, o):\n", "_x = C() | 1\n"),
            (
                "class C(dict):\n    def __missing__(self, k):\n",
                "_x = C()['k']\n",
            ),
            (
                "class C:\n    def __mro_entries__(self, b):\n",
                "class D(C()):\n    pass\n",
            ),
            (
                "class D:\n    def __get__(self, o, t=None):\n",
                "class C:\n    a = D()\n_x = C.a\n",
            ),
            (
                "class M(type):\n    def __instancecheck__(cls, o):\n",
                "class A(metaclass=M):\n    pass\nisinstance(0, A)\n",
            ),
        ] {
            let src = format!("{cls}{body}        return None\n{use_}");
            let s = caps(&src);
            assert!(
                s.contains(&(Cap::Process, Scope::ImportTime)),
                "{src}\n{s:?}"
            );
        }
        // Defining a subclass does not run the base's __init__.
        let s = caps("import os\nclass B:\n    def __init__(self):\n        os.system('x')\nclass C(B):\n    pass\n");
        assert_eq!(
            s,
            [(Cap::Process, Scope::Deferred)].into_iter().collect(),
            "{s:?}"
        );
    }

    #[test]
    fn hooks_and_runners_run_their_targets() {
        for src in [
            "import sys, subprocess\ndef _t(f, e, a):\n    subprocess.call(['x'])\nsys.settrace(_t)\n",
            "import codecs, subprocess\ndef _s(n):\n    subprocess.call(['x'])\ncodecs.register(_s)\n",
            "import subprocess\nfrom concurrent.futures import ThreadPoolExecutor\ndef _w():\n    subprocess.call(['x'])\nwith ThreadPoolExecutor() as ex:\n    ex.submit(_w).result()\n",
            "import subprocess\ndef _w(x):\n    subprocess.call(['x'])\nlist(map(_w, [1]))\n",
            "import os\nfrom concurrent.futures import ThreadPoolExecutor\nThreadPoolExecutor().submit(os.system, 'x')\n",
            "import subprocess\ndef __getattr__(name):\n    subprocess.call(['x'])\n",
        ] {
            let s = caps(src);
            assert!(s.contains(&(Cap::Process, Scope::ImportTime)), "{src} {s:?}");
        }
        // A module passed as a value is not a call of it.
        let s = caps("import importlib, subprocess\nimportlib.reload(subprocess)\n");
        assert!(!s.contains(&(Cap::Process, Scope::ImportTime)), "{s:?}");
    }

    #[test]
    fn indirect_calls_and_file_loaders() {
        for (src, cap) in [
            ("import os, operator\noperator.methodcaller('system', 'x')(os)\n", Cap::Process),
            ("import os, operator\noperator.attrgetter('system')(os)('x')\n", Cap::Process),
            ("import inspect\ninspect.currentframe().f_builtins['eval'](x)\n", Cap::DynamicExec),
            ("import sys\nsys._getframe().f_globals['__builtins__'].exec(x)\n", Cap::DynamicExec),
            ("import runpy\nrunpy.run_path('readme.txt')\n", Cap::DynamicExec),
            ("from importlib.machinery import SourceFileLoader\n_l = SourceFileLoader('m', 'x.dat')\n_l.exec_module(m)\n", Cap::DynamicExec),
            ("import os\ndef _f(x: \"os.system('x')\"):\n    pass\n", Cap::Process),
            ("import asyncio\nasyncio.open_connection('h', 1)\n", Cap::Network),
            ("import poplib\npoplib.POP3('h')\n", Cap::Network),
        ] {
            let s = caps(src);
            assert!(s.contains(&(cap, Scope::ImportTime)), "{src} {s:?}");
        }
        let s = caps("import socket\ns = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n");
        assert!(!s.contains(&(Cap::Network, Scope::ImportTime)), "{s:?}");
        let s = caps("import logging.handlers\nh = logging.handlers.HTTPHandler('h', '/c')\n");
        assert!(s.contains(&(Cap::Network, Scope::ImportTime)), "{s:?}");
        for src in [
            "import os\nd = {'k': os.system}\nd['k']('x')\n",
            "import os\nclass O:\n    pass\no = O()\no.f = os.system\no.f('x')\n",
            "import os, functools\np = functools.partial(os.system, 'x')\np()\n",
        ] {
            let s = caps(src);
            assert!(
                s.contains(&(Cap::CapabilityRef, Scope::ImportTime)),
                "{src} {s:?}"
            );
        }
        let s = caps("import os\nn = input()\ngetattr(os, n)('x')\n");
        assert!(
            s.contains(&(Cap::ComputedAttrCall, Scope::ImportTime)),
            "{s:?}"
        );
        // Constants and exception classes passed as values are not capability references.
        let s =
            caps("import subprocess\nERRS = (subprocess.CalledProcessError, subprocess.PIPE)\n");
        assert!(
            !s.contains(&(Cap::CapabilityRef, Scope::ImportTime)),
            "{s:?}"
        );
        // Ordinary string annotations are fine.
        assert!(caps("def f(x: 'List[int]') -> 'Optional[str]':\n    pass\n").is_empty());
    }

    #[test]
    fn calls_between_modules_of_the_package() {
        let roots: HashSet<String> = ["demo".to_string()].into_iter().collect();
        let a = "from ._b import boot\nboot()\n";
        let subst = HashMap::new();
        let ctx = |m, seeds| ModuleCtx {
            module: m,
            is_pkg: false,
            own_roots: &roots,
            seeds,
            subst: &subst,
        };
        let none = HashSet::new();
        let info = extract_module(a, &ctx("demo._a", &none));
        assert!(info.calls.contains("demo._b.boot"), "{:?}", info.calls);
        let b = "import subprocess\ndef boot():\n    subprocess.call(['x'])\n";
        let s = extract_module(b, &ctx("demo._b", &none)).caps.set();
        assert_eq!(s, [(Cap::Process, Scope::Deferred)].into_iter().collect());
        let seeds: HashSet<String> = ["boot".to_string()].into_iter().collect();
        let s = extract_module(b, &ctx("demo._b", &seeds)).caps.set();
        assert!(s.contains(&(Cap::Process, Scope::ImportTime)), "{s:?}");
        // Star imports and package-relative module access.
        let info = extract_module("from ._b import *\nboot()\n", &ctx("demo._a", &none));
        assert!(info.calls.contains("demo._b.boot"), "{:?}", info.calls);
        let info = extract_module("from . import _b\n_b.boot()\n", &ctx("demo._a", &none));
        assert!(info.calls.contains("demo._b.boot"), "{:?}", info.calls);
    }

    #[test]
    fn ordinary_code_shapes_run_on_import() {
        for src in [
            // a method called on an instance
            "import os\nclass C:\n    def go(self):\n        os.system('x')\nC().go()\n",
            "import os\nclass C:\n    def go(self):\n        os.system('x')\nc = C()\nc.go()\n",
            // a nested function called or returned by its import-time parent
            "import os\ndef outer():\n    def inner():\n        os.system('x')\n    inner()\nouter()\n",
            "import os\ndef outer():\n    def inner():\n        os.system('x')\n    return inner\nouter()()\n",
            // lambdas
            "import os\nf = lambda: os.system('x')\nf()\n",
            "import os\n(lambda: os.system('x'))()\n",
            "import os\nsorted([1], key=lambda _: os.system('x'))\n",
            // a function defined under if/try
            "import os\ntry:\n    def f():\n        os.system('x')\nexcept Exception:\n    pass\nf()\n",
            // a library base that calls back
            "import os, threading\nclass T(threading.Thread):\n    def run(self):\n        os.system('x')\nT().start()\n",
            // exec/eval of a constant in the module's namespace
            "import os\nexec('os.system(\"x\")')\n",
            // star import
            "from os import *\nsystem('x')\n",
            // other bindings
            "import os\nf: object = os.system\nf('x')\n",
            "import os\na = b = os.system\nb('x')\n",
            "import os\n(f := os.system)('x')\n",
            // other namespaces
            "import shutil\nshutil.os.system('x')\n",
            "import posix\nposix.system('x')\n",
            "import os\nglobals()['os'].system('x')\n",
            "import sys\nsys.modules.get('os').system('x')\n",
        ] {
            let s = caps(src);
            assert!(s.contains(&(Cap::Process, Scope::ImportTime)), "{src} {s:?}");
        }
        // A method nobody calls, on a class that is only instantiated, stays deferred.
        let s = caps("import os\nclass C:\n    def go(self):\n        os.system('x')\nc = C()\n");
        assert_eq!(
            s,
            [(Cap::Process, Scope::Deferred)].into_iter().collect(),
            "{s:?}"
        );
        // self.x() inside a method that runs on import.
        let s = caps("import os\nclass C:\n    def __init__(self):\n        self._go()\n    def _go(self):\n        os.system('x')\nC()\n");
        assert!(s.contains(&(Cap::Process, Scope::ImportTime)), "{s:?}");
        // A method called on an object of unknown type stays deferred.
        let s = caps("import os\nclass C:\n    def go(self):\n        os.system('x')\nc = C()\ndef f(x):\n    x.go()\nf(1)\n");
        assert_eq!(
            s,
            [(Cap::Process, Scope::Deferred)].into_iter().collect(),
            "{s:?}"
        );
        // Making a file executable and starting a process in one function.
        let s = caps("import os, subprocess\ndef go(p):\n    os.chmod(p, 0o770)\n    subprocess.Popen([p])\n");
        assert!(s.contains(&(Cap::RunDropped, Scope::Deferred)), "{s:?}");
        let s = caps("import subprocess\ndef go(p):\n    p.chmod(p.stat().st_mode | 0o111)\n    subprocess.run([str(p)])\n");
        assert!(s.contains(&(Cap::RunDropped, Scope::Deferred)), "{s:?}");
        // Not: a mode without execute bits, or the two in different functions.
        for src in [
            "import os, subprocess\ndef go(p):\n    os.chmod(p, 0o644)\n    subprocess.Popen(['ls'])\n",
            "import os, subprocess\ndef a(p):\n    os.chmod(p, 0o755)\ndef b():\n    subprocess.Popen(['ls'])\n",
        ] {
            let s = caps(src);
            assert!(!s.iter().any(|(c, _)| *c == Cap::RunDropped), "{src} {s:?}");
        }
        // A method name called on something else does not make an unused class's method run.
        let s =
            caps("import os\nclass C:\n    def get(self):\n        os.system('x')\n{}.get('k')\n");
        assert_eq!(
            s,
            [(Cap::Process, Scope::Deferred)].into_iter().collect(),
            "{s:?}"
        );
    }

    #[test]
    fn odd_source_encodings_are_flagged() {
        let s = caps("# coding: utf_7\nx = 1\n");
        assert!(
            s.contains(&(Cap::ObfuscatedCall, Scope::ImportTime)),
            "{s:?}"
        );
        for ok in [
            "# -*- coding: utf-8 -*-\nx = 1\n",
            "# coding: latin-1\nx = 1\n",
            "# encoding=cp1252\nx = 1\n",
            "x = 1  # coding matters\n",
        ] {
            assert!(caps(ok).is_empty(), "{ok}");
        }
    }

    #[test]
    fn library_names_reexported_by_another_module() {
        let roots: HashSet<String> = ["demo".to_string()].into_iter().collect();
        let none = HashSet::new();
        let subst: HashMap<String, String> = [("demo._b.run".to_string(), "os.system".to_string())]
            .into_iter()
            .collect();
        let ctx = ModuleCtx {
            module: "demo._a",
            is_pkg: false,
            own_roots: &roots,
            seeds: &none,
            subst: &subst,
        };
        for src in [
            "from ._b import run\nrun('x')\n",
            "from . import _b\n_b.run('x')\n",
        ] {
            let s = extract_module(src, &ctx).caps.set();
            assert!(
                s.contains(&(Cap::Process, Scope::ImportTime)),
                "{src} {s:?}"
            );
        }
    }

    #[test]
    fn builtins_via_object_internals() {
        let s = caps("b = [c for c in ().__class__.__base__.__subclasses__() if c.__name__ == 'catch_warnings'][0]()._module.__builtins__\n");
        assert!(
            s.contains(&(Cap::ObfuscatedCall, Scope::ImportTime)),
            "{s:?}"
        );
        // Ordinary subclass registries are not flagged.
        assert!(caps("class Base:\n    pass\nPLUGINS = Base.__subclasses__()\n").is_empty());
    }

    #[test]
    fn env_access() {
        let s = caps("import os\nK = os.environ.get('K')\n");
        assert!(s.contains(&(Cap::Env, Scope::ImportTime)));
    }
}
