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
    "smtplib.SMTP",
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

fn classify_call(name: &str) -> Option<Cap> {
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

    fn hit(&mut self, cap: Cap, offset: u32, evidence: String) {
        let scope = self.scope();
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

    /// Resolve an expression to a dotted name through the file's import aliases.
    fn resolve(&self, e: &Expr) -> Option<String> {
        match e {
            Expr::Name(n) => {
                // Only names bound by an import, or builtins, can be modules or library
                // functions; anything else is a local (`requests = {}` is not the library).
                let id = n.id.as_str();
                match self.aliases.get(id) {
                    Some(full) => Some(full.clone()),
                    None if BUILTINS.contains(&id) => Some(id.to_string()),
                    None => None,
                }
            }
            Expr::Attribute(a) => {
                let base = self.resolve(&a.value)?;
                Some(format!("{base}.{}", a.attr.as_str()))
            }
            Expr::Call(c) => {
                // __import__("subprocess") / importlib.import_module("subprocess")
                let f = self.resolve(&c.func)?;
                // getattr(ctypes, "CDLL") is ctypes.CDLL spelled to dodge name matching.
                if f == "getattr" || f == "builtins.getattr" {
                    if let [obj, Expr::StringLiteral(attr), ..] = &c.arguments.args[..] {
                        return Some(format!("{}.{}", self.resolve(obj)?, attr.value.to_str()));
                    }
                }
                if f == "__import__" || f == "importlib.import_module" {
                    if let Some(Expr::StringLiteral(s)) = c.arguments.args.first() {
                        return Some(s.value.to_str().to_string());
                    }
                }
                None
            }
            _ => None,
        }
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
                if let Expr::Call(call) = e {
                    if let Some(name) = self.c.resolve(&call.func) {
                        if matches!(classify_call(&name), Some(Cap::Decode | Cap::Deserialize)) {
                            self.found = true;
                        }
                    }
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
                    self.visit_expr(&d.expression);
                }
                let runs_on_import = self.nest == 0
                    && self.deferred == 0
                    && self.import_fns.contains(f.name.as_str());
                if !runs_on_import {
                    self.deferred += 1;
                }
                self.nest += 1;
                for s in &f.body {
                    self.visit_stmt(s);
                }
                self.nest -= 1;
                if !runs_on_import {
                    self.deferred -= 1;
                }
            }
            Stmt::ClassDef(_) => {
                self.nest += 1;
                walk_stmt(self, stmt);
                self.nest -= 1;
            }
            Stmt::If(i) if is_main_guard(&i.test) => {
                self.deferred += 1;
                walk_stmt(self, stmt);
                self.deferred -= 1;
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
                if let Some(name) = self.resolve(&call.func) {
                    if let Some(cap) = classify_call(&name) {
                        let at = expr.range().start().to_u32();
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
                                let inner = extract_depth(lit.value.to_str(), self.depth + 1);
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
            Expr::Attribute(_) => {
                if let Some(name) = self.resolve(expr) {
                    if matches(&name, ENV) {
                        self.hit(Cap::Env, expr.range().start().to_u32(), name);
                    }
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
            Stmt::ImportFrom(i) if i.level == 0 => {
                if let Some(m) = &i.module {
                    for a in &i.names {
                        let bound = a.asname.as_ref().unwrap_or(&a.name).as_str().to_string();
                        self.aliases
                            .insert(bound, format!("{}.{}", m.as_str(), a.name.as_str()));
                    }
                }
            }
            _ => {}
        }
        walk_stmt(self, stmt);
    }
}

/// Calls that make a function argument run now or in the background.
const RUNNERS: &[&str] = &[
    "threading.Thread",
    "threading.Timer",
    "multiprocessing.Process",
    "atexit.register",
    "_thread.start_new_thread",
];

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

/// Finds which module-level functions code reachable at import time calls.
struct CallScan<'a, 'm> {
    tops: &'m HashSet<&'a str>,
    aliases: &'m HashMap<String, String>,
    found: Vec<String>,
}

impl<'a> CallScan<'a, '_> {
    fn note(&mut self, e: &Expr) {
        if let Expr::Name(n) = e {
            if self.tops.contains(n.id.as_str()) {
                self.found.push(n.id.to_string());
            }
        }
    }
}

impl<'a, 'b> Visitor<'b> for CallScan<'a, '_> {
    fn visit_stmt(&mut self, stmt: &'b Stmt) {
        match stmt {
            Stmt::FunctionDef(f) => {
                for d in &f.decorator_list {
                    self.visit_expr(&d.expression);
                }
            }
            Stmt::If(i) if is_main_guard(&i.test) => {}
            _ => walk_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, e: &'b Expr) {
        match e {
            Expr::Lambda(_) => return,
            Expr::Call(c) => {
                self.note(&c.func);
                if dotted(&c.func, self.aliases).is_some_and(|n| RUNNERS.contains(&n.as_str())) {
                    for a in &c.arguments.args {
                        self.note(a);
                    }
                    for k in &c.arguments.keywords {
                        self.note(&k.value);
                    }
                }
            }
            _ => {}
        }
        walk_expr(self, e);
    }
}

/// Module-level functions that run when the module is imported: called (directly, or as a
/// thread/timer/atexit target) from module-level code or from another such function.
/// `def _install(): ...` followed by `_install()` runs on import even though its body is
/// inside a function.
fn import_time_functions(body: &[Stmt], aliases: &HashMap<String, String>) -> HashSet<String> {
    let defs: HashMap<&str, &ruff_python_ast::StmtFunctionDef> = body
        .iter()
        .filter_map(|s| match s {
            Stmt::FunctionDef(f) => Some((f.name.as_str(), f)),
            _ => None,
        })
        .collect();
    let tops: HashSet<&str> = defs.keys().copied().collect();
    let scan = |stmts: &[Stmt]| {
        let mut c = CallScan {
            tops: &tops,
            aliases,
            found: Vec::new(),
        };
        for s in stmts {
            c.visit_stmt(s);
        }
        c.found
    };
    let mut marked = HashSet::new();
    let mut queue = scan(body);
    while let Some(name) = queue.pop() {
        if marked.insert(name.clone()) {
            if let Some(f) = defs.get(name.as_str()) {
                queue.extend(scan(&f.body));
            }
        }
    }
    marked
}

pub fn extract(source: &str) -> FileCaps {
    extract_depth(source, 0)
}

fn extract_depth(source: &str, depth: u32) -> FileCaps {
    let parsed = ruff_python_parser::parse_unchecked_source(source, PySourceType::Python);
    let module = parsed.syntax();
    let mut imports = Imports {
        aliases: HashMap::new(),
    };
    for s in &module.body {
        imports.visit_stmt(s);
    }
    let import_fns = import_time_functions(&module.body, &imports.aliases);
    let mut c = Collector {
        src: source,
        aliases: imports.aliases,
        import_fns,
        nest: 0,
        deferred: 0,
        hits: Vec::new(),
        depth,
    };
    for s in &module.body {
        c.visit_stmt(s);
    }
    FileCaps {
        hits: c.hits,
        partial: !parsed.errors().is_empty(),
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
    fn env_access() {
        let s = caps("import os\nK = os.environ.get('K')\n");
        assert!(s.contains(&(Cap::Env, Scope::ImportTime)));
    }
}
