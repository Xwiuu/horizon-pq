//! Shared harness: a stdio JSON-RPC client driving the real `horizon-pq-mcp`
//! binary. It never touches the real home directory or the network: the server
//! runs with a cleared environment and a throw-away HOME.
#![allow(dead_code)]

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const TOOLS: [&str; 10] = [
    "hpq_version",
    "hpq_registry_list",
    "hpq_registry_show",
    "hpq_scan",
    "hpq_risk_assess",
    "hpq_risk_scan",
    "hpq_migrate_assess",
    "hpq_migrate_analyze",
    "hpq_policy_check",
    "hpq_ci_report",
];

pub fn server_bin() -> &'static str {
    env!("CARGO_BIN_EXE_horizon-pq-mcp")
}

/// The real Core binary: `HPQ_CORE_BIN` or `../../target/release/horizon-pq`.
pub fn core_bin() -> PathBuf {
    let p = match std::env::var_os("HPQ_CORE_BIN") {
        Some(v) => PathBuf::from(v),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/release/horizon-pq"),
    };
    p.canonicalize().unwrap_or_else(|_| {
        panic!(
            "the real Core binary is missing: run `cargo build --locked --release` at the \
             repository root or set HPQ_CORE_BIN to an absolute path ({})",
            p.display()
        )
    })
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

pub struct Tmp(pub PathBuf);
impl Tmp {
    pub fn new() -> Tmp {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("hpqmcp-{}-{n}-{t}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Tmp(p.canonicalize().unwrap())
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
    pub fn dir(&self, rel: &str) -> PathBuf {
        let p = self.0.join(rel);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
    pub fn file(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, content).unwrap();
        p
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Writes an executable fake `horizon-pq`. `--version` prints `version_line`
/// (unless `body` is used for it), everything else runs `body`.
pub fn fake(dir: &Path, name: &str, version_line: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n{version_line}\nexit 0\nfi\n{body}\n"
    );
    std::fs::write(&p, script).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

pub fn fake_ok(dir: &Path, name: &str, body: &str) -> PathBuf {
    fake(dir, name, "echo 'horizon-pq 0.2.0'", body)
}

/// A fake that appends `CALL` plus every argv element (NUL separated) to `rec`.
pub fn recorder(dir: &Path, rec: &Path) -> PathBuf {
    let body = format!(
        "printf 'CALL\\0' >> '{r}'\nprintf '%s\\0' \"$@\" >> '{r}'\necho recorded\nexit 0",
        r = rec.display()
    );
    fake_ok(dir, "horizon-pq-rec", &body)
}

/// Calls recorded by [`recorder`], each as its argv vector.
pub fn recorded(rec: &Path) -> Vec<Vec<String>> {
    let data = std::fs::read(rec).unwrap_or_default();
    let mut calls: Vec<Vec<String>> = vec![];
    for tok in data.split(|b| *b == 0) {
        if tok.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(tok).into_owned();
        if s == "CALL" {
            calls.push(vec![]);
        } else if let Some(c) = calls.last_mut() {
            c.push(s);
        }
    }
    calls
}

#[derive(Clone)]
pub struct Opts {
    pub root: PathBuf,
    pub binary: PathBuf,
    pub extra_args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub home: Option<PathBuf>,
}
impl Opts {
    pub fn new(root: &Path, binary: &Path) -> Opts {
        Opts {
            root: root.to_path_buf(),
            binary: binary.to_path_buf(),
            extra_args: vec![],
            env: vec![],
            home: None,
        }
    }
    pub fn arg(mut self, a: &str) -> Opts {
        self.extra_args.push(a.to_string());
        self
    }
    pub fn env(mut self, k: &str, v: &str) -> Opts {
        self.env.push((k.to_string(), v.to_string()));
        self
    }
    pub fn args(&self) -> Vec<String> {
        let mut v = vec![
            "--root".to_string(),
            self.root.display().to_string(),
            "--binary".to_string(),
            self.binary.display().to_string(),
        ];
        v.extend(self.extra_args.iter().cloned());
        v
    }
}

/// Runs the server with the given args and a closed stdin; returns
/// (exit code, stdout, stderr). The real HOME is never inherited.
pub fn run_cli(
    args: &[String],
    home: &Path,
    extra_env: &[(&str, &str)],
) -> (Option<i32>, String, String) {
    let mut c = Command::new(server_bin());
    c.args(args)
        .env_clear()
        .env("HOME", home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

pub struct Server {
    pub child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<String>,
    next_id: i64,
    pub notifications: Vec<Value>,
    pub stderr: Arc<Mutex<String>>,
    _home: Tmp,
}

impl Server {
    pub fn start(o: &Opts) -> Server {
        let home = Tmp::new();
        let home_path = o.home.clone().unwrap_or_else(|| home.path().to_path_buf());
        let mut c = Command::new(server_bin());
        c.args(o.args())
            .env_clear()
            .env("HOME", &home_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in &o.env {
            c.env(k, v);
        }
        let mut child = c.spawn().expect("spawn horizon-pq-mcp");
        let stdin = child.stdin.take();
        let out = child.stdout.take().unwrap();
        let err = child.stderr.take().unwrap();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(out).split(b'\n') {
                match line {
                    Ok(l) => {
                        if tx.send(String::from_utf8_lossy(&l).into_owned()).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let stderr = Arc::new(Mutex::new(String::new()));
        let se = stderr.clone();
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                let mut g = se.lock().unwrap();
                if g.len() < 65536 {
                    g.push_str(&l);
                    g.push('\n');
                }
            }
        });
        Server {
            child,
            stdin,
            rx,
            next_id: 1,
            notifications: vec![],
            stderr,
            _home: home,
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn send_raw(&mut self, line: &str) {
        let s = self.stdin.as_mut().expect("stdin closed");
        s.write_all(line.as_bytes()).unwrap();
        s.write_all(b"\n").unwrap();
        s.flush().unwrap();
    }

    pub fn send(&mut self, v: &Value) {
        self.send_raw(&v.to_string());
    }

    pub fn close_stdin(&mut self) {
        self.stdin = None;
    }

    /// Next stdout line, parsed; every line must be a JSON-RPC 2.0 message.
    pub fn next_message(&mut self, timeout: Duration) -> Option<Value> {
        match self.rx.recv_timeout(timeout) {
            Ok(line) => {
                let v: Value = serde_json::from_str(&line)
                    .unwrap_or_else(|e| panic!("stdout integrity: not JSON ({e}): {line:.200}"));
                assert_eq!(
                    v["jsonrpc"], "2.0",
                    "stdout integrity: not JSON-RPC: {line:.200}"
                );
                Some(v)
            }
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => None,
        }
    }

    pub fn response_to(&mut self, id: i64, timeout: Duration) -> Value {
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let m = self
                .next_message(left)
                .unwrap_or_else(|| panic!("no response to request {id} within {timeout:?}"));
            if m.get("id") == Some(&json!(id))
                && (m.get("result").is_some() || m.get("error").is_some())
            {
                return m;
            }
            self.notifications.push(m);
        }
    }

    pub fn send_request(&mut self, method: &str, params: Value) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}));
        id
    }

    /// Full JSON-RPC response object.
    pub fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.send_request(method, params);
        self.response_to(id, Duration::from_secs(30))
    }

    pub fn initialize_with(&mut self, version: &str) -> Value {
        let r = self.request(
            "initialize",
            json!({"protocolVersion":version,"capabilities":{},"clientInfo":{"name":"hpq-test","version":"0"}}),
        );
        if r.get("result").is_some() {
            self.send(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
        }
        r
    }

    pub fn initialize(&mut self) -> Value {
        self.initialize_with("2025-11-25")
    }

    pub fn call_id(&mut self, tool: &str, args: Value) -> i64 {
        self.send_request("tools/call", json!({"name":tool,"arguments":args}))
    }

    /// The `result` object of a tools/call; panics on a protocol error.
    pub fn call(&mut self, tool: &str, args: Value) -> Value {
        let r = self.request("tools/call", json!({"name":tool,"arguments":args}));
        assert!(
            r.get("error").is_none(),
            "unexpected protocol error for {tool}: {r}"
        );
        r["result"].clone()
    }

    pub fn wait_exit(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let end = Instant::now() + timeout;
        loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                return Some(s);
            }
            if Instant::now() >= end {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Asserts nothing but protocol was left on stdout.
    pub fn assert_stdout_clean(&mut self) {
        while let Some(m) = self.next_message(Duration::from_millis(200)) {
            self.notifications.push(m);
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stdin = None;
        if self.wait_exit(Duration::from_secs(5)).is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// A started, initialized server over a fresh root with the given binary.
pub fn started(root: &Path, binary: &Path) -> Server {
    let mut s = Server::start(&Opts::new(root, binary));
    let r = s.initialize();
    assert!(r.get("result").is_some(), "initialize failed: {r}");
    s
}

pub fn structured(result: &Value) -> &Value {
    let sc = &result["structuredContent"];
    assert!(sc.is_object(), "no structuredContent: {result}");
    let text = result["content"][0]["text"]
        .as_str()
        .expect("text content block");
    let parsed: Value = serde_json::from_str(text).expect("text block is JSON");
    assert_eq!(
        &parsed, sc,
        "text block must carry the same JSON as structuredContent"
    );
    sc
}

pub fn is_error(result: &Value) -> bool {
    result["isError"].as_bool().unwrap_or(false)
}

pub fn status(result: &Value) -> String {
    structured(result)["execution_status"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Runs the real Core directly: (exit code, stdout, stderr).
pub fn direct(args: &[&str], cwd: &Path) -> (i32, String, String) {
    let out = Command::new(core_bin())
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A synthetic project with classical and post-quantum references.
pub fn make_project(root: &Path) {
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/crypto.py"),
        "key = generate('RSA')\nsig = sign('ECDSA')\nkex = 'X25519'\npq = 'ML-KEM-768'\n",
    )
    .unwrap();
    std::fs::write(
        root.join("main.rs"),
        "// Ed25519 signatures, SHA-256 hashing\n",
    )
    .unwrap();
}

/// Deterministic fingerprint of a tree: relative path, kind, size, content.
pub fn tree_fingerprint(root: &Path) -> BTreeMap<String, String> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            let rel = p.strip_prefix(base).unwrap().display().to_string();
            let md = std::fs::symlink_metadata(&p).unwrap();
            if md.file_type().is_dir() {
                out.insert(rel, "dir".into());
                walk(base, &p, out);
            } else if md.file_type().is_file() {
                out.insert(
                    rel,
                    format!(
                        "file:{}",
                        String::from_utf8_lossy(&std::fs::read(&p).unwrap())
                    ),
                );
            } else {
                out.insert(rel, format!("other:{:?}", md.file_type()));
            }
        }
    }
    let mut m = BTreeMap::new();
    walk(root, root, &mut m);
    m
}

pub fn proc_alive(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => false,
        Ok(s) => {
            let state = s
                .rsplit(')')
                .next()
                .unwrap_or("")
                .trim()
                .chars()
                .next()
                .unwrap_or('?');
            state != 'Z' && state != 'X'
        }
    }
}

pub fn proc_exists(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

pub fn read_pid(path: &Path, timeout: Duration) -> u32 {
    let end = Instant::now() + timeout;
    loop {
        if let Some(p) = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
        {
            return p;
        }
        assert!(
            Instant::now() < end,
            "pid file {} never appeared",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub fn wait_until(timeout: Duration, mut f: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + timeout;
    loop {
        if f() {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Socket file descriptors of `pid` that are not anonymous AF_UNIX socket
/// pairs. tokio's signal driver (needed to reap children) creates one such
/// pair as its self-pipe; any network, packet or path-named socket is flagged.
pub fn socket_fds(pid: u32) -> Vec<String> {
    let unix = std::fs::read_to_string(format!("/proc/{pid}/net/unix")).unwrap_or_default();
    let anonymous = |inode: &str| {
        unix.lines().skip(1).any(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.len() == 7 && f[6] == inode
        })
    };
    let mut v = vec![];
    if let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
        for e in rd.flatten() {
            if let Ok(t) = std::fs::read_link(e.path()) {
                let s = t.display().to_string();
                if let Some(inode) = s.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')) {
                    // 7 columns = no path; a path-named unix socket has 8
                    if !anonymous(inode) {
                        v.push(s);
                    }
                }
            }
        }
    }
    v
}
