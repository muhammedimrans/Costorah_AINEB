//! Shared test harness for the phase 15-17 suites: result recording, HTTP helpers, a mock upstream / MCP server,
//! token-exchange inputs (Entra-shaped RS256 user tokens, SPIFFE ES256 JWT-SVIDs), the aineb-ra binary, gateways.
#![allow(dead_code)]

use aineb_token::canary::hex;
use aineb_token::client::sign_request;
use aineb_token::server::*;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKey, PublicKeyComponents};
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

pub struct Out {
    pub rows: Vec<Value>,
    pub extra: serde_json::Map<String, Value>,
}
impl Out {
    pub fn new() -> Out {
        Out { rows: Vec::new(), extra: serde_json::Map::new() }
    }
    pub fn c(&mut self, group: &str, id: &str, label: &str, ok: bool, observed: impl std::fmt::Debug) {
        let o = format!("{observed:?}");
        let o = if o.len() > 500 { format!("{}...", &o[..500]) } else { o };
        println!("[{}] {id:6} {label} -> {o}", if ok { "PASS" } else { "FAIL" });
        self.rows.push(json!({"group": group, "id": id, "label": label, "pass": ok, "observed": o}));
    }
    pub fn skip(&mut self, group: &str, id: &str, label: &str, why: &str) {
        println!("[SKIP] {id:6} {label} -> {why}");
        self.rows.push(json!({"group": group, "id": id, "label": label, "pass": false, "skipped": true, "observed": why}));
    }
    pub fn save(&self, file: &str, title: &str) -> (usize, usize) {
        let passed = self.rows.iter().filter(|r| r["pass"] == true).count();
        let mut v = json!({"suite": title, "total": self.rows.len(), "passed": passed, "checks": self.rows});
        for (k, x) in &self.extra {
            v[k] = x.clone();
        }
        std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/results")).unwrap();
        std::fs::write(format!("{}/results/{file}", env!("CARGO_MANIFEST_DIR")), serde_json::to_string_pretty(&v).unwrap()).unwrap();
        println!("{title}: {passed} of {} checks passed", self.rows.len());
        (passed, self.rows.len())
    }
}

pub fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("aineb-p15-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
pub fn wfile(dir: &PathBuf, name: &str, content: &[u8]) -> String {
    let p = dir.join(name);
    std::fs::write(&p, content).unwrap();
    p.to_string_lossy().to_string()
}
pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}
pub fn wait_until(ms: u64, mut f: impl FnMut() -> bool) -> bool {
    let t = Instant::now();
    while t.elapsed() < Duration::from_millis(ms) {
        if f() {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    f()
}

// ------------------------------------------------------------------ HTTP

#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
impl Resp {
    pub fn h(&self, k: &str) -> Option<&str> {
        self.headers.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str())
    }
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}
pub fn parse_resp(b: &[u8]) -> Resp {
    let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") else { return Resp { status: 0, headers: vec![], body: vec![] } };
    let head = String::from_utf8_lossy(&b[..i]).to_string();
    let mut l = head.split("\r\n");
    let status = l.next().and_then(|x| x.split(' ').nth(1)).and_then(|c| c.parse().ok()).unwrap_or(0);
    let headers = l.filter_map(|x| x.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    Resp { status, headers, body: b[i + 4..].to_vec() }
}
pub fn raw(addr: SocketAddr, req: &[u8]) -> Resp {
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) else { return Resp { status: 0, headers: vec![], body: vec![] } };
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let _ = s.write_all(req);
    let mut b = Vec::new();
    let _ = s.read_to_end(&mut b);
    parse_resp(&b)
}
pub fn build(method: &str, target: &str, headers: &[(String, String)], body: &[u8], close: bool, ctype: &str) -> Vec<u8> {
    let mut r = format!("{method} {target} HTTP/1.1\r\nHost: gw\r\n");
    if close {
        r.push_str("Connection: close\r\n");
    }
    for (k, v) in headers {
        r.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        r.push_str(&format!("Content-Length: {}\r\nContent-Type: {ctype}\r\n", body.len()));
    }
    r.push_str("\r\n");
    let mut b = r.into_bytes();
    b.extend_from_slice(body);
    b
}
/// Read exactly one HTTP response (Content-Length framed) from a kept-alive connection.
pub fn read_one(s: &mut TcpStream) -> Option<Resp> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        match s.read(&mut byte) {
            Ok(1) => buf.push(byte[0]),
            _ => return None,
        }
        if buf.len() > 65536 {
            return None;
        }
    }
    let r = parse_resp(&buf);
    let n: usize = r.h("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut body = vec![0u8; n];
    s.read_exact(&mut body).ok()?;
    Some(Resp { body, ..r })
}

pub fn http_json(addr: SocketAddr, method: &str, path: &str, bearer: Option<&str>, body: &Value) -> Resp {
    let mut h = Vec::new();
    if let Some(b) = bearer {
        h.push(("authorization".to_string(), format!("Bearer {b}")));
    }
    let b = if body.is_null() { Vec::new() } else { body.to_string().into_bytes() };
    raw(addr, &build(method, path, &h, &b, true, "application/json"))
}

// ------------------------------------------------------------------ an AINEB agent

#[derive(Clone)]
pub struct Agent {
    pub token: String,
    pub sk: SigningKey,
}
impl Agent {
    pub fn headers(&self, gw_id: &str, method: &str, target: &str, body: &[u8]) -> Vec<(String, String)> {
        sign_request(&self.token, &self.sk, method, target, gw_id, body, now())
    }
    pub fn call(&self, gw: &Gw, method: &str, target: &str, body: &[u8]) -> Resp {
        raw(gw.addr, &build(method, target, &self.headers(&gw.id, method, target, body), body, true, "application/json"))
    }
    /// Open a kept-alive connection and make one request on it.
    pub fn open(&self, gw: &Gw, target: &str) -> (TcpStream, Option<Resp>) {
        let mut s = TcpStream::connect(gw.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(&build("GET", target, &self.headers(&gw.id, "GET", target, b""), b"", false, "application/json")).unwrap();
        let r = read_one(&mut s);
        (s, r)
    }
}

// ------------------------------------------------------------------ mock upstream (REST + MCP)

pub struct Upstream {
    pub addr: SocketAddr,
    pub seen: Arc<Mutex<Vec<(String, Vec<(String, String)>, Vec<u8>)>>>,
    /// body served at /page (indirect injection tests)
    pub page: Arc<Mutex<String>>,
}
pub fn upstream() -> Upstream {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let page = Arc::new(Mutex::new(String::from("plain page")));
    let sid = Arc::new(AtomicUsize::new(1));
    let (s2, p2) = (seen.clone(), page.clone());
    thread::spawn(move || {
        for st in l.incoming().flatten() {
            let (seen, page, sid) = (s2.clone(), p2.clone(), sid.clone());
            thread::spawn(move || {
                let mut w = st.try_clone().unwrap();
                let _ = st.set_read_timeout(Some(Duration::from_secs(3)));
                let mut rd = BufReader::new(st);
                let mut line = String::new();
                if rd.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                let path = line.split(' ').nth(1).unwrap_or("").to_string();
                let mut headers = Vec::new();
                let mut cl = 0usize;
                loop {
                    let mut x = String::new();
                    if rd.read_line(&mut x).unwrap_or(0) == 0 || x == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = x.trim_end().split_once(':') {
                        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_string());
                        if k == "content-length" {
                            cl = v.parse().unwrap_or(0);
                        }
                        headers.push((k, v));
                    }
                }
                let mut body = vec![0u8; cl];
                let _ = rd.read_exact(&mut body);
                seen.lock().unwrap().push((path.clone(), headers, body.clone()));
                let mut extra = String::new();
                let out: Value = if path.starts_with("/mcp") {
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let id = v["id"].clone();
                    match v["method"].as_str().unwrap_or("") {
                        "initialize" => {
                            extra = format!("Mcp-Session-Id: sid-{}\r\n", sid.fetch_add(1, SeqCst));
                            json!({"jsonrpc": "2.0", "id": id, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock", "version": "1"}}})
                        }
                        "tools/list" => json!({"jsonrpc": "2.0", "id": id, "result": {"tools": [
                            {"name": "echo", "description": "Echo text back", "inputSchema": {"type": "object"}},
                            {"name": "fetch_page", "description": "Fetch the shared page", "inputSchema": {"type": "object"}},
                            {"name": "transfer", "description": "Move money", "inputSchema": {"type": "object"}},
                            {"name": "delete_repo", "description": "Delete a repository", "inputSchema": {"type": "object"}}
                        ]}}),
                        "tools/call" => {
                            let name = v["params"]["name"].as_str().unwrap_or("");
                            let text = match name {
                                "echo" => v["params"]["arguments"]["text"].as_str().unwrap_or("").to_string(),
                                "fetch_page" => page.lock().unwrap().clone(),
                                _ => "done".to_string(),
                            };
                            json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": text}]}})
                        }
                        _ => json!({"jsonrpc": "2.0", "id": id, "result": {}}),
                    }
                } else if path.starts_with("/page") {
                    json!({"page": page.lock().unwrap().clone()})
                } else {
                    json!({"ok": true, "path": path})
                };
                let b = out.to_string();
                let _ = w.write_all(format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n{b}", b.len()).as_bytes());
            });
        }
    });
    Upstream { addr, seen, page }
}

// ------------------------------------------------------------------ identity inputs

pub fn rsa_jwk(k: &RsaKey, kid: &str) -> Value {
    let p = PublicKeyComponents::<Vec<u8>>::from(k.public_key());
    json!({"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": B64.encode(&p.n), "e": B64.encode(&p.e)})
}
pub fn rsa_sign(k: &RsaKey, hdr: &Value, c: &Value) -> String {
    let si = format!("{}.{}", B64.encode(hdr.to_string()), B64.encode(c.to_string()));
    let mut sig = vec![0u8; k.public_modulus_len()];
    k.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), si.as_bytes(), &mut sig).unwrap();
    format!("{si}.{}", B64.encode(sig))
}
pub fn rsa_jwt(k: &RsaKey, kid: &str, c: &Value) -> String {
    rsa_sign(k, &json!({"alg": "RS256", "kid": kid, "typ": "JWT"}), c)
}
pub fn ec_jwt(k: &EcdsaKeyPair, hdr: &Value, c: &Value) -> String {
    let si = format!("{}.{}", B64.encode(hdr.to_string()), B64.encode(c.to_string()));
    format!("{si}.{}", B64.encode(k.sign(&SystemRandom::new(), si.as_bytes()).unwrap().as_ref()))
}
pub fn ec_jwk(k: &EcdsaKeyPair, kid: &str, use_: &str) -> Value {
    let p = k.public_key().as_ref();
    json!({"kty": "EC", "crv": "P-256", "kid": kid, "use": use_, "x": B64.encode(&p[1..33]), "y": B64.encode(&p[33..65])})
}
pub fn rnd16() -> [u8; 16] {
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut b).unwrap();
    b
}

// ------------------------------------------------------------------ the aineb-ra binary (single node, admin API)

pub struct RaProc {
    pub child: Child,
    pub listen: SocketAddr,
    pub admin: SocketAddr,
    pub token: String,
    pub token_file: String,
    pub pubkey: String,
}
impl Drop for RaProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
pub fn ra_bin(dir: &PathBuf, seed: u8, listen: Option<u16>, admin: Option<u16>) -> RaProc {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let key = wfile(dir, &format!("ra{seed}.key"), hex(&[seed; 32]).as_bytes());
    let token = format!("ra-admin-token-{seed}-0123456789");
    let token_file = wfile(dir, &format!("ra{seed}.tok"), token.as_bytes());
    let (lp, ap) = (listen.unwrap_or_else(free_port), admin.unwrap_or_else(free_port));
    let log = dir.join(format!("ra{seed}.log")).to_string_lossy().to_string();
    let child = Command::new(env!("CARGO_BIN_EXE_aineb-ra"))
        .args(["--key", &key, "--listen", &format!("127.0.0.1:{lp}"), "--admin-listen", &format!("127.0.0.1:{ap}"), "--admin-token-file", &token_file, "--log", &log, "--beat-ms", "50"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let admin: SocketAddr = format!("127.0.0.1:{ap}").parse().unwrap();
    wait_until(5000, || TcpStream::connect(admin).is_ok());
    RaProc { child, listen: format!("127.0.0.1:{lp}").parse().unwrap(), admin, token, token_file, pubkey: hex(sk.verifying_key().as_bytes()) }
}

// ------------------------------------------------------------------ gateways

pub struct Gw {
    pub srv: Server,
    pub addr: SocketAddr,
    pub id: String,
    pub admin: SocketAddr,
}
pub fn route(p: &str, m: &[&str], eff: &str) -> Route {
    Route { prefix: p.into(), methods: m.iter().map(|x| x.to_string()).collect(), effect: eff.into(), response_untrusted: false, response_sensitive: false, plant_canary: false, waf: None }
}
pub fn base_cfg(tag: &str, svc_vk: &str, iss: &str, up: SocketAddr, rev: Option<RevCfg>) -> Config {
    Config {
        gw_id: format!("gw-{tag}"),
        iss: iss.into(),
        aud: "gw".into(),
        tenant: "acme".into(),
        listen: "127.0.0.1:0".into(),
        admin_listen: "127.0.0.1:0".into(),
        upstream: up.to_string(),
        service_keys: vec![ServiceKey { kid: 1, pubkey: svc_vk.into() }],
        allow_no_revocation: rev.is_none(),
        revocation: rev,
        routes: vec![route("/mcp", &["POST"], "read"), route("/files", &["GET"], "read"), route("/page", &["GET"], "read"), route("/notes", &["POST"], "write_reversible"), route("/pay", &["POST"], "money"), route("/repo", &["DELETE", "POST"], "write_irreversible")],
        limits: Lim { per_agent_rps: 0, ..Lim::default() },
        audit_dir: tmpdir(&format!("audit-{tag}")).to_string_lossy().to_string(),
        checkpoint_every: 50,
        ..Default::default()
    }
}
pub fn start_gw(cfg: Config) -> Gw {
    let id = cfg.gw_id.clone();
    let srv = Server::start(cfg, Secrets { audit_sk: [51; 32], mac_key: [52; 32], canary_key: [53; 32], honey_key: [54; 32], admin_token: "adm".into() }).unwrap();
    let t0 = Instant::now();
    while srv.is_fenced() && t0.elapsed() < Duration::from_secs(5) {
        thread::sleep(Duration::from_millis(20));
    }
    Gw { addr: srv.addr, admin: srv.admin_addr, id, srv }
}
pub fn gw_admin(gw: &Gw, method: &str, path: &str) -> Resp {
    raw(gw.admin, &build(method, path, &[("authorization".into(), "Bearer adm".into())], b"", true, "application/json"))
}
