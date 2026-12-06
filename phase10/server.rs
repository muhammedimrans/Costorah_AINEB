//! AINEB gateway: the single endpoint a confined agent may talk to.
//! Request path:  strict HTTP parse -> token + proof-of-possession -> revocation -> connection binding
//!                -> per-agent rate limit -> route (default deny) -> taint/approval/canary engine
//!                -> upstream (or honeypot) -> response labels -> audit (persisted + signed checkpoints).

use crate::audit::Log;
use crate::canary::hex;
use crate::engine::{action_hash, Action, Engine};
use crate::httpx::{read_request, write_response, Limits, ParseErr, Request};
use crate::revocation::Gw as RevGw;
use crate::taint::{Approval, Decision, Effect};
use crate::{extract_token, Gateway, MemStore, Presented};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ------------------------------------------------------------------ configuration

#[derive(Deserialize, Clone, Debug)]
pub struct ServiceKey {
    pub kid: u8,
    pub pubkey: String, // hex, 32 bytes
}
#[derive(Deserialize, Clone, Debug)]
pub struct ApproverCfg {
    pub name: String,
    pub pubkey: String,
}
#[derive(Deserialize, Clone, Debug)]
pub struct RevCfg {
    pub ra_addr: String,
    pub ra_pubkey: String,
    pub stale_ms: u64,
}
#[derive(Deserialize, Clone, Debug)]
pub struct Route {
    pub prefix: String,
    #[serde(default)]
    pub methods: Vec<String>,
    pub effect: String, // read | write_reversible | write_irreversible | money
    #[serde(default)]
    pub response_untrusted: bool,
    #[serde(default)]
    pub response_sensitive: bool,
    #[serde(default)]
    pub plant_canary: bool,
}
#[derive(Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Lim {
    pub max_body: usize,
    pub max_header_bytes: usize,
    pub max_conns: usize,
    pub max_requests_per_conn: usize,
    pub header_timeout_ms: u64,
    pub idle_timeout_ms: u64,
    pub upstream_connect_ms: u64,
    pub upstream_read_ms: u64,
    pub max_upstream_response: usize,
    pub per_agent_rps: u32, // 0 = unlimited
}
impl Default for Lim {
    fn default() -> Self {
        Lim {
            max_body: 1 << 20,
            max_header_bytes: 16384,
            max_conns: 512,
            max_requests_per_conn: 100,
            header_timeout_ms: 10_000,
            idle_timeout_ms: 15_000,
            upstream_connect_ms: 1_000,
            upstream_read_ms: 5_000,
            max_upstream_response: 4 << 20,
            per_agent_rps: 50,
        }
    }
}
fn d50() -> usize {
    50
}
#[derive(Deserialize, Clone, Debug)]
pub struct Config {
    pub gw_id: String,
    pub iss: String,
    pub aud: String,
    pub tenant: String,
    pub listen: String,
    pub admin_listen: String,
    pub upstream: String,
    pub service_keys: Vec<ServiceKey>,
    #[serde(default)]
    pub approvers: Vec<ApproverCfg>,
    #[serde(default)]
    pub revocation: Option<RevCfg>,
    #[serde(default)]
    pub allow_no_revocation: bool,
    pub routes: Vec<Route>,
    #[serde(default)]
    pub limits: Lim,
    pub audit_dir: String,
    #[serde(default = "d50")]
    pub checkpoint_every: usize,
    #[serde(default)]
    pub verbose_errors: bool,
    #[serde(default)]
    pub secrets_dir: String, // used by the binary only
}

pub struct Secrets {
    pub audit_sk: [u8; 32],
    pub mac_key: [u8; 32],
    pub canary_key: [u8; 32],
    pub honey_key: [u8; 32],
    pub admin_token: String,
}

fn unhex32(s: &str) -> Result<[u8; 32], String> {
    let s = s.trim();
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("expected 64 hex chars".into());
    }
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    Ok(o)
}
impl Secrets {
    pub fn from_dir(dir: &str) -> Result<Secrets, String> {
        let rd = |n: &str| std::fs::read_to_string(format!("{dir}/{n}")).map_err(|e| format!("{dir}/{n}: {e}"));
        Ok(Secrets {
            audit_sk: unhex32(&rd("audit_sk.hex")?)?,
            mac_key: unhex32(&rd("mac_key.hex")?)?,
            canary_key: unhex32(&rd("canary_key.hex")?)?,
            honey_key: unhex32(&rd("honey_key.hex")?)?,
            admin_token: rd("admin_token.txt")?.trim().to_string(),
        })
    }
}

// ------------------------------------------------------------------ state

#[derive(Default)]
struct Metrics {
    requests: AtomicU64,
    auth_fail: AtomicU64,
    allowed: AtomicU64,
    stepup: AtomicU64,
    sink: AtomicU64,
    deny: AtomicU64,
    upstream_err: AtomicU64,
    bad_request: AtomicU64,
    rate_limited: AtomicU64,
    fenced: AtomicU64,
    conns_rejected: AtomicU64,
    no_route: AtomicU64,
    unauth_audit_dropped: AtomicU64,
}

struct AuditOut {
    audit: File,
    cps: File,
    persisted: usize,
    last_cp: usize,
}

struct Bound {
    agent: String,
    human: String,
    rid: Option<u64>,
}

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    close: bool,
}
fn jr(status: u16, v: Value) -> Resp {
    Resp { status, headers: vec![("content-type".into(), "application/json".into())], body: v.to_string().into_bytes(), close: false }
}

struct Up {
    status: u16,
    ctype: Option<String>,
    labels: String,
    body: Vec<u8>,
}

struct St {
    cfg: Config,
    lim: Limits,
    gw: Gateway,
    rev: Option<RevGw>,
    engine: Engine,
    upstream: SocketAddr,
    audit_vk: VerifyingKey,
    admin_token: String,
    out: Mutex<AuditOut>,
    rate: Mutex<HashMap<String, (u64, u32)>>,
    unauth: Mutex<(u64, u32)>,
    nconns: AtomicUsize,
    stop: AtomicBool,
    m: Metrics,
}

pub struct Server {
    pub addr: SocketAddr,
    pub admin_addr: SocketAddr,
    st: Arc<St>,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut d = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().min(b.len()) {
        d |= a[i] ^ b[i];
    }
    d == 0
}
fn parse_effect(s: &str) -> Option<Effect> {
    Some(match s {
        "read" => Effect::Read,
        "write_reversible" => Effect::WriteReversible,
        "write_irreversible" => Effect::WriteIrreversible,
        "money" => Effect::Money,
        _ => return None,
    })
}
fn route_matches(prefix: &str, path: &str) -> bool {
    path == prefix || (path.starts_with(prefix) && (prefix.ends_with('/') || path.as_bytes()[prefix.len()] == b'/'))
}
fn safe_hdr(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| (0x21..=0x7e).contains(&c))
}
fn b64_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    B64.decode(s).ok()?.try_into().ok()
}
fn parse_approval(v: &str) -> Option<Approval> {
    let (b, s) = v.split_once('.')?;
    Some(Approval { body: B64.decode(b).ok()?, sig: B64.decode(s).ok()? })
}
pub fn fnv32(s: &str) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

impl Server {
    pub fn start(cfg: Config, sec: Secrets) -> Result<Server, String> {
        if cfg.revocation.is_none() && !cfg.allow_no_revocation {
            return Err("revocation is not configured; set allow_no_revocation=true to run without it (NOT recommended)".into());
        }
        for r in &cfg.routes {
            parse_effect(&r.effect).ok_or(format!("route {}: unknown effect {}", r.prefix, r.effect))?;
        }
        let mut keys = vec![];
        for k in &cfg.service_keys {
            let vk = VerifyingKey::from_bytes(&unhex32(&k.pubkey)?).map_err(|e| format!("service key {}: {e}", k.kid))?;
            keys.push((k.kid, vk));
        }
        let mut approvers = HashMap::new();
        for a in &cfg.approvers {
            approvers.insert(a.name.clone(), VerifyingKey::from_bytes(&unhex32(&a.pubkey)?).map_err(|e| format!("approver {}: {e}", a.name))?);
        }
        let mut gw = Gateway::new(&cfg.gw_id, &cfg.iss, &cfg.aud, &cfg.tenant, keys, Arc::new(MemStore::default()));
        let rev = match &cfg.revocation {
            Some(rc) => {
                let ra: SocketAddr = rc.ra_addr.parse().map_err(|e| format!("ra_addr: {e}"))?;
                let vk = VerifyingKey::from_bytes(&unhex32(&rc.ra_pubkey)?).map_err(|e| format!("ra_pubkey: {e}"))?;
                Some(RevGw::start_with(fnv32(&cfg.gw_id), ra, vk, Duration::from_millis(rc.stale_ms), false, true))
            }
            None => None,
        };
        if let Some(r) = &rev {
            let rc = r.clone();
            gw.oracle = Some(Arc::new(move |c| rc.check_identity(&c.agent, &c.human, &c.jti)));
        }
        let audit_sk = SigningKey::from_bytes(&sec.audit_sk);
        let audit_vk = audit_sk.verifying_key();
        let engine = Engine::new(approvers, sec.canary_key, Log::new(audit_sk, sec.mac_key), sec.honey_key, Box::new(|_| Vec::new()));
        std::fs::create_dir_all(&cfg.audit_dir).map_err(|e| format!("audit_dir: {e}"))?;
        let open = |n: &str| OpenOptions::new().create(true).append(true).open(format!("{}/{}", cfg.audit_dir, n)).map_err(|e| format!("{n}: {e}"));
        let out = AuditOut { audit: open("audit.jsonl")?, cps: open("checkpoints.jsonl")?, persisted: 0, last_cp: 0 };
        let upstream: SocketAddr = cfg.upstream.parse().map_err(|e| format!("upstream: {e}"))?;
        let l = TcpListener::bind(&cfg.listen).map_err(|e| format!("listen: {e}"))?;
        let al = TcpListener::bind(&cfg.admin_listen).map_err(|e| format!("admin_listen: {e}"))?;
        let (addr, admin_addr) = (l.local_addr().unwrap(), al.local_addr().unwrap());
        let lim = Limits { max_request_line: 8192, max_header_bytes: cfg.limits.max_header_bytes, max_headers: 64, max_body: cfg.limits.max_body };
        let st = Arc::new(St {
            lim,
            gw,
            rev,
            engine,
            upstream,
            audit_vk,
            admin_token: sec.admin_token,
            out: Mutex::new(out),
            rate: Mutex::new(HashMap::new()),
            unauth: Mutex::new((0, 0)),
            nconns: AtomicUsize::new(0),
            stop: AtomicBool::new(false),
            m: Metrics::default(),
            cfg,
        });
        for (listener, admin) in [(l, false), (al, true)] {
            let st = st.clone();
            thread::spawn(move || accept_loop(st, listener, admin));
        }
        Ok(Server { addr, admin_addr, st })
    }
    pub fn audit_vk(&self) -> VerifyingKey {
        self.st.audit_vk
    }
    pub fn open_connections(&self) -> usize {
        self.st.nconns.load(SeqCst)
    }
    pub fn registered_connections(&self) -> usize {
        self.st.rev.as_ref().map(|r| r.conn_count()).unwrap_or(0)
    }
    pub fn is_fenced(&self) -> bool {
        self.st.rev.as_ref().map(|r| r.is_fenced()).unwrap_or(false)
    }
    pub fn stop(&self) {
        self.st.stop.store(true, SeqCst);
        if let Some(r) = &self.st.rev {
            r.stop();
        }
        self.st.persist_audit(true);
    }
}

fn accept_loop(st: Arc<St>, l: TcpListener, admin: bool) {
    let _ = l.set_nonblocking(true);
    loop {
        if st.stop.load(SeqCst) {
            break;
        }
        match l.accept() {
            Ok((s, peer)) => {
                let _ = s.set_nonblocking(false);
                let st = st.clone();
                if admin {
                    thread::spawn(move || st.handle_admin(s));
                } else if st.nconns.load(SeqCst) >= st.cfg.limits.max_conns {
                    st.m.conns_rejected.fetch_add(1, SeqCst);
                    let mut s = s;
                    let _ = write_response(&mut s, 503, &[], b"{\"error\":\"too_many_connections\"}", false);
                } else {
                    st.nconns.fetch_add(1, SeqCst);
                    thread::spawn(move || {
                        st.serve_conn(s, peer);
                        st.nconns.fetch_sub(1, SeqCst);
                    });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(2)),
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}

impl St {
    // ---------------------------------------------------------------- connection loop
    fn serve_conn(&self, stream: TcpStream, peer: SocketAddr) {
        let _ = stream.set_nodelay(true);
        let Ok(rd) = stream.try_clone() else { return };
        let mut reader = BufReader::new(rd);
        let mut writer = stream;
        let mut bound: Option<Bound> = None;
        let mut n = 0usize;
        let simple = |w: &mut TcpStream, status: u16, e: &str| {
            let _ = write_response(w, status, &[("content-type".into(), "application/json".into())], format!("{{\"error\":\"{e}\"}}").as_bytes(), false);
        };
        loop {
            if n >= self.cfg.limits.max_requests_per_conn || self.stop.load(SeqCst) {
                break;
            }
            let t = if n == 0 { self.cfg.limits.header_timeout_ms } else { self.cfg.limits.idle_timeout_ms };
            let _ = writer.set_read_timeout(Some(Duration::from_millis(t)));
            let req = match read_request(&mut reader, &self.lim) {
                Ok(r) => r,
                Err(ParseErr::Eof) | Err(ParseErr::Io) => break,
                Err(ParseErr::Timeout) => {
                    if n == 0 {
                        simple(&mut writer, 408, "request_timeout");
                    }
                    break;
                }
                Err(ParseErr::Bad(why)) => {
                    self.m.bad_request.fetch_add(1, SeqCst);
                    self.audit_unauth(&peer, why.as_bytes(), &format!("deny:bad_request:{why}"));
                    simple(&mut writer, 400, "bad_request");
                    break;
                }
                Err(ParseErr::HeaderTooLarge) => {
                    self.m.bad_request.fetch_add(1, SeqCst);
                    simple(&mut writer, 431, "headers_too_large");
                    break;
                }
                Err(ParseErr::BodyTooLarge) => {
                    self.m.bad_request.fetch_add(1, SeqCst);
                    simple(&mut writer, 413, "body_too_large");
                    break;
                }
            };
            n += 1;
            let keep = req.header("connection").map(|v| !v.eq_ignore_ascii_case("close")).unwrap_or(true);
            let resp = self.handle(&req, &peer, &mut bound, &writer);
            let ka = keep && !resp.close;
            if write_response(&mut writer, resp.status, &resp.headers, &resp.body, ka).is_err() || !ka {
                break;
            }
        }
        if let (Some(b), Some(r)) = (&bound, &self.rev) {
            if let Some(id) = b.rid {
                r.unregister_conn(id);
            }
        }
        let _ = writer.shutdown(Shutdown::Both);
    }

    // ---------------------------------------------------------------- audit helpers
    fn audit_unauth(&self, peer: &SocketAddr, detail: &[u8], decision: &str) {
        let now = unix_now();
        {
            let mut u = self.unauth.lock().unwrap();
            if u.0 != now {
                *u = (now, 0);
            }
            if u.1 >= 200 {
                self.m.unauth_audit_dropped.fetch_add(1, SeqCst);
                return;
            }
            u.1 += 1;
        }
        self.engine.audit.lock().unwrap().append(now, &format!("unauth:{}", peer.ip()), "auth", decision, detail);
        self.persist_audit(false);
    }

    fn persist_audit(&self, force_checkpoint: bool) {
        let mut out = self.out.lock().unwrap();
        let log = self.engine.audit.lock().unwrap();
        let recs = log.records();
        let mut wrote = false;
        while out.persisted < recs.len() {
            let line = serde_json::to_string(&recs[out.persisted]).unwrap();
            let _ = writeln!(out.audit, "{line}");
            out.persisted += 1;
            wrote = true;
        }
        let due = recs.len() - out.last_cp >= self.cfg.checkpoint_every || (force_checkpoint && recs.len() > out.last_cp);
        if due {
            let cp = log.checkpoint();
            let _ = writeln!(out.cps, "{}", serde_json::to_string(&cp).unwrap());
            out.last_cp = recs.len();
            let _ = out.audit.sync_data();
            let _ = out.cps.sync_data();
        } else if wrote {
            let _ = out.audit.flush();
        }
    }

    fn auth_fail(&self, peer: &SocketAddr, req: &Request, code: &str) -> Resp {
        self.m.auth_fail.fetch_add(1, SeqCst);
        self.audit_unauth(peer, req.target.as_bytes(), &format!("deny:{code}"));
        let v = if self.cfg.verbose_errors { json!({"error":"unauthorized","code":code}) } else { json!({"error":"unauthorized"}) };
        jr(401, v)
    }

    fn rate_ok(&self, agent: &str, now: u64) -> bool {
        let lim = self.cfg.limits.per_agent_rps;
        if lim == 0 {
            return true;
        }
        let mut r = self.rate.lock().unwrap();
        let e = r.entry(agent.to_string()).or_insert((now, 0));
        if e.0 != now {
            *e = (now, 0);
        }
        if e.1 >= lim {
            return false;
        }
        e.1 += 1;
        true
    }

    // ---------------------------------------------------------------- the request pipeline
    fn handle(&self, req: &Request, peer: &SocketAddr, bound: &mut Option<Bound>, stream: &TcpStream) -> Resp {
        let r = self.handle_inner(req, peer, bound, stream);
        self.persist_audit(false);
        r
    }

    fn handle_inner(&self, req: &Request, peer: &SocketAddr, bound: &mut Option<Bound>, stream: &TcpStream) -> Resp {
        self.m.requests.fetch_add(1, SeqCst);
        let now = unix_now();

        // 0. fail closed while cut off from the revocation authority
        if let Some(r) = &self.rev {
            if r.is_fenced() {
                self.m.fenced.fetch_add(1, SeqCst);
                let mut resp = jr(503, json!({"error":"fenced"}));
                resp.close = true;
                return resp;
            }
        }

        // 1. credentials: exactly one of each header
        let hdrs: Vec<(&str, &str)> = req.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let token = match extract_token(&hdrs) {
            Ok(t) => t,
            Err(d) => return self.auth_fail(peer, req, &format!("{d:?}")),
        };
        let (Some(pop), Some(nonce), Some(ts)) = (req.single_header("x-aineb-pop"), req.single_header("x-aineb-nonce"), req.single_header("x-aineb-ts")) else {
            return self.auth_fail(peer, req, "MissingPopHeaders");
        };
        let (Some(pop_sig), Some(nonce), Ok(ts)) = (b64_fixed::<64>(pop), b64_fixed::<16>(nonce), ts.parse::<u64>()) else {
            return self.auth_fail(peer, req, "MalformedPopHeaders");
        };

        // 2. token + PoP + replay + revocation
        let claims = match self.gw.verify(now, &Presented { token, pop_sig, nonce, ts, method: &req.method, path: &req.target, body: &req.body }) {
            Ok(c) => c,
            Err(d) => return self.auth_fail(peer, req, &format!("{d:?}")),
        };
        if !safe_hdr(&claims.agent) || !safe_hdr(&claims.human) {
            return self.auth_fail(peer, req, "UnsafeIdentity");
        }
        let sess = claims.cnf;

        // 3. a connection belongs to ONE agent+human for its whole life, and is registered so a revocation can kill it
        match bound {
            None => {
                let rid = match &self.rev {
                    Some(r) => match r.register_conn(&claims.agent, &claims.human, claims.jti, stream) {
                        Ok(id) => Some(id),
                        Err(_) => return jr(500, json!({"error":"internal"})),
                    },
                    None => None,
                };
                if let (Some(r), Some(id)) = (&self.rev, rid) {
                    // re-check after registering: closes the race with a revocation applied in between
                    if let Some(d) = r.check_identity(&claims.agent, &claims.human, &claims.jti) {
                        r.unregister_conn(id);
                        return self.auth_fail(peer, req, &format!("{d:?}"));
                    }
                }
                *bound = Some(Bound { agent: claims.agent.clone(), human: claims.human.clone(), rid });
            }
            Some(b) => {
                if b.agent != claims.agent || b.human != claims.human {
                    let mut r = self.auth_fail(peer, req, "ConnectionIdentityMismatch");
                    r.close = true;
                    return r;
                }
                if let (Some(r), Some(id)) = (&self.rev, b.rid) {
                    r.set_conn_jti(id, claims.jti);
                }
            }
        }

        // 4. per-agent rate limit
        if !self.rate_ok(&claims.agent, now) {
            self.m.rate_limited.fetch_add(1, SeqCst);
            return jr(429, json!({"error":"rate_limited"}));
        }

        // 5. route (default deny)
        let Some(route) = self.cfg.routes.iter().find(|r| route_matches(&r.prefix, req.path()) && (r.methods.is_empty() || r.methods.iter().any(|m| *m == req.method))) else {
            self.m.no_route.fetch_add(1, SeqCst);
            self.engine.audit.lock().unwrap().append(now, &hex(&sess[..4]), "route", "deny:no_route", req.target.as_bytes());
            return jr(404, json!({"error":"no_route"}));
        };
        let effect = parse_effect(&route.effect).unwrap();

        // 6. approval header (optional)
        let approval = match req.single_header("x-aineb-approval") {
            Some(v) => match parse_approval(v) {
                Some(a) => Some(a),
                None => return jr(400, json!({"error":"bad_approval"})),
            },
            None => {
                if req.header("x-aineb-approval").is_some() {
                    return jr(400, json!({"error":"bad_approval"}));
                }
                None
            }
        };

        // 7. policy engine: canary scan, taint rules, step-up approval, honeypot sink
        let action = Action { method: req.method.clone(), path: req.target.clone(), body: req.body.clone(), effect };
        let out = self.engine.authorize(sess, &action, approval.as_ref(), now);
        match out.decision {
            Decision::Allow if out.forwarded => {}
            Decision::Sink => {
                self.m.sink.fetch_add(1, SeqCst);
                return Resp { status: 200, headers: vec![("content-type".into(), "application/json".into())], body: out.response, close: false };
            }
            Decision::StepUp => {
                self.m.stepup.fetch_add(1, SeqCst);
                let snap = self.engine.session_snapshot(&sess);
                return jr(403, json!({"error":"approval_required","reason":out.reason,"action_hash":hex(&action_hash(&action)),"session":hex(&sess),"taint_epoch":snap.taint_epoch}));
            }
            _ => {
                self.m.deny.fetch_add(1, SeqCst);
                return jr(403, json!({"error":"denied"}));
            }
        }

        // 8. forward to the real upstream
        self.m.allowed.fetch_add(1, SeqCst);
        let up = match self.forward(req, &claims.agent, &claims.human, &sess) {
            Ok(u) => u,
            Err(why) => {
                self.m.upstream_err.fetch_add(1, SeqCst);
                self.engine.audit.lock().unwrap().append(now, &hex(&sess[..4]), "upstream", &format!("error:{why}"), req.target.as_bytes());
                return jr(502, json!({"error":"upstream_error"}));
            }
        };

        // 9. label the response (taint) and optionally plant a canary in it
        let labels = up.labels.to_ascii_lowercase();
        let untrusted = route.response_untrusted || labels.contains("untrusted");
        let sensitive = route.response_sensitive || labels.contains("sensitive");
        if untrusted || sensitive {
            self.engine.on_tool_response(sess, untrusted, sensitive, now);
        }
        let mut body = up.body;
        if route.plant_canary && (200..300).contains(&up.status) {
            if let Ok(Value::Object(mut m)) = serde_json::from_slice::<Value>(&body) {
                m.insert("_ref".into(), Value::String(self.engine.canary.mint(&sess, &route.prefix)));
                body = Value::Object(m).to_string().into_bytes();
            }
        }
        let ctype = up.ctype.unwrap_or_else(|| "application/octet-stream".into());
        Resp { status: up.status, headers: vec![("content-type".into(), ctype)], body, close: false }
    }

    // ---------------------------------------------------------------- upstream
    fn forward(&self, req: &Request, agent: &str, human: &str, sess: &[u8; 32]) -> Result<Up, &'static str> {
        let lim = &self.cfg.limits;
        let mut s = TcpStream::connect_timeout(&self.upstream, Duration::from_millis(lim.upstream_connect_ms)).map_err(|_| "connect")?;
        let _ = s.set_read_timeout(Some(Duration::from_millis(lim.upstream_read_ms)));
        let _ = s.set_write_timeout(Some(Duration::from_millis(lim.upstream_read_ms)));
        // HTTP/1.0 + Connection: close => the upstream cannot answer with chunked encoding
        let mut head = format!("{} {} HTTP/1.0\r\nHost: {}\r\nX-Aineb-Agent: {}\r\nX-Aineb-Human: {}\r\nX-Aineb-Session: {}\r\n", req.method, req.target, self.upstream, agent, human, hex(&sess[..8]));
        for name in ["content-type", "accept"] {
            if let Some(v) = req.single_header(name) {
                head.push_str(&format!("{name}: {v}\r\n"));
            }
        }
        if !req.body.is_empty() || ["POST", "PUT", "PATCH"].contains(&req.method.as_str()) {
            head.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
        }
        head.push_str("\r\n");
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(&req.body);
        s.write_all(&bytes).map_err(|_| "write")?;
        let limit = lim.max_upstream_response as u64 + 16384;
        let mut buf = Vec::new();
        s.take(limit).read_to_end(&mut buf).map_err(|_| "read")?;
        if buf.len() as u64 >= limit {
            return Err("too_large");
        }
        let idx = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad_response")?;
        let head = std::str::from_utf8(&buf[..idx]).map_err(|_| "bad_response")?;
        let mut lines = head.split("\r\n");
        let status: u16 = lines.next().and_then(|l| l.split(' ').nth(1)).and_then(|c| c.parse().ok()).ok_or("bad_status")?;
        let (mut ctype, mut labels, mut clen) = (None, String::new(), None);
        for l in lines {
            let Some((k, v)) = l.split_once(':') else { continue };
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            match k.as_str() {
                "content-type" => ctype = Some(v.to_string()),
                "x-aineb-labels" => labels = v.to_string(),
                "content-length" => clen = v.parse::<usize>().ok(),
                "transfer-encoding" => return Err("chunked_not_supported"),
                _ => {}
            }
        }
        let mut body = buf[idx + 4..].to_vec();
        if let Some(n) = clen {
            if body.len() < n {
                return Err("truncated");
            }
            body.truncate(n);
        }
        Ok(Up { status, ctype, labels, body })
    }

    // ---------------------------------------------------------------- admin (separate port, bearer token)
    fn handle_admin(&self, stream: TcpStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let Ok(rd) = stream.try_clone() else { return };
        let mut reader = BufReader::new(rd);
        let mut w = stream;
        let Ok(req) = read_request(&mut reader, &self.lim) else {
            let _ = write_response(&mut w, 400, &[], b"{\"error\":\"bad_request\"}", false);
            return;
        };
        let ok = req.single_header("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(|t| ct_eq(t, &self.admin_token)).unwrap_or(false);
        let resp = if !ok {
            jr(401, json!({"error":"unauthorized"}))
        } else {
            match (req.method.as_str(), req.path()) {
                ("GET", "/healthz") => {
                    let fenced = self.rev.as_ref().map(|r| r.is_fenced()).unwrap_or(false);
                    jr(if fenced { 503 } else { 200 }, json!({"status": if fenced {"fenced"} else {"ok"}}))
                }
                ("GET", "/metrics") => {
                    let m = &self.m;
                    jr(200, json!({"requests":m.requests.load(SeqCst),"auth_fail":m.auth_fail.load(SeqCst),"allowed":m.allowed.load(SeqCst),
                        "stepup":m.stepup.load(SeqCst),"sink":m.sink.load(SeqCst),"deny":m.deny.load(SeqCst),"upstream_err":m.upstream_err.load(SeqCst),
                        "bad_request":m.bad_request.load(SeqCst),"rate_limited":m.rate_limited.load(SeqCst),"fenced":m.fenced.load(SeqCst),
                        "conns_rejected":m.conns_rejected.load(SeqCst),"no_route":m.no_route.load(SeqCst),
                        "unauth_audit_dropped":m.unauth_audit_dropped.load(SeqCst),"open_connections":self.nconns.load(SeqCst)}))
                }
                ("GET", "/audit/pubkey") => jr(200, json!({"pubkey": hex(self.audit_vk.as_bytes())})),
                ("GET", "/audit/checkpoint") => jr(200, serde_json::to_value(self.engine.audit.lock().unwrap().checkpoint()).unwrap()),
                ("GET", "/audit/export") => {
                    self.persist_audit(true);
                    let recs: Vec<Value> = self.engine.audit.lock().unwrap().records().iter().map(|r| serde_json::to_value(r).unwrap()).collect();
                    let cps: Vec<Value> = std::fs::read_to_string(format!("{}/checkpoints.jsonl", self.cfg.audit_dir))
                        .unwrap_or_default()
                        .lines()
                        .filter_map(|l| serde_json::from_str(l).ok())
                        .collect();
                    jr(200, json!({"records": recs, "checkpoints": cps}))
                }
                _ => jr(404, json!({"error":"not_found"})),
            }
        };
        let _ = write_response(&mut w, resp.status, &resp.headers, &resp.body, false);
        let _ = w.shutdown(Shutdown::Both);
    }
}
