//! Phase 15: identity lifecycle from the identity provider.
//!
//! A Shared Signals Framework (OpenID SSF 1.0) receiver for CAEP and RISC security events, delivered by push
//! (RFC 8935) or poll (RFC 8936). It closes the gap between the IdP, which owns the human's lifecycle, and AINEB,
//! which holds the human-to-agent grants: when the IdP disables an account or revokes a session, AINEB
//!
//!  * stops issuing new credentials for that human (suspension, applied synchronously before the 202), and
//!  * revokes every live credential it already issued to them (AINEB tokens and Biscuit roots) through the
//!    revocation authority, which closes their open connections at every gateway.
//!
//! Only existing revocation kinds are used (credential ids, and the human for `account-purged`), so gateways and
//! authority nodes of earlier phases apply these revocations unchanged.
//!
//! Security rules: SETs are verified with [`crate::jose::verify_set`] against the transmitter's configured keys
//! only; each `jti` is applied once (remembered for `max_age_secs`, across restarts); a state change older than the
//! last one applied for the same human is ignored, so out-of-order delivery cannot re-enable a disabled account;
//! revocations are queued durably and retried until the authority acknowledges them.

use crate::canary::hex;
use crate::httpx::Request;
use crate::idsvc::{KeySource, KeySourceCfg};
use crate::jose::{self, Alg, JwtErr, KeySetKind};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const SET_CONTENT_TYPE: &str = "application/secevent+jwt";
pub const CAEP: &str = "https://schemas.openid.net/secevent/caep/event-type/";
pub const RISC: &str = "https://schemas.openid.net/secevent/risc/event-type/";
pub const SSF_VERIFICATION: &str = "https://schemas.openid.net/secevent/ssf/event-type/verification";

fn d_age() -> u64 {
    86400
}
fn d_poll_ms() -> u64 {
    1000
}
fn d_max_events() -> usize {
    50
}
fn d_true() -> bool {
    true
}
fn d_leeway() -> u64 {
    60
}
fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}
fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TransmitterCfg {
    pub name: String,
    /// `iss` of the SETs (the transmitter's issuer identifier)
    pub issuer: String,
    /// `aud` the transmitter puts in SETs for this receiver
    pub audience: String,
    pub algs: Vec<String>,
    pub keys: KeySourceCfg,
    /// name of the configured human issuer whose users this transmitter reports on (prefix of AINEB human ids)
    pub human_issuer: String,
    /// `iss` inside iss_sub subject identifiers that maps directly to `<human_issuer>:<sub>` (unset = the human
    /// issuer's OIDC issuer)
    #[serde(default)]
    pub subject_iss: Option<String>,
    /// iss_sub subjects carry the same value as the human issuer's `subject_claim` (false: only `subject_map` maps)
    #[serde(default = "d_true")]
    pub iss_sub_direct: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PollCfg {
    /// RFC 8936 polling endpoint of the transmitter (http:// or https://)
    pub url: String,
    pub bearer_file: String,
    #[serde(default = "d_poll_ms")]
    pub interval_ms: u64,
    #[serde(default = "d_max_events")]
    pub max_events: usize,
    #[serde(default)]
    pub ca_file: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SsfCfg {
    pub transmitters: Vec<TransmitterCfg>,
    /// bearer token the transmitter must present on push (RFC 8935 §2); unset = push endpoint disabled
    #[serde(default)]
    pub push_token_file: Option<String>,
    #[serde(default)]
    pub poll: Option<PollCfg>,
    /// revocation authority admin endpoints (host:port), tried in order until one commits
    pub ra_admin: Vec<String>,
    pub ra_token_file: String,
    /// suspensions, the issued-credential ledger, seen SET ids and pending revocations survive restarts here
    pub state_dir: String,
    /// SETs older than this are refused, and each jti is remembered this long
    #[serde(default = "d_age")]
    pub max_age_secs: u64,
    #[serde(default = "d_leeway")]
    pub leeway_secs: u64,
    /// explicit subject mapping: "email:<address>", "opaque:<id>", "iss_sub:<iss>|<sub>" -> AINEB human id
    #[serde(default)]
    pub subject_map: HashMap<String, String>,
}

/// One credential the identity service issued, kept until it expires so it can be revoked early.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Rec {
    pub human: String,
    pub agent: String,
    /// 32 hex chars: the AINEB token jti, or the Biscuit root credential id
    pub cred: String,
    pub exp: u64,
    pub kind: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum Work {
    Cred { cred: String, human: String, queued_ms: u64 },
    Human { human: String, queued_ms: u64 },
}

/// What a SET asks for, per event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    RevokeLive,
    Suspend,
    Unsuspend,
    Purge,
    Verify,
    Ignore,
}

/// RFC 8935 §2.3 error codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetErr {
    pub code: &'static str,
    pub desc: String,
}
fn serr(code: &'static str, desc: impl Into<String>) -> SetErr {
    SetErr { code, desc: desc.into() }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Applied(Vec<(String, Act, Option<String>)>),
    Duplicate,
}

#[derive(Default)]
struct Book {
    suspended: BTreeSet<String>,
    ledger: Vec<Rec>,
    seen: HashMap<String, u64>,
    /// last applied state-change time (SET iat / event_timestamp) per human: older changes are ignored
    state_time: HashMap<String, u64>,
    verification: Option<String>,
}

#[derive(Default)]
pub struct Stats {
    pub sets_received: AtomicU64,
    pub sets_refused: AtomicU64,
    pub duplicates: AtomicU64,
    pub events_applied: AtomicU64,
    pub events_ignored: AtomicU64,
    pub unmapped_subjects: AtomicU64,
    pub refused_suspended: AtomicU64,
    pub revocations_sent: AtomicU64,
    pub revocation_errors: AtomicU64,
    pub polls: AtomicU64,
    pub poll_errors: AtomicU64,
}

struct Tx {
    cfg: TransmitterCfg,
    algs: Vec<Alg>,
    keys: KeySource,
    human_issuer_iss: String,
}

pub struct Ssf {
    cfg: SsfCfg,
    txs: Vec<Tx>,
    push_token: Option<String>,
    ra_token: String,
    book: Mutex<Book>,
    queue: Mutex<VecDeque<Work>>,
    cv: Condvar,
    pub stats: Stats,
    /// (work, milliseconds from queueing to the authority's acknowledgement)
    pub applied: Mutex<Vec<(Work, u64)>>,
    stop: AtomicBool,
}

fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |x, (p, q)| x | (p ^ q)) == 0
}

fn read_secret(path: &str) -> Result<String, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let s = s.trim().to_string();
    if s.len() < 16 {
        return Err(format!("{path}: secret shorter than 16 characters"));
    }
    Ok(s)
}

fn valid_human(h: &str) -> bool {
    !h.is_empty() && h.len() <= 256 && h.bytes().all(|c| (0x21..0x7f).contains(&c))
}

/// The action for one event URI and payload. Unknown events are ignored (accepted, no effect).
pub fn action(uri: &str, ev: &Value) -> Act {
    if uri == SSF_VERIFICATION {
        return Act::Verify;
    }
    if let Some(t) = uri.strip_prefix(CAEP) {
        return match t {
            "session-revoked" => Act::RevokeLive,
            // a credential was changed or removed: anything issued on the strength of it goes
            "credential-change" => match ev.get("change_type").and_then(Value::as_str) {
                Some("create") => Act::Ignore,
                _ => Act::RevokeLive,
            },
            "device-compliance-change" => match ev.get("current_status").and_then(Value::as_str) {
                Some("not-compliant") => Act::RevokeLive,
                _ => Act::Ignore,
            },
            _ => Act::Ignore, // token-claims-change, assurance-level-change, ...: logged only
        };
    }
    if let Some(t) = uri.strip_prefix(RISC) {
        return match t {
            "account-disabled" => Act::Suspend,
            "account-enabled" => Act::Unsuspend,
            "account-purged" => Act::Purge,
            "account-credential-change-required" | "credential-compromise" | "sessions-revoked" => Act::RevokeLive,
            _ => Act::Ignore,
        };
    }
    Act::Ignore
}

impl Ssf {
    /// `human_issuers`: (name, OIDC issuer) of the identity service's configured human issuers.
    pub fn new(cfg: SsfCfg, human_issuers: &[(String, String)]) -> Result<Arc<Ssf>, String> {
        if cfg.transmitters.is_empty() {
            return Err("ssf: no transmitters".into());
        }
        if cfg.ra_admin.is_empty() {
            return Err("ssf: no revocation authority admin endpoints".into());
        }
        let mut txs = Vec::new();
        for t in &cfg.transmitters {
            let algs: Vec<Alg> = t.algs.iter().map(|a| Alg::parse(a).ok_or(format!("ssf {}: algorithm {a} not allowed", t.name))).collect::<Result<_, _>>()?;
            if algs.is_empty() {
                return Err(format!("ssf {}: no algorithms", t.name));
            }
            let hi = human_issuers.iter().find(|(n, _)| *n == t.human_issuer).ok_or(format!("ssf {}: unknown human issuer {}", t.name, t.human_issuer))?;
            txs.push(Tx { keys: KeySource::new(t.keys.clone(), KeySetKind::Oidc)?, algs, human_issuer_iss: hi.1.clone(), cfg: t.clone() });
        }
        let push_token = cfg.push_token_file.as_deref().map(read_secret).transpose()?;
        let ra_token = read_secret(&cfg.ra_token_file)?;
        std::fs::create_dir_all(&cfg.state_dir).map_err(|e| format!("{}: {e}", cfg.state_dir))?;
        let s = Arc::new(Ssf { push_token, ra_token, txs, book: Mutex::new(Book::default()), queue: Mutex::new(VecDeque::new()), cv: Condvar::new(), stats: Stats::default(), applied: Mutex::new(Vec::new()), stop: AtomicBool::new(false), cfg });
        s.load()?;
        let w = s.clone();
        thread::spawn(move || w.worker());
        if s.cfg.poll.is_some() {
            let p = s.clone();
            thread::spawn(move || p.poller());
        }
        Ok(s)
    }

    pub fn stop(&self) {
        self.stop.store(true, SeqCst);
        self.cv.notify_all();
    }

    fn path(&self, f: &str) -> String {
        format!("{}/{f}", self.cfg.state_dir)
    }

    fn load(&self) -> Result<(), String> {
        let now = unix_now();
        let mut b = self.book.lock().unwrap();
        if let Ok(s) = std::fs::read_to_string(self.path("suspended.json")) {
            let v: Value = serde_json::from_str(&s).map_err(|e| format!("suspended.json: {e}"))?;
            b.suspended = v["suspended"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            b.state_time = serde_json::from_value(v["state_time"].clone()).unwrap_or_default();
        }
        for l in std::fs::read_to_string(self.path("ledger.jsonl")).unwrap_or_default().lines() {
            if let Ok(r) = serde_json::from_str::<Rec>(l) {
                if r.exp > now {
                    b.ledger.push(r);
                }
            }
        }
        for l in std::fs::read_to_string(self.path("seen.jsonl")).unwrap_or_default().lines() {
            if let Ok(v) = serde_json::from_str::<Value>(l) {
                if let (Some(j), Some(t)) = (v["jti"].as_str(), v["t"].as_u64()) {
                    if now.saturating_sub(t) <= self.cfg.max_age_secs + self.cfg.leeway_secs {
                        b.seen.insert(j.to_string(), t);
                    }
                }
            }
        }
        // compact both append-only files to what is still live
        let led: String = b.ledger.iter().map(|r| format!("{}\n", serde_json::to_string(r).unwrap())).collect();
        std::fs::write(self.path("ledger.jsonl"), led).map_err(|e| e.to_string())?;
        let seen: String = b.seen.iter().map(|(j, t)| format!("{}\n", json!({"jti": j, "t": t}))).collect();
        std::fs::write(self.path("seen.jsonl"), seen).map_err(|e| e.to_string())?;
        drop(b);
        if let Ok(s) = std::fs::read_to_string(self.path("pending.json")) {
            let w: Vec<Work> = serde_json::from_str(&s).map_err(|e| format!("pending.json: {e}"))?;
            self.queue.lock().unwrap().extend(w);
        }
        Ok(())
    }

    fn append(&self, f: &str, line: &str) {
        if let Ok(mut fh) = std::fs::OpenOptions::new().create(true).append(true).open(self.path(f)) {
            let _ = writeln!(fh, "{line}");
            let _ = fh.sync_data();
        }
    }

    fn write_atomic(&self, f: &str, data: &str) {
        let tmp = self.path(&format!("{f}.tmp"));
        if std::fs::write(&tmp, data).is_ok() {
            if let Ok(fh) = std::fs::File::open(&tmp) {
                let _ = fh.sync_all();
            }
            let _ = std::fs::rename(&tmp, self.path(f));
        }
    }

    fn save_suspended(&self, b: &Book) {
        self.write_atomic("suspended.json", &json!({"suspended": b.suspended, "state_time": b.state_time}).to_string());
    }

    fn save_queue(&self, q: &VecDeque<Work>) {
        self.write_atomic("pending.json", &serde_json::to_string(&q.iter().collect::<Vec<_>>()).unwrap());
    }

    // ------------------------------------------------------------ what the identity service asks

    pub fn is_suspended(&self, human: &str) -> bool {
        self.book.lock().unwrap().suspended.contains(human)
    }

    /// Record a credential just issued. Returns false (the caller must not hand it out) if the human was suspended
    /// in the meantime: the suspension and this check share one lock, so no credential escapes a suspension.
    pub fn record(&self, r: Rec) -> bool {
        let mut b = self.book.lock().unwrap();
        if b.suspended.contains(&r.human) {
            self.stats.refused_suspended.fetch_add(1, SeqCst);
            return false;
        }
        self.append("ledger.jsonl", &serde_json::to_string(&r).unwrap());
        b.ledger.push(r);
        true
    }

    pub fn live_credentials(&self, human: &str, now: u64) -> Vec<Rec> {
        self.book.lock().unwrap().ledger.iter().filter(|r| r.human == human && r.exp > now).cloned().collect()
    }

    /// The push bearer also guards the status view.
    pub fn authorized(&self, req: &Request) -> bool {
        let Some(tok) = &self.push_token else { return false };
        req.single_header("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(|t| ct_eq(t.trim(), tok)).unwrap_or(false)
    }

    pub fn pending(&self) -> usize {
        self.queue.lock().unwrap().len()
    }

    pub fn status(&self) -> Value {
        let b = self.book.lock().unwrap();
        let s = &self.stats;
        json!({
            "suspended": b.suspended, "ledger": b.ledger.len(), "seen": b.seen.len(), "pending_revocations": self.pending(),
            "verification_state": b.verification,
            "sets_received": s.sets_received.load(SeqCst), "sets_refused": s.sets_refused.load(SeqCst), "duplicates": s.duplicates.load(SeqCst),
            "events_applied": s.events_applied.load(SeqCst), "events_ignored": s.events_ignored.load(SeqCst), "unmapped_subjects": s.unmapped_subjects.load(SeqCst),
            "refused_suspended": s.refused_suspended.load(SeqCst), "revocations_sent": s.revocations_sent.load(SeqCst), "revocation_errors": s.revocation_errors.load(SeqCst),
            "polls": s.polls.load(SeqCst), "poll_errors": s.poll_errors.load(SeqCst),
        })
    }

    // ------------------------------------------------------------ SET processing

    fn resolve(&self, t: &Tx, sub: &Value, depth: u8) -> Option<String> {
        let m = |k: String| self.cfg.subject_map.get(&k).cloned();
        let fmt = sub.get("format")?.as_str()?;
        let r = match fmt {
            "iss_sub" => {
                let (iss, s) = (sub.get("iss")?.as_str()?, sub.get("sub")?.as_str()?);
                m(format!("iss_sub:{iss}|{s}")).or_else(|| (t.cfg.iss_sub_direct && iss == t.cfg.subject_iss.as_deref().unwrap_or(&t.human_issuer_iss)).then(|| format!("{}:{s}", t.cfg.human_issuer)))
            }
            "email" => m(format!("email:{}", sub.get("email")?.as_str()?.to_ascii_lowercase())),
            "opaque" => m(format!("opaque:{}", sub.get("id")?.as_str()?)),
            "complex" if depth == 0 => sub.get("user").and_then(|u| self.resolve(t, u, 1)),
            "aliases" if depth == 0 => {
                // every alias that maps must map to the same human
                let ids: BTreeSet<String> = sub.get("identifiers")?.as_array()?.iter().filter_map(|x| self.resolve(t, x, 1)).collect();
                if ids.len() == 1 {
                    ids.into_iter().next()
                } else {
                    None
                }
            }
            _ => None,
        };
        r.filter(|h| valid_human(h))
    }

    /// Verify and apply one SET. Errors carry an RFC 8935 error code.
    pub fn process_set(&self, token: &str, now: u64) -> Result<Outcome, SetErr> {
        self.stats.sets_received.fetch_add(1, SeqCst);
        let r = self.process_inner(token, now);
        if r.is_err() {
            self.stats.sets_refused.fetch_add(1, SeqCst);
        }
        r
    }

    fn process_inner(&self, token: &str, now: u64) -> Result<Outcome, SetErr> {
        let (iss, kid) = jose::peek_unverified(token).map_err(|e| serr("invalid_request", format!("{e}")))?;
        let iss = iss.ok_or(serr("invalid_issuer", "no iss"))?;
        let t = self.txs.iter().find(|t| t.cfg.issuer == iss).ok_or(serr("invalid_issuer", "unknown transmitter"))?;
        let keys = t.keys.keys_for(kid.as_deref(), now).map_err(|_| serr("temporarily_unavailable", "transmitter keys unavailable"))?;
        let v = jose::verify_set(token, &keys, &t.algs, &t.cfg.issuer, &t.cfg.audience, now, self.cfg.max_age_secs, self.cfg.leeway_secs).map_err(|e| match e {
            JwtErr::Issuer => serr("invalid_issuer", "iss"),
            JwtErr::Audience => serr("invalid_audience", "aud"),
            JwtErr::Alg | JwtErr::ForbiddenHeader | JwtErr::NoKid | JwtErr::UnknownKid | JwtErr::AmbiguousKid | JwtErr::KeyMismatch | JwtErr::BadSignature => serr("invalid_key", format!("{e}")),
            other => serr("invalid_request", format!("{other}")),
        })?;
        let jti = v.claims["jti"].as_str().unwrap().to_string();
        let iat = v.claims["iat"].as_u64().unwrap();
        let events = v.claims["events"].as_object().unwrap().clone();
        let top_sub = v.claims.get("sub_id").cloned();

        let mut b = self.book.lock().unwrap();
        if b.seen.contains_key(&jti) {
            self.stats.duplicates.fetch_add(1, SeqCst);
            return Ok(Outcome::Duplicate);
        }
        b.seen.insert(jti.clone(), iat);
        self.append("seen.jsonl", &json!({"jti": jti, "t": iat}).to_string());
        let mut out = Vec::new();
        let mut work = Vec::new();
        let mut suspended_changed = false;
        for (uri, ev) in &events {
            let act = action(uri, ev);
            if act == Act::Verify {
                b.verification = ev.get("state").and_then(Value::as_str).map(String::from).or(Some(String::new()));
                out.push((uri.clone(), act, None));
                continue;
            }
            if act == Act::Ignore {
                self.stats.events_ignored.fetch_add(1, SeqCst);
                out.push((uri.clone(), act, None));
                continue;
            }
            let sub = ev.get("subject").or(top_sub.as_ref());
            let Some(human) = sub.and_then(|s| self.resolve(t, s, 0)) else {
                self.stats.unmapped_subjects.fetch_add(1, SeqCst);
                out.push((uri.clone(), Act::Ignore, None));
                continue;
            };
            // when the change happened: event_timestamp (CAEP) if present, else the SET's iat
            let when = ev.get("event_timestamp").and_then(Value::as_u64).unwrap_or(iat);
            let qms = now_ms();
            let revoke_live = |b: &mut Book, work: &mut Vec<Work>| {
                for r in b.ledger.iter().filter(|r| r.human == human && r.exp > now) {
                    work.push(Work::Cred { cred: r.cred.clone(), human: human.clone(), queued_ms: qms });
                }
            };
            match act {
                Act::RevokeLive => revoke_live(&mut b, &mut work),
                Act::Suspend | Act::Purge | Act::Unsuspend => {
                    let last = b.state_time.get(&human).copied().unwrap_or(0);
                    if when < last {
                        // an older state change arriving late must not undo a newer one
                        self.stats.events_ignored.fetch_add(1, SeqCst);
                        out.push((uri.clone(), Act::Ignore, Some(human.clone())));
                        continue;
                    }
                    b.state_time.insert(human.clone(), when);
                    suspended_changed = true;
                    if act == Act::Unsuspend {
                        b.suspended.remove(&human);
                    } else {
                        b.suspended.insert(human.clone());
                        revoke_live(&mut b, &mut work);
                        if act == Act::Purge {
                            work.push(Work::Human { human: human.clone(), queued_ms: qms });
                        }
                    }
                }
                Act::Verify | Act::Ignore => {}
            }
            self.stats.events_applied.fetch_add(1, SeqCst);
            out.push((uri.clone(), act, Some(human)));
        }
        if suspended_changed {
            self.save_suspended(&b);
        }
        drop(b);
        if !work.is_empty() {
            let mut q = self.queue.lock().unwrap();
            for w in work {
                if !q.contains(&w) {
                    q.push_back(w);
                }
            }
            self.save_queue(&q);
            self.cv.notify_all();
        }
        Ok(Outcome::Applied(out))
    }

    /// RFC 8935 push endpoint: POST, `Content-Type: application/secevent+jwt`, the SET as the body.
    pub fn push(&self, req: &Request, now: u64) -> (u16, Value) {
        let Some(tok) = &self.push_token else { return (404, json!({"err": "invalid_request", "description": "push delivery not enabled"})) };
        let ok = req.single_header("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(|t| ct_eq(t.trim(), tok)).unwrap_or(false);
        if !ok {
            return (401, json!({"err": "authentication_failed", "description": "bearer token"}));
        }
        let ct = req.single_header("content-type").map(|c| c.split(';').next().unwrap_or("").trim().to_ascii_lowercase());
        if ct.as_deref() != Some(SET_CONTENT_TYPE) {
            return (400, json!({"err": "invalid_request", "description": "content-type must be application/secevent+jwt"}));
        }
        let Ok(set) = std::str::from_utf8(&req.body) else { return (400, json!({"err": "invalid_request", "description": "body"})) };
        match self.process_set(set.trim(), now) {
            Ok(_) => (202, Value::Null),
            Err(e) if e.code == "temporarily_unavailable" => (503, json!({"err": e.code, "description": e.desc})),
            Err(e) => (400, json!({"err": e.code, "description": e.desc})),
        }
    }

    // ------------------------------------------------------------ revocation worker

    fn revoke_at_authority(&self, w: &Work) -> Result<(), String> {
        let body = match w {
            Work::Cred { cred, .. } => json!({"kind": "credential", "subject": cred}),
            Work::Human { human, .. } => json!({"kind": "human", "subject": human}),
        }
        .to_string();
        let auth = format!("Bearer {}", self.ra_token);
        let mut last = String::from("no endpoint");
        for ep in &self.cfg.ra_admin {
            let Some(addr) = ep.to_socket_addrs().ok().and_then(|mut a| a.next()) else {
                last = format!("{ep}: resolve");
                continue;
            };
            match crate::tlog::http_call(addr, "POST", "/revoke", &[("authorization", &auth), ("content-type", "application/json")], body.as_bytes(), Duration::from_secs(4)) {
                Ok((200, _)) => return Ok(()),
                Ok((st, b)) => last = format!("{ep}: {st} {}", String::from_utf8_lossy(&b).chars().take(80).collect::<String>()),
                Err(e) => last = format!("{ep}: {e}"),
            }
        }
        Err(last)
    }

    fn worker(&self) {
        let mut backoff = 50u64;
        loop {
            let w = {
                let mut q = self.queue.lock().unwrap();
                while q.is_empty() && !self.stop.load(SeqCst) {
                    q = self.cv.wait_timeout(q, Duration::from_millis(500)).unwrap().0;
                }
                if self.stop.load(SeqCst) {
                    return;
                }
                q.front().cloned().unwrap()
            };
            match self.revoke_at_authority(&w) {
                Ok(()) => {
                    backoff = 50;
                    self.stats.revocations_sent.fetch_add(1, SeqCst);
                    let qms = match &w {
                        Work::Cred { queued_ms, .. } | Work::Human { queued_ms, .. } => *queued_ms,
                    };
                    self.applied.lock().unwrap().push((w.clone(), now_ms().saturating_sub(qms)));
                    let mut q = self.queue.lock().unwrap();
                    if q.front() == Some(&w) {
                        q.pop_front();
                    }
                    self.save_queue(&q);
                }
                Err(_) => {
                    self.stats.revocation_errors.fetch_add(1, SeqCst);
                    let t = Instant::now();
                    while t.elapsed() < Duration::from_millis(backoff) && !self.stop.load(SeqCst) {
                        thread::sleep(Duration::from_millis(10));
                    }
                    backoff = (backoff * 2).min(2000);
                }
            }
        }
    }

    // ------------------------------------------------------------ RFC 8936 poll

    fn poller(&self) {
        let p = self.cfg.poll.clone().unwrap();
        let bearer = match read_secret(&p.bearer_file) {
            Ok(b) => b,
            Err(_) => {
                self.stats.poll_errors.fetch_add(1, SeqCst);
                return;
            }
        };
        let (mut acks, mut errs): (Vec<String>, serde_json::Map<String, Value>) = (Vec::new(), serde_json::Map::new());
        while !self.stop.load(SeqCst) {
            let mut req = json!({"maxEvents": p.max_events, "returnImmediately": true, "ack": acks});
            if !errs.is_empty() {
                req["setErrs"] = Value::Object(errs.clone());
            }
            self.stats.polls.fetch_add(1, SeqCst);
            match http_post(&p.url, &[("authorization", &format!("Bearer {bearer}")), ("content-type", "application/json"), ("accept", "application/json")], req.to_string().as_bytes(), p.ca_file.as_deref()) {
                Ok((200, body)) => {
                    acks.clear();
                    errs.clear();
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let more = v["moreAvailable"].as_bool().unwrap_or(false);
                    if let Some(sets) = v["sets"].as_object() {
                        for (jti, set) in sets {
                            let now = unix_now();
                            match set.as_str().map(|s| self.process_set(s, now)) {
                                Some(Ok(_)) => acks.push(jti.clone()),
                                Some(Err(e)) if e.code == "temporarily_unavailable" => {} // neither ack nor error: it comes back
                                Some(Err(e)) => {
                                    errs.insert(jti.clone(), json!({"err": e.code, "description": e.desc}));
                                }
                                None => {
                                    errs.insert(jti.clone(), json!({"err": "invalid_request", "description": "not a string"}));
                                }
                            }
                        }
                    }
                    if more || !acks.is_empty() || !errs.is_empty() {
                        continue; // acknowledge (and fetch more) right away
                    }
                }
                _ => {
                    self.stats.poll_errors.fetch_add(1, SeqCst);
                }
            }
            let t = Instant::now();
            while t.elapsed() < Duration::from_millis(p.interval_ms) && !self.stop.load(SeqCst) {
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// Minimal HTTP/1.1 POST over http:// or https:// (rustls, system or given CA). Bodies up to 1 MiB.
pub fn http_post(url: &str, headers: &[(&str, &str)], body: &[u8], ca_file: Option<&str>) -> Result<(u16, Vec<u8>), String> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("url scheme".into());
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.trim_matches(|c| c == '[' || c == ']'), p.parse::<u16>().map_err(|_| "port")?),
        None => (hostport, if tls { 443 } else { 80 }),
    };
    let addr: SocketAddr = (host, port).to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or("resolve")?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
    let mut head = format!("POST {path} HTTP/1.1\r\nHost: {hostport}\r\nConnection: close\r\nContent-Length: {}\r\nUser-Agent: aineb-ssf\r\n", body.len());
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let mut buf = Vec::new();
    if tls {
        use rustls::pki_types::ServerName;
        let mut roots = rustls::RootCertStore::empty();
        match ca_file {
            Some(f) => {
                let mut rd = BufReader::new(std::fs::File::open(f).map_err(|e| format!("{f}: {e}"))?);
                for c in rustls_pemfile::certs(&mut rd) {
                    roots.add(c.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
                }
            }
            None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
        let provider = crate::server::tls_provider("hybrid_preferred")?;
        let cfg = rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().map_err(|e| e.to_string())?.with_root_certificates(roots).with_no_client_auth();
        let conn = rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let mut s = rustls::StreamOwned::new(conn, tcp);
        s.write_all(head.as_bytes()).and_then(|_| s.write_all(body)).map_err(|e| e.to_string())?;
        let r = (&mut s).take(1 << 20).read_to_end(&mut buf);
        if r.is_err() && buf.is_empty() {
            return Err(r.unwrap_err().to_string());
        }
    } else {
        let mut s = tcp;
        s.write_all(head.as_bytes()).and_then(|_| s.write_all(body)).map_err(|e| e.to_string())?;
        (&mut s).take(1 << 20).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    }
    let i = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad response")?;
    let head = std::str::from_utf8(&buf[..i]).map_err(|_| "bad head")?;
    let st = head.split(' ').nth(1).and_then(|c| c.parse().ok()).ok_or("bad status")?;
    if head.lines().any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:")) {
        return Err("chunked response refused".into());
    }
    Ok((st, buf[i + 4..].to_vec()))
}

/// Credential id the gateways use for a Biscuit (its root block's revocation id), as 32 hex chars.
pub fn biscuit_cred(token: &str, root_pk: &biscuit_auth::PublicKey) -> Option<String> {
    let b = biscuit_auth::Biscuit::from_base64(token, *root_pk).ok()?;
    let ids = b.revocation_identifiers();
    Some(hex(&crate::delegation::cred_id(ids.first()?)))
}
