//! Management state behind the gateway's `/v1` admin API (phase 18): the live event stream, reversible blocks and
//! the approvals inbox. The HTTP side is in `server.rs` (`handle_admin`).
//!
//! Security rules this module keeps:
//! - A block only ever ADDS refusals. It is checked after authentication, for every agent in a delegation chain and
//!   for the human, so no credential kind skips it. Blocks are written to disk before they take effect in memory, and
//!   a blocks file that cannot be read stops the gateway from starting (losing blocks silently would re-admit agents).
//! - The inbox never approves anything by itself. An approval stored here is the approver's own Ed25519 signature
//!   over one action in one session at one taint state, verified when it is submitted and again (with its single-use
//!   nonce) when the agent retries. Holding the admin token is not enough to approve.
//! - Every buffer is bounded: events (ring), pending approvals, blocks, concurrent event streams.

use crate::taint::Approval;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Condvar, Mutex, RwLock};
use std::time::Duration;

// ------------------------------------------------------------------ configuration

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct MgmtCfg {
    /// where blocks.json is kept (empty = the audit directory)
    pub state_dir: String,
    /// allow `POST /v1/config/apply`. Turn off where configuration only changes through signed releases (aineb-deploy).
    pub config_apply: bool,
    /// how long a pending approval waits for a decision
    pub approval_ttl_secs: u64,
    /// most approvals kept (pending and decided); when full, the oldest decided ones go first
    pub max_pending: usize,
    /// events kept in memory for `GET /v1/events` and reconnecting streams
    pub event_buffer: usize,
    /// concurrent `GET /v1/events/stream` connections
    pub max_streams: usize,
    /// phase 20: hex Ed25519 public key of the release key (aineb-deploy). Enables POST /v1/releases/signed, which is
    /// accepted even when config_apply is off.
    pub release_pubkey: Option<String>,
    /// configurations kept for rollback
    pub keep_releases: usize,
}
impl Default for MgmtCfg {
    fn default() -> Self {
        MgmtCfg { state_dir: String::new(), config_apply: true, approval_ttl_secs: 900, max_pending: 1000, event_buffer: 4096, max_streams: 8, release_pubkey: None, keep_releases: 30 }
    }
}

pub const MAX_BLOCKS: usize = 10_000;
pub const MAX_BLOCK_TTL_SECS: u64 = 366 * 86_400;

// ------------------------------------------------------------------ events

/// One thing the gateway decided (kind "request") or one administrator action (kind "admin").
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Event {
    pub seq: u64,
    pub ts: u64,
    pub kind: String,
    /// request: allow | deny | approval_required | sink | unauthenticated | blocked | rate_limited | error.
    /// admin: the action, e.g. block.add, approval.approve, config.apply
    pub decision: String,
    pub reason: String,
    #[serde(default)]
    pub status: u16,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub human: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub route: String,
    #[serde(default)]
    pub peer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    /// v2: the agent's project (empty for agents in no project and for admin events)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub project: String,
    /// admin events: which role acted ("admin")
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actor: String,
    /// identity service: the grant that allowed (or would have allowed) a token exchange
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub grant: String,
    /// phase 21, requests: bytes from the agent, bytes back to it, time to answer
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bytes_in: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bytes_out: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ms: Option<u32>,
}
fn is_zero(v: &u64) -> bool {
    *v == 0
}


#[derive(Default, Clone, Debug)]
pub struct Filter {
    pub kind: Option<String>,
    pub agent: Option<String>,
    pub human: Option<String>,
    pub decisions: Vec<String>,
    /// v2: one project's events only
    pub project: Option<String>,
}
impl Filter {
    pub fn from_query(q: &HashMap<String, String>) -> Filter {
        Filter {
            kind: q.get("kind").cloned().filter(|s| !s.is_empty()),
            agent: q.get("agent").cloned().filter(|s| !s.is_empty()),
            human: q.get("human").cloned().filter(|s| !s.is_empty()),
            decisions: q.get("decision").map(|d| d.split(',').filter(|s| !s.is_empty()).map(String::from).collect()).unwrap_or_default(),
            project: q.get("project").cloned().filter(|s| !s.is_empty()),
        }
    }
    pub fn matches(&self, e: &Event) -> bool {
        self.kind.as_ref().is_none_or(|k| *k == e.kind)
            && self.agent.as_ref().is_none_or(|a| *a == e.agent)
            && self.human.as_ref().is_none_or(|h| *h == e.human)
            && (self.decisions.is_empty() || self.decisions.iter().any(|d| *d == e.decision))
            && self.project.as_ref().is_none_or(|p| *p == e.project)
    }
}

pub struct Page {
    pub events: Vec<Event>,
    /// pass back as `since` to continue; covers events that were scanned but filtered out
    pub cursor: u64,
    /// events after `since` were already dropped from the buffer (the client missed some)
    pub gap: bool,
}

pub struct EventBus {
    inner: Mutex<(VecDeque<Event>, u64)>, // events, last seq given out
    cv: Condvar,
    cap: usize,
}
impl EventBus {
    pub fn new(cap: usize) -> EventBus {
        EventBus { inner: Mutex::new((VecDeque::new(), 0)), cv: Condvar::new(), cap: cap.max(16) }
    }
    pub fn publish(&self, mut e: Event) -> u64 {
        let mut g = self.inner.lock().unwrap();
        g.1 += 1;
        e.seq = g.1;
        g.0.push_back(e);
        while g.0.len() > self.cap {
            g.0.pop_front();
        }
        let s = g.1;
        drop(g);
        self.cv.notify_all();
        s
    }
    pub fn last_seq(&self) -> u64 {
        self.inner.lock().unwrap().1
    }
    /// Events with seq > `since`, at most `limit` that match. `since` beyond the newest event is treated as "now".
    pub fn since(&self, since: u64, limit: usize, f: &Filter) -> Page {
        let g = self.inner.lock().unwrap();
        let since = since.min(g.1);
        let oldest = g.0.front().map(|e| e.seq).unwrap_or(g.1 + 1);
        let gap = since + 1 < oldest && since < g.1;
        let mut out = Vec::new();
        let mut cursor = since;
        for e in g.0.iter().filter(|e| e.seq > since) {
            if out.len() >= limit {
                break;
            }
            cursor = e.seq;
            if f.matches(e) {
                out.push(e.clone());
            }
        }
        Page { events: out, cursor, gap }
    }
    /// Wait until an event newer than `since` exists, or `timeout` passes. True if there is one.
    pub fn wait_newer(&self, since: u64, timeout: Duration) -> bool {
        let g = self.inner.lock().unwrap();
        let (g, _) = self.cv.wait_timeout_while(g, timeout, |g| g.1 <= since).unwrap();
        g.1 > since
    }
    /// Wake every waiting stream (used on shutdown).
    pub fn wake_all(&self) {
        self.cv.notify_all();
    }
}

/// Serve `GET .../events/stream` as Server-Sent Events on `w` until the client goes or `stop` is set: events after
/// `cursor` that match `f`, a `gap` event when some were already dropped, a comment every 15 s while idle.
pub fn serve_sse(bus: &EventBus, w: &mut std::net::TcpStream, mut cursor: u64, f: &Filter, stop: &std::sync::atomic::AtomicBool) {
    use std::sync::atomic::Ordering::SeqCst;
    let _ = w.set_write_timeout(Some(Duration::from_secs(10)));
    if w.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-store\r\nconnection: close\r\nx-accel-buffering: no\r\n\r\n: aineb events\n\n").is_err() {
        return;
    }
    while !stop.load(SeqCst) {
        let p = bus.since(cursor, 200, f);
        let mut out = String::new();
        if p.gap {
            out.push_str(&format!("event: gap\ndata: {{\"after\":{cursor}}}\n\n"));
        }
        for e in &p.events {
            out.push_str(&format!("id: {}\nevent: {}\ndata: {}\n\n", e.seq, e.kind, serde_json::to_string(e).unwrap()));
        }
        cursor = p.cursor;
        if !out.is_empty() && (w.write_all(out.as_bytes()).is_err() || w.flush().is_err()) {
            return;
        }
        if cursor < bus.last_seq() {
            continue;
        }
        if !bus.wait_newer(cursor, Duration::from_secs(15)) && w.write_all(b": keepalive\n\n").is_err() {
            return;
        }
    }
}

/// A concurrent-use slot: `take` fails when `max` are in use; dropping the guard frees the slot.
pub struct Slot<'a>(&'a std::sync::atomic::AtomicUsize);
impl<'a> Slot<'a> {
    pub fn take(n: &'a std::sync::atomic::AtomicUsize, max: usize) -> Option<Slot<'a>> {
        use std::sync::atomic::Ordering::SeqCst;
        if n.fetch_add(1, SeqCst) >= max {
            n.fetch_sub(1, SeqCst);
            return None;
        }
        Some(Slot(n))
    }
}
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

// ------------------------------------------------------------------ blocks

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Block {
    /// agent | human | credential
    pub kind: String,
    /// agent id (SPIFFE ID), human id ("issuer:subject") or credential id (32 hex chars, the token's jti)
    pub subject: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub by: String,
    pub created: u64,
    #[serde(default)]
    pub expires: Option<u64>,
}
impl Block {
    fn live(&self, now: u64) -> bool {
        self.expires.is_none_or(|e| now < e)
    }
}

/// v2 adds project-scoped blocks: "project" (subject: the project id: all its agents), "project_agent" and
/// "project_human" (subject: "<project id> <agent or human id>": only inside that project).
pub fn valid_block_kind(k: &str) -> bool {
    matches!(k, "agent" | "human" | "credential" | "project" | "project_agent" | "project_human")
}
pub fn valid_subject(kind: &str, s: &str) -> bool {
    if s.is_empty() || s.len() > 512 || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    match kind {
        "project" => return crate::projects::valid_project_id(s),
        "project_agent" | "project_human" => {
            return s.split_once(' ').is_some_and(|(p, rest)| crate::projects::valid_project_id(p) && !rest.is_empty() && !rest.contains(' '));
        }
        _ => {}
    }
    kind != "credential" || (s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
}

pub struct Blocks {
    map: RwLock<BTreeMap<(String, String), Block>>,
    file: Option<PathBuf>,
    write: Mutex<()>,
}
impl Blocks {
    /// `file`: where blocks are kept. A file that exists but cannot be parsed is an error (fail closed).
    pub fn open(file: Option<PathBuf>) -> Result<Blocks, String> {
        let mut map = BTreeMap::new();
        if let Some(f) = &file {
            match std::fs::read(f) {
                Ok(b) => {
                    let v: Vec<Block> = serde_json::from_slice(&b).map_err(|e| format!("{}: {e} (fix or remove it; refusing to start without its blocks)", f.display()))?;
                    for b in v {
                        if !valid_block_kind(&b.kind) || !valid_subject(&b.kind, &b.subject) {
                            return Err(format!("{}: invalid block {} {}", f.display(), b.kind, b.subject));
                        }
                        map.insert((b.kind.clone(), b.subject.clone()), b);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", f.display())),
            }
        }
        Ok(Blocks { map: RwLock::new(map), file, write: Mutex::new(()) })
    }
    pub fn is_empty(&self) -> bool {
        self.map.read().unwrap().is_empty()
    }
    pub fn check(&self, kind: &str, subject: &str, now: u64) -> Option<Block> {
        let m = self.map.read().unwrap();
        if m.is_empty() {
            return None;
        }
        m.get(&(kind.to_string(), subject.to_string())).filter(|b| b.live(now)).cloned()
    }
    pub fn list(&self, now: u64) -> Vec<Block> {
        self.map.read().unwrap().values().filter(|b| b.live(now)).cloned().collect()
    }
    fn persist(&self, m: &BTreeMap<(String, String), Block>, now: u64) -> Result<(), String> {
        let Some(f) = &self.file else { return Ok(()) };
        let v: Vec<&Block> = m.values().filter(|b| b.live(now)).collect();
        atomic_write(f, &serde_json::to_vec_pretty(&v).unwrap())
    }
    /// Written to disk first; only then does it take effect. Replaces an existing block of the same subject.
    pub fn add(&self, b: Block, now: u64) -> Result<(), String> {
        let _w = self.write.lock().unwrap();
        let mut next = self.map.read().unwrap().clone();
        next.retain(|_, x| x.live(now));
        next.insert((b.kind.clone(), b.subject.clone()), b);
        if next.len() > MAX_BLOCKS {
            return Err(format!("too many blocks (max {MAX_BLOCKS})"));
        }
        self.persist(&next, now)?;
        *self.map.write().unwrap() = next;
        Ok(())
    }
    /// Removed from disk first, then from memory: a failed write leaves the block in force.
    pub fn remove(&self, kind: &str, subject: &str, now: u64) -> Result<Option<Block>, String> {
        let _w = self.write.lock().unwrap();
        let mut next = self.map.read().unwrap().clone();
        let old = next.remove(&(kind.to_string(), subject.to_string()));
        if old.is_none() {
            return Ok(None);
        }
        self.persist(&next, now)?;
        *self.map.write().unwrap() = next;
        Ok(old)
    }
}

/// Write `data` to `path` so that a crash leaves either the old or the new file, never a mix. The new file keeps the
/// old one's permissions (a config file holds the Redis password), or is owner-only (0600) when there was none.
pub fn atomic_write(path: &std::path::Path, data: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let tmp = path.with_extension("tmp");
    let r = (|| -> std::io::Result<()> {
        let mode = std::fs::metadata(path).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o600);
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        if let Some(d) = path.parent() {
            if let Ok(d) = std::fs::File::open(if d.as_os_str().is_empty() { std::path::Path::new(".") } else { d }) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    })();
    r.map_err(|e| format!("{}: {e}", path.display()))
}

// ------------------------------------------------------------------ approvals inbox

#[derive(Serialize, Clone, Debug)]
pub struct Pending {
    pub id: String,
    pub created: u64,
    pub expires: u64,
    /// pending | approved | denied | used | expired | rejected
    pub status: String,
    pub agent: String,
    pub human: String,
    /// v2: the agent's project; only its approvers can approve
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub method: String,
    pub path: String,
    pub route: String,
    pub effect: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Value>,
    /// the start of the request body as the agent sent it (what the approver is approving)
    pub body_preview: String,
    pub body_len: usize,
    pub body_sha256: String,
    /// what an approver signs (see `aineb-tool approve`)
    pub session: String,
    pub action_hash: String,
    pub taint_epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

struct Entry {
    p: Pending,
    sess: [u8; 32],
    ah: [u8; 32],
    ap: Option<Approval>,
}

pub struct Inbox {
    items: Mutex<HashMap<String, Entry>>,
    max: usize,
}

fn random_id() -> String {
    let mut b = [0u8; 12];
    crate::idsvc::fill_random(&mut b);
    crate::canary::hex(&b)
}

impl Inbox {
    pub fn new(max: usize) -> Inbox {
        Inbox { items: Mutex::new(HashMap::new()), max: max.max(1) }
    }
    fn expire(m: &mut HashMap<String, Entry>, now: u64) {
        for e in m.values_mut() {
            if matches!(e.p.status.as_str(), "pending" | "approved") && now >= e.p.expires {
                e.p.status = "expired".into();
                e.ap = None;
            }
        }
    }
    /// Record a request that needs approval. The same action in the same session at the same taint state is one
    /// entry, however often the agent retries. None when the inbox is full of undecided entries.
    pub fn record(&self, mut p: Pending, sess: [u8; 32], ah: [u8; 32], now: u64) -> Option<String> {
        let mut m = self.items.lock().unwrap();
        Self::expire(&mut m, now);
        if let Some(e) = m.values().find(|e| e.sess == sess && e.ah == ah && e.p.taint_epoch == p.taint_epoch && e.p.status == "pending") {
            return Some(e.p.id.clone());
        }
        while m.len() >= self.max {
            // drop the oldest entry that is no longer waiting for anyone
            let victim = m.values().filter(|e| e.p.status != "pending" && e.p.status != "approved").min_by_key(|e| e.p.created).map(|e| e.p.id.clone());
            match victim {
                Some(v) => {
                    m.remove(&v);
                }
                None => return None,
            }
        }
        p.id = random_id();
        p.status = "pending".into();
        let id = p.id.clone();
        m.insert(id.clone(), Entry { p, sess, ah, ap: None });
        Some(id)
    }
    pub fn get(&self, id: &str, now: u64) -> Option<Pending> {
        let mut m = self.items.lock().unwrap();
        Self::expire(&mut m, now);
        m.get(id).map(|e| e.p.clone())
    }
    pub fn list(&self, status: Option<&str>, now: u64) -> Vec<Pending> {
        let mut m = self.items.lock().unwrap();
        Self::expire(&mut m, now);
        let mut v: Vec<Pending> = m.values().filter(|e| status.is_none_or(|s| e.p.status == s)).map(|e| e.p.clone()).collect();
        v.sort_by(|a, b| b.created.cmp(&a.created).then(a.id.cmp(&b.id)));
        v
    }
    pub fn count(&self, status: &str, now: u64) -> usize {
        let mut m = self.items.lock().unwrap();
        Self::expire(&mut m, now);
        m.values().filter(|e| e.p.status == status).count()
    }
    /// (session, action hash, taint epoch) of a pending entry, for verifying a submitted approval against it.
    pub fn binding(&self, id: &str, now: u64) -> Option<([u8; 32], [u8; 32], u64, String)> {
        let mut m = self.items.lock().unwrap();
        Self::expire(&mut m, now);
        m.get(id).map(|e| (e.sess, e.ah, e.p.taint_epoch, e.p.status.clone()))
    }
    /// Store a VERIFIED approval (the caller checked the signature against the configured approvers).
    pub fn approve(&self, id: &str, ap: Approval, approver: &str, exp: u64, now: u64) -> Result<Pending, &'static str> {
        let mut m = self.items.lock().unwrap();
        Self::expire(&mut m, now);
        let e = m.get_mut(id).ok_or("not_found")?;
        if e.p.status != "pending" {
            return Err("not_pending");
        }
        e.p.status = "approved".into();
        e.p.decided_by = Some(approver.to_string());
        e.p.decided_at = Some(now);
        e.p.expires = e.p.expires.min(exp);
        e.ap = Some(ap);
        Ok(e.p.clone())
    }
    pub fn deny(&self, id: &str, by: &str, note: &str, now: u64) -> Result<Pending, &'static str> {
        let mut m = self.items.lock().unwrap();
        Self::expire(&mut m, now);
        let e = m.get_mut(id).ok_or("not_found")?;
        if !matches!(e.p.status.as_str(), "pending" | "approved") {
            return Err("not_pending");
        }
        e.p.status = "denied".into();
        e.p.decided_by = Some(by.to_string());
        e.p.decided_at = Some(now);
        e.p.note = Some(note.chars().take(256).collect());
        e.ap = None;
        Ok(e.p.clone())
    }
    /// An approval stored for exactly this action, session and taint state, not yet used.
    pub fn approved_for(&self, sess: &[u8; 32], ah: &[u8; 32], epoch: u64, now: u64) -> Option<(String, Approval)> {
        let mut m = self.items.lock().unwrap();
        Self::expire(&mut m, now);
        m.values().find(|e| &e.sess == sess && &e.ah == ah && e.p.taint_epoch == epoch && e.p.status == "approved").and_then(|e| e.ap.clone().map(|a| (e.p.id.clone(), a)))
    }
    /// A denial recorded for exactly this action, session and taint state.
    pub fn denied_for(&self, sess: &[u8; 32], ah: &[u8; 32], epoch: u64) -> Option<String> {
        let m = self.items.lock().unwrap();
        m.values().find(|e| &e.sess == sess && &e.ah == ah && e.p.taint_epoch == epoch && e.p.status == "denied").map(|e| e.p.id.clone())
    }
    /// The stored approval was presented: `used` when the engine accepted it, `rejected` when it did not.
    pub fn finish(&self, id: &str, accepted: bool, why: &str) {
        let mut m = self.items.lock().unwrap();
        if let Some(e) = m.get_mut(id) {
            e.p.status = if accepted { "used".into() } else { "rejected".into() };
            if !accepted {
                e.p.note = Some(why.chars().take(256).collect());
            }
            e.ap = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bus_cursor_gap_and_filter() {
        let b = EventBus::new(16);
        for i in 0..40 {
            b.publish(Event { kind: "request".into(), decision: if i % 2 == 0 { "allow".into() } else { "deny".into() }, agent: format!("a{}", i % 3), ..Default::default() });
        }
        let p = b.since(0, 100, &Filter::default());
        assert!(p.gap, "first 24 events were dropped");
        assert_eq!(p.events.len(), 16);
        assert_eq!(p.events[0].seq, 25);
        let f = Filter { decisions: vec!["deny".into()], ..Default::default() };
        let p = b.since(30, 100, &f);
        assert!(!p.gap);
        assert!(p.events.iter().all(|e| e.decision == "deny" && e.seq > 30));
        assert_eq!(p.cursor, 40);
        let p = b.since(1000, 10, &Filter::default());
        assert!(p.events.is_empty() && !p.gap);
        assert!(!b.wait_newer(40, Duration::from_millis(20)));
    }

    #[test]
    fn blocks_persist_expire_and_fail_closed() {
        let d = std::env::temp_dir().join(format!("aineb-mgmt-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("blocks.json");
        let _ = std::fs::remove_file(&f);
        let b = Blocks::open(Some(f.clone())).unwrap();
        b.add(Block { kind: "agent".into(), subject: "spiffe://x/a".into(), reason: "r".into(), by: "admin".into(), created: 100, expires: None }, 100).unwrap();
        b.add(Block { kind: "human".into(), subject: "entra:u1".into(), reason: "".into(), by: "admin".into(), created: 100, expires: Some(200) }, 100).unwrap();
        assert!(b.check("agent", "spiffe://x/a", 150).is_some());
        assert!(b.check("human", "entra:u1", 199).is_some());
        assert!(b.check("human", "entra:u1", 200).is_none(), "expired");
        let b2 = Blocks::open(Some(f.clone())).unwrap();
        assert!(b2.check("agent", "spiffe://x/a", 150).is_some(), "survives a restart");
        assert!(b2.remove("agent", "spiffe://x/a", 150).unwrap().is_some());
        assert!(Blocks::open(Some(f.clone())).unwrap().check("agent", "spiffe://x/a", 150).is_none());
        std::fs::write(&f, b"{not json").unwrap();
        assert!(Blocks::open(Some(f.clone())).is_err(), "a corrupt blocks file must stop the start");
        assert!(!valid_subject("credential", "ABCDEF0123456789abcdef0123456789"));
        assert!(valid_subject("credential", "abcdef0123456789abcdef0123456789"));
        assert!(!valid_subject("agent", "a\nb"));
        let _ = std::fs::remove_dir_all(&d);
    }

    fn pend(epoch: u64) -> Pending {
        Pending {
            id: String::new(), created: 10, expires: 100, status: String::new(), agent: "a".into(), human: "h".into(), method: "POST".into(), path: "/pay".into(), route: "/pay".into(), effect: "money".into(),
            project: None,
            tool: None, arguments: None, body_preview: "{}".into(), body_len: 2, body_sha256: String::new(), session: String::new(), action_hash: String::new(), taint_epoch: epoch, decided_by: None, decided_at: None, note: None,
        }
    }

    #[test]
    fn inbox_dedupe_lifecycle_and_bounds() {
        let ib = Inbox::new(2);
        let (s, a) = ([1u8; 32], [2u8; 32]);
        let id = ib.record(pend(1), s, a, 10).unwrap();
        assert_eq!(ib.record(pend(1), s, a, 11).unwrap(), id, "one entry per action+session+taint state");
        let id2 = ib.record(pend(2), s, a, 12).unwrap();
        assert_ne!(id, id2);
        assert!(ib.record(pend(3), s, a, 13).is_none(), "full of undecided entries");
        let ap = Approval { body: vec![1], sig: vec![2] };
        ib.approve(&id, ap, "priya", 50, 20).unwrap();
        assert!(ib.approved_for(&s, &a, 1, 30).is_some());
        assert!(ib.approved_for(&s, &a, 2, 30).is_none(), "bound to the taint state");
        assert!(ib.approved_for(&s, &a, 1, 50).is_none(), "approval expired");
        ib.finish(&id, true, "");
        assert_eq!(ib.get(&id, 60).unwrap().status, "used"); // id was expired at 50 -> expired; finish overrides
        ib.deny(&id2, "admin", "no", 60).unwrap();
        assert!(ib.denied_for(&s, &a, 2).is_some());
        assert!(ib.record(pend(3), s, a, 61).is_some(), "decided entries make room");
        assert!(ib.approve(&id2, Approval { body: vec![], sig: vec![] }, "x", 99, 62).is_err(), "denied cannot be approved");
    }
}

// ------------------------------------------------------------------ phase 20: releases

/// One configuration that ran on this gateway. The configuration itself is in `<state_dir>/releases/<seq>.json`
/// (owner-only: it holds the Redis password).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ReleaseRec {
    pub seq: u64,
    pub version: String,
    #[serde(default)]
    pub previous: Option<String>,
    pub ts: u64,
    /// who: "config file", "admin", "signed", "auto-rollback"
    pub actor: String,
    /// startup | apply | rollback | signed | auto_rollback
    pub source: String,
    #[serde(default)]
    pub note: String,
    /// for signed releases: the bundle's version
    #[serde(default)]
    pub signed_version: Option<u64>,
    #[serde(default)]
    pub changes: Value,
}

#[derive(Serialize, Deserialize, Default)]
struct ReleaseIndex {
    releases: Vec<ReleaseRec>,
    /// the highest signed bundle version ever applied (anti-rollback)
    max_signed: u64,
}

pub struct Releases {
    dir: PathBuf,
    idx: Mutex<ReleaseIndex>,
    keep: usize,
}
impl Releases {
    /// An index that cannot be read stops the start: anti-rollback state must not be lost silently.
    pub fn open(dir: PathBuf, keep: usize) -> Result<Releases, String> {
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let f = dir.join("index.json");
        let idx = match std::fs::read(&f) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e} (refusing to start without the release history)", f.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => ReleaseIndex::default(),
            Err(e) => return Err(format!("{}: {e}", f.display())),
        };
        Ok(Releases { dir, idx: Mutex::new(idx), keep: keep.max(2) })
    }
    pub fn list(&self) -> Vec<ReleaseRec> {
        let mut v = self.idx.lock().unwrap().releases.clone();
        v.reverse();
        v
    }
    pub fn last(&self) -> Option<ReleaseRec> {
        self.idx.lock().unwrap().releases.last().cloned()
    }
    pub fn max_signed(&self) -> u64 {
        self.idx.lock().unwrap().max_signed
    }
    /// Record a configuration that is now live: its file first, then the index.
    pub fn record(&self, config: &Value, mut rec: ReleaseRec) -> Result<ReleaseRec, String> {
        let mut idx = self.idx.lock().unwrap();
        rec.seq = idx.releases.last().map(|r| r.seq + 1).unwrap_or(1);
        atomic_write(&self.dir.join(format!("{}.json", rec.seq)), &serde_json::to_vec_pretty(config).unwrap())?;
        if let Some(v) = rec.signed_version {
            idx.max_signed = idx.max_signed.max(v);
        }
        idx.releases.push(rec.clone());
        while idx.releases.len() > self.keep {
            let old = idx.releases.remove(0);
            let _ = std::fs::remove_file(self.dir.join(format!("{}.json", old.seq)));
        }
        atomic_write(&self.dir.join("index.json"), &serde_json::to_vec_pretty(&*idx).unwrap())?;
        Ok(rec)
    }
    pub fn get(&self, seq: u64) -> Option<(ReleaseRec, Value)> {
        let rec = self.idx.lock().unwrap().releases.iter().find(|r| r.seq == seq).cloned()?;
        let cfg = serde_json::from_slice(&std::fs::read(self.dir.join(format!("{seq}.json"))).ok()?).ok()?;
        Some((rec, cfg))
    }
    pub fn incoming_dir(&self) -> PathBuf {
        let mut b = [0u8; 8];
        crate::idsvc::fill_random(&mut b);
        self.dir.join(format!("incoming-{}", crate::canary::hex(&b)))
    }
}

/// After an apply with a watch window: roll back by itself when the new configuration breaks traffic.
#[derive(Clone, Debug)]
pub struct Guard {
    pub until: u64,
    /// the version that is being watched (only rolled back while it is still live)
    pub version: String,
    /// the release to go back to
    pub back_to: u64,
    pub requests: u64,
    pub failures: u64,
}
