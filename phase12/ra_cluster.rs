//! Highly available revocation authority: a small Raft cluster (3 or 5 nodes).
//!
//! * Log index == revocation epoch. The leader signs each entry with the revocation key (all nodes hold it).
//! * A revocation is acknowledged ONLY after a majority has stored it durably, so any minority of nodes can
//!   crash and every acknowledged revocation survives.
//! * Only the leader talks to gateways, and only about COMMITTED entries. A new leader first commits a no-op,
//!   so its commit index is never behind what gateways already applied (otherwise gateways would see a "rollback").
//! * Safety rules (each is tested): votes and terms are persisted before replying; a candidate with a stale log
//!   cannot win; a leader that loses contact with a majority steps down (so it stops vouching for liveness);
//!   node-to-node messages carry an HMAC; followers re-verify every entry's signature and epoch.

use crate::canary::hex;
use crate::revocation::{make_beat_term, make_entry, read_frame, verify_msg, write_frame, Entry, Msg, REV_DOMAIN};
use ed25519_dalek::{SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const K_NOOP: u8 = 3;
type HmacSha256 = Hmac<Sha256>;

#[derive(Serialize, Deserialize, Clone)]
pub struct LogEntry {
    pub term: u64,
    pub entry: Msg, // Msg::Entry, epoch == index
}
#[derive(Serialize, Deserialize, Clone)]
pub enum Rpc {
    Vote { term: u64, candidate: u32, last_index: u64, last_term: u64 },
    Append { term: u64, leader: u32, prev_index: u64, prev_term: u64, entries: Vec<LogEntry>, commit: u64 },
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum Reply {
    Vote { term: u64, granted: bool },
    Append { term: u64, success: bool, match_index: u64 },
}
#[derive(Serialize, Deserialize)]
pub struct Wire {
    pub mac: Vec<u8>,
    pub body: Vec<u8>,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Follower,
    Candidate,
    Leader,
}
#[derive(Debug, PartialEq, Eq)]
pub enum ProposeErr {
    NotLeader(Option<u32>),
    Timeout,
    LostLeadership,
}

pub struct ClusterCfg {
    pub id: u32,
    pub rpc_listen: String,
    pub gw_listen: String,
    pub peers: Vec<(u32, String)>, // the OTHER nodes' rpc addresses
    pub sk: SigningKey,            // revocation signing key (same on every node)
    pub cluster_key: [u8; 32],     // HMAC key for node-to-node messages
    pub dir: Option<String>,
    pub election_ms: (u64, u64),
    pub heartbeat_ms: u64,
}

struct State {
    term: u64,
    voted_for: Option<u32>,
    log: Vec<LogEntry>,
    commit: u64,
    role: Role,
    leader: Option<u32>,
    deadline: Instant,
    next_index: HashMap<u32, u64>,
    match_index: HashMap<u32, u64>,
    noop_index: u64,
    last_quorum: Instant,
}
struct Inner {
    cfg: ClusterCfg,
    vk: VerifyingKey,
    quorum: usize,
    st: Mutex<State>,
    /// one entry per live gateway CONNECTION (serial -> (gateway id, stream))
    gws: Mutex<HashMap<u64, (u32, TcpStream)>>,
    gw_serial: AtomicU64,
    blocked: Mutex<HashSet<u32>>,
    crashed: AtomicBool,
    drop_appends: AtomicBool, // test hook: lose replication messages but let votes through
    beat_seq: AtomicU64,
    pushed: AtomicU64,
    rpc_addr: SocketAddr,
    gw_addr: SocketAddr,
}
#[derive(Clone)]
pub struct RaNode {
    inner: Arc<Inner>,
}

fn mac(key: &[u8; 32], body: &[u8]) -> Vec<u8> {
    let mut m = HmacSha256::new_from_slice(key).unwrap();
    m.update(body);
    m.finalize().into_bytes().to_vec()
}
fn mac_ok(key: &[u8; 32], body: &[u8], tag: &[u8]) -> bool {
    let mut m = HmacSha256::new_from_slice(key).unwrap();
    m.update(body);
    m.verify_slice(tag).is_ok() // constant time
}
fn wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}
fn rand_between(lo: u64, hi: u64, salt: u64) -> Duration {
    let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().subsec_nanos() as u64;
    let mut x = n ^ salt.wrapping_mul(0x9E3779B97F4A7C15);
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    Duration::from_millis(lo + x % (hi - lo + 1))
}
fn entry_valid(vk: &VerifyingKey, m: &Msg, idx: u64) -> bool {
    let Msg::Entry { body, sig } = m else { return false };
    if !verify_msg(vk, REV_DOMAIN, body, sig) {
        return false;
    }
    postcard::from_bytes::<Entry>(body).map(|e| e.epoch == idx).unwrap_or(false)
}

// ------------------------------------------------------------------ persistence
impl Inner {
    fn path(&self, n: &str) -> Option<String> {
        self.cfg.dir.as_ref().map(|d| format!("{d}/{n}"))
    }
    fn persist_meta(&self, st: &State) {
        if let Some(p) = self.path("raft_meta") {
            let tmp = format!("{p}.tmp");
            let mut f = File::create(&tmp).expect("meta");
            writeln!(f, "{} {}", st.term, st.voted_for.map(|v| v as i64).unwrap_or(-1)).unwrap();
            f.sync_data().unwrap();
            std::fs::rename(&tmp, &p).unwrap();
        }
    }
    fn persist_append(&self, entries: &[LogEntry]) {
        if let Some(p) = self.path("raft_log") {
            let mut f = OpenOptions::new().create(true).append(true).open(p).expect("log");
            for e in entries {
                writeln!(f, "{}", hex(&postcard::to_allocvec(e).unwrap())).unwrap();
            }
            f.sync_data().unwrap();
        }
    }
    fn persist_rewrite(&self, st: &State) {
        if let Some(p) = self.path("raft_log") {
            let tmp = format!("{p}.tmp");
            let mut f = File::create(&tmp).expect("log");
            for e in &st.log {
                writeln!(f, "{}", hex(&postcard::to_allocvec(e).unwrap())).unwrap();
            }
            f.sync_data().unwrap();
            std::fs::rename(&tmp, &p).unwrap();
        }
    }
}
fn load_state(cfg: &ClusterCfg, vk: &VerifyingKey) -> io::Result<(u64, Option<u32>, Vec<LogEntry>)> {
    let bad = |w: &str| io::Error::new(io::ErrorKind::InvalidData, format!("raft state: {w}"));
    let Some(dir) = &cfg.dir else { return Ok((0, None, vec![])) };
    std::fs::create_dir_all(dir)?;
    let (mut term, mut voted) = (0u64, None);
    if let Ok(t) = std::fs::read_to_string(format!("{dir}/raft_meta")) {
        let mut it = t.split_whitespace();
        term = it.next().and_then(|x| x.parse().ok()).ok_or_else(|| bad("meta term"))?;
        let v: i64 = it.next().and_then(|x| x.parse().ok()).ok_or_else(|| bad("meta vote"))?;
        voted = if v < 0 { None } else { Some(v as u32) };
    }
    let mut log = Vec::new();
    if let Ok(t) = std::fs::read_to_string(format!("{dir}/raft_log")) {
        for (i, line) in t.lines().enumerate() {
            if line.len() % 2 != 0 {
                return Err(bad("odd hex"));
            }
            let bytes: Vec<u8> = (0..line.len() / 2).map(|k| u8::from_str_radix(&line[2 * k..2 * k + 2], 16).unwrap_or(0)).collect();
            let e: LogEntry = postcard::from_bytes(&bytes).map_err(|_| bad("undecodable entry"))?;
            if !entry_valid(vk, &e.entry, i as u64 + 1) {
                return Err(bad("entry signature or epoch invalid"));
            }
            log.push(e);
        }
    }
    Ok((term, voted, log))
}

// ------------------------------------------------------------------ the node
impl RaNode {
    pub fn start(cfg: ClusterCfg) -> io::Result<RaNode> {
        let vk = cfg.sk.verifying_key();
        let (term, voted, log) = load_state(&cfg, &vk)?;
        let rpc_l = TcpListener::bind(&cfg.rpc_listen)?;
        let gw_l = TcpListener::bind(&cfg.gw_listen)?;
        let (rpc_addr, gw_addr) = (rpc_l.local_addr()?, gw_l.local_addr()?);
        let n = cfg.peers.len() + 1;
        let st = State {
            term, voted_for: voted, log, commit: 0, role: Role::Follower, leader: None,
            deadline: Instant::now() + rand_between(cfg.election_ms.0, cfg.election_ms.1, cfg.id as u64),
            next_index: HashMap::new(), match_index: HashMap::new(), noop_index: 0, last_quorum: Instant::now(),
        };
        let inner = Arc::new(Inner {
            cfg, vk, quorum: n / 2 + 1, st: Mutex::new(st), gws: Mutex::new(HashMap::new()), gw_serial: AtomicU64::new(1), blocked: Mutex::new(HashSet::new()),
            crashed: AtomicBool::new(false), drop_appends: AtomicBool::new(false), beat_seq: AtomicU64::new(0), pushed: AtomicU64::new(0), rpc_addr, gw_addr,
        });
        spawn_accept(inner.clone(), rpc_l, true);
        spawn_accept(inner.clone(), gw_l, false);
        let i2 = inner.clone();
        thread::spawn(move || i2.ticker());
        Ok(RaNode { inner })
    }
    pub fn rpc_addr(&self) -> SocketAddr {
        self.inner.rpc_addr
    }
    pub fn gw_addr(&self) -> SocketAddr {
        self.inner.gw_addr
    }
    pub fn id(&self) -> u32 {
        self.inner.cfg.id
    }
    pub fn role(&self) -> Role {
        self.inner.st.lock().unwrap().role
    }
    pub fn term(&self) -> u64 {
        self.inner.st.lock().unwrap().term
    }
    pub fn commit_index(&self) -> u64 {
        self.inner.st.lock().unwrap().commit
    }
    pub fn leader_id(&self) -> Option<u32> {
        self.inner.st.lock().unwrap().leader
    }
    pub fn log_len(&self) -> u64 {
        self.inner.st.lock().unwrap().log.len() as u64
    }
    /// leader that has committed its no-op: it may acknowledge revocations and talk to gateways
    pub fn is_ready(&self) -> bool {
        let st = self.inner.st.lock().unwrap();
        st.role == Role::Leader && st.noop_index > 0 && st.commit >= st.noop_index
    }
    pub fn is_crashed(&self) -> bool {
        self.inner.crashed.load(SeqCst)
    }
    /// (term, epoch, kind, subject) of every log entry, for tests and diagnostics
    pub fn log_snapshot(&self) -> Vec<(u64, u64, u8, Vec<u8>)> {
        let st = self.inner.st.lock().unwrap();
        st.log
            .iter()
            .map(|le| {
                let Msg::Entry { body, .. } = &le.entry else { unreachable!() };
                let e: Entry = postcard::from_bytes(body).unwrap();
                (le.term, e.epoch, e.kind, e.subject)
            })
            .collect()
    }
    /// Simulate a hard crash: stop answering, drop gateways, release the listening ports.
    pub fn crash(&self) {
        self.inner.crashed.store(true, SeqCst);
        for (_, (_, s)) in self.inner.gws.lock().unwrap().drain() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
    pub fn set_drop_appends(&self, on: bool) {
        self.inner.drop_appends.store(on, SeqCst);
    }
    pub fn block_peer(&self, id: u32) {
        self.inner.blocked.lock().unwrap().insert(id);
    }
    pub fn unblock_all(&self) {
        self.inner.blocked.lock().unwrap().clear();
    }

    /// Append a signed revocation and wait until a majority has stored it. Err = NOT acknowledged
    /// (it may still commit later if leadership changes hands, exactly as in Raft).
    pub fn propose(&self, kind: u8, subject: &[u8], timeout: Duration) -> Result<u64, ProposeErr> {
        let inn = &self.inner;
        let (index, term) = {
            let mut st = inn.st.lock().unwrap();
            if st.role != Role::Leader || st.commit < st.noop_index {
                return Err(ProposeErr::NotLeader(st.leader));
            }
            let index = st.log.len() as u64 + 1;
            let le = LogEntry { term: st.term, entry: make_entry(&inn.cfg.sk, index, kind, subject) };
            inn.persist_append(std::slice::from_ref(&le));
            st.log.push(le);
            (index, st.term)
        };
        let end = Instant::now() + timeout;
        loop {
            thread::sleep(Duration::from_millis(3));
            let st = inn.st.lock().unwrap();
            if st.commit >= index {
                return if st.log.get(index as usize - 1).map(|e| e.term) == Some(term) { Ok(index) } else { Err(ProposeErr::LostLeadership) };
            }
            if st.role != Role::Leader || st.term != term {
                return Err(ProposeErr::LostLeadership);
            }
            if Instant::now() > end {
                return Err(ProposeErr::Timeout);
            }
            if inn.crashed.load(SeqCst) {
                return Err(ProposeErr::LostLeadership);
            }
        }
    }
}

fn spawn_accept(inn: Arc<Inner>, l: TcpListener, rpc: bool) {
    let _ = l.set_nonblocking(true);
    thread::spawn(move || loop {
        if inn.crashed.load(SeqCst) {
            break; // dropping the listener releases the port
        }
        match l.accept() {
            Ok((s, _)) => {
                let _ = s.set_nonblocking(false);
                let inn = inn.clone();
                thread::spawn(move || if rpc { inn.serve_rpc(s) } else { inn.serve_gw(s) });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(2)),
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    });
}

impl Inner {
    fn new_deadline(&self) -> Instant {
        Instant::now() + rand_between(self.cfg.election_ms.0, self.cfg.election_ms.1, self.cfg.id as u64 + wall_ms())
    }
    /// caller holds the state lock
    fn become_follower(&self, st: &mut State, term: u64, leader: Option<u32>) {
        let changed = term > st.term;
        if changed {
            st.term = term;
            st.voted_for = None;
        }
        st.role = Role::Follower;
        if leader.is_some() || changed {
            st.leader = leader;
        }
        if changed {
            self.persist_meta(st);
        }
    }

    // ---------------------------------------------------------------- inbound node-to-node RPC
    fn serve_rpc(&self, mut s: TcpStream) {
        let _ = s.set_read_timeout(Some(Duration::from_millis(400)));
        let _ = s.set_write_timeout(Some(Duration::from_millis(400)));
        let Ok(w) = read_frame::<Wire>(&mut s) else { return };
        if self.crashed.load(SeqCst) || !mac_ok(&self.cfg.cluster_key, &w.body, &w.mac) {
            return; // forged or corrupted: no answer at all
        }
        let Ok(rpc) = postcard::from_bytes::<Rpc>(&w.body) else { return };
        let sender = match &rpc {
            Rpc::Vote { candidate, .. } => *candidate,
            Rpc::Append { leader, .. } => *leader,
        };
        if self.blocked.lock().unwrap().contains(&sender) {
            return; // simulated partition
        }
        let reply = self.handle_rpc(rpc);
        let body = postcard::to_allocvec(&reply).unwrap();
        let _ = write_frame(&mut s, &Wire { mac: mac(&self.cfg.cluster_key, &body), body });
    }

    fn handle_rpc(&self, rpc: Rpc) -> Reply {
        let mut st = self.st.lock().unwrap();
        match rpc {
            Rpc::Vote { term, candidate, last_index, last_term } => {
                if term < st.term {
                    return Reply::Vote { term: st.term, granted: false };
                }
                if term > st.term {
                    self.become_follower(&mut st, term, None);
                }
                let my_last_term = st.log.last().map(|e| e.term).unwrap_or(0);
                let my_last_index = st.log.len() as u64;
                // Raft's election restriction: only a candidate whose log is at least as up to date may win,
                // otherwise a lagging node could erase committed revocations
                let up_to_date = last_term > my_last_term || (last_term == my_last_term && last_index >= my_last_index);
                if (st.voted_for.is_none() || st.voted_for == Some(candidate)) && up_to_date {
                    st.voted_for = Some(candidate);
                    self.persist_meta(&st); // the vote is durable BEFORE we answer
                    st.deadline = self.new_deadline();
                    return Reply::Vote { term: st.term, granted: true };
                }
                Reply::Vote { term: st.term, granted: false }
            }
            Rpc::Append { term, leader, prev_index, prev_term, entries, commit } => {
                if term < st.term {
                    return Reply::Append { term: st.term, success: false, match_index: 0 };
                }
                if term > st.term || st.role != Role::Follower {
                    self.become_follower(&mut st, term, Some(leader));
                }
                st.leader = Some(leader);
                st.deadline = self.new_deadline();
                let len = st.log.len() as u64;
                if prev_index > len {
                    return Reply::Append { term: st.term, success: false, match_index: len };
                }
                if prev_index > 0 && st.log[prev_index as usize - 1].term != prev_term {
                    return Reply::Append { term: st.term, success: false, match_index: prev_index - 1 };
                }
                for (i, e) in entries.iter().enumerate() {
                    if !entry_valid(&self.vk, &e.entry, prev_index + 1 + i as u64) {
                        return Reply::Append { term: st.term, success: false, match_index: prev_index };
                    }
                }
                let n = entries.len() as u64;
                let (mut truncated, mut appended) = (false, Vec::new());
                for (i, e) in entries.into_iter().enumerate() {
                    let idx = prev_index as usize + 1 + i;
                    if idx <= st.log.len() {
                        if st.log[idx - 1].term == e.term {
                            continue;
                        }
                        st.log.truncate(idx - 1);
                        truncated = true;
                    }
                    appended.push(e.clone());
                    st.log.push(e);
                }
                if truncated {
                    self.persist_rewrite(&st);
                } else if !appended.is_empty() {
                    self.persist_append(&appended);
                }
                let last_new = prev_index + n;
                if commit > st.commit {
                    st.commit = commit.min(last_new).max(st.commit);
                }
                Reply::Append { term: st.term, success: true, match_index: last_new }
            }
        }
    }

    // ---------------------------------------------------------------- outbound RPC
    fn call(&self, peer: u32, addr: &str, rpc: &Rpc) -> Option<Reply> {
        if self.crashed.load(SeqCst) || self.blocked.lock().unwrap().contains(&peer) {
            return None;
        }
        if matches!(rpc, Rpc::Append { .. }) && self.drop_appends.load(SeqCst) {
            return None;
        }
        let sa: SocketAddr = addr.parse().ok()?;
        let mut s = TcpStream::connect_timeout(&sa, Duration::from_millis(120)).ok()?;
        s.set_read_timeout(Some(Duration::from_millis(250))).ok()?;
        s.set_write_timeout(Some(Duration::from_millis(250))).ok()?;
        s.set_nodelay(true).ok()?;
        let body = postcard::to_allocvec(rpc).ok()?;
        write_frame(&mut s, &Wire { mac: mac(&self.cfg.cluster_key, &body), body }).ok()?;
        let w: Wire = read_frame(&mut s).ok()?;
        if !mac_ok(&self.cfg.cluster_key, &w.body, &w.mac) {
            return None;
        }
        postcard::from_bytes(&w.body).ok()
    }

    // ---------------------------------------------------------------- the ticker
    fn ticker(self: Arc<Self>) {
        let (mut last_hb, mut last_beat) = (Instant::now() - Duration::from_secs(1), Instant::now() - Duration::from_secs(1));
        loop {
            thread::sleep(Duration::from_millis(8));
            if self.crashed.load(SeqCst) {
                return;
            }
            let (role, overdue) = {
                let st = self.st.lock().unwrap();
                (st.role, Instant::now() >= st.deadline)
            };
            match role {
                Role::Leader => {
                    if last_hb.elapsed() >= Duration::from_millis(self.cfg.heartbeat_ms) {
                        last_hb = Instant::now();
                        let me = self.clone();
                        thread::spawn(move || me.replicate_round());
                    }
                    self.push_committed();
                    if last_beat.elapsed() >= Duration::from_millis(self.cfg.heartbeat_ms) {
                        last_beat = Instant::now();
                        self.send_beat();
                    }
                }
                _ if overdue => self.start_election(),
                _ => {}
            }
        }
    }

    fn start_election(self: &Arc<Self>) {
        let (term, last_index, last_term) = {
            let mut st = self.st.lock().unwrap();
            st.term += 1;
            st.voted_for = Some(self.cfg.id);
            st.role = Role::Candidate;
            st.leader = None;
            st.deadline = self.new_deadline();
            self.persist_meta(&st);
            (st.term, st.log.len() as u64, st.log.last().map(|e| e.term).unwrap_or(0))
        };
        let (tx, rx) = mpsc::channel();
        for (pid, addr) in self.cfg.peers.clone() {
            let (me, tx) = (self.clone(), tx.clone());
            thread::spawn(move || {
                let r = me.call(pid, &addr, &Rpc::Vote { term, candidate: me.cfg.id, last_index, last_term });
                let _ = tx.send(r);
            });
        }
        drop(tx);
        let mut votes = 1usize;
        let end = Instant::now() + Duration::from_millis(300);
        while votes < self.quorum {
            let left = end.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok(Some(Reply::Vote { term: t, granted })) => {
                    if t > term {
                        let mut st = self.st.lock().unwrap();
                        self.become_follower(&mut st, t, None);
                        return;
                    }
                    if granted {
                        votes += 1;
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        if votes >= self.quorum {
            let mut st = self.st.lock().unwrap();
            if st.role == Role::Candidate && st.term == term {
                self.become_leader(&mut st);
            }
        }
    }

    fn become_leader(&self, st: &mut State) {
        st.role = Role::Leader;
        st.leader = Some(self.cfg.id);
        let next = st.log.len() as u64 + 1;
        for (pid, _) in &self.cfg.peers {
            st.next_index.insert(*pid, next);
            st.match_index.insert(*pid, 0);
        }
        // commit a no-op from this term: Raft cannot count older entries as committed until then, and gateways
        // must never see this leader report a commit index below what they already applied
        let index = st.log.len() as u64 + 1;
        let le = LogEntry { term: st.term, entry: make_entry(&self.cfg.sk, index, K_NOOP, b"") };
        self.persist_append(std::slice::from_ref(&le));
        st.log.push(le);
        st.noop_index = index;
        st.last_quorum = Instant::now();
        self.pushed.store(st.commit, SeqCst);
        if self.quorum == 1 {
            st.commit = st.log.len() as u64;
        }
    }

    fn replicate_round(self: Arc<Self>) {
        let (term, plans) = {
            let st = self.st.lock().unwrap();
            if st.role != Role::Leader {
                return;
            }
            let mut v = Vec::new();
            for (pid, addr) in &self.cfg.peers {
                let next = *st.next_index.get(pid).unwrap_or(&1);
                let prev_index = next - 1;
                let prev_term = if prev_index == 0 { 0 } else { st.log[prev_index as usize - 1].term };
                let end = (st.log.len()).min(next as usize - 1 + 64);
                let entries = st.log[next as usize - 1..end].to_vec();
                v.push((*pid, addr.clone(), next, Rpc::Append { term: st.term, leader: self.cfg.id, prev_index, prev_term, entries, commit: st.commit }));
            }
            (st.term, v)
        };
        let (tx, rx) = mpsc::channel();
        let n = plans.len();
        for (pid, addr, next, rpc) in plans {
            let (me, tx) = (self.clone(), tx.clone());
            thread::spawn(move || {
                let r = me.call(pid, &addr, &rpc);
                let _ = tx.send((pid, next, r));
            });
        }
        drop(tx);
        let mut contacts = 1usize; // ourselves
        let end = Instant::now() + Duration::from_millis(400);
        let mut seen = 0;
        while seen < n {
            let left = end.saturating_duration_since(Instant::now());
            let Ok((pid, next, r)) = rx.recv_timeout(left) else { break };
            seen += 1;
            let Some(Reply::Append { term: t, success, match_index }) = r else { continue };
            let mut st = self.st.lock().unwrap();
            if t > st.term {
                self.become_follower(&mut st, t, None);
                return;
            }
            if st.role != Role::Leader || st.term != term {
                return;
            }
            contacts += 1;
            if success {
                let m = st.match_index.entry(pid).or_insert(0);
                *m = (*m).max(match_index);
                let m = *m;
                st.next_index.insert(pid, m + 1);
            } else {
                let back = next.saturating_sub(1).min(match_index + 1).max(1);
                st.next_index.insert(pid, back);
            }
        }
        let mut st = self.st.lock().unwrap();
        if st.role != Role::Leader || st.term != term {
            return;
        }
        if contacts >= self.quorum {
            st.last_quorum = Instant::now();
        }
        // commit: highest index stored on a majority AND written in the current term
        let mut new_commit = st.commit;
        for idx in (st.commit + 1)..=(st.log.len() as u64) {
            let stored = 1 + self.cfg.peers.iter().filter(|(p, _)| *st.match_index.get(p).unwrap_or(&0) >= idx).count();
            if stored >= self.quorum && st.log[idx as usize - 1].term == st.term {
                new_commit = idx;
            }
        }
        st.commit = new_commit;
        // check-quorum: a leader that cannot reach a majority stops being one (and stops vouching for liveness)
        if st.last_quorum.elapsed() > Duration::from_millis(self.cfg.election_ms.1) {
            let t = st.term;
            self.become_follower(&mut st, t, None);
            st.leader = None;
            st.deadline = self.new_deadline();
        }
    }

    // ---------------------------------------------------------------- gateways
    fn serve_gw(&self, mut s: TcpStream) {
        let _ = s.set_nodelay(true);
        let Ok(Msg::Hello { id, last_epoch }) = read_frame::<Msg>(&mut s) else { return };
        let Ok(w) = s.try_clone() else { return };
        let serial = self.gw_serial.fetch_add(1, SeqCst);
        self.gws.lock().unwrap().insert(serial, (id, w));
        self.send_committed_from(serial, last_epoch + 1);
        while let Ok(m) = read_frame::<Msg>(&mut s) {
            if self.crashed.load(SeqCst) {
                break;
            }
            if let Msg::Resync { from } = m {
                self.send_committed_from(serial, from);
            }
        }
        self.gws.lock().unwrap().remove(&serial);
    }
    /// any node may serve COMMITTED entries (they are final); only the leader pushes new ones and beats
    fn send_committed_from(&self, serial: u64, from: u64) {
        let entries: Vec<Msg> = {
            let st = self.st.lock().unwrap();
            if from == 0 || from > st.commit {
                return;
            }
            (from..=st.commit).map(|i| st.log[i as usize - 1].entry.clone()).collect()
        };
        let mut g = self.gws.lock().unwrap();
        if let Some((_, s)) = g.get_mut(&serial) {
            for m in entries {
                if write_frame(s, &m).is_err() {
                    break;
                }
            }
        }
    }
    fn push_committed(&self) {
        let (ready, commit, entries) = {
            let st = self.st.lock().unwrap();
            let ready = st.role == Role::Leader && st.commit >= st.noop_index && st.noop_index > 0;
            if !ready {
                return;
            }
            let from = self.pushed.load(SeqCst) + 1;
            let v: Vec<Msg> = if from <= st.commit { (from..=st.commit).map(|i| st.log[i as usize - 1].entry.clone()).collect() } else { vec![] };
            (ready, st.commit, v)
        };
        if !ready || entries.is_empty() {
            return;
        }
        let mut g = self.gws.lock().unwrap();
        for (_, s) in g.values_mut() {
            for m in &entries {
                if write_frame(s, m).is_err() {
                    break;
                }
            }
        }
        self.pushed.store(commit, SeqCst);
    }
    fn send_beat(&self) {
        let (ready, term, commit) = {
            let st = self.st.lock().unwrap();
            (st.role == Role::Leader && st.commit >= st.noop_index && st.noop_index > 0, st.term, st.commit)
        };
        if !ready {
            return;
        }
        let seq = self.beat_seq.fetch_add(1, SeqCst) + 1;
        let m = make_beat_term(&self.cfg.sk, seq, commit, wall_ms(), term);
        for (_, s) in self.gws.lock().unwrap().values_mut() {
            let _ = write_frame(s, &m);
        }
    }
}

/// Test helper: send one vote request to a node (optionally with the wrong cluster key) and report whether it was granted.
pub fn test_vote(addr: SocketAddr, key: &[u8; 32], term: u64, candidate: u32, last_index: u64, last_term: u64) -> Option<(u64, bool)> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(300)).ok()?;
    s.set_read_timeout(Some(Duration::from_millis(600))).ok()?;
    let body = postcard::to_allocvec(&Rpc::Vote { term, candidate, last_index, last_term }).ok()?;
    write_frame(&mut s, &Wire { mac: mac(key, &body), body }).ok()?;
    let w: Wire = read_frame(&mut s).ok()?;
    match postcard::from_bytes::<Reply>(&w.body).ok()? {
        Reply::Vote { term, granted } => Some((term, granted)),
        _ => None,
    }
}

/// Test helper: a "leader" that holds the cluster key but NOT the revocation signing key tries to push an entry.
/// `epoch` lets the test also send a correctly signed entry with the wrong epoch.
pub fn test_append(addr: SocketAddr, key: &[u8; 32], term: u64, prev_index: u64, prev_term: u64, signer: &SigningKey, epoch: u64, subject: &[u8]) -> Option<(u64, bool)> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(300)).ok()?;
    s.set_read_timeout(Some(Duration::from_millis(600))).ok()?;
    let le = LogEntry { term, entry: make_entry(signer, epoch, 1, subject) };
    let body = postcard::to_allocvec(&Rpc::Append { term, leader: 9, prev_index, prev_term, entries: vec![le], commit: 0 }).ok()?;
    write_frame(&mut s, &Wire { mac: mac(key, &body), body }).ok()?;
    let w: Wire = read_frame(&mut s).ok()?;
    match postcard::from_bytes::<Reply>(&w.body).ok()? {
        Reply::Append { term, success, .. } => Some((term, success)),
        _ => None,
    }
}
