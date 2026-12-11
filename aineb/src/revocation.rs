//! Revocation control plane.
//!  * Revocation Authority (RA) signs an append-only log; every entry has a contiguous epoch.
//!  * Gateways keep a push channel to the RA, apply any validly signed entry IMMEDIATELY
//!    (revocations are monotone: applying more is never unsafe), and shut down every
//!    established connection that matches (credential jti, agent, or human).
//!  * Signed heartbeats prove liveness. If heartbeats stop for `stale`, the gateway FENCES:
//!    it kills all connections and denies new ones until it is caught up. This bounds the
//!    worst-case time a revoked principal can keep access during a partition.

use crate::Revocations;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static START: OnceLock<Instant> = OnceLock::new();
/// Monotonic nanoseconds since first call (same clock for every thread in the process).
pub fn now_ns() -> u64 {
    START.get_or_init(Instant::now).elapsed().as_nanos() as u64
}
fn wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

pub const REV_DOMAIN: &[u8] = b"aineb-revocation-v1\0";
pub const BEAT_DOMAIN: &[u8] = b"aineb-beat-v1\0";
pub const K_CRED: u8 = 0;
pub const K_AGENT: u8 = 1;
pub const K_HUMAN: u8 = 2;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Entry {
    pub epoch: u64,
    pub kind: u8,
    pub subject: Vec<u8>,
    pub issued_ns: u64,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Beat {
    pub seq: u64,
    pub latest_epoch: u64,
    pub wall_ms: u64,
    /// leader term (0 for the single-node authority). Gateways ignore beats from a lower term than they have seen.
    pub term: u64,
}
#[derive(Serialize, Deserialize, Clone)]
pub enum Msg {
    Entry { body: Vec<u8>, sig: Vec<u8> },
    Beat { body: Vec<u8>, sig: Vec<u8> },
    Hello { id: u32, last_epoch: u64 },
    Resync { from: u64 },
}
#[derive(Serialize, Deserialize)]
pub struct ConnHello {
    pub agent: String,
    pub human: String,
    pub jti: [u8; 16],
}

/// Detect a dead authority node within seconds (phase 22 on GCP). A node whose MACHINE crashed sends no FIN or RST,
/// so a blocking read on its channel never returned: the gateway never reconnected to it, and when that node later
/// became leader no heartbeat reached the gateway, which stayed fenced. Keepalive probes after 2 s idle, every 1 s,
/// 3 misses = dead (about 5 s); TCP_USER_TIMEOUT bounds unacknowledged writes the same way.
pub fn keepalive(s: &TcpStream) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = s.as_raw_fd();
        let set = |level: libc::c_int, opt: libc::c_int, v: libc::c_int| unsafe {
            libc::setsockopt(fd, level, opt, &v as *const libc::c_int as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t)
        };
        set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
        set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 2);
        set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 1);
        set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3);
        set(libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, 5000);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = s;
}

pub fn write_frame<T: Serialize>(s: &mut TcpStream, m: &T) -> io::Result<()> {
    let b = postcard::to_allocvec(m).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    let mut f = (b.len() as u32).to_be_bytes().to_vec();
    f.extend_from_slice(&b);
    s.write_all(&f)
}
pub fn read_frame<T: for<'a> Deserialize<'a>>(s: &mut TcpStream) -> io::Result<T> {
    let mut l = [0u8; 4];
    s.read_exact(&mut l)?;
    let n = u32::from_be_bytes(l) as usize;
    if n > 65536 {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let mut b = vec![0u8; n];
    s.read_exact(&mut b)?;
    postcard::from_bytes(&b).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

pub fn sign_msg(sk: &SigningKey, dom: &[u8], body: &[u8]) -> Vec<u8> {
    sk.sign(&[dom, body].concat()).to_bytes().to_vec()
}
pub fn verify_msg(vk: &VerifyingKey, dom: &[u8], body: &[u8], sig: &[u8]) -> bool {
    let Ok(arr) = <[u8; 64]>::try_from(sig) else { return false };
    vk.verify_strict(&[dom, body].concat(), &Signature::from_bytes(&arr)).is_ok()
}

/// Build a signed entry (used by the RA, and by tests that inject entries directly).
pub fn make_entry(sk: &SigningKey, epoch: u64, kind: u8, subject: &[u8]) -> Msg {
    let body = postcard::to_allocvec(&Entry { epoch, kind, subject: subject.to_vec(), issued_ns: now_ns() }).unwrap();
    let sig = sign_msg(sk, REV_DOMAIN, &body);
    Msg::Entry { body, sig }
}
pub fn make_beat(sk: &SigningKey, seq: u64, latest_epoch: u64, wall_ms: u64) -> Msg {
    make_beat_term(sk, seq, latest_epoch, wall_ms, 0)
}
pub fn make_beat_term(sk: &SigningKey, seq: u64, latest_epoch: u64, wall_ms: u64, term: u64) -> Msg {
    let body = postcard::to_allocvec(&Beat { seq, latest_epoch, wall_ms, term }).unwrap();
    let sig = sign_msg(sk, BEAT_DOMAIN, &body);
    Msg::Beat { body, sig }
}

// ------------------------------------------------------------------ Revocation Authority

pub struct Ra {
    sk: SigningKey,
    log: Mutex<Vec<Msg>>, // index = epoch-1
    log_file: Mutex<Option<File>>,
    /// one entry per live gateway CONNECTION (serial -> (gateway id, stream)): two gateways that share an id both keep working
    gws: Mutex<HashMap<u64, (u32, TcpStream)>>,
    serial: AtomicU64,
    pub partitioned: Mutex<HashSet<u32>>,
    beat_seq: AtomicU64,
    pub addr: SocketAddr,
    stop: AtomicBool,
}

impl Ra {
    pub fn start(sk: SigningKey, beat_every: Duration) -> Arc<Ra> {
        Self::start_on("127.0.0.1:0", sk, beat_every, None).unwrap()
    }

    /// `log_path`: durable append-only log. On start the whole log is re-verified (signature, contiguous epochs)
    /// and re-loaded, so a restart continues the epoch sequence instead of resetting it.
    pub fn start_on(listen: &str, sk: SigningKey, beat_every: Duration, log_path: Option<&str>) -> io::Result<Arc<Ra>> {
        let l = TcpListener::bind(listen)?;
        let addr = l.local_addr()?;
        let mut log: Vec<Msg> = Vec::new();
        let mut file = None;
        if let Some(p) = log_path {
            if let Ok(text) = std::fs::read_to_string(p) {
                for (i, line) in text.lines().enumerate() {
                    let bytes: Vec<u8> = (0..line.len() / 2).map(|k| u8::from_str_radix(&line[2 * k..2 * k + 2], 16).unwrap_or(0)).collect();
                    let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidData, format!("revocation log line {}: {why}", i + 1));
                    let m: Msg = postcard::from_bytes(&bytes).map_err(|_| bad("undecodable"))?;
                    let Msg::Entry { body, sig } = &m else { return Err(bad("not an entry")) };
                    if !verify_msg(&sk.verifying_key(), REV_DOMAIN, body, sig) {
                        return Err(bad("bad signature"));
                    }
                    let e: Entry = postcard::from_bytes(body).map_err(|_| bad("bad entry"))?;
                    if e.epoch != i as u64 + 1 {
                        return Err(bad("epoch sequence broken"));
                    }
                    log.push(m);
                }
            }
            file = Some(OpenOptions::new().create(true).append(true).open(p)?);
        }
        let ra = Arc::new(Ra {
            sk,
            log: Mutex::new(log),
            log_file: Mutex::new(file),
            gws: Mutex::new(HashMap::new()),
            serial: AtomicU64::new(1),
            partitioned: Mutex::new(HashSet::new()),
            beat_seq: AtomicU64::new(0),
            addr,
            stop: AtomicBool::new(false),
        });
        {
            let ra = ra.clone();
            thread::spawn(move || {
                for s in l.incoming() {
                    let Ok(s) = s else { continue };
                    let ra = ra.clone();
                    thread::spawn(move || ra.serve_gw(s));
                }
            });
        }
        {
            let ra = ra.clone();
            thread::spawn(move || {
                while !ra.stop.load(SeqCst) {
                    thread::sleep(beat_every);
                    ra.broadcast_beat();
                }
            });
        }
        Ok(ra)
    }
    pub fn epoch(&self) -> u64 {
        self.log.lock().unwrap().len() as u64
    }
    pub fn vk(&self) -> VerifyingKey {
        self.sk.verifying_key()
    }
    pub fn gw_count(&self) -> usize {
        self.gws.lock().unwrap().len()
    }
    pub fn stop(&self) {
        self.stop.store(true, SeqCst);
    }

    fn serve_gw(self: Arc<Self>, mut s: TcpStream) {
        let _ = s.set_nodelay(true);
        keepalive(&s);
        let Ok(Msg::Hello { id, last_epoch }) = read_frame::<Msg>(&mut s) else { return };
        let serial = self.serial.fetch_add(1, SeqCst);
        self.gws.lock().unwrap().insert(serial, (id, s.try_clone().unwrap()));
        self.send_from(id, last_epoch + 1);
        loop {
            match read_frame::<Msg>(&mut s) {
                Ok(Msg::Resync { from }) => self.send_from(id, from),
                Ok(_) => {}
                Err(_) => break,
            }
        }
        self.gws.lock().unwrap().remove(&serial);
    }
    fn send_to(&self, id: u32, m: &Msg) {
        if self.partitioned.lock().unwrap().contains(&id) {
            return;
        }
        for (gid, s) in self.gws.lock().unwrap().values_mut() {
            if *gid == id {
                let _ = write_frame(s, m);
            }
        }
    }
    fn send_from(&self, id: u32, from: u64) {
        let ents: Vec<Msg> = {
            let l = self.log.lock().unwrap();
            l.iter().skip(from.saturating_sub(1) as usize).cloned().collect()
        };
        for m in ents {
            self.send_to(id, &m);
        }
    }
    fn ids(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.gws.lock().unwrap().values().map(|(i, _)| *i).collect();
        v.sort();
        v.dedup();
        v
    }
    fn broadcast_beat(&self) {
        let latest = self.log.lock().unwrap().len() as u64;
        let seq = self.beat_seq.fetch_add(1, SeqCst) + 1;
        let m = make_beat(&self.sk, seq, latest, wall_ms());
        for id in self.ids() {
            self.send_to(id, &m);
        }
    }
    /// Append a signed revocation, make it durable, THEN push it to every connected, non-partitioned gateway.
    pub fn try_revoke(&self, kind: u8, subject: &[u8]) -> io::Result<u64> {
        let m;
        let epoch;
        {
            let mut log = self.log.lock().unwrap();
            epoch = log.len() as u64 + 1;
            m = make_entry(&self.sk, epoch, kind, subject);
            if let Some(f) = self.log_file.lock().unwrap().as_mut() {
                let line = crate::canary::hex(&postcard::to_allocvec(&m).unwrap());
                writeln!(f, "{line}")?;
                f.sync_data()?;
            }
            log.push(m.clone());
        }
        for id in self.ids() {
            self.send_to(id, &m);
        }
        Ok(epoch)
    }
    pub fn revoke(&self, kind: u8, subject: &[u8]) -> u64 {
        self.try_revoke(kind, subject).expect("revocation log write failed")
    }
}

// ------------------------------------------------------------------ Gateway

struct Conn {
    agent: String,
    human: String,
    jti: [u8; 16],
    stream: TcpStream,
}

pub struct GwState {
    ra_vk: VerifyingKey,
    rev: RwLock<Revocations>,
    last_epoch: AtomicU64,
    pending: Mutex<BTreeSet<u64>>,
    last_beat_seq: AtomicU64,
    last_beat_ns: AtomicU64,
    fenced: AtomicBool,
    fenced_at_ns: AtomicU64,
    conns: Mutex<HashMap<u64, Conn>>,
    next_id: AtomicU64,
    applied: Mutex<Vec<(u64, u64, u64)>>, // (epoch, applied_ns, kill_done_ns)
    stale_ns: u64,
    ra_tx: Mutex<HashMap<usize, TcpStream>>,
    max_term: AtomicU64,
    rejected: AtomicU64,
    duplicates: AtomicU64,
    stale_beats: AtomicU64,
    stopped: AtomicBool,
}

#[derive(Clone)]
pub struct Gw {
    pub id: u32,
    pub addr: SocketAddr,
    st: Arc<GwState>,
}

impl Gw {
    /// Test/lab constructor: has its own client listener, starts un-fenced.
    pub fn start(id: u32, ra_addr: SocketAddr, ra_vk: VerifyingKey, stale: Duration) -> Gw {
        Self::start_with(id, ra_addr, ra_vk, stale, true, false)
    }

    /// `listen=false`: no built-in client listener (the real gateway serves clients itself).
    /// `start_fenced=true`: deny everything until the first valid heartbeat has arrived and we are caught up.
    pub fn start_with(id: u32, ra_addr: SocketAddr, ra_vk: VerifyingKey, stale: Duration, listen: bool, start_fenced: bool) -> Gw {
        Self::start_multi(id, vec![ra_addr], ra_vk, stale, listen, start_fenced)
    }

    /// Connect to several authority nodes (a cluster). Entries are idempotent, beats are accepted only from the
    /// highest leader term seen, so any node can be the one talking to us.
    pub fn start_multi(id: u32, ra_addrs: Vec<SocketAddr>, ra_vk: VerifyingKey, stale: Duration, listen: bool, start_fenced: bool) -> Gw {
        let (addr, listener) = if listen {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            (l.local_addr().unwrap(), Some(l))
        } else {
            ("127.0.0.1:0".parse().unwrap(), None)
        };
        let st = Arc::new(GwState {
            ra_vk,
            rev: RwLock::new(Revocations::default()),
            last_epoch: AtomicU64::new(0),
            pending: Mutex::new(BTreeSet::new()),
            last_beat_seq: AtomicU64::new(0),
            last_beat_ns: AtomicU64::new(now_ns()),
            fenced: AtomicBool::new(start_fenced),
            fenced_at_ns: AtomicU64::new(if start_fenced { now_ns() } else { 0 }),
            conns: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            applied: Mutex::new(Vec::new()),
            stale_ns: stale.as_nanos() as u64,
            ra_tx: Mutex::new(HashMap::new()),
            max_term: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            duplicates: AtomicU64::new(0),
            stale_beats: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
        });
        let gw = Gw { id, addr, st };
        if let Some(l) = listener {
            let gw = gw.clone();
            thread::spawn(move || {
                for s in l.incoming() {
                    let Ok(s) = s else { continue };
                    let gw = gw.clone();
                    thread::spawn(move || gw.handle_client(s));
                }
            });
        }
        // one push channel per authority node, each with reconnect + catch-up (Hello carries our last contiguous epoch)
        for (idx, ra_addr) in ra_addrs.iter().cloned().enumerate() {
            let gw = gw.clone();
            thread::spawn(move || loop {
                if gw.st.stopped.load(SeqCst) {
                    break;
                }
                if let Ok(mut s) = TcpStream::connect_timeout(&ra_addr, Duration::from_millis(500)) {
                    let _ = s.set_nodelay(true);
                    keepalive(&s);
                    let le = gw.st.last_epoch.load(SeqCst);
                    if write_frame(&mut s, &Msg::Hello { id, last_epoch: le }).is_ok() {
                        if let Ok(c) = s.try_clone() {
                            gw.st.ra_tx.lock().unwrap().insert(idx, c);
                        }
                        while let Ok(m) = read_frame::<Msg>(&mut s) {
                            gw.handle_msg(m);
                            if gw.st.stopped.load(SeqCst) {
                                break;
                            }
                        }
                        gw.st.ra_tx.lock().unwrap().remove(&idx);
                    }
                }
                thread::sleep(Duration::from_millis(200));
            });
        }
        // staleness watchdog
        {
            let gw = gw.clone();
            thread::spawn(move || loop {
                thread::sleep(Duration::from_millis(10));
                if gw.st.stopped.load(SeqCst) {
                    break;
                }
                let age = now_ns().saturating_sub(gw.st.last_beat_ns.load(SeqCst));
                if age > gw.st.stale_ns && !gw.st.fenced.load(SeqCst) {
                    gw.fence();
                }
            });
        }
        gw
    }

    // ---- API for the real gateway (it owns the client sockets)
    pub fn register_conn(&self, agent: &str, human: &str, jti: [u8; 16], stream: &TcpStream) -> io::Result<u64> {
        let id = self.st.next_id.fetch_add(1, SeqCst);
        self.st.conns.lock().unwrap().insert(id, Conn { agent: agent.into(), human: human.into(), jti, stream: stream.try_clone()? });
        Ok(id)
    }
    pub fn set_conn_jti(&self, id: u64, jti: [u8; 16]) {
        if let Some(c) = self.st.conns.lock().unwrap().get_mut(&id) {
            c.jti = jti;
        }
    }
    pub fn unregister_conn(&self, id: u64) {
        self.st.conns.lock().unwrap().remove(&id);
    }
    pub fn check_identity(&self, agent: &str, human: &str, jti: &[u8; 16]) -> Option<crate::Deny> {
        let r = self.st.rev.read().unwrap();
        if r.credentials.contains(jti) {
            Some(crate::Deny::RevokedCredential)
        } else if r.agents.contains(agent) {
            Some(crate::Deny::RevokedAgent)
        } else if r.humans.contains(human) {
            Some(crate::Deny::RevokedHuman)
        } else {
            None
        }
    }

    /// Stop the watchdog and close every connection (test cleanup).
    pub fn stop(&self) {
        self.st.stopped.store(true, SeqCst);
        let mut c = self.st.conns.lock().unwrap();
        for (_, k) in c.drain() {
            let _ = k.stream.shutdown(Shutdown::Both);
        }
    }

    // ---- accessors for tests / metrics
    pub fn conn_count(&self) -> usize {
        self.st.conns.lock().unwrap().len()
    }
    pub fn is_fenced(&self) -> bool {
        self.st.fenced.load(SeqCst)
    }
    /// Milliseconds since the last valid heartbeat from the authority.
    pub fn heartbeat_age_ms(&self) -> u64 {
        now_ns().saturating_sub(self.st.last_beat_ns.load(SeqCst)) / 1_000_000
    }
    pub fn fenced_at_ns(&self) -> u64 {
        self.st.fenced_at_ns.load(SeqCst)
    }
    pub fn last_epoch(&self) -> u64 {
        self.st.last_epoch.load(SeqCst)
    }
    pub fn rejected(&self) -> u64 {
        self.st.rejected.load(SeqCst)
    }
    pub fn duplicates(&self) -> u64 {
        self.st.duplicates.load(SeqCst)
    }
    pub fn stale_beats(&self) -> u64 {
        self.st.stale_beats.load(SeqCst)
    }
    pub fn max_term(&self) -> u64 {
        self.st.max_term.load(SeqCst)
    }
    pub fn is_agent_revoked(&self, a: &str) -> bool {
        self.st.rev.read().unwrap().agents.contains(a)
    }
    pub fn applied_for(&self, epoch: u64) -> Option<(u64, u64)> {
        self.st.applied.lock().unwrap().iter().find(|x| x.0 == epoch).map(|x| (x.1, x.2))
    }

    fn fence(&self) {
        self.st.fenced_at_ns.store(now_ns(), SeqCst);
        self.st.fenced.store(true, SeqCst);
        let mut c = self.st.conns.lock().unwrap();
        for (_, k) in c.drain() {
            let _ = k.stream.shutdown(Shutdown::Both);
        }
    }

    fn resync(&self, from: u64) {
        for s in self.st.ra_tx.lock().unwrap().values_mut() {
            let _ = write_frame(s, &Msg::Resync { from });
        }
    }

    /// Entry point for everything that arrives on the RA channel (tests may inject directly).
    pub fn handle_msg(&self, m: Msg) {
        let st = &self.st;
        match m {
            Msg::Entry { body, sig } => {
                if !verify_msg(&st.ra_vk, REV_DOMAIN, &body, &sig) {
                    st.rejected.fetch_add(1, SeqCst);
                    return;
                }
                let Ok(e) = postcard::from_bytes::<Entry>(&body) else {
                    st.rejected.fetch_add(1, SeqCst);
                    return;
                };
                let le = st.last_epoch.load(SeqCst);
                if e.epoch <= le || st.pending.lock().unwrap().contains(&e.epoch) {
                    st.duplicates.fetch_add(1, SeqCst); // replay of an entry already applied
                    return;
                }
                let t_apply = now_ns();
                {
                    // update the sets FIRST, then kill (admission re-checks after registering)
                    let mut r = st.rev.write().unwrap();
                    match e.kind {
                        K_CRED => {
                            if let Ok(a) = <[u8; 16]>::try_from(&e.subject[..]) {
                                r.credentials.insert(a);
                            }
                        }
                        K_AGENT => {
                            r.agents.insert(String::from_utf8_lossy(&e.subject).into_owned());
                        }
                        K_HUMAN => {
                            r.humans.insert(String::from_utf8_lossy(&e.subject).into_owned());
                        }
                        _ => {}
                    }
                }
                self.kill_matching(&e);
                st.applied.lock().unwrap().push((e.epoch, t_apply, now_ns()));
                // contiguous-epoch bookkeeping; a gap triggers a resync request
                let mut p = st.pending.lock().unwrap();
                p.insert(e.epoch);
                let mut cur = le;
                while p.contains(&(cur + 1)) {
                    cur += 1;
                }
                p.retain(|x| *x > cur);
                st.last_epoch.store(cur, SeqCst);
                let gap = !p.is_empty();
                drop(p);
                if gap {
                    self.resync(cur + 1);
                }
            }
            Msg::Beat { body, sig } => {
                if !verify_msg(&st.ra_vk, BEAT_DOMAIN, &body, &sig) {
                    st.rejected.fetch_add(1, SeqCst);
                    return;
                }
                let Ok(b) = postcard::from_bytes::<Beat>(&body) else {
                    st.rejected.fetch_add(1, SeqCst);
                    return;
                };
                let max_age_ms = st.stale_ns / 1_000_000;
                if b.term < st.max_term.load(SeqCst) {
                    st.stale_beats.fetch_add(1, SeqCst); // a deposed leader: it must not keep us alive
                    return;
                }
                if b.term > st.max_term.load(SeqCst) {
                    // a new leader has a new sequence counter: restart the replay check for the new term
                    st.max_term.store(b.term, SeqCst);
                    st.last_beat_seq.store(0, SeqCst);
                }
                if b.seq <= st.last_beat_seq.load(SeqCst) || wall_ms().abs_diff(b.wall_ms) > max_age_ms {
                    st.stale_beats.fetch_add(1, SeqCst); // replayed or delayed beat: do not refresh liveness
                    return;
                }
                let le = st.last_epoch.load(SeqCst);
                if b.latest_epoch < le && b.term > 0 {
                    // a CLUSTER member BEHIND what we already applied: normally a deposed leader that has not stepped
                    // down yet (its term is still the highest we have seen, but the new leader's entries reached us
                    // before the new leader's first beat; phase 22 on GCP: a ~100 ms false fence on both gateways).
                    // It must not keep us alive: no liveness refresh, so if nothing current arrives we fence after
                    // stale_ms (fail closed). A single authority (term 0) has no such race: it fences at once below.
                    st.stale_beats.fetch_add(1, SeqCst);
                    return;
                }
                st.last_beat_seq.store(b.seq, SeqCst);
                st.last_beat_ns.store(now_ns(), SeqCst);
                if b.latest_epoch < le {
                    // the authority is BEHIND what we already applied: log rollback or data loss. Fail closed and stay fenced.
                    if !st.fenced.load(SeqCst) {
                        self.fence();
                    }
                } else if b.latest_epoch > le {
                    self.resync(le + 1);
                } else if st.fenced.load(SeqCst) {
                    st.fenced.store(false, SeqCst); // caught up exactly and live again
                }
            }
            _ => {}
        }
    }

    fn kill_matching(&self, e: &Entry) -> usize {
        let mut c = self.st.conns.lock().unwrap();
        let ids: Vec<u64> = c
            .iter()
            .filter(|(_, k)| match e.kind {
                K_CRED => k.jti[..] == e.subject[..],
                K_AGENT => k.agent.as_bytes() == &e.subject[..],
                K_HUMAN => k.human.as_bytes() == &e.subject[..],
                _ => false,
            })
            .map(|(i, _)| *i)
            .collect();
        for i in &ids {
            if let Some(k) = c.remove(i) {
                let _ = k.stream.shutdown(Shutdown::Both);
            }
        }
        ids.len()
    }

    fn is_revoked(&self, h: &ConnHello) -> bool {
        let r = self.st.rev.read().unwrap();
        r.credentials.contains(&h.jti) || r.agents.contains(&h.agent) || r.humans.contains(&h.human)
    }

    fn handle_client(&self, mut s: TcpStream) {
        let _ = s.set_nodelay(true);
        let Ok(h) = read_frame::<ConnHello>(&mut s) else { return };
        if self.is_fenced() || self.is_revoked(&h) {
            let _ = s.write_all(b"D");
            return;
        }
        let id = self.st.next_id.fetch_add(1, SeqCst);
        self.st.conns.lock().unwrap().insert(
            id,
            Conn { agent: h.agent.clone(), human: h.human.clone(), jti: h.jti, stream: s.try_clone().unwrap() },
        );
        // re-check after registering: closes the race with a revocation applied in between
        if self.is_fenced() || self.is_revoked(&h) {
            self.st.conns.lock().unwrap().remove(&id);
            let _ = s.write_all(b"D");
            return;
        }
        let _ = s.write_all(b"K");
        let mut b = [0u8; 1];
        loop {
            match s.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if self.is_revoked(&h) {
                        break; // defense in depth: per-message check
                    }
                    let _ = s.write_all(&b);
                }
            }
        }
        self.st.conns.lock().unwrap().remove(&id);
        let _ = s.shutdown(Shutdown::Both);
    }
}

/// Client side helper: Ok(stream) if admitted, Err(PermissionDenied) if denied.
pub fn connect_client(addr: SocketAddr, agent: &str, human: &str, jti: [u8; 16]) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(addr)?;
    s.set_nodelay(true)?;
    write_frame(&mut s, &ConnHello { agent: agent.into(), human: human.into(), jti })?;
    let mut b = [0u8; 1];
    s.read_exact(&mut b)?;
    if b[0] == b'K' {
        Ok(s)
    } else {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }
}
