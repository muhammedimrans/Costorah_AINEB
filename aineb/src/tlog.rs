//! Transparency log anchoring, witnesses and signed receipts (phase 14, feature 7).
//!
//! Problem: the audit log is a hash chain signed by the gateway's own key. Whoever holds that key can rewrite history
//! and re-sign it. Fix: every audit checkpoint the gateway writes is also appended to an append-only Merkle log
//! (RFC 9162 tree, C2SP signed-note checkpoints) run by someone else, and independent WITNESSES cosign each log
//! checkpoint only after checking a consistency proof from the last one they cosigned. A rewritten audit log then no
//! longer matches the heads already anchored, and a log operator who rewrites or forks the log cannot get witnesses
//! to cosign it.
//!
//!  * `Merkle`            RFC 9162 tree: leaf = H(0x00||d), node = H(0x01||l||r); inclusion + consistency proofs.
//!  * `LogServer`         append + serve proofs; after each append it asks its witnesses to cosign.
//!  * `Witness`           C2SP tlog-witness style: "old N" + consistency proof + checkpoint -> cosignature or refusal.
//!  * `Anchorer`          gateway side: submit a checkpoint, verify log signature, inclusion and cosignatures, record.
//!  * receipts            per-request signed statement (request hash, decision, status, audit position).
//!
//! Rekor v2 (rekor-tiles) is the production log this mirrors; running it is part of the lab step.

use crate::canary::hex;
use crate::httpx::{read_request, write_response, Limits, Request};
use base64::{engine::general_purpose::STANDARD as B64S, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub type H = [u8; 32];

pub fn leaf_hash(d: &[u8]) -> H {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(d);
    h.finalize().into()
}
fn node(l: &H, r: &H) -> H {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}
fn split(n: usize) -> usize {
    // largest power of two strictly less than n (n >= 2)
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// RFC 9162 Merkle tree over leaf hashes.
#[derive(Default, Clone)]
pub struct Merkle {
    pub leaves: Vec<H>,
}
impl Merkle {
    fn mth(l: &[H]) -> H {
        match l.len() {
            0 => Sha256::digest([]).into(),
            1 => l[0],
            n => {
                let k = split(n);
                node(&Self::mth(&l[..k]), &Self::mth(&l[k..]))
            }
        }
    }
    pub fn root(&self, size: usize) -> H {
        Self::mth(&self.leaves[..size])
    }
    fn path(m: usize, l: &[H]) -> Vec<H> {
        if l.len() <= 1 {
            return vec![];
        }
        let k = split(l.len());
        if m < k {
            let mut p = Self::path(m, &l[..k]);
            p.push(Self::mth(&l[k..]));
            p
        } else {
            let mut p = Self::path(m - k, &l[k..]);
            p.push(Self::mth(&l[..k]));
            p
        }
    }
    pub fn inclusion(&self, index: usize, size: usize) -> Vec<H> {
        Self::path(index, &self.leaves[..size])
    }
    fn subproof(m: usize, l: &[H], b: bool) -> Vec<H> {
        let n = l.len();
        if m == n {
            return if b { vec![] } else { vec![Self::mth(l)] };
        }
        let k = split(n);
        if m <= k {
            let mut p = Self::subproof(m, &l[..k], b);
            p.push(Self::mth(&l[k..]));
            p
        } else {
            let mut p = Self::subproof(m - k, &l[k..], false);
            p.push(Self::mth(&l[..k]));
            p
        }
    }
    pub fn consistency(&self, old: usize, new: usize) -> Vec<H> {
        if old == 0 || old >= new {
            return vec![];
        }
        Self::subproof(old, &self.leaves[..new], true)
    }
}

/// RFC 9162 section 2.1.3.2
pub fn verify_inclusion(index: u64, size: u64, leaf: &H, proof: &[H], root: &H) -> bool {
    if index >= size {
        return false;
    }
    let (mut f, mut s, mut r) = (index, size - 1, *leaf);
    for p in proof {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = node(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = node(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && r == *root
}

/// RFC 9162 section 2.1.4.2
pub fn verify_consistency(old: u64, new: u64, old_root: &H, new_root: &H, proof: &[H]) -> bool {
    if old == new {
        return proof.is_empty() && old_root == new_root;
    }
    if old == 0 {
        return proof.is_empty(); // everything is consistent with the empty tree
    }
    if old > new || proof.is_empty() {
        return false;
    }
    let mut p: Vec<H> = proof.to_vec();
    if old.is_power_of_two() {
        p.insert(0, *old_root);
    }
    let (mut f, mut s) = (old - 1, new - 1);
    while f & 1 == 1 {
        f >>= 1;
        s >>= 1;
    }
    let (mut fr, mut sr) = (p[0], p[0]);
    for c in &p[1..] {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            fr = node(c, &fr);
            sr = node(c, &sr);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            sr = node(&sr, c);
        }
        f >>= 1;
        s >>= 1;
    }
    fr == *old_root && sr == *new_root && s == 0
}

// ------------------------------------------------------------------ signed notes (C2SP)

pub fn key_hash(name: &str, alg: u8, vk: &VerifyingKey) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(b"\n");
    h.update([alg]);
    h.update(vk.as_bytes());
    h.finalize()[..4].try_into().unwrap()
}
pub fn checkpoint_body(origin: &str, size: u64, root: &H) -> String {
    format!("{origin}\n{size}\n{}\n", B64S.encode(root))
}
pub fn sign_note(body: &str, name: &str, sk: &SigningKey) -> String {
    let sig = sk.sign(body.as_bytes());
    let mut b = key_hash(name, 0x01, &sk.verifying_key()).to_vec();
    b.extend_from_slice(&sig.to_bytes());
    format!("{body}\n\u{2014} {name} {}\n", B64S.encode(b))
}
fn cosig_msg(body: &str, ts: u64) -> String {
    format!("cosignature/v1\ntime {ts}\n{body}")
}
pub fn cosign_line(body: &str, name: &str, sk: &SigningKey, ts: u64) -> String {
    let sig = sk.sign(cosig_msg(body, ts).as_bytes());
    let mut b = key_hash(name, 0x04, &sk.verifying_key()).to_vec();
    b.extend_from_slice(&ts.to_be_bytes());
    b.extend_from_slice(&sig.to_bytes());
    format!("\u{2014} {name} {}\n", B64S.encode(b))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: H,
    pub body: String,
    pub sig_lines: Vec<(String, Vec<u8>)>,
}
pub fn parse_note(note: &str) -> Result<Checkpoint, String> {
    let (body, sigs) = note.split_once("\n\n").ok_or("note: no blank line")?;
    let body = format!("{body}\n");
    let mut it = body.lines();
    let origin = it.next().ok_or("origin")?.to_string();
    let size: u64 = it.next().ok_or("size")?.parse().map_err(|_| "size")?;
    let root: H = B64S.decode(it.next().ok_or("root")?).map_err(|_| "root b64")?.try_into().map_err(|_| "root len")?;
    let mut sig_lines = Vec::new();
    for l in sigs.lines().filter(|l| !l.is_empty()) {
        let rest = l.strip_prefix("\u{2014} ").ok_or("signature line")?;
        let (name, b) = rest.split_once(' ').ok_or("signature line")?;
        sig_lines.push((name.to_string(), B64S.decode(b).map_err(|_| "signature b64")?));
    }
    Ok(Checkpoint { origin, size, root, body, sig_lines })
}
impl Checkpoint {
    pub fn verify_log_sig(&self, name: &str, vk: &VerifyingKey) -> bool {
        let kh = key_hash(name, 0x01, vk);
        self.sig_lines.iter().any(|(n, b)| n == name && b.len() == 68 && b[..4] == kh && vk.verify_strict(self.body.as_bytes(), &Signature::from_bytes(b[4..].try_into().unwrap())).is_ok())
    }
    pub fn verify_cosig(&self, name: &str, vk: &VerifyingKey) -> bool {
        let kh = key_hash(name, 0x04, vk);
        self.sig_lines.iter().any(|(n, b)| {
            n == name && b.len() == 76 && b[..4] == kh && {
                let ts = u64::from_be_bytes(b[4..12].try_into().unwrap());
                vk.verify_strict(cosig_msg(&self.body, ts).as_bytes(), &Signature::from_bytes(b[12..].try_into().unwrap())).is_ok()
            }
        })
    }
}

// ------------------------------------------------------------------ tiny HTTP client used by log, witness, anchorer

pub fn http_call(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8], timeout: Duration) -> Result<(u16, Vec<u8>), String> {
    let mut s = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).and_then(|_| s.write_all(body)).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    s.take(8 << 20).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let i = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad response")?;
    let status = std::str::from_utf8(&buf[..i]).ok().and_then(|h| h.split(' ').nth(1)).and_then(|c| c.parse().ok()).ok_or("bad status")?;
    Ok((status, buf[i + 4..].to_vec()))
}

fn unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}
fn serve_http(l: TcpListener, stop: Arc<AtomicBool>, h: Arc<dyn Fn(&Request) -> (u16, String, Vec<u8>) + Send + Sync>) {
    let _ = l.set_nonblocking(true);
    thread::spawn(move || loop {
        if stop.load(SeqCst) {
            break;
        }
        match l.accept() {
            Ok((s, _)) => {
                let _ = s.set_nonblocking(false);
                let h = h.clone();
                thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let Ok(r) = s.try_clone() else { return };
                    let mut rd = BufReader::new(r);
                    let lim = Limits { max_body: 1 << 20, ..Limits::default() };
                    let mut w = s;
                    match read_request(&mut rd, &lim) {
                        Ok(req) => {
                            let (st, ct, b) = h(&req);
                            let _ = write_response(&mut w, st, &[("content-type".into(), ct)], &b, false);
                        }
                        Err(_) => {
                            let _ = write_response(&mut w, 400, &[], b"bad request", false);
                        }
                    }
                });
            }
            Err(_) => thread::sleep(Duration::from_millis(3)),
        }
    });
}
fn query(req: &Request, k: &str) -> Option<String> {
    req.target.split_once('?')?.1.split('&').find_map(|kv| kv.strip_prefix(&format!("{k}=")).map(|v| v.to_string()))
}

// ------------------------------------------------------------------ witness

#[derive(Serialize, Deserialize, Default, Clone)]
struct WitnessState {
    size: u64,
    root: H,
}
pub struct Witness {
    pub addr: SocketAddr,
    pub vk: VerifyingKey,
    stop: Arc<AtomicBool>,
}
impl Witness {
    /// `log`: (origin, log key name, log public key) of the ONE log this witness follows. State (last cosigned size and
    /// root) is kept in `state_file` so a restart cannot be used to roll the witness back.
    pub fn start(listen: &str, name: &str, sk: SigningKey, log: (String, String, VerifyingKey), state_file: Option<String>) -> Result<Witness, String> {
        let l = TcpListener::bind(listen).map_err(|e| e.to_string())?;
        let addr = l.local_addr().unwrap();
        let vk = sk.verifying_key();
        let init: WitnessState = state_file.as_ref().and_then(|f| std::fs::read(f).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let st = Arc::new(Mutex::new(init));
        let stop = Arc::new(AtomicBool::new(false));
        let name = name.to_string();
        let h = Arc::new(move |req: &Request| -> (u16, String, Vec<u8>) {
            let txt = |c: u16, s: &str| (c, "text/plain".to_string(), s.as_bytes().to_vec());
            if req.method != "POST" || req.path() != "/add-checkpoint" {
                return txt(404, "not found");
            }
            let Ok(body) = std::str::from_utf8(&req.body) else { return txt(400, "utf8") };
            // "old N\n" + proof hashes (one base64 per line) + "\n" + signed checkpoint note
            let Some((head, note)) = body.split_once("\n\n") else { return txt(400, "format") };
            let mut lines = head.lines();
            let Some(old) = lines.next().and_then(|l| l.strip_prefix("old ")).and_then(|n| n.parse::<u64>().ok()) else { return txt(400, "old") };
            let proof: Result<Vec<H>, ()> = lines.map(|l| B64S.decode(l).ok().and_then(|v| v.try_into().ok()).ok_or(())).collect();
            let Ok(proof) = proof else { return txt(400, "proof") };
            let Ok(cp) = parse_note(note) else { return txt(400, "checkpoint") };
            if cp.origin != log.0 || !cp.verify_log_sig(&log.1, &log.2) {
                return txt(403, "unknown log or bad log signature");
            }
            let mut s = st.lock().unwrap();
            if old != s.size {
                // the caller's view of what we last cosigned is wrong: tell it our size (C2SP: 409 + our size)
                return (409, "text/x.tlog.size".into(), format!("{}\n", s.size).into_bytes());
            }
            if cp.size < s.size {
                return txt(400, "checkpoint smaller than the one already cosigned");
            }
            if !verify_consistency(s.size, cp.size, &s.root, &cp.root, &proof) {
                return txt(422, "consistency proof does not verify: refusing to cosign (log rewritten or forked?)");
            }
            *s = WitnessState { size: cp.size, root: cp.root };
            if let Some(f) = &state_file {
                let tmp = format!("{f}.tmp");
                if std::fs::write(&tmp, serde_json::to_vec(&*s).unwrap()).is_err() || std::fs::rename(&tmp, f).is_err() {
                    return txt(500, "cannot persist witness state");
                }
            }
            txt(200, &cosign_line(&cp.body, &name, &sk, unix()))
        });
        serve_http(l, stop.clone(), h);
        Ok(Witness { addr, vk, stop })
    }
    pub fn stop(&self) {
        self.stop.store(true, SeqCst);
    }
}

// ------------------------------------------------------------------ log server

pub struct WitnessRef {
    pub addr: SocketAddr,
    pub name: String,
}
struct LogState {
    tree: Merkle,
    entries: Vec<Vec<u8>>,
    witnessed: HashMap<String, u64>, // witness name -> size it last cosigned
    note: String,
}
pub struct LogServer {
    pub addr: SocketAddr,
    pub vk: VerifyingKey,
    pub origin: String,
    pub key_name: String,
    st: Arc<Mutex<LogState>>,
    stop: Arc<AtomicBool>,
    sk: SigningKey,
}
impl LogServer {
    pub fn start(listen: &str, origin: &str, key_name: &str, sk: SigningKey, submit_token: &str, witnesses: Vec<WitnessRef>) -> Result<LogServer, String> {
        let l = TcpListener::bind(listen).map_err(|e| e.to_string())?;
        let addr = l.local_addr().unwrap();
        let vk = sk.verifying_key();
        let body0 = checkpoint_body(origin, 0, &Merkle::default().root(0));
        let st = Arc::new(Mutex::new(LogState { tree: Merkle::default(), entries: vec![], witnessed: HashMap::new(), note: sign_note(&body0, key_name, &sk) }));
        let stop = Arc::new(AtomicBool::new(false));
        let (st2, sk2, origin2, name2, tok) = (st.clone(), sk.clone(), origin.to_string(), key_name.to_string(), submit_token.to_string());
        let witnesses = Arc::new(witnesses);
        let h = Arc::new(move |req: &Request| -> (u16, String, Vec<u8>) {
            let j = |c: u16, v: Value| (c, "application/json".to_string(), v.to_string().into_bytes());
            match (req.method.as_str(), req.path()) {
                ("POST", "/add") => {
                    let ok = req.single_header("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(|t| t == tok).unwrap_or(false);
                    if !ok {
                        return j(401, json!({"error": "unauthorized"}));
                    }
                    if req.body.is_empty() || req.body.len() > 16384 {
                        return j(400, json!({"error": "entry size"}));
                    }
                    let (index, size, note) = {
                        let mut s = st2.lock().unwrap();
                        s.tree.leaves.push(leaf_hash(&req.body));
                        s.entries.push(req.body.clone());
                        let size = s.tree.leaves.len();
                        let root = s.tree.root(size);
                        let body = checkpoint_body(&origin2, size as u64, &root);
                        let mut note = sign_note(&body, &name2, &sk2);
                        // ask every witness to cosign, giving each a consistency proof from what it last cosigned
                        for w in witnesses.iter() {
                            let old = *s.witnessed.get(&w.name).unwrap_or(&0);
                            let proof = s.tree.consistency(old as usize, size);
                            let mut msg = format!("old {old}\n");
                            for p in &proof {
                                msg.push_str(&B64S.encode(p));
                                msg.push('\n');
                            }
                            msg.push('\n');
                            msg.push_str(&note);
                            let mut r = http_call(w.addr, "POST", "/add-checkpoint", &[], msg.as_bytes(), Duration::from_secs(2));
                            if let Ok((409, b)) = &r {
                                // witness remembers a different size (e.g. we restarted): retry once from its size
                                if let Some(ws) = std::str::from_utf8(b).ok().and_then(|x| x.trim().parse::<u64>().ok()) {
                                    if ws <= size as u64 {
                                        let proof = s.tree.consistency(ws as usize, size);
                                        let mut m2 = format!("old {ws}\n");
                                        for p in &proof {
                                            m2.push_str(&B64S.encode(p));
                                            m2.push('\n');
                                        }
                                        m2.push('\n');
                                        m2.push_str(&note);
                                        r = http_call(w.addr, "POST", "/add-checkpoint", &[], m2.as_bytes(), Duration::from_secs(2));
                                    }
                                }
                            }
                            if let Ok((200, line)) = r {
                                if let Ok(l) = String::from_utf8(line) {
                                    note.push_str(&l);
                                    s.witnessed.insert(w.name.clone(), size as u64);
                                }
                            }
                        }
                        s.note = note.clone();
                        (size - 1, size, note)
                    };
                    let proof: Vec<String> = st2.lock().unwrap().tree.inclusion(index, size).iter().map(|h| B64S.encode(h)).collect();
                    j(200, json!({"index": index, "checkpoint": note, "inclusion": proof}))
                }
                ("GET", "/checkpoint") => (200, "text/plain".into(), st2.lock().unwrap().note.clone().into_bytes()),
                ("GET", "/proof/consistency") => {
                    let (Some(a), Some(b)) = (query(req, "old").and_then(|v| v.parse::<usize>().ok()), query(req, "new").and_then(|v| v.parse::<usize>().ok())) else { return j(400, json!({"error": "old,new"})) };
                    let s = st2.lock().unwrap();
                    if b > s.tree.leaves.len() || a > b {
                        return j(400, json!({"error": "range"}));
                    }
                    j(200, json!({"proof": s.tree.consistency(a, b).iter().map(|h| B64S.encode(h)).collect::<Vec<_>>()}))
                }
                ("GET", "/entries") => {
                    let s = st2.lock().unwrap();
                    let from = query(req, "from").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0).min(s.entries.len());
                    let v: Vec<String> = s.entries[from..].iter().take(1000).map(|e| B64S.encode(e)).collect();
                    j(200, json!({"from": from, "entries": v}))
                }
                _ => j(404, json!({"error": "not found"})),
            }
        });
        serve_http(l, stop.clone(), h);
        Ok(LogServer { addr, vk, origin: origin.into(), key_name: key_name.into(), st, stop, sk })
    }
    pub fn size(&self) -> usize {
        self.st.lock().unwrap().tree.leaves.len()
    }
    /// TEST HOOK: a malicious log operator replaces an existing entry (rewriting history) and re-signs the head.
    pub fn tamper_replace(&self, index: usize, entry: &[u8]) {
        let mut s = self.st.lock().unwrap();
        s.entries[index] = entry.to_vec();
        s.tree.leaves[index] = leaf_hash(entry);
        let size = s.tree.leaves.len();
        let body = checkpoint_body(&self.origin, size as u64, &s.tree.root(size));
        s.note = sign_note(&body, &self.key_name, &self.sk);
    }
    pub fn stop(&self) {
        self.stop.store(true, SeqCst);
    }
}

// ------------------------------------------------------------------ gateway side

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WitnessCfg {
    pub name: String,
    pub pubkey: String,
}
fn d_min() -> usize {
    1
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TlogCfg {
    pub addr: String,
    pub origin: String,
    pub key_name: String,
    pub pubkey: String,
    pub token_file: String,
    #[serde(default)]
    pub witnesses: Vec<WitnessCfg>,
    #[serde(default = "d_min")]
    pub min_cosignatures: usize,
    /// optional: 64 hex chars, seed of an ML-DSA-65 key; anchored statements then carry a post-quantum signature too
    #[serde(default)]
    pub pq_key_file: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Anchor {
    pub entry: String, // canonical JSON of the anchored statement
    pub index: u64,
    pub checkpoint: String,
    pub inclusion: Vec<String>,
}

pub fn unhex32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err("expected 64 hex chars".into());
    }
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(o)
}

pub struct Anchorer {
    pub cfg: TlogCfg,
    addr: SocketAddr,
    vk: VerifyingKey,
    witnesses: Vec<(String, VerifyingKey)>,
    token: String,
    pq: Option<crate::pq::PqKey>,
}
impl Anchorer {
    /// The statement for one audit checkpoint, with an ML-DSA-65 signature when a PQ key is configured.
    pub fn statement(&self, gw_id: &str, cp: &crate::audit::SignedCheckpoint) -> Value {
        let mut v = audit_statement(gw_id, cp);
        if let Some(k) = &self.pq {
            let body = postcard::to_allocvec(&cp.cp).unwrap();
            v["pq_alg"] = json!("ML-DSA-65");
            v["pq_pub_sha256"] = json!(hex(&Sha256::digest(k.public())));
            v["pq_sig"] = json!(B64S.encode(k.sign(PQ_AUDIT_DOMAIN, &body)));
        }
        v
    }
    pub fn new(cfg: TlogCfg) -> Result<Anchorer, String> {
        let addr = cfg.addr.parse().map_err(|e| format!("tlog.addr: {e}"))?;
        let vk = VerifyingKey::from_bytes(&unhex32(&cfg.pubkey)?).map_err(|e| e.to_string())?;
        let mut witnesses = Vec::new();
        for w in &cfg.witnesses {
            witnesses.push((w.name.clone(), VerifyingKey::from_bytes(&unhex32(&w.pubkey)?).map_err(|e| e.to_string())?));
        }
        if cfg.min_cosignatures > witnesses.len() {
            return Err("tlog.min_cosignatures exceeds the number of witnesses".into());
        }
        let token = std::fs::read_to_string(&cfg.token_file).map_err(|e| format!("tlog.token_file: {e}"))?.trim().to_string();
        let pq = match &cfg.pq_key_file {
            Some(f) => Some(crate::pq::PqKey::from_seed(&unhex32(&std::fs::read_to_string(f).map_err(|e| format!("tlog.pq_key_file: {e}"))?.trim().to_string())?)),
            None => None,
        };
        Ok(Anchorer { cfg, addr, vk, witnesses, token, pq })
    }
    /// Submit, then verify everything before trusting it: log signature, enough witness cosignatures, inclusion.
    pub fn anchor(&self, entry: &Value) -> Result<Anchor, String> {
        let e = entry.to_string();
        let (st, b) = http_call(self.addr, "POST", "/add", &[("Authorization", &format!("Bearer {}", self.token)), ("Content-Type", "application/json")], e.as_bytes(), Duration::from_secs(3))?;
        if st != 200 {
            return Err(format!("log answered {st}"));
        }
        let v: Value = serde_json::from_slice(&b).map_err(|_| "log response json")?;
        let a = Anchor {
            entry: e,
            index: v["index"].as_u64().ok_or("index")?,
            checkpoint: v["checkpoint"].as_str().ok_or("checkpoint")?.to_string(),
            inclusion: v["inclusion"].as_array().ok_or("inclusion")?.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        };
        verify_anchor(&a, &self.cfg.origin, &self.cfg.key_name, &self.vk, &self.witnesses, self.cfg.min_cosignatures)?;
        Ok(a)
    }
}

pub fn verify_anchor(a: &Anchor, origin: &str, key_name: &str, vk: &VerifyingKey, witnesses: &[(String, VerifyingKey)], min_cosig: usize) -> Result<Checkpoint, String> {
    let cp = parse_note(&a.checkpoint)?;
    if cp.origin != origin {
        return Err("checkpoint origin".into());
    }
    if !cp.verify_log_sig(key_name, vk) {
        return Err("checkpoint: bad log signature".into());
    }
    let n = witnesses.iter().filter(|(name, wvk)| cp.verify_cosig(name, wvk)).count();
    if n < min_cosig {
        return Err(format!("checkpoint: {n} witness cosignatures, need {min_cosig}"));
    }
    let proof: Result<Vec<H>, String> = a.inclusion.iter().map(|p| B64S.decode(p).map_err(|e| e.to_string()).and_then(|v| v.try_into().map_err(|_| "len".to_string()))).collect();
    if !verify_inclusion(a.index, cp.size, &leaf_hash(a.entry.as_bytes()), &proof?, &cp.root) {
        return Err("entry is not in the logged tree (inclusion proof fails)".into());
    }
    Ok(cp)
}

pub const PQ_AUDIT_DOMAIN: &str = "aineb-audit-head-v1";

/// Check the post-quantum half of an anchored statement against the audit checkpoint it names.
pub fn verify_statement_pq(stmt: &Value, pq_public: &[u8]) -> Result<(), String> {
    if stmt["pq_alg"] != "ML-DSA-65" {
        return Err("no ML-DSA-65 signature".into());
    }
    if stmt["pq_pub_sha256"].as_str() != Some(&hex(&Sha256::digest(pq_public))) {
        return Err("signed by a different post-quantum key".into());
    }
    let head = unhex32(stmt["head"].as_str().ok_or("head")?)?;
    let body = postcard::to_allocvec(&crate::audit::Checkpoint { size: stmt["size"].as_u64().ok_or("size")?, head }).unwrap();
    let sig = B64S.decode(stmt["pq_sig"].as_str().ok_or("pq_sig")?).map_err(|_| "pq_sig b64")?;
    if crate::pq::verify(pq_public, PQ_AUDIT_DOMAIN, &body, &sig) {
        Ok(())
    } else {
        Err("ML-DSA-65 signature does not verify".into())
    }
}

/// The statement a gateway anchors for one audit checkpoint.
pub fn audit_statement(gw_id: &str, cp: &crate::audit::SignedCheckpoint) -> Value {
    json!({"kind": "aineb-audit-head-v1", "gw": gw_id, "size": cp.cp.size, "head": hex(&cp.cp.head), "sig": hex(&cp.sig)})
}

/// Offline audit: do the audit records still match every head the gateway anchored? Catches an operator who rewrote
/// history and re-signed it with the gateway's own key.
pub fn check_audit_against_anchors(recs: &[crate::audit::Record], anchors: &[Anchor], gw_id: &str) -> Result<usize, String> {
    let mut hashes = Vec::with_capacity(recs.len());
    for r in recs {
        hashes.push(crate::audit::record_hash(r));
    }
    let mut n = 0;
    for a in anchors {
        let v: Value = serde_json::from_str(&a.entry).map_err(|_| "anchor entry json")?;
        if v["kind"] != "aineb-audit-head-v1" || v["gw"] != gw_id {
            continue;
        }
        let size = v["size"].as_u64().ok_or("size")? as usize;
        let head = v["head"].as_str().ok_or("head")?;
        let have = if size == 0 { [0u8; 32] } else { *hashes.get(size - 1).ok_or(format!("audit log is shorter ({}) than an anchored head ({size})", recs.len()))? };
        if hex(&have) != head {
            return Err(format!("audit record {size} does not match the head anchored at log index {}: history was rewritten", a.index));
        }
        n += 1;
    }
    Ok(n)
}

// ------------------------------------------------------------------ receipts

pub const RECEIPT_DOMAIN: &[u8] = b"aineb-receipt-v1\0";
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub gw: String,
    pub ts: u64,
    /// SHA-256(method NUL path NUL SHA-256(body))
    pub req: [u8; 32],
    pub decision: String,
    pub status: u16,
    /// size of the audit log after this request: the decision record is at or before this position
    pub audit_size: u64,
}
pub fn request_hash(method: &str, path: &str, body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(method.as_bytes());
    h.update([0u8]);
    h.update(path.as_bytes());
    h.update([0u8]);
    h.update(Sha256::digest(body));
    h.finalize().into()
}
pub fn sign_receipt(sk: &SigningKey, r: &Receipt) -> String {
    let body = postcard::to_allocvec(r).unwrap();
    let sig = sk.sign(&[RECEIPT_DOMAIN, &body[..]].concat());
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as U;
    format!("{}.{}", U.encode(&body), U.encode(sig.to_bytes()))
}
pub fn verify_receipt(vk: &VerifyingKey, s: &str) -> Result<Receipt, String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as U;
    let (b, g) = s.split_once('.').ok_or("format")?;
    let body = U.decode(b).map_err(|_| "b64")?;
    let sig: [u8; 64] = U.decode(g).map_err(|_| "b64")?.try_into().map_err(|_| "sig len")?;
    vk.verify_strict(&[RECEIPT_DOMAIN, &body[..]].concat(), &Signature::from_bytes(&sig)).map_err(|_| "bad signature")?;
    let (r, rest): (Receipt, &[u8]) = postcard::take_from_bytes(&body).map_err(|_| "decode")?;
    if !rest.is_empty() {
        return Err("trailing bytes".into());
    }
    Ok(r)
}
