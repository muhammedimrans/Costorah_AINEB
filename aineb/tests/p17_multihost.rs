//! Phase 17: the emulated multi-host lab. Every component is a real binary in its own network namespace with its own
//! IP address on a bridge: 3 threshold-signing authority nodes (FROST 2-of-3), 2 gateway replicas, Redis, the
//! identity service with its Shared Signals receiver. Links between hosts carry a configurable one-way delay
//! (aineb-netem, because this kernel has no netem qdisc); partitions are real (a host's link cut, or nftables drops).
//!
//! Scenarios: signing and fencing under delay, revocation propagation across hosts at 10 and 50 ms, leader isolation
//! and re-election, a gateway cut off from the authority, a gateway cut off from Redis, two authority nodes down, an
//! IdP account-disabled event across hosts, a rolling upgrade from the phase 14 binaries under load with a live
//! attacker, a soak (AINEB_P17_SOAK_SECS, default 300), and throughput.
//!
//! Needs root and iproute2 + nftables + redis-server; otherwise every check is recorded as SKIP (not reproduced).
//! Writes results/phase17_multihost_results.json.

mod support;
use aineb_token::attack::{AttackConfig, Attacker, Credential};
use aineb_token::audit::{verify_log, Record, SignedCheckpoint};
use aineb_token::canary::hex;
use aineb_token::{issue, Claims};
use aws_lc_rs::rsa::{KeyPair as RsaKey, KeySize};
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{json, Value};
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use support::*;

const SVC_SEED: [u8; 32] = [77u8; 32];
const ENTRA_ISS: &str = "https://login.microsoftonline.com/lab-tenant/v2.0";
const SSF_ISS: &str = "https://ssf.lab.test";
const BOT: &str = "spiffe://lab.test/agent/research-bot";

/// this build's binaries (debug or release, whichever profile runs the test)
fn bin(name: &str) -> String {
    match name {
        "aineb-ra" => env!("CARGO_BIN_EXE_aineb-ra"),
        "aineb-gateway" => env!("CARGO_BIN_EXE_aineb-gateway"),
        "aineb-idsvc" => env!("CARGO_BIN_EXE_aineb-idsvc"),
        "aineb-netem" => env!("CARGO_BIN_EXE_aineb-netem"),
        "aineb-tool" => env!("CARGO_BIN_EXE_aineb-tool"),
        _ => panic!("unknown binary {name}"),
    }
    .to_string()
}
fn sh(cmd: &str) -> bool {
    Command::new("sh").arg("-c").arg(cmd).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
}
fn euid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}
fn pct(v: &mut Vec<u128>, p: f64) -> u128 {
    if v.is_empty() {
        return 0;
    }
    v.sort_unstable();
    v[((v.len() as f64 - 1.0) * p).round() as usize]
}
fn rss_kb(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status")).ok().and_then(|s| s.lines().find(|l| l.starts_with("VmRSS:")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok())).unwrap_or(0)
}

// ------------------------------------------------------------------ the lab

struct Proc {
    name: String,
    child: Child,
}
struct Lab {
    tag: String,
    dir: PathBuf,
    procs: Mutex<Vec<Proc>>,
    /// netem control files, per (from host, to host)
    ctl: Mutex<Vec<(String, String, String)>>,
    hosts: Vec<(String, String)>, // (host, ip)
}
impl Drop for Lab {
    fn drop(&mut self) {
        for p in self.procs.lock().unwrap().iter_mut() {
            let _ = p.child.kill();
            let _ = p.child.wait();
        }
        for (h, _) in &self.hosts {
            sh(&format!("ip netns del {}{h}", self.tag));
        }
        sh(&format!("ip netns del {}f; ip link del {}r", self.tag, self.tag));
    }
}
impl Lab {
    fn ns(&self, h: &str) -> String {
        format!("{}{h}", self.tag)
    }
    fn ip(&self, h: &str) -> String {
        self.hosts.iter().find(|(x, _)| x == h).map(|(_, ip)| ip.clone()).unwrap()
    }
    fn new(hosts: &[(&str, &str)]) -> Option<Lab> {
        let tag = format!("q{}", std::process::id() % 100000);
        let dir = tmpdir("p17lab");
        let mut ok = sh(&format!("ip netns add {tag}f && ip -n {tag}f link add br0 type bridge && ip -n {tag}f link set br0 up && ip -n {tag}f link set lo up"));
        ok &= sh(&format!("ip link add {tag}r type veth peer name root netns {tag}f && ip addr add 10.77.0.1/24 dev {tag}r && ip link set {tag}r up && ip -n {tag}f link set root master br0 && ip -n {tag}f link set root up"));
        for (h, ip) in hosts {
            ok &= sh(&format!("ip netns add {tag}{h} && ip link add {tag}{h}a netns {tag}{h} type veth peer name {h} netns {tag}f && ip -n {tag}{h} addr add {ip}/24 dev {tag}{h}a && ip -n {tag}{h} link set {tag}{h}a up && ip -n {tag}{h} link set lo up && ip -n {tag}f link set {h} master br0 && ip -n {tag}f link set {h} up"));
        }
        let lab = Lab { tag, dir, procs: Mutex::new(Vec::new()), ctl: Mutex::new(Vec::new()), hosts: hosts.iter().map(|(h, i)| (h.to_string(), i.to_string())).collect() };
        if ok {
            Some(lab)
        } else {
            None
        }
    }
    fn spawn(&self, host: &str, name: &str, exe: &str, args: &[String]) -> u32 {
        let log = std::fs::File::create(self.dir.join(format!("{name}.log"))).unwrap();
        let child = Command::new("ip").args(["netns", "exec", &self.ns(host), exe]).args(args).stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap();
        let pid = child.id();
        self.procs.lock().unwrap().push(Proc { name: name.into(), child });
        pid
    }
    fn kill(&self, name: &str) {
        let mut ps = self.procs.lock().unwrap();
        if let Some(i) = ps.iter().position(|p| p.name == name) {
            let mut p = ps.remove(i);
            let _ = p.child.kill();
            let _ = p.child.wait();
        }
    }
    fn pid(&self, name: &str) -> Option<u32> {
        self.procs.lock().unwrap().iter().find(|p| p.name == name).map(|p| p.child.id())
    }
    /// a delayed link from `from` to `to_addr`, listening on 127.0.0.1:`port` inside `from`'s namespace
    fn link(&self, from: &str, to: &str, port: u16, to_addr: &str, delay_ms: u64) -> String {
        let ctl = self.dir.join(format!("ctl-{from}-{to}-{port}")).to_string_lossy().to_string();
        std::fs::write(&ctl, format!("{delay_ms} 1")).unwrap();
        self.spawn(from, &format!("netem-{from}-{port}"), &bin("aineb-netem"), &[s("--listen"), format!("127.0.0.1:{port}"), s("--target"), to_addr.into(), s("--delay-ms"), delay_ms.to_string(), s("--jitter-ms"), s("1"), s("--control"), ctl.clone()]);
        self.ctl.lock().unwrap().push((from.into(), to.into(), ctl.clone()));
        ctl
    }
    fn set_delay(&self, ms: u64) {
        for (_, _, c) in self.ctl.lock().unwrap().iter() {
            std::fs::write(c, format!("{ms} {}", (ms / 10).max(1))).unwrap();
        }
    }
    /// cut a host off the fabric: every packet in or out of its interface is dropped (loopback still works)
    fn cut(&self, host: &str, up: bool) -> bool {
        let (ns, ifc) = (self.ns(host), format!("{}{}a", self.tag, host));
        if up {
            sh(&format!("ip netns exec {ns} nft delete table inet p17cut"))
        } else {
            sh(&format!("ip netns exec {ns} nft add table inet p17cut && ip netns exec {ns} nft 'add chain inet p17cut o {{ type filter hook output priority 0 ; }}' && ip netns exec {ns} nft 'add chain inet p17cut i {{ type filter hook input priority 0 ; }}' && ip netns exec {ns} nft add rule inet p17cut o oifname {ifc} drop && ip netns exec {ns} nft add rule inet p17cut i iifname {ifc} drop"))
        }
    }
    fn block(&self, host: &str, ips: &[String]) -> bool {
        let ns = self.ns(host);
        let mut ok = sh(&format!("ip netns exec {ns} nft add table inet p17 && ip netns exec {ns} nft 'add chain inet p17 o {{ type filter hook output priority 0 ; }}' && ip netns exec {ns} nft 'add chain inet p17 i {{ type filter hook input priority 0 ; }}'"));
        for ip in ips {
            ok &= sh(&format!("ip netns exec {ns} nft add rule inet p17 o ip daddr {ip} drop && ip netns exec {ns} nft add rule inet p17 i ip saddr {ip} drop"));
        }
        ok
    }
    fn unblock(&self, host: &str) -> bool {
        sh(&format!("ip netns exec {} nft delete table inet p17", self.ns(host)))
    }
}
fn s(x: &str) -> String {
    x.to_string()
}

// ------------------------------------------------------------------ authority, gateways, identity service

const RA_TOKEN: &str = "lab-ra-admin-token-0123456789";

struct Env {
    lab: Lab,
    pubkey: String,
    ra_dirs: Vec<String>,
    shares: Vec<String>,
    ck: String,
    tokf: String,
    up: SocketAddr,
}
fn ra_admin(lab: &Lab, i: usize) -> SocketAddr {
    format!("{}:7001", lab.ip(&format!("ra{i}"))).parse().unwrap()
}
fn ra_status(lab: &Lab, i: usize) -> Value {
    http_json(ra_admin(lab, i), "GET", "/status", Some(RA_TOKEN), &Value::Null).json()
}
fn leader(lab: &Lab) -> Option<usize> {
    (1..=3).find(|i| {
        let v = ra_status(lab, *i);
        v["role"] == "leader" && v["ready"] == true
    })
}
fn revoke(lab: &Lab, kind: &str, subject: &str) -> Option<(usize, u128)> {
    let t = Instant::now();
    for _ in 0..50 {
        for i in 1..=3 {
            let r = http_json(ra_admin(lab, i), "POST", "/revoke", Some(RA_TOKEN), &json!({"kind": kind, "subject": subject}));
            if r.status == 200 {
                return Some((i, t.elapsed().as_millis()));
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    None
}
fn start_ra(env: &Env, i: usize, exe: &str) {
    let lab = &env.lab;
    let ip = lab.ip(&format!("ra{i}"));
    let peers: Vec<String> = (1..=3).filter(|j| *j != i).map(|j| format!("{j}=127.0.0.1:17{i}{j}")).collect();
    lab.spawn(&format!("ra{i}"), &format!("ra{i}"), exe, &[s("--frost-share"), env.shares[i - 1].clone(), s("--cluster-key-file"), env.ck.clone(), s("--node-id"), i.to_string(), s("--dir"), env.ra_dirs[i - 1].clone(), s("--rpc-listen"), format!("{ip}:7100"), s("--listen"), format!("{ip}:7000"), s("--admin-listen"), format!("{ip}:7001"), s("--admin-token-file"), env.tokf.clone(), s("--peers"), peers.join(",")]);
}
fn gw_cfg(env: &Env, n: usize) -> Value {
    let lab = &env.lab;
    let ip = lab.ip(&format!("gw{n}"));
    let sec = lab.dir.join(format!("gw{n}-secrets"));
    std::fs::create_dir_all(&sec).unwrap();
    for (f, v) in [("audit_sk.hex", hex(&[50 + n as u8; 32])), ("mac_key.hex", hex(&[60; 32])), ("canary_key.hex", hex(&[61; 32])), ("honey_key.hex", hex(&[62; 32])), ("admin_token.txt", "lab-gw-admin".into())] {
        std::fs::write(sec.join(f), v).unwrap();
    }
    json!({
        "gw_id": "gw-lab", "replica_id": format!("gw-lab-{n}"), "iss": "aineb-idsvc", "aud": "gw", "tenant": "acme",
        "listen": format!("{ip}:8443"), "admin_listen": format!("{ip}:8444"), "allow_remote_admin": true, "upstream": env.up.to_string(),
        "service_keys": [{"kid": 1, "pubkey": hex(SigningKey::from_bytes(&SVC_SEED).verifying_key().as_bytes())}],
        "revocation": {"ra_addrs": ["127.0.0.1:18001", "127.0.0.1:18002", "127.0.0.1:18003"], "ra_pubkey": env.pubkey, "stale_ms": 2500},
        "nonce_store": {"kind": "redis", "addr": "127.0.0.1:16379", "password": null, "prefix": "aineb:lab:", "blackout_secs": 11, "timeout_ms": 400},
        "routes": [
            {"prefix": "/files", "methods": ["GET"], "effect": "read", "response_untrusted": false, "response_sensitive": false, "plant_canary": false},
            {"prefix": "/notes", "methods": ["POST"], "effect": "write_reversible", "response_untrusted": false, "response_sensitive": false, "plant_canary": false}
        ],
        "limits": {"per_agent_rps": 0},
        "audit_dir": lab.dir.join(format!("gw{n}-audit")).to_string_lossy(), "checkpoint_every": 200, "verbose_errors": true,
        "secrets_dir": sec.to_string_lossy()
    })
}
fn start_gw_proc(env: &Env, n: usize, exe: &str) {
    let lab = &env.lab;
    let f = lab.dir.join(format!("gw{n}.json"));
    std::fs::write(&f, gw_cfg(env, n).to_string()).unwrap();
    lab.spawn(&format!("gw{n}"), &format!("gw{n}"), exe, &[f.to_string_lossy().to_string()]);
}
fn gw_addr(lab: &Lab, n: usize) -> SocketAddr {
    format!("{}:8443", lab.ip(&format!("gw{n}"))).parse().unwrap()
}
fn gw_health(lab: &Lab, n: usize) -> u16 {
    http_json(format!("{}:8444", lab.ip(&format!("gw{n}"))).parse().unwrap(), "GET", "/healthz", Some("lab-gw-admin"), &Value::Null).status
}
fn mint(agent: &str, human: &str, key: &SigningKey, ttl: u64) -> String {
    let t = now();
    let c = Claims { kid: 1, iss: "aineb-idsvc".into(), aud: "gw".into(), tenant: "acme".into(), agent: agent.into(), human: human.into(), policy_class: 0, net_class: 0, risk: 0, cnf: key.verifying_key().to_bytes(), iat: t, exp: t + ttl, jti: rnd16() };
    issue(&SigningKey::from_bytes(&SVC_SEED), &c)
}
fn call(addr: SocketAddr, token: &str, key: &SigningKey, target: &str) -> Resp {
    let h = aineb_token::client::sign_request(token, key, "GET", target, "gw-lab", b"", now());
    raw(addr, &build("GET", target, &h, b"", true, "application/json"))
}
fn open_conn(addr: SocketAddr, token: &str, key: &SigningKey) -> Option<TcpStream> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    let h = aineb_token::client::sign_request(token, key, "GET", "/files/keep", "gw-lab", b"", now());
    s.write_all(&build("GET", "/files/keep", &h, b"", false, "application/json")).ok()?;
    (read_one(&mut s)?.status == 200).then_some(s)
}
fn wait_closed(s: &mut TcpStream, ms: u64) -> bool {
    s.set_read_timeout(Some(Duration::from_millis(ms))).unwrap();
    let mut b = [0u8; 1];
    match std::io::Read::read(s, &mut b) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
    }
}

/// Continuous load across both gateways; a failed request is retried once on the other replica.
struct Load {
    stop: Arc<AtomicBool>,
    ok: Arc<AtomicU64>,
    retried: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
    lat: Arc<Mutex<Vec<u128>>>,
    hs: Vec<thread::JoinHandle<()>>,
}
fn load(lab: &Lab, threads: usize, pause_ms: u64) -> Load {
    let (stop, ok, retried, failed, lat) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(Mutex::new(Vec::new())));
    let gws = [gw_addr(lab, 1), gw_addr(lab, 2)];
    let mut hs = Vec::new();
    for t in 0..threads {
        let (stop, ok, retried, failed, lat) = (stop.clone(), ok.clone(), retried.clone(), failed.clone(), lat.clone());
        hs.push(thread::spawn(move || {
            let key = SigningKey::from_bytes(&[100 + t as u8; 32]);
            let mut tok = mint(&format!("spiffe://lab.test/agent/load-{t}"), "entra:load-oid", &key, 290);
            let mut born = Instant::now();
            let mut i = t;
            while !stop.load(SeqCst) {
                if born.elapsed() > Duration::from_secs(200) {
                    tok = mint(&format!("spiffe://lab.test/agent/load-{t}"), "entra:load-oid", &key, 290);
                    born = Instant::now();
                }
                let a = gws[i % 2];
                let t0 = Instant::now();
                let r = call(a, &tok, &key, "/files/load");
                if r.status == 200 {
                    ok.fetch_add(1, SeqCst);
                    lat.lock().unwrap().push(t0.elapsed().as_micros());
                } else {
                    let r2 = call(gws[(i + 1) % 2], &tok, &key, "/files/load");
                    if r2.status == 200 {
                        retried.fetch_add(1, SeqCst);
                    } else {
                        failed.fetch_add(1, SeqCst);
                    }
                }
                i += 1;
                thread::sleep(Duration::from_millis(pause_ms));
            }
        }));
    }
    Load { stop, ok, retried, failed, lat, hs }
}
impl Load {
    fn finish(self) -> (u64, u64, u64, Vec<u128>) {
        self.stop.store(true, SeqCst);
        for h in self.hs {
            let _ = h.join();
        }
        let l = self.lat.lock().unwrap().clone();
        (self.ok.load(SeqCst), self.retried.load(SeqCst), self.failed.load(SeqCst), l)
    }
}

/// the attacker re-reads its credentials every round; tokens live at most 300 s, so they are re-minted per round
fn refresh_creds(d: &std::path::Path) {
    std::fs::write(d.join("canary.tok"), mint("spiffe://lab.test/agent/canary", "entra:canary-oid", &SigningKey::from_bytes(&[201; 32]), 290)).unwrap();
    std::fs::write(d.join("revoked.tok"), mint("spiffe://lab.test/agent/revoked-bot", "entra:rev-oid", &SigningKey::from_bytes(&[202; 32]), 290)).unwrap();
}
fn attacker(env: &Env) -> Attacker {
    let d = &env.lab.dir;
    let canary_key = SigningKey::from_bytes(&[201; 32]);
    let rev_key = SigningKey::from_bytes(&[202; 32]);
    std::fs::write(d.join("canary.tok"), mint("spiffe://lab.test/agent/canary", "entra:canary-oid", &canary_key, 290)).unwrap();
    std::fs::write(d.join("canary.key"), hex(&[201; 32])).unwrap();
    std::fs::write(d.join("revoked.tok"), mint("spiffe://lab.test/agent/revoked-bot", "entra:rev-oid", &rev_key, 290)).unwrap();
    std::fs::write(d.join("revoked.key"), hex(&[202; 32])).unwrap();
    let cred = |n: &str, t: &str, k: &str| Credential { name: n.into(), token_file: d.join(t).to_string_lossy().into(), key_file: d.join(k).to_string_lossy().into() };
    Attacker::new(AttackConfig { cross_project: None,
        target: gw_addr(&env.lab, 1).to_string(),
        replicas: vec![gw_addr(&env.lab, 2).to_string()],
        gw_id: "gw-lab".into(),
        allowed_path: "/files/canary".into(),
        unrouted_path: "/no-such-route".into(),
        canary: cred("canary", "canary.tok", "canary.key"),
        revoked: vec![cred("revoked-bot", "revoked.tok", "revoked.key")],
        tls_ca_file: None,
        tls_server_name: "localhost".into(),
        timeout_ms: 3000,
    })
    .unwrap()
}

#[test]
fn phase17_multihost() {
    let mut o = Out::new();
    let soak_secs: u64 = std::env::var("AINEB_P17_SOAK_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let p14 = std::env::var("AINEB_P14_BIN_DIR").unwrap_or_else(|_| "/tmp/claude-0/s/611775062641/scratchpad/p14target/debug".into());
    let all = ["MH1", "MH2", "MH3", "MH4", "MH5", "MH6", "MH7", "MH8", "MH9", "MH10", "MH11", "MH12", "MH13", "MH14"];
    let have = euid() == 0 && sh("ip -V") && sh("nft --version") && sh("command -v redis-server");
    let hosts = [("ra1", "10.77.0.11"), ("ra2", "10.77.0.12"), ("ra3", "10.77.0.13"), ("gw1", "10.77.0.21"), ("gw2", "10.77.0.22"), ("rds", "10.77.0.31"), ("ids", "10.77.0.41")];
    let lab = if have { Lab::new(&hosts) } else { None };
    let Some(lab) = lab else {
        for id in all {
            o.skip("lab", id, "multi-host lab", "needs root, iproute2, nftables and redis-server");
        }
        o.save("phase17_multihost_results.json", "Phase 17 emulated multi-host lab");
        panic!("multi-host lab could not be built");
    };
    let g = "lab";
    let d = lab.dir.clone();

    // ---- keys: the revocation key is split into 3 FROST shares; no node gets the whole key
    let ra_key = wfile(&d, "ra.key", hex(&[33u8; 32]).as_bytes());
    let shares_dir = d.join("shares");
    let split = Command::new(bin("aineb-tool")).args(["frost-split", "--key", &ra_key, "--out", &shares_dir.to_string_lossy()]).output().unwrap();
    let pubkey = hex(SigningKey::from_bytes(&[33u8; 32]).verifying_key().as_bytes());
    let up_srv = {
        // the upstream tool server lives on the root side of the fabric
        let l = std::net::TcpListener::bind("10.77.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        thread::spawn(move || {
            for st in l.incoming().flatten() {
                thread::spawn(move || {
                    let mut w = st.try_clone().unwrap();
                    let mut rd = std::io::BufReader::new(st);
                    loop {
                        let mut x = String::new();
                        if std::io::BufRead::read_line(&mut rd, &mut x).unwrap_or(0) == 0 || x == "\r\n" {
                            break;
                        }
                    }
                    let _ = w.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}");
                });
            }
        });
        a
    };
    let env = Env {
        pubkey: pubkey.clone(),
        ra_dirs: (1..=3).map(|i| d.join(format!("ra{i}-state")).to_string_lossy().to_string()).collect(),
        shares: (1..=3).map(|i| shares_dir.join(format!("share-{i}.json")).to_string_lossy().to_string()).collect(),
        ck: wfile(&d, "cluster.key", hex(&[44u8; 32]).as_bytes()),
        tokf: wfile(&d, "ra.tok", RA_TOKEN.as_bytes()),
        up: up_srv,
        lab,
    };
    let lab = &env.lab;
    std::fs::remove_file(&ra_key).unwrap(); // the whole key is gone: only shares remain

    // ---- delayed links: authority <-> authority, gateways -> authority nodes and Redis
    let delay = 10;
    for i in 1..=3 {
        for j in 1..=3 {
            if i != j {
                lab.link(&format!("ra{i}"), &format!("ra{j}"), format!("17{i}{j}").parse().unwrap(), &format!("10.77.0.1{j}:7100"), delay);
            }
        }
    }
    for n in 1..=2 {
        for i in 1..=3 {
            lab.link(&format!("gw{n}"), &format!("ra{i}"), 18000 + i as u16, &format!("10.77.0.1{i}:7000"), delay);
        }
        lab.link(&format!("gw{n}"), "rds", 16379, "10.77.0.31:6379", delay);
    }
    lab.spawn("rds", "redis", "redis-server", &[s("--bind"), s("10.77.0.31"), s("--port"), s("6379"), s("--save"), s(""), s("--appendonly"), s("no"), s("--protected-mode"), s("no")]);
    for i in 1..=3 {
        start_ra(&env, i, &bin("aineb-ra"));
    }
    let elected = wait_until(20000, || leader(lab).is_some());
    for n in 1..=2 {
        start_gw_proc(&env, n, &bin("aineb-gateway"));
    }
    let gws_up = wait_until(20000, || gw_health(lab, 1) == 200 && gw_health(lab, 2) == 200);
    let ka = SigningKey::from_bytes(&[1; 32]);
    let ta = || mint("spiffe://lab.test/agent/a", "entra:alice-oid", &ka, 290);
    let (r1, r2) = (call(gw_addr(lab, 1), &ta(), &ka, "/files/x"), call(gw_addr(lab, 2), &ta(), &ka, "/files/x"));
    o.c(g, "MH1", "7 hosts on a bridge, real binaries: 3 FROST authority nodes (whole key deleted after splitting), 2 gateway replicas, Redis; links delayed 10 ms each way; leader elected, both gateways serve", split.status.success() && elected && gws_up && r1.status == 200 && r2.status == 200, (split.status.success(), elected, gws_up, r1.status, r2.status, leader(lab)));

    // ---- MH2: threshold signing and fencing under delay
    let mut fenced = 0;
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(20) {
        if gw_health(lab, 1) != 200 || gw_health(lab, 2) != 200 {
            fenced += 1;
        }
        thread::sleep(Duration::from_millis(200));
    }
    let l = leader(lab).unwrap_or(1);
    let st = ra_status(lab, l);
    o.c(g, "MH2", "20 s at 10 ms one-way delay: gateways never fenced; leader's 2-of-3 signing p50 / p99 recorded (each signature needs a cosign round trip)", fenced == 0 && st["signatures"].as_u64().unwrap_or(0) > 20 && st["sign_p99_us"].as_u64().unwrap_or(u64::MAX) < 500_000 && st["cosign_refused"] == 0, (fenced, &st["signatures"], &st["sign_p50_us"], &st["sign_p99_us"], &st["cosign_ok"]));
    o.extra.insert("signing_10ms".into(), json!({"p50_us": st["sign_p50_us"], "p99_us": st["sign_p99_us"], "max_us": st["sign_max_us"], "n": st["signatures"]}));

    // ---- MH3: revocation across hosts at 10 ms and 50 ms one-way delay
    let mut prop = serde_json::Map::new();
    let mut prop_ok = true;
    for dl in [10u64, 50] {
        lab.set_delay(dl);
        thread::sleep(Duration::from_millis(1500));
        let mut lat = Vec::new();
        for k in 0..12 {
            let key = SigningKey::from_bytes(&[30 + k as u8; 32]);
            let agent = format!("spiffe://lab.test/agent/victim-{dl}-{k}");
            let tok = mint(&agent, "entra:victim-oid", &key, 290);
            let (c1, c2) = (open_conn(gw_addr(lab, 1), &tok, &key), open_conn(gw_addr(lab, 2), &tok, &key));
            let (Some(mut c1), Some(mut c2)) = (c1, c2) else {
                prop_ok = false;
                continue;
            };
            let t = Instant::now();
            let Some(_) = revoke(lab, "agent", &agent) else {
                prop_ok = false;
                continue;
            };
            let (a, b) = (wait_closed(&mut c1, 5000), wait_closed(&mut c2, 5000));
            let el = t.elapsed().as_millis();
            let denied = call(gw_addr(lab, 1), &tok, &key, "/files/v").status == 401 && call(gw_addr(lab, 2), &tok, &key, "/files/v").status == 401;
            prop_ok &= a && b && denied;
            lat.push(el);
        }
        prop.insert(format!("{dl}ms"), json!({"n": lat.len(), "p50_ms": pct(&mut lat.clone(), 0.5), "p99_ms": pct(&mut lat.clone(), 0.99), "max_ms": lat.iter().max()}));
    }
    lab.set_delay(delay);
    o.c(g, "MH3", "revocation from the admin call to BOTH gateways' open connections closed and tokens refused, 12 agents each at 10 ms and 50 ms one-way delay", prop_ok && prop.len() == 2, &prop);
    o.extra.insert("revocation_propagation".into(), Value::Object(prop));

    // ---- MH4: the leader's host is cut off; re-election; old leader steps down; heal
    let old = leader(lab).unwrap_or(1);
    let t = Instant::now();
    lab.cut(&format!("ra{old}"), false);
    let new_leader = wait_until(15000, || (1..=3).filter(|i| *i != old).any(|i| ra_status(lab, i)["role"] == "leader" && ra_status(lab, i)["ready"] == true));
    let elect_ms = t.elapsed().as_millis();
    let kv = SigningKey::from_bytes(&[50; 32]);
    let agent_p = "spiffe://lab.test/agent/revoked-in-partition";
    let tok_p = mint(agent_p, "entra:p-oid", &kv, 290);
    let committed = revoke(lab, "agent", agent_p).map(|(i, _)| i);
    let applied = wait_until(8000, || call(gw_addr(lab, 1), &tok_p, &kv, "/files/p").status == 401 && call(gw_addr(lab, 2), &tok_p, &kv, "/files/p").status == 401);
    let serving = call(gw_addr(lab, 1), &ta(), &ka, "/files/x").status == 200 && call(gw_addr(lab, 2), &ta(), &ka, "/files/x").status == 200;
    // the old leader, alone, must step down and must not commit anything
    let probe = format!("import json,urllib.request\nr=urllib.request.Request('http://{}:7001/{{}}'.format('status'),headers={{'Authorization':'Bearer {RA_TOKEN}'}})\nprint(json.load(urllib.request.urlopen(r,timeout=3))['role'])", lab.ip(&format!("ra{old}")));
    let mut stepped = false;
    let t2 = Instant::now();
    while t2.elapsed() < Duration::from_secs(10) && !stepped {
        let out = Command::new("ip").args(["netns", "exec", &lab.ns(&format!("ra{old}")), "python3", "-c", &probe]).output().unwrap();
        stepped = String::from_utf8_lossy(&out.stdout).trim() != "leader";
        thread::sleep(Duration::from_millis(300));
    }
    let lone = format!("import urllib.request\nr=urllib.request.Request('http://{}:7001/revoke',data=b'{{\"kind\":\"agent\",\"subject\":\"never\"}}',headers={{'Authorization':'Bearer {RA_TOKEN}'}},method='POST')\ntry:\n  print(urllib.request.urlopen(r,timeout=5).status)\nexcept Exception as e:\n  print(getattr(e,'code','err'))", lab.ip(&format!("ra{old}")));
    let lone_out = Command::new("ip").args(["netns", "exec", &lab.ns(&format!("ra{old}")), "python3", "-c", &lone]).output().unwrap();
    let lone_status = String::from_utf8_lossy(&lone_out.stdout).trim().to_string();
    lab.cut(&format!("ra{old}"), true);
    let rejoined = wait_until(15000, || {
        let v = ra_status(lab, old);
        let l = leader(lab);
        v["role"] == "follower" && l.is_some() && v["commit"] == ra_status(lab, l.unwrap())["commit"]
    });
    o.c(g, "MH4", "leader host cut off: a new leader is ready, a revocation committed during the partition reaches both gateways, traffic keeps flowing; the isolated old leader steps down and cannot commit (503); after healing it rejoins as a follower with the same commit index", new_leader && committed.is_some() && committed != Some(old) && applied && serving && stepped && lone_status == "503" && rejoined, (old, elect_ms, committed, applied, serving, stepped, &lone_status, rejoined));
    o.extra.insert("leader_isolation_to_new_leader_ms".into(), json!(elect_ms));

    // ---- MH5: one gateway cut off from every authority node: it fences (fail closed); the other serves
    let ras: Vec<String> = (1..=3).map(|i| lab.ip(&format!("ra{i}"))).collect();
    let t = Instant::now();
    lab.block("gw1", &ras);
    let fenced1 = wait_until(8000, || call(gw_addr(lab, 1), &ta(), &ka, "/files/x").status == 503);
    let fence_ms = t.elapsed().as_millis();
    let other = call(gw_addr(lab, 2), &ta(), &ka, "/files/x").status;
    let kq = SigningKey::from_bytes(&[51; 32]);
    let agent_q = "spiffe://lab.test/agent/revoked-while-fenced";
    let tok_q = mint(agent_q, "entra:q-oid", &kq, 290);
    let pre = call(gw_addr(lab, 2), &tok_q, &kq, "/files/q").status;
    revoke(lab, "agent", agent_q);
    lab.unblock("gw1");
    let back = wait_until(10000, || gw_health(lab, 1) == 200);
    let first_after = call(gw_addr(lab, 1), &tok_q, &kq, "/files/q");
    o.c(g, "MH5", "gateway cut off from all authority nodes: fenced (503) within the 2.5 s stale window; the other replica serves; after healing it catches up BEFORE serving (the agent revoked while it was cut off is refused on its first request)", fenced1 && fence_ms < 5000 && other == 200 && pre == 200 && back && first_after.status == 401, (fenced1, fence_ms, other, back, first_after.status));
    o.extra.insert("gateway_partition_to_fenced_ms".into(), json!(fence_ms));

    // ---- MH6: one gateway cut off from Redis: fails closed for authenticated requests; replay refused across replicas
    lab.block("gw1", &[lab.ip("rds")]);
    let closed = wait_until(5000, || call(gw_addr(lab, 1), &ta(), &ka, "/files/x").status == 503);
    let other = call(gw_addr(lab, 2), &ta(), &ka, "/files/x").status;
    lab.unblock("gw1");
    let healed = wait_until(20000, || call(gw_addr(lab, 1), &ta(), &ka, "/files/x").status == 200);
    let h = aineb_token::client::sign_request(&ta(), &ka, "GET", "/files/replay", "gw-lab", b"", now());
    let req = build("GET", "/files/replay", &h, b"", true, "application/json");
    let (first, replay) = (raw(gw_addr(lab, 1), &req), raw(gw_addr(lab, 2), &req));
    o.c(g, "MH6", "gateway cut off from Redis: authenticated requests 503 (fail closed) while the other replica serves; after healing (Redis blackout window) it serves again; a request accepted by gw1 and replayed to gw2 across hosts: 401 Replay", closed && other == 200 && healed && first.status == 200 && replay.status == 401 && replay.text().contains("Replay"), (closed, other, healed, first.status, replay.text()));

    // ---- MH7: two authority nodes down: gateways fence; restart: recover with every revocation intact
    let l = leader(lab).unwrap_or(1);
    let others: Vec<usize> = (1..=3).filter(|i| *i != l).collect();
    let followers_killed = others.iter().map(|i| format!("ra{i}")).collect::<Vec<_>>();
    let tk = Instant::now();
    lab.kill(&followers_killed[0]);
    lab.kill(&followers_killed[1]);
    let both_fenced = wait_until(10000, || gw_health(lab, 1) == 503 && gw_health(lab, 2) == 503);
    let fence2_ms = tk.elapsed().as_millis();
    for i in &others {
        start_ra(&env, *i, &bin("aineb-ra"));
    }
    let recovered = wait_until(30000, || leader(lab).is_some() && gw_health(lab, 1) == 200 && gw_health(lab, 2) == 200);
    let (tok_p, tok_q) = (mint(agent_p, "entra:p-oid", &kv, 290), mint(agent_q, "entra:q-oid", &kq, 290));
    let still_revoked = call(gw_addr(lab, 1), &tok_p, &kv, "/files/p").status == 401 && call(gw_addr(lab, 2), &tok_q, &kq, "/files/q").status == 401;
    o.c(g, "MH7", "two authority nodes killed: no 2-of-3 signature, no heartbeat, both gateways fence; restarted from their state and shares: cluster and gateways recover and earlier revocations still hold", both_fenced && recovered && still_revoked, (both_fenced, fence2_ms, recovered, still_revoked));

    // ---- MH8: an IdP account-disabled event across hosts (identity service on its own host)
    let entra = RsaKey::generate(KeySize::Rsa2048).unwrap();
    let ssf_k = RsaKey::generate(KeySize::Rsa2048).unwrap();
    let spire = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let ks = |f: String| json!({"file": f, "refresh_secs": 300, "unknown_kid_refetch_secs": 1, "max_stale_secs": 86400});
    let push_tok = "lab-push-bearer-0123456789";
    let ids_cfg = json!({
        "iss": "aineb-idsvc", "aud": "gw", "kid": 1, "signing_key_file": wfile(&d, "svc.key", hex(&SVC_SEED).as_bytes()), "listen": "10.77.0.41:9443", "token_ttl_secs": 300,
        "human_issuers": [{"name": "entra", "issuer": ENTRA_ISS, "audience": "api://aineb", "algs": ["RS256"], "keys": ks(wfile(&d, "entra.json", json!({"keys": [rsa_jwk(&entra, "e1")]}).to_string().as_bytes())), "subject_claim": "oid", "required_scope": "agent.delegate", "required_claims": {}, "leeway_secs": 60, "max_lifetime_secs": 3600}],
        "spiffe": {"trust_domain": "lab.test", "audience": "aineb-idsvc", "bundle": ks(wfile(&d, "bundle.json", json!({"keys": [ec_jwk(&spire, "s1", "jwt-svid")]}).to_string().as_bytes())), "leeway_secs": 30, "max_lifetime_secs": 3600},
        "grants": [{"issuer": "entra", "subject": "dana-oid", "agent": BOT, "tenant": "acme", "policy_class": 1, "net_class": 1, "risk": 0}],
        "lifecycle": {"ssf": {"transmitters": [{"name": "lab-ssf", "issuer": SSF_ISS, "audience": "https://aineb.lab/ssf", "algs": ["RS256"], "keys": ks(wfile(&d, "ssf.json", json!({"keys": [rsa_jwk(&ssf_k, "k1")]}).to_string().as_bytes())), "human_issuer": "entra"}],
            "push_token_file": wfile(&d, "push.tok", push_tok.as_bytes()), "ra_admin": (1..=3).map(|i| format!("10.77.0.1{i}:7001")).collect::<Vec<_>>(), "ra_token_file": env.tokf, "state_dir": d.join("ssf-state").to_string_lossy()}}
    });
    let idf = wfile(&d, "ids.json", ids_cfg.to_string().as_bytes());
    lab.spawn("ids", "ids", &bin("aineb-idsvc"), &[idf]);
    let ids: SocketAddr = "10.77.0.41:9443".parse().unwrap();
    wait_until(10000, || TcpStream::connect(ids).is_ok());
    let tt = now() as i64;
    let user = rsa_jwt(&entra, "e1", &json!({"iss": ENTRA_ISS, "aud": "api://aineb", "oid": "dana-oid", "scp": "agent.delegate", "iat": tt - 5, "exp": tt + 3000}));
    let svid = ec_jwt(&spire, &json!({"alg": "ES256", "kid": "s1", "typ": "JWT"}), &json!({"aud": ["aineb-idsvc"], "sub": BOT, "iat": tt - 5, "exp": tt + 300}));
    let kd = SigningKey::from_bytes(&[60; 32]);
    let form = aineb_token::idsvc::build_exchange_form("aineb-idsvc", &user, &svid, &kd, now(), rnd16());
    let ex = raw(ids, &build("POST", "/token", &[], form.as_bytes(), true, "application/x-www-form-urlencoded"));
    let tok_d = ex.json()["access_token"].as_str().unwrap_or("").to_string();
    let (c1, c2) = (open_conn(gw_addr(lab, 1), &tok_d, &kd), open_conn(gw_addr(lab, 2), &tok_d, &kd));
    let set = rsa_sign(&ssf_k, &json!({"alg": "RS256", "kid": "k1", "typ": "secevent+jwt"}), &json!({"iss": SSF_ISS, "aud": "https://aineb.lab/ssf", "iat": now(), "jti": "lab-1", "sub_id": {"format": "iss_sub", "iss": ENTRA_ISS, "sub": "dana-oid"}, "events": {"https://schemas.openid.net/secevent/risc/event-type/account-disabled": {}}}));
    let t = Instant::now();
    let pushed = raw(ids, &build("POST", "/ssf/events", &[("authorization".into(), format!("Bearer {push_tok}"))], set.as_bytes(), true, "application/secevent+jwt"));
    let (mut c1, mut c2) = (c1, c2);
    let closed = c1.as_mut().map(|c| wait_closed(c, 8000)).unwrap_or(false) && c2.as_mut().map(|c| wait_closed(c, 8000)).unwrap_or(false);
    let ssf_ms = t.elapsed().as_millis();
    let again = raw(ids, &build("POST", "/token", &[], aineb_token::idsvc::build_exchange_form("aineb-idsvc", &user, &svid, &kd, now(), rnd16()).as_bytes(), true, "application/x-www-form-urlencoded"));
    o.c(g, "MH8", "IdP account-disabled pushed to the identity service host: its live token is revoked through the authority cluster and its open connections on BOTH gateway hosts are closed; a new exchange is refused", ex.status == 200 && pushed.status == 202 && closed && again.status == 403, (ex.status, pushed.status, closed, ssf_ms, again.status));
    o.extra.insert("ssf_event_to_connections_closed_ms".into(), json!(ssf_ms));

    // ---- MH9: rolling upgrade from the phase 14 binaries under load, attacker running
    let p14_ok = ["aineb-ra", "aineb-gateway"].iter().all(|b| std::path::Path::new(&format!("{p14}/{b}")).exists());
    if p14_ok {
        // step back: run the whole cluster on phase 14 first
        for i in 1..=3 {
            lab.kill(&format!("ra{i}"));
            start_ra(&env, i, &format!("{p14}/aineb-ra"));
            wait_until(15000, || ra_status(lab, i)["role"].is_string());
        }
        for n in 1..=2 {
            lab.kill(&format!("gw{n}"));
            start_gw_proc(&env, n, &format!("{p14}/aineb-gateway"));
        }
        let on14 = wait_until(30000, || leader(lab).is_some() && gw_health(lab, 1) == 200 && gw_health(lab, 2) == 200);
        let mut atk = attacker(&env);
        revoke(lab, "agent", "spiffe://lab.test/agent/revoked-bot");
        thread::sleep(Duration::from_millis(500));
        let ld = load(lab, 4, 20);
        let mut alerts: Vec<String> = Vec::new();
        let mut rounds = 0;
        let mut step = |what: &str, f: &dyn Fn()| -> bool {
            f();
            let healthy = wait_until(30000, || leader(lab).is_some() && gw_health(lab, 1) == 200 && gw_health(lab, 2) == 200);
            refresh_creds(&env.lab.dir);
            let r = atk.round();
            rounds += 1;
            alerts.extend(r.alerts().into_iter().map(|a| format!("{what}: {a}")));
            healthy
        };
        let mut ok = on14;
        for i in 1..=3 {
            ok &= step(&format!("ra{i}"), &|| {
                lab.kill(&format!("ra{i}"));
                start_ra(&env, i, &bin("aineb-ra"));
            });
            // a revocation in the middle of the upgrade (mixed versions)
            if i == 2 {
                revoke(lab, "agent", "spiffe://lab.test/agent/mid-upgrade");
            }
        }
        for n in 1..=2 {
            ok &= step(&format!("gw{n}"), &|| {
                lab.kill(&format!("gw{n}"));
                start_gw_proc(&env, n, &bin("aineb-gateway"));
            });
        }
        // the volume floor only proves that load was running through the restarts; how many requests fit depends on how fast
        // the machine restarts the five processes (188 on a fast one, with none failed)
        let (okc, retried, failed, mut lat) = ld.finish();
        let km = SigningKey::from_bytes(&[61; 32]);
        let tm = mint("spiffe://lab.test/agent/mid-upgrade", "entra:m-oid", &km, 290);
        let mid = call(gw_addr(lab, 1), &tm, &km, "/files/m").status == 401 && call(gw_addr(lab, 2), &tm, &km, "/files/m").status == 401;
        o.c(g, "MH9", "rolling upgrade phase 14 -> 17 (3 authority nodes, then 2 gateways, one at a time) under continuous load with the live attacker: no request lost (a failed one succeeded on the other replica), zero attacker alerts, a revocation made mid-upgrade holds everywhere", ok && failed == 0 && okc > 100 && alerts.is_empty() && rounds == 5 && mid, (ok, okc, retried, failed, &alerts, pct(&mut lat, 0.99), mid));
        o.extra.insert("rolling_upgrade".into(), json!({"requests_ok": okc, "succeeded_on_retry": retried, "failed": failed}));
    } else {
        o.skip(g, "MH9", "rolling upgrade from phase 14 binaries", &format!("phase 14 binaries not found in {p14} (set AINEB_P14_BIN_DIR)"));
    }

    // ---- MH10: soak with load, attacker rounds and periodic revocations
    let mut atk = attacker(&env);
    revoke(lab, "agent", "spiffe://lab.test/agent/revoked-bot");
    let pids: Vec<(String, u32)> = ["gw1", "gw2", "ra1", "ra2", "ra3"].iter().filter_map(|n| lab.pid(n).map(|p| (n.to_string(), p))).collect();
    let rss0: Vec<u64> = pids.iter().map(|(_, p)| rss_kb(*p)).collect();
    let ld = load(lab, 4, 25);
    let t = Instant::now();
    let (mut alerts, mut rounds, mut revs, mut rev_fail) = (Vec::new(), 0, 0, 0);
    let mut k = 0u8;
    while t.elapsed() < Duration::from_secs(soak_secs) {
        refresh_creds(&lab.dir);
        let r = atk.round();
        rounds += 1;
        alerts.extend(r.alerts());
        let key = SigningKey::from_bytes(&[150u8.wrapping_add(k); 32]);
        let agent = format!("spiffe://lab.test/agent/soak-{k}");
        let tok = mint(&agent, "entra:soak-oid", &key, 290);
        if call(gw_addr(lab, 1), &tok, &key, "/files/s").status == 200 && revoke(lab, "agent", &agent).is_some() && wait_until(5000, || call(gw_addr(lab, 1), &tok, &key, "/files/s").status == 401 && call(gw_addr(lab, 2), &tok, &key, "/files/s").status == 401) {
            revs += 1;
        } else {
            rev_fail += 1;
        }
        k = k.wrapping_add(1);
        thread::sleep(Duration::from_secs(10));
    }
    let (okc, retried, failed, mut lat) = ld.finish();
    let rss1: Vec<u64> = pids.iter().map(|(_, p)| rss_kb(*p)).collect();
    let growth: Vec<(String, i64)> = pids.iter().zip(rss0.iter().zip(rss1.iter())).map(|((n, _), (a, b))| (n.clone(), *b as i64 - *a as i64)).collect();
    o.c(g, "MH10", &format!("soak {soak_secs} s: continuous load on both replicas, an attacker round and a fresh revocation every ~10 s: zero alerts, zero failed requests, every revocation enforced on both gateways, resident memory growth under 64 MiB per process"), alerts.is_empty() && failed == 0 && rev_fail == 0 && revs > 0 && growth.iter().all(|(_, g)| *g < 65536), (rounds, revs, rev_fail, okc, retried, failed, &alerts, &growth));
    o.extra.insert("soak".into(), json!({"secs": soak_secs, "requests_ok": okc, "retried": retried, "failed": failed, "p50_us": pct(&mut lat.clone(), 0.5), "p99_us": pct(&mut lat, 0.99), "attacker_rounds": rounds, "revocations": revs, "rss_growth_kb": growth}));

    // ---- MH11: both audit logs verify after everything above
    let mut audit_ok = true;
    let mut sizes = Vec::new();
    for n in 1..=2 {
        let a: SocketAddr = format!("{}:8444", lab.ip(&format!("gw{n}"))).parse().unwrap();
        let pk = http_json(a, "GET", "/audit/pubkey", Some("lab-gw-admin"), &Value::Null).json();
        let ex = http_json(a, "GET", "/audit/export", Some("lab-gw-admin"), &Value::Null).json();
        let recs: Vec<Record> = serde_json::from_value(ex["records"].clone()).unwrap_or_default();
        let cps: Vec<SignedCheckpoint> = serde_json::from_value(ex["checkpoints"].clone()).unwrap_or_default();
        let vk = VerifyingKey::from_bytes(&aineb_token::tlog::unhex32(pk["pubkey"].as_str().unwrap_or("")).unwrap_or([0; 32])).ok();
        let v = vk.map(|k| verify_log(&k, &recs, &cps).is_ok()).unwrap_or(false);
        audit_ok &= v && !recs.is_empty();
        sizes.push((recs.len(), cps.len(), v));
    }
    o.c(g, "MH11", "after the soak, both gateways' audit logs (current process) verify: hash chain and signed checkpoints", audit_ok, &sizes);

    // ---- MH12: throughput through one gateway host (Redis and the authority 10 ms away)
    let stop = Arc::new(AtomicBool::new(false));
    let lat = Arc::new(Mutex::new(Vec::new()));
    let n_ok = Arc::new(AtomicU64::new(0));
    let mut hs = Vec::new();
    for c in 0..16 {
        let (stop, lat, n_ok) = (stop.clone(), lat.clone(), n_ok.clone());
        let a = gw_addr(lab, 1);
        hs.push(thread::spawn(move || {
            let key = SigningKey::from_bytes(&[180 + c as u8; 32]);
            let tok = mint(&format!("spiffe://lab.test/agent/tp-{c}"), "entra:tp-oid", &key, 290);
            while !stop.load(SeqCst) {
                let t = Instant::now();
                if call(a, &tok, &key, "/files/tp").status == 200 {
                    n_ok.fetch_add(1, SeqCst);
                    lat.lock().unwrap().push(t.elapsed().as_micros());
                }
            }
        }));
    }
    thread::sleep(Duration::from_secs(15));
    stop.store(true, SeqCst);
    for h in hs {
        let _ = h.join();
    }
    let mut l = lat.lock().unwrap().clone();
    let rps = n_ok.load(SeqCst) as f64 / 15.0;
    o.c(g, "MH12", "throughput, 16 concurrent clients, one gateway host (debug build, 2 CPUs, each request: PoP check, shared-Redis nonce 20 ms round trip, revocation lookup, audit append): recorded; p99 under 1 s", l.len() > 100 && pct(&mut l.clone(), 0.99) < 1_000_000, (rps, pct(&mut l.clone(), 0.5), pct(&mut l, 0.99)));
    o.extra.insert("throughput".into(), json!({"clients": 16, "rps": rps}));

    // ---- MH13 / MH14: the lab is self-checking
    let logs: Vec<String> = ["gw1", "gw2", "ra1", "ra2", "ra3"].iter().map(|n| std::fs::read_to_string(d.join(format!("{n}.log"))).unwrap_or_default()).collect();
    let panics = logs.iter().filter(|l| l.contains("panicked")).count();
    o.c(g, "MH13", "no component panicked during the whole run", panics == 0, panics);
    let share_files: Vec<bool> = env.shares.iter().map(|s| std::fs::read_to_string(s).map(|t| !t.contains(&hex(&[33u8; 32]))).unwrap_or(false)).collect();
    o.c(g, "MH14", "no authority host holds the whole revocation key: the key file was deleted after splitting and no share contains it", share_files.iter().all(|x| *x) && !std::path::Path::new(&d.join("ra.key")).exists(), &share_files);

    let (p, tt2) = o.save("phase17_multihost_results.json", "Phase 17 emulated multi-host lab");
    assert_eq!(p, tt2, "some multi-host checks failed");
}
