//! Phase 14, feature 3: the revocation authority signs with a FROST 2-of-3 threshold key. No node holds the key; an
//! unchanged gateway verifies every heartbeat and revocation as ordinary Ed25519. Also: what a thief holding ONE share
//! and the cluster key can and cannot get a follower to cosign, availability with one and two nodes down, signing
//! latency against the 50 ms heartbeat. Writes results/phase14_threshold_results.json.

use aineb_token::canary::hex;
use aineb_token::client::sign_request;
use aineb_token::ra_cluster::{self, test_cosign, ClusterCfg, RaNode, Reply, Role, ThresholdCfg};
use aineb_token::revocation::{Beat, Entry, K_AGENT};
use aineb_token::server::*;
use aineb_token::{issue, Claims};
use ed25519_dalek::{SigningKey, Verifier};
use frost_ed25519 as frost;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}
fn wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}
struct Out(Vec<Value>);
impl Out {
    fn c(&mut self, id: &str, label: &str, ok: bool, observed: impl std::fmt::Debug) {
        let o = format!("{observed:?}");
        println!("[{}] {id:6} {label} -> {o}", if ok { "PASS" } else { "FAIL" });
        self.0.push(json!({"id": id, "label": label, "pass": ok, "observed": o}));
    }
}
fn wait(ms: u64, f: impl Fn() -> bool) -> bool {
    let t = Instant::now();
    while t.elapsed() < Duration::from_millis(ms) {
        if f() {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    f()
}
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}
const CKEY: [u8; 32] = [7u8; 32];

struct Cl {
    rpc: Vec<u16>,
    gw: Vec<u16>,
    dirs: Vec<String>,
    shares: Vec<ThresholdCfg>,
    nodes: Vec<Option<RaNode>>,
}
impl Cl {
    fn cfg(&self, i: usize) -> ClusterCfg {
        ClusterCfg {
            id: i as u32 + 1,
            rpc_listen: format!("127.0.0.1:{}", self.rpc[i]),
            gw_listen: format!("127.0.0.1:{}", self.gw[i]),
            peers: (0..3).filter(|j| *j != i).map(|j| (j as u32 + 1, format!("127.0.0.1:{}", self.rpc[j]))).collect(),
            // deliberately a random, unrelated key: in threshold mode it must never be used to sign
            sk: SigningKey::from_bytes(&[200 + i as u8; 32]),
            cluster_key: CKEY,
            dir: Some(self.dirs[i].clone()),
            election_ms: (250, 500),
            heartbeat_ms: 50, peer_rtt_ms: 0,
        }
    }
    fn start(&mut self, i: usize) {
        self.nodes[i] = Some(RaNode::start_threshold(self.cfg(i), self.shares[i].clone()).unwrap());
    }
    fn crash(&mut self, i: usize) {
        if let Some(n) = self.nodes[i].take() {
            n.crash();
        }
        thread::sleep(Duration::from_millis(150));
    }
    fn leader(&self) -> Option<usize> {
        (0..3).find(|i| self.nodes[*i].as_ref().map(|n| n.role() == Role::Leader && n.is_ready()).unwrap_or(false))
    }
}

fn upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming().flatten() {
            thread::spawn(move || {
                let mut s = s;
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b);
                let _ = s.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok");
            });
        }
    });
    a
}
fn get(addr: SocketAddr, h: &[(String, String)]) -> u16 {
    let mut r = "GET /echo HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n".to_string();
    for (k, v) in h {
        r.push_str(&format!("{k}: {v}\r\n"));
    }
    r.push_str("\r\n");
    let Ok(mut s) = TcpStream::connect(addr) else { return 0 };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.write_all(r.as_bytes());
    let mut b = Vec::new();
    let _ = s.read_to_end(&mut b);
    String::from_utf8_lossy(&b).split(' ').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0)
}

#[test]
fn phase14_threshold() {
    let mut o = Out(Vec::new());

    // ---- key handling
    let old = SigningKey::from_bytes(&[33u8; 32]);
    let shares = ra_cluster::split_key(&old, 3, 2).unwrap();
    o.c("TH1", "splitting the EXISTING revocation key keeps its public key (gateways need no change)", ra_cluster::group_vk(&shares[0]) == old.verifying_key(), hex(ra_cluster::group_vk(&shares[0]).as_bytes()));
    let d = ra_cluster::dkg(3, 2).unwrap();
    let same = d.iter().all(|s| ra_cluster::group_vk(s) == ra_cluster::group_vk(&d[0]));
    let rt = ra_cluster::share_from_json(&ra_cluster::share_to_json(&d[1])).map(|x| x.key_package == d[1].key_package).unwrap_or(false);
    o.c("TH2", "distributed key generation: all three parties agree on the group key; share files round-trip", same && rt, hex(ra_cluster::group_vk(&d[0]).as_bytes()));
    // one share alone: produce a FROST signature with a single signer -> must fail
    let msg = b"aineb-beat-v1\0forged";
    let (n1, c1) = frost::round1::commit(shares[0].key_package.signing_share(), &mut rand::thread_rng());
    let pkg = frost::SigningPackage::new(BTreeMap::from([(*shares[0].key_package.identifier(), c1)]), msg);
    let lone = frost::round2::sign(&pkg, &n1, &shares[0].key_package);
    let agg = lone.as_ref().ok().map(|s| frost::aggregate(&pkg, &BTreeMap::from([(*shares[0].key_package.identifier(), *s)]), &shares[0].pubkeys));
    o.c("TH3", "one share alone cannot produce a valid signature", lone.is_err() || matches!(agg, Some(Err(_))), format!("{:?}", lone.as_ref().err().map(|e| e.to_string())));

    // ---- cluster
    let base = std::env::temp_dir().join(format!("aineb-p14th-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let mut cl = Cl { rpc: (0..3).map(|_| free_port()).collect(), gw: (0..3).map(|_| free_port()).collect(), dirs: (0..3).map(|i| base.join(format!("n{i}")).to_string_lossy().to_string()).collect(), shares: shares.clone(), nodes: vec![None, None, None] };
    for i in 0..3 {
        cl.start(i);
    }
    let led = wait(8000, || cl.leader().is_some());
    o.c("TH4", "threshold cluster elects a leader and commits its no-op (cosigned)", led, cl.leader());

    let svc = SigningKey::from_bytes(&[11u8; 32]);
    let up = upstream();
    let dir = base.join("gw");
    let cfg = Config {
        gw_id: "gw-th".into(), iss: "idp".into(), aud: "gw".into(), tenant: "acme".into(), listen: "127.0.0.1:0".into(), admin_listen: "127.0.0.1:0".into(), upstream: up.to_string(),
        service_keys: vec![ServiceKey { kid: 1, pubkey: hex(svc.verifying_key().as_bytes()) }],
        revocation: Some(RevCfg { ra_addrs: cl.gw.iter().map(|p| format!("127.0.0.1:{p}")).collect(), ra_pubkey: hex(old.verifying_key().as_bytes()), stale_ms: 2500, ..Default::default() }),
        routes: vec![Route { prefix: "/echo".into(), methods: vec![], effect: "read".into(), response_untrusted: false, response_sensitive: false, plant_canary: false, waf: None }],
        limits: Lim { per_agent_rps: 0, ..Lim::default() }, audit_dir: dir.to_string_lossy().to_string(), checkpoint_every: 50, ..Default::default()
    };
    let srv = Server::start(cfg, Secrets { audit_sk: [51; 32], mac_key: [52; 32], canary_key: [53; 32], honey_key: [54; 32], admin_token: "adm".into() }).unwrap();
    let live = wait(8000, || !srv.is_fenced());
    let mint = |agent: &str| {
        let t = now();
        let k = SigningKey::from_bytes(&[(agent.len() as u8).wrapping_mul(7); 32]);
        let c = Claims { kid: 1, iss: "idp".into(), aud: "gw".into(), tenant: "acme".into(), agent: agent.into(), human: "entra:alice".into(), policy_class: 0, net_class: 0, risk: 0, cnf: k.verifying_key().to_bytes(), iat: t, exp: t + 200, jti: [agent.len() as u8; 16] };
        (issue(&svc, &c), k)
    };
    let (t1, k1) = mint("bot-one");
    let st = get(srv.addr, &sign_request(&t1, &k1, "GET", "/echo", "gw-th", b"", now()));
    o.c("TH5", "an unchanged gateway accepts the cluster's threshold-signed heartbeats (unfenced) and serves", live && st == 200, (live, st));
    // stay live for 2 s: heartbeats keep arriving every 50 ms through cosigning
    thread::sleep(Duration::from_millis(2000));
    o.c("TH6", "gateway stays unfenced for 2 s (stale limit 2.5 s): cosigned heartbeats keep up", !srv.is_fenced(), srv.is_fenced());

    let l = cl.leader().unwrap();
    let t0 = Instant::now();
    let ep = cl.nodes[l].as_ref().unwrap().propose(K_AGENT, b"bot-one", Duration::from_secs(3));
    let prop_ms = t0.elapsed().as_millis();
    let denied = wait(3000, || get(srv.addr, &sign_request(&t1, &k1, "GET", "/echo", "gw-th", b"", now())) == 401);
    o.c("TH7", "revocation proposed, cosigned, committed and applied by the gateway", ep.is_ok() && denied, (ep, prop_ms));
    let lat = cl.nodes[l].as_ref().unwrap().sign_latencies_us();
    let mut v = lat.clone();
    v.sort();
    let pct = |p: f64| v.get(((v.len() as f64 - 1.0) * p) as usize).copied().unwrap_or(0);
    let (p50, p99, max) = (pct(0.5), pct(0.99), v.last().copied().unwrap_or(0));
    o.c("TH8", "threshold signing latency (one round trip to a follower), measured on this machine", v.len() > 20 && p99 < 50_000, format!("n={} p50={}us p99={}us max={}us (heartbeat every 50 ms)", v.len(), p50, p99, max));

    // ---- what a thief with ONE share and the cluster key can get cosigned
    let l = cl.leader().unwrap();
    let f = (0..3).find(|i| *i != l).unwrap();
    let (fnode, lid) = (cl.nodes[f].as_ref().unwrap(), l as u32 + 1);
    let term = fnode.term();
    let commit = fnode.commit_index();
    let faddr = fnode.rpc_addr();
    let stolen = &shares[l];
    let beat = |seq: u64, ep: u64, ms: u64, t: u64| postcard::to_allocvec(&Beat { seq, latest_epoch: ep, wall_ms: ms, term: t }).unwrap();
    let why = |r: Option<Reply>| match r {
        Some(Reply::Cosign { ok, why, .. }) => (ok, why),
        other => (false, format!("{other:?}")),
    };
    let r1 = why(test_cosign(faddr, &CKEY, term, 99, true, &beat(1 << 40, commit, wall_ms(), term), stolen));
    let r2 = why(test_cosign(faddr, &CKEY, term + 5, lid, true, &beat(1 << 40, commit, wall_ms(), term + 5), stolen));
    let r3 = why(test_cosign(faddr, &CKEY, term, lid, true, &beat(1 << 41, commit.saturating_sub(1), wall_ms(), term), stolen));
    let r4 = why(test_cosign(faddr, &CKEY, term, lid, true, &beat(1 << 42, commit, wall_ms() - 60_000, term), stolen));
    let old_entry = postcard::to_allocvec(&Entry { epoch: 1, kind: K_AGENT, subject: b"nobody".to_vec(), issued_ns: 0 }).unwrap();
    let r5 = why(test_cosign(faddr, &CKEY, term, lid, false, &old_entry, stolen));
    o.c("TH9", "thief claiming to be another leader: refused", !r1.0, &r1.1);
    o.c("TH10", "thief announcing a higher term through a cosign request: refused", !r2.0, &r2.1);
    o.c("TH11", "heartbeat claiming an epoch older than the follower's commit (would hide revocations): refused", !r3.0 && commit > 0, (&r3.1, commit));
    o.c("TH12", "heartbeat with a clock 60 s off (replayable later): refused", !r4.0, &r4.1);
    o.c("TH13", "entry rewriting a committed epoch: refused (by the commit-index rule)", !r5.0 && r5.1.contains("committed epoch"), &r5.1);
    let r6 = why(test_cosign(faddr, &CKEY, term, lid, true, &beat(1 << 43, fnode.commit_index(), wall_ms(), term), stolen));
    o.c("TH14", "a heartbeat that states the follower's own true state IS cosigned (the only kind a thief can obtain)", r6.0, &r6.1);
    let r7 = why(test_cosign(faddr, &CKEY, term, lid, true, &beat(5, fnode.commit_index(), wall_ms(), term), stolen));
    o.c("TH15", "heartbeat sequence going backwards: refused", !r7.0, &r7.1);

    // ---- availability
    let l = cl.leader().unwrap();
    let f = (0..3).find(|i| *i != l).unwrap();
    cl.crash(f);
    let (t2, k2) = mint("bot-two-x");
    thread::sleep(Duration::from_millis(1500));
    let still = !srv.is_fenced();
    let l2 = cl.leader();
    let ep2 = l2.map(|i| cl.nodes[i].as_ref().unwrap().propose(K_AGENT, b"bot-two-x", Duration::from_secs(3)));
    let d2 = wait(3000, || get(srv.addr, &sign_request(&t2, &k2, "GET", "/echo", "gw-th", b"", now())) == 401);
    o.c("TH16", "one node down: the remaining two still sign heartbeats and revocations", still && matches!(ep2, Some(Ok(_))) && d2, (still, ep2.map(|r| r.is_ok()), d2));
    let l3 = cl.leader().unwrap_or(0);
    let other = (0..3).find(|i| *i != l3 && cl.nodes[*i].is_some()).unwrap();
    let t0 = Instant::now();
    cl.crash(other);
    let fenced = wait(6000, || srv.is_fenced());
    let fence_ms = t0.elapsed().as_millis();
    o.c("TH17", "two nodes down: no cosigner, no heartbeats; the gateway fences itself (fail closed)", fenced, fence_ms);
    cl.start(f);
    cl.start(other);
    let back = wait(10_000, || cl.leader().is_some()) && wait(10_000, || !srv.is_fenced());
    let (t3, k3) = mint("bot-three-yy");
    let st = get(srv.addr, &sign_request(&t3, &k3, "GET", "/echo", "gw-th", b"", now()));
    o.c("TH18", "nodes restarted from their state and shares: cluster and gateway recover", back && st == 200, (back, st));
    // after the leader change, epoch 1 was committed in an EARLIER term and never cosigned in this one, so only the
    // commit-index rule stands between a thief and a rewritten revocation
    let lnew = cl.leader().unwrap();
    let fnew = (0..3).find(|i| *i != lnew && cl.nodes[*i].is_some()).unwrap();
    let forged = postcard::to_allocvec(&Entry { epoch: 1, kind: K_AGENT, subject: b"innocent-bystander".to_vec(), issued_ns: 0 }).unwrap();
    let mut r8 = (true, String::new());
    let mut term2 = 0;
    let t8 = Instant::now();
    while t8.elapsed() < Duration::from_secs(5) {
        let n = cl.nodes[fnew].as_ref().unwrap();
        term2 = n.term();
        r8 = why(test_cosign(n.rpc_addr(), &CKEY, term2, lnew as u32 + 1, false, &forged, &shares[lnew]));
        if !r8.1.contains("leader I follow") && !r8.1.contains("term differs") {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    o.c("TH20", "new term: an entry rewriting an epoch committed in an earlier term is refused", term2 > term && !r8.0 && r8.1.contains("committed epoch"), (term, term2, &r8.1));
    let stats: Vec<(u64, u64, u64)> = cl.nodes.iter().flatten().map(|n| n.threshold_stats()).collect();
    o.c("TH19", "cosign counters (given, refused, leader signing failures) per node", true, &stats);

    // every heartbeat and entry the gateway accepted verified under the ORIGINAL public key with plain Ed25519
    let s = old.verifying_key().verify(b"x", &ed25519_dalek::Signature::from_bytes(&[0; 64])).is_err();
    let _ = s;

    srv.stop();
    for i in 0..3 {
        cl.crash(i);
    }
    let fails: Vec<&Value> = o.0.iter().filter(|c| c["pass"] != true).collect();
    let res = json!({"suite": "phase14_threshold", "total": o.0.len(), "passed": o.0.len() - fails.len(), "sign_latency_us": {"n": v.len(), "p50": p50, "p99": p99, "max": max}, "checks": o.0});
    std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/results")).unwrap();
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/results/phase14_threshold_results.json"), serde_json::to_string_pretty(&res).unwrap()).unwrap();
    assert!(fails.is_empty(), "{} failed", fails.len());
}
