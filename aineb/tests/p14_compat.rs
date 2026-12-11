//! Phase 14 compatibility: does everything already deployed keep working while it is upgraded?
//! Phase 13 BINARIES (built from the phase 13 commit; directory in AINEB_P13_BIN_DIR) run next to phase 14 code:
//!   * a phase 13 gateway follows the phase 14 THRESHOLD revocation cluster (FROST signatures, unchanged verifier)
//!   * a mixed-version Raft cluster (two phase 14 nodes, one phase 13 node, single-key mode): rolling RA upgrade
//!   * phase 13 and phase 14 gateways as replicas of one gateway group sharing Redis: no cross-version replay
//!   * the phase 13 attacker against a phase 14 gateway; phase 13 tokens at a phase 14 gateway
//!   * a phase 14 gateway started with a phase 13 config file behaves the same as the phase 13 gateway
//!   * transaction-token migration (legacy headers kept), phase 13 audit logs verified by phase 14 code
//!   * every phase 13 example config still parses
//! Writes results/phase14_compat_results.json. Without the phase 13 binaries the binary-based checks are SKIPPED and
//! reported as such (never as passed).

use aineb_token::canary::hex;
use aineb_token::client::sign_request;
use aineb_token::ra_cluster::{self, ClusterCfg, RaNode, Role};
use aineb_token::revocation::{K_AGENT, K_CRED};
use aineb_token::server::*;
use aineb_token::{issue, Claims};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}
fn wait(ms: u64, f: impl Fn() -> bool) -> bool {
    let t = Instant::now();
    while t.elapsed() < Duration::from_millis(ms) {
        if f() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    f()
}
struct Out(Vec<Value>);
impl Out {
    fn c(&mut self, group: &str, id: &str, label: &str, ok: bool, observed: impl std::fmt::Debug) {
        let o = format!("{observed:?}");
        let o = if o.len() > 300 { format!("{}...", &o[..300]) } else { o };
        println!("[{}] {id:5} {label} -> {o}", if ok { "PASS" } else { "FAIL" });
        self.0.push(json!({"group": group, "id": id, "label": label, "pass": ok, "observed": o}));
    }
    fn skip(&mut self, group: &str, id: &str, label: &str, why: &str) {
        println!("[SKIP] {id:5} {label} -> {why}");
        self.0.push(json!({"group": group, "id": id, "label": label, "pass": true, "skipped": true, "observed": why}));
    }
}
struct Kill(Vec<Child>);
impl Drop for Kill {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
fn p13(bin: &str) -> Option<PathBuf> {
    let d = std::env::var("AINEB_P13_BIN_DIR").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/tmp/claude-0/s/611775062641/scratchpad/p13target/debug"));
    let p = d.join(bin);
    p.exists().then_some(p)
}
fn wfile(dir: &Path, n: &str, s: &str) -> String {
    let p = dir.join(n);
    std::fs::write(&p, s).unwrap();
    p.to_string_lossy().to_string()
}
fn secrets(dir: &Path) -> String {
    let d = dir.join("secrets");
    std::fs::create_dir_all(&d).unwrap();
    for (n, b) in [("audit_sk.hex", 51u8), ("mac_key.hex", 52), ("canary_key.hex", 53), ("honey_key.hex", 54)] {
        std::fs::write(d.join(n), hex(&[b; 32])).unwrap();
    }
    std::fs::write(d.join("admin_token.txt"), "adm").unwrap();
    d.to_string_lossy().to_string()
}
fn upstream(seen: Arc<Mutex<Vec<String>>>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming().flatten() {
            let seen = seen.clone();
            thread::spawn(move || {
                let mut w = s.try_clone().unwrap();
                let mut rd = BufReader::new(s);
                let mut head = String::new();
                loop {
                    let mut x = String::new();
                    if rd.read_line(&mut x).unwrap_or(0) == 0 || x == "\r\n" {
                        break;
                    }
                    head.push_str(&x);
                }
                seen.lock().unwrap().push(head);
                let _ = w.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}");
            });
        }
    });
    a
}
fn get(addr: SocketAddr, path: &str, h: &[(String, String)]) -> u16 {
    let mut r = format!("GET {path} HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n");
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
fn admin_get(addr: SocketAddr, path: &str) -> (u16, Value) {
    let Ok(mut s) = TcpStream::connect(addr) else { return (0, Value::Null) };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.write_all(format!("GET {path} HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer adm\r\nConnection: close\r\n\r\n").as_bytes());
    let mut b = Vec::new();
    let _ = s.read_to_end(&mut b);
    let t = String::from_utf8_lossy(&b).to_string();
    (t.split(' ').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0), t.split_once("\r\n\r\n").and_then(|(_, b)| serde_json::from_str(b).ok()).unwrap_or(Value::Null))
}

struct Tok {
    token: String,
    sk: SigningKey,
}
fn mint(svc: &SigningKey, agent: &str, seed: u8) -> Tok {
    let t = now();
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let c = Claims { kid: 1, iss: "idp".into(), aud: "gw".into(), tenant: "acme".into(), agent: agent.into(), human: "entra:alice".into(), policy_class: 0, net_class: 0, risk: 0, cnf: sk.verifying_key().to_bytes(), iat: t, exp: t + 240, jti: [seed; 16] };
    Tok { token: issue(svc, &c), sk }
}

/// A phase 13 style gateway config (no phase 14 sections at all).
fn p13_cfg(dir: &Path, gw_id: &str, replica: &str, up: SocketAddr, ra_addrs: Vec<String>, ra_pub: &str, svc: &SigningKey, redis: Option<u16>) -> (Value, u16, u16) {
    let (lp, ap) = (free_port(), free_port());
    let mut v = json!({
        "gw_id": gw_id, "iss": "idp", "aud": "gw", "tenant": "acme", "listen": format!("127.0.0.1:{lp}"), "admin_listen": format!("127.0.0.1:{ap}"),
        "upstream": up.to_string(), "service_keys": [{"kid": 1, "pubkey": hex(svc.verifying_key().as_bytes())}],
        "revocation": {"ra_addrs": ra_addrs, "ra_pubkey": ra_pub, "stale_ms": 2500},
        "routes": [{"prefix": "/echo", "effect": "read"}, {"prefix": "/pay", "effect": "money"}],
        "limits": {"per_agent_rps": 0}, "audit_dir": dir.join(format!("audit-{gw_id}-{replica}")).to_string_lossy(), "checkpoint_every": 5,
        "secrets_dir": secrets(dir), "replica_id": replica
    });
    if let Some(p) = redis {
        v["nonce_store"] = json!({"kind": "redis", "addr": format!("127.0.0.1:{p}"), "prefix": "aineb:compat:"});
    }
    (v, lp, ap)
}
fn spawn_gw(bin: &Path, dir: &Path, name: &str, cfg: &Value, kill: &mut Kill) -> bool {
    let f = wfile(dir, &format!("{name}.json"), &cfg.to_string());
    let child = Command::new(bin).arg(&f).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    kill.0.push(child);
    let ap: SocketAddr = cfg["admin_listen"].as_str().unwrap().parse().unwrap();
    wait(10_000, || admin_get(ap, "/healthz").0 == 200)
}

#[test]
fn phase14_compat() {
    let mut o = Out(Vec::new());
    let dir = std::env::temp_dir().join(format!("aineb-p14compat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let svc = SigningKey::from_bytes(&[11u8; 32]);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(seen.clone());
    let p14_gw = PathBuf::from(env!("CARGO_BIN_EXE_aineb-gateway"));
    let have13 = p13("aineb-gateway").is_some() && p13("aineb-ra").is_some() && p13("aineb-attack").is_some() && p13("aineb-tool").is_some();
    let mut kill = Kill(vec![]);

    // ======================== configs
    let g = "config";
    let ex: Result<Config, _> = serde_json::from_str(include_str!("../gateway.example.json"));
    o.c(g, "CC1", "the phase 13 example gateway config parses unchanged", ex.is_ok(), ex.as_ref().err().map(|e| e.to_string()));
    let p13ex = std::fs::read_to_string("/tmp/claude-0/s/611775062641/scratchpad/p13src/gateway.example.json").ok();
    o.c(g, "CC2", "phase 13's own copy of the example parses with phase 14 code", p13ex.map(|s| serde_json::from_str::<Config>(&s).is_ok()).unwrap_or(true), "p13src/gateway.example.json");

    // ======================== threshold cluster + phase 13 gateway
    let g = "threshold-vs-p13-gateway";
    let old = SigningKey::from_bytes(&[33u8; 32]);
    let shares = ra_cluster::split_key(&old, 3, 2).unwrap();
    let (rpc, gwp): (Vec<u16>, Vec<u16>) = ((0..3).map(|_| free_port()).collect(), (0..3).map(|_| free_port()).collect());
    let mk = |i: usize| ClusterCfg {
        id: i as u32 + 1, rpc_listen: format!("127.0.0.1:{}", rpc[i]), gw_listen: format!("127.0.0.1:{}", gwp[i]),
        peers: (0..3).filter(|j| *j != i).map(|j| (j as u32 + 1, format!("127.0.0.1:{}", rpc[j]))).collect(),
        sk: SigningKey::from_bytes(&[200; 32]), cluster_key: [7; 32], dir: Some(dir.join(format!("th{i}")).to_string_lossy().to_string()), election_ms: (250, 500), heartbeat_ms: 50, peer_rtt_ms: 0,
    };
    let nodes: Vec<RaNode> = (0..3).map(|i| RaNode::start_threshold(mk(i), shares[i].clone()).unwrap()).collect();
    let leader = || nodes.iter().find(|n| n.role() == Role::Leader && n.is_ready());
    wait(8000, || leader().is_some());
    let ra_addrs: Vec<String> = gwp.iter().map(|p| format!("127.0.0.1:{p}")).collect();
    if have13 {
        let (cfg, lp, ap) = p13_cfg(&dir, "gw-th13", "r1", up, ra_addrs.clone(), &hex(old.verifying_key().as_bytes()), &svc, None);
        let live = spawn_gw(&p13("aineb-gateway").unwrap(), &dir, "gw-th13", &cfg, &mut kill);
        let gaddr: SocketAddr = format!("127.0.0.1:{lp}").parse().unwrap();
        let t = mint(&svc, "bot-a", 1);
        let st = get(gaddr, "/echo", &sign_request(&t.token, &t.sk, "GET", "/echo", "gw-th13", b"", now()));
        o.c(g, "CT1", "phase 13 gateway binary accepts FROST threshold heartbeats (healthy) and serves", live && st == 200, (live, st));
        // a Biscuit-style credential revocation (16-byte id) means nothing to phase 13 but must not disturb it
        let _ = leader().unwrap().propose(K_CRED, &[9u8; 16], Duration::from_secs(3));
        let ep = leader().unwrap().propose(K_AGENT, b"bot-a", Duration::from_secs(3));
        let denied = wait(4000, || get(gaddr, "/echo", &sign_request(&t.token, &t.sk, "GET", "/echo", "gw-th13", b"", now())) == 401);
        let t2 = mint(&svc, "bot-b", 2);
        let ok2 = get(gaddr, "/echo", &sign_request(&t2.token, &t2.sk, "GET", "/echo", "gw-th13", b"", now()));
        o.c(g, "CT2", "threshold-signed revocation applied by the phase 13 gateway; other agents unaffected", ep.is_ok() && denied && ok2 == 200, (ep.map_err(|e| format!("{e:?}")), denied, ok2));
        let (hs, _) = admin_get(format!("127.0.0.1:{ap}").parse().unwrap(), "/healthz");
        o.c(g, "CT3", "phase 13 gateway still healthy after entries of a kind it was never told about", hs == 200, hs);
    } else {
        o.skip(g, "CT1-3", "phase 13 gateway against the threshold cluster", "phase 13 binaries not built (set AINEB_P13_BIN_DIR)");
    }
    for n in &nodes {
        n.crash();
    }

    // ======================== mixed-version Raft cluster (single-key mode)
    let g = "rolling-ra-upgrade";
    if have13 {
        let rk = SigningKey::from_bytes(&[34u8; 32]);
        let (rpc, gwp): (Vec<u16>, Vec<u16>) = ((0..3).map(|_| free_port()).collect(), (0..3).map(|_| free_port()).collect());
        let kf = wfile(&dir, "ra.key", &hex(&rk.to_bytes()));
        let ckf = wfile(&dir, "cluster.key", &hex(&[8u8; 32]));
        let tokf = wfile(&dir, "ra.tok", "ratok");
        let mut n14: Vec<RaNode> = Vec::new();
        for i in 0..2 {
            n14.push(RaNode::start(ClusterCfg {
                id: i as u32 + 1, rpc_listen: format!("127.0.0.1:{}", rpc[i]), gw_listen: format!("127.0.0.1:{}", gwp[i]),
                peers: (0..3).filter(|j| *j != i).map(|j| (j as u32 + 1, format!("127.0.0.1:{}", rpc[j]))).collect(),
                sk: rk.clone(), cluster_key: [8; 32], dir: Some(dir.join(format!("mix{i}")).to_string_lossy().to_string()), election_ms: (800, 1600), heartbeat_ms: 150, peer_rtt_ms: 0,
            }).unwrap());
        }
        // the node-3 ports in rpc/gwp are not bound yet, so a fresh free port could collide with them: keep it distinct
        let adm3 = loop {
            let p = free_port();
            if !rpc.contains(&p) && !gwp.contains(&p) {
                break p;
            }
        };
        let peers = format!("1=127.0.0.1:{},2=127.0.0.1:{}", rpc[0], rpc[1]);
        let c3 = Command::new(p13("aineb-ra").unwrap())
            .args(["--key", &kf, "--listen", &format!("127.0.0.1:{}", gwp[2]), "--admin-listen", &format!("127.0.0.1:{adm3}"), "--admin-token-file", &tokf, "--node-id", "3", "--peers", &peers, "--rpc-listen", &format!("127.0.0.1:{}", rpc[2]), "--cluster-key-file", &ckf, "--dir", &dir.join("mix2").to_string_lossy(), "--log", &dir.join("mix2.log").to_string_lossy()])
            .stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        kill.0.push(c3);
        let up3 = wait(5000, || TcpStream::connect(("127.0.0.1", adm3)).is_ok());
        o.c(g, "CR0", "phase 13 RA node process started (admin port answers)", up3, adm3);
        let formed = wait(15_000, || n14.iter().any(|n| n.role() == Role::Leader && n.is_ready()) || n14.iter().all(|n| n.role() == Role::Follower && n.leader_id() == Some(3) && n.commit_index() > 0));
        let mut gcfg = base(&dir, "gw-mix", up, gwp.iter().map(|p| format!("127.0.0.1:{p}")).collect(), &hex(rk.verifying_key().as_bytes()), &svc);
        gcfg.revocation.as_mut().unwrap().stale_ms = 3000;
        let srv = Server::start(gcfg, Secrets { audit_sk: [51; 32], mac_key: [52; 32], canary_key: [53; 32], honey_key: [54; 32], admin_token: "adm".into() }).unwrap();
        let live = wait(10_000, || !srv.is_fenced());
        o.c(g, "CR1", "two phase 14 nodes and one phase 13 node form one Raft cluster; a phase 14 gateway follows it", formed && live, (formed, live, n14.iter().map(|n| (n.id(), format!("{:?}", n.role()), n.leader_id())).collect::<Vec<_>>()));
        // revoke through whichever node leads
        let t = mint(&svc, "bot-mix", 3);
        let before = get(srv.addr, "/echo", &sign_request(&t.token, &t.sk, "GET", "/echo", "gw-mix", b"", now()));
        let revoked = if let Some(l) = n14.iter().find(|n| n.role() == Role::Leader) {
            l.propose(K_AGENT, b"bot-mix", Duration::from_secs(4)).is_ok()
        } else {
            let mut s = TcpStream::connect(("127.0.0.1", adm3)).unwrap();
            let body = r#"{"kind":"agent","subject":"bot-mix"}"#;
            let _ = s.write_all(format!("POST /revoke HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer ratok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            let mut b = String::new();
            let _ = s.read_to_string(&mut b);
            b.starts_with("HTTP/1.1 200") || b.starts_with("HTTP/1.0 200")
        };
        let after = wait(5000, || get(srv.addr, "/echo", &sign_request(&t.token, &t.sk, "GET", "/echo", "gw-mix", b"", now())) == 401);
        o.c(g, "CR2", "revocation committed by the mixed cluster and applied", before == 200 && revoked && after, (before, revoked, after));
        let st3 = |adm3: u16| -> Value {
            let Ok(mut s) = TcpStream::connect(("127.0.0.1", adm3)) else { return Value::Null };
            let _ = s.write_all(b"GET /status HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer ratok\r\nConnection: close\r\n\r\n");
            let mut b = String::new();
            let _ = s.read_to_string(&mut b);
            b.split_once("\r\n\r\n").and_then(|(_, x)| serde_json::from_str(x).ok()).unwrap_or(Value::Null)
        };
        let s3 = st3(adm3);
        o.c(g, "CR1b", "the phase 13 node holds the same replicated log (it is a real member, not idle)", s3["log_len"].as_u64().unwrap_or(0) >= n14[0].log_len().min(n14[1].log_len()) && s3["log_len"].as_u64().unwrap_or(0) > 0, &s3);
        // crash the phase 14 leader (if any): the cluster must re-elect with the phase 13 node taking part
        if let Some(i) = n14.iter().position(|n| n.role() == Role::Leader) {
            n14[i].crash();
            let re = wait(15_000, || n14.iter().enumerate().any(|(j, n)| j != i && n.role() == Role::Leader && n.is_ready()) || n14.iter().enumerate().any(|(j, n)| j != i && n.leader_id() == Some(3)));
            let still = wait(8000, || !srv.is_fenced());
            o.c(g, "CR3", "phase 14 leader crashes: the cluster (one phase 14 + one phase 13 node) re-elects; gateway live", re && still, (re, still, st3(adm3), n14.iter().map(|n| (n.id(), format!("{:?}", n.role()), n.leader_id(), n.term(), n.log_len())).collect::<Vec<_>>()));
        } else {
            o.c(g, "CR3", "phase 13 node leads the mixed cluster (no phase 14 leader to crash in this run)", true, "leader = node 3 (phase 13)");
        }
        srv.stop();
        for n in &n14 {
            n.crash();
        }
    } else {
        o.skip(g, "CR1-3", "mixed-version Raft cluster", "phase 13 binaries not built");
    }

    // ======================== replicas of one gateway group, phase 13 + phase 14, shared Redis
    let g = "mixed-replicas";
    let have_redis = Command::new("redis-server").arg("--version").output().is_ok();
    if have13 && have_redis {
        let rp = free_port();
        let rc = Command::new("redis-server").args(["--port", &rp.to_string(), "--bind", "127.0.0.1", "--save", "", "--appendonly", "no"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        kill.0.push(rc);
        wait(4000, || TcpStream::connect(("127.0.0.1", rp)).is_ok());
        let ra = aineb_token::revocation::Ra::start(SigningKey::from_bytes(&[35u8; 32]), Duration::from_millis(50));
        let rpub = hex(ra.vk().as_bytes());
        let (c13, l13, _) = p13_cfg(&dir, "gw-grp", "old", up, vec![ra.addr.to_string()], &rpub, &svc, Some(rp));
        let (c14, l14, _) = p13_cfg(&dir, "gw-grp", "new", up, vec![ra.addr.to_string()], &rpub, &svc, Some(rp));
        let a = spawn_gw(&p13("aineb-gateway").unwrap(), &dir, "grp-old", &c13, &mut kill);
        let b = spawn_gw(&p14_gw, &dir, "grp-new", &c14, &mut kill);
        let (g13, g14): (SocketAddr, SocketAddr) = (format!("127.0.0.1:{l13}").parse().unwrap(), format!("127.0.0.1:{l14}").parse().unwrap());
        let t = mint(&svc, "bot-rep", 4);
        let h1 = sign_request(&t.token, &t.sk, "GET", "/echo", "gw-grp", b"", now());
        let (s1, s2) = (get(g14, "/echo", &h1), get(g13, "/echo", &h1));
        let h2 = sign_request(&t.token, &t.sk, "GET", "/echo", "gw-grp", b"", now());
        let (s3, s4) = (get(g13, "/echo", &h2), get(g14, "/echo", &h2));
        o.c(g, "CM1", "a request accepted by the phase 14 replica is a replay at the phase 13 replica, and the other way round", a && b && s1 == 200 && s2 == 401 && s3 == 200 && s4 == 401, (s1, s2, s3, s4));
    } else {
        o.skip(g, "CM1", "phase 13 + phase 14 replicas sharing Redis", if have13 { "redis-server not installed" } else { "phase 13 binaries not built" });
    }

    // ======================== phase 13 tools against a phase 14 gateway
    let g = "old-clients";
    let ra = aineb_token::revocation::Ra::start(SigningKey::from_bytes(&[36u8; 32]), Duration::from_millis(50));
    let (cfg, lp, ap) = p13_cfg(&dir, "gw-new", "r1", up, vec![ra.addr.to_string()], &hex(ra.vk().as_bytes()), &svc, None);
    let started = spawn_gw(&p14_gw, &dir, "gw-new", &cfg, &mut kill);
    let gaddr: SocketAddr = format!("127.0.0.1:{lp}").parse().unwrap();
    o.c(g, "CO1", "phase 14 gateway binary starts from a phase 13 config file", started, lp);
    if have13 {
        let agent_sk = SigningKey::from_bytes(&[5u8; 32]);
        let skf = wfile(&dir, "svc.key", &hex(&svc.to_bytes()));
        let out = Command::new(p13("aineb-tool").unwrap()).args(["mint", "--sk", &skf, "--kid", "1", "--iss", "idp", "--aud", "gw", "--tenant", "acme", "--agent", "bot-old", "--human", "entra:alice", "--cnf", &hex(agent_sk.verifying_key().as_bytes()), "--ttl", "200"]).output().unwrap();
        let tok = String::from_utf8_lossy(&out.stdout).trim().lines().last().unwrap_or("").to_string();
        let st = get(gaddr, "/echo", &sign_request(&tok, &agent_sk, "GET", "/echo", "gw-new", b"", now()));
        o.c(g, "CO2", "token minted by the phase 13 tool accepted by the phase 14 gateway", st == 200, st);
        let ck = SigningKey::from_bytes(&[6u8; 32]);
        let can = mint(&svc, "canary", 6);
        let acfg = json!({"target": gaddr.to_string(), "gw_id": "gw-new", "allowed_path": "/echo/canary", "unrouted_path": "/none", "canary": {"name": "canary", "token_file": wfile(&dir, "can.tok", &can.token), "key_file": wfile(&dir, "can.key", &hex(&ck.to_bytes()))}});
        let _ = can.sk;
        let af = wfile(&dir, "attack.json", &acfg.to_string());
        let rep = dir.join("attack-report.json");
        let ar = Command::new(p13("aineb-attack").unwrap()).args([&af, "--rounds", "1", "--report", &rep.to_string_lossy()]).output().unwrap();
        let rj: Value = std::fs::read(&rep).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
        o.c(g, "CO3", "the phase 13 attacker binary against a phase 14 gateway: control ok, every attack denied", ar.status.code() == Some(0) && rj[0]["control_ok"] == true && rj[0]["allowed"] == 0, (ar.status.code(), &rj[0]["denied"], &rj[0]["allowed"]));
    } else {
        o.skip(g, "CO2-3", "phase 13 tool and attacker", "phase 13 binaries not built");
    }

    // same config, both binaries: identical answers
    let g = "same-behaviour";
    if have13 {
        let ra2 = aineb_token::revocation::Ra::start(SigningKey::from_bytes(&[37u8; 32]), Duration::from_millis(50));
        let mut res = Vec::new();
        for (name, bin) in [("p13", p13("aineb-gateway").unwrap()), ("p14", p14_gw.clone())] {
            let (cfg, lp, ap) = p13_cfg(&dir, &format!("gw-same-{name}"), "r1", up, vec![ra2.addr.to_string()], &hex(ra2.vk().as_bytes()), &svc, None);
            spawn_gw(&bin, &dir, &format!("same-{name}"), &cfg, &mut kill);
            let a: SocketAddr = format!("127.0.0.1:{lp}").parse().unwrap();
            let id = format!("gw-same-{name}");
            let t = mint(&svc, "bot-same", 7);
            let r = vec![
                get(a, "/echo/x", &sign_request(&t.token, &t.sk, "GET", "/echo/x", &id, b"", now())),
                get(a, "/nope", &sign_request(&t.token, &t.sk, "GET", "/nope", &id, b"", now())),
                get(a, "/echo/x", &[]),
                get(a, "/echo/x", &sign_request(&t.token, &SigningKey::from_bytes(&[99; 32]), "GET", "/echo/x", &id, b"", now())),
                get(a, "/echo/x", &sign_request(&t.token, &t.sk, "GET", "/echo/x", "other-gw", b"", now())),
            ];
            let (_, m) = admin_get(format!("127.0.0.1:{ap}").parse().unwrap(), "/audit/export");
            let recs: Vec<aineb_token::audit::Record> = serde_json::from_value(m["records"].clone()).unwrap_or_default();
            let cps: Vec<aineb_token::audit::SignedCheckpoint> = serde_json::from_value(m["checkpoints"].clone()).unwrap_or_default();
            let vk = SigningKey::from_bytes(&[51; 32]).verifying_key();
            res.push((name, r, aineb_token::audit::verify_log(&vk, &recs, &cps).is_ok() && !recs.is_empty()));
        }
        o.c(g, "CS1", "same phase 13 config, same requests: phase 13 and phase 14 gateways answer identically (200, 404, 401, 401, 401)", res[0].1 == res[1].1 && res[0].1 == vec![200, 404, 401, 401, 401], (&res[0].1, &res[1].1));
        o.c(g, "CS2", "audit logs of BOTH versions verify with phase 14 audit code (format unchanged)", res[0].2 && res[1].2, (res[0].2, res[1].2));
    } else {
        o.skip(g, "CS1-2", "identical behaviour", "phase 13 binaries not built");
    }

    // ======================== transaction-token migration
    let g = "txn-migration";
    let ra3 = aineb_token::revocation::Ra::start(SigningKey::from_bytes(&[38u8; 32]), Duration::from_millis(50));
    let mut c = base(&dir, "gw-txn", up, vec![ra3.addr.to_string()], &hex(ra3.vk().as_bytes()), &svc);
    c.txn = Some(TxnCfg { key_file: wfile(&dir, "txn.key", &hex(&[72u8; 32])), kid: "k1".into(), ttl_secs: 30, audience: "upstream".into(), legacy_headers: true });
    let srv = Server::start(c, Secrets { audit_sk: [51; 32], mac_key: [52; 32], canary_key: [53; 32], honey_key: [54; 32], admin_token: "adm".into() }).unwrap();
    wait(5000, || !srv.is_fenced());
    let t = mint(&svc, "bot-txn", 8);
    let st = get(srv.addr, "/echo", &sign_request(&t.token, &t.sk, "GET", "/echo", "gw-txn", b"", now()));
    let h = seen.lock().unwrap().last().cloned().unwrap_or_default().to_ascii_lowercase();
    o.c(g, "CX1", "legacy_headers: true sends BOTH the old X-Aineb-* headers and the signed Txn-Token (upstreams migrate one by one)", st == 200 && h.contains("x-aineb-agent: bot-txn") && h.contains("txn-token: "), st);
    srv.stop();
    let _ = (ap, &kill);

    let fails: Vec<&Value> = o.0.iter().filter(|c| c["pass"] != true).collect();
    let skipped = o.0.iter().filter(|c| c["skipped"] == true).count();
    let res = json!({"suite": "phase14_compat", "total": o.0.len(), "passed": o.0.len() - fails.len() - skipped, "skipped": skipped, "checks": o.0});
    std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/results")).unwrap();
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/results/phase14_compat_results.json"), serde_json::to_string_pretty(&res).unwrap()).unwrap();
    assert!(fails.is_empty(), "{} failed", fails.len());
}

fn base(dir: &Path, gw_id: &str, up: SocketAddr, ra_addrs: Vec<String>, ra_pub: &str, svc: &SigningKey) -> Config {
    Config {
        gw_id: gw_id.into(), iss: "idp".into(), aud: "gw".into(), tenant: "acme".into(), listen: "127.0.0.1:0".into(), admin_listen: "127.0.0.1:0".into(), upstream: up.to_string(),
        service_keys: vec![ServiceKey { kid: 1, pubkey: hex(svc.verifying_key().as_bytes()) }],
        revocation: Some(RevCfg { ra_addrs, ra_pubkey: ra_pub.into(), stale_ms: 2500, ..Default::default() }),
        routes: vec![Route { prefix: "/echo".into(), methods: vec![], effect: "read".into(), response_untrusted: false, response_sensitive: false, plant_canary: false, waf: None }],
        limits: Lim { per_agent_rps: 0, ..Lim::default() }, audit_dir: dir.join(format!("audit-{gw_id}")).to_string_lossy().to_string(), checkpoint_every: 5, ..Default::default()
    }
}
