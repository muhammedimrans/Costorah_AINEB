//! aineb-ra: the Revocation Authority.
//!   aineb-ra --key <seed.hex> --listen 0.0.0.0:7000 --admin-listen 127.0.0.1:7001 --admin-token-file <f> --log <revocations.log> [--beat-ms 500]
//! Gateways connect to --listen. Operators revoke through the admin API (bearer token):
//!   POST /revoke   {"kind":"agent"|"human"|"credential","subject":"<name>" | "<32 hex chars of the token jti>"}
//!   GET  /status
//! CLUSTER mode (3 or 5 nodes, high availability): add
//!   --node-id N --peers "2=host:7102,3=host:7103" --rpc-listen host:7100 --cluster-key-file <hex32> --dir <state dir>
//!   [--peer-rtt-ms N]  nodes in different regions: the worst round trip between two of them. Node-to-node timeouts
//!   and the election timeout stretch to fit (phase 22: at 270 ms, the LAN defaults could never reach the far node).
//! and use --listen for the GATEWAY channel of this node. Revocations succeed only on the leader (503 not_leader + leader id
//! elsewhere) and only after a majority stored them.
//! THRESHOLD mode (phase 14): in cluster mode, replace --key with --frost-share <share.json> (from
//! `aineb-tool frost-split` or `aineb-tool frost-dkg`). No node then holds the whole revocation key; 2 of 3 nodes
//! must cooperate to sign each revocation and heartbeat. Gateways keep the same ra_pubkey.
use aineb_token::canary::hex;
use aineb_token::httpx::{read_request, write_response, Limits};
use aineb_token::ra_cluster::{ClusterCfg, ProposeErr, RaNode, Role};
use aineb_token::revocation::{Ra, K_AGENT, K_CRED, K_HUMAN};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::BufReader;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

fn unhex32(s: &str) -> [u8; 32] {
    let s = s.trim();
    assert_eq!(s.len(), 64, "key must be 64 hex chars");
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
    }
    o
}
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut d = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().min(b.len()) {
        d |= a[i] ^ b[i];
    }
    d == 0
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut f: HashMap<String, String> = HashMap::new();
    let mut i = 0;
    while i + 1 < args.len() {
        f.insert(args[i].trim_start_matches("--").to_string(), args[i + 1].clone());
        i += 2;
    }
    let need = |k: &str| f.get(k).cloned().unwrap_or_else(|| {
        eprintln!("missing --{k} (see source header)");
        std::process::exit(2)
    });
    let share = f.get("frost-share").map(|p| aineb_token::ra_cluster::share_from_json(&std::fs::read_to_string(p).expect("share file")).unwrap_or_else(|e| {
        eprintln!("bad --frost-share: {e}");
        std::process::exit(2)
    }));
    let sk = match &share {
        // threshold mode: there is no whole key on this node; this placeholder is never used for signing
        Some(_) => SigningKey::from_bytes(&{
            let mut b = [0u8; 32];
            std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").unwrap(), &mut b).unwrap();
            b
        }),
        None => SigningKey::from_bytes(&unhex32(&std::fs::read_to_string(need("key")).expect("key file"))),
    };
    let admin_token = std::fs::read_to_string(need("admin-token-file")).expect("admin token file").trim().to_string();
    let beat: u64 = f.get("beat-ms").map(|v| v.parse().expect("beat-ms")).unwrap_or(500);
    enum Backend {
        Single(Arc<Ra>),
        Cluster(RaNode),
    }
    let backend = if let Some(peers) = f.get("peers") {
        let peers: Vec<(u32, String)> = peers.split(',').filter(|p| !p.is_empty()).map(|p| {
            let (id, a) = p.split_once('=').expect("--peers id=host:port,...");
            (id.parse().expect("peer id"), a.to_string())
        }).collect();
        let ck = unhex32(&std::fs::read_to_string(need("cluster-key-file")).expect("cluster key file"));
        // nodes in different regions: the worst round trip between two of them (timeouts and elections stretch)
        let rtt: u64 = f.get("peer-rtt-ms").map(|v| v.parse().expect("--peer-rtt-ms N")).unwrap_or(0);
        let cfg = ClusterCfg {
            id: need("node-id").parse().expect("node-id"), rpc_listen: need("rpc-listen"), gw_listen: need("listen"), peers, sk: sk.clone(), cluster_key: ck,
            dir: Some(need("dir")), election_ms: (800u64.max(6 * rtt), 1600u64.max(12 * rtt)), heartbeat_ms: 150, peer_rtt_ms: rtt,
        };
        let started = match share.clone() {
            Some(th) => RaNode::start_threshold(cfg, th),
            None => RaNode::start(cfg),
        };
        Backend::Cluster(started.unwrap_or_else(|e| {
            eprintln!("refusing to start: {e}");
            std::process::exit(1)
        }))
    } else {
        Backend::Single(Ra::start_on(&need("listen"), sk.clone(), Duration::from_millis(beat), Some(&need("log"))).unwrap_or_else(|e| {
            eprintln!("refusing to start: {e}");
            std::process::exit(1)
        }))
    };
    let backend = Arc::new(backend);
    let al = TcpListener::bind(need("admin-listen")).expect("admin listen");
    match &*backend {
        Backend::Single(ra) => println!("aineb-ra: gateways on {}, admin on {}, public key {}, epoch {}", ra.addr, al.local_addr().unwrap(), hex(sk.verifying_key().as_bytes()), ra.epoch()),
        Backend::Cluster(n) => println!("aineb-ra cluster node {}: gateways on {}, peers on {}, admin on {}, public key {}{}", n.id(), n.gw_addr(), n.rpc_addr(), al.local_addr().unwrap(), hex(n.group_vk().as_bytes()), if share.is_some() { " (threshold 2-of-n, FROST)" } else { "" }),
    }
    for s in al.incoming().flatten() {
        let (backend, tok) = (backend.clone(), admin_token.clone());
        std::thread::spawn(move || {
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut w = s.try_clone().unwrap();
            let mut r = BufReader::new(s);
            let json_resp = |w: &mut std::net::TcpStream, st: u16, v: Value| {
                let _ = write_response(w, st, &[("content-type".into(), "application/json".into())], v.to_string().as_bytes(), false);
            };
            let Ok(req) = read_request(&mut r, &Limits::default()) else { return json_resp(&mut w, 400, json!({"error":"bad_request"})) };
            let ok = req.single_header("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(|t| ct_eq(t, &tok)).unwrap_or(false);
            if !ok {
                return json_resp(&mut w, 401, json!({"error":"unauthorized"}));
            }
            match (req.method.as_str(), req.path()) {
                ("GET", "/status") => match &*backend {
                    Backend::Single(ra) => json_resp(&mut w, 200, json!({"epoch": ra.epoch()})),
                    Backend::Cluster(n) => {
                        // phase 17: signing latency as leader, and cosign counters (threshold mode)
                        let mut lat = n.sign_latencies_us();
                        lat.sort_unstable();
                        let pct = |p: f64| lat.get(((lat.len() as f64 - 1.0) * p).round() as usize).copied();
                        let (ok, refused, fail) = n.threshold_stats();
                        json_resp(&mut w, 200, json!({"role": match n.role() { Role::Leader => "leader", Role::Candidate => "candidate", Role::Follower => "follower" }, "term": n.term(), "commit": n.commit_index(), "log_len": n.log_len(), "leader": n.leader_id(), "ready": n.is_ready(), "node": n.id(),
                            "signatures": lat.len(), "sign_p50_us": pct(0.5), "sign_p99_us": pct(0.99), "sign_max_us": lat.last(), "cosign_ok": ok, "cosign_refused": refused, "sign_fail": fail}))
                    }
                },
                ("POST", "/revoke") => {
                    let Ok(v) = serde_json::from_slice::<Value>(&req.body) else { return json_resp(&mut w, 400, json!({"error":"bad_json"})) };
                    let (kind, subj) = (v["kind"].as_str().unwrap_or(""), v["subject"].as_str().unwrap_or(""));
                    let (k, bytes): (u8, Vec<u8>) = match kind {
                        "agent" if !subj.is_empty() => (K_AGENT, subj.as_bytes().to_vec()),
                        "human" if !subj.is_empty() => (K_HUMAN, subj.as_bytes().to_vec()),
                        "credential" if subj.len() == 32 && subj.bytes().all(|c| c.is_ascii_hexdigit()) => (K_CRED, (0..16).map(|i| u8::from_str_radix(&subj[2 * i..2 * i + 2], 16).unwrap()).collect()),
                        _ => return json_resp(&mut w, 400, json!({"error":"bad_kind_or_subject"})),
                    };
                    match &*backend {
                        Backend::Single(ra) => match ra.try_revoke(k, &bytes) {
                            Ok(e) => json_resp(&mut w, 200, json!({"epoch": e})),
                            Err(e) => json_resp(&mut w, 500, json!({"error": format!("log write failed: {e}")})),
                        },
                        Backend::Cluster(n) => match n.propose(k, &bytes, Duration::from_millis(3000)) {
                            Ok(e) => json_resp(&mut w, 200, json!({"epoch": e})),
                            Err(ProposeErr::NotLeader(l)) => json_resp(&mut w, 503, json!({"error": "not_leader", "leader": l})),
                            Err(_) => json_resp(&mut w, 503, json!({"error": "not_acknowledged"})),
                        },
                    }
                }
                _ => json_resp(&mut w, 404, json!({"error":"not_found"})),
            }
        });
    }
}
