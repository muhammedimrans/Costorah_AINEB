//! Gateway replicas sharing a REAL Redis for replay protection: cross-replica replay, concurrency, Redis down,
//! Redis restart (blackout), auth, TTL. Skips itself (and says so) if redis-server is not installed.
//! Writes results/phase11_redis_results.json.

use aineb_token::canary::hex;
use aineb_token::client::{fresh_nonce, sign_request};
use aineb_token::revocation::Ra;
use aineb_token::server::*;
use aineb_token::{issue, Claims};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}
fn wait_until(ms: u64, f: impl Fn() -> bool) -> bool {
    let end = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < end {
        if f() {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    f()
}
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}
struct Chk {
    id: String,
    label: String,
    ok: bool,
    observed: String,
}
fn c(id: &str, label: &str, ok: bool, observed: impl ToString) -> Chk {
    Chk { id: id.into(), label: label.into(), ok, observed: observed.to_string() }
}

// ---------------------------------------------------------------- redis process
struct RedisProc {
    child: Child,
    port: u16,
}
impl RedisProc {
    fn start(port: u16, password: Option<&str>) -> RedisProc {
        let mut cmd = Command::new("redis-server");
        cmd.args(["--port", &port.to_string(), "--bind", "127.0.0.1", "--save", "", "--appendonly", "no", "--daemonize", "no"]);
        if let Some(p) = password {
            cmd.args(["--requirepass", p]);
        }
        let child = cmd.stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn redis-server");
        assert!(wait_until(4000, || TcpStream::connect(("127.0.0.1", port)).is_ok()), "redis did not start");
        RedisProc { child, port }
    }
    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
    fn cli(&self, args: &[&str]) -> String {
        let o = Command::new("redis-cli").args(["-p", &self.port.to_string(), "--raw"]).args(args).output().unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }
}
impl Drop for RedisProc {
    fn drop(&mut self) {
        self.kill();
    }
}

// ---------------------------------------------------------------- mock upstream
struct Upstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    _stop: Arc<Mutex<bool>>,
}
impl Upstream {
    fn start() -> Upstream {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let h2 = hits.clone();
        thread::spawn(move || {
            for st in l.incoming().flatten() {
                let h3 = h2.clone();
                thread::spawn(move || {
                    let mut st = st;
                    let _ = st.set_read_timeout(Some(Duration::from_secs(3)));
                    let mut rd = BufReader::new(st.try_clone().unwrap());
                    let mut line = String::new();
                    if rd.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let mut cl = 0usize;
                    loop {
                        let mut h = String::new();
                        if rd.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                        if let Some((k, v)) = h.trim_end().split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                cl = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut b = vec![0u8; cl];
                    let _ = rd.read_exact(&mut b);
                    h3.fetch_add(1, SeqCst);
                    let body = br#"{"ok":true}"#;
                    let _ = st.write_all(format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes());
                    let _ = st.write_all(body);
                });
            }
        });
        Upstream { addr, hits, _stop: Arc::new(Mutex::new(false)) }
    }
}

// ---------------------------------------------------------------- http helpers
fn http(addr: SocketAddr, bytes: &[u8]) -> Option<(u16, Vec<u8>)> {
    let mut s = TcpStream::connect(addr).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(4))).ok()?;
    s.write_all(bytes).ok()?;
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let status: u16 = line.split(' ').nth(1)?.parse().ok()?;
    let mut cl = 0usize;
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).ok()? == 0 || h == "\r\n" {
            break;
        }
        if let Some((k, v)) = h.trim_end().split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                cl = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut b = vec![0u8; cl];
    r.read_exact(&mut b).ok()?;
    Some((status, b))
}
struct Agent {
    name: String,
    sk: SigningKey,
    token: String,
}
const GW: &str = "gw-test";
fn agent(svc: &SigningKey, name: &str) -> Agent {
    let sk = SigningKey::from_bytes(&<[u8; 32]>::from(Sha256::digest(name.as_bytes())));
    let t = now();
    let token = issue(svc, &Claims { kid: 1, iss: "idp".into(), aud: "gw".into(), tenant: "acme".into(), agent: name.into(), human: "h@acme".into(), policy_class: 1, net_class: 1, risk: 0, cnf: sk.verifying_key().to_bytes(), iat: t - 5, exp: t + 250, jti: fresh_nonce() });
    Agent { name: name.into(), sk, token }
}
fn signed(a: &Agent, target: &str) -> Vec<u8> {
    let h = sign_request(&a.token, &a.sk, "GET", target, GW, b"", now());
    let mut s = format!("GET {target} HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n");
    for (k, v) in h {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("\r\n");
    s.into_bytes()
}
fn metrics(s: &Server) -> Value {
    let req = "GET /metrics HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer adm\r\nConnection: close\r\n\r\n";
    http(s.admin_addr, req.as_bytes()).map(|(_, b)| serde_json::from_slice(&b).unwrap_or(Value::Null)).unwrap_or(Value::Null)
}

// ---------------------------------------------------------------- environment
static CTR: AtomicUsize = AtomicUsize::new(0);
struct Common {
    up: Upstream,
    ra: Arc<Ra>,
    svc: SigningKey,
}
impl Common {
    fn new() -> Common {
        Common { up: Upstream::start(), ra: Ra::start(SigningKey::from_bytes(&[9u8; 32]), Duration::from_millis(50)), svc: SigningKey::from_bytes(&[1u8; 32]) }
    }
    fn replica(&self, name: &str, nonce: NonceCfg) -> Result<Server, String> {
        let dir = std::env::temp_dir().join(format!("aineb-redis-{}-{}", std::process::id(), CTR.fetch_add(1, SeqCst)));
        let cfg = Config {
            gw_id: GW.into(), iss: "idp".into(), aud: "gw".into(), tenant: "acme".into(), listen: "127.0.0.1:0".into(), admin_listen: "127.0.0.1:0".into(), upstream: self.up.addr.to_string(),
            service_keys: vec![ServiceKey { kid: 1, pubkey: hex(self.svc.verifying_key().as_bytes()) }],
            revocation: Some(RevCfg { ra_addr: self.ra.addr.to_string(), ra_pubkey: hex(self.ra.vk().as_bytes()), stale_ms: 3000, ..Default::default() }),
            routes: vec![Route { prefix: "/echo".into(), methods: vec![], effect: "read".into(), response_untrusted: false, response_sensitive: false, plant_canary: false, waf: None }],
            limits: Lim { per_agent_rps: 0, ..Lim::default() },
            audit_dir: dir.to_string_lossy().to_string(), checkpoint_every: 50, nonce_store: nonce, replica_id: name.into(), ..Default::default()
        };
        let sec = Secrets { audit_sk: [51; 32], mac_key: [52; 32], canary_key: [53; 32], honey_key: [54; 32], admin_token: "adm".into() };
        let s = Server::start(cfg, sec)?;
        assert!(wait_until(5000, || !s.is_fenced()), "replica {name} never ready");
        Ok(s)
    }
}
fn redis_cfg(port: u16, pw: Option<&str>, blackout: u64) -> NonceCfg {
    NonceCfg { kind: "redis".into(), addr: format!("127.0.0.1:{port}"), password: pw.map(|s| s.to_string()), blackout_secs: blackout, ..NonceCfg::default() }
}

#[test]
fn redis_replicas() {
    let have = Command::new("redis-server").arg("--version").output().is_ok() && Command::new("redis-cli").arg("--version").output().is_ok();
    let mut v: Vec<Chk> = vec![];
    if !have {
        v.push(c("SKIP", "redis-server not installed: Redis tests SKIPPED (not passed)", true, "skipped"));
    } else {
        run(&mut v);
    }
    let failed: Vec<&Chk> = v.iter().filter(|x| !x.ok).collect();
    for x in &v {
        println!("[{}] {:<5} {}  {}", if x.ok { "ok" } else { "FAIL" }, x.id, x.label, if x.observed.len() < 160 { x.observed.clone() } else { String::new() });
    }
    println!("\nchecks={} failed={}", v.len(), failed.len());
    let doc = json!({
        "suite": "Gateway replicas sharing a real Redis (replay protection)",
        "environment": {"redis": "redis-server 7.x on loopback, no persistence", "note": "replicas are two Server instances in one process; a real multi-host deployment is untested"},
        "summary": {"total": v.len(), "failed": failed.len(), "skipped": !have},
        "checks": v.iter().map(|x| json!({"id": x.id, "label": x.label, "ok": x.ok, "observed": x.observed})).collect::<Vec<_>>()
    });
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("results");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("phase11_redis_results.json"), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    assert!(failed.is_empty(), "failed: {:?}", failed.iter().map(|x| &x.id).collect::<Vec<_>>());
}

fn run(v: &mut Vec<Chk>) {
    let cm = Common::new();
    let mut redis = RedisProc::start(free_port(), None);
    let rp = redis.port;
    let (a, b) = (cm.replica("a", redis_cfg(rp, None, 6)).unwrap(), cm.replica("b", redis_cfg(rp, None, 6)).unwrap());
    let ag = agent(&cm.svc, "agent-1");

    // R1: a captured request replayed against the OTHER replica
    let req = signed(&ag, "/echo/1");
    let (s1, s2) = (http(a.addr, &req).map(|r| r.0), http(b.addr, &req).map(|r| r.0));
    v.push(c("R1", "request accepted by replica A is REFUSED when replayed to replica B (shared Redis); upstream hit once", s1 == Some(200) && s2 == Some(401) && cm.up.hits.load(SeqCst) == 1, format!("{s1:?} then {s2:?}, upstream {}", cm.up.hits.load(SeqCst))));

    // R2: the same attack with per-process memory stores: the gap Redis closes
    let (ma, mb) = (cm.replica("ma", NonceCfg::default()).unwrap(), cm.replica("mb", NonceCfg::default()).unwrap());
    let before = cm.up.hits.load(SeqCst);
    let req = signed(&ag, "/echo/2");
    let (m1, m2) = (http(ma.addr, &req).map(|r| r.0), http(mb.addr, &req).map(|r| r.0));
    v.push(c("R2", "CONTROL: with per-process memory stores the cross-replica replay SUCCEEDS (this is the gap the Redis store closes)", m1 == Some(200) && m2 == Some(200) && cm.up.hits.load(SeqCst) == before + 2, format!("{m1:?} and {m2:?}")));
    ma.stop();
    mb.stop();

    // R3: one signed request fired by 16 threads at two replicas at once: exactly one wins
    let before = cm.up.hits.load(SeqCst);
    let req = Arc::new(signed(&ag, "/echo/3"));
    let wins: usize = thread::scope(|s| {
        let hs: Vec<_> = (0..16).map(|i| {
            let (req, addr) = (req.clone(), if i % 2 == 0 { a.addr } else { b.addr });
            s.spawn(move || http(addr, &req).map(|r| r.0))
        }).collect();
        hs.into_iter().map(|h| h.join().unwrap()).filter(|st| *st == Some(200)).count()
    });
    v.push(c("R3", "16 threads x 2 replicas send the same signed request at once: exactly ONE is served", wins == 1 && cm.up.hits.load(SeqCst) == before + 1, format!("{wins} served, upstream +{}", cm.up.hits.load(SeqCst) - before)));

    // R4: keys carry a short TTL
    let keys = redis.cli(&["keys", "aineb:nonce:*"]);
    let first = keys.lines().next().unwrap_or("").to_string();
    let ttl: i64 = redis.cli(&["ttl", &first]).parse().unwrap_or(-9);
    v.push(c("R4", "nonce keys in Redis expire on their own (TTL 1..11 s)", !first.is_empty() && (1..=11).contains(&ttl), format!("{} keys, ttl {ttl}", keys.lines().count())));

    // R5: latency cost of the shared store (informational)
    let mem_only = cm.replica("m1", NonceCfg::default()).unwrap();
    let time = |srv: &Server| {
        let mut l: Vec<f64> = (0..200).map(|i| {
            let r = signed(&ag, &format!("/echo/l{i}"));
            let t = Instant::now();
            let _ = http(srv.addr, &r);
            t.elapsed().as_secs_f64() * 1000.0
        }).collect();
        l.sort_by(|a, b| a.partial_cmp(b).unwrap());
        (l[100], l[197])
    };
    let (rp50, rp99) = time(&a);
    let (mp50, mp99) = time(&mem_only);
    v.push(c("PERF", "per-request latency, 200 sequential requests (informational)", true, format!("redis store p50 {rp50:.2} ms p99 {rp99:.2} ms; memory store p50 {mp50:.2} ms p99 {mp99:.2} ms")));
    mem_only.stop();

    // R6: Redis dies -> fail closed (503), never an allow
    let before = cm.up.hits.load(SeqCst);
    redis.kill();
    let r = http(a.addr, &signed(&ag, "/echo/down")).map(|r| r.0);
    let r2 = http(b.addr, &signed(&ag, "/echo/down2")).map(|r| r.0);
    v.push(c("R6", "Redis down: both replicas answer 503 (fail closed), upstream untouched", r == Some(503) && r2 == Some(503) && cm.up.hits.load(SeqCst) == before, format!("{r:?} {r2:?}")));
    v.push(c("R6b", "the outage is visible in metrics", metrics(&a)["store_unavailable"].as_u64().unwrap_or(0) >= 1, metrics(&a)["store_unavailable"].to_string()));

    // R7: Redis comes back EMPTY (it forgot every nonce): a replay inside the window must still be refused
    let mut redis2 = RedisProc::start(rp, None);
    let _ = &redis2;
    thread::sleep(Duration::from_millis(100));
    let victim = signed(&ag, "/echo/victim");
    // the victim request cannot even be served right now: the restart is detected on the first fresh connection
    let during = http(a.addr, &victim).map(|r| r.0);
    v.push(c("R7", "first request after a Redis restart is refused (503): the restart is detected via Redis run_id", during == Some(503), format!("{during:?}")));
    // wait out the blackout, serve a request normally, restart Redis AGAIN, and replay it at once
    thread::sleep(Duration::from_secs(7));
    let ok_req = signed(&ag, "/echo/after");
    let after = http(a.addr, &ok_req).map(|r| r.0);
    v.push(c("R7b", "after the blackout (6 s) service resumes (200)", after == Some(200), format!("{after:?}")));
    redis2.kill();
    let mut redis3 = RedisProc::start(rp, None);
    let _ = &redis3;
    let replay = http(b.addr, &ok_req).map(|r| r.0);
    v.push(c("R7c", "that accepted request, replayed right after a SECOND Redis restart wiped its nonce, is refused", replay == Some(503) || replay == Some(401), format!("{replay:?}")));
    v.push(c("R7d", "the refusals caused by the restart blackout are counted in metrics", metrics(&b)["store_unavailable"].as_u64().unwrap_or(0) >= 1, format!("store_unavailable={}", metrics(&b)["store_unavailable"])));
    thread::sleep(Duration::from_secs(7));
    let late = http(b.addr, &ok_req).map(|r| r.0);
    v.push(c("R7e", "replaying it after the blackout is refused too (its timestamp is outside the 5 s window)", late == Some(401), format!("{late:?}")));
    let fresh = http(b.addr, &signed(&ag, "/echo/fresh")).map(|r| r.0);
    v.push(c("R7f", "fresh requests are served again", fresh == Some(200), format!("{fresh:?}")));
    a.stop();
    b.stop();
    redis3.kill();

    // R8: Redis AUTH
    let pw = "s3cret-pw";
    let mut rauth = RedisProc::start(free_port(), Some(pw));
    let ok = cm.replica("p1", redis_cfg(rauth.port, Some(pw), 6));
    v.push(c("R8", "gateway authenticates to a password-protected Redis and serves requests", ok.as_ref().map(|s| http(s.addr, &signed(&ag, "/echo/pw")).map(|r| r.0) == Some(200)).unwrap_or(false), ok.as_ref().err().cloned().unwrap_or_default()));
    if let Ok(s) = ok {
        s.stop();
    }
    let bad = cm.replica("p2", redis_cfg(rauth.port, Some("wrong"), 6));
    v.push(c("R8b", "wrong Redis password: the gateway refuses to start", bad.is_err(), bad.err().unwrap_or_default()));
    let none = cm.replica("p3", redis_cfg(rauth.port, None, 6));
    v.push(c("R8c", "missing Redis password: the gateway refuses to start", none.is_err(), none.err().unwrap_or_default()));
    rauth.kill();
    // R10: Redis is REACHABLE but refuses writes (demoted to a read-only replica / out of memory): still fail closed
    let mut rro = RedisProc::start(free_port(), None);
    let q = cm.replica("q1", redis_cfg(rro.port, None, 6)).unwrap();
    let ag2 = agent(&cm.svc, "agent-ro");
    let ok_before = http(q.addr, &signed(&ag2, "/echo/ro1")).map(|r| r.0);
    let hits = cm.up.hits.load(SeqCst);
    rro.cli(&["replicaof", "127.0.0.1", "1"]);
    let ro = http(q.addr, &signed(&ag2, "/echo/ro2")).map(|r| r.0);
    v.push(c("R10", "Redis reachable but READ-ONLY (SET fails): 503, never an allow; upstream untouched", ok_before == Some(200) && ro == Some(503) && cm.up.hits.load(SeqCst) == hits, format!("{ok_before:?} then {ro:?}")));
    rro.cli(&["replicaof", "no", "one"]);
    thread::sleep(Duration::from_millis(300));
    let back = http(q.addr, &signed(&ag2, "/echo/ro3")).map(|r| r.0);
    v.push(c("R10b", "service resumes once Redis accepts writes again", back == Some(200), format!("{back:?}")));
    q.stop();
    rro.kill();
    let dead = cm.replica("p4", redis_cfg(free_port(), None, 6));
    v.push(c("R9", "Redis unreachable at startup: the gateway refuses to start (fail fast)", dead.is_err(), dead.err().unwrap_or_default()));
}
