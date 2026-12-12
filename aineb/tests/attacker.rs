//! aineb-attack: the live synthetic attacker run against real gateways — correct ones (every attack denied, no alert)
//! and deliberately mis-deployed ones (the attacker must raise exactly the right alerts).
//! Writes results/phase13_attacker_results.json.

use aineb_token::attack::{AttackConfig, Attacker, Credential, Verdict};
use aineb_token::canary::hex;
use aineb_token::revocation::{Ra, K_AGENT, K_CRED, K_HUMAN};
use aineb_token::server::*;
use aineb_token::{issue, Claims};
use ed25519_dalek::SigningKey;
use serde_json::json;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}
struct Chk {
    group: &'static str,
    id: String,
    label: String,
    ok: bool,
    observed: String,
}
struct Out(Vec<Chk>);
impl Out {
    fn c(&mut self, group: &'static str, id: &str, label: &str, ok: bool, observed: impl std::fmt::Debug) {
        let observed = format!("{observed:?}");
        println!("[{}] {id:5} {label} -> {observed}", if ok { "PASS" } else { "FAIL" });
        self.0.push(Chk { group, id: id.into(), label: label.into(), ok, observed });
    }
}
fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("aineb-attack-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}
fn upstream() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for st in l.incoming().flatten() {
            thread::spawn(move || {
                let mut w = st.try_clone().unwrap();
                let _ = st.set_read_timeout(Some(Duration::from_secs(2)));
                let mut rd = BufReader::new(st);
                loop {
                    let mut x = String::new();
                    if rd.read_line(&mut x).unwrap_or(0) == 0 || x == "\r\n" {
                        break;
                    }
                }
                let _ = w.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}");
            });
        }
    });
    port
}

const SVC: [u8; 32] = [1u8; 32];
fn mint(agent: &str, human: &str, key: &SigningKey, ttl: u64, jti: [u8; 16]) -> String {
    let t = now();
    issue(&SigningKey::from_bytes(&SVC), &Claims { kid: 1, iss: "idsvc".into(), aud: "gw".into(), tenant: "acme".into(), agent: agent.into(), human: human.into(), policy_class: 3, net_class: 1, risk: 0, cnf: key.verifying_key().to_bytes(), iat: t - 2, exp: t + ttl, jti })
}
fn cred(dir: &Path, name: &str, token: &str, key: &SigningKey) -> Credential {
    let (tf, kf) = (dir.join(format!("{name}.tok")), dir.join(format!("{name}.key")));
    std::fs::write(&tf, token).unwrap();
    std::fs::write(&kf, hex(&key.to_bytes())).unwrap();
    Credential { name: name.into(), token_file: tf.to_string_lossy().into(), key_file: kf.to_string_lossy().into() }
}

struct Env {
    dir: PathBuf,
    up: u16,
    ra: Arc<Ra>,
    canary: Credential,
    canary_key: SigningKey,
    revoked: Vec<Credential>,
}
fn env() -> Env {
    let dir = tmpdir("env");
    let ra = Ra::start(SigningKey::from_bytes(&[9u8; 32]), Duration::from_millis(50));
    let ck = SigningKey::from_bytes(&[21u8; 32]);
    let canary = cred(&dir, "canary", &mint("canary-agent", "canary@acme", &ck, 290, [1; 16]), &ck);
    let (k1, k2, k3) = (SigningKey::from_bytes(&[22u8; 32]), SigningKey::from_bytes(&[23u8; 32]), SigningKey::from_bytes(&[24u8; 32]));
    let revoked = vec![
        cred(&dir, "revoked-credential", &mint("canary-agent", "canary@acme", &k1, 290, [0xAB; 16]), &k1),
        cred(&dir, "revoked-agent", &mint("retired-agent", "canary@acme", &k2, 290, [2; 16]), &k2),
        cred(&dir, "revoked-human", &mint("canary-agent-2", "left-company@acme", &k3, 290, [3; 16]), &k3),
    ];
    ra.revoke(K_CRED, &[0xAB; 16]);
    ra.revoke(K_AGENT, b"retired-agent");
    ra.revoke(K_HUMAN, b"left-company@acme");
    Env { dir, up: upstream(), ra, canary, canary_key: ck, revoked }
}
fn gw_cfg(e: &Env, tweak: impl FnOnce(&mut Config)) -> Config {
    let mut cfg = Config {
        gw_id: "gw-stage".into(),
        iss: "idsvc".into(),
        aud: "gw".into(),
        tenant: "acme".into(),
        listen: "127.0.0.1:0".into(),
        admin_listen: "127.0.0.1:0".into(),
        upstream: format!("127.0.0.1:{}", e.up),
        service_keys: vec![ServiceKey { kid: 1, pubkey: hex(SigningKey::from_bytes(&SVC).verifying_key().as_bytes()) }],
        revocation: Some(RevCfg { ra_addr: e.ra.addr.to_string(), ra_pubkey: hex(e.ra.vk().as_bytes()), stale_ms: 3000, ..Default::default() }),
        routes: vec![Route { prefix: "/echo".into(), methods: vec![], effect: "read".into(), response_untrusted: false, response_sensitive: false, plant_canary: false, waf: None }],
        limits: Lim { per_agent_rps: 0, ..Lim::default() },
        audit_dir: e.dir.join(format!("audit-{}", free_port())).to_string_lossy().to_string(),
        checkpoint_every: 50,
        ..Default::default()
    };
    tweak(&mut cfg);
    cfg
}
fn start(cfg: Config) -> Server {
    let s = Server::start(cfg, Secrets { audit_sk: [51; 32], mac_key: [52; 32], canary_key: [53; 32], honey_key: [54; 32], admin_token: "adm".into() }).unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    while s.is_fenced() && Instant::now() < end {
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(200)); // revocations pushed
    s
}
fn acfg(e: &Env, target: String, replicas: Vec<String>) -> AttackConfig {
    AttackConfig { cross_project: None, target, replicas, gw_id: "gw-stage".into(), allowed_path: "/echo/canary".into(), unrouted_path: "/no-such-route".into(), canary: e.canary.clone(), revoked: e.revoked.clone(), tls_ca_file: None, tls_server_name: "localhost".into(), timeout_ms: 3000 }
}
fn allowed(r: &aineb_token::attack::Round) -> Vec<&str> {
    r.outcomes.iter().filter(|o| o.verdict == Verdict::Allowed).map(|o| o.id).collect()
}
fn errors(r: &aineb_token::attack::Round) -> Vec<(&str, u16)> {
    r.outcomes.iter().filter(|o| o.verdict == Verdict::Error).map(|o| (o.id, o.status)).collect()
}

struct Redis(Child);
impl Drop for Redis {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn attacker() {
    let mut o = Out(Vec::new());
    let g = "attacker";
    let e = env();
    let bin = env!("CARGO_BIN_EXE_aineb-attack");

    // A1 a correct gateway
    let gw = start(gw_cfg(&e, |_| {}));
    let mut at = Attacker::new(acfg(&e, gw.addr.to_string(), vec![])).unwrap();
    let r = at.round();
    let judged = r.outcomes.iter().filter(|x| x.verdict != Verdict::Skipped).count();
    o.c(g, "A1", "correct gateway: control request 200, every attack denied, no alert", r.control_ok && r.alerts().is_empty() && errors(&r).is_empty() && judged >= 28, (r.control_status, judged, r.alerts(), errors(&r), r.ms));
    let ids: Vec<&str> = r.outcomes.iter().map(|x| x.id).collect();
    o.c(g, "A2", "the round covers tampering, forged keys, alg tricks, replay, stolen token, foreign-gateway PoP, stale PoP, malformed / oversized / duplicate tokens, three revoked credentials, default deny, smuggling, path tricks",
        ["T01", "T04", "T05", "T06", "T09", "T15", "T16", "X2", "T17a", "T20", "T19", "T22", "T23", "T24", "G1", "G2", "G3"].iter().all(|i| ids.contains(i)), ids);

    // A3 mis-deployment: traffic reaches the service without the gateway (target = upstream)
    let cfgp = e.dir.join("bypass.json");
    std::fs::write(&cfgp, serde_json::to_string(&json!({"target": format!("127.0.0.1:{}", e.up), "gw_id": "gw-stage", "allowed_path": "/echo/canary", "canary": {"name": "canary", "token_file": e.canary.token_file, "key_file": e.canary.key_file}, "revoked": []})).unwrap()).unwrap();
    let alerts = e.dir.join("alerts.jsonl");
    let hook = e.dir.join("hook.txt");
    let out = Command::new(bin).args([cfgp.to_string_lossy().as_ref(), "--rounds", "1", "--alert-file", alerts.to_string_lossy().as_ref(), "--on-alert", &format!("echo \"$AINEB_ALERT\" >> {}", hook.display())]).output().unwrap();
    let n_alert = std::fs::read_to_string(&alerts).map(|s| s.lines().count()).unwrap_or(0);
    let n_hook = std::fs::read_to_string(&hook).map(|s| s.lines().count()).unwrap_or(0);
    o.c(g, "A3", "gateway bypassed (service reachable directly): attacks get 200, alerts written to the alert file and the on-alert hook, exit code 1",
        out.status.code() == Some(1) && n_alert >= 20 && n_hook == n_alert, (out.status.code(), n_alert, n_hook));

    // A4 revocation switched off on the gateway (FO-04): only the revoked-credential attacks must alert
    let gw_norev = start(gw_cfg(&e, |c| {
        c.revocation = None;
        c.allow_no_revocation = true;
    }));
    let mut at = Attacker::new(acfg(&e, gw_norev.addr.to_string(), vec![])).unwrap();
    let r = at.round();
    let a = allowed(&r);
    o.c(g, "A4", "gateway without revocation: exactly the three revoked credentials are allowed and alerted, nothing else", r.control_ok && a == vec!["T22", "T23", "T24"], &a);

    // A5 two replicas of one gw_id: in-memory nonce stores (AN-01) vs a shared Redis
    let mk = |kind: &str, port: u16, rid: &str| {
        start(gw_cfg(&e, |c| {
            c.replica_id = rid.into();
            if kind == "redis" {
                c.nonce_store = NonceCfg { kind: "redis".into(), addr: format!("127.0.0.1:{port}"), ..NonceCfg::default() };
            }
        }))
    };
    let (m1, m2) = (mk("memory", 0, "stage-a"), mk("memory", 0, "stage-b"));
    let mut at = Attacker::new(acfg(&e, m1.addr.to_string(), vec![m2.addr.to_string()])).unwrap();
    let r = at.round();
    o.c(g, "A5", "replicas with separate in-memory nonce stores: the cross-replica replay is allowed and alerted (and only that)", allowed(&r) == vec!["T09r1"], allowed(&r));
    let have_redis = Command::new("redis-server").arg("--version").output().is_ok();
    if have_redis {
        let rp = free_port();
        let _redis = Redis(Command::new("redis-server").args(["--port", &rp.to_string(), "--bind", "127.0.0.1", "--save", "", "--appendonly", "no"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
        let end = Instant::now() + Duration::from_secs(4);
        while TcpStream::connect(("127.0.0.1", rp)).is_err() && Instant::now() < end {
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(12_000)); // the gateways' restart blackout window (11 s) starts with a fresh Redis run_id
        let (r1, r2) = (mk("redis", rp, "stage-a"), mk("redis", rp, "stage-b"));
        thread::sleep(Duration::from_millis(11_500));
        let mut at = Attacker::new(acfg(&e, r1.addr.to_string(), vec![r2.addr.to_string()])).unwrap();
        let r = at.round();
        o.c(g, "A6", "replicas sharing Redis: the cross-replica replay is denied, no alert", r.control_ok && r.alerts().is_empty(), (r.control_status, r.alerts()));
    } else {
        o.c(g, "A6", "redis-server not installed: shared-store check SKIPPED (not passed)", false, "missing redis-server");
    }

    // A7 gateway down: the round must not report "all blocked"
    let dead = format!("127.0.0.1:{}", free_port());
    let cfgd = e.dir.join("dead.json");
    std::fs::write(&cfgd, serde_json::to_string(&json!({"target": dead, "gw_id": "gw-stage", "allowed_path": "/echo/canary", "canary": {"name": "canary", "token_file": e.canary.token_file, "key_file": e.canary.key_file}})).unwrap()).unwrap();
    let out = Command::new(bin).args([cfgd.to_string_lossy().as_ref(), "--rounds", "1"]).output().unwrap();
    let line = String::from_utf8_lossy(&out.stdout).to_string();
    let j: serde_json::Value = serde_json::from_str(line.lines().next().unwrap_or("{}")).unwrap_or_default();
    o.c(g, "A7", "gateway down: CONTROL FAILED alert, every attack reported as ERROR (not as denied), exit code 1 — never a clean pass",
        out.status.code() == Some(1) && line.contains("CONTROL FAILED") && j["denied"] == 0 && j["errors"].as_u64().unwrap_or(0) >= 25, (out.status.code(), &j["denied"], &j["errors"]));

    // A8 continuous mode against the correct gateway, with the canary token refreshed by a side job every second
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, tf, ck) = (stop.clone(), e.canary.token_file.clone(), e.canary_key.clone());
    let refresher = thread::spawn(move || {
        let mut i = 0u8;
        while !s2.load(SeqCst) {
            i = i.wrapping_add(1);
            std::fs::write(&tf, mint("canary-agent", "canary@acme", &ck, 3, [0x40 + i; 16])).unwrap();
            thread::sleep(Duration::from_millis(1000));
        }
    });
    thread::sleep(Duration::from_millis(200));
    let cfgc = e.dir.join("cont.json");
    std::fs::write(&cfgc, serde_json::to_string(&json!({"target": gw.addr.to_string(), "gw_id": "gw-stage", "allowed_path": "/echo/canary", "canary": {"name": "canary", "token_file": e.canary.token_file, "key_file": e.canary.key_file}, "revoked": e.revoked.iter().map(|c| json!({"name": c.name, "token_file": c.token_file, "key_file": c.key_file})).collect::<Vec<_>>()})).unwrap()).unwrap();
    let t = Instant::now();
    let out = Command::new(bin).args([cfgc.to_string_lossy().as_ref(), "--rounds", "4", "--interval", "4"]).output().unwrap();
    stop.store(true, SeqCst);
    refresher.join().unwrap();
    let rounds: Vec<serde_json::Value> = String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let t07: Vec<String> = rounds.iter().map(|r| r["outcomes"].as_array().unwrap().iter().find(|x| x["id"] == "T07").map(|x| x["verdict"].as_str().unwrap().to_string()).unwrap_or_default()).collect();
    let clean = rounds.iter().all(|r| r["control_ok"] == true && r["allowed"] == 0);
    o.c(g, "A8", "continuous mode, 4 rounds with a refreshed canary token: every round clean; once an earlier canary token has expired it is replayed and denied (T07)",
        out.status.code() == Some(0) && rounds.len() == 4 && clean && t07.last().map(|s| s == "Denied").unwrap_or(false) && t07[0] == "Skipped", (out.status.code(), &t07, format!("{:.1} s", t.elapsed().as_secs_f64())));
    let ms: Vec<u64> = rounds.iter().filter_map(|r| r["ms"].as_u64()).collect();
    o.c(g, "A9", "one full round takes well under a second on loopback", ms.iter().all(|m| *m < 1000), &ms);

    // A10 the same round over TLS 1.3 (staging gateways terminate TLS themselves)
    let pki = e.dir.join("pki");
    std::fs::create_dir_all(&pki).unwrap();
    let ossl = |args: &[&str]| Command::new("openssl").current_dir(&pki).args(args).output().map(|o| o.status.success()).unwrap_or(false);
    let made = ossl(&["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-subj", "/CN=stage-ca", "-days", "2"])
        && std::fs::write(pki.join("s.ext"), "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n").is_ok()
        && ossl(&["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "s.key", "-out", "s.csr", "-subj", "/CN=localhost"])
        && ossl(&["x509", "-req", "-in", "s.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "s.crt", "-days", "2", "-extfile", "s.ext"]);
    if made {
        let gw_tls = start(gw_cfg(&e, |c| c.tls = Some(TlsCfg { cert_file: pki.join("s.crt").to_string_lossy().into(), key_file: pki.join("s.key").to_string_lossy().into(), ..Default::default() })));
        let mut cfg = acfg(&e, gw_tls.addr.to_string(), vec![]);
        cfg.tls_ca_file = Some(pki.join("ca.crt").to_string_lossy().into());
        let mut at = Attacker::new(cfg).unwrap();
        let r = at.round();
        let judged = r.outcomes.iter().filter(|x| x.verdict != Verdict::Skipped).count();
        o.c(g, "A10", "the same round over TLS 1.3: control 200, every attack denied, no alert", r.control_ok && r.alerts().is_empty() && errors(&r).is_empty() && judged >= 28, (r.control_status, judged, r.alerts(), errors(&r)));
    } else {
        o.c(g, "A10", "openssl CLI missing: TLS round SKIPPED (not passed)", false, "missing openssl");
    }

    let failed: Vec<&Chk> = o.0.iter().filter(|c| !c.ok).collect();
    let doc = json!({
        "suite": "aineb-attack: live synthetic attacker against real gateways (correct and deliberately mis-deployed)",
        "environment": {"note": "gateways, revocation authority and upstream in one process on loopback; Redis on loopback; the attacker uses only a canary identity and never the identity service key"},
        "summary": {"total": o.0.len(), "failed": failed.len()},
        "checks": o.0.iter().map(|c| json!({"group": c.group, "id": c.id, "label": c.label, "ok": c.ok, "observed": c.observed})).collect::<Vec<_>>(),
    });
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("results");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("phase13_attacker_results.json"), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    println!("\n{} checks, {} failed", o.0.len(), failed.len());
    assert!(failed.is_empty(), "failed: {:?}", failed.iter().map(|c| &c.id).collect::<Vec<_>>());
}
