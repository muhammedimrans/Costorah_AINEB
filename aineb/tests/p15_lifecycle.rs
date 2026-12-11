//! Phase 15: identity lifecycle sync. An SSF transmitter (Entra- / Okta-shaped, RS256 SETs) pushes CAEP and RISC
//! events to the identity service; the identity service suspends humans and revokes their live AINEB tokens and
//! Biscuits through the REAL aineb-ra binary; the gateway applies the revocations and closes open connections.
//! Also RFC 8936 poll delivery, out-of-order events, restarts, and every refusal path of the receiver.
//! Writes results/phase15_lifecycle_results.json.

mod support;
use aineb_token::canary::hex;
use aineb_token::delegation::{self, Narrowing};
use aineb_token::idsvc::*;
use aineb_token::pop_input;
use aineb_token::server::*;
use aws_lc_rs::rsa::{KeyPair as RsaKey, KeySize};
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use support::*;

const ENTRA_ISS: &str = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0";
const SSF_ISS: &str = "https://ssf.entra.test/tenant-1111";
const RCV_AUD: &str = "https://aineb.acme.test/ssf";
const BOT: &str = "spiffe://example.org/agent/research-bot";
const SVC: &str = "aineb-idsvc";
const CAEP: &str = "https://schemas.openid.net/secevent/caep/event-type/";
const RISC: &str = "https://schemas.openid.net/secevent/risc/event-type/";
const PUSH_TOKEN: &str = "push-bearer-0123456789abcdef";

struct Idp {
    entra: RsaKey,
    spire: EcdsaKeyPair,
    ssf: RsaKey,
    ssf_ec: EcdsaKeyPair,
}
impl Idp {
    fn user(&self, oid: &str) -> String {
        let t = now() as i64;
        rsa_jwt(&self.entra, "e1", &json!({"iss": ENTRA_ISS, "aud": "api://aineb", "oid": oid, "scp": "agent.delegate", "iat": t - 5, "exp": t + 3000}))
    }
    fn svid(&self) -> String {
        let t = now() as i64;
        ec_jwt(&self.spire, &json!({"alg": "ES256", "kid": "s1", "typ": "JWT"}), &json!({"aud": [SVC], "sub": BOT, "iat": t - 5, "exp": t + 300}))
    }
    /// A Security Event Token. `sub` is the SSF 1.0 top-level sub_id.
    fn set(&self, jti: &str, events: Value, sub: Value, iat: i64) -> String {
        rsa_sign(&self.ssf, &json!({"alg": "RS256", "kid": "ssf1", "typ": "secevent+jwt"}), &json!({"iss": SSF_ISS, "aud": RCV_AUD, "iat": iat, "jti": jti, "sub_id": sub, "events": events}))
    }
    fn set_raw(&self, hdr: Value, claims: Value) -> String {
        rsa_sign(&self.ssf, &hdr, &claims)
    }
}
fn iss_sub(oid: &str) -> Value {
    json!({"format": "iss_sub", "iss": ENTRA_ISS, "sub": oid})
}
fn ev(name: &str, body: Value) -> Value {
    let mut m = serde_json::Map::new();
    m.insert(name.to_string(), body);
    Value::Object(m)
}

fn push(addr: SocketAddr, set: &str, bearer: Option<&str>, ctype: &str) -> Resp {
    let mut h = Vec::new();
    if let Some(b) = bearer {
        h.push(("authorization".to_string(), format!("Bearer {b}")));
    }
    raw(addr, &build("POST", "/ssf/events", &h, set.as_bytes(), true, ctype))
}
fn push_ok(addr: SocketAddr, set: &str) -> Resp {
    push(addr, set, Some(PUSH_TOKEN), "application/secevent+jwt")
}

fn exchange(svc: SocketAddr, idp: &Idp, oid: &str, agent: &SigningKey, extra: &[(&str, &str)]) -> (u16, Value) {
    let mut form = build_exchange_form(SVC, &idp.user(oid), &idp.svid(), agent, now(), rnd16());
    if !extra.is_empty() {
        form = format!("{form}&{}", form_encode(extra));
    }
    let r = raw(svc, &build("POST", "/token", &[], form.as_bytes(), true, "application/x-www-form-urlencoded"));
    (r.status, r.json())
}

struct Ids {
    svc: IdSvc,
    dir: std::path::PathBuf,
}

fn idsvc_cfg(idp: &Idp, dir: &std::path::PathBuf) -> (IdSvcConfig, IdSvcExt) {
    let ks = |file: String| KeySourceCfg { file: Some(file), url: None, ca_file: None, refresh_secs: 300, unknown_kid_refetch_secs: 1, max_stale_secs: 86400 };
    let entra_file = wfile(dir, "entra.json", json!({"keys": [rsa_jwk(&idp.entra, "e1")]}).to_string().as_bytes());
    let bundle = wfile(dir, "bundle.json", json!({"keys": [ec_jwk(&idp.spire, "s1", "jwt-svid")]}).to_string().as_bytes());
    let g = |sub: &str| GrantCfg { issuer: "entra".into(), subject: sub.into(), agent: BOT.into(), tenant: "acme".into(), policy_class: 1, net_class: 1, risk: 0 };
    let cfg = IdSvcConfig {
        iss: SVC.into(),
        aud: "gw".into(),
        kid: 1,
        signing_key_file: String::new(),
        listen: "127.0.0.1:0".into(),
        tls: None,
        token_ttl_secs: 240,
        human_issuers: vec![HumanIssuerCfg { email_claim: None, name: "entra".into(), issuer: ENTRA_ISS.into(), audience: "api://aineb".into(), algs: vec!["RS256".into()], keys: ks(entra_file), subject_claim: "oid".into(), required_scope: "agent.delegate".into(), id_token: false, required_claims: HashMap::new(), leeway_secs: 60, max_lifetime_secs: 3600 }],
        spiffe: SpiffeCfg { trust_domain: "example.org".into(), audience: SVC.into(), bundle: ks(bundle), leeway_secs: 30, max_lifetime_secs: 3600 },
        grants: vec![g("alice-oid"), g("bob-oid"), g("carol-oid"), g("dave-oid"), g("erin-oid"), g("frank-oid"), g("gina-oid")],
        audit_file: None,
    };
    let ext: IdSvcExt = serde_json::from_value(json!({
        "biscuit_root_key_file": wfile(dir, "broot.hex", hex(&[91u8; 32]).as_bytes()),
        "biscuit_rights": {BOT: ["GET:/files/", "tools/call:echo"]}
    }))
    .unwrap();
    (cfg, ext)
}
fn lifecycle(idp: &Idp, dir: &std::path::PathBuf, ra: &RaProc, extra: Value) -> IdSvcLifecycle {
    let ssf_keys = wfile(dir, "ssf-jwks.json", json!({"keys": [rsa_jwk(&idp.ssf, "ssf1"), ec_jwk(&idp.ssf_ec, "ssf-ec", "sig")]}).to_string().as_bytes());
    let mut v = json!({"ssf": {
        "transmitters": [{"name": "entra-ssf", "issuer": SSF_ISS, "audience": RCV_AUD, "algs": ["RS256", "ES256"],
            "keys": {"file": ssf_keys, "refresh_secs": 300, "unknown_kid_refetch_secs": 1, "max_stale_secs": 86400}, "human_issuer": "entra"}],
        "push_token_file": wfile(dir, "push.tok", PUSH_TOKEN.as_bytes()),
        "ra_admin": [ra.admin.to_string()],
        "ra_token_file": ra.token_file.clone(),
        "state_dir": dir.join("ssf-state").to_string_lossy(),
        "max_age_secs": 3600,
        "subject_map": {"email:frank@acme.test": "entra:frank-oid"}
    }});
    if let Value::Object(m) = extra {
        for (k, x) in m {
            v["ssf"][k] = x;
        }
    }
    serde_json::from_value(v).unwrap()
}
fn start_ids(idp: &Idp, dir: &std::path::PathBuf, ra: &RaProc, extra: Value) -> Ids {
    let (cfg, ext) = idsvc_cfg(idp, dir);
    let svc = IdSvc::start_full(cfg, SigningKey::from_bytes(&[77u8; 32]), ext, lifecycle(idp, dir, ra, extra)).unwrap();
    Ids { svc, dir: dir.clone() }
}

/// Wait until a kept-alive connection is closed by the gateway; returns how long that took.
fn closed_within(mut s: std::net::TcpStream, ms: u64) -> Option<u128> {
    let t = Instant::now();
    s.set_read_timeout(Some(Duration::from_millis(ms))).unwrap();
    let mut b = [0u8; 1];
    match s.read(&mut b) {
        Ok(0) => Some(t.elapsed().as_millis()),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => Some(t.elapsed().as_millis()),
        _ => None,
    }
}

/// RFC 8936 transmitter mock: a queue of SETs, served in batches; acked jtis are removed; setErrs recorded.
struct PollTx {
    addr: SocketAddr,
    queue: Arc<Mutex<Vec<(String, String)>>>,
    errs: Arc<Mutex<Vec<Value>>>,
    acks: Arc<Mutex<Vec<String>>>,
}
fn poll_tx(bearer: &'static str) -> PollTx {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (queue, errs, acks) = (Arc::new(Mutex::new(Vec::<(String, String)>::new())), Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
    let (q2, e2, a2) = (queue.clone(), errs.clone(), acks.clone());
    thread::spawn(move || {
        for st in l.incoming().flatten() {
            let (queue, errs, acks) = (q2.clone(), e2.clone(), a2.clone());
            thread::spawn(move || {
                let mut w = st.try_clone().unwrap();
                let mut rd = BufReader::new(st);
                let (mut cl, mut auth) = (0usize, String::new());
                loop {
                    let mut x = String::new();
                    if rd.read_line(&mut x).unwrap_or(0) == 0 || x == "\r\n" {
                        break;
                    }
                    let lx = x.to_ascii_lowercase();
                    if let Some(v) = lx.strip_prefix("content-length:") {
                        cl = v.trim().parse().unwrap_or(0);
                    }
                    if lx.starts_with("authorization:") {
                        auth = x.splitn(2, ':').nth(1).unwrap_or("").trim().to_string();
                    }
                }
                let mut b = vec![0u8; cl];
                let _ = rd.read_exact(&mut b);
                if auth != format!("Bearer {bearer}") {
                    let _ = w.write_all(b"HTTP/1.0 401 X\r\nContent-Length: 0\r\n\r\n");
                    return;
                }
                let req: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
                let mut q = queue.lock().unwrap();
                for a in req["ack"].as_array().into_iter().flatten() {
                    if let Some(j) = a.as_str() {
                        acks.lock().unwrap().push(j.to_string());
                        q.retain(|(x, _)| x != j);
                    }
                }
                if let Some(e) = req["setErrs"].as_object() {
                    for (j, v) in e {
                        errs.lock().unwrap().push(json!({"jti": j, "err": v}));
                        q.retain(|(x, _)| x != j);
                    }
                }
                let max = req["maxEvents"].as_u64().unwrap_or(10) as usize;
                let sets: serde_json::Map<String, Value> = q.iter().take(max).map(|(j, s)| (j.clone(), Value::String(s.clone()))).collect();
                let more = q.len() > max;
                let body = json!({"sets": sets, "moreAvailable": more}).to_string();
                let _ = w.write_all(format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
            });
        }
    });
    PollTx { addr, queue, errs, acks }
}

#[test]
fn phase15_lifecycle() {
    let mut o = Out::new();
    let dir = tmpdir("lifecycle");
    let idp = Idp {
        entra: RsaKey::generate(KeySize::Rsa2048).unwrap(),
        spire: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
        ssf: RsaKey::generate(KeySize::Rsa2048).unwrap(),
        ssf_ec: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
    };
    let ra = ra_bin(&dir, 41, None, None);
    let up = upstream();
    let svc_vk = hex(SigningKey::from_bytes(&[77u8; 32]).verifying_key().as_bytes());
    let mut cfg = base_cfg("p15-life", &svc_vk, SVC, up.addr, Some(RevCfg { ra_addr: ra.listen.to_string(), ra_pubkey: ra.pubkey.clone(), stale_ms: 3000, ..Default::default() }));
    cfg.verbose_errors = true;
    cfg.delegation = Some(DelegationCfg { root_pubkey: hex(&delegation::root_keypair(&[91u8; 32]).unwrap().public().to_bytes()), max_depth: 2 });
    let gw = start_gw(cfg);
    let ids = start_ids(&idp, &dir, &ra, Value::Null);
    let svc = ids.svc.addr;
    let core = ids.svc.core.clone();
    let ssf = core.ssf.clone().unwrap();
    let g = "lifecycle";

    // ---- baseline: alice and bob get tokens and use the gateway
    let ka = SigningKey::from_bytes(&[1u8; 32]);
    let kb = SigningKey::from_bytes(&[2u8; 32]);
    let (s1, v1) = exchange(svc, &idp, "alice-oid", &ka, &[]);
    let (s2, v2) = exchange(svc, &idp, "bob-oid", &kb, &[]);
    let alice = Agent { token: v1["access_token"].as_str().unwrap_or("").into(), sk: ka.clone() };
    let bob = Agent { token: v2["access_token"].as_str().unwrap_or("").into(), sk: kb.clone() };
    let (ra1, rb1) = (alice.call(&gw, "GET", "/files/a", b""), bob.call(&gw, "GET", "/files/b", b""));
    o.c(g, "LS0", "baseline: tokens from the identity service work at the gateway; each issue is recorded in the ledger", s1 == 200 && s2 == 200 && ra1.status == 200 && rb1.status == 200 && ssf.live_credentials("entra:alice-oid", now()).len() == 1, (s1, s2, ra1.status, rb1.status));

    // ---- LS1: CAEP session-revoked -> alice's live token revoked; her open connection closed; bob untouched
    let (conn, first) = alice.open(&gw, "/files/keepalive");
    let t0 = Instant::now();
    let r = push_ok(svc, &idp.set("set-1", ev(&format!("{CAEP}session-revoked"), json!({"event_timestamp": now()})), iss_sub("alice-oid"), now() as i64));
    let closed = closed_within(conn, 5000);
    let e2e = t0.elapsed().as_millis();
    let after = alice.call(&gw, "GET", "/files/a", b"");
    let bob_after = bob.call(&gw, "GET", "/files/b", b"");
    o.c(g, "LS1", "CAEP session-revoked: 202; alice's open connection closed and her token refused (RevokedCredential); bob unaffected", r.status == 202 && first.map(|x| x.status) == Some(200) && closed.is_some() && after.status == 401 && bob_after.status == 200, (r.status, closed, after.status, after.text(), bob_after.status));
    o.extra.insert("session_revoked_to_connection_closed_ms".into(), json!(closed));
    o.extra.insert("session_revoked_end_to_end_ms".into(), json!(e2e));
    // session revocation does not suspend: alice can get a new token (she signs in again)
    let (s_new, v_new) = exchange(svc, &idp, "alice-oid", &ka, &[]);
    let alice2 = Agent { token: v_new["access_token"].as_str().unwrap_or("").into(), sk: ka.clone() };
    o.c(g, "LS2", "session revocation is not a suspension: a NEW token (new sign-in) works; the revoked one stays revoked", s_new == 200 && alice2.call(&gw, "GET", "/files/a", b"").status == 200 && alice.call(&gw, "GET", "/files/a", b"").status == 401, s_new);

    // ---- LS3: RISC account-disabled -> suspension (no new tokens) + live tokens revoked, incl. a Biscuit and its sub-agent
    let kc = SigningKey::from_bytes(&[3u8; 32]);
    let (_, vc) = exchange(svc, &idp, "carol-oid", &kc, &[]);
    let carol = Agent { token: vc["access_token"].as_str().unwrap_or("").into(), sk: kc.clone() };
    let (sb, vb) = exchange(svc, &idp, "carol-oid", &kc, &[("requested_token_type", BISCUIT_TYPE)]);
    let biscuit = vb["access_token"].as_str().unwrap_or("").to_string();
    let sub = SigningKey::from_bytes(&[4u8; 32]);
    let root_pk = delegation::root_keypair(&[91u8; 32]).unwrap().public();
    let sub_tok = delegation::delegate(&biscuit, &root_pk, &kc, sub.verifying_key().to_bytes(), "helper", &Narrowing::default()).unwrap_or_default();
    let bcall = |tok: &str, sk: &SigningKey, target: &str| {
        let n = rnd16();
        let t = now();
        let sig = sk.sign(&pop_input("GET", target, &gw.id, b"", &n, t)).to_bytes();
        raw(gw.addr, &build("GET", target, &[("x-agent-biscuit".into(), tok.into()), ("x-aineb-pop".into(), B64.encode(sig)), ("x-aineb-nonce".into(), B64.encode(n)), ("x-aineb-ts".into(), t.to_string())], b"", true, "application/json"))
    };
    let pre = (carol.call(&gw, "GET", "/files/c", b"").status, bcall(&biscuit, &kc, "/files/c").status, bcall(&sub_tok, &sub, "/files/c").status);
    let r = push_ok(svc, &idp.set("set-2", ev(&format!("{RISC}account-disabled"), json!({"reason": "hijacking"})), iss_sub("carol-oid"), now() as i64));
    let suspended_now = ssf.is_suspended("entra:carol-oid");
    let (sx, vx) = exchange(svc, &idp, "carol-oid", &kc, &[]);
    let all_revoked = wait_until(3000, || carol.call(&gw, "GET", "/files/c", b"").status == 401 && bcall(&biscuit, &kc, "/files/c").status == 401 && bcall(&sub_tok, &sub, "/files/c").status == 401);
    o.c(g, "LS3", "RISC account-disabled: suspended before the 202; new exchange refused (403); her AINEB token, her Biscuit AND the sub-agent delegated from it all refused", sb == 200 && pre == (200, 200, 200) && r.status == 202 && suspended_now && sx == 403 && all_revoked, (pre, r.status, suspended_now, sx, vx["error_description"].clone(), all_revoked));

    // ---- LS4: account-enabled lifts the suspension; old credentials stay revoked
    let r = push_ok(svc, &idp.set("set-3", ev(&format!("{RISC}account-enabled"), json!({})), iss_sub("carol-oid"), now() as i64 + 1));
    let (se, ve) = exchange(svc, &idp, "carol-oid", &kc, &[]);
    let carol2 = Agent { token: ve["access_token"].as_str().unwrap_or("").into(), sk: kc.clone() };
    o.c(g, "LS4", "RISC account-enabled: new exchange works again; the credentials revoked while disabled stay revoked", r.status == 202 && se == 200 && carol2.call(&gw, "GET", "/files/c", b"").status == 200 && carol.call(&gw, "GET", "/files/c", b"").status == 401, (r.status, se));

    // ---- LS5: out of order: an OLDER account-enabled arriving after a newer account-disabled does not re-enable
    let t = now() as i64;
    let r1 = push_ok(svc, &idp.set("set-4", ev(&format!("{RISC}account-disabled"), json!({})), iss_sub("carol-oid"), t + 10));
    let r2 = push_ok(svc, &idp.set("set-5", ev(&format!("{RISC}account-enabled"), json!({})), iss_sub("carol-oid"), t + 5));
    o.c(g, "LS5", "out-of-order delivery: an older account-enabled after a newer account-disabled is ignored (still suspended)", r1.status == 202 && r2.status == 202 && ssf.is_suspended("entra:carol-oid") && exchange(svc, &idp, "carol-oid", &kc, &[]).0 == 403, (r1.status, r2.status));

    // ---- LS6: account-purged -> the human is revoked at the gateways (even tokens not in this service's ledger)
    let kd = SigningKey::from_bytes(&[5u8; 32]);
    let (_, vd) = exchange(svc, &idp, "dave-oid", &kd, &[]);
    let dave = Agent { token: vd["access_token"].as_str().unwrap_or("").into(), sk: kd.clone() };
    // a token for dave the ledger never saw (e.g. issued by another replica) is still cut by the human revocation
    let foreign = {
        let t = now();
        let c = aineb_token::Claims { kid: 1, iss: SVC.into(), aud: "gw".into(), tenant: "acme".into(), agent: BOT.into(), human: "entra:dave-oid".into(), policy_class: 1, net_class: 1, risk: 0, cnf: kd.verifying_key().to_bytes(), iat: t, exp: t + 200, jti: rnd16() };
        Agent { token: aineb_token::issue(&SigningKey::from_bytes(&[77u8; 32]), &c), sk: kd.clone() }
    };
    let pre = (dave.call(&gw, "GET", "/files/d", b"").status, foreign.call(&gw, "GET", "/files/d", b"").status);
    let r = push_ok(svc, &idp.set("set-6", ev(&format!("{RISC}account-purged"), json!({})), iss_sub("dave-oid"), now() as i64));
    let gone = wait_until(3000, || {
        let f = foreign.call(&gw, "GET", "/files/d", b"");
        f.status == 401 && f.text().contains("RevokedHuman")
    });
    o.c(g, "LS6", "RISC account-purged: human revoked at the gateway (RevokedHuman), also for a token this service never recorded", pre == (200, 200) && r.status == 202 && gone && dave.call(&gw, "GET", "/files/d", b"").status == 401, (pre, r.status, gone));

    // ---- receiver refusals: nothing applied
    let ke = SigningKey::from_bytes(&[6u8; 32]);
    let (_, vee) = exchange(svc, &idp, "erin-oid", &ke, &[]);
    let erin = Agent { token: vee["access_token"].as_str().unwrap_or("").into(), sk: ke.clone() };
    let good = |jti: &str| idp.set(jti, ev(&format!("{CAEP}session-revoked"), json!({})), iss_sub("erin-oid"), now() as i64);
    let other_rsa = RsaKey::generate(KeySize::Rsa2048).unwrap();
    let forged = rsa_sign(&other_rsa, &json!({"alg": "RS256", "kid": "ssf1", "typ": "secevent+jwt"}), &json!({"iss": SSF_ISS, "aud": RCV_AUD, "iat": now(), "jti": "f1", "sub_id": iss_sub("erin-oid"), "events": ev(&format!("{CAEP}session-revoked"), json!({}))}));
    let rf = push_ok(svc, &forged);
    o.c(g, "LS7", "SET signed by another key (same kid): 400 invalid_key", rf.status == 400 && rf.json()["err"] == "invalid_key", (rf.status, rf.json()));
    let wrong_iss = idp.set_raw(json!({"alg": "RS256", "kid": "ssf1", "typ": "secevent+jwt"}), json!({"iss": "https://evil.test", "aud": RCV_AUD, "iat": now(), "jti": "f2", "sub_id": iss_sub("erin-oid"), "events": ev(&format!("{CAEP}session-revoked"), json!({}))}));
    let wrong_aud = idp.set_raw(json!({"alg": "RS256", "kid": "ssf1", "typ": "secevent+jwt"}), json!({"iss": SSF_ISS, "aud": "https://someone-else", "iat": now(), "jti": "f3", "sub_id": iss_sub("erin-oid"), "events": ev(&format!("{CAEP}session-revoked"), json!({}))}));
    let (ri, rau) = (push_ok(svc, &wrong_iss), push_ok(svc, &wrong_aud));
    o.c(g, "LS8", "unknown issuer: 400 invalid_issuer; wrong audience: 400 invalid_audience", ri.json()["err"] == "invalid_issuer" && rau.json()["err"] == "invalid_audience", (ri.json(), rau.json()));
    let stale = idp.set("f4", ev(&format!("{CAEP}session-revoked"), json!({})), iss_sub("erin-oid"), now() as i64 - 7200);
    let future = idp.set("f5", ev(&format!("{CAEP}session-revoked"), json!({})), iss_sub("erin-oid"), now() as i64 + 3600);
    let (rs, rfu) = (push_ok(svc, &stale), push_ok(svc, &future));
    o.c(g, "LS9", "SET older than max_age or issued in the future: 400 invalid_request", rs.status == 400 && rfu.status == 400, (rs.json(), rfu.json()));
    let no_typ = idp.set_raw(json!({"alg": "RS256", "kid": "ssf1"}), json!({"iss": SSF_ISS, "aud": RCV_AUD, "iat": now(), "jti": "f6", "sub_id": iss_sub("erin-oid"), "events": ev(&format!("{CAEP}session-revoked"), json!({}))}));
    let id_token_typ = idp.set_raw(json!({"alg": "RS256", "kid": "ssf1", "typ": "JWT"}), json!({"iss": SSF_ISS, "aud": RCV_AUD, "iat": now(), "jti": "f7", "sub_id": iss_sub("erin-oid"), "events": ev(&format!("{CAEP}session-revoked"), json!({})), "exp": now() + 300}));
    let jwk_hdr = idp.set_raw(json!({"alg": "RS256", "kid": "ssf1", "typ": "secevent+jwt", "jwk": rsa_jwk(&other_rsa, "x")}), json!({"iss": SSF_ISS, "aud": RCV_AUD, "iat": now(), "jti": "f8", "sub_id": iss_sub("erin-oid"), "events": ev(&format!("{CAEP}session-revoked"), json!({}))}));
    let none_alg = format!("{}.{}.", B64.encode(json!({"alg": "none", "typ": "secevent+jwt"}).to_string()), B64.encode(json!({"iss": SSF_ISS, "aud": RCV_AUD, "iat": now(), "jti": "f9", "events": ev(&format!("{CAEP}session-revoked"), json!({"subject": iss_sub("erin-oid")}))}).to_string()));
    let rr: Vec<u16> = [no_typ, id_token_typ, jwk_hdr, none_alg].iter().map(|t| push_ok(svc, t).status).collect();
    o.c(g, "LS10", "no typ, typ JWT (an ID token is not a SET), a key in the header, alg none: all 400", rr.iter().all(|s| *s == 400), &rr);
    let no_events = idp.set_raw(json!({"alg": "RS256", "kid": "ssf1", "typ": "secevent+jwt"}), json!({"iss": SSF_ISS, "aud": RCV_AUD, "iat": now(), "jti": "f10", "events": {}}));
    let dup = format!("{}.{}", B64.encode(json!({"alg": "RS256", "kid": "ssf1", "typ": "secevent+jwt"}).to_string()), B64.encode(r#"{"iss":"x","iss":"y"}"#));
    let rr2 = (push_ok(svc, &no_events).status, push_ok(svc, &format!("{dup}.AAAA")).status);
    o.c(g, "LS11", "empty events object, duplicate JSON members: 400", rr2 == (400, 400), rr2);
    let (r_nobear, r_badbear, r_ct) = (push(svc, &good("f11"), None, "application/secevent+jwt"), push(svc, &good("f12"), Some("wrong-bearer-0123456789"), "application/secevent+jwt"), push(svc, &good("f13"), Some(PUSH_TOKEN), "application/json"));
    o.c(g, "LS12", "push without or with a wrong bearer: 401; wrong content type: 400", r_nobear.status == 401 && r_badbear.status == 401 && r_ct.status == 400, (r_nobear.status, r_badbear.status, r_ct.status));
    thread::sleep(Duration::from_millis(300));
    o.c(g, "LS13", "after all refused SETs: erin's token still works (nothing was applied)", erin.call(&gw, "GET", "/files/e", b"").status == 200, ());

    // ---- duplicates, unknown events, unmapped subjects, verification, email subjects, ES256 transmitter key
    let applied0 = ssf.stats.events_applied.load(std::sync::atomic::Ordering::SeqCst);
    let once = idp.set("dup-1", ev(&format!("{CAEP}token-claims-change"), json!({"claims": {"role": "x"}})), iss_sub("erin-oid"), now() as i64);
    let (d1, d2) = (push_ok(svc, &once), push_ok(svc, &once));
    let dups = ssf.stats.duplicates.load(std::sync::atomic::Ordering::SeqCst);
    o.c(g, "LS14", "the same SET twice: both 202, applied once (duplicate counted); unknown / informational events change nothing", d1.status == 202 && d2.status == 202 && dups >= 1 && ssf.stats.events_applied.load(std::sync::atomic::Ordering::SeqCst) == applied0 && erin.call(&gw, "GET", "/files/e", b"").status == 200, (d1.status, d2.status, dups));
    let unm = push_ok(svc, &idp.set("unm-1", ev(&format!("{RISC}account-disabled"), json!({})), json!({"format": "email", "email": "nobody@acme.test"}), now() as i64));
    o.c(g, "LS15", "a subject that maps to no human: 202 (the transmitter must not retry forever) and counted as unmapped", unm.status == 202 && ssf.stats.unmapped_subjects.load(std::sync::atomic::Ordering::SeqCst) >= 1, unm.status);
    let ver = push_ok(svc, &idp.set("ver-1", ev("https://schemas.openid.net/secevent/ssf/event-type/verification", json!({"state": "VGhlIHN0YXRl"})), Value::Null, now() as i64));
    let st = raw(svc, &build("GET", "/ssf/status", &[("authorization".into(), format!("Bearer {PUSH_TOKEN}"))], b"", true, "application/json"));
    let st_noauth = raw(svc, &build("GET", "/ssf/status", &[], b"", true, "application/json"));
    o.c(g, "LS16", "SSF verification event: 202 and its state recorded; status view needs the bearer (it names suspended humans)", ver.status == 202 && st.json()["verification_state"] == "VGhlIHN0YXRl" && st_noauth.status == 401, (ver.status, st.json()["verification_state"].clone(), st_noauth.status));
    let kf = SigningKey::from_bytes(&[7u8; 32]);
    let (_, vf) = exchange(svc, &idp, "frank-oid", &kf, &[]);
    let frank = Agent { token: vf["access_token"].as_str().unwrap_or("").into(), sk: kf.clone() };
    let pre_f = frank.call(&gw, "GET", "/files/f", b"").status;
    let es = ec_jwt(&idp.ssf_ec, &json!({"alg": "ES256", "kid": "ssf-ec", "typ": "secevent+jwt"}), &json!({"iss": SSF_ISS, "aud": RCV_AUD, "iat": now(), "jti": "es-1", "events": ev(&format!("{CAEP}credential-change"), json!({"change_type": "revoke", "credential_type": "fido2-roaming", "subject": {"format": "email", "email": "Frank@Acme.test"}}))}));
    let rfe = push_ok(svc, &es);
    let fgone = wait_until(3000, || frank.call(&gw, "GET", "/files/f", b"").status == 401);
    o.c(g, "LS17", "ES256-signed SET, CAEP credential-change, subject inside the event as an email (mapped, case-insensitive): frank's token revoked", pre_f == 200 && rfe.status == 202 && fgone, (pre_f, rfe.status, fgone));
    let kg = SigningKey::from_bytes(&[8u8; 32]);
    let (_, vg) = exchange(svc, &idp, "gina-oid", &kg, &[]);
    let gina = Agent { token: vg["access_token"].as_str().unwrap_or("").into(), sk: kg.clone() };
    let ok_dev = push_ok(svc, &idp.set("dev-1", ev(&format!("{CAEP}device-compliance-change"), json!({"current_status": "compliant", "previous_status": "not-compliant"})), iss_sub("gina-oid"), now() as i64));
    thread::sleep(Duration::from_millis(300));
    let still = gina.call(&gw, "GET", "/files/g", b"").status;
    let bad_dev = push_ok(svc, &idp.set("dev-2", ev(&format!("{CAEP}device-compliance-change"), json!({"current_status": "not-compliant", "previous_status": "compliant"})), iss_sub("gina-oid"), now() as i64));
    let ggone = wait_until(3000, || gina.call(&gw, "GET", "/files/g", b"").status == 401);
    o.c(g, "LS18", "device-compliance-change: compliant changes nothing; not-compliant revokes the live token", ok_dev.status == 202 && still == 200 && bad_dev.status == 202 && ggone, (still, ggone));

    // ---- concurrency: exchanges racing a suspension never leave a usable token behind
    let kr = SigningKey::from_bytes(&[9u8; 32]);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let issued: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let refused = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut hs = Vec::new();
    let idp_user = Arc::new((0..600).map(|_| (idp.user("bob-oid"), idp.svid())).collect::<Vec<_>>());
    for w in 0..4 {
        let (stop, issued, kr, toks, refused) = (stop.clone(), issued.clone(), kr.clone(), idp_user.clone(), refused.clone());
        hs.push(thread::spawn(move || {
            let mut i = w;
            while !stop.load(std::sync::atomic::Ordering::SeqCst) && i < toks.len() {
                let form = build_exchange_form(SVC, &toks[i].0, &toks[i].1, &kr, now(), rnd16());
                let r = raw(svc, &build("POST", "/token", &[], form.as_bytes(), true, "application/x-www-form-urlencoded"));
                if r.status == 200 {
                    issued.lock().unwrap().push(r.json()["access_token"].as_str().unwrap_or("").to_string());
                } else if r.status == 403 {
                    refused.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                i += 4;
                thread::sleep(Duration::from_millis(2)); // bounded rate, so the event always lands mid-race
            }
        }));
    }
    // deterministic race: the event is pushed once some tokens are out, and the workers keep exchanging until some
    // exchanges have been refused after it (or the pool runs out)
    wait_until(10000, || issued.lock().unwrap().len() >= 10);
    let rs = push_ok(svc, &idp.set("race-1", ev(&format!("{RISC}account-disabled"), json!({})), iss_sub("bob-oid"), now() as i64));
    wait_until(10000, || refused.load(std::sync::atomic::Ordering::SeqCst) >= 8);
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    for h in hs {
        let _ = h.join();
    }
    let toks = issued.lock().unwrap().clone();
    let all_dead = wait_until(5000, || toks.iter().all(|t| Agent { token: t.clone(), sk: kr.clone() }.call(&gw, "GET", "/files/r", b"").status == 401) && bob.call(&gw, "GET", "/files/b", b"").status == 401);
    let nref = refused.load(std::sync::atomic::Ordering::SeqCst);
    o.c(g, "LS19", "exchanges racing an account-disabled: tokens were issued before it and refused after it, and every token issued for bob ends up refused", rs.status == 202 && !toks.is_empty() && nref > 0 && all_dead, (rs.status, toks.len(), nref, all_dead, ssf.stats.refused_suspended.load(std::sync::atomic::Ordering::SeqCst)));

    // ---- the two guards behind LS19, each on its own (found by mutation: the end-to-end race rarely hits them)
    // verify_set is public: it must refuse a wrong issuer or audience by itself, not only because the push path picks
    // the transmitter by issuer first
    let jwks = aineb_token::jose::parse_key_set(json!({"keys": [rsa_jwk(&idp.ssf, "ssf1")]}).to_string().as_bytes(), aineb_token::jose::KeySetKind::Oidc).unwrap();
    let algs = [aineb_token::jose::Alg::RS256];
    let good = idp.set("vs-1", ev(&format!("{CAEP}session-revoked"), json!({})), iss_sub("x-oid"), now() as i64);
    let vs_ok = aineb_token::jose::verify_set(&good, &jwks, &algs, SSF_ISS, RCV_AUD, now(), 86400, 60).is_ok();
    let vs_iss = aineb_token::jose::verify_set(&good, &jwks, &algs, "https://ssf.other.test", RCV_AUD, now(), 86400, 60);
    let vs_aud = aineb_token::jose::verify_set(&good, &jwks, &algs, SSF_ISS, "https://other/ssf", now(), 86400, 60);
    o.c(g, "LS24", "verify_set on its own: the right issuer and audience pass; another issuer -> Issuer, another audience -> Audience", vs_ok && matches!(vs_iss, Err(aineb_token::jose::JwtErr::Issuer)) && matches!(vs_aud, Err(aineb_token::jose::JwtErr::Audience)), (vs_ok, format!("{vs_iss:?}"), format!("{vs_aud:?}")));
    // the race window itself: an exchange that passed its early check is recorded AFTER bob's suspension; the record
    // must be refused (so the token is withheld), and nothing lands in the ledger
    let before = ssf.live_credentials("entra:bob-oid", now()).len();
    let late = aineb_token::ssf::Rec { human: "entra:bob-oid".into(), agent: BOT.into(), cred: "0123456789abcdef0123456789abcdef".into(), exp: now() + 300, kind: "late".into() };
    let refused_before = ssf.stats.refused_suspended.load(std::sync::atomic::Ordering::SeqCst);
    let recorded = ssf.record(late);
    let after = ssf.live_credentials("entra:bob-oid", now()).len();
    o.c(g, "LS25", "a credential recorded after the suspension (the race window) is refused: record() returns false, the ledger does not grow, the refusal is counted", !recorded && after == before && ssf.stats.refused_suspended.load(std::sync::atomic::Ordering::SeqCst) == refused_before + 1, (recorded, before, after));

    // ---- authority down: revocations queue durably and are applied when it is back; state survives a restart
    let mut ra_down = Some(ra);
    let (ra_listen, ra_admin) = (ra_down.as_ref().unwrap().listen.port(), ra_down.as_ref().unwrap().admin.port());
    let kh = SigningKey::from_bytes(&[10u8; 32]);
    let (_, vh) = exchange(svc, &idp, "alice-oid", &kh, &[]);
    let alice3 = Agent { token: vh["access_token"].as_str().unwrap_or("").into(), sk: kh.clone() };
    o.c(g, "LS20", "precondition: alice holds a fresh valid token", alice3.call(&gw, "GET", "/files/a", b"").status == 200, ());
    drop(ra_down.take()); // the authority process is killed
    let r = push_ok(svc, &idp.set("down-1", ev(&format!("{RISC}account-disabled"), json!({})), iss_sub("alice-oid"), now() as i64 + 30));
    thread::sleep(Duration::from_millis(400));
    let pending = ssf.pending();
    // restart the identity service while the revocation is still pending
    ids.svc.stop();
    drop(ids);
    thread::sleep(Duration::from_millis(200));
    let ids2 = start_ids(&idp, &dir, &RaProc { child: std::process::Command::new("true").spawn().unwrap(), listen: format!("127.0.0.1:{ra_listen}").parse().unwrap(), admin: format!("127.0.0.1:{ra_admin}").parse().unwrap(), token: String::new(), token_file: dir.join("ra41.tok").to_string_lossy().into(), pubkey: String::new() }, Value::Null);
    let ssf2 = ids2.svc.core.ssf.clone().unwrap();
    let survived = (ssf2.pending() >= 1, ssf2.is_suspended("entra:alice-oid"), ssf2.is_suspended("entra:carol-oid"));
    let replay = push_ok(ids2.svc.addr, &idp.set("set-1", ev(&format!("{RISC}account-enabled"), json!({})), iss_sub("alice-oid"), now() as i64 + 40));
    let replay_ignored = ssf2.is_suspended("entra:alice-oid");
    let ra_back = ra_bin(&dir, 41, Some(ra_listen), Some(ra_admin));
    let cut = wait_until(8000, || alice3.call(&gw, "GET", "/files/a", b"").status == 401);
    o.c(g, "LS21", "authority down: 202 anyway, revocation queued; it survives an identity-service restart and is applied once the authority is back", r.status == 202 && pending >= 1 && survived == (true, true, true) && cut, (r.status, pending, survived, cut));
    o.c(g, "LS22", "after the restart a replayed jti (set-1, now carrying account-enabled) is recognised and ignored", replay.status == 202 && replay_ignored, (replay.status, replay_ignored));
    let lat: Vec<u64> = ssf.applied.lock().unwrap().iter().map(|(_, ms)| *ms).collect();
    o.extra.insert("queue_to_authority_ack_ms".into(), json!(lat));

    // ---- RFC 8936 poll delivery
    ids2.svc.stop();
    let ptx = poll_tx("poll-bearer-0123456789");
    let pdir = tmpdir("poll");
    let ids3 = start_ids(&idp, &pdir, &ra_back, json!({"poll": {"url": format!("http://{}/poll", ptx.addr), "bearer_file": wfile(&pdir, "poll.tok", b"poll-bearer-0123456789"), "interval_ms": 100, "max_events": 2}}));
    let ssf3 = ids3.svc.core.ssf.clone().unwrap();
    let kp = SigningKey::from_bytes(&[11u8; 32]);
    let (_, vp) = exchange(ids3.svc.addr, &idp, "erin-oid", &kp, &[]);
    let erin2 = Agent { token: vp["access_token"].as_str().unwrap_or("").into(), sk: kp.clone() };
    let pre_p = erin2.call(&gw, "GET", "/files/e", b"").status;
    {
        let mut q = ptx.queue.lock().unwrap();
        q.push(("p-1".into(), idp.set("p-1", ev(&format!("{CAEP}session-revoked"), json!({})), iss_sub("erin-oid"), now() as i64)));
        q.push(("p-2".into(), rsa_sign(&other_rsa, &json!({"alg": "RS256", "kid": "ssf1", "typ": "secevent+jwt"}), &json!({"iss": SSF_ISS, "aud": RCV_AUD, "iat": now(), "jti": "p-2", "sub_id": iss_sub("erin-oid"), "events": ev(&format!("{CAEP}session-revoked"), json!({}))}))));
        q.push(("p-3".into(), idp.set("p-3", ev(&format!("{CAEP}token-claims-change"), json!({})), iss_sub("erin-oid"), now() as i64)));
        q.push(("p-4".into(), idp.set("p-4", ev(&format!("{CAEP}token-claims-change"), json!({})), iss_sub("erin-oid"), now() as i64)));
    }
    let drained = wait_until(6000, || ptx.queue.lock().unwrap().is_empty());
    let pcut = wait_until(4000, || erin2.call(&gw, "GET", "/files/e", b"").status == 401);
    let (acks, errs) = (ptx.acks.lock().unwrap().clone(), ptx.errs.lock().unwrap().clone());
    o.c(g, "LS23", "poll (RFC 8936): SETs fetched in batches, applied (erin's token revoked), acknowledged; the forged one returned in setErrs, not acked", pre_p == 200 && drained && pcut && acks.contains(&"p-1".to_string()) && acks.contains(&"p-4".to_string()) && !acks.contains(&"p-2".to_string()) && errs.iter().any(|e| e["jti"] == "p-2" && e["err"]["err"] == "invalid_key"), (pre_p, drained, pcut, &acks, &errs, ssf3.stats.polls.load(std::sync::atomic::Ordering::SeqCst)));
    ids3.svc.stop();
    drop(ra_back);

    let (p, t) = o.save("phase15_lifecycle_results.json", "Phase 15 identity lifecycle (SSF / CAEP / RISC)");
    assert_eq!(p, t, "some lifecycle checks failed");
}
