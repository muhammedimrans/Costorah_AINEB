//! Phase 14 identity service additions: RFC 8707 resource indicators, Biscuit issuance for delegation, and Identity
//! Assertion JWT Authorization Grants (ID-JAG) checked by a resource authorization server with an ordinary strict JWT
//! verifier. The human and agent inputs are real RS256 / ES256 JWTs (Entra-shaped and SPIFFE JWT-SVID-shaped).
//! Writes results/phase14_identity_results.json.

use aineb_token::delegation;
use aineb_token::idsvc::*;
use aineb_token::jose::{self, Alg, KeySetKind, Policy};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKey, KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_SHA256};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}
const ENTRA_ISS: &str = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0";
const BOT: &str = "spiffe://example.org/agent/research-bot";
const BOT2: &str = "spiffe://example.org/agent/no-rights-bot";
const SVC: &str = "aineb-idsvc";
const AS: &str = "https://as.saas.example";

fn rsa_jwk(k: &RsaKey, kid: &str) -> Value {
    let p = PublicKeyComponents::<Vec<u8>>::from(k.public_key());
    json!({"kty": "RSA", "kid": kid, "use": "sig", "n": B64.encode(&p.n), "e": B64.encode(&p.e)})
}
fn rsa_jwt(k: &RsaKey, kid: &str, c: &Value) -> String {
    let si = format!("{}.{}", B64.encode(json!({"alg": "RS256", "kid": kid, "typ": "JWT"}).to_string()), B64.encode(c.to_string()));
    let mut sig = vec![0u8; k.public_modulus_len()];
    k.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), si.as_bytes(), &mut sig).unwrap();
    format!("{si}.{}", B64.encode(sig))
}
fn ec_jwt(k: &EcdsaKeyPair, hdr: &Value, c: &Value) -> String {
    let si = format!("{}.{}", B64.encode(hdr.to_string()), B64.encode(c.to_string()));
    format!("{si}.{}", B64.encode(k.sign(&SystemRandom::new(), si.as_bytes()).unwrap().as_ref()))
}
fn post(addr: SocketAddr, form: &str) -> (u16, Value) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(format!("POST /token HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}", form.len()).as_bytes()).unwrap();
    let mut b = Vec::new();
    let _ = s.read_to_end(&mut b);
    let t = String::from_utf8_lossy(&b).to_string();
    let st = t.split(' ').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
    (st, t.split_once("\r\n\r\n").and_then(|(_, b)| serde_json::from_str(b).ok()).unwrap_or(Value::Null))
}
fn get(addr: SocketAddr, path: &str) -> (u16, Value) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut b = Vec::new();
    let _ = s.read_to_end(&mut b);
    let t = String::from_utf8_lossy(&b).to_string();
    (t.split(' ').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0), t.split_once("\r\n\r\n").and_then(|(_, b)| serde_json::from_str(b).ok()).unwrap_or(Value::Null))
}

/// The resource authorization server's side of an ID-JAG (draft-ietf-oauth-identity-assertion-authz-grant):
/// strict JWT verification against the IdP's published keys, typ, audience = this AS, lifetime, single use.
struct ResourceAs {
    keys: Vec<jose::Jwk>,
    seen: HashSet<String>,
}
impl ResourceAs {
    fn accept(&mut self, idjag: &str) -> Result<Value, String> {
        let pol = Policy { issuer: Some(SVC), audience: AS, single_audience: true, algs: &[Alg::ES256], leeway_secs: 30, max_lifetime_secs: 300 };
        let v = jose::verify(idjag, &self.keys, &pol, now()).map_err(|e| format!("{e}"))?;
        if v.header.get("typ").and_then(Value::as_str) != Some("oauth-id-jag+jwt") {
            return Err("typ".into());
        }
        for k in ["sub", "client_id", "jti"] {
            if !v.claims.contains_key(k) {
                return Err(format!("missing {k}"));
            }
        }
        let jti = v.claims["jti"].as_str().unwrap_or("").to_string();
        if !self.seen.insert(jti) {
            return Err("replayed".into());
        }
        Ok(json!({"access_token": format!("saas-at-for-{}", v.claims["sub"].as_str().unwrap_or("")), "token_type": "Bearer", "sub": v.claims["sub"], "client_id": v.claims["client_id"]}))
    }
}

#[test]
fn phase14_identity() {
    let mut out: Vec<Value> = Vec::new();
    let mut c = |id: &str, label: &str, ok: bool, obs: String| {
        let obs = if obs.len() > 300 { format!("{}...", &obs[..300]) } else { obs };
        println!("[{}] {id:5} {label} -> {obs}", if ok { "PASS" } else { "FAIL" });
        out.push(json!({"id": id, "label": label, "pass": ok, "observed": obs}));
    };
    let dir = std::env::temp_dir().join(format!("aineb-p14id-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let f = |n: &str, s: &[u8]| {
        let p = dir.join(n);
        std::fs::write(&p, s).unwrap();
        p.to_string_lossy().to_string()
    };
    let entra = RsaKey::generate(KeySize::Rsa2048).unwrap();
    let spire = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let sp = spire.public_key().as_ref();
    let entra_file = f("entra.json", json!({"keys": [rsa_jwk(&entra, "e1")]}).to_string().as_bytes());
    let bundle = f("bundle.json", json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "s1", "use": "jwt-svid", "x": B64.encode(&sp[1..33]), "y": B64.encode(&sp[33..65])}]}).to_string().as_bytes());
    let ks = |file: String| KeySourceCfg { file: Some(file), url: None, ca_file: None, refresh_secs: 300, unknown_kid_refetch_secs: 1, max_stale_secs: 86400 };
    let cfg = IdSvcConfig {
        iss: SVC.into(), aud: "gw".into(), kid: 1, signing_key_file: String::new(), listen: "127.0.0.1:0".into(), tls: None, token_ttl_secs: 120,
        human_issuers: vec![HumanIssuerCfg { email_claim: None, name: "entra".into(), issuer: ENTRA_ISS.into(), audience: "api://aineb".into(), algs: vec!["RS256".into()], keys: ks(entra_file), subject_claim: "oid".into(), required_scope: "agent.delegate".into(), id_token: false, required_claims: HashMap::new(), leeway_secs: 60, max_lifetime_secs: 3600 }],
        spiffe: SpiffeCfg { trust_domain: "example.org".into(), audience: SVC.into(), bundle: ks(bundle), leeway_secs: 30, max_lifetime_secs: 3600 },
        grants: vec![
            GrantCfg { issuer: "entra".into(), subject: "alice-oid".into(), agent: BOT.into(), tenant: "acme".into(), policy_class: 1, net_class: 1, risk: 0 },
            GrantCfg { issuer: "entra".into(), subject: "alice-oid".into(), agent: BOT2.into(), tenant: "acme".into(), policy_class: 1, net_class: 1, risk: 0 },
        ],
        audit_file: None,
    };
    let idjag_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new()).unwrap();
    let ext: IdSvcExt = serde_json::from_value(json!({
        "resources": ["https://gw.acme.test/mcp2"],
        "biscuit_root_key_file": f("broot.hex", aineb_token::canary::hex(&[91u8; 32]).as_bytes()),
        "biscuit_rights": {BOT: ["tools/call:echo", "GET:/files/"]},
        "idjag": {"key_file": f("idjag.der", idjag_pkcs8.as_ref()), "kid": "idjag-1", "audiences": [AS], "ttl_secs": 300}
    }))
    .unwrap();
    let svc = IdSvc::start_ext(cfg.clone(), SigningKey::from_bytes(&[77u8; 32]), ext).unwrap();
    let t = now() as i64;
    let alice = rsa_jwt(&entra, "e1", &json!({"iss": ENTRA_ISS, "aud": "api://aineb", "oid": "alice-oid", "scp": "agent.delegate", "iat": t - 5, "exp": t + 3000}));
    let svid = |sub: &str| ec_jwt(&spire, &json!({"alg": "ES256", "kid": "s1", "typ": "JWT"}), &json!({"aud": [SVC], "sub": sub, "iat": t - 5, "exp": t + 300}));
    let agent = SigningKey::from_bytes(&[42u8; 32]);
    let rnd = || {
        let mut b = [0u8; 16];
        std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut b).unwrap();
        b
    };
    let form = |sub: &str, extra: &[(&str, &str)], key: &SigningKey| {
        let base = build_exchange_form(SVC, &alice, &svid(sub), key, now(), rnd());
        if extra.is_empty() { base } else { format!("{base}&{}", form_encode(extra)) }
    };
    let aud_of = |tok: &str| -> String {
        let b = B64.decode(tok.split('.').next().unwrap()).unwrap();
        let cl: aineb_token::Claims = postcard::from_bytes(&b).unwrap();
        cl.aud
    };

    let (st, v) = post(svc.addr, &form(BOT, &[], &agent));
    c("ID1", "plain exchange unchanged: AINEB token for the gateway audience", st == 200 && v["issued_token_type"] == ISSUED_TYPE && aud_of(v["access_token"].as_str().unwrap_or(".")) == "gw", format!("{st}"));
    let (st, v) = post(svc.addr, &form(BOT, &[("resource", "https://gw.acme.test/mcp2")], &agent));
    c("ID2", "RFC 8707 resource indicator: token audience is that resource", st == 200 && aud_of(v["access_token"].as_str().unwrap_or(".")) == "https://gw.acme.test/mcp2", format!("{st}"));
    let (st, v) = post(svc.addr, &form(BOT, &[("resource", "https://evil.example/mcp")], &agent));
    c("ID3", "unknown resource refused with invalid_target", st == 400 && v["error"] == "invalid_target", format!("{st} {v}"));

    let (st, v) = post(svc.addr, &form(BOT, &[("requested_token_type", BISCUIT_TYPE)], &agent));
    let tok = v["access_token"].as_str().unwrap_or("").to_string();
    let root = delegation::root_keypair(&[91u8; 32]).unwrap();
    let ch = delegation::verify_chain(&tok, &root.public(), 2);
    let auth = ch.as_ref().map(|(b, _)| (delegation::authorize(b, "tools/call", "/mcp", Some("echo"), false, now()).is_ok(), delegation::authorize(b, "tools/call", "/mcp", Some("delete_repo"), false, now()).is_err()));
    c("ID4", "Biscuit issued: root-signed, bound to the agent's key, rights from configuration only", st == 200 && v["issued_token_type"] == BISCUIT_TYPE && ch.as_ref().map(|(_, c)| c.holder == agent.verifying_key().to_bytes() && c.human == "entra:alice-oid" && c.agents == vec![BOT.to_string()]).unwrap_or(false) && auth == Ok((true, true)), format!("{st} {:?}", ch.as_ref().map(|x| x.1.path_name())));
    let (st, v) = post(svc.addr, &form(BOT2, &[("requested_token_type", BISCUIT_TYPE)], &agent));
    c("ID5", "agent with a grant but no Biscuit rights configured: refused", st == 403, format!("{st} {v}"));

    let (st, v) = post(svc.addr, &form(BOT, &[("requested_token_type", IDJAG_TYPE), ("audience", AS), ("scope", "files.read")], &agent));
    let jag = v["access_token"].as_str().unwrap_or("").to_string();
    let (js, jwks) = get(svc.addr, "/.well-known/idjag-jwks.json");
    let keys = jose::parse_key_set(jwks.to_string().as_bytes(), KeySetKind::Oidc).unwrap_or_default();
    let mut ras = ResourceAs { keys: keys.clone(), seen: HashSet::new() };
    let acc = ras.accept(&jag);
    c("ID6", "ID-JAG issued and accepted by a resource AS using a strict, standard JWT verifier and the published JWKS", st == 200 && js == 200 && v["issued_token_type"] == IDJAG_TYPE && acc.is_ok(), format!("{st} {:?}", acc));
    let cl: Value = serde_json::from_slice(&B64.decode(jag.split('.').nth(1).unwrap_or("")).unwrap_or_default()).unwrap_or(Value::Null);
    let hd: Value = serde_json::from_slice(&B64.decode(jag.split('.').next().unwrap_or("")).unwrap_or_default()).unwrap_or(Value::Null);
    c("ID7", "ID-JAG content: typ oauth-id-jag+jwt, sub = the human, client_id = the agent, aud = the AS, scope, lifetime <= 300 s", hd["typ"] == "oauth-id-jag+jwt" && cl["sub"] == "entra:alice-oid" && cl["client_id"] == BOT && cl["aud"] == AS && cl["scope"] == "files.read" && cl["exp"].as_u64().unwrap_or(0) - cl["iat"].as_u64().unwrap_or(0) <= 300, format!("{cl}"));
    c("ID8", "the same ID-JAG presented twice to the AS: second refused (single use)", ras.accept(&jag) == Err("replayed".into()), String::new());
    let mut other_as = ResourceAs { keys: keys.clone(), seen: HashSet::new() };
    let wrong_aud = {
        let pol = Policy { issuer: Some(SVC), audience: "https://other-as.example", single_audience: true, algs: &[Alg::ES256], leeway_secs: 30, max_lifetime_secs: 300 };
        jose::verify(&jag, &other_as.keys, &pol, now()).is_err()
    };
    let _ = &mut other_as;
    c("ID9", "an ID-JAG is useless at any other authorization server (audience)", wrong_aud, String::new());
    let forged = {
        let k = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        ec_jwt(&k, &json!({"alg": "ES256", "kid": "idjag-1", "typ": "oauth-id-jag+jwt"}), &cl)
    };
    let mut ras2 = ResourceAs { keys, seen: HashSet::new() };
    c("ID10", "an ID-JAG signed by any other key with the same kid is refused", ras2.accept(&forged).is_err(), String::new());
    let (st, v) = post(svc.addr, &form(BOT, &[("requested_token_type", IDJAG_TYPE), ("audience", "https://unlisted-as.example")], &agent));
    let (st2, v2) = post(svc.addr, &form(BOT, &[("requested_token_type", IDJAG_TYPE)], &agent));
    c("ID11", "ID-JAG for an unlisted AS refused (invalid_target); without an audience refused (invalid_request)", st == 400 && v["error"] == "invalid_target" && st2 == 400 && v2["error"] == "invalid_request", format!("{st} {st2}"));
    // proof of possession is still required for every token type
    let thief = SigningKey::from_bytes(&[43u8; 32]);
    let base = build_exchange_form(SVC, &alice, &svid(BOT), &agent, now(), rnd());
    let swapped = base.replace(&form_encode(&[("cnf", &B64.encode(agent.verifying_key().to_bytes()))]), &form_encode(&[("cnf", &B64.encode(thief.verifying_key().to_bytes()))]));
    let (st, v) = post(svc.addr, &format!("{swapped}&{}", form_encode(&[("requested_token_type", IDJAG_TYPE), ("audience", AS)])));
    c("ID12", "ID-JAG request whose proof of possession does not match its key: refused", st == 400 && v["error"] == "invalid_grant", format!("{st} {v}"));
    let (st, _) = post(svc.addr, &form(BOT, &[("requested_token_type", "urn:example:unknown")], &agent));
    c("ID13", "unknown requested_token_type refused", st == 400, format!("{st}"));
    svc.stop();
    let fails = out.iter().filter(|x| x["pass"] != true).count();
    let res = json!({"suite": "phase14_identity", "total": out.len(), "passed": out.len() - fails, "checks": out});
    std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/results")).unwrap();
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/results/phase14_identity_results.json"), serde_json::to_string_pretty(&res).unwrap()).unwrap();
    assert_eq!(fails, 0);
}
