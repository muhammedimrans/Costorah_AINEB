//! Identity intake: strict JWT verification, SPIFFE IDs, the aineb-idsvc token exchange, key rotation / outage
//! behaviour, the issued token at a real gateway, and a live run against a real SPIRE server + agent.
//! Human tokens come from a local OIDC provider that signs real RS256 tokens shaped like Entra ID and Okta tokens
//! and serves its JWKS over HTTPS. Writes results/phase13_identity_results.json.

use aineb_token::canary::hex;
use aineb_token::client::sign_request;
use aineb_token::idsvc::*;
use aineb_token::jose::{self, Alg, JwtErr, KeySetKind, Policy};
use aineb_token::revocation::{Ra, K_HUMAN};
use aineb_token::server::*;
use aineb_token::Claims;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKey, KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_SHA256};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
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
    let d = std::env::temp_dir().join(format!("aineb-id-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn rnd16() -> [u8; 16] {
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut b).unwrap();
    b
}

// ---------------------------------------------------------------- signing keys and JWTs
enum Key {
    Rsa(RsaKey),
    Ec(EcdsaKeyPair),
}
struct Signer {
    kid: String,
    key: Key,
}
impl Signer {
    fn rsa(kid: &str) -> Signer {
        Signer { kid: kid.into(), key: Key::Rsa(RsaKey::generate(KeySize::Rsa2048).unwrap()) }
    }
    fn ec(kid: &str) -> Signer {
        Signer { kid: kid.into(), key: Key::Ec(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap()) }
    }
    fn jwk(&self, use_: &str) -> Value {
        match &self.key {
            Key::Rsa(k) => {
                let p = PublicKeyComponents::<Vec<u8>>::from(k.public_key());
                json!({"kty": "RSA", "kid": self.kid, "use": use_, "n": B64.encode(&p.n), "e": B64.encode(&p.e)})
            }
            Key::Ec(k) => {
                let pt = k.public_key().as_ref();
                json!({"kty": "EC", "crv": "P-256", "kid": self.kid, "use": use_, "x": B64.encode(&pt[1..33]), "y": B64.encode(&pt[33..65])})
            }
        }
    }
    fn alg(&self) -> &'static str {
        match self.key {
            Key::Rsa(_) => "RS256",
            Key::Ec(_) => "ES256",
        }
    }
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match &self.key {
            Key::Rsa(k) => {
                let mut sig = vec![0u8; k.public_modulus_len()];
                k.sign(&RSA_PKCS1_SHA256, &rng, msg, &mut sig).unwrap();
                sig
            }
            Key::Ec(k) => k.sign(&rng, msg).unwrap().as_ref().to_vec(),
        }
    }
    /// JWT with the standard header {alg, kid, typ}
    fn jwt(&self, claims: &Value) -> String {
        self.jwt_raw(&json!({"alg": self.alg(), "kid": self.kid, "typ": "JWT"}).to_string(), &claims.to_string())
    }
    fn jwt_hdr(&self, hdr: &Value, claims: &Value) -> String {
        self.jwt_raw(&hdr.to_string(), &claims.to_string())
    }
    fn jwt_raw(&self, hdr: &str, claims: &str) -> String {
        let si = format!("{}.{}", B64.encode(hdr), B64.encode(claims));
        let sig = self.sign(si.as_bytes());
        format!("{si}.{}", B64.encode(sig))
    }
}
fn jwks(keys: &[Value]) -> String {
    json!({"keys": keys}).to_string()
}

// ---------------------------------------------------------------- openssl (for keys aws-lc will not generate)
fn openssl(dir: &PathBuf, args: &[&str]) -> Vec<u8> {
    let o = Command::new("openssl").current_dir(dir).args(args).output().expect("openssl");
    assert!(o.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&o.stderr));
    o.stdout
}
/// An RSA key of `bits` / exponent `e` made with openssl: (jwk, signer closure via openssl dgst)
fn odd_rsa(dir: &PathBuf, name: &str, bits: u32, e: u32) -> (Value, impl Fn(&[u8]) -> Vec<u8>) {
    let key = format!("{name}.pem");
    openssl(dir, &["genpkey", "-algorithm", "RSA", "-pkeyopt", &format!("rsa_keygen_bits:{bits}"), "-pkeyopt", &format!("rsa_keygen_pubexp:{e}"), "-out", &key]);
    let m = String::from_utf8(openssl(dir, &["rsa", "-in", &key, "-noout", "-modulus"])).unwrap();
    let n_hex = m.trim().trim_start_matches("Modulus=");
    let n: Vec<u8> = (0..n_hex.len() / 2).map(|i| u8::from_str_radix(&n_hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    let e_bytes: Vec<u8> = e.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
    let jwk = json!({"kty": "RSA", "kid": name, "use": "sig", "n": B64.encode(&n), "e": B64.encode(&e_bytes)});
    let (dir, key) = (dir.clone(), key.clone());
    (jwk, move |msg: &[u8]| {
        std::fs::write(dir.join("in.bin"), msg).unwrap();
        openssl(&dir, &["dgst", "-sha256", "-sign", &key, "-out", "sig.bin", "in.bin"]);
        std::fs::read(dir.join("sig.bin")).unwrap()
    })
}

// ---------------------------------------------------------------- mock OIDC provider (HTTPS JWKS endpoint)
struct Pki {
    dir: PathBuf,
}
impl Pki {
    fn new() -> Pki {
        let dir = tmpdir("pki");
        openssl(&dir, &["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-subj", "/CN=test-idp-ca", "-days", "2"]);
        std::fs::write(dir.join("server.ext"), "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n").unwrap();
        openssl(&dir, &["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=localhost"]);
        openssl(&dir, &["x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "server.crt", "-days", "2", "-extfile", "server.ext"]);
        Pki { dir }
    }
    fn f(&self, n: &str) -> String {
        self.dir.join(n).to_string_lossy().to_string()
    }
}
struct Idp {
    port: u16,
    jwks: Arc<Mutex<Option<String>>>,
    hits: Arc<AtomicUsize>,
}
impl Idp {
    fn start(pki: &Pki) -> Idp {
        let tls = build_server_tls(pki);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let jwks: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let hits = Arc::new(AtomicUsize::new(0));
        let (j2, h2) = (jwks.clone(), hits.clone());
        thread::spawn(move || {
            for s in l.incoming().flatten() {
                let (j3, h3, cfg) = (j2.clone(), h2.clone(), tls.clone());
                thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                    let conn = rustls::ServerConnection::new(cfg).unwrap();
                    let mut t = rustls::StreamOwned::new(conn, s);
                    let mut req = Vec::new();
                    let mut b = [0u8; 1];
                    while !req.ends_with(b"\r\n\r\n") && req.len() < 8192 {
                        if t.read(&mut b).unwrap_or(0) == 0 {
                            return;
                        }
                        req.push(b[0]);
                    }
                    h3.fetch_add(1, SeqCst);
                    let resp = match j3.lock().unwrap().clone() {
                        Some(body) => format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
                        None => "HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_string(),
                    };
                    let _ = t.write_all(resp.as_bytes());
                    t.conn.send_close_notify();
                    let _ = t.flush();
                });
            }
        });
        Idp { port, jwks, hits }
    }
    fn set(&self, v: Option<String>) {
        *self.jwks.lock().unwrap() = v;
    }
    fn url(&self) -> String {
        format!("https://localhost:{}/keys", self.port)
    }
}
fn build_server_tls(pki: &Pki) -> Arc<rustls::ServerConfig> {
    let certs = rustls_pemfile::certs(&mut BufReader::new(std::fs::File::open(pki.f("server.crt")).unwrap())).collect::<Result<Vec<_>, _>>().unwrap();
    let key = rustls_pemfile::private_key(&mut BufReader::new(std::fs::File::open(pki.f("server.key")).unwrap())).unwrap().unwrap();
    let p = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Arc::new(rustls::ServerConfig::builder_with_provider(p).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(certs, key).unwrap())
}

// ---------------------------------------------------------------- HTTP helpers
fn http(addr: SocketAddr, method: &str, path: &str, ctype: &str, body: &str) -> (u16, Value) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let req = format!("{method} {path} HTTP/1.1\r\nHost: idsvc\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let txt = String::from_utf8_lossy(&out).to_string();
    let status = txt.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    let body = txt.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("");
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}
const FORM: &str = "application/x-www-form-urlencoded";
fn post(addr: SocketAddr, form: &str) -> (u16, Value) {
    http(addr, "POST", "/token", FORM, form)
}
fn err(v: &(u16, Value)) -> String {
    format!("{} {} {}", v.0, v.1["error"].as_str().unwrap_or(""), v.1["error_description"].as_str().unwrap_or(""))
}
fn claims_of(tok: &str) -> Claims {
    let body = B64.decode(tok.split('.').next().unwrap()).unwrap();
    postcard::from_bytes(&body).unwrap()
}

// ---------------------------------------------------------------- the scenario
const TID: &str = "11111111-2222-3333-4444-555555555555";
const ENTRA_ISS: &str = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0";
const OKTA_ISS: &str = "https://acme.okta.com/oauth2/default";
const API_AUD: &str = "api://aineb";
const TD: &str = "example.org";
const BOT: &str = "spiffe://example.org/agent/research-bot";
const BOT2: &str = "spiffe://example.org/agent/research-bot-v2";
const OTHER_BOT: &str = "spiffe://example.org/agent/other-bot";
const SVC: &str = "aineb-idsvc";
const ALICE_OID: &str = "a1a1a1a1-0000-0000-0000-000000000001";
const BOB_OID: &str = "b2b2b2b2-0000-0000-0000-000000000002";

fn entra_claims(oid: &str, exp_in: i64) -> Value {
    let t = now() as i64;
    json!({"iss": ENTRA_ISS, "aud": API_AUD, "tid": TID, "oid": oid, "sub": "pairwise-sub", "scp": "agent.delegate User.Read", "ver": "2.0", "azp": "client-app", "iat": t - 5, "nbf": t - 5, "exp": t + exp_in})
}
fn okta_claims(uid: &str, exp_in: i64) -> Value {
    let t = now() as i64;
    json!({"iss": OKTA_ISS, "aud": API_AUD, "uid": uid, "sub": "alice@acme.com", "cid": "0oa-client", "scp": ["agent.delegate", "openid"], "iat": t - 5, "exp": t + exp_in})
}
fn svid_claims(sub: &str, exp_in: i64) -> Value {
    let t = now() as i64;
    json!({"aud": [SVC], "sub": sub, "iss": "https://spire.example.org", "iat": t - 5, "exp": t + exp_in})
}

fn key_src(file: Option<String>, url: Option<String>, ca: Option<String>, refresh: u64, max_stale: u64) -> KeySourceCfg {
    KeySourceCfg { file, url, ca_file: ca, refresh_secs: refresh, unknown_kid_refetch_secs: 1, max_stale_secs: max_stale }
}
fn grant(issuer: &str, subject: &str, agent: &str, pc: u32) -> GrantCfg {
    GrantCfg { issuer: issuer.into(), subject: subject.into(), agent: agent.into(), tenant: "acme".into(), policy_class: pc, net_class: 2, risk: 0 }
}
fn idsvc_cfg(entra_keys: KeySourceCfg, okta_file: &str, bundle_file: &str) -> IdSvcConfig {
    IdSvcConfig {
        iss: SVC.into(),
        aud: "gw".into(),
        kid: 1,
        signing_key_file: String::new(),
        listen: "127.0.0.1:0".into(),
        tls: None,
        token_ttl_secs: 120,
        human_issuers: vec![
            HumanIssuerCfg {
                email_claim: None,                name: "entra".into(),
                issuer: ENTRA_ISS.into(),
                audience: API_AUD.into(),
                algs: vec!["RS256".into()],
                keys: entra_keys,
                subject_claim: "oid".into(),
                required_scope: "agent.delegate".into(), id_token: false,
                required_claims: HashMap::from([("tid".to_string(), TID.to_string()), ("ver".to_string(), "2.0".to_string())]),
                leeway_secs: 60,
                max_lifetime_secs: 3600,
            },
            HumanIssuerCfg {
                email_claim: None,                name: "okta".into(),
                issuer: OKTA_ISS.into(),
                audience: API_AUD.into(),
                algs: vec!["RS256".into()],
                keys: key_src(Some(okta_file.into()), None, None, 300, 86400),
                subject_claim: "uid".into(),
                required_scope: "agent.delegate".into(), id_token: false,
                required_claims: HashMap::new(),
                leeway_secs: 60,
                max_lifetime_secs: 3600,
            },
        ],
        spiffe: SpiffeCfg { trust_domain: TD.into(), audience: SVC.into(), bundle: key_src(Some(bundle_file.into()), None, None, 300, 86400), leeway_secs: 30, max_lifetime_secs: 3600 },
        grants: vec![grant("entra", ALICE_OID, BOT, 7), grant("okta", "00u-alice", BOT, 5), grant("okta", "alice", OTHER_BOT, 1)],
        audit_file: None,
    }
}

#[test]
fn identity() {
    let mut o = Out(Vec::new());
    let have_openssl = Command::new("openssl").arg("version").output().is_ok();
    if !have_openssl {
        o.c("setup", "SKIP", "openssl CLI not installed: identity tests SKIPPED (not passed)", true, "skipped");
    } else {
        jose_checks(&mut o);
        spiffe_id_checks(&mut o);
        exchange_checks(&mut o);
        spire_live(&mut o);
    }
    let failed: Vec<&Chk> = o.0.iter().filter(|c| !c.ok).collect();
    let mut groups: Vec<&str> = o.0.iter().map(|c| c.group).collect();
    groups.dedup();
    let by_group: Vec<Value> = groups.iter().map(|g| json!({"group": g, "checks": o.0.iter().filter(|c| c.group == *g).count(), "failed": o.0.iter().filter(|c| c.group == *g && !c.ok).count()})).collect();
    let doc = json!({
        "suite": "Identity intake: strict JWT verification, SPIFFE JWT-SVIDs, RFC 8693 token exchange (aineb-idsvc), key rotation and outage, issued token at a real gateway, live SPIRE",
        "environment": {"oidc": "local OIDC provider: real RS256 tokens shaped like Entra ID v2 and Okta access tokens; JWKS over HTTPS (Entra) and from a file (Okta). No real Entra or Okta tenant.", "spire": "SPIRE 1.11.0 server + agent (join token, unix workload attestor) on loopback, if tools/spire/bin is present", "note": "one host, loopback"},
        "summary": {"total": o.0.len(), "failed": failed.len(), "skipped": !have_openssl, "by_group": by_group},
        "checks": o.0.iter().map(|c| json!({"group": c.group, "id": c.id, "label": c.label, "ok": c.ok, "observed": c.observed})).collect::<Vec<_>>(),
    });
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("results");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("phase13_identity_results.json"), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    println!("\n{} checks, {} failed", o.0.len(), failed.len());
    assert!(failed.is_empty(), "failed: {:?}", failed.iter().map(|c| &c.id).collect::<Vec<_>>());
}

// ---------------------------------------------------------------- 1. JWT verification
fn jose_checks(o: &mut Out) {
    let g = "jose";
    let dir = tmpdir("jose");
    let rsa = Signer::rsa("r1");
    let ec = Signer::ec("e1");
    let keys = jose::parse_key_set(jwks(&[rsa.jwk("sig"), ec.jwk("sig")]).as_bytes(), KeySetKind::Oidc).unwrap();
    let rs = [Alg::RS256];
    let pol = Policy { issuer: Some(ENTRA_ISS), audience: API_AUD, single_audience: false, algs: &rs, leeway_secs: 60, max_lifetime_secs: 3600 };
    let t = now();
    let ok_claims = entra_claims(ALICE_OID, 600);
    let v = |tok: &str, p: &Policy| jose::verify(tok, &keys, p, t).map(|_| ()).map_err(|e| e);
    let is = |r: Result<(), JwtErr>, want: JwtErr| r == Err(want);

    let good = rsa.jwt(&ok_claims);
    o.c(g, "J1", "valid RS256 Entra-shaped token accepted", v(&good, &pol).is_ok(), v(&good, &pol));
    let es = [Alg::ES256];
    let pol_es = Policy { algs: &es, ..pol.clone() };
    let r = v(&ec.jwt(&ok_claims), &pol_es);
    o.c(g, "J2", "valid ES256 token accepted where ES256 is allowed", r.is_ok(), r);
    let parts: Vec<&str> = good.split('.').collect();
    let none = format!("{}.{}.", B64.encode(json!({"alg": "none", "kid": "r1"}).to_string()), parts[1]);
    let r = v(&none, &pol);
    o.c(g, "J3", "alg none (unsigned) refused", r.is_err(), r);
    {
        use hmac::{Hmac, Mac};
        let n = match &rsa.key {
            Key::Rsa(k) => PublicKeyComponents::<Vec<u8>>::from(k.public_key()).n,
            _ => unreachable!(),
        };
        let si = format!("{}.{}", B64.encode(json!({"alg": "HS256", "kid": "r1"}).to_string()), parts[1]);
        let mut m = Hmac::<sha2::Sha256>::new_from_slice(&n).unwrap();
        m.update(si.as_bytes());
        let tok = format!("{si}.{}", B64.encode(m.finalize().into_bytes()));
        let r = v(&tok, &pol);
        o.c(g, "J4", "HS256 keyed with the RSA public key (alg confusion) refused", is(r.clone(), JwtErr::Alg), r);
    }
    let r = v(&rsa.jwt_hdr(&json!({"alg": "RS512", "kid": "r1"}), &ok_claims), &pol);
    o.c(g, "J5", "RS512 (not on the allow list) refused", is(r.clone(), JwtErr::Alg), r);
    let both = [Alg::RS256, Alg::ES256];
    let pol_both = Policy { algs: &both, ..pol.clone() };
    let r = v(&ec.jwt_hdr(&json!({"alg": "ES256", "kid": "r1"}), &ok_claims), &pol_both);
    o.c(g, "J6", "ES256 header naming an RSA key refused", is(r.clone(), JwtErr::KeyMismatch), r);
    let r = v(&good, &pol_es);
    o.c(g, "J7", "RS256 refused where the issuer allows only ES256", is(r.clone(), JwtErr::Alg), r);
    let mut tampered = entra_claims(ALICE_OID, 600);
    tampered["oid"] = json!(BOB_OID);
    let forged = format!("{}.{}.{}", parts[0], B64.encode(tampered.to_string()), parts[2]);
    let r = v(&forged, &pol);
    o.c(g, "J8", "payload changed after signing refused", is(r.clone(), JwtErr::BadSignature), r);
    let r = v(&format!("{}.{}.{}", parts[0], parts[1], &parts[2][..parts[2].len() - 8]), &pol);
    o.c(g, "J9", "truncated signature refused", r.is_err(), r);
    let r = v(&format!("{good}.x"), &pol);
    o.c(g, "J10", "four segments refused", is(r.clone(), JwtErr::Format), r);
    let r = v(&format!("{good}=="), &pol);
    o.c(g, "J11", "base64 padding refused", is(r.clone(), JwtErr::Base64), r);
    let r = jose::b64url("ab+c/d");
    o.c(g, "J12", "standard-alphabet base64 (+ /) refused", r.is_err(), r.map(|_| ()));
    let r = v(&rsa.jwt_hdr(&json!({"alg": "RS256"}), &ok_claims), &pol);
    o.c(g, "J13", "missing kid refused", is(r.clone(), JwtErr::NoKid), r);
    let r = v(&rsa.jwt_hdr(&json!({"alg": "RS256", "kid": "nope"}), &ok_claims), &pol);
    o.c(g, "J14", "unknown kid refused", is(r.clone(), JwtErr::UnknownKid), r);
    let rsa_dup = Signer::rsa("r1");
    let dup_keys = jose::parse_key_set(jwks(&[rsa.jwk("sig"), rsa_dup.jwk("sig")]).as_bytes(), KeySetKind::Oidc).unwrap();
    let r = jose::verify(&good, &dup_keys, &pol, t).map(|_| ());
    o.c(g, "J15", "kid matching two keys refused (ambiguous)", is(r.clone(), JwtErr::AmbiguousKid), r);
    let (j1024, s1024) = odd_rsa(&dir, "small", 1024, 65537);
    let k1024 = jose::parse_key_set(jwks(&[j1024]).as_bytes(), KeySetKind::Oidc).unwrap();
    let si = format!("{}.{}", B64.encode(json!({"alg": "RS256", "kid": "small"}).to_string()), B64.encode(ok_claims.to_string()));
    let tok = format!("{si}.{}", B64.encode(s1024(si.as_bytes())));
    let r = jose::verify(&tok, &k1024, &pol, t).map(|_| ());
    o.c(g, "J16", "RSA key of 1024 bits refused (validly signed)", r.is_err(), r);
    let (je3, se3) = odd_rsa(&dir, "e3", 2048, 3);
    let ke3 = jose::parse_key_set(jwks(&[je3]).as_bytes(), KeySetKind::Oidc).unwrap();
    let si = format!("{}.{}", B64.encode(json!({"alg": "RS256", "kid": "e3"}).to_string()), B64.encode(ok_claims.to_string()));
    let tok = format!("{si}.{}", B64.encode(se3(si.as_bytes())));
    let r = jose::verify(&tok, &ke3, &pol, t).map(|_| ());
    o.c(g, "J17", "RSA key with e = 3 refused (validly signed)", is(r.clone(), JwtErr::KeyMismatch), r);
    for (id, h) in [("J18", "jwk"), ("J19", "jku"), ("J20", "x5u"), ("J21", "crit")] {
        let r = v(&rsa.jwt_hdr(&json!({"alg": "RS256", "kid": "r1", h: if h == "crit" { json!(["exp"]) } else { json!("https://evil.example/keys") }}), &ok_claims), &pol);
        o.c(g, id, &format!("header carrying `{h}` refused"), is(r.clone(), JwtErr::ForbiddenHeader), r);
    }
    let claims_txt = ok_claims.to_string();
    let dup_aud = format!("{},\"aud\":\"api://other\"}}", &claims_txt[..claims_txt.len() - 1]);
    let r = v(&rsa.jwt_raw(&json!({"alg": "RS256", "kid": "r1"}).to_string(), &dup_aud), &pol);
    o.c(g, "J22", "claims with a duplicated `aud` member refused", is(r.clone(), JwtErr::DuplicateMember), r);
    let r = v(&rsa.jwt_raw(r#"{"alg":"RS256","kid":"r1","alg":"none"}"#, &claims_txt), &pol);
    o.c(g, "J23", "header with a duplicated `alg` member refused", is(r.clone(), JwtErr::DuplicateMember), r);
    let r = v(&rsa.jwt(&entra_claims(ALICE_OID, -61)), &pol);
    o.c(g, "J24", "expired beyond the 60 s leeway refused", is(r.clone(), JwtErr::Expired), r);
    let r = v(&rsa.jwt(&entra_claims(ALICE_OID, -30)), &pol);
    o.c(g, "J25", "expired 30 s ago, inside the configured 60 s leeway, accepted (documented)", r.is_ok(), r);
    let mut nbf = entra_claims(ALICE_OID, 600);
    nbf["nbf"] = json!(t + 300);
    let r = v(&rsa.jwt(&nbf), &pol);
    o.c(g, "J26", "nbf in the future refused", is(r.clone(), JwtErr::NotYetValid), r);
    let mut noexp = entra_claims(ALICE_OID, 600);
    noexp.as_object_mut().unwrap().remove("exp");
    let r = v(&rsa.jwt(&noexp), &pol);
    o.c(g, "J27", "no exp refused", is(r.clone(), JwtErr::NoExpiry), r);
    let r = v(&rsa.jwt(&entra_claims(ALICE_OID, 10 * 86400)), &pol);
    o.c(g, "J28", "exp ten days ahead refused (lifetime cap)", is(r.clone(), JwtErr::LifetimeTooLong), r);
    let mut iss = entra_claims(ALICE_OID, 600);
    iss["iss"] = json!("https://login.microsoftonline.com/99999999-0000-0000-0000-000000000000/v2.0");
    let r = v(&rsa.jwt(&iss), &pol);
    o.c(g, "J29", "other issuer refused", is(r.clone(), JwtErr::Issuer), r);
    let mut aud = entra_claims(ALICE_OID, 600);
    aud["aud"] = json!("api://other");
    let r = v(&rsa.jwt(&aud), &pol);
    o.c(g, "J30", "other audience refused", is(r.clone(), JwtErr::Audience), r);
    aud["aud"] = json!(["api://other", API_AUD]);
    let r = v(&rsa.jwt(&aud), &pol);
    o.c(g, "J31", "aud array that contains ours accepted for OIDC", r.is_ok(), r);
    let pol_single = Policy { single_audience: true, ..pol.clone() };
    let r = v(&rsa.jwt(&aud), &pol_single);
    o.c(g, "J32", "aud array of two refused where a single audience is required", is(r.clone(), JwtErr::Audience), r);
    aud["aud"] = json!([API_AUD, 5]);
    let r = v(&rsa.jwt(&aud), &pol);
    o.c(g, "J33", "aud array with a non-string element refused", is(r.clone(), JwtErr::Audience), r);
    let mut big = entra_claims(ALICE_OID, 600);
    big["pad"] = json!("x".repeat(20000));
    let r = v(&rsa.jwt(&big), &pol);
    o.c(g, "J34", "token over 16 KB refused", is(r.clone(), JwtErr::TooLong), r);
    let enc_keys = jose::parse_key_set(jwks(&[rsa.jwk("enc")]).as_bytes(), KeySetKind::Oidc).unwrap();
    let r = jose::verify(&good, &enc_keys, &pol, t).map(|_| ());
    o.c(g, "J35", "key marked use=enc is not used for signatures", is(r.clone(), JwtErr::UnknownKid), r);
    let mut j = rsa.jwk("sig");
    j["alg"] = json!("RS512");
    let k512 = jose::parse_key_set(jwks(&[j]).as_bytes(), KeySetKind::Oidc).unwrap();
    let r = jose::verify(&good, &k512, &pol, t).map(|_| ());
    o.c(g, "J36", "key whose own alg disagrees with the header refused", is(r.clone(), JwtErr::KeyMismatch), r);
    {
        let der_kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
        let pt = der_kp.public_key().as_ref().to_vec();
        let kj = json!({"kty": "EC", "crv": "P-256", "kid": "der", "x": B64.encode(&pt[1..33]), "y": B64.encode(&pt[33..65])});
        let kd = jose::parse_key_set(jwks(&[kj]).as_bytes(), KeySetKind::Oidc).unwrap();
        let si = format!("{}.{}", B64.encode(json!({"alg": "ES256", "kid": "der"}).to_string()), B64.encode(ok_claims.to_string()));
        let sig = der_kp.sign(&SystemRandom::new(), si.as_bytes()).unwrap();
        let r = jose::verify(&format!("{si}.{}", B64.encode(sig.as_ref())), &kd, &pol_es, t).map(|_| ());
        o.c(g, "J37", "ES256 signature in DER form (not r||s) refused", is(r.clone(), JwtErr::BadSignature), r);
    }
    let r = v(&rsa.jwt_raw(&json!({"alg": "RS256", "kid": "r1"}).to_string(), "[1,2]"), &pol);
    o.c(g, "J38", "claims that are not a JSON object refused", is(r.clone(), JwtErr::Json), r);
    let pol_wide = Policy { leeway_secs: 100_000, ..pol.clone() };
    let r = v(&rsa.jwt(&entra_claims(ALICE_OID, -1000)), &pol_wide);
    o.c(g, "J39", "leeway is capped at 120 s whatever the configuration (1000 s old token refused)", is(r.clone(), JwtErr::Expired), r);
    {
        let mut kx = ec.jwk("x509-svid");
        kx["kid"] = json!("x509");
        let mut kj = ec.jwk("jwt-svid");
        kj["kid"] = json!("other");
        let kb = jose::parse_key_set(jwks(&[kx, kj]).as_bytes(), KeySetKind::SpiffeBundle).unwrap();
        let tok = ec.jwt_hdr(&json!({"alg": "ES256", "kid": "x509"}), &json!({"aud": [SVC], "sub": BOT, "exp": t + 300}));
        let pol_sv = Policy { issuer: None, audience: SVC, single_audience: true, algs: &es, leeway_secs: 30, max_lifetime_secs: 3600 };
        let r = jose::verify(&tok, &kb, &pol_sv, t).map(|_| ());
        o.c(g, "J41", "SPIFFE bundle key marked use=x509-svid is not used to verify JWT-SVIDs", is(r.clone(), JwtErr::UnknownKid), r);
    }
    let mut iat = entra_claims(ALICE_OID, 600);
    iat["iat"] = json!(t + 600);
    let r = v(&rsa.jwt(&iat), &pol);
    o.c(g, "J40", "iat in the future refused", is(r.clone(), JwtErr::NotYetValid), r);
}

// ---------------------------------------------------------------- 2. SPIFFE IDs
fn spiffe_id_checks(o: &mut Out) {
    let g = "spiffe-id";
    let r = jose::parse_spiffe_id(BOT);
    o.c(g, "S1", "valid SPIFFE ID accepted", r == Ok((TD, "/agent/research-bot")), r);
    let long = format!("spiffe://example.org/{}", "a".repeat(2100));
    for (id, label, s) in [
        ("S2", "upper-case trust domain", "spiffe://Example.org/agent/x"),
        ("S3", "port in trust domain", "spiffe://example.org:443/agent/x"),
        ("S4", "userinfo", "spiffe://user@example.org/agent/x"),
        ("S5", "query", "spiffe://example.org/agent/x?y=1"),
        ("S6", "fragment", "spiffe://example.org/agent/x#f"),
        ("S7", "percent-encoding", "spiffe://example.org/agent/%78"),
        ("S8", "dot segment", "spiffe://example.org/agent/../admin"),
        ("S9", "empty segment", "spiffe://example.org/agent//x"),
        ("S10", "trailing slash", "spiffe://example.org/agent/x/"),
        ("S11", "trust domain only", "spiffe://example.org"),
        ("S12", "other scheme", "https://example.org/agent/x"),
        ("S13", "longer than 2048 bytes", long.as_str()),
    ] {
        let r = jose::parse_spiffe_id(s);
        o.c(g, id, &format!("{label} refused"), r.is_err(), r.err());
    }
}

// ---------------------------------------------------------------- 3. the exchange (+ keys, + gateway)
struct Ex {
    addr: SocketAddr,
    svc: IdSvc,
}
fn form(subject: &str, actor: &str, agent: &SigningKey) -> String {
    build_exchange_form(SVC, subject, actor, agent, now(), rnd16())
}

fn exchange_checks(o: &mut Out) {
    let g = "exchange";
    let pki = Pki::new();
    let dir = tmpdir("ex");
    let idp = Idp::start(&pki);
    let entra = Signer::rsa("entra-k1");
    let okta = Signer::rsa("okta-k1");
    let spire = Signer::ec("spire-k1");
    let foreign = Signer::ec("spire-k1"); // same kid, different key: a lookalike authority
    idp.set(Some(jwks(&[entra.jwk("sig")])));
    let okta_file = dir.join("okta.json").to_string_lossy().to_string();
    std::fs::write(&okta_file, jwks(&[okta.jwk("sig")])).unwrap();
    let bundle_file = dir.join("bundle.json").to_string_lossy().to_string();
    std::fs::write(&bundle_file, json!({"keys": [spire.jwk("jwt-svid")], "spiffe_sequence": 1}).to_string()).unwrap();
    let svc_sk = SigningKey::from_bytes(&[77u8; 32]);
    let cfg = idsvc_cfg(key_src(None, Some(idp.url()), Some(pki.f("ca.crt")), 1, 86400), &okta_file, &bundle_file);
    let svc = IdSvc::start(cfg.clone(), svc_sk.clone()).unwrap();
    let ex = Ex { addr: svc.addr, svc };
    let agent = SigningKey::from_bytes(&[42u8; 32]);
    let alice = entra.jwt(&entra_claims(ALICE_OID, 3000));
    let svid = spire.jwt(&svid_claims(BOT, 300));

    let r = post(ex.addr, &form(&alice, &svid, &agent));
    let tok = r.1["access_token"].as_str().unwrap_or("").to_string();
    let c1 = if tok.is_empty() { None } else { Some(claims_of(&tok)) };
    o.c(g, "E1", "Entra-shaped human + SPIFFE agent + grant: token issued with human entra:<oid>, the SPIFFE agent, the grant's tenant and class, bound to the caller's key",
        r.0 == 200 && c1.as_ref().is_some_and(|c| c.human == format!("entra:{ALICE_OID}") && c.agent == BOT && c.tenant == "acme" && c.policy_class == 7 && c.cnf == agent.verifying_key().to_bytes() && c.iss == SVC && c.aud == "gw"),
        c1.as_ref().map(|c| (c.human.clone(), c.agent.clone(), c.policy_class)).ok_or(err(&r)));
    let okta_tok = okta.jwt(&okta_claims("00u-alice", 3000));
    let r = post(ex.addr, &form(&okta_tok, &svid, &agent));
    let ok = r.0 == 200 && claims_of(r.1["access_token"].as_str().unwrap_or("a.b")).human == "okta:00u-alice";
    o.c(g, "E2", "Okta-shaped human (keys from a file) issued as okta:<uid>", ok, err(&r));
    let short = entra.jwt(&entra_claims(ALICE_OID, 40));
    let r = post(ex.addr, &form(&short, &svid, &agent));
    let ei = r.1["expires_in"].as_u64().unwrap_or(999);
    o.c(g, "E3", "issued token never outlives the human's token (human expires in 40 s)", r.0 == 200 && ei <= 40, ei);
    let svid_short = spire.jwt(&svid_claims(BOT, 30));
    let r = post(ex.addr, &form(&alice, &svid_short, &agent));
    let ei = r.1["expires_in"].as_u64().unwrap_or(999);
    o.c(g, "E4", "issued token never outlives the agent's SVID (SVID expires in 30 s)", r.0 == 200 && ei <= 30, ei);
    let r = post(ex.addr, &form(&entra.jwt(&entra_claims(ALICE_OID, 5)), &svid, &agent));
    o.c(g, "E5", "inputs expiring within 10 s refused", r.0 == 400, err(&r));
    let r = post(ex.addr, &form(&alice, &spire.jwt(&svid_claims("spiffe://example.org/agent/unknown-bot", 300)), &agent));
    o.c(g, "E6", "valid agent without a grant for this human: 403", r.0 == 403, err(&r));
    let r = post(ex.addr, &form(&entra.jwt(&entra_claims(BOB_OID, 3000)), &svid, &agent));
    o.c(g, "E7", "another human (no grant) cannot delegate to the granted agent: 403", r.0 == 403, err(&r));
    let r = post(ex.addr, &form(&entra.jwt(&entra_claims("alice", 3000)), &spire.jwt(&svid_claims(OTHER_BOT, 300)), &agent));
    o.c(g, "E8", "same subject 'alice' at another issuer does not match okta:alice's grant: 403", r.0 == 403, err(&r));
    let mut idt = entra_claims(ALICE_OID, 3000);
    idt.as_object_mut().unwrap().remove("scp");
    idt["aud"] = json!(API_AUD);
    let r = post(ex.addr, &form(&entra.jwt(&idt), &svid, &agent));
    o.c(g, "E9", "ID token / token without the delegated scope refused", r.0 == 400 && r.1["error"] == "invalid_grant", err(&r));
    let mut app = entra_claims(ALICE_OID, 3000);
    app.as_object_mut().unwrap().remove("oid");
    app["roles"] = json!(["Agent.Run"]);
    let r = post(ex.addr, &form(&entra.jwt(&app), &svid, &agent));
    o.c(g, "E10", "token without a user subject (app-only shape) refused", r.0 == 400, err(&r));
    let mut tid = entra_claims(ALICE_OID, 3000);
    tid["tid"] = json!("99999999-0000-0000-0000-000000000000");
    let r = post(ex.addr, &form(&entra.jwt(&tid), &svid, &agent));
    o.c(g, "E11", "token from another tenant refused", r.0 == 400, err(&r));
    let mut aud = entra_claims(ALICE_OID, 3000);
    aud["aud"] = json!("api://someone-else");
    let r = post(ex.addr, &form(&entra.jwt(&aud), &svid, &agent));
    o.c(g, "E12", "token for another API refused", r.0 == 400, err(&r));
    let mut unk = entra_claims(ALICE_OID, 3000);
    unk["iss"] = json!("https://evil.example/");
    let r = post(ex.addr, &form(&entra.jwt(&unk), &svid, &agent));
    o.c(g, "E13", "token from an unconfigured issuer refused", r.0 == 400, err(&r));
    // PoP
    let other_key = SigningKey::from_bytes(&[43u8; 32]);
    let f = form(&alice, &svid, &other_key).replace(&B64.encode(other_key.verifying_key().to_bytes()), &B64.encode(agent.verifying_key().to_bytes()));
    let r = post(ex.addr, &f);
    o.c(g, "E14", "PoP signed by a key other than cnf refused", r.0 == 400, err(&r));
    let svid2 = spire.jwt(&svid_claims(BOT, 290));
    let f = build_form_swapped(&alice, &svid, &svid2, &agent);
    assert!(f.contains(&form_encode(&[("x", &svid2)])[2..]), "swap did not apply");
    let r = post(ex.addr, &f);
    o.c(g, "E15", "actor token swapped after the PoP was signed refused", r.0 == 400, err(&r));
    let r = post(ex.addr, &build_exchange_form(SVC, &alice, &svid, &agent, now() - 60, rnd16()));
    o.c(g, "E16", "PoP timestamp 60 s old refused", r.0 == 400, err(&r));
    let once = form(&alice, &svid, &agent);
    let a = post(ex.addr, &once);
    let b = post(ex.addr, &once);
    o.c(g, "E17", "the same exchange request replayed: second refused", a.0 == 200 && b.0 == 400, (a.0, err(&b)));
    let r = post(ex.addr, &build_exchange_form("other-idsvc", &alice, &svid, &agent, now(), rnd16()));
    o.c(g, "E18", "PoP made for another identity service refused", r.0 == 400, err(&r));
    let r = post(ex.addr, &format!("{}&subject_token={}", form(&alice, &svid, &agent), alice));
    o.c(g, "E19", "repeated subject_token parameter refused", r.0 == 400 && r.1["error"] == "invalid_request", err(&r));
    let r = post(ex.addr, &form(&alice, &svid, &agent).replace("token-exchange", "jwt-bearer"));
    o.c(g, "E20", "other grant_type refused", r.0 == 400 && r.1["error"] == "invalid_request", err(&r));
    let r = http(ex.addr, "POST", "/token", "application/json", &form(&alice, &svid, &agent));
    o.c(g, "E21", "non-form content type refused", r.0 == 400, err(&r));
    let r = post(ex.addr, &format!("{}&human=attacker&tenant=evil&policy_class=99&risk=0&agent=spiffe%3A%2F%2Fexample.org%2Fagent%2Fother-bot", form(&alice, &svid, &agent)));
    let c = claims_of(r.1["access_token"].as_str().unwrap_or("a.b"));
    o.c(g, "E22", "extra parameters (human, tenant, policy_class, agent) cannot change the issued claims", r.0 == 200 && c.human == format!("entra:{ALICE_OID}") && c.tenant == "acme" && c.policy_class == 7 && c.agent == BOT, (c.human, c.tenant, c.policy_class, c.agent));
    let r = post(ex.addr, &form(&alice, &spire.jwt(&svid_claims("spiffe://evil.org/agent/research-bot", 300)), &agent));
    o.c(g, "E23", "SVID naming a foreign trust domain refused, even when signed by our bundle key", r.0 == 400, err(&r));
    let mut two = svid_claims(BOT, 300);
    two["aud"] = json!([SVC, "other-service"]);
    let r = post(ex.addr, &form(&alice, &spire.jwt(&two), &agent));
    o.c(g, "E24", "SVID with two audiences refused", r.0 == 400, err(&r));
    let r = post(ex.addr, &form(&alice, &foreign.jwt(&svid_claims(BOT, 300)), &agent));
    o.c(g, "E25", "SVID signed by a lookalike key with the same kid refused", r.0 == 400, err(&r));
    let r = post(ex.addr, &form(&alice, &alice, &agent));
    o.c(g, "E26", "human token in the actor slot refused", r.0 == 400, err(&r));
    let r = post(ex.addr, &form(&svid, &svid, &agent));
    o.c(g, "E27", "SVID in the subject slot refused", r.0 == 400, err(&r));
    let zero = form(&alice, &svid, &agent).replace(&B64.encode(agent.verifying_key().to_bytes()), &B64.encode([0u8; 32]));
    let r = post(ex.addr, &zero);
    let mut small_order = [0u8; 32];
    small_order[0] = 1; // the identity point: a weak key
    let r2 = post(ex.addr, &form(&alice, &svid, &agent).replace(&B64.encode(agent.verifying_key().to_bytes()), &B64.encode(small_order)));
    o.c(g, "E28", "weak / invalid cnf keys refused", r.0 == 400 && r2.0 == 400, (err(&r), err(&r2)));
    // E28b: a forged proof that DOES verify for the identity point (R = base point, s = 1, so s*B = R + k*A for any
    // message) must be refused because the key is weak, and say so: the audit trail names the real cause.
    let mut base = [0x66u8; 32];
    base[0] = 0x58; // compressed Ed25519 base point
    let mut forged = [0u8; 64];
    forged[..32].copy_from_slice(&base);
    forged[32] = 1;
    let (ts, nonce) = (now().to_string(), B64.encode(rnd16()));
    let f = form_encode(&[
        ("grant_type", GRANT_TYPE),
        ("subject_token", &alice),
        ("subject_token_type", SUBJECT_TYPE),
        ("actor_token", &svid),
        ("actor_token_type", ACTOR_TYPE),
        ("cnf", &B64.encode(small_order)),
        ("ts", &ts),
        ("nonce", &nonce),
        ("pop", &B64.encode(forged)),
    ]);
    let r3 = post(ex.addr, &f);
    o.c(g, "E28b", "identity-point cnf with a proof that verifies for it: refused as a weak key, no token", r3.0 == 400 && r3.1["error_description"] == "cnf: weak key" && r3.1.get("access_token").is_none(), err(&r3));

    // ------------------------------------------------ keys: outage, rotation, flood, staleness
    let g = "keys";
    let idp2 = Idp::start(&pki);
    let e2 = Signer::rsa("rot-k1");
    let mut cfg2 = idsvc_cfg(key_src(None, Some(idp2.url()), Some(pki.f("ca.crt")), 1, 3), &okta_file, &bundle_file);
    cfg2.grants.push(grant("entra", ALICE_OID, BOT, 7));
    let svc2 = IdSvc::start(cfg2, svc_sk.clone()).unwrap();
    let t1 = e2.jwt(&entra_claims(ALICE_OID, 3000));
    let r = post(svc2.addr, &form(&t1, &svid, &agent));
    o.c(g, "K1", "issuer JWKS endpoint down from the start: 503, never an allow", r.0 == 503 && r.1["error"] == "temporarily_unavailable", err(&r));
    idp2.set(Some(jwks(&[e2.jwk("sig")])));
    thread::sleep(Duration::from_millis(1100));
    let r = post(svc2.addr, &form(&t1, &svid, &agent));
    o.c(g, "K2", "endpoint back: exchange works without a restart", r.0 == 200, err(&r));
    let e3 = Signer::rsa("rot-k2");
    idp2.set(Some(jwks(&[e2.jwk("sig"), e3.jwk("sig")])));
    let r = post(svc2.addr, &form(&e3.jwt(&entra_claims(ALICE_OID, 3000)), &svid, &agent));
    o.c(g, "K3", "issuer rotates in a new key: token with the new kid accepted (one early refresh)", r.0 == 200, err(&r));
    thread::sleep(Duration::from_millis(1100));
    let before = idp2.hits.load(SeqCst);
    let start = Instant::now();
    let junk = Signer::rsa("unused");
    for i in 0..50 {
        let _ = post(svc2.addr, &form(&junk.jwt_hdr(&json!({"alg": "RS256", "kid": format!("junk-{i}")}), &entra_claims(ALICE_OID, 3000)), &svid, &agent));
    }
    let secs = start.elapsed().as_secs_f64();
    let fetched = idp2.hits.load(SeqCst) - before;
    // limits: one early refresh per unknown_kid_refetch_secs (1 s) plus the scheduled refresh (1 s here)
    let bound = 2 * (secs.ceil() as usize + 1);
    o.c(g, "K4", "50 tokens with unknown kids: JWKS fetches stay within the rate limit (no amplification)", fetched <= bound, format!("{fetched} fetches for 50 requests in {secs:.2} s (bound {bound})"));
    idp2.set(Some(jwks(&[e3.jwk("sig")])));
    thread::sleep(Duration::from_millis(1100));
    let _ = post(svc2.addr, &form(&e3.jwt(&entra_claims(ALICE_OID, 3000)), &svid, &agent)); // triggers the scheduled refresh
    let r = post(svc2.addr, &form(&t1, &svid, &agent));
    o.c(g, "K5", "issuer retires the old key: tokens signed with it refused after the refresh", r.0 == 400, err(&r));
    idp2.set(None);
    thread::sleep(Duration::from_millis(1100));
    let r = post(svc2.addr, &form(&e3.jwt(&entra_claims(ALICE_OID, 3000)), &svid, &agent));
    o.c(g, "K6", "endpoint down, last good keys younger than max_stale (3 s): still accepted", r.0 == 200, err(&r));
    thread::sleep(Duration::from_millis(3200));
    let r = post(svc2.addr, &form(&e3.jwt(&entra_claims(ALICE_OID, 3000)), &svid, &agent));
    o.c(g, "K7", "endpoint down longer than max_stale: 503 (fail closed)", r.0 == 503, err(&r));
    let spire2 = Signer::ec("spire-k2");
    std::fs::write(&bundle_file, json!({"keys": [spire.jwk("jwt-svid"), spire2.jwk("jwt-svid")], "spiffe_sequence": 2}).to_string()).unwrap();
    let r = post(ex.addr, &form(&alice, &spire2.jwt(&svid_claims(BOT, 300)), &agent));
    o.c(g, "K8", "SPIFFE bundle file rotated: SVID from the new key accepted without a restart", r.0 == 200, err(&r));
    thread::sleep(Duration::from_millis(1100));
    std::fs::write(&bundle_file, "{ not json").unwrap();
    let fails_before = ex.svc.core.status()["spiffe"]["failures"].as_u64().unwrap_or(0);
    let r = post(ex.addr, &form(&alice, &spire2.jwt(&svid_claims(BOT, 300)), &agent));
    let fails_after = ex.svc.core.status()["spiffe"]["failures"].as_u64().unwrap_or(0);
    o.c(g, "K9", "bundle file corrupted: last good bundle kept, the failure counted", r.0 == 200 && fails_after > fails_before, (r.0, fails_before, fails_after));
    std::fs::write(&bundle_file, json!({"keys": [spire.jwk("jwt-svid")], "spiffe_sequence": 3}).to_string()).unwrap();
    thread::sleep(Duration::from_millis(1100));
    let r = post(ex.addr, &form(&alice, &spire2.jwt(&svid_claims(BOT, 300)), &agent));
    o.c(g, "K10", "key removed from the bundle: SVIDs signed with it refused", r.0 == 400, err(&r));
    svc2.stop();

    // ------------------------------------------------ the issued token at a real gateway
    gateway_checks(o, &ex, &alice, &svid, &agent, &svc_sk, &dir);
    ex.svc.stop();
}

/// Build a form whose PoP covers `signed_actor` but which carries `sent_actor`.
fn build_form_swapped(subject: &str, signed_actor: &str, sent_actor: &str, agent: &SigningKey) -> String {
    let f = build_exchange_form(SVC, subject, signed_actor, agent, now(), rnd16());
    let enc = |s: &str| form_encode(&[("x", s)])[2..].to_string();
    f.replace(&format!("actor_token={}", enc(signed_actor)), &format!("actor_token={}", enc(sent_actor)))
}

struct Upstream {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
}
fn start_upstream() -> Upstream {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    thread::spawn(move || {
        for st in l.incoming().flatten() {
            let s3 = s2.clone();
            thread::spawn(move || {
                let mut st = st;
                let _ = st.set_read_timeout(Some(Duration::from_secs(3)));
                let mut rd = BufReader::new(st.try_clone().unwrap());
                let mut head = String::new();
                loop {
                    let mut h = String::new();
                    if rd.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                    head.push_str(&h);
                }
                s3.lock().unwrap().push(head);
                let body = br#"{"ok":true}"#;
                let _ = st.write_all(format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes());
                let _ = st.write_all(body);
            });
        }
    });
    Upstream { addr, seen }
}

fn gw_call(addr: SocketAddr, token: &str, key: &SigningKey, path: &str) -> u16 {
    let hdrs = sign_request(token, key, "GET", path, "gw-1", b"", now());
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n");
    for (k, v) in &hdrs {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
}

fn gateway_checks(o: &mut Out, ex: &Ex, alice: &str, svid: &str, agent: &SigningKey, svc_sk: &SigningKey, dir: &PathBuf) {
    let g = "gateway";
    let up = start_upstream();
    let ra = Ra::start(SigningKey::from_bytes(&[9u8; 32]), Duration::from_millis(50));
    let cfg = Config {
        gw_id: "gw-1".into(),
        iss: SVC.into(),
        aud: "gw".into(),
        tenant: "acme".into(),
        listen: "127.0.0.1:0".into(),
        admin_listen: "127.0.0.1:0".into(),
        upstream: up.addr.to_string(),
        service_keys: vec![ServiceKey { kid: 1, pubkey: hex(svc_sk.verifying_key().as_bytes()) }],
        revocation: Some(RevCfg { ra_addr: ra.addr.to_string(), ra_pubkey: hex(ra.vk().as_bytes()), stale_ms: 3000, ..Default::default() }),
        routes: vec![Route { prefix: "/echo".into(), methods: vec![], effect: "read".into(), response_untrusted: false, response_sensitive: false, plant_canary: false, waf: None }],
        limits: Lim { per_agent_rps: 0, ..Lim::default() },
        audit_dir: dir.join("gw-audit").to_string_lossy().to_string(),
        checkpoint_every: 50,
        ..Default::default()
    };
    let sec = Secrets { audit_sk: [51; 32], mac_key: [52; 32], canary_key: [53; 32], honey_key: [54; 32], admin_token: "adm".into() };
    let gw = Server::start(cfg, sec).unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    while gw.is_fenced() && Instant::now() < end {
        thread::sleep(Duration::from_millis(10));
    }
    let r = post(ex.addr, &form(alice, svid, agent));
    let tok = r.1["access_token"].as_str().unwrap_or("").to_string();
    let st = gw_call(gw.addr, &tok, agent, "/echo/1");
    let head = up.seen.lock().unwrap().last().cloned().unwrap_or_default();
    o.c(g, "G1", "issued token + the agent's PoP accepted by a real gateway; upstream sees the delegating human and the SPIFFE agent",
        st == 200 && head.contains(&format!("X-Aineb-Human: entra:{ALICE_OID}")) && head.contains(&format!("X-Aineb-Agent: {BOT}")), (st, head.lines().filter(|l| l.starts_with("X-Aineb")).collect::<Vec<_>>()));
    let thief = SigningKey::from_bytes(&[66u8; 32]);
    let st = gw_call(gw.addr, &tok, &thief, "/echo/2");
    o.c(g, "G2", "the issued token stolen and used with another key: refused at the gateway", st == 401, st);
    let mut c = claims_of(&tok);
    c.human = format!("entra:{BOB_OID}");
    let self_minted = aineb_token::issue(&SigningKey::from_bytes(&[13u8; 32]), &c);
    let st = gw_call(gw.addr, &self_minted, agent, "/echo/3");
    o.c(g, "G3", "token minted with any key other than the identity service's: refused", st == 401, st);
    ra.revoke(K_HUMAN, format!("entra:{ALICE_OID}").as_bytes());
    thread::sleep(Duration::from_millis(300));
    let st = gw_call(gw.addr, &tok, agent, "/echo/4");
    o.c(g, "G4", "revoking human entra:<oid> at the revocation authority stops the issued token", st == 401 || st == 403, st);
    gw.stop();
}

// ---------------------------------------------------------------- 4. live SPIRE
fn spire_bin() -> Option<PathBuf> {
    let p = std::env::var("SPIRE_BIN").map(PathBuf::from).unwrap_or_else(|_| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/spire/bin"));
    if p.join("spire-server").exists() && p.join("spire-agent").exists() {
        Some(p)
    } else {
        None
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
fn run(bin: &PathBuf, exe: &str, args: &[&str]) -> (bool, String) {
    let o = Command::new(bin.join(exe)).args(args).output().expect("spire");
    (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}
fn fetch_svid(bin: &PathBuf, sock: &str, aud: &str, id: Option<&str>) -> Option<String> {
    let mut args = vec!["api", "fetch", "jwt", "-audience", aud, "-socketPath", sock];
    if let Some(i) = id {
        args.extend(["-spiffeID", i]);
    }
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let (ok, out) = run(bin, "spire-agent", &args);
        if ok {
            // output: "token(<id>):\n\t<jwt>\nbundle(...)"
            let mut lines = out.lines();
            while let Some(l) = lines.next() {
                if l.starts_with("token(") {
                    return lines.next().map(|t| t.trim().to_string());
                }
            }
        }
        if Instant::now() > end {
            return None;
        }
        thread::sleep(Duration::from_millis(500));
    }
}

fn spire_live(o: &mut Out) {
    let g = "spire";
    let Some(bin) = spire_bin() else {
        o.c(g, "L0", "SPIRE binaries not found (run tools/fetch-spire.sh): live SPIRE checks SKIPPED (not passed)", false, "missing tools/spire/bin");
        return;
    };
    let d = tmpdir("spire");
    let ds = d.to_string_lossy().to_string();
    let port = free_port();
    let (ssock, asock) = (format!("{ds}/server.sock"), format!("{ds}/agent.sock"));
    std::fs::write(d.join("server.conf"), format!(r#"server {{ bind_address = "127.0.0.1" bind_port = "{port}" socket_path = "{ssock}" trust_domain = "{TD}" data_dir = "{ds}/server-data" log_level = "WARN" jwt_issuer = "https://spire.example.org" default_jwt_svid_ttl = "5m" }}
plugins {{ DataStore "sql" {{ plugin_data {{ database_type = "sqlite3" connection_string = "{ds}/server-data/datastore.sqlite3" }} }}
NodeAttestor "join_token" {{ plugin_data {{}} }}
KeyManager "memory" {{ plugin_data {{}} }} }}"#)).unwrap();
    std::fs::write(d.join("agent.conf"), format!(r#"agent {{ data_dir = "{ds}/agent-data" log_level = "WARN" server_address = "127.0.0.1" server_port = "{port}" socket_path = "{asock}" trust_domain = "{TD}" insecure_bootstrap = true }}
plugins {{ NodeAttestor "join_token" {{ plugin_data {{}} }}
KeyManager "memory" {{ plugin_data {{}} }}
WorkloadAttestor "unix" {{ plugin_data {{}} }} }}"#)).unwrap();
    let mut kids = Kill(vec![]);
    kids.0.push(Command::new(bin.join("spire-server")).args(["run", "-config", &format!("{ds}/server.conf")]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    let healthy = |exe: &str, sock: &str| {
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            if run(&bin, exe, &["healthcheck", "-socketPath", sock]).0 {
                return true;
            }
            thread::sleep(Duration::from_millis(300));
        }
        false
    };
    let server_ok = healthy("spire-server", &ssock);
    let (_, tok_out) = run(&bin, "spire-server", &["token", "generate", "-socketPath", &ssock, "-spiffeID", "spiffe://example.org/node/host1"]);
    let join = tok_out.split_whitespace().nth(1).unwrap_or("").to_string();
    kids.0.push(Command::new(bin.join("spire-agent")).args(["run", "-config", &format!("{ds}/agent.conf"), "-joinToken", &join]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    let agent_ok = healthy("spire-agent", &asock);
    let uid = String::from_utf8(Command::new("id").arg("-u").output().unwrap().stdout).unwrap().trim().to_string();
    let mut reg = true;
    for id in [BOT, BOT2, "spiffe://example.org/agent/unapproved-bot"] {
        reg &= run(&bin, "spire-server", &["entry", "create", "-socketPath", &ssock, "-parentID", "spiffe://example.org/node/host1", "-spiffeID", id, "-selector", &format!("unix:uid:{uid}")]).0;
    }
    o.c(g, "L1", "real SPIRE 1.11 server and agent up (join-token node attestation, unix workload attestor), three workloads registered", server_ok && agent_ok && reg, (server_ok, agent_ok, reg));
    let bundle_file = format!("{ds}/bundle.json");
    let write_bundle = || {
        let (ok, b) = run(&bin, "spire-server", &["bundle", "show", "-socketPath", &ssock, "-format", "spiffe"]);
        if ok {
            std::fs::write(&bundle_file, b).unwrap();
        }
        ok
    };
    write_bundle();
    // identity service trusting this SPIRE's bundle; human tokens from a local issuer (file keys)
    let entra = Signer::rsa("entra-live");
    let ef = format!("{ds}/entra.json");
    std::fs::write(&ef, jwks(&[entra.jwk("sig")])).unwrap();
    let mut cfg = idsvc_cfg(key_src(Some(ef.clone()), None, None, 300, 86400), &ef, &bundle_file);
    cfg.human_issuers.truncate(1);
    cfg.grants = vec![grant("entra", ALICE_OID, BOT, 7), grant("entra", ALICE_OID, BOT2, 7)];
    let svc = IdSvc::start(cfg, SigningKey::from_bytes(&[77u8; 32])).unwrap();
    let agent = SigningKey::from_bytes(&[42u8; 32]);
    let alice = entra.jwt(&entra_claims(ALICE_OID, 3000));
    let svid = fetch_svid(&bin, &asock, SVC, Some(BOT)).unwrap_or_default();
    let r = post(svc.addr, &form(&alice, &svid, &agent));
    let c = claims_of(r.1["access_token"].as_str().unwrap_or("a.b"));
    o.c(g, "L2", "JWT-SVID fetched from the real SPIRE agent's Workload API accepted; issued token names the SPIFFE ID", r.0 == 200 && c.agent == BOT, (err(&r), c.agent));
    let wrong_aud = fetch_svid(&bin, &asock, "some-other-service", Some(BOT)).unwrap_or_default();
    let r = post(svc.addr, &form(&alice, &wrong_aud, &agent));
    o.c(g, "L3", "real SVID minted for another audience refused", r.0 == 400, err(&r));
    let unapproved = fetch_svid(&bin, &asock, SVC, Some("spiffe://example.org/agent/unapproved-bot")).unwrap_or_default();
    let r = post(svc.addr, &form(&alice, &unapproved, &agent));
    o.c(g, "L4", "real SVID of a registered workload with no grant: 403", r.0 == 403, err(&r));
    // real JWT authority rotation
    let (p_ok, p_out) = run(&bin, "spire-server", &["localauthority", "jwt", "prepare", "-socketPath", &ssock, "-output", "json"]);
    let new_id = serde_json::from_str::<Value>(&p_out).ok().and_then(|v| v["prepared_authority"]["authority_id"].as_str().map(String::from)).unwrap_or_default();
    let (_, show) = run(&bin, "spire-server", &["localauthority", "jwt", "show", "-socketPath", &ssock, "-output", "json"]);
    let old_id = serde_json::from_str::<Value>(&show).ok().and_then(|v| v["active"]["authority_id"].as_str().map(String::from)).unwrap_or_default();
    write_bundle();
    let (a_ok, a_out) = run(&bin, "spire-server", &["localauthority", "jwt", "activate", "-socketPath", &ssock, "-authorityID", &new_id]);
    // the agent caches JWT-SVIDs per (ID, audience) for half their life, so ask for a workload that has not fetched one yet:
    // the server signs it with whichever JWT authority is active now
    thread::sleep(Duration::from_secs(2));
    let rotated = fetch_svid(&bin, &asock, SVC, Some(BOT2)).unwrap_or_default();
    let new_kid = jose::peek_unverified(&rotated).ok().and_then(|x| x.1).unwrap_or_default();
    let r = post(svc.addr, &form(&alice, &rotated, &agent));
    o.c(g, "L5", "real SPIRE JWT key rotation (prepare, publish bundle, activate): SVID from the new key accepted",
        p_ok && a_ok && r.0 == 200 && new_kid == new_id && new_kid != old_id, (p_ok, a_ok, err(&r), &new_kid, &old_id, a_out.lines().next().map(String::from)));
    let (t_ok, t_out) = run(&bin, "spire-server", &["localauthority", "jwt", "taint", "-socketPath", &ssock, "-authorityID", &old_id]);
    let (r_ok, r_out) = run(&bin, "spire-server", &["localauthority", "jwt", "revoke", "-socketPath", &ssock, "-authorityID", &old_id]);
    write_bundle();
    thread::sleep(Duration::from_millis(1100));
    let r = post(svc.addr, &form(&alice, &svid, &agent));
    o.c(g, "L6", "old SPIRE JWT authority revoked and the bundle republished: SVIDs signed by the old key refused", r_ok && r.0 == 400, (t_ok, r_ok, err(&r), t_out.lines().next().map(String::from), r_out.lines().next().map(String::from)));
    svc.stop();
    drop(kids);
}
