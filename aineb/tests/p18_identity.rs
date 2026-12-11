//! Phase 18: identity-service management. Grants by group (from the verified token's groups claim) and by agent
//! prefix, most-specific-wins with ambiguity refused, Entra ID groups overage failing closed, the admin API (grants,
//! explain, people, events; admin and viewer roles), the grants file across restarts, and start-up refusals.
//! Uses real RS256 Entra-shaped user tokens and ES256 SPIFFE JWT-SVIDs. Writes results/phase18_identity_results.json.

mod support;
use aineb_token::idmgmt::IdSvcMgmtCfg;
use aineb_token::idsvc::*;
use aws_lc_rs::rsa::{KeyPair as RsaKey, KeySize};
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use support::*;

const ENTRA_ISS: &str = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0";
const SVC: &str = "aineb-idsvc";
const LEDGER: &str = "spiffe://example.org/agent/ledger";
const PAYROLL: &str = "spiffe://example.org/agent/payroll";
const ADMIN: &str = "idsvc-admin-token-0123456789";
const VIEWER: &str = "idsvc-viewer-token-0123456789";

struct Idp {
    entra: RsaKey,
    spire: EcdsaKeyPair,
}
impl Idp {
    fn user(&self, oid: &str, extra: Value) -> String {
        let t = now() as i64;
        let mut c = json!({"iss": ENTRA_ISS, "aud": "api://aineb", "oid": oid, "scp": "agent.delegate", "iat": t - 5, "exp": t + 3000});
        if let Value::Object(m) = extra {
            for (k, v) in m {
                c[k] = v;
            }
        }
        rsa_jwt(&self.entra, "e1", &c)
    }
    fn svid(&self, agent: &str) -> String {
        let t = now() as i64;
        ec_jwt(&self.spire, &json!({"alg": "ES256", "kid": "s1", "typ": "JWT"}), &json!({"aud": [SVC], "sub": agent, "iat": t - 5, "exp": t + 300}))
    }
}

fn exchange(svc: SocketAddr, idp: &Idp, oid: &str, groups: Value, agent: &str) -> (u16, Value) {
    let sk = SigningKey::from_bytes(&rnd16().repeat(2).try_into().unwrap());
    let form = build_exchange_form(SVC, &idp.user(oid, groups), &idp.svid(agent), &sk, now(), rnd16());
    let r = raw(svc, &build("POST", "/token", &[], form.as_bytes(), true, "application/x-www-form-urlencoded"));
    (r.status, r.json())
}

fn cfg(idp: &Idp, dir: &std::path::PathBuf) -> IdSvcConfig {
    let ks = |file: String| KeySourceCfg { file: Some(file), url: None, ca_file: None, refresh_secs: 300, unknown_kid_refetch_secs: 1, max_stale_secs: 86400 };
    let entra_file = wfile(dir, "entra.json", json!({"keys": [rsa_jwk(&idp.entra, "e1")]}).to_string().as_bytes());
    let bundle = wfile(dir, "bundle.json", json!({"keys": [ec_jwk(&idp.spire, "s1", "jwt-svid")]}).to_string().as_bytes());
    IdSvcConfig {
        iss: SVC.into(),
        aud: "gw".into(),
        kid: 1,
        signing_key_file: String::new(),
        listen: "127.0.0.1:0".into(),
        tls: None,
        token_ttl_secs: 240,
        human_issuers: vec![HumanIssuerCfg { email_claim: None, name: "entra".into(), issuer: ENTRA_ISS.into(), audience: "api://aineb".into(), algs: vec!["RS256".into()], keys: ks(entra_file), subject_claim: "oid".into(), required_scope: "agent.delegate".into(), id_token: false, required_claims: HashMap::new(), leeway_secs: 60, max_lifetime_secs: 3600 }],
        spiffe: SpiffeCfg { trust_domain: "example.org".into(), audience: SVC.into(), bundle: ks(bundle), leeway_secs: 30, max_lifetime_secs: 3600 },
        grants: vec![GrantCfg { issuer: "entra".into(), subject: "alice-oid".into(), agent: LEDGER.into(), tenant: "acme".into(), policy_class: 1, net_class: 1, risk: 0 }],
        audit_file: Some(dir.join("idsvc-audit.jsonl").to_string_lossy().to_string()),
    }
}
fn mgmt(dir: &std::path::PathBuf) -> IdSvcMgmtCfg {
    serde_json::from_value(json!({
        "admin_listen": "127.0.0.1:0",
        "admin_token_file": wfile(dir, "admin.tok", ADMIN.as_bytes()),
        "viewer_token_file": wfile(dir, "viewer.tok", VIEWER.as_bytes()),
        "grants_file": dir.join("grants.json").to_string_lossy(),
        "groups_claims": {"entra": "groups"}
    }))
    .unwrap()
}
fn start(idp: &Idp, dir: &std::path::PathBuf, m: IdSvcMgmtCfg) -> Result<IdSvc, String> {
    IdSvc::start_managed(cfg(idp, dir), SigningKey::from_bytes(&[77u8; 32]), IdSvcExt::default(), IdSvcLifecycle::default(), Some(m))
}
fn adm(s: &IdSvc, method: &str, path: &str, body: &Value) -> Resp {
    http_json(s.admin_addr.unwrap(), method, path, Some(ADMIN), body)
}

#[test]
fn phase18_identity() {
    let mut o = Out::new();
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let idp = Idp {
        entra: RsaKey::generate(KeySize::Rsa2048).unwrap(),
        spire: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap().as_ref()).unwrap(),
    };
    let dir = tmpdir("p18-idsvc");
    let _ = std::fs::remove_file(dir.join("grants.json"));
    let s = start(&idp, &dir, mgmt(&dir)).unwrap();
    let fin = json!({"groups": ["finance-gid", "staff-gid"]});

    // ------------------------------------------------------------ group grants
    let g = "groups";
    let (a1, _) = exchange(s.addr, &idp, "alice-oid", json!({}), LEDGER);
    let (b0, b0j) = exchange(s.addr, &idp, "bob-oid", fin.clone(), LEDGER);
    o.c(g, "G1", "the config file's person grant still works; without a group grant a group member is refused", a1 == 200 && b0 == 403, (a1, b0, b0j["error_description"].clone()));
    let add = adm(&s, "POST", "/v1/grants", &json!({"issuer": "entra", "group": "finance-gid", "agent": "spiffe://example.org/agent/*", "tenant": "acme", "policy_class": 2, "net_class": 1, "note": "finance team may use finance agents"}));
    let gid = add.json()["grant"]["id"].as_str().unwrap_or("").to_string();
    let (b1, b1j) = exchange(s.addr, &idp, "bob-oid", fin.clone(), LEDGER);
    let (b2, _) = exchange(s.addr, &idp, "bob-oid", fin.clone(), PAYROLL);
    o.c(g, "G2", "a group grant (finance, every agent under /agent/) lets any member delegate, at once and without a restart", add.status == 201 && b1 == 200 && b2 == 200 && b1j["human"] == "entra:bob-oid", (add.status, b1, b2));
    let (b3, _) = exchange(s.addr, &idp, "bob-oid", json!({"groups": ["staff-gid"]}), LEDGER);
    let (b4, _) = exchange(s.addr, &idp, "bob-oid", json!({"groups": "finance-gid-x"}), LEDGER);
    o.c(g, "G3", "membership comes from the signed token: without finance-gid in it, refused", b3 == 403 && b4 == 403, (b3, b4));
    let (ov1, ov1j) = exchange(s.addr, &idp, "bob-oid", json!({"_claim_names": {"groups": "src1"}, "_claim_sources": {"src1": {"endpoint": "https://graph.microsoft.com/v1.0/users/x/getMemberObjects"}}}), LEDGER);
    let (ov2, _) = exchange(s.addr, &idp, "bob-oid", json!({"groups": ["finance-gid"], "hasgroups": true}), LEDGER);
    o.c(g, "G4", "Entra ID groups overage (_claim_names / hasgroups): group grants never match; the refusal says why", ov1 == 403 && ov2 == 403 && ov1j["error_description"].as_str().unwrap_or("").contains("overage"), (ov1, ov2, ov1j["error_description"].clone()));
    let ev = adm(&s, "GET", "/v1/events?kind=exchange&decision=issued", &Value::Null).json();
    let alice_fin = exchange(s.addr, &idp, "alice-oid", fin.clone(), LEDGER).0;
    let ev2 = adm(&s, "GET", "/v1/events?kind=exchange&decision=issued&human=entra:alice-oid", &Value::Null).json();
    o.c(g, "G5", "events name the grant used: the group grant for bob, the person's own grant (more specific) for alice even in finance", ev["events"].as_array().unwrap().iter().any(|e| e["human"] == "entra:bob-oid" && e["grant"] == gid.as_str()) && alice_fin == 200 && ev2["events"].as_array().unwrap().last().is_some_and(|e| e["grant"] == "cfg-1"), ev2["events"].as_array().unwrap().last());
    let amb = adm(&s, "POST", "/v1/grants", &json!({"issuer": "entra", "group": "audit-gid", "agent": "spiffe://example.org/agent/*", "tenant": "acme", "policy_class": 5}));
    let (c1, c1j) = exchange(s.addr, &idp, "carol-oid", json!({"groups": ["finance-gid", "audit-gid"]}), LEDGER);
    let ex = adm(&s, "POST", "/v1/grants/explain", &json!({"issuer": "entra", "subject": "carol-oid", "groups": ["finance-gid", "audit-gid"], "agent": LEDGER})).json();
    o.c(g, "G6", "two equally specific group grants with different rights: refused (never guessed), and explain shows both", amb.status == 201 && c1 == 403 && c1j["error_description"].as_str().unwrap_or("").contains("ambiguous") && ex["decision"] == "ambiguous" && ex["candidates"].as_array().map(|a| a.len()) == Some(2), (c1, ex["decision"].clone()));
    let exact = adm(&s, "POST", "/v1/grants", &json!({"issuer": "entra", "group": "audit-gid", "agent": LEDGER, "tenant": "acme", "policy_class": 6}));
    let (c2, _) = exchange(s.addr, &idp, "carol-oid", json!({"groups": ["finance-gid", "audit-gid"]}), LEDGER);
    let ex2 = adm(&s, "POST", "/v1/grants/explain", &json!({"issuer": "entra", "subject": "carol-oid", "groups": ["finance-gid", "audit-gid"], "agent": LEDGER})).json();
    o.c(g, "G7", "a grant for the exact agent is more specific than an agent prefix: it resolves the tie", exact.status == 201 && c2 == 200 && ex2["grant"]["policy_class"] == 6, (c2, ex2["grant"]["policy_class"].clone()));

    // ------------------------------------------------------------ admin API
    let g = "admin";
    let v_get = http_json(s.admin_addr.unwrap(), "GET", "/v1/grants", Some(VIEWER), &Value::Null);
    let v_post = http_json(s.admin_addr.unwrap(), "POST", "/v1/grants", Some(VIEWER), &json!({"issuer": "entra", "group": "x", "agent": LEDGER, "tenant": "acme"}));
    let none = http_json(s.admin_addr.unwrap(), "GET", "/v1/grants", None, &Value::Null);
    let pub_port = raw(s.addr, &build("GET", "/v1/grants", &[("authorization".into(), format!("Bearer {ADMIN}"))], b"", true, "application/json"));
    o.c(g, "M1", "the viewer reads grants but cannot add them; no token: 401; the public port has no admin API", v_get.status == 200 && v_post.status == 403 && none.status == 401 && pub_port.status == 404, (v_get.status, v_post.status, none.status, pub_port.status));
    let bads = [
        json!({"issuer": "okta", "group": "g", "agent": LEDGER, "tenant": "acme"}),
        json!({"issuer": "entra", "subject": "x", "group": "g", "agent": LEDGER, "tenant": "acme"}),
        json!({"issuer": "entra", "agent": LEDGER, "tenant": "acme"}),
        json!({"issuer": "entra", "group": "g", "agent": "spiffe://other.org/agent/x", "tenant": "acme"}),
        json!({"issuer": "entra", "group": "g", "agent": "spiffe://example.org/*", "tenant": "acme"}),
        json!({"issuer": "entra", "group": "g", "agent": LEDGER, "tenant": ""}),
        json!({"issuer": "entra", "group": "g"}),
    ];
    let codes: Vec<u16> = bads.iter().map(|b| adm(&s, "POST", "/v1/grants", b).status).collect();
    let dup = adm(&s, "POST", "/v1/grants", &json!({"issuer": "entra", "group": "finance-gid", "agent": "spiffe://example.org/agent/*", "tenant": "acme"}));
    o.c(g, "M2", "invalid grants are refused (unknown issuer, both or neither of person/group, foreign or whole trust domain, no tenant, missing fields); duplicates 409", codes.iter().all(|c| *c == 400) && dup.status == 409, (codes, dup.status));
    let ro = adm(&s, "DELETE", "/v1/grants/cfg-1", &Value::Null);
    o.c(g, "M3", "grants from the config file cannot be deleted through the API (409: change the file)", ro.status == 409, ro.text());
    let people = http_json(s.admin_addr.unwrap(), "GET", "/v1/people", Some(VIEWER), &Value::Null).json();
    let bob = people["people"].as_array().unwrap().iter().find(|p| p["human"] == "entra:bob-oid").cloned().unwrap_or_default();
    o.c(g, "M4", "people: who exchanged, with which agents, their groups (from the last token), issued and refused counts", bob["issued"].as_u64() >= Some(2) && bob["refused"].as_u64() >= Some(3) && bob["agents"].as_array().map(|a| a.len()) == Some(2), bob.to_string());
    let health = adm(&s, "GET", "/v1/health", &Value::Null).json();
    o.c(g, "M5", "health: key sources, counts, grants version and whether grants are persisted", health["grants"]["persisted"] == true && health["grants"]["total"].as_u64() == Some(4) && !health["spiffe"].is_null(), health["grants"].clone());

    // ------------------------------------------------------------ persistence
    let g = "persistence";
    let del = adm(&s, "DELETE", &format!("/v1/grants/{gid}"), &Value::Null);
    let (b5, _) = exchange(s.addr, &idp, "bob-oid", fin.clone(), PAYROLL);
    o.c(g, "P1", "removing the group grant refuses its members at once", del.status == 200 && b5 == 403, (del.status, b5));
    let file: Value = serde_json::from_slice(&std::fs::read(dir.join("grants.json")).unwrap()).unwrap();
    o.c(g, "P2", "managed grants are in the grants file (the config grant is not copied there)", file.as_array().map(|a| a.len()) == Some(2) && !file.to_string().contains("alice-oid"), file.as_array().map(|a| a.len()));
    s.stop();
    drop(s);
    let s2 = start(&idp, &dir, mgmt(&dir)).unwrap();
    let (c3, _) = exchange(s2.addr, &idp, "carol-oid", json!({"groups": ["audit-gid"]}), LEDGER);
    let n = adm(&s2, "GET", "/v1/grants", &Value::Null).json()["grants"].as_array().map(|a| a.len());
    o.c(g, "P3", "after a restart the managed grants are back (carol, audit group, is issued)", c3 == 200 && n == Some(3), (c3, n));
    s2.stop();
    drop(s2);
    std::fs::write(dir.join("grants.json"), b"[{\"issuer\":").unwrap();
    let e1 = start(&idp, &dir, mgmt(&dir)).err();
    std::fs::write(dir.join("grants.json"), json!([{"id": "g-1", "issuer": "entra", "group": "g", "agent": "spiffe://evil.org/x", "tenant": "acme"}]).to_string()).unwrap();
    let e2 = start(&idp, &dir, mgmt(&dir)).err();
    o.c(g, "P4", "a grants file that cannot be read, or holds an invalid grant, stops the start", e1.is_some() && e2.as_deref().is_some_and(|e| e.contains("outside trust domain")), (e1, e2));
    let _ = std::fs::remove_file(dir.join("grants.json"));

    // ------------------------------------------------------------ start-up refusals
    let g = "startup";
    let mut m1 = mgmt(&dir);
    m1.groups_claims.insert("okta".into(), "groups".into());
    let mut m2 = mgmt(&dir);
    m2.admin_token_file = None;
    let mut m3 = mgmt(&dir);
    m3.admin_listen = Some("0.0.0.0:0".into());
    let mut m4 = mgmt(&dir);
    m4.viewer_token_file = m4.admin_token_file.clone();
    let errs: Vec<Option<String>> = [m1, m2, m3, m4].into_iter().map(|m| start(&idp, &dir, m).err()).collect();
    o.c(g, "U1", "refuses to start: groups claim for an unknown issuer, admin API without a token, non-loopback admin without allow_remote_admin, viewer token equal to the admin token", errs.iter().all(|e| e.is_some()), errs);
    let mut m5 = mgmt(&dir);
    m5.groups_claims.clear();
    let s5 = start(&idp, &dir, m5).unwrap();
    let nog = adm(&s5, "POST", "/v1/grants", &json!({"issuer": "entra", "group": "finance-gid", "agent": LEDGER, "tenant": "acme"}));
    o.c(g, "U2", "a group grant for an issuer with no groups claim configured is refused (it could never match)", nog.status == 400 && nog.text().contains("groups claim"), nog.text());
    s5.stop();

    let (p, t) = o.save("phase18_identity_results.json", "Phase 18 identity service: group grants and admin API");
    assert_eq!(p, t);
}
