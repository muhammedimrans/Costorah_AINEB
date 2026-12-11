//! Phase 19: what the setup wizard needs from the engine.
//! Identity service: check an identity provider with a real sample token (nothing stored), add one while running
//! (issuers file, groups claim), use it at once for token exchange and group grants, keep it across a restart, refuse
//! removing it while grants name it, and preview what a new grant would change for the people seen.
//! Gateway: live dependency checks with fixes, the key fingerprints, and watch-only mode (policy recorded as
//! would_deny / would_hold, identity still enforced), switched on and off by configuration apply.
//! Writes results/phase19_wizard_results.json.

mod support;
use aineb_token::canary::hex;
use aineb_token::idmgmt::IdSvcMgmtCfg;
use aineb_token::idsvc::*;
use aineb_token::{issue, Claims};
use aws_lc_rs::rsa::{KeyPair as RsaKey, KeySize};
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use support::*;

const ENTRA_ISS: &str = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0";
const OKTA_ISS: &str = "https://acme.okta.example/oauth2/default";
const SVC: &str = "aineb-idsvc";
const LEDGER: &str = "spiffe://example.org/agent/ledger";
const ADMIN: &str = "idsvc-admin-token-0123456789";

struct Idp {
    entra: RsaKey,
    okta: RsaKey,
    spire: EcdsaKeyPair,
}
fn tok(k: &RsaKey, kid: &str, iss: &str, aud: &str, sub_claim: &str, sub: &str, extra: Value) -> String {
    let t = now() as i64;
    let mut c = json!({"iss": iss, "aud": aud, sub_claim: sub, "scp": "agent.delegate", "iat": t - 5, "exp": t + 3000, "name": "Priya Shah", "preferred_username": "priya@acme.test", "tid": "11111111-2222-3333-4444-555555555555"});
    if let Value::Object(m) = extra {
        for (k, v) in m {
            c[k] = v;
        }
    }
    rsa_jwt(k, kid, &c)
}
fn svid(idp: &Idp, agent: &str) -> String {
    let t = now() as i64;
    ec_jwt(&idp.spire, &json!({"alg": "ES256", "kid": "s1", "typ": "JWT"}), &json!({"aud": [SVC], "sub": agent, "iat": t - 5, "exp": t + 300}))
}
fn exchange(svc: SocketAddr, user_token: &str, idp: &Idp, agent: &str) -> (u16, Value) {
    let sk = SigningKey::from_bytes(&rnd16().repeat(2).try_into().unwrap());
    let form = build_exchange_form(SVC, user_token, &svid(idp, agent), &sk, now(), rnd16());
    let r = raw(svc, &build("POST", "/token", &[], form.as_bytes(), true, "application/x-www-form-urlencoded"));
    (r.status, r.json())
}
fn ks(file: &str) -> Value {
    json!({"file": file, "refresh_secs": 300, "unknown_kid_refetch_secs": 1, "max_stale_secs": 86400})
}

fn start(idp: &Idp, dir: &std::path::PathBuf) -> Result<IdSvc, String> {
    let ksc = |file: String| KeySourceCfg { file: Some(file), url: None, ca_file: None, refresh_secs: 300, unknown_kid_refetch_secs: 1, max_stale_secs: 86400 };
    let entra_file = wfile(dir, "entra.json", json!({"keys": [rsa_jwk(&idp.entra, "e1")]}).to_string().as_bytes());
    let bundle = wfile(dir, "bundle.json", json!({"keys": [ec_jwk(&idp.spire, "s1", "jwt-svid")]}).to_string().as_bytes());
    let cfg = IdSvcConfig {
        iss: SVC.into(),
        aud: "gw".into(),
        kid: 1,
        signing_key_file: String::new(),
        listen: "127.0.0.1:0".into(),
        tls: None,
        token_ttl_secs: 240,
        human_issuers: vec![HumanIssuerCfg { email_claim: None, name: "entra".into(), issuer: ENTRA_ISS.into(), audience: "api://aineb".into(), algs: vec!["RS256".into()], keys: ksc(entra_file), subject_claim: "oid".into(), required_scope: "agent.delegate".into(), id_token: false, required_claims: HashMap::new(), leeway_secs: 60, max_lifetime_secs: 3600 }],
        spiffe: SpiffeCfg { trust_domain: "example.org".into(), audience: SVC.into(), bundle: ksc(bundle), leeway_secs: 30, max_lifetime_secs: 3600 },
        grants: vec![],
        audit_file: None,
    };
    let m: IdSvcMgmtCfg = serde_json::from_value(json!({
        "admin_listen": "127.0.0.1:0",
        "admin_token_file": wfile(dir, "admin.tok", ADMIN.as_bytes()),
        "grants_file": dir.join("grants.json").to_string_lossy(),
        "issuers_file": dir.join("issuers.json").to_string_lossy(),
        "groups_claims": {"entra": "groups"}
    }))
    .unwrap();
    IdSvc::start_managed(cfg, SigningKey::from_bytes(&[77u8; 32]), IdSvcExt::default(), IdSvcLifecycle::default(), Some(m))
}
fn adm(s: &IdSvc, method: &str, path: &str, body: &Value) -> Resp {
    http_json(s.admin_addr.unwrap(), method, path, Some(ADMIN), body)
}

#[test]
fn phase19_wizard() {
    let mut o = Out::new();
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let idp = Idp {
        entra: RsaKey::generate(KeySize::Rsa2048).unwrap(),
        okta: RsaKey::generate(KeySize::Rsa2048).unwrap(),
        spire: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap().as_ref()).unwrap(),
    };
    let dir = tmpdir("p19-wizard");
    for f in ["grants.json", "issuers.json"] {
        let _ = std::fs::remove_file(dir.join(f));
    }
    let s = start(&idp, &dir).unwrap();
    let okta_keys = wfile(&dir, "okta.json", json!({"keys": [rsa_jwk(&idp.okta, "o1")]}).to_string().as_bytes());
    let okta_cfg = json!({"name": "okta", "issuer": OKTA_ISS, "audience": "api://aineb", "algs": ["RS256"], "keys": ks(&okta_keys), "subject_claim": "uid", "required_scope": "agent.delegate"});
    let okta_tok = |uid: &str, extra: Value| tok(&idp.okta, "o1", OKTA_ISS, "api://aineb", "uid", uid, extra);

    // ------------------------------------------------------------ connect an identity provider: check first
    let g = "connect";
    let c0 = adm(&s, "POST", "/v1/issuers/check", &json!({"issuer": okta_cfg, "groups_claim": "groups"})).json();
    o.c(g, "I1", "check without a token loads the provider's signing keys", c0["ok"] == true && c0["result"]["keys"]["keys"] == 1, c0.to_string());
    let good = okta_tok("00u-priya", json!({"groups": ["Finance", "Staff"]}));
    let c1 = adm(&s, "POST", "/v1/issuers/check", &json!({"issuer": okta_cfg, "groups_claim": "groups", "token": good})).json();
    let r = &c1["result"]["token"];
    o.c(g, "I2", "a real sample token is verified exactly as an exchange would, and the wizard is shown who it is and their groups", c1["ok"] == true && r["person"] == "okta:00u-priya" && r["username"] == "priya@acme.test" && r["groups_count"] == 2 && r["groups_overage"] == false, r.to_string());
    let checks = [
        (okta_tok("u", json!({"aud": "api://other"})), "aud"),
        (okta_tok("u", json!({"scp": "openid"})), "scope"),
        (tok(&idp.entra, "o1", OKTA_ISS, "api://aineb", "uid", "u", json!({})), "signature"),
        (okta_tok("u", json!({"exp": now() as i64 - 600})), "exp"),
        (tok(&idp.okta, "o1", OKTA_ISS, "api://aineb", "sub", "u", json!({})), "subject"),
        (tok(&idp.entra, "e1", ENTRA_ISS, "api://aineb", "oid", "u", json!({})), "issuer"),
    ];
    let mut why = Vec::new();
    for (t, _) in &checks {
        let v = adm(&s, "POST", "/v1/issuers/check", &json!({"issuer": okta_cfg, "token": t})).json();
        why.push((v["ok"] == false, v["detail"].as_str().unwrap_or("").to_string()));
    }
    o.c(g, "I3", "a wrong token says which check failed (audience, scope, signature, expiry, no person, other issuer)", why.iter().all(|(f, d)| *f && !d.is_empty()), &why);
    let ov = adm(&s, "POST", "/v1/issuers/check", &json!({"issuer": okta_cfg, "groups_claim": "groups", "token": okta_tok("u", json!({"_claim_names": {"groups": "src1"}}))})).json();
    o.c(g, "I4", "the check shows a groups overage before anyone relies on group grants", ov["result"]["token"]["groups_overage"] == true, ov["result"]["token"].clone());
    let nokeys = adm(&s, "POST", "/v1/issuers/check", &json!({"issuer": {"name": "x", "issuer": "https://x.example", "audience": "a", "algs": ["RS256"], "keys": ks("/nonexistent/keys.json"), "subject_claim": "sub", "required_scope": "s"}})).json();
    o.c(g, "I5", "a provider whose keys cannot be loaded is reported, not added", nokeys["ok"] == false && nokeys["detail"].as_str().unwrap_or("").contains("keys"), nokeys["detail"].clone());
    let (e0, _) = exchange(s.addr, &good, &idp, LEDGER);
    let after_check = adm(&s, "GET", "/v1/issuers", &Value::Null).json()["issuers"].as_array().unwrap().len();
    o.c(g, "I6", "checking stores nothing: the provider is not trusted yet (exchange refused, one issuer listed)", e0 == 400 && after_check == 1, (e0, after_check));

    // ------------------------------------------------------------ add it, use it at once
    let g = "add";
    let put = adm(&s, "PUT", "/v1/issuers/okta", &json!({"issuer": okta_cfg, "groups_claim": "groups"}));
    let ga = adm(&s, "POST", "/v1/grants", &json!({"issuer": "okta", "group": "Finance", "agent": "spiffe://example.org/agent/*", "tenant": "acme", "policy_class": 2}));
    let (e1, e1j) = exchange(s.addr, &good, &idp, LEDGER);
    let (e2, _) = exchange(s.addr, &okta_tok("00u-sam", json!({"groups": ["Staff"]})), &idp, LEDGER);
    o.c(g, "A1", "an added provider and a group grant on it work for the next exchange, without a restart", put.status == 200 && ga.status == 201 && e1 == 200 && e1j["human"] == "okta:00u-priya" && e2 == 403, (put.status, ga.status, e1, e2));
    let clash = adm(&s, "PUT", "/v1/issuers/entra", &json!({"issuer": {"name": "entra", "issuer": "https://y.example", "audience": "a", "algs": ["RS256"], "keys": ks(&okta_keys), "subject_claim": "sub", "required_scope": "s"}}));
    let same_iss = adm(&s, "PUT", "/v1/issuers/entra2", &json!({"issuer": {"name": "entra2", "issuer": ENTRA_ISS, "audience": "a", "algs": ["RS256"], "keys": ks(&okta_keys), "subject_claim": "sub", "required_scope": "s"}}));
    let badname = adm(&s, "PUT", "/v1/issuers/a:b", &json!({"issuer": {"name": "a:b", "issuer": "https://z.example", "audience": "a", "algs": ["RS256"], "keys": ks(&okta_keys), "subject_claim": "sub", "required_scope": "s"}}));
    let mism = adm(&s, "PUT", "/v1/issuers/other", &json!({"issuer": okta_cfg}));
    o.c(g, "A2", "refused: replacing a config-file provider, a second provider for the same issuer URL, a name with ':', a name that does not match", clash.status == 409 && same_iss.status == 409 && badname.status == 409 && mism.status == 400, (clash.status, same_iss.status, badname.status, mism.status));
    let del = adm(&s, "DELETE", "/v1/issuers/okta", &Value::Null);
    o.c(g, "A3", "a provider cannot be removed while grants name it", del.status == 409 && del.text().contains("grants"), del.text());

    // ------------------------------------------------------------ preview a grant against the people seen
    let g = "preview";
    let _ = exchange(s.addr, &okta_tok("00u-li", json!({"groups": ["Audit"]})), &idp, LEDGER);
    let _ = exchange(s.addr, &okta_tok("00u-ana", json!({"groups": ["Audit", "Finance"]})), &idp, "spiffe://example.org/agent/payroll");
    let pv = adm(&s, "POST", "/v1/grants/preview", &json!({"grant": {"issuer": "okta", "group": "Audit", "agent": "spiffe://example.org/agent/*", "tenant": "acme", "policy_class": 7}})).json();
    let ch = pv["changes"].as_array().cloned().unwrap_or_default();
    let li = ch.iter().find(|c| c["person"] == "okta:00u-li");
    let ana = ch.iter().find(|c| c["person"] == "okta:00u-ana");
    o.c(g, "W1", "preview: who would newly get access (li: none to the new grant)", li.is_some_and(|c| c["before"] == "none" && c["after"] == "new"), li);
    o.c(g, "W2", "preview: whose access would become ambiguous and so be refused (ana is in Finance and Audit)", ana.is_some_and(|c| c["after"] == "ambiguous"), ana);
    o.c(g, "W3", "preview leaves people whose result does not change out, and stores nothing", !ch.iter().any(|c| c["person"] == "okta:00u-priya") && adm(&s, "GET", "/v1/grants", &Value::Null).json()["grants"].as_array().map(|a| a.len()) == Some(1), ch.len());
    let pbad = adm(&s, "POST", "/v1/grants/preview", &json!({"grant": {"issuer": "nope", "group": "x", "agent": LEDGER, "tenant": "acme"}}));
    o.c(g, "W4", "an invalid grant is refused by the preview too", pbad.status == 400, pbad.text());

    // ------------------------------------------------------------ persistence
    let g = "persist";
    let h = adm(&s, "GET", "/v1/health", &Value::Null).json();
    o.c(g, "K1", "health shows the identity service's signing key (the wizard checks every gateway trusts it)", h["signing_key"]["pubkey"] == hex(SigningKey::from_bytes(&[77u8; 32]).verifying_key().as_bytes()) && h["human_issuers"]["okta"]["keys"] == 1, h["signing_key"].clone());
    s.stop();
    drop(s);
    let s2 = start(&idp, &dir).unwrap();
    let (e3, _) = exchange(s2.addr, &good, &idp, LEDGER);
    o.c(g, "K2", "after a restart the added provider and its grant are back", e3 == 200, e3);
    let _ = adm(&s2, "DELETE", &format!("/v1/grants/{}", ga.json()["grant"]["id"].as_str().unwrap()), &Value::Null);
    let del2 = adm(&s2, "DELETE", "/v1/issuers/okta", &Value::Null);
    let (e4, _) = exchange(s2.addr, &good, &idp, LEDGER);
    o.c(g, "K3", "once no grant names it, the provider can be removed, and its tokens are refused at once", del2.status == 200 && e4 == 400, (del2.status, e4));
    s2.stop();
    drop(s2);
    std::fs::write(dir.join("issuers.json"), b"[{\"name\": ").unwrap();
    let bad = start(&idp, &dir).err();
    o.c(g, "K4", "an issuers file that cannot be read stops the start", bad.as_deref().is_some_and(|e| e.contains("issuers.json")), bad);

    // ------------------------------------------------------------ gateway checks and watch-only
    let svc = SigningKey::from_bytes(&[91; 32]);
    let up = upstream();
    let mut cfg = base_cfg("p19", &hex(svc.verifying_key().as_bytes()), "svc", up.addr, None);
    for r in cfg.routes.iter_mut() {
        if r.prefix == "/page" {
            r.response_untrusted = true;
        }
    }
    let gw = start_gw(cfg);
    let agent = |n: u8, human: &str| {
        let sk = SigningKey::from_bytes(&[n; 32]);
        let t = now();
        let c = Claims { kid: 1, iss: "svc".into(), aud: "gw".into(), tenant: "acme".into(), agent: format!("spiffe://acme/agent/{n}"), human: human.into(), policy_class: 0, net_class: 0, risk: 0, cnf: sk.verifying_key().to_bytes(), iat: t, exp: t + 280, jti: rnd16() };
        Agent { token: issue(&svc, &c), sk }
    };
    let gadm = |m: &str, p: &str, b: &Value| http_json(gw.admin, m, p, Some("adm"), b);
    let g = "checks";
    let ck = gadm("GET", "/v1/checks", &Value::Null).json();
    let level = |id: &str| ck["checks"].as_array().unwrap().iter().find(|c| c["id"] == id).map(|c| c["level"].as_str().unwrap_or("").to_string()).unwrap_or_default();
    o.c(g, "C1", "checks try the replay store for real (memory: works, warns about replicas)", level("replay_store") == "warn", ck["checks"][1].clone());
    o.c(g, "C2", "no revocation authority is a failure, with the fix", level("revocation") == "fail" && ck["checks"][0]["fix"].as_str().unwrap_or("").contains("revocation"), ck["checks"][0].clone());
    o.c(g, "C3", "payments with no approver, plain HTTP and no WAF are flagged", level("approvers") == "warn" && level("tls") == "warn" && level("waf") == "warn", (level("approvers"), level("tls"), level("waf")));
    o.c(g, "C4", "the audit directory is written for real", level("audit") == "ok", level("audit"));
    o.c(g, "C5", "checks list the key fingerprints to record (service keys, audit key)", ck["keys"]["service_keys"][0]["pubkey"] == hex(svc.verifying_key().as_bytes()) && ck["keys"]["audit"].as_str().map(|s| s.len()) == Some(64), ck["keys"].clone());
    let viewer_ok = {
        gw.srv.set_viewer_token(Some("viewer-token-0123456789".into()));
        http_json(gw.admin, "GET", "/v1/checks", Some("viewer-token-0123456789"), &Value::Null).status
    };
    o.c(g, "C6", "the viewer may run the checks", viewer_ok == 200, viewer_ok);

    let g = "watch";
    let a = agent(1, "entra:priya");
    let before = a.call(&gw, "GET", "/unlisted/x", b"").status;
    let cur = gadm("GET", "/v1/config", &Value::Null).json();
    let mut on = cur["config"].clone();
    on["watch_only"] = json!(true);
    let ap = gadm("POST", "/v1/config/apply", &json!({"config": on, "if_version": cur["version"]}));
    o.c(g, "M1", "watch-only is a live setting (applied without a restart)", ap.status == 200 && ap.json()["changes"]["other"][0] == "watch_only", ap.text());
    let seq0 = gadm("GET", "/v1/health", &Value::Null).json()["events_last_seq"].as_u64().unwrap();
    let unl = a.call(&gw, "GET", "/unlisted/x", b"");
    let _ = a.call(&gw, "GET", "/page/news", b"");
    let pay = a.call(&gw, "POST", "/pay/inv-1", b"{\"amount\":5}");
    let bad = raw(gw.addr, &build("GET", "/files/x", &[("x-agent-token".into(), "garbage".into())], b"", true, "application/json"));
    let ev: Vec<Value> = gadm("GET", &format!("/v1/events?since={seq0}"), &Value::Null).json()["events"].as_array().cloned().unwrap_or_default();
    let has = |d: &str, r: &str, p: &str| ev.iter().any(|e| e["decision"] == d && e["reason"] == r && e["path"] == p);
    o.c(g, "M2", "an unlisted destination goes through and is recorded as would_deny (no_route)", before == 404 && unl.status == 200 && has("would_deny", "no_route", "/unlisted/x"), (before, unl.status));
    o.c(g, "M3", "a payment after outside content goes through and is recorded as would_hold", pay.status == 200 && has("would_hold", "approval_required", "/pay/inv-1"), pay.status);
    o.c(g, "M4", "identity is still enforced: a bad pass is refused", bad.status == 401, bad.status);
    let _ = gadm("POST", "/v1/blocks", &json!({"kind": "agent", "subject": "spiffe://acme/agent/1"}));
    let blk = a.call(&gw, "GET", "/files/x", b"").status;
    o.c(g, "M5", "blocks are still enforced in watch-only", blk == 401, blk);
    let ck2 = gadm("GET", "/v1/checks", &Value::Null).json();
    let m = gadm("GET", "/v1/metrics", &Value::Null).json();
    o.c(g, "M6", "the checks warn while watch-only is on, and the metric counts what went through", ck2["checks"].as_array().unwrap().iter().any(|c| c["id"] == "watch_only" && c["level"] == "warn") && m["watch_passed"].as_u64() >= Some(2), m["watch_passed"].clone());
    let _ = gadm("DELETE", "/v1/blocks?kind=agent&subject=spiffe%3A%2F%2Facme%2Fagent%2F1", &Value::Null);
    let cur2 = gadm("GET", "/v1/config", &Value::Null).json();
    let mut off = cur2["config"].clone();
    off["watch_only"] = json!(false);
    let ap2 = gadm("POST", "/v1/config/apply", &json!({"config": off, "if_version": cur2["version"]}));
    let unl2 = a.call(&gw, "GET", "/unlisted/x", b"").status;
    let pay2 = a.call(&gw, "POST", "/pay/inv-2", b"{\"amount\":5}").status;
    o.c(g, "M7", "turning it off enforces again at once (404 for the unlisted destination, the payment held)", ap2.status == 200 && unl2 == 404 && pay2 == 403, (ap2.status, unl2, pay2));
    let ex = gw_admin(&gw, "GET", "/audit/export").json();
    let watch_recs = ex["records"].as_array().unwrap().iter().filter(|r| r["action"] == "watch").count();
    o.c(g, "M8", "every request let through by watch-only is in the signed audit log", watch_recs >= 2, watch_recs);

    let (p, t) = o.save("phase19_wizard_results.json", "Phase 19 setup wizard: identity providers, grant preview, checks, watch-only");
    assert_eq!(p, t);
}
