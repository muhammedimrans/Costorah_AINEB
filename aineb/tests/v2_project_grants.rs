//! v2 M4 (docs/design/v2-projects.md, 5.1): the identity service issues a pass for a project's agent only to a member
//! of that project. aineb-projects signs the project table (projects, agent prefixes, members) with the project release
//! key and pushes it to the identity service; project admins manage their project's grants through aineb-projects.
//! Real identity service and real aineb-projects; RS256 Entra-shaped person tokens, ES256 SPIFFE JWT-SVIDs.
//! Writes results/v2_project_grants_results.json.

mod support;
use aineb_token::canary::hex;
use aineb_token::idsvc::*;
use aineb_token::projects::{sign_table, ProjectTable, TableProject};
use aineb_token::projects_svc::{Svc, SvcConfig};
use aws_lc_rs::rsa::{KeyPair as RsaKey, KeySize};
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use support::*;

const ISS: &str = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0";
const SVC: &str = "aineb-idsvc";
const ADMIN: &str = "idsvc-admin-token-0123456789";
const TOKEN: &str = "console-service-token-0123456789-abcdef";
const CA: &str = "ca@acme.com";
const PRIYA: &str = "priya@acme.com";
const SAM: &str = "sam@acme.com";
const FM: &str = "fm@acme.com";
const EVE: &str = "eve@acme.com";
const BOT: &str = "spiffe://acme/agent/finance/invoice-bot";
const REPORTER: &str = "spiffe://acme/agent/finance/reporter";
const HELPER: &str = "spiffe://acme/agent/support/helper";
const LEGACY: &str = "spiffe://acme/agent/legacy";

struct Idp {
    entra: RsaKey,
    spire: EcdsaKeyPair,
}
impl Idp {
    fn user(&self, oid: &str, extra: Value) -> String {
        let t = now() as i64;
        let mut c = json!({"iss": ISS, "aud": "api://aineb", "oid": oid, "scp": "agent.delegate", "iat": t - 5, "exp": t + 3000});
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
fn person(email: &str) -> Value {
    json!({"email": email, "email_verified": true})
}
fn exchange(svc: SocketAddr, idp: &Idp, oid: &str, extra: Value, agent: &str) -> (u16, Value) {
    let sk = SigningKey::from_bytes(&rnd16().repeat(2).try_into().unwrap());
    let form = build_exchange_form(SVC, &idp.user(oid, extra), &idp.svid(agent), &sk, now(), rnd16());
    let r = raw(svc, &build("POST", "/token", &[], form.as_bytes(), true, "application/x-www-form-urlencoded"));
    (r.status, r.json())
}
fn call(addr: SocketAddr, method: &str, path: &str, who: &str, body: Option<Value>) -> (u16, Value) {
    let mut s = TcpStream::connect(addr).unwrap();
    let b = body.map(|v| v.to_string()).unwrap_or_default();
    let req = format!("{method} {path} HTTP/1.1\r\nhost: projects\r\nauthorization: Bearer {TOKEN}\r\nx-aineb-actor: {who}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{b}", b.len());
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let status: u16 = out.split(' ').nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(out.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("")).unwrap_or(Value::Null))
}
fn pct(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}
fn why(v: &Value) -> String {
    v["error_description"].as_str().unwrap_or("").to_string()
}

#[test]
fn v2_project_grants() {
    let mut o = Out::new();
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let idp = Idp {
        entra: RsaKey::generate(KeySize::Rsa2048).unwrap(),
        spire: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap().as_ref()).unwrap(),
    };
    let dir = tmpdir("v2-grants");
    for f in ["grants.json", "table.json"] {
        let _ = std::fs::remove_file(dir.join(f));
    }
    let _ = std::fs::remove_dir_all(dir.join("state"));
    let rel = SigningKey::from_bytes(&[91; 32]);
    let (pub_port, adm_port) = (free_port(), free_port());

    let ks = |file: String| KeySourceCfg { file: Some(file), url: None, ca_file: None, refresh_secs: 300, unknown_kid_refetch_secs: 1, max_stale_secs: 86400 };
    let entra_file = wfile(&dir, "entra.json", json!({"keys": [rsa_jwk(&idp.entra, "e1")]}).to_string().as_bytes());
    let bundle = wfile(&dir, "bundle.json", json!({"keys": [ec_jwk(&idp.spire, "s1", "jwt-svid")]}).to_string().as_bytes());
    let cfg = || IdSvcConfig {
        iss: SVC.into(),
        aud: "gw".into(),
        kid: 1,
        signing_key_file: String::new(),
        listen: format!("127.0.0.1:{pub_port}"),
        tls: None,
        token_ttl_secs: 240,
        human_issuers: vec![HumanIssuerCfg { email_claim: None, name: "entra".into(), issuer: ISS.into(), audience: "api://aineb".into(), algs: vec!["RS256".into()], keys: ks(entra_file.clone()), subject_claim: "oid".into(), required_scope: "agent.delegate".into(), id_token: false, required_claims: HashMap::new(), leeway_secs: 60, max_lifetime_secs: 3600 }],
        spiffe: SpiffeCfg { trust_domain: "acme".into(), audience: SVC.into(), bundle: ks(bundle.clone()), leeway_secs: 30, max_lifetime_secs: 3600 },
        // an older, company-wide grant for an agent that belongs to no project
        grants: vec![GrantCfg { issuer: "entra".into(), subject: "priya-oid".into(), agent: LEGACY.into(), tenant: "acme".into(), policy_class: 1, net_class: 1, risk: 0 }],
        audit_file: None,
    };
    let mgmt = || -> aineb_token::idmgmt::IdSvcMgmtCfg {
        serde_json::from_value(json!({"admin_listen": format!("127.0.0.1:{adm_port}"), "admin_token_file": wfile(&dir, "admin.tok", ADMIN.as_bytes()), "grants_file": dir.join("grants.json").to_string_lossy(), "groups_claims": {"entra": "groups"}})).unwrap()
    };
    let pcfg = |require: bool| -> IdSvcProjectsCfg {
        serde_json::from_value(json!({"release_pubkey": hex(rel.verifying_key().as_bytes()), "table_file": dir.join("table.json").to_string_lossy(), "tenant": "acme", "require": require})).unwrap()
    };
    let start_id = || IdSvc::start_projects(cfg(), SigningKey::from_bytes(&[77u8; 32]), IdSvcExt::default(), IdSvcLifecycle::default(), Some(mgmt()), Some(pcfg(true))).unwrap();
    let ids = start_id();
    let adm = |method: &str, path: &str, body: &Value| http_json(ids.admin_addr.unwrap(), method, path, Some(ADMIN), body);

    // aineb-projects, connected to the identity service only (no gateways in this test)
    std::fs::write(dir.join("console.token"), TOKEN).unwrap();
    std::fs::write(dir.join("release.key"), hex(&rel.to_bytes())).unwrap();
    let svc_cfg: SvcConfig = serde_json::from_value(json!({
        "listen": "127.0.0.1:0", "state_dir": dir.join("state").to_string_lossy(), "console_token_file": dir.join("console.token").to_string_lossy(),
        "company_admins": [CA], "release_key_file": dir.join("release.key").to_string_lossy(), "push_interval_secs": 1,
        "idsvc": {"url": format!("http://127.0.0.1:{adm_port}"), "token_file": dir.join("admin.tok").to_string_lossy()}
    }))
    .unwrap();
    let a = Svc::new(svc_cfg).unwrap().start().unwrap().addr;
    let table = || adm("GET", "/v1/projects/table", &Value::Null).json();

    // ------------------------------------------------------------ before any project
    let g = "table";
    let got = wait_until(5000, || table()["seq"].as_u64().is_some());
    let (r0, r0j) = exchange(ids.addr, &idp, "priya-oid", person(PRIYA), BOT);
    let (l0, l0j) = exchange(ids.addr, &idp, "priya-oid", person(PRIYA), LEGACY);
    o.c(g, "T1", "aineb-projects pushes the signed table at start; an agent in no project is refused, even with an older grant", got && r0 == 403 && l0 == 403 && why(&l0j).contains("no project"), (got, r0, why(&r0j), l0, why(&l0j)));

    for (id, owner, prefix) in [("finance", PRIYA, "spiffe://acme/agent/finance/"), ("support", SAM, "spiffe://acme/agent/support/")] {
        call(a, "POST", "/v1/projects", owner, Some(json!({"id": id, "name": id, "purpose": "", "agent_prefix": prefix, "owner": owner, "admins": [owner]})));
        call(a, "POST", &format!("/v1/projects/{id}/approve"), CA, None);
    }
    call(a, "POST", "/v1/projects/finance/members", PRIYA, Some(json!({"person": FM, "roles": ["member"]})));
    call(a, "POST", "/v1/projects/finance/members", PRIYA, Some(json!({"group": format!("{ISS}:fin-team"), "roles": ["member"]})));
    let got = wait_until(5000, || table()["projects"].as_array().is_some_and(|p| p.len() == 2 && p.iter().any(|x| x["id"] == "finance" && x["members"] == 3)));
    o.c(g, "T2", "projects and their people reach the identity service within seconds", got, table());

    // ------------------------------------------------------------ grants through the project
    let g = "grants";
    let add = call(a, "POST", "/v1/projects/finance/grants", PRIYA, Some(json!({"person": PRIYA, "agent": "spiffe://acme/agent/finance/*", "policy_class": 2, "note": "priya runs finance agents"})));
    let gid = add.1["grant"]["id"].as_str().unwrap_or("").to_string();
    let (p1, p1j) = exchange(ids.addr, &idp, "priya-oid", person(PRIYA), BOT);
    o.c(g, "G1", "a project admin grants a member the project's agents; the member gets a pass", add.0 == 201 && add.1["grant"]["project"] == "finance" && p1 == 200 && p1j["human"] == "entra:priya-oid", (add.0, &add.1, p1, why(&p1j)));
    let out = call(a, "POST", "/v1/projects/finance/grants", PRIYA, Some(json!({"person": PRIYA, "agent": HELPER})));
    let wide = call(a, "POST", "/v1/projects/finance/grants", PRIYA, Some(json!({"person": PRIYA, "agent": "spiffe://acme/agent/*"})));
    let eve = call(a, "POST", "/v1/projects/finance/grants", PRIYA, Some(json!({"person": EVE, "agent": BOT})));
    let member = call(a, "POST", "/v1/projects/finance/grants", FM, Some(json!({"person": FM, "agent": BOT})));
    let other = call(a, "POST", "/v1/projects/finance/grants", SAM, Some(json!({"person": SAM, "agent": BOT})));
    o.c(g, "G2", "refused: another project's agent, a pattern wider than the project, a non-member, a member (not an admin), another project's owner (404)", out.0 == 400 && wide.0 == 400 && eve.0 == 400 && member.0 == 403 && other.0 == 404, (out.0, wide.0, eve.0, member.0, other.0));

    // ------------------------------------------------------------ passes only inside a person's projects
    let g = "isolation";
    // a company-wide grant (no project) straight in the identity service: still no pass outside priya's projects
    let cw = adm("POST", "/v1/grants", &json!({"issuer": "*", "email": PRIYA, "agent": "spiffe://acme/agent/support/*", "tenant": "acme"}));
    let (x1, x1j) = exchange(ids.addr, &idp, "priya-oid", person(PRIYA), HELPER);
    o.c(g, "I1", "priya holds a grant for support's agents but is not in support: refused", cw.status == 201 && x1 == 403 && why(&x1j).contains("not a member"), (cw.status, x1, why(&x1j)));
    let direct_eve = adm("POST", "/v1/grants", &json!({"issuer": "*", "email": EVE, "agent": BOT, "project": "finance"}));
    let direct_out = adm("POST", "/v1/grants", &json!({"issuer": "*", "email": PRIYA, "agent": HELPER, "project": "finance"}));
    let direct_sub = adm("POST", "/v1/grants", &json!({"issuer": "entra", "subject": "eve-oid", "agent": BOT, "project": "finance"}));
    let d = |r: &Resp| r.json()["detail"].as_str().unwrap_or("").to_string();
    o.c(g, "I2", "even with the identity service's admin token, a project grant must name a member and stay inside the prefix", direct_eve.status == 400 && d(&direct_eve).contains("not a member") && direct_out.status == 400 && d(&direct_out).contains("outside") && direct_sub.status == 400 && d(&direct_sub).contains("e-mail address or a group"), (d(&direct_eve), d(&direct_out), d(&direct_sub)));
    let company_eve = adm("POST", "/v1/grants", &json!({"issuer": "*", "email": EVE, "agent": BOT, "tenant": "acme"}));
    let (e1, e1j) = exchange(ids.addr, &idp, "eve-oid", person(EVE), BOT);
    o.c(g, "I3", "a company-wide grant for an outsider adds no one to a project: eve is refused", company_eve.status == 201 && e1 == 403 && why(&e1j).contains("not a member"), (e1, why(&e1j)));
    let (u1, u1j) = exchange(ids.addr, &idp, "priya-oid", json!({"email": PRIYA, "email_verified": false}), BOT);
    let (u2, _) = exchange(ids.addr, &idp, "priya-oid", json!({"email": PRIYA}), BOT);
    o.c(g, "I4", "an e-mail address the token does not mark verified does not count", u1 == 403 && u2 == 403, (u1, why(&u1j), u2));

    // forged and stale tables
    let other_key = SigningKey::from_bytes(&[92; 32]);
    let forged = ProjectTable { v: 1, seq: 1_000_000, issued_at: now(), projects: vec![TableProject { id: "support".into(), agent_prefix: "spiffe://acme/agent/support/".into(), active: true, members: vec![format!("person:{EVE}")] }] };
    let f1 = adm("PUT", "/v1/projects/table", &serde_json::to_value(sign_table(&other_key, &forged)).unwrap());
    let old = ProjectTable { seq: 1, ..forged.clone() };
    let f2 = adm("PUT", "/v1/projects/table", &serde_json::to_value(sign_table(&rel, &old)).unwrap());
    o.c(g, "I5", "a table signed with another key is refused; an older table is refused", f1.status == 400 && f2.status == 409, (f1.status, f2.status));

    // ------------------------------------------------------------ groups
    let g = "groups";
    let gg = call(a, "POST", "/v1/projects/finance/grants", PRIYA, Some(json!({"group": format!("{ISS}:fin-team"), "agent": REPORTER})));
    let (d1, d1j) = exchange(ids.addr, &idp, "dana-oid", json!({"groups": ["fin-team"]}), REPORTER);
    let (d2, _) = exchange(ids.addr, &idp, "dana-oid", json!({"groups": ["fin-team"]}), BOT);
    let (d3, d3j) = exchange(ids.addr, &idp, "dana-oid", json!({"groups": ["fin-team"], "hasgroups": true}), REPORTER);
    o.c(g, "R1", "a group of the project gets a group grant; only for the agent granted; groups overage fails closed", gg.0 == 201 && d1 == 200 && d2 == 403 && d3 == 403, (gg.0, &gg.1, d1, why(&d1j), d2, d3, why(&d3j)));
    let rm = call(a, "DELETE", &format!("/v1/projects/finance/members?principal={}", pct(&format!("group:{ISS}:fin-team"))), PRIYA, None);
    let gone = wait_until(5000, || exchange(ids.addr, &idp, "dana-oid", json!({"groups": ["fin-team"]}), REPORTER).0 == 403);
    o.c(g, "R2", "removing the group from the project stops its passes within seconds (the grant itself stays, inert)", rm.0 == 200 && gone, (rm.0, gone));

    // ------------------------------------------------------------ the project's view of its grants
    let g = "manage";
    let list = call(a, "GET", "/v1/projects/finance/grants", FM, None);
    let ids_ok = list.1["grants"].as_array().is_some_and(|x| x.len() == 2 && x.iter().all(|y| y["project"] == "finance"));
    let slist = call(a, "GET", "/v1/projects/support/grants", PRIYA, None);
    o.c(g, "M1", "a member sees the project's grants only (not company-wide ones); other projects: 404", list.0 == 200 && ids_ok && slist.0 == 404, (list.0, list.1["grants"].as_array().map(|x| x.len()), slist.0));
    let restart_seq = table()["seq"].clone();
    ids.stop();
    drop(ids);
    let free = || std::net::TcpListener::bind(("127.0.0.1", adm_port)).is_ok() && std::net::TcpListener::bind(("127.0.0.1", pub_port)).is_ok();
    let ids2 = wait_until(5000, free).then(start_id);
    let ids2 = ids2.expect("restart");
    let (p2, _) = exchange(ids2.addr, &idp, "priya-oid", person(PRIYA), BOT);
    let t2 = http_json(ids2.admin_addr.unwrap(), "GET", "/v1/projects/table", Some(ADMIN), &Value::Null).json();
    o.c(g, "M2", "a restarted identity service keeps the table (verified again at start) and the grants", p2 == 200 && t2["seq"] == restart_seq, (p2, &t2["seq"], restart_seq));
    let del_other = call(a, "DELETE", &format!("/v1/projects/support/grants/{gid}"), SAM, None);
    let del = call(a, "DELETE", &format!("/v1/projects/finance/grants/{gid}"), PRIYA, None);
    let (p3, p3j) = exchange(ids2.addr, &idp, "priya-oid", person(PRIYA), BOT);
    o.c(g, "M3", "removing the grant ends priya's passes; another project cannot remove it", del_other.0 == 404 && del.0 == 200 && p3 == 403, (del_other.0, del.0, p3, why(&p3j)));
    call(a, "POST", "/v1/projects/finance/grants", PRIYA, Some(json!({"person": PRIYA, "agent": BOT})));
    let back = exchange(ids2.addr, &idp, "priya-oid", person(PRIYA), BOT).0;
    call(a, "POST", "/v1/projects/finance/archive", CA, None);
    let arch = wait_until(5000, || {
        let (c, j) = exchange(ids2.addr, &idp, "priya-oid", person(PRIYA), BOT);
        c == 403 && why(&j).contains("archived")
    });
    o.c(g, "M4", "archiving a project stops every pass for its agents", back == 200 && arch, (back, arch));
    let log = std::fs::read_to_string(dir.join("state/projects.log")).unwrap_or_default();
    o.c(g, "M5", "the projects log records who added and removed grants", log.contains("grant_added") && log.contains("grant_removed"), (log.contains("grant_added"), log.contains("grant_removed")));

    // ------------------------------------------------------------ start-up
    let g = "startup";
    std::fs::write(dir.join("table.json"), serde_json::to_vec(&sign_table(&other_key, &forged)).unwrap()).unwrap();
    ids2.stop();
    drop(ids2);
    wait_until(5000, free);
    let refused = IdSvc::start_projects(cfg(), SigningKey::from_bytes(&[77u8; 32]), IdSvcExt::default(), IdSvcLifecycle::default(), Some(mgmt()), Some(pcfg(true))).err().unwrap_or_default();
    let no_admin = IdSvc::start_projects(cfg(), SigningKey::from_bytes(&[77u8; 32]), IdSvcExt::default(), IdSvcLifecycle::default(), None, Some(pcfg(true))).err().unwrap_or_default();
    o.c(g, "S1", "a table file that does not verify stops the start; projects need the admin API", refused.contains("refusing to start") && no_admin.contains("admin_listen"), (refused, no_admin));
    std::fs::remove_file(dir.join("table.json")).unwrap();
    // no table yet: with projects required, fail closed; with require off (an upgrade in progress), as before
    let ids3 = IdSvc::start_projects(cfg(), SigningKey::from_bytes(&[77u8; 32]), IdSvcExt::default(), IdSvcLifecycle::default(), Some(mgmt()), Some(pcfg(true))).unwrap();
    let (n1, n1j) = exchange(ids3.addr, &idp, "priya-oid", person(PRIYA), LEGACY);
    ids3.stop();
    drop(ids3);
    wait_until(5000, free);
    let _ = std::fs::remove_file(dir.join("table.json"));
    let ids4 = IdSvc::start_projects(cfg(), SigningKey::from_bytes(&[77u8; 32]), IdSvcExt::default(), IdSvcLifecycle::default(), Some(mgmt()), Some(pcfg(false))).unwrap();
    let (n2, n2j) = exchange(ids4.addr, &idp, "priya-oid", person(PRIYA), LEGACY);
    let table_now = wait_until(5000, || http_json(ids4.admin_addr.unwrap(), "GET", "/v1/projects/table", Some(ADMIN), &Value::Null).json()["seq"].as_u64().is_some());
    let (n3, _) = exchange(ids4.addr, &idp, "priya-oid", person(PRIYA), LEGACY);
    o.c(g, "S2", "no table yet: projects required fails closed (503); require off works as before; an agent in no project then uses its older grant", n1 == 503 && n2 == 200 && table_now && n3 == 200, (n1, why(&n1j), n2, why(&n2j), table_now, n3));

    let (p, t) = o.save("v2_project_grants_results.json", "v2 M4: passes only inside a person's projects (signed project table in the identity service)");
    assert_eq!(p, t, "all checks pass");
}
