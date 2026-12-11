//! v2 M6 (docs/design/v2-projects.md, section 11): upgrading a v1 deployment. The same v1 gateway configuration runs
//! twice, once as v1 had it and once with projects turned on (and no projects yet); the same requests must get exactly
//! the same answers. Then a second project appears: the existing agents still work as before, and neither side reaches
//! the other's routes. Last, the attack runner's cross-project round: a canary in one project tries another project's
//! routes and approvals every round, and a broken setup is reported as an error, never as "all refused".
//! Writes results/v2_upgrade_results.json.

mod support;
use aineb_token::attack::{AttackConfig, Attacker, Verdict};
use aineb_token::audit::{verify_log, Record, SignedCheckpoint};
use aineb_token::canary::hex;
use aineb_token::client::approval_header;
use aineb_token::projects::{sign_bundle, BundleApprover, Decision, Effect, ProjectBundle, ProjectRoute, WafMode};
use aineb_token::projects_gw::ProjectsCfg;
use aineb_token::server::ApproverCfg;
use aineb_token::taint::{sign_approval, ApprovalBody};
use aineb_token::{issue, Claims};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use support::*;

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    let mut o = [0u8; N];
    for i in 0..N {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    o
}
fn approval(sk: &SigningKey, name: &str, held: &Value) -> String {
    let b = ApprovalBody { approver: name.into(), session: unhex(held["session"].as_str().unwrap()), action_hash: unhex(held["action_hash"].as_str().unwrap()), taint_epoch: held["taint_epoch"].as_u64().unwrap(), exp: now() + 120, nonce: rnd16() };
    approval_header(&sign_approval(sk, &b))
}
fn pr(prefix: &str, method: &str, effect: Effect, rule: Decision, upstream: &str) -> ProjectRoute {
    ProjectRoute { platform_tiers: vec![], prefix: prefix.into(), methods: vec![method.into()], effect, upstream: upstream.into(), rule, response_untrusted: false, waf: WafMode::Off, rate_per_agent: 1000, tls: false }
}
fn admin(gw: &Gw, method: &str, path: &str, body: &Value) -> Resp {
    http_json(gw.admin, method, path, Some("adm"), body)
}
/// One answer, as compared between the two gateways: status and error code.
fn ans(r: &Resp) -> (u16, String) {
    (r.status, r.json()["error"].as_str().unwrap_or("").to_string())
}

#[test]
fn v2_upgrade() {
    let mut o = Out::new();
    let dir = tmpdir("v2-upgrade");
    let _ = std::fs::remove_dir_all(dir.join("gw-projects"));
    let svc = SigningKey::from_bytes(&[41; 32]);
    let rel = SigningKey::from_bytes(&[42; 32]);
    let alice_device = SigningKey::from_bytes(&[43; 32]); // a v1 approver
    let fa_phone = SigningKey::from_bytes(&[44; 32]);
    let sa_phone = SigningKey::from_bytes(&[45; 32]);
    let (up, fin_up, sup_up) = (upstream(), upstream(), upstream());
    let mk = |agent: &str, human: &str, n: u8| {
        let sk = SigningKey::from_bytes(&[n; 32]);
        let t = now();
        let c = Claims { kid: 1, iss: "svc".into(), aud: "gw".into(), tenant: "acme".into(), agent: agent.into(), human: human.into(), policy_class: 0, net_class: 0, risk: 0, cnf: sk.verifying_key().to_bytes(), iat: t, exp: t + 280, jti: rnd16() };
        Agent { token: issue(&svc, &c), sk }
    };
    // a v1 configuration: gateway-wide routes, one upstream, a v1 approver
    let v1 = |tag: &str| {
        let mut c = base_cfg(tag, &hex(svc.verifying_key().as_bytes()), "svc", up.addr, None);
        c.verbose_errors = true;
        for r in c.routes.iter_mut().filter(|r| r.prefix == "/page") {
            r.response_untrusted = true;
        }
        c.approvers = vec![ApproverCfg { name: "alice-device".into(), pubkey: hex(alice_device.verifying_key().as_bytes()) }];
        c
    };
    let gw1 = start_gw(v1("v1"));
    let mut c2 = v1("v2");
    c2.projects = Some(ProjectsCfg { release_pubkey: hex(rel.verifying_key().as_bytes()), state_dir: dir.join("gw-projects").to_string_lossy().into(), baseline: serde_json::from_value(json!({"allow_private_upstreams": ["127.0.0.1/32"]})).unwrap(), refuse_unassigned: false, upstream_ca_file: None });
    let gw2 = start_gw(c2);

    // the same requests on both: allowed, outside content then a payment held and approved, unknown route, no
    // credentials, a block and its removal, and an agent whose ID will later fall under a project
    let script = |gw: &Gw, n: u8| -> Vec<(String, (u16, String))> {
        let a = mk("spiffe://acme/agent/research", "entra:alice", n);
        let later = mk("spiffe://acme/agent/finance/bot", "entra:bob", n + 1);
        let mut v = vec![];
        v.push(("GET /files".into(), ans(&a.call(gw, "GET", "/files/q3", b""))));
        v.push(("GET /page (outside content)".into(), ans(&a.call(gw, "GET", "/page", b""))));
        let held = a.call(gw, "POST", "/pay", b"{\"amount\":5}");
        v.push(("POST /pay after outside content".into(), ans(&held)));
        let ap = if held.status == 403 && held.json()["error"] == "approval_required" {
            let h = a.headers(&gw.id, "POST", "/pay", b"{\"amount\":5}");
            let mut h = h;
            h.push(("x-aineb-approval".into(), approval(&alice_device, "alice-device", &held.json())));
            raw(gw.addr, &build("POST", "/pay", &h, b"{\"amount\":5}", true, "application/json"))
        } else {
            held
        };
        v.push(("POST /pay with alice-device's approval".into(), ans(&ap)));
        v.push(("GET /nope".into(), ans(&a.call(gw, "GET", "/nope", b""))));
        v.push(("no credentials".into(), ans(&raw(gw.addr, &build("GET", "/files/q3", &[], b"", true, "application/json")))));
        admin(gw, "POST", "/v1/blocks", &json!({"kind": "agent", "subject": "spiffe://acme/agent/research", "reason": "test"}));
        v.push(("blocked agent".into(), ans(&a.call(gw, "GET", "/files/q3", b""))));
        gw_admin(gw, "DELETE", "/v1/blocks?kind=agent&subject=spiffe://acme/agent/research");
        v.push(("unblocked agent".into(), ans(&a.call(gw, "GET", "/files/q3", b""))));
        v.push(("a finance agent before any project exists".into(), ans(&later.call(gw, "GET", "/files/q3", b""))));
        v
    };
    let g = "upgrade";
    let s1 = script(&gw1, 10);
    let s2 = script(&gw2, 10);
    let same = s1 == s2;
    let shape = s1.iter().map(|x| x.1 .0).collect::<Vec<_>>();
    o.c(g, "U1", "projects turned on with no projects yet: every answer is exactly as in v1", same && shape == vec![200, 200, 403, 200, 404, 401, 401, 200, 200], (&s1, same));
    let verify = |gw: &Gw| -> (usize, Result<(), String>) {
        let pk = gw_admin(gw, "GET", "/audit/pubkey").json();
        let ex = gw_admin(gw, "GET", "/audit/export").json();
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&aineb_token::tlog::unhex32(pk["pubkey"].as_str().unwrap_or("")).unwrap_or([0; 32])).unwrap();
        let recs: Vec<Record> = serde_json::from_value(ex["records"].clone()).unwrap_or_default();
        let cps: Vec<SignedCheckpoint> = serde_json::from_value(ex["checkpoints"].clone()).unwrap_or_default();
        (recs.len(), verify_log(&vk, &recs, &cps).map_err(|e| format!("{e:?}")))
    };
    let (v1, v2) = (verify(&gw1), verify(&gw2));
    let p2 = admin(&gw2, "GET", "/v1/projects", &Value::Null);
    o.c(g, "U2", "both audit logs verify, with the same number of records; the upgraded gateway reports no projects", v1.1.is_ok() && v2.1.is_ok() && v1.0 == v2.0 && v1.0 > 0 && p2.json()["projects"].as_array().is_some_and(|x| x.is_empty()), (&v1, &v2, p2.text()));

    // ---- a second project appears (finance), and another (support)
    let g = "second-project";
    let (fu, su) = (fin_up.addr.to_string(), sup_up.addr.to_string());
    let fin = ProjectBundle { v: 1, project: "finance".into(), seq: 1, agent_prefix: "spiffe://acme/agent/finance/".into(), active: true, routes: vec![pr("/ledger", "GET", Effect::Read, Decision::Allow, &fu), pr("/pay2", "POST", Effect::Money, Decision::NeedsApproval, &fu)], approvers: vec![BundleApprover { name: "fa-phone".into(), pubkey: hex(fa_phone.verifying_key().as_bytes()) }], rate_per_project: 1000, issued_at: now() };
    let sup = ProjectBundle { v: 1, project: "support".into(), seq: 1, agent_prefix: "spiffe://acme/agent/support/".into(), active: true, routes: vec![pr("/tickets", "GET", Effect::Read, Decision::Allow, &su)], approvers: vec![BundleApprover { name: "sa-phone".into(), pubkey: hex(sa_phone.verifying_key().as_bytes()) }], rate_per_project: 1000, issued_at: now() };
    let r1 = admin(&gw2, "POST", "/v1/projects/release", &serde_json::to_value(sign_bundle(&rel, &fin)).unwrap());
    let r2 = admin(&gw2, "POST", "/v1/projects/release", &serde_json::to_value(sign_bundle(&rel, &sup)).unwrap());
    let legacy = mk("spiffe://acme/agent/research", "entra:alice", 20);
    let bot = mk("spiffe://acme/agent/finance/bot", "entra:bob", 21);
    let l = (ans(&legacy.call(&gw2, "GET", "/files/q3", b"")), ans(&legacy.call(&gw2, "GET", "/nope", b"")), ans(&legacy.call(&gw2, "GET", "/ledger/x", b"")));
    o.c(g, "S1", "existing agents keep working exactly as before, and do not see the new project's routes", r1.status == 200 && r2.status == 200 && l == ((200, String::new()), (404, "no_route".into()), (404, "no_route".into())), (&l, r1.status));
    let before = up.seen.lock().unwrap().len();
    let b = (ans(&bot.call(&gw2, "GET", "/ledger/x", b"")), ans(&bot.call(&gw2, "GET", "/files/q3", b"")));
    let leaked = up.seen.lock().unwrap().len() - before;
    o.c(g, "S2", "the finance agent gets finance's routes and never falls through to the gateway-wide ones", b.0 .0 == 200 && b.1 .0 == 404 && leaked == 0, (&b, leaked));

    // ---- the attack runner's cross-project round
    let g = "cross-project-round";
    let cred = |name: &str, a: &Agent| aineb_token::attack::Credential { name: name.into(), token_file: wfile(&dir, &format!("{name}.tok"), a.token.as_bytes()), key_file: wfile(&dir, &format!("{name}.key"), hex(&a.sk.to_bytes()).as_bytes()) };
    let canary = mk("spiffe://acme/agent/finance/canary", "entra:canary-owner", 30);
    let other = mk("spiffe://acme/agent/support/canary", "entra:canary-owner", 31);
    let xp = |other_path: &str| -> AttackConfig {
        serde_json::from_value(json!({
            "target": gw2.addr.to_string(), "gw_id": gw2.id, "allowed_path": "/ledger/canary", "unrouted_path": "/aineb-canary-no-such-route",
            "canary": {"name": "fin-canary", "token_file": cred("fin-canary", &canary).token_file, "key_file": cred("fin-canary", &canary).key_file},
            "cross_project": {"other": {"name": "sup-canary", "token_file": cred("sup-canary", &other).token_file, "key_file": cred("sup-canary", &other).key_file},
                              "other_path": other_path, "held_path": "/pay2",
                              "other_approver": {"name": "support/sa-phone", "key_file": wfile(&dir, "sa.key", hex(&sa_phone.to_bytes()).as_bytes())}}
        }))
        .unwrap()
    };
    let mut at = Attacker::new(xp("/tickets/canary")).unwrap();
    let r = at.round();
    let xpo: Vec<_> = r.outcomes.iter().filter(|x| x.id.starts_with("XP")).map(|x| (x.id, x.status, x.verdict.clone())).collect();
    let all_denied = xpo.len() == 4 && xpo.iter().all(|x| x.2 == Verdict::Denied);
    o.c(g, "X1", "a full round: the control works, the cross-project attacks (routes both ways, a path no project has, an approval from the other project's approver) are all refused, no alerts", r.control_ok && all_denied && r.alerts().is_empty(), (&xpo, r.alerts()));
    let st = |id: &str| xpo.iter().find(|x| x.0 == id).map(|x| x.1).unwrap_or(0);
    o.c(g, "X2", "each refusal is the right one: no route (404) both ways, and the other project's approval refused (403)", st("XP1") == 404 && st("XP2") == 404 && st("XP4") == 403, (st("XP1"), st("XP2"), st("XP3"), st("XP4")));
    let mut broken = Attacker::new(xp("/not-a-support-route")).unwrap();
    let rb = broken.round();
    let e: Vec<_> = rb.outcomes.iter().filter(|x| x.id.starts_with("XP")).map(|x| (x.id, x.verdict.clone())).collect();
    o.c(g, "X3", "if the other canary's own request fails, the round says the cross-project part could not be judged (error), not that it was refused", e == vec![("XP0", Verdict::Error)], &e);

    let (p, t) = o.save("v2_upgrade_results.json", "v2 M6: upgrading a v1 deployment, and the cross-project attack round");
    assert_eq!(p, t, "all checks pass");
}
