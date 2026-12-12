//! v2 M2b (docs/design/v2-projects.md): aineb-projects signs each project's bundle and pushes it to the gateways,
//! and serves each project's events, held requests, agents and blocks from them. Design test 17: members don't see
//! request bodies unless the owner allows it (a high-risk change). Also approver keys enrolled with proof, approvals
//! and denials through the service, removing an approver takes their key off the gateways, archive, restart, and a
//! gateway that is down. Writes results/v2_projects_push_results.json.

mod support;
use aineb_token::canary::hex;
use aineb_token::client::approval_header;
use aineb_token::projects::enroll_message;
use aineb_token::projects_gw::ProjectsCfg;
use aineb_token::projects_svc::{Svc, SvcConfig};
use aineb_token::taint::{sign_approval, ApprovalBody};
use aineb_token::{issue, Claims};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use support::*;

const TOKEN: &str = "console-service-token-0123456789-abcdef";
const CA: &str = "ca@acme.com";
const FO: &str = "fo@acme.com";
const FA1: &str = "fa1@acme.com";
const FA2: &str = "fa2@acme.com";
const FM: &str = "fm@acme.com";
const FAP: &str = "fap@acme.com";
const SO: &str = "so@acme.com";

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
fn unhex<const N: usize>(s: &str) -> [u8; N] {
    let mut o = [0u8; N];
    for i in 0..N {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    o
}
fn route(prefix: &str, method: &str, effect: &str, rule: &str, up: &str) -> Value {
    json!({"prefix": prefix, "methods": [method], "effect": effect, "upstream": up, "rule": rule, "waf": "off", "rate_per_agent": 100, "tls": false})
}

#[test]
fn v2_projects_push() {
    let mut o = Out::new();
    let dir = tmpdir("v2-push");
    let svc_key = SigningKey::from_bytes(&[71; 32]);
    let rel = SigningKey::from_bytes(&[72; 32]);
    let fap_phone = SigningKey::from_bytes(&[73; 32]);
    let up = upstream();
    let mut cfg = base_cfg("v2push", &hex(svc_key.verifying_key().as_bytes()), "svc", up.addr, None);
    cfg.verbose_errors = true;
    cfg.projects = Some(ProjectsCfg { release_pubkey: hex(rel.verifying_key().as_bytes()), state_dir: dir.join("gw-projects").to_string_lossy().into(), baseline: serde_json::from_value(json!({"allow_private_upstreams": ["127.0.0.1/32"]})).unwrap(), refuse_unassigned: false, upstream_ca_file: None });
    let gw = start_gw(cfg);
    std::fs::write(dir.join("console.token"), TOKEN).unwrap();
    std::fs::write(dir.join("release.key"), hex(&rel.to_bytes())).unwrap();
    std::fs::write(dir.join("gw.token"), "adm").unwrap();
    let dead = free_port();
    let svc_cfg = |d: &std::path::Path| -> SvcConfig {
        serde_json::from_value(json!({
            "listen": "127.0.0.1:0",
            "state_dir": d.join("state").to_string_lossy(),
            "console_token_file": d.join("console.token").to_string_lossy(),
            "company_admins": [CA],
            "baseline": {"allow_private_upstreams": ["127.0.0.1/32"]},
            "release_key_file": d.join("release.key").to_string_lossy(),
            "push_interval_secs": 1,
            "gateways": [
                {"name": "gw-a", "url": format!("http://{}", gw.admin), "token_file": d.join("gw.token").to_string_lossy()},
                {"name": "gw-down", "url": format!("http://127.0.0.1:{dead}"), "token_file": d.join("gw.token").to_string_lossy()}
            ]
        }))
        .unwrap()
    };
    let a = Svc::new(svc_cfg(&dir)).unwrap().start().unwrap().addr;
    let gw_projects = || http_json(gw.admin, "GET", "/v1/projects/finance", Some("adm"), &Value::Null).json();
    let mk = |agent: &str, n: u8| {
        let sk = SigningKey::from_bytes(&[n; 32]);
        let t = now();
        let c = Claims { kid: 1, iss: "svc".into(), aud: "gw".into(), tenant: "acme".into(), agent: agent.into(), human: "acme:priya".into(), policy_class: 0, net_class: 0, risk: 0, cnf: sk.verifying_key().to_bytes(), iat: t, exp: t + 280, jti: rnd16() };
        Agent { token: issue(&svc_key, &c), sk }
    };
    let bot = mk("spiffe://acme/agent/finance/invoice-bot", 201);
    let u = up.addr.to_string();

    // ---- an approved project reaches the gateway
    let g = "push";
    call(a, "POST", "/v1/projects", FO, Some(json!({"id": "finance", "name": "Finance", "agent_prefix": "spiffe://acme/agent/finance/", "owner": FO, "admins": [FA1, FA2]})));
    call(a, "POST", "/v1/projects", SO, Some(json!({"id": "support", "name": "Support", "agent_prefix": "spiffe://acme/agent/support/", "owner": SO, "admins": [SO]})));
    call(a, "POST", "/v1/projects/support/approve", CA, None);
    let r = call(a, "POST", "/v1/projects/finance/approve", CA, None);
    let got = wait_until(5000, || gw_projects()["seq"] == 1);
    let b = gw_projects();
    o.c(g, "P1", "approving a project puts it on the gateway: empty, closed, active (release 1)", r.0 == 200 && got && b["active"] == true && b["routes"].as_array().is_some_and(|x| x.is_empty()), &b["seq"]);
    let st = call(a, "GET", "/v1/projects/finance/gateways", FM, None);
    let st = if st.0 == 404 { call(a, "GET", "/v1/projects/finance/gateways", FO, None) } else { st };
    o.c(g, "P2", "push status per gateway: gw-a has it, gw-down does not (and says why)", st.1["gateways"]["gw-a"]["ok"] == true && st.1["gateways"]["gw-down"]["ok"] == false && st.1["gateways"]["gw-down"]["error"].as_str().is_some_and(|e| e.contains("connect")), &st.1);

    // ---- an enforced change becomes the next bundle
    let ch = call(a, "POST", "/v1/projects/finance/changes", FA1, Some(json!({"diff": [{"add": route("/files", "GET", "read", "allow", &u)}, {"add": route("/pay", "POST", "money", "needs_approval", &u)}]})));
    let cid = ch.1["change"]["id"].as_u64().unwrap();
    call(a, "POST", &format!("/v1/projects/finance/changes/{cid}/approve"), CA, None);
    call(a, "POST", &format!("/v1/projects/finance/changes/{cid}/enforce"), FA2, None);
    let got = wait_until(5000, || gw_projects()["routes"].as_array().is_some_and(|x| x.len() == 2));
    o.c(g, "P3", "an enforced change reaches the gateway as the next signed bundle", got && gw_projects()["seq"] == 2, &gw_projects()["seq"]);
    let r = bot.call(&gw, "GET", "/files/q3", b"");
    o.c(g, "P4", "a finance agent uses the new route through the gateway", r.status == 200 && up.seen.lock().unwrap().iter().any(|x| x.0 == "/files/q3"), r.status);

    // ---- approver keys, enrolled with proof
    let g = "approvers";
    call(a, "POST", "/v1/projects/finance/members", FO, Some(json!({"person": FAP, "roles": ["approver"]})));
    call(a, "POST", "/v1/projects/finance/members", FO, Some(json!({"person": FM, "roles": ["member"]})));
    let pk = hex(fap_phone.verifying_key().as_bytes());
    let wrong = hex(&fap_phone.sign(&enroll_message("finance", "fap-phone", FM)).to_bytes());
    let bad = call(a, "POST", "/v1/projects/finance/approver-keys", FAP, Some(json!({"name": "fap-phone", "pubkey": pk, "proof": wrong})));
    let not_approver = call(a, "POST", "/v1/projects/finance/approver-keys", FM, Some(json!({"name": "fm-phone", "pubkey": pk, "proof": hex(&fap_phone.sign(&enroll_message("finance", "fm-phone", FM)).to_bytes())})));
    let proof = hex(&fap_phone.sign(&enroll_message("finance", "fap-phone", FAP)).to_bytes());
    let good = call(a, "POST", "/v1/projects/finance/approver-keys", FAP, Some(json!({"name": "fap-phone", "pubkey": pk, "proof": proof})));
    o.c(g, "K1", "a proof made for another person is refused; a member cannot enroll; the approver enrolls with proof", bad.0 == 403 && not_approver.0 == 403 && good.0 == 201, (bad.0, not_approver.0, good.0));
    let names = || http_json(gw.admin, "GET", "/v1/approvals?project=finance", Some("adm"), &Value::Null).json()["approvers"].clone();
    let got = wait_until(5000, || names() == json!(["finance/fap-phone"]));
    o.c(g, "K2", "the key reaches the gateway as finance/fap-phone", got, names());

    // ---- test 17: request bodies and members
    let g = "test17";
    let held = bot.call(&gw, "POST", "/pay/inv-1", br#"{"amount":980,"account":"4471-XX"}"#);
    let as_member = call(a, "GET", "/v1/projects/finance/approvals?status=pending", FM, None);
    let as_approver = call(a, "GET", "/v1/projects/finance/approvals?status=pending", FAP, None);
    let m0 = &as_member.1["approvals"][0];
    let a0 = &as_approver.1["approvals"][0];
    o.c(g, "T17a", "a member sees the held payment but not its body", held.status == 403 && m0["path"] == "/pay/inv-1" && m0["body_preview"] == "hidden" && !as_member.1.to_string().contains("4471"), m0);
    o.c(g, "T17b", "the approver sees the body they are approving", a0["body_preview"].as_str().is_some_and(|b| b.contains("4471-XX")), &a0["body_preview"]);
    let ch = call(a, "POST", "/v1/projects/finance/changes", FA1, Some(json!({"diff": [{"members_see_bodies": true}]})));
    let cid = ch.1["change"]["id"].as_u64().unwrap();
    let by_admin = call(a, "POST", &format!("/v1/projects/finance/changes/{cid}/approve"), FA2, None);
    call(a, "POST", &format!("/v1/projects/finance/changes/{cid}/approve"), CA, None);
    call(a, "POST", &format!("/v1/projects/finance/changes/{cid}/enforce"), FA2, None);
    let after = call(a, "GET", "/v1/projects/finance/approvals?status=pending", FM, None);
    o.c(g, "T17c", "showing bodies to members needs a company admin; once enforced, members see them", by_admin.0 == 403 && after.1["approvals"][0]["body_preview"].as_str().is_some_and(|b| b.contains("4471-XX")), (by_admin.0, &after.1["bodies_hidden"]));

    // ---- approvals and denials through the service
    let g = "held";
    let aid = a0["id"].as_str().unwrap().to_string();
    let body = ApprovalBody { approver: "finance/fap-phone".into(), session: unhex(a0["session"].as_str().unwrap()), action_hash: unhex(a0["action_hash"].as_str().unwrap()), taint_epoch: a0["taint_epoch"].as_u64().unwrap(), exp: now() + 120, nonce: rnd16() };
    let signed = approval_header(&sign_approval(&fap_phone, &body));
    let by_member = call(a, "POST", &format!("/v1/projects/finance/approvals/gw-a/{aid}/approve"), FM, Some(json!({"approval": signed})));
    let by_fap = call(a, "POST", &format!("/v1/projects/finance/approvals/gw-a/{aid}/approve"), FAP, Some(json!({"approval": signed})));
    let retry = bot.call(&gw, "POST", "/pay/inv-1", br#"{"amount":980,"account":"4471-XX"}"#);
    o.c(g, "H1", "a member cannot approve; the approver approves through the service; the payment goes", by_member.0 == 403 && by_fap.0 == 200 && retry.status == 200, (by_member.0, by_fap.0, retry.status));
    let held2 = bot.call(&gw, "POST", "/pay/inv-2", b"{}");
    let list = call(a, "GET", "/v1/projects/finance/approvals?status=pending", FO, None);
    let aid2 = list.1["approvals"].as_array().unwrap().iter().find(|x| x["path"] == "/pay/inv-2").map(|x| x["id"].as_str().unwrap().to_string()).unwrap_or_default();
    let d_member = call(a, "POST", &format!("/v1/projects/finance/approvals/gw-a/{aid2}/deny"), FM, Some(json!({"reason": "no"})));
    let d_owner = call(a, "POST", &format!("/v1/projects/finance/approvals/gw-a/{aid2}/deny"), FO, Some(json!({"reason": "not ours"})));
    let after_deny = bot.call(&gw, "POST", "/pay/inv-2", b"{}");
    o.c(g, "H2", "a member cannot deny; the owner denies; the agent's retry is refused", held2.status == 403 && d_member.0 == 403 && d_owner.0 == 200 && after_deny.json()["error"] == "approval_denied", (d_member.0, d_owner.0, after_deny.text()));
    let cross = call(a, "POST", &format!("/v1/projects/support/approvals/gw-a/{aid2}/deny"), SO, Some(json!({"reason": "x"})));
    o.c(g, "H3", "support's owner cannot reach finance's held request through support", cross.0 == 404, cross.0);

    // ---- events, agents, blocks
    let g = "views";
    let ev = call(a, "GET", "/v1/projects/finance/events?limit=100", FM, None);
    let evs = ev.1["events"].as_array().cloned().unwrap_or_default();
    o.c(g, "V1", "a member reads finance's events, from every gateway that answers, and only finance's", !evs.is_empty() && evs.iter().all(|e| e["project"] == "finance" && e["gateway"] == "gw-a") && ev.1["unreachable"]["gw-down"].is_string(), (evs.len(), &ev.1["unreachable"]));
    let sev = call(a, "GET", "/v1/projects/finance/events", SO, None);
    o.c(g, "V2", "support's owner gets 404 for finance's events", sev.0 == 404, sev.0);
    let ag = call(a, "GET", "/v1/projects/finance/agents", FM, None);
    o.c(g, "V3", "the agents view lists finance's agents only", ag.1["agents"].as_array().is_some_and(|x| !x.is_empty() && x.iter().all(|y| y["agent"].as_str().unwrap().starts_with("spiffe://acme/agent/finance/"))), ag.1["agents"].as_array().map(|x| x.len()));
    let outside = call(a, "POST", "/v1/projects/finance/blocks", FA1, Some(json!({"kind": "agent", "subject": "spiffe://acme/agent/support/helper"})));
    let blk = call(a, "POST", "/v1/projects/finance/blocks", FA1, Some(json!({"kind": "agent", "subject": "spiffe://acme/agent/finance/invoice-bot", "reason": "test"})));
    let refused = bot.call(&gw, "GET", "/files/x", b"");
    let unb = call(a, "DELETE", "/v1/projects/finance/blocks?kind=agent&subject=spiffe://acme/agent/finance/invoice-bot", FA1, None);
    let back = bot.call(&gw, "GET", "/files/x", b"");
    let by_member = call(a, "POST", "/v1/projects/finance/blocks", FM, Some(json!({"kind": "project"})));
    o.c(g, "V4", "blocks: only agents of the project; the block reaches the gateway; lifting it works; members cannot block", outside.0 == 400 && blk.1["gateways"]["gw-a"] == 201 && refused.status == 401 && unb.1["gateways"]["gw-a"] == 200 && back.status == 200 && by_member.0 == 403, (outside.0, &blk.1["gateways"], refused.status, back.status, by_member.0));

    // ---- removing an approver takes their key off the gateways
    let g = "lifecycle";
    call(a, "POST", "/v1/projects/finance/members", FO, Some(json!({"person": FAP, "roles": ["member"]})));
    let got = wait_until(5000, || names() == json!([]));
    o.c(g, "L1", "when the approver role is removed, the key leaves the gateway", got, names());
    let seq_before = gw_projects()["seq"].as_u64().unwrap();

    // restart the service: same state, nothing new to install
    let a2 = Svc::new(svc_cfg(&dir)).unwrap().start().unwrap().addr;
    let st2 = wait_until(5000, || call(a2, "GET", "/v1/projects/finance/gateways", FO, None).1["gateways"]["gw-a"]["ok"] == true);
    o.c(g, "L2", "a restarted service re-pushes the same bundle and the gateway keeps its release", st2 && gw_projects()["seq"].as_u64() == Some(seq_before), (st2, &gw_projects()["seq"]));

    let arc = call(a2, "POST", "/v1/projects/finance/archive", CA, None);
    let got = wait_until(5000, || gw_projects()["active"] == false);
    let r = bot.call(&gw, "GET", "/files/x", b"");
    o.c(g, "L3", "archiving reaches the gateway; the project's agents are refused", arc.0 == 200 && got && r.status == 403 && r.json()["error"] == "project_archived", (arc.0, r.status));

    let (p, t) = o.save("v2_projects_push_results.json", "v2 M2b: projects service pushes signed bundles; project views (bodies hidden from members)");
    assert_eq!(p, t, "all checks pass");
}
