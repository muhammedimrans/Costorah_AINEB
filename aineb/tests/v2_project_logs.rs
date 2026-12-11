//! v2 M3 (docs/design/v2-projects.md section 5.5): one log per project, in its own files. Each project's requests
//! and administrator actions go into `<audit_dir>/projects/<project>/audit.jsonl`, hash-chained, with signed
//! checkpoints next to it; the chain continues across restarts and verifies on its own; the gateway's own log
//! records each project checkpoint. Through aineb-projects, a project's owner verifies their log; members and other
//! projects cannot get it. Writes results/v2_project_logs_results.json.

mod support;
use aineb_token::audit::{verify_log, Record, SignedCheckpoint};
use aineb_token::canary::hex;
use aineb_token::projects::{sign_bundle, Decision, Effect, ProjectBundle, ProjectRoute, WafMode};
use aineb_token::projects_gw::ProjectsCfg;
use aineb_token::projects_svc::{Svc, SvcConfig};
use aineb_token::{issue, Claims};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use support::*;

const TOKEN: &str = "console-service-token-0123456789-abcdef";

fn svc_call(addr: SocketAddr, path: &str, who: &str) -> (u16, Value) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nhost: p\r\nauthorization: Bearer {TOKEN}\r\nx-aineb-actor: {who}\r\ncontent-length: 0\r\n\r\n").as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    (out.split(' ').nth(1).unwrap().parse().unwrap(), serde_json::from_str(out.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("")).unwrap_or(Value::Null))
}
fn pr(prefix: &str, effect: Effect, rule: Decision, up: &str) -> ProjectRoute {
    ProjectRoute { platform_tiers: vec![], prefix: prefix.into(), methods: vec!["GET".into(), "POST".into()], effect, upstream: up.into(), rule, response_untrusted: false, waf: WafMode::Off, rate_per_agent: 1000, tls: false }
}
fn parse(v: &Value) -> (Vec<Record>, Vec<SignedCheckpoint>, VerifyingKey) {
    let recs: Vec<Record> = serde_json::from_value(v["records"].clone()).unwrap();
    let cps: Vec<SignedCheckpoint> = serde_json::from_value(v["checkpoints"].clone()).unwrap();
    let k: [u8; 32] = (0..32).map(|i| u8::from_str_radix(&v["pubkey"].as_str().unwrap()[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<_>>().try_into().unwrap();
    (recs, cps, VerifyingKey::from_bytes(&k).unwrap())
}

#[test]
fn v2_project_logs() {
    let mut o = Out::new();
    let svc_key = SigningKey::from_bytes(&[61; 32]);
    let rel = SigningKey::from_bytes(&[62; 32]);
    let up = upstream();
    let audit_dir = tmpdir("v2logs-audit");
    let pdir = tmpdir("v2logs-projects");
    let mk_cfg = || {
        let mut cfg = base_cfg("v2logs", &hex(svc_key.verifying_key().as_bytes()), "svc", up.addr, None);
        cfg.audit_dir = audit_dir.to_string_lossy().into();
        cfg.checkpoint_every = 5;
        cfg.projects = Some(ProjectsCfg { release_pubkey: hex(rel.verifying_key().as_bytes()), state_dir: pdir.to_string_lossy().into(), baseline: serde_json::from_value(json!({"allow_private_upstreams": ["127.0.0.1/32"]})).unwrap(), refuse_unassigned: false, upstream_ca_file: None });
        cfg
    };
    let gw = start_gw(mk_cfg());
    let u = up.addr.to_string();
    let bundle = |id: &str, seq: u64| ProjectBundle { v: 1, project: id.into(), seq, agent_prefix: format!("spiffe://acme/agent/{id}/"), active: true, routes: vec![pr("/files", Effect::Read, Decision::Allow, &u), pr("/pay", Effect::Money, Decision::NeedsApproval, &u)], approvers: vec![], rate_per_project: 1000, issued_at: 1 };
    for id in ["finance", "support"] {
        http_json(gw.admin, "POST", "/v1/projects/release", Some("adm"), &serde_json::to_value(sign_bundle(&rel, &bundle(id, 1))).unwrap());
    }
    let mk = |agent: &str, n: u8| {
        let sk = SigningKey::from_bytes(&[n; 32]);
        let t = now();
        let c = Claims { kid: 1, iss: "svc".into(), aud: "gw".into(), tenant: "acme".into(), agent: agent.into(), human: "acme:priya".into(), policy_class: 0, net_class: 0, risk: 0, cnf: sk.verifying_key().to_bytes(), iat: t, exp: t + 280, jti: rnd16() };
        Agent { token: issue(&svc_key, &c), sk }
    };
    let fin = mk("spiffe://acme/agent/finance/invoice-bot", 211);
    let sup = mk("spiffe://acme/agent/support/helper", 212);
    for i in 0..7 {
        fin.call(&gw, "GET", &format!("/files/f{i}?secret=sk_live_x"), b"");
    }
    fin.call(&gw, "POST", "/pay/inv-1", b"{}"); // held: a record too
    fin.call(&gw, "GET", "/nothing", b""); // refused: no route, recorded in finance's log
    for i in 0..4 {
        sup.call(&gw, "GET", &format!("/files/s{i}"), b"");
    }
    http_json(gw.admin, "POST", "/v1/blocks", Some("adm"), &json!({"kind": "project_agent", "subject": "finance spiffe://acme/agent/finance/other", "reason": "test"}));

    // ---- separate files
    let g = "files";
    let ff = audit_dir.join("projects/finance/audit.jsonl");
    let sf = audit_dir.join("projects/support/audit.jsonl");
    let ftext = std::fs::read_to_string(&ff).unwrap_or_default();
    let stext = std::fs::read_to_string(&sf).unwrap_or_default();
    let flines = ftext.lines().count();
    let slines = stext.lines().count();
    o.c(g, "F1", "finance and support each have their own log file", flines > 0 && slines > 0 && audit_dir.join("projects/finance/checkpoints.jsonl").exists(), (flines, slines));
    o.c(g, "F2", "finance's file holds only finance: its release, 9 requests (allowed, held, refused) and its block", ftext.contains("project.release") && ftext.matches("\"request\"").count() == 9 && ftext.contains("block.add") && !ftext.contains("support"), (ftext.matches("\"request\"").count(), flines));
    o.c(g, "F3", "support's file holds only support's 4 requests and its release", stext.matches("\"request\"").count() == 4 && !stext.contains("finance") && !stext.contains("invoice-bot"), stext.matches("\"request\"").count());
    o.c(g, "F4", "query strings never reach a project log (only as a MAC)", !ftext.contains("sk_live"), ftext.contains("sk_live"));

    // ---- each project's log verifies on its own
    let g = "verify";
    let fe = http_json(gw.admin, "GET", "/v1/projects/finance/audit", Some("adm"), &Value::Null).json();
    let (recs, cps, vk) = parse(&fe);
    o.c(g, "V1", "finance's export verifies with the gateway's audit key, ending on a signed checkpoint", verify_log(&vk, &recs, &cps).is_ok() && cps.last().is_some_and(|c| c.cp.size as usize == recs.len()), (recs.len(), cps.len()));
    let mut edited = recs.clone();
    edited[2].decision = edited[2].decision.replace("allow", "deny");
    o.c(g, "V2", "an edited record fails verification", verify_log(&vk, &edited, &cps).is_err(), verify_log(&vk, &edited, &cps).err());
    let cut = &recs[..recs.len() - 1];
    o.c(g, "V3", "a removed last record fails verification against the checkpoint", verify_log(&vk, cut, &cps).is_err(), verify_log(&vk, cut, &cps).err());
    let se = http_json(gw.admin, "GET", "/v1/projects/support/audit", Some("adm"), &Value::Null).json();
    let (srecs, scps, _) = parse(&se);
    o.c(g, "V4", "support's export verifies on its own and is a different chain", verify_log(&vk, &srecs, &scps).is_ok() && srecs.first().map(|r| r.prev) == Some([0u8; 32]) && srecs.len() != recs.len(), (srecs.len(), scps.len()));
    let main = http_json(gw.admin, "GET", "/audit/export", Some("adm"), &Value::Null).json();
    let anchors: Vec<String> = main["records"].as_array().unwrap().iter().filter(|r| r["action"] == "project.checkpoint").map(|r| r["decision"].as_str().unwrap().to_string()).collect();
    let last_fin = format!("finance {} {}", recs.len(), hex(&cps.last().unwrap().cp.head));
    o.c(g, "V5", "the gateway's own log records each project checkpoint (the company chain vouches for the project files)", anchors.contains(&last_fin) && anchors.iter().any(|a| a.starts_with("support ")), anchors.len());

    // ---- the chain continues across a restart
    let g = "restart";
    gw.srv.stop();
    let gw2 = start_gw(mk_cfg());
    let fin2 = mk("spiffe://acme/agent/finance/invoice-bot", 213);
    fin2.call(&gw2, "GET", "/files/after-restart", b"");
    let fe2 = http_json(gw2.admin, "GET", "/v1/projects/finance/audit", Some("adm"), &Value::Null).json();
    let (recs2, cps2, _) = parse(&fe2);
    o.c(g, "R1", "after a restart finance's chain continues in the same file and the whole file verifies", recs2.len() > recs.len() && recs2[recs.len()].prev == aineb_token::audit::record_hash(&recs[recs.len() - 1]) && verify_log(&vk, &recs2, &cps2).is_ok(), (recs.len(), recs2.len()));

    // ---- through the projects service: owners verify, members and other projects can't
    let g = "service";
    let sdir = tmpdir("v2logs-svc");
    std::fs::write(sdir.join("t"), TOKEN).unwrap();
    std::fs::write(sdir.join("k"), hex(&rel.to_bytes())).unwrap();
    std::fs::write(sdir.join("g"), "adm").unwrap();
    let cfg: SvcConfig = serde_json::from_value(json!({"listen": "127.0.0.1:0", "state_dir": sdir.join("s").to_string_lossy(), "console_token_file": sdir.join("t").to_string_lossy(), "company_admins": ["ca@acme.com"], "release_key_file": sdir.join("k").to_string_lossy(), "push_interval_secs": 3600, "gateways": [{"name": "gw-a", "url": format!("http://{}", gw2.admin), "token_file": sdir.join("g").to_string_lossy()}]})).unwrap();
    let a = Svc::new(cfg).unwrap().start().unwrap().addr;
    // the service's own projects: same ids as on the gateway (its pushes are refused as older; the logs are what matter here)
    let post = |who: &str, path: &str, b: Value| {
        let mut s = TcpStream::connect(a).unwrap();
        let bs = b.to_string();
        s.write_all(format!("POST {path} HTTP/1.1\r\nhost: p\r\nauthorization: Bearer {TOKEN}\r\nx-aineb-actor: {who}\r\ncontent-length: {}\r\n\r\n{bs}", bs.len()).as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
    };
    post("fo@acme.com", "/v1/projects", json!({"id": "finance", "name": "F", "agent_prefix": "spiffe://acme/agent/finance/", "owner": "fo@acme.com", "admins": ["fa@acme.com"]}));
    post("so@acme.com", "/v1/projects", json!({"id": "support", "name": "S", "agent_prefix": "spiffe://acme/agent/support/", "owner": "so@acme.com", "admins": ["sa@acme.com"]}));
    post("ca@acme.com", "/v1/projects/finance/approve", json!({}));
    post("ca@acme.com", "/v1/projects/support/approve", json!({}));
    post("fo@acme.com", "/v1/projects/finance/members", json!({"person": "fm@acme.com", "roles": ["member"]}));
    let own = svc_call(a, "/v1/projects/finance/audit", "fo@acme.com");
    o.c(g, "S1", "finance's owner gets finance's log from each gateway, verified", own.0 == 200 && own.1["gateways"]["gw-a"]["verified"] == true && own.1["gateways"]["gw-a"]["records"].as_u64().unwrap_or(0) as usize == recs2.len(), &own.1["gateways"]["gw-a"]);
    let member = svc_call(a, "/v1/projects/finance/audit", "fm@acme.com");
    let other = svc_call(a, "/v1/projects/finance/audit", "so@acme.com");
    o.c(g, "S2", "a member cannot export the log (403); support's owner cannot see finance's at all (404)", member.0 == 403 && other.0 == 404, (member.0, other.0));

    // ---- a tampered project file stops the gateway from starting
    let g = "tamper";
    gw2.srv.stop();
    let t = std::fs::read_to_string(&ff).unwrap();
    std::fs::write(&ff, t.replacen("/files/f1", "/files/fX", 1)).unwrap();
    let e = aineb_token::server::Server::start(mk_cfg(), aineb_token::server::Secrets { audit_sk: [51; 32], mac_key: [52; 32], canary_key: [53; 32], honey_key: [54; 32], admin_token: "adm".into() }).err().unwrap_or_default();
    o.c(g, "T1", "an edited project log stops the gateway from starting", e.contains("hash chain is broken"), &e);

    let (p, n) = o.save("v2_project_logs_results.json", "v2 M3: one log per project (separate files, verified, across restarts)");
    assert_eq!(p, n, "all checks pass");
}
