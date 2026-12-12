//! v2 M2 (docs/design/v2-projects.md): projects on the gateway. Two projects, finance and support, as signed
//! bundles, each with its own routes, upstreams and approvers, next to agents that belong to no project.
//! Design tests 6-13 and 15: routes of another project are unreachable, the same path goes to each project's own
//! upstream, agents in no project are refused when asked, approvals only from the project's own approvers, blocks
//! inside one project only, bundles that reach outside their project are refused, the baseline wins over a project's
//! rule, internal upstreams are refused on connect, archiving stops one project only. Plus restart and tampering.
//! Writes results/v2_gateway_projects_results.json.

mod support;
use aineb_token::canary::hex;
use aineb_token::client::approval_header;
use aineb_token::projects::{sign_bundle, BundleApprover, Decision, Effect, ProjectBundle, ProjectRoute, SignedBundle, WafMode};
use aineb_token::projects_gw::ProjectsCfg;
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
fn pr(prefix: &str, methods: &[&str], effect: Effect, rule: Decision, upstream: &str) -> ProjectRoute {
    ProjectRoute { platform_tiers: vec![], prefix: prefix.into(), methods: methods.iter().map(|m| m.to_string()).collect(), effect, upstream: upstream.into(), rule, response_untrusted: false, waf: WafMode::Off, rate_per_agent: 1000, tls: false }
}
fn admin(gw: &Gw, method: &str, path: &str, body: &Value) -> Resp {
    http_json(gw.admin, method, path, Some("adm"), body)
}
fn release(gw: &Gw, s: &SignedBundle) -> Resp {
    admin(gw, "POST", "/v1/projects/release", &serde_json::to_value(s).unwrap())
}
fn call_with(a: &Agent, gw: &Gw, method: &str, target: &str, body: &[u8], extra: Option<(&str, String)>) -> Resp {
    let mut h = a.headers(&gw.id, method, target, body);
    if let Some((k, v)) = extra {
        h.push((k.into(), v));
    }
    raw(gw.addr, &build(method, target, &h, body, true, "application/json"))
}

#[test]
fn v2_gateway_projects() {
    let mut o = Out::new();
    let svc = SigningKey::from_bytes(&[91; 32]);
    let rel = SigningKey::from_bytes(&[92; 32]); // the project release key (aineb-projects holds it)
    let not_rel = SigningKey::from_bytes(&[93; 32]);
    let priya_phone = SigningKey::from_bytes(&[94; 32]);
    let sam_phone = SigningKey::from_bytes(&[95; 32]);
    let (u0, fin_up, sup_up) = (upstream(), upstream(), upstream());
    let pdir = tmpdir("v2gw-projects");
    let mk_cfg = |tag: &str, dir: &std::path::Path, refuse: bool| {
        let mut cfg = base_cfg(tag, &hex(svc.verifying_key().as_bytes()), "svc", u0.addr, None);
        cfg.verbose_errors = true; // refusals name their reason (BlockedHumanInProject)
        cfg.projects = Some(ProjectsCfg {
            release_pubkey: hex(rel.verifying_key().as_bytes()),
            state_dir: dir.to_string_lossy().into(),
            baseline: serde_json::from_value(json!({"allow_private_upstreams": ["127.0.0.1/32"]})).unwrap(),
            refuse_unassigned: refuse,
            upstream_ca_file: None,
        });
        cfg
    };
    let gw = start_gw(mk_cfg("v2a", &pdir, false));
    let mk = |agent: &str, human: &str, n: u8| {
        let sk = SigningKey::from_bytes(&[n; 32]);
        let t = now();
        let c = Claims { kid: 1, iss: "svc".into(), aud: "gw".into(), tenant: "acme".into(), agent: agent.into(), human: human.into(), policy_class: 0, net_class: 0, risk: 0, cnf: sk.verifying_key().to_bytes(), iat: t, exp: t + 280, jti: rnd16() };
        Agent { token: issue(&svc, &c), sk }
    };
    let fu = fin_up.addr.to_string();
    let su = sup_up.addr.to_string();
    let mut fin = ProjectBundle {
        v: 1,
        project: "finance".into(),
        seq: 1,
        agent_prefix: "spiffe://acme/agent/finance/".into(),
        active: true,
        routes: vec![
            pr("/files", &["GET"], Effect::Read, Decision::Allow, &fu),
            pr("/pay", &["POST"], Effect::Money, Decision::NeedsApproval, &fu),
            pr("/pay2", &["POST"], Effect::Money, Decision::Allow, &fu),
            ProjectRoute { response_untrusted: true, ..pr("/news", &["GET"], Effect::Read, Decision::Allow, &fu) },
            pr("/admin", &["GET"], Effect::Read, Decision::Deny, &fu),
        ],
        approvers: vec![BundleApprover { name: "priya-phone".into(), pubkey: hex(priya_phone.verifying_key().as_bytes()) }],
        rate_per_project: 1000,
        issued_at: now(),
    };
    let sup = ProjectBundle {
        v: 1,
        project: "support".into(),
        seq: 1,
        agent_prefix: "spiffe://acme/agent/support/".into(),
        active: true,
        routes: vec![
            pr("/pay", &["POST"], Effect::WriteReversible, Decision::Allow, &su),
            pr("/tickets", &["GET"], Effect::Read, Decision::Allow, &su),
            pr("/meta", &["GET"], Effect::Read, Decision::Allow, "169.254.169.254:80"),
            pr("/loop", &["GET"], Effect::Read, Decision::Allow, &format!("2130706434:{}", sup_up.addr.port())), // 127.0.0.2
            pr("/name", &["GET"], Effect::Read, Decision::Allow, &format!("localhost:{}", sup_up.addr.port())),
        ],
        approvers: vec![BundleApprover { name: "sam-phone".into(), pubkey: hex(sam_phone.verifying_key().as_bytes()) }],
        rate_per_project: 1000,
        issued_at: now(),
    };
    let g = "release";
    let r1 = release(&gw, &sign_bundle(&rel, &fin));
    let r2 = release(&gw, &sign_bundle(&rel, &sup));
    o.c(g, "B1", "both projects are installed from signed bundles", r1.status == 200 && r2.status == 200 && r1.json()["changed"] == true, (r1.status, r2.status));
    let again = release(&gw, &sign_bundle(&rel, &fin));
    o.c(g, "B2", "the same release again changes nothing", again.status == 200 && again.json()["changed"] == false, again.text());

    // test 11: bundles that reach outside their project are refused, whole
    let g = "test11";
    let wrong_key = release(&gw, &sign_bundle(&not_rel, &ProjectBundle { seq: 2, ..fin.clone() }));
    let mut v: Value = serde_json::to_value(&ProjectBundle { seq: 2, ..fin.clone() }).unwrap();
    v["baseline"] = json!({"allow_private_upstreams": ["0.0.0.0/0"]});
    let extra_field = {
        use ed25519_dalek::Signer;
        let text = v.to_string();
        let sig = rel.sign(&[aineb_token::projects::BUNDLE_DOMAIN, text.as_bytes()].concat());
        release(&gw, &SignedBundle { bundle: text, sig: hex(&sig.to_bytes()) })
    };
    let squat = release(&gw, &sign_bundle(&rel, &ProjectBundle { project: "fin2".into(), agent_prefix: "spiffe://acme/agent/support/fin2/".into(), ..fin.clone() }));
    let moved = release(&gw, &sign_bundle(&rel, &ProjectBundle { seq: 2, agent_prefix: "spiffe://acme/agent/fin/".into(), ..fin.clone() }));
    let older = release(&gw, &sign_bundle(&rel, &ProjectBundle { seq: 0, ..fin.clone() }));
    o.c(g, "T11a", "a bundle signed with any other key is refused", wrong_key.status == 403, wrong_key.text());
    o.c(g, "T11b", "a correctly signed bundle with a field outside the project (baseline) is refused", extra_field.status == 403 && extra_field.text().contains("unknown field"), extra_field.text());
    o.c(g, "T11c", "a new project whose agent prefix sits inside another project's is refused", squat.status == 409 && squat.json()["error"] == "prefix_overlaps", squat.text());
    o.c(g, "T11d", "a project's agent prefix never changes", moved.status == 409 && moved.json()["error"] == "prefix_change", moved.text());
    o.c(g, "T11e", "an older release never replaces a newer one", older.status == 409 && older.json()["error"] == "stale_release", older.text());

    let f_agent = mk("spiffe://acme/agent/finance/invoice-bot", "acme:priya", 101);
    let s_agent = mk("spiffe://acme/agent/support/helper", "acme:priya", 102);
    let s_other = mk("spiffe://acme/agent/support/triage", "acme:sam", 103);
    let legacy = mk("spiffe://acme/agent/legacy-1", "acme:arjun", 104);

    // test 6: another project's routes are not there
    let g = "test6";
    let before = fin_up.seen.lock().unwrap().len();
    let a = s_agent.call(&gw, "GET", "/files/report", b"");
    let b = f_agent.call(&gw, "GET", "/tickets/1", b"");
    let c = f_agent.call(&gw, "GET", "/page", b""); // a gateway-wide route, not a finance one
    o.c(g, "T6a", "a support agent asking for finance's /files gets 404 and finance's upstream gets nothing", a.status == 404 && fin_up.seen.lock().unwrap().len() == before, a.status);
    o.c(g, "T6b", "a finance agent asking for support's /tickets gets 404", b.status == 404, b.status);
    o.c(g, "T6c", "a project agent never falls through to the gateway's own routes", c.status == 404 && u0.seen.lock().unwrap().is_empty(), c.status);
    let ok = f_agent.call(&gw, "GET", "/files/report", b"");
    o.c(g, "T6d", "a finance agent reaches its own /files on finance's upstream", ok.status == 200 && fin_up.seen.lock().unwrap().iter().any(|x| x.0 == "/files/report"), ok.status);
    let d = f_agent.call(&gw, "GET", "/admin/users", b"");
    o.c(g, "T6e", "a route whose rule is deny refuses", d.status == 403 && d.json()["error"] == "route_denied", d.text());

    // test 7: the same path, each project's own upstream
    let g = "test7";
    let sp = s_agent.call(&gw, "POST", "/pay/x", b"{}");
    o.c(g, "T7a", "support's /pay goes to support's upstream", sp.status == 200 && sup_up.seen.lock().unwrap().iter().any(|x| x.0 == "/pay/x") && !fin_up.seen.lock().unwrap().iter().any(|x| x.0 == "/pay/x"), sp.status);

    // test 9: only the project's own approvers
    let g = "test9";
    let held = f_agent.call(&gw, "POST", "/pay/inv-77", b"{\"amount\":980}");
    let hj = held.json();
    o.c(g, "T9a", "finance's /pay (rule: needs approval) is held", held.status == 403 && hj["error"] == "approval_required", held.text());
    let body = b"{\"amount\":980}";
    let by_sam = call_with(&f_agent, &gw, "POST", "/pay/inv-77", body, Some(("x-aineb-approval", approval(&sam_phone, "support/sam-phone", &hj))));
    o.c(g, "T9b", "support's approver cannot approve finance's payment", by_sam.status == 403 && by_sam.json()["error"] == "approval_wrong_project", by_sam.text());
    let posing = call_with(&f_agent, &gw, "POST", "/pay/inv-77", body, Some(("x-aineb-approval", approval(&sam_phone, "finance/sam-phone", &hj))));
    o.c(g, "T9c", "nor by naming themselves as a finance approver", posing.status == 403, posing.text());
    let pend = admin(&gw, "GET", "/v1/approvals?status=pending&project=finance", &Value::Null).json();
    let pid = pend["approvals"].as_array().and_then(|a| a.first()).and_then(|p| p["id"].as_str()).unwrap_or("").to_string();
    let inbox_sam = admin(&gw, "POST", &format!("/v1/approvals/{pid}/approve"), &json!({"approval": approval(&sam_phone, "support/sam-phone", &hj)}));
    o.c(g, "T9d", "the inbox refuses support's approver for finance's held request", inbox_sam.status == 403 && inbox_sam.json()["error"] == "approval_wrong_project", inbox_sam.text());
    let names = pend["approvers"].clone();
    o.c(g, "T9e", "finance's inbox lists only finance's approvers", names == json!(["finance/priya-phone"]), &names);
    let good = call_with(&f_agent, &gw, "POST", "/pay/inv-77", body, Some(("x-aineb-approval", approval(&priya_phone, "finance/priya-phone", &hj))));
    o.c(g, "T9f", "finance's approver approves; the payment reaches finance's upstream", good.status == 200 && fin_up.seen.lock().unwrap().iter().any(|x| x.0 == "/pay/inv-77"), good.status);
    let lg = legacy.call(&gw, "GET", "/files/x", b"");
    o.c(g, "T9g", "an agent in no project uses the gateway's own routes and upstream", lg.status == 200 && u0.seen.lock().unwrap().iter().any(|x| x.0 == "/files/x"), lg.status);

    // test 12: the baseline wins over the project's rule
    let g = "test12";
    let f2 = mk("spiffe://acme/agent/finance/payer", "acme:priya", 105);
    let clean = f2.call(&gw, "POST", "/pay2/a", b"{}");
    let _read = f2.call(&gw, "GET", "/news/today", b"");
    let after = f2.call(&gw, "POST", "/pay2/b", b"{}");
    o.c(g, "T12", "a money route whose rule is allow still needs a person after the agent read outside content", clean.status == 200 && after.status == 403 && after.json()["error"] == "approval_required", (clean.status, after.status));

    // test 13: internal upstreams are refused when connecting, even from a correctly signed bundle
    let g = "test13";
    let n0 = sup_up.seen.lock().unwrap().len();
    let m = s_agent.call(&gw, "GET", "/meta/latest", b"");
    let l = s_agent.call(&gw, "GET", "/loop/x", b"");
    let n = s_agent.call(&gw, "GET", "/name/x", b"");
    o.c(g, "T13a", "169.254.169.254 (cloud metadata) is refused on connect", m.status == 502 && m.json()["error"] == "upstream_refused", m.text());
    o.c(g, "T13b", "127.0.0.2 written as 2130706434 is refused (the baseline allows 127.0.0.1 only)", l.status == 502 && l.json()["error"] == "upstream_refused", l.text());
    o.c(g, "T13c", "an internal name (localhost) is refused before DNS", n.status == 502 && n.json()["error"] == "upstream_refused", n.text());
    let n1 = sup_up.seen.lock().unwrap().len();
    o.c(g, "T13d", "none of them reached anything", n1 == n0, n1 - n0);

    // test 10: a block inside one project
    let g = "test10";
    let blk = admin(&gw, "POST", "/v1/blocks", &json!({"kind": "project_human", "subject": "finance acme:priya", "reason": "test"}));
    let f_blocked = f_agent.call(&gw, "GET", "/files/r", b"");
    let s_ok = s_agent.call(&gw, "GET", "/tickets/2", b"");
    o.c(g, "T10a", "blocking priya in finance stops her finance agents", blk.status == 201 && f_blocked.status == 401 && f_blocked.text().contains("BlockedHumanInProject"), (blk.status, f_blocked.text()));
    o.c(g, "T10b", "her support agent keeps working", s_ok.status == 200, s_ok.status);
    admin(&gw, "DELETE", "/v1/blocks?kind=project_human&subject=finance%20acme:priya", &Value::Null);
    let bad = admin(&gw, "POST", "/v1/blocks", &json!({"kind": "project_agent", "subject": "Not A Project"}));
    o.c(g, "T10c", "a project block names a valid project", bad.status == 400, bad.status);

    // events and approvals per project
    let g = "views";
    let evs = admin(&gw, "GET", "/v1/events?project=support&limit=5000", &Value::Null).json()["events"].as_array().cloned().unwrap_or_default();
    o.c(g, "V1", "events filter by project, and carry it", !evs.is_empty() && evs.iter().all(|e| e["project"] == "support"), evs.len());
    let sp = admin(&gw, "GET", "/v1/approvals?project=support", &Value::Null).json();
    o.c(g, "V2", "support's inbox has none of finance's held requests", sp["approvals"].as_array().is_some_and(|a| a.is_empty()), &sp["approvals"]);

    // test 15: archiving one project
    let g = "test15";
    fin.seq = 2;
    fin.active = false;
    let arc = release(&gw, &sign_bundle(&rel, &fin));
    let fa = f_agent.call(&gw, "GET", "/files/r", b"");
    let so = s_other.call(&gw, "GET", "/tickets/3", b"");
    o.c(g, "T15", "an archived project's agents are refused at once; the other project is untouched", arc.status == 200 && fa.status == 403 && fa.json()["error"] == "project_archived" && so.status == 200, (arc.status, fa.status, so.status));

    // test 8: agents in no project, when the gateway is told to refuse them
    let g = "test8";
    let gw2 = start_gw(mk_cfg("v2b", &tmpdir("v2gw-projects-b"), true));
    release(&gw2, &sign_bundle(&rel, &sup));
    let lg2 = legacy.call(&gw2, "GET", "/files/x", b"");
    o.c(g, "T8", "with refuse_unassigned, an agent ID under no project prefix is refused", lg2.status == 403 && lg2.json()["error"] == "no_project", lg2.text());

    // restart and tampering
    let g = "state";
    let gw3 = start_gw(mk_cfg("v2c", &pdir, false));
    let list = admin(&gw3, "GET", "/v1/projects", &Value::Null).json();
    let seqs: Vec<(String, u64)> = list["projects"].as_array().unwrap().iter().map(|p| (p["project"].as_str().unwrap().to_string(), p["seq"].as_u64().unwrap())).collect();
    o.c(g, "S1", "a restarted gateway loads both projects from their signed bundles", seqs == vec![("finance".to_string(), 2), ("support".to_string(), 1)], &seqs);
    let file = pdir.join("support.json");
    let t = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, t.replace("/tickets", "/ticketz")).unwrap();
    let mut bad_cfg = mk_cfg("v2d", &pdir, false);
    bad_cfg.listen = "127.0.0.1:0".into();
    let e = aineb_token::server::Server::start(bad_cfg, aineb_token::server::Secrets { audit_sk: [51; 32], mac_key: [52; 32], canary_key: [53; 32], honey_key: [54; 32], admin_token: "adm".into() }).err().unwrap_or_default();
    o.c(g, "S2", "an edited bundle on disk stops the gateway from starting", e.contains("refusing to start"), &e);

    let (p, t) = o.save("v2_gateway_projects_results.json", "v2 M2: projects on the gateway (isolation, approvers, blocks, upstreams)");
    assert_eq!(p, t, "all checks pass");
}
