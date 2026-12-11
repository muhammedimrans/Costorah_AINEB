//! v2 M1 (docs/design/v2-projects.md): the projects service over HTTP. Two projects, finance and support, and the
//! design's tests 16-21: a project is invisible to people outside it, keys stay in their project and never approve,
//! the admin limit holds, authors never approve their own loosening, project admins never approve high risk.
//! Also the full change flow (propose, approve, watch-only, enforce, stale, rollback), internal upstreams, owner
//! transfer, archive, and the hash-chained log (restart replays it; a tampered log stops the service).
//! Writes results/v2_projects_results.json.

mod support;
use aineb_token::projects_svc::{Svc, SvcConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use support::*;

const TOKEN: &str = "console-service-token-0123456789-abcdef";

fn call(addr: SocketAddr, method: &str, path: &str, auth: Auth, body: Option<Value>) -> (u16, Value) {
    let mut s = TcpStream::connect(addr).unwrap();
    let b = body.map(|v| v.to_string()).unwrap_or_default();
    let who = match auth {
        Auth::Person(p) => format!("authorization: Bearer {TOKEN}\r\nx-aineb-actor: {p}\r\n"),
        Auth::Key(k) => format!("authorization: Bearer {k}\r\n"),
        Auth::Forged(p) => format!("authorization: Bearer not-the-console-token-0123456789\r\nx-aineb-actor: {p}\r\n"),
    };
    let req = format!("{method} {path} HTTP/1.1\r\nhost: projects\r\n{who}content-type: application/json\r\ncontent-length: {}\r\n\r\n{b}", b.len());
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let status: u16 = out.split(' ').nth(1).unwrap().parse().unwrap();
    let body = out.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("");
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

#[derive(Clone, Copy)]
enum Auth<'a> {
    Person(&'a str),
    Key(&'a str),
    Forged(&'a str),
}
use Auth::*;

const CA: &str = "ca@acme.com";
const FO: &str = "fo@acme.com"; // finance owner
const FA1: &str = "fa1@acme.com"; // finance admins
const FA2: &str = "fa2@acme.com";
const FM: &str = "fm@acme.com"; // finance member
const FAP: &str = "fap@acme.com"; // finance approver
const SO: &str = "so@acme.com"; // support owner
const SA: &str = "sa@acme.com"; // support admin

fn route(prefix: &str, effect: &str, rule: &str, upstream: &str) -> Value {
    json!({"prefix": prefix, "methods": ["GET", "POST"], "effect": effect, "upstream": upstream, "rule": rule, "waf": "monitor", "rate_per_agent": 50})
}

fn start(dir: &std::path::Path) -> Result<SocketAddr, String> {
    let cfg: SvcConfig = serde_json::from_value(json!({
        "listen": "127.0.0.1:0",
        "state_dir": dir.join("state").to_string_lossy(),
        "console_token_file": dir.join("console.token").to_string_lossy(),
        "company_admins": [CA],
        "agent_prefix_root": "spiffe://acme/agent/",
        "baseline": {"allow_private_upstreams": ["10.20.0.0/24"]}
    }))
    .unwrap();
    Ok(Svc::new(cfg)?.start()?.addr)
}

#[test]
fn v2_projects_service() {
    let dir = tmpdir("v2-projects");
    std::fs::write(dir.join("console.token"), TOKEN).unwrap();
    let a = start(&dir).unwrap();
    let mut o = Out::new();
    let st = |r: &(u16, Value)| r.0;

    // ---- requesting and approving projects
    let fin = json!({"id": "finance", "name": "Finance", "purpose": "invoices and payments", "agent_prefix": "spiffe://acme/agent/finance/", "owner": FO, "admins": [FA1, FA2]});
    let r = call(a, "POST", "/v1/projects", Person(FO), Some(fin));
    o.c("request", "R1", "the owner requests finance", st(&r) == 201 && r.1["state"] == "requested", st(&r));
    let r = call(a, "POST", "/v1/projects", Person(SO), Some(json!({"id": "support", "name": "Support", "agent_prefix": "spiffe://acme/agent/support/", "owner": SO, "admins": [SA]})));
    o.c("request", "R2", "the owner requests support", st(&r) == 201, st(&r));
    let r = call(a, "POST", "/v1/projects", Person(FA1), Some(json!({"id": "finance-ap", "name": "AP", "agent_prefix": "spiffe://acme/agent/finance/ap/", "owner": FA1, "admins": [FA1]})));
    o.c("request", "R3", "an agent prefix inside finance's is refused", st(&r) == 409 && r.1["error"] == "prefix_overlaps", &r.1["error"]);
    let r = call(a, "POST", "/v1/projects", Person(FM), Some(json!({"id": "shadow", "name": "Shadow", "agent_prefix": "spiffe://acme/agent/shadow/", "owner": FO, "admins": [FA1]})));
    o.c("request", "R4", "nobody can request a project in someone else's name", st(&r) == 403, st(&r));
    let r = call(a, "POST", "/v1/projects", Person(FM), Some(json!({"id": "outside", "name": "X", "agent_prefix": "spiffe://other/agent/x/", "owner": FM, "admins": [FM]})));
    o.c("request", "R5", "an agent prefix outside the company's root is refused", st(&r) == 400, &r.1["error"]);
    let r = call(a, "POST", "/v1/projects", Person(FM), Some(json!({"id": "three", "name": "X", "agent_prefix": "spiffe://acme/agent/three/", "owner": FM, "admins": [FM, FA1, FA2]})));
    o.c("request", "R6", "three admins in a request are refused", st(&r) == 400, &r.1["error"]);
    let r = call(a, "GET", "/v1/projects/finance", Person(FM), None);
    o.c("request", "R7", "a requested project is invisible to people not named in it", st(&r) == 404, st(&r));
    let r = call(a, "POST", "/v1/projects/finance/approve", Person(FA1), None);
    o.c("request", "R8", "a named admin can see the request but not approve it", st(&r) == 403, st(&r));
    let r = call(a, "POST", "/v1/projects/support/reject", Person(CA), Some(json!({})));
    o.c("request", "R9", "rejecting needs a reason", st(&r) == 400, &r.1["error"]);
    let r1 = call(a, "POST", "/v1/projects/finance/approve", Person(CA), None);
    let r2 = call(a, "POST", "/v1/projects/support/approve", Person(CA), None);
    o.c("request", "R10", "the company admin approves both", st(&r1) == 200 && r1.1["state"] == "active" && st(&r2) == 200, (st(&r1), st(&r2)));
    let r = call(a, "GET", "/v1/projects", Forged(CA), None);
    o.c("auth", "A1", "naming a person without the console token is refused", st(&r) == 401, st(&r));

    // ---- people (test 19: the admin limit)
    let r = call(a, "POST", "/v1/projects/finance/members", Person(FO), Some(json!({"person": FM, "roles": ["member"]})));
    let r2 = call(a, "POST", "/v1/projects/finance/members", Person(FO), Some(json!({"person": FAP, "roles": ["approver"]})));
    o.c("people", "P1", "the owner adds a member and an approver", st(&r) == 200 && st(&r2) == 200, (st(&r), st(&r2)));
    let r = call(a, "POST", "/v1/projects/finance/members", Person(FO), Some(json!({"person": "fa3@acme.com", "roles": ["project_admin"]})));
    o.c("people", "T19", "a third project admin is refused", st(&r) == 409 && r.1["error"] == "too_many_admins", &r.1["error"]);
    let r = call(a, "POST", "/v1/projects/finance/members", Person(FA1), Some(json!({"person": "x@acme.com", "roles": ["member"]})));
    o.c("people", "P2", "a project admin cannot add people", st(&r) == 403, st(&r));
    let r = call(a, "POST", "/v1/projects/finance/members", Person(FO), Some(json!({"person": "x@acme.com", "roles": ["owner"]})));
    o.c("people", "P3", "nobody becomes owner through the members list", st(&r) == 400, st(&r));
    let r = call(a, "DELETE", "/v1/projects/finance/members/person:fo@acme.com", Person(FO), None);
    o.c("people", "P4", "the owner cannot be removed before ownership moves", st(&r) == 409, &r.1["error"]);

    // ---- test 16: one project is invisible from the other
    let mut leaks = vec![];
    for (who, other) in [(FM, "support"), (FAP, "support"), (FA1, "support"), (SA, "finance"), (SO, "finance")] {
        for p in ["", "/members", "/routes", "/changes", "/releases", "/keys"] {
            let r = call(a, "GET", &format!("/v1/projects/{other}{p}"), Person(who), None);
            if st(&r) != 404 {
                leaks.push(format!("{who} GET {other}{p} -> {}", st(&r)));
            }
        }
        for (m, p, b) in [("POST", "/changes", json!({"diff": [{"add": route("/x", "read", "allow", "api.example.com:443")}]})), ("POST", "/members", json!({"person": who, "roles": ["member"]})), ("POST", "/keys", json!({"scopes": ["read"]})), ("POST", "/archive", json!({}))] {
            let r = call(a, m, &format!("/v1/projects/{other}{p}"), Person(who), Some(b));
            if st(&r) != 404 {
                leaks.push(format!("{who} {m} {other}{p} -> {}", st(&r)));
            }
        }
    }
    o.c("isolation", "T16", "people in one project get 404 for everything of the other (reads and writes)", leaks.is_empty(), &leaks);
    let r = call(a, "GET", "/v1/projects", Person(FM), None);
    let ids: Vec<&str> = r.1["projects"].as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap()).collect();
    o.c("isolation", "T16b", "the project list shows only your own", ids == ["finance"], &ids);
    let r = call(a, "GET", "/v1/projects", Person(CA), None);
    o.c("isolation", "T16c", "a company admin sees all", r.1["projects"].as_array().unwrap().len() == 2, r.1["projects"].as_array().unwrap().len());

    // ---- test 20: changes that loosen need someone other than the author
    let r = call(a, "POST", "/v1/projects/finance/changes", Person(FA1), Some(json!({"diff": [{"add": route("/files", "read", "allow", "api.example.com:443")}], "note": "read invoices"})));
    o.c("changes", "C1", "a project admin proposes a new route: loosens", st(&r) == 201 && r.1["change"]["risk"] == "loosens", (&r.1["change"]["risk"], st(&r)));
    let c1 = r.1["change"]["id"].as_u64().unwrap();
    let r = call(a, "POST", &format!("/v1/projects/finance/changes/{c1}/approve"), Person(FA1), None);
    o.c("changes", "T20", "the author cannot approve their own loosening change", st(&r) == 403, &r.1["message"]);
    let r = call(a, "POST", &format!("/v1/projects/finance/changes/{c1}/approve"), Person(FO), None);
    o.c("changes", "C2", "the owner cannot approve route changes", st(&r) == 403, st(&r));
    let r = call(a, "POST", &format!("/v1/projects/finance/changes/{c1}/approve"), Person(FA2), None);
    o.c("changes", "C3", "the other admin approves: watch-only first", st(&r) == 200 && r.1["change"]["state"] == "watching", &r.1["change"]["state"]);
    let r = call(a, "POST", &format!("/v1/projects/finance/changes/{c1}/enforce"), Person(FA1), None);
    o.c("changes", "C4", "enforcing makes release 1", st(&r) == 200 && r.1["release"] == 1, &r.1["release"]);
    let r = call(a, "GET", "/v1/projects/finance/routes", Person(FM), None);
    o.c("changes", "C5", "members read the live routes", st(&r) == 200 && r.1["routes"].as_array().unwrap().len() == 1 && r.1["release"] == 1, &r.1["release"]);
    let r = call(a, "POST", "/v1/projects/finance/changes", Person(FM), Some(json!({"diff": [{"remove": {"prefix": "/files"}}]})));
    o.c("changes", "C6", "a member cannot propose", st(&r) == 403, st(&r));

    // tightening applies at once, by its author
    let r = call(a, "POST", "/v1/projects/finance/changes", Person(FA1), Some(json!({"diff": [{"replace": {"prefix": "/files", "route": route("/files", "read", "needs_approval", "api.example.com:443")}}]})));
    let c2 = r.1["change"]["id"].as_u64().unwrap();
    let r2 = call(a, "POST", &format!("/v1/projects/finance/changes/{c2}/approve"), Person(FA1), None);
    o.c("changes", "C7", "allow -> needs approval tightens and the author applies it at once (release 2)", r.1["change"]["risk"] == "tightens" && st(&r2) == 200 && r2.1["release"] == 2, (&r.1["change"]["risk"], &r2.1["release"]));

    // ---- test 21: high risk needs a company admin
    let r = call(a, "POST", "/v1/projects/finance/changes", Person(FA1), Some(json!({"diff": [{"add": route("/pay", "money", "needs_approval", "pay.example.com:443")}]})));
    let c3 = r.1["change"]["id"].as_u64().unwrap();
    o.c("changes", "C8", "a money route is high risk", r.1["change"]["risk"] == "high", &r.1["change"]["risk"]);
    let r = call(a, "POST", &format!("/v1/projects/finance/changes/{c3}/approve"), Person(FA2), None);
    o.c("changes", "T21", "the other project admin cannot approve a high-risk change", st(&r) == 403, &r.1["message"]);
    let r = call(a, "POST", &format!("/v1/projects/finance/changes/{c3}/approve"), Person(CA), None);
    let r2 = call(a, "POST", &format!("/v1/projects/finance/changes/{c3}/enforce"), Person(FA2), None);
    o.c("changes", "C9", "a company admin approves, a project admin enforces (release 3)", st(&r) == 200 && r2.1["release"] == 3, (st(&r), &r2.1["release"]));

    // internal upstreams
    let mut refused = vec![];
    for up in ["169.254.169.254:80", "0xa9.0xfe.0xa9.0xfe:80", "[::ffff:10.0.0.1]:80", "metadata.google.internal:80", "127.1:80", "10.20.1.5:80"] {
        let r = call(a, "POST", "/v1/projects/finance/changes", Person(FA1), Some(json!({"diff": [{"add": route("/meta", "read", "allow", up)}]})));
        refused.push((up, st(&r), r.1["error"].as_str().unwrap_or("").to_string()));
    }
    o.c("upstreams", "U1", "internal upstreams are refused when proposed, in every spelling", refused.iter().all(|x| x.1 == 400 && x.2 == "upstream_refused"), &refused);
    let r = call(a, "POST", "/v1/projects/finance/changes", Person(FA1), Some(json!({"diff": [{"add": route("/ledger", "read", "allow", "10.20.0.7:8080")}]})));
    o.c("upstreams", "U2", "an internal address the baseline allows is accepted as high risk", st(&r) == 201 && r.1["change"]["risk"] == "high", &r.1["change"]["risk"]);
    let ledger = r.1["change"]["id"].as_u64().unwrap();
    let r = call(a, "POST", "/v1/projects/finance/changes", Person(FA1), Some(json!({"diff": [{"members_see_bodies": true}]})));
    o.c("changes", "C10", "showing request bodies to members is high risk", r.1["change"]["risk"] == "high", &r.1["change"]["risk"]);

    // stale: two changes on release 3; the second can't go live on top of the first
    let r = call(a, "POST", "/v1/projects/finance/changes", Person(FA1), Some(json!({"diff": [{"replace": {"prefix": "/files", "route": route("/files", "read", "deny", "api.example.com:443")}}]})));
    let cdeny = r.1["change"]["id"].as_u64().unwrap();
    call(a, "POST", &format!("/v1/projects/finance/changes/{cdeny}/approve"), Person(FA2), None);
    let r = call(a, "POST", &format!("/v1/projects/finance/changes/{ledger}/approve"), Person(CA), None);
    o.c("changes", "C11", "a change proposed before another release went live is stale", st(&r) == 409 && r.1["error"] == "stale", &r.1["error"]);

    // rollback to release 1: removes /pay (tightens) and /files deny -> allow (loosens) = loosens
    let r = call(a, "POST", "/v1/projects/finance/releases/1/rollback", Person(FA1), None);
    o.c("changes", "C12", "a rollback is a change like any other, with its risk computed", st(&r) == 201 && r.1["change"]["risk"] == "loosens", &r.1["change"]["risk"]);

    // ---- test 18: project keys stay in their project and never approve
    let r = call(a, "POST", "/v1/projects/finance/keys", Person(FA1), Some(json!({"label": "ci", "scopes": ["read", "propose"], "days": 30})));
    let key = r.1["key"].as_str().unwrap().to_string();
    o.c("keys", "K1", "a project admin creates a key, shown once", st(&r) == 201 && key.starts_with("aineb_pk_"), st(&r));
    let r = call(a, "GET", "/v1/projects/finance/keys", Person(FA1), None);
    o.c("keys", "K2", "the key list never contains the secret", !r.1.to_string().contains(key.rsplit('_').next().unwrap()), r.1["keys"].as_array().unwrap().len());
    let r = call(a, "GET", "/v1/projects/finance/routes", Key(&key), None);
    o.c("keys", "K3", "the key reads its project", st(&r) == 200, st(&r));
    let mut other = vec![];
    for p in ["", "/routes", "/changes", "/members"] {
        other.push(st(&call(a, "GET", &format!("/v1/projects/support{p}"), Key(&key), None)));
    }
    o.c("keys", "T18a", "the key gets 404 for another project", other.iter().all(|s| *s == 404), &other);
    let r = call(a, "POST", "/v1/projects/finance/changes", Key(&key), Some(json!({"diff": [{"remove": {"prefix": "/pay"}}]})));
    let kc = r.1["change"]["id"].as_u64().unwrap_or(0);
    o.c("keys", "K4", "the key proposes a change", st(&r) == 201, st(&r));
    let a1 = st(&call(a, "POST", &format!("/v1/projects/finance/changes/{kc}/approve"), Key(&key), None));
    let a2 = st(&call(a, "POST", "/v1/projects/finance/members", Key(&key), Some(json!({"person": "k@acme.com", "roles": ["member"]}))));
    let a3 = st(&call(a, "POST", "/v1/projects/finance/keys", Key(&key), Some(json!({"scopes": ["read"]}))));
    o.c("keys", "T18b", "the key cannot approve, change people or make keys (403)", [a1, a2, a3] == [403, 403, 403], [a1, a2, a3]);
    let kid = key.split('_').nth(2).unwrap().to_string();
    call(a, "DELETE", &format!("/v1/projects/finance/keys/{kid}"), Person(FO), None);
    let r = call(a, "GET", "/v1/projects/finance/routes", Key(&key), None);
    o.c("keys", "K5", "a revoked key is refused", st(&r) == 401, st(&r));
    let r = call(a, "GET", "/v1/projects/finance/routes", Key(&format!("aineb_pk_{kid}_{}", "0".repeat(64))), None);
    o.c("keys", "K6", "a wrong secret is refused", st(&r) == 401, st(&r));

    // ---- owner transfer and archive
    let r = call(a, "POST", "/v1/projects/finance/owner", Person(FO), Some(json!({"person": FA1})));
    let r2 = call(a, "DELETE", "/v1/projects/finance/members/person:fo@acme.com", Person(FA1), None);
    o.c("people", "P5", "after the owner moves to fa1, fa1 can remove fo", st(&r) == 200 && r.1["owner"] == FA1 && st(&r2) == 200, (st(&r), st(&r2)));
    let r = call(a, "GET", "/v1/projects/finance", Person(FO), None);
    o.c("people", "P6", "the removed person no longer sees the project", st(&r) == 404, st(&r));

    // ---- the log: a restart replays it; a tampered log stops the service
    let before = call(a, "GET", "/v1/projects/finance/routes", Person(FM), None).1;
    let b = start(&dir).unwrap();
    let after = call(b, "GET", "/v1/projects/finance/routes", Person(FM), None).1;
    o.c("log", "L1", "a second instance on the same log sees the same state", before == after && after["release"] == 4, &after["release"]);
    let r = call(a, "POST", "/v1/projects/support/archive", Person(SO), None);
    let r2 = call(a, "POST", "/v1/projects/support/archive", Person(CA), None);
    let r3 = call(a, "POST", "/v1/projects/support/changes", Person(SA), Some(json!({"diff": [{"add": route("/x", "read", "allow", "api.example.com:443")}]})));
    o.c("archive", "AR1", "the owner asks to archive, a company admin archives, nothing changes after", r.1["archive_requested_by"] == SO && r2.1["state"] == "archived" && st(&r3) == 409, (st(&r), &r2.1["state"], st(&r3)));
    let log = dir.join("state/projects.log");
    let text = std::fs::read_to_string(&log).unwrap();
    std::fs::write(&log, text.replacen("\"finance\"", "\"fin4nce\"", 1)).unwrap();
    let e = start(&dir).err().unwrap_or_default();
    o.c("log", "L2", "a tampered log stops the service from starting", e.contains("hash chain is broken"), &e);

    let (p, t) = o.save("v2_projects_results.json", "v2 M1: projects service (isolation, approvals, keys, log)");
    assert_eq!(p, t, "all checks pass");
}
