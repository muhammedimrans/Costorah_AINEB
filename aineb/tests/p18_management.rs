//! Phase 18: the gateway's management API (/v1 on the admin port). Roles, the event log and stream, reversible
//! blocks (persisted, fail-closed), the approvals inbox (only an approver's signature approves), session reset,
//! and configuration validate/apply with hot reload, version checks and restart-only fields.
//! Writes results/phase18_management_results.json.

mod support;
use aineb_token::audit::{verify_log, Record, SignedCheckpoint};
use aineb_token::canary::hex;
use aineb_token::client::approval_header;
use aineb_token::taint::{sign_approval, ApprovalBody};
use aineb_token::{issue, Claims};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use support::*;

const VIEWER: &str = "viewer-token-0123456789";

fn admin(gw: &Gw, method: &str, path: &str, body: &Value) -> Resp {
    http_json(gw.admin, method, path, Some("adm"), body)
}
fn viewer(gw: &Gw, method: &str, path: &str, body: &Value) -> Resp {
    http_json(gw.admin, method, path, Some(VIEWER), body)
}
fn unhex<const N: usize>(s: &str) -> [u8; N] {
    let mut o = [0u8; N];
    for i in 0..N {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    o
}
/// The approver's phone: sign exactly the pending entry's session, action and taint state.
fn sign_pending(sk: &SigningKey, name: &str, p: &Value) -> String {
    let b = ApprovalBody { approver: name.into(), session: unhex(p["session"].as_str().unwrap()), action_hash: unhex(p["action_hash"].as_str().unwrap()), taint_epoch: p["taint_epoch"].as_u64().unwrap(), exp: now() + 120, nonce: rnd16() };
    approval_header(&sign_approval(sk, &b))
}
fn events(gw: &Gw, q: &str) -> Vec<Value> {
    admin(gw, "GET", &format!("/v1/events?{q}"), &Value::Null).json()["events"].as_array().cloned().unwrap_or_default()
}

#[test]
fn phase18_management() {
    let mut o = Out::new();
    let svc = SigningKey::from_bytes(&[81; 32]);
    let approver = SigningKey::from_bytes(&[82; 32]);
    let stranger = SigningKey::from_bytes(&[83; 32]);
    let up = upstream();
    let mut cfg = base_cfg("p18", &hex(svc.verifying_key().as_bytes()), "svc", up.addr, None);
    for r in cfg.routes.iter_mut() {
        if r.prefix == "/page" {
            r.response_untrusted = true; // reading a web page marks the session
        }
    }
    cfg.approvers = vec![aineb_token::server::ApproverCfg { name: "priya-phone".into(), pubkey: hex(approver.verifying_key().as_bytes()) }];
    cfg.nonce_store.password = Some("hunter2-redis".into());
    cfg.management.max_streams = 2;
    let cfg_dir = tmpdir("p18-config");
    let cfg_file = cfg_dir.join("gateway.json");
    std::fs::write(&cfg_file, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o600)).unwrap(); // it holds the Redis password
    }
    let jtis: Vec<[u8; 16]> = (0..8).map(|_| rnd16()).collect();
    let mk = |n: u8, human: &str| {
        let sk = SigningKey::from_bytes(&[n; 32]);
        let t = now();
        let c = Claims { kid: 1, iss: "svc".into(), aud: "gw".into(), tenant: "acme".into(), agent: format!("spiffe://acme/agent/{n}"), human: human.into(), policy_class: 0, net_class: 0, risk: 0, cnf: sk.verifying_key().to_bytes(), iat: t, exp: t + 280, jti: jtis[n as usize % 8] };
        Agent { token: issue(&svc, &c), sk }
    };
    let gw = start_gw(cfg.clone());
    gw.srv.set_viewer_token(Some(VIEWER.into()));
    gw.srv.set_config_path(cfg_file.to_str().unwrap());

    // ------------------------------------------------------------ roles
    let g = "roles";
    let h_v = viewer(&gw, "GET", "/v1/health", &Value::Null);
    let w_v = viewer(&gw, "POST", "/v1/blocks", &json!({"kind":"agent","subject":"spiffe://acme/agent/9"}));
    let none = http_json(gw.admin, "GET", "/v1/health", None, &Value::Null);
    let wrong = http_json(gw.admin, "GET", "/v1/health", Some("viewer-token-0123456780"), &Value::Null);
    let legacy = viewer(&gw, "GET", "/metrics", &Value::Null);
    o.c(g, "R1", "the viewer token reads /v1 (health)", h_v.status == 200 && h_v.json()["status"] == "ok", h_v.status);
    o.c(g, "R2", "the viewer token cannot change anything (POST /v1/blocks -> 403)", w_v.status == 403 && w_v.json()["error"] == "forbidden", (w_v.status, w_v.text()));
    o.c(g, "R3", "no token, or a wrong one: 401", none.status == 401 && wrong.status == 401, (none.status, wrong.status));
    o.c(g, "R4", "the pre-phase-18 admin routes stay admin-only (viewer on /metrics -> 401)", legacy.status == 401, legacy.status);
    gw.srv.set_viewer_token(Some("adm".into()));
    let same = http_json(gw.admin, "POST", "/v1/blocks", Some("adm"), &json!({"kind":"agent","subject":"spiffe://acme/agent/9","ttl_secs":1}));
    o.c(g, "R5", "a viewer token equal to the admin token is ignored (it would otherwise make admin read-only or viewer all-powerful)", same.status == 201, same.status);
    gw.srv.set_viewer_token(Some(VIEWER.into()));
    let h = admin(&gw, "GET", "/v1/health", &Value::Null).json();
    o.c(g, "R6", "health reports revocation, nonce store, WAF, audit, blocks, approvals, config version", ["revocation", "nonce_store", "waf", "audit", "blocks", "approvals_pending", "config_version", "uptime_secs"].iter().all(|k| !h[k].is_null()), h.to_string());

    // ------------------------------------------------------------ events
    let g = "events";
    let a1 = mk(1, "entra:priya");
    let seq0 = admin(&gw, "GET", "/v1/health", &Value::Null).json()["events_last_seq"].as_u64().unwrap();
    let r = a1.call(&gw, "GET", "/files/q3.pdf?token=sk_live_should_not_appear", b"");
    let bad_tok = raw(gw.addr, &build("GET", "/files/x", &[("x-agent-token".into(), "garbage".into())], b"", true, "application/json"));
    let ev = events(&gw, &format!("since={seq0}"));
    let allow = ev.iter().find(|e| e["decision"] == "allow");
    o.c(g, "E1", "an allowed request is an event: agent, human, route, method, status", r.status == 200 && allow.is_some_and(|e| e["agent"] == "spiffe://acme/agent/1" && e["human"] == "entra:priya" && e["route"] == "/files" && e["status"] == 200), allow);
    o.c(g, "E2", "the event carries the path without its query string (no secrets from URLs in the stream)", allow.is_some_and(|e| e["path"] == "/files/q3.pdf") && !ev.iter().any(|e| e.to_string().contains("sk_live")), allow.map(|e| e["path"].clone()));
    let un = ev.iter().find(|e| e["decision"] == "unauthenticated");
    o.c(g, "E3", "a refused credential is an event with its reason", bad_tok.status == 401 && un.is_some_and(|e| !e["reason"].as_str().unwrap_or("").is_empty()), un);
    let f = events(&gw, &format!("since={seq0}&decision=unauthenticated"));
    o.c(g, "E4", "events filter by decision", !f.is_empty() && f.iter().all(|e| e["decision"] == "unauthenticated"), f.len());

    // stream: live delivery, resume after an id, and the stream cap
    let open_stream = |q: &str, last: Option<u64>| -> TcpStream {
        let mut s = TcpStream::connect(gw.admin).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let li = last.map(|l| format!("Last-Event-ID: {l}\r\n")).unwrap_or_default();
        write!(s, "GET /v1/events/stream{q} HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer {VIEWER}\r\n{li}\r\n").unwrap();
        s
    };
    let read_until = |s: &TcpStream, want: &str| -> (bool, Vec<String>) {
        let mut rd = BufReader::new(s.try_clone().unwrap());
        let mut lines = Vec::new();
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(5) {
            let mut l = String::new();
            if rd.read_line(&mut l).unwrap_or(0) == 0 {
                break;
            }
            let hit = l.contains(want);
            lines.push(l.trim_end().to_string());
            if hit {
                return (true, lines);
            }
        }
        (false, lines)
    };
    let s1 = open_stream("?kind=request", None);
    std::thread::sleep(Duration::from_millis(150));
    let _ = a1.call(&gw, "GET", "/files/live-one", b"");
    let (got, lines) = read_until(&s1, "/files/live-one");
    o.c(g, "E5", "the event stream (SSE) delivers a new request within seconds", got && lines.iter().any(|l| l.starts_with("event: request")) && lines[0].contains("200"), lines.iter().take(3).collect::<Vec<_>>());
    let last = admin(&gw, "GET", "/v1/health", &Value::Null).json()["events_last_seq"].as_u64().unwrap();
    let _ = a1.call(&gw, "GET", "/files/after-reconnect", b"");
    let s2 = open_stream("", Some(last));
    let (got2, _) = read_until(&s2, "/files/after-reconnect");
    o.c(g, "E6", "a reconnecting stream resumes after Last-Event-ID (nothing missed)", got2, last);
    let s3 = open_stream("", None);
    let (cap, l3) = read_until(&s3, "too_many_streams");
    o.c(g, "E7", "streams are capped (max_streams = 2: the third gets 429)", cap && l3[0].contains("429"), l3.first());
    drop((s1, s2, s3));

    // ------------------------------------------------------------ blocks
    let g = "blocks";
    let a2 = mk(2, "entra:sam");
    let ok_before = a1.call(&gw, "GET", "/files/a", b"").status;
    let add = admin(&gw, "POST", "/v1/blocks", &json!({"kind":"agent","subject":"spiffe://acme/agent/1","reason":"incident 42"}));
    let blocked = a1.call(&gw, "GET", "/files/a", b"");
    let other = a2.call(&gw, "GET", "/files/a", b"");
    let ag = admin(&gw, "GET", "/v1/agents", &Value::Null).json();
    let a1row = ag["agents"].as_array().unwrap().iter().find(|a| a["agent"] == "spiffe://acme/agent/1").cloned().unwrap_or_default();
    o.c(g, "B1", "blocking an agent refuses its next request at once (401, reason BlockedAgent in the events)", ok_before == 200 && add.status == 201 && blocked.status == 401, (add.status, blocked.status));
    let bev = events(&gw, "decision=blocked");
    o.c(g, "B2", "the refusal is an event with decision blocked", bev.iter().any(|e| e["agent"] == "spiffe://acme/agent/1" && e["reason"] == "BlockedAgent"), bev.last());
    o.c(g, "B3", "other agents are unaffected", other.status == 200, other.status);
    o.c(g, "B4", "the agents list shows the block and the agent's decision counts", a1row["blocked"]["reason"] == "incident 42" && a1row["decisions"]["allow"].as_u64().unwrap_or(0) >= 3 && a1row["decisions"]["blocked"].as_u64().unwrap_or(0) >= 1, a1row["decisions"].clone());
    let del = admin(&gw, "DELETE", "/v1/blocks?kind=agent&subject=spiffe%3A%2F%2Facme%2Fagent%2F1", &Value::Null);
    let after = a1.call(&gw, "GET", "/files/a", b"");
    o.c(g, "B5", "unblocking restores access (reversible, unlike revocation)", del.status == 200 && after.status == 200, (del.status, after.status));
    let hb = admin(&gw, "POST", "/v1/blocks", &json!({"kind":"human","subject":"entra:sam"}));
    let sam = a2.call(&gw, "GET", "/files/a", b"");
    let _ = admin(&gw, "DELETE", "/v1/blocks?kind=human&subject=entra%3Asam", &Value::Null);
    o.c(g, "B6", "blocking a person refuses every agent acting for them", hb.status == 201 && sam.status == 401, sam.status);
    let cb = admin(&gw, "POST", "/v1/blocks", &json!({"kind":"credential","subject":hex(&jtis[2]),"ttl_secs":2}));
    let c1 = a2.call(&gw, "GET", "/files/a", b"").status;
    std::thread::sleep(Duration::from_millis(2300));
    let c2 = a2.call(&gw, "GET", "/files/a", b"").status;
    o.c(g, "B7", "a credential block (by jti) with a time limit refuses, then lapses by itself", cb.status == 201 && c1 == 401 && c2 == 200, (cb.status, c1, c2));
    let bads = [
        json!({"kind":"group","subject":"x"}),
        json!({"kind":"credential","subject":"ABCDEF0123456789abcdef0123456789"}),
        json!({"kind":"agent","subject":""}),
        json!({"kind":"agent","subject":"a\nb"}),
        json!({"kind":"agent","subject":"x","ttl_secs":0}),
        json!({"kind":"agent","subject":"x","ttl_secs":99999999999u64}),
    ];
    let codes: Vec<u16> = bads.iter().map(|b| admin(&gw, "POST", "/v1/blocks", b).status).collect();
    o.c(g, "B8", "malformed blocks are refused (unknown kind, bad jti, empty or control characters, bad ttl)", codes.iter().all(|c| *c == 400), codes);
    let pb = admin(&gw, "POST", "/v1/blocks", &json!({"kind":"agent","subject":"spiffe://acme/agent/3","reason":"kept across restarts"}));
    o.c(g, "B9", "blocks are written to the state directory before they take effect", pb.status == 201 && std::fs::read_to_string(format!("{}/blocks.json", cfg.audit_dir)).unwrap_or_default().contains("kept across restarts"), pb.status);

    // ------------------------------------------------------------ approvals inbox
    let g = "approvals";
    let a4 = mk(4, "entra:priya");
    let page = a4.call(&gw, "GET", "/page/news", b"");
    let pay_body = br#"{"to":"ACME Supplies","amount_eur":1200}"#;
    let p1 = a4.call(&gw, "POST", "/pay/invoice-77", pay_body);
    let p1b = a4.call(&gw, "POST", "/pay/invoice-77", pay_body);
    let aid = p1.json()["approval_id"].as_str().unwrap_or("").to_string();
    o.c(g, "A1", "after outside content, a payment is held: 403 approval_required with an inbox id", page.status == 200 && p1.status == 403 && p1.json()["error"] == "approval_required" && aid.len() == 24, (p1.status, p1.text()));
    o.c(g, "A2", "retries of the same action are one inbox entry", p1b.json()["approval_id"] == aid.as_str(), p1b.json()["approval_id"].clone());
    let list = viewer(&gw, "GET", "/v1/approvals?status=pending", &Value::Null).json();
    let ent = list["approvals"].as_array().unwrap().iter().find(|e| e["id"] == aid.as_str()).cloned().unwrap_or_default();
    o.c(g, "A3", "the inbox shows who, what, and the request body the approver is approving", ent["agent"] == "spiffe://acme/agent/4" && ent["human"] == "entra:priya" && ent["route"] == "/pay" && ent["effect"] == "money" && ent["body_preview"].as_str().unwrap_or("").contains("1200") && list["approvers"][0] == "priya-phone", ent.to_string());
    let nosig = admin(&gw, "POST", &format!("/v1/approvals/{aid}/approve"), &json!({}));
    let strange = admin(&gw, "POST", &format!("/v1/approvals/{aid}/approve"), &json!({"approval": sign_pending(&stranger, "priya-phone", &ent)}));
    let mut wrong_ent = ent.clone();
    wrong_ent["action_hash"] = json!(hex(&[7u8; 32]));
    let wrong_act = admin(&gw, "POST", &format!("/v1/approvals/{aid}/approve"), &json!({"approval": sign_pending(&approver, "priya-phone", &wrong_ent)}));
    let by_viewer = viewer(&gw, "POST", &format!("/v1/approvals/{aid}/approve"), &json!({"approval": sign_pending(&approver, "priya-phone", &ent)}));
    let still = a4.call(&gw, "POST", "/pay/invoice-77", pay_body);
    o.c(g, "A4", "the admin token alone cannot approve: no signature -> 400", nosig.status == 400, nosig.status);
    o.c(g, "A5", "a signature from a key that is not the approver's -> 403 approval_rejected (BadSig)", strange.status == 403 && strange.json()["detail"] == "BadSig", strange.text());
    o.c(g, "A6", "the approver's signature over a different action -> 403 (WrongAction)", wrong_act.status == 403 && wrong_act.json()["detail"] == "WrongAction", wrong_act.text());
    o.c(g, "A7", "the viewer cannot submit approvals, and nothing above approved the payment", by_viewer.status == 403 && still.status == 403, (by_viewer.status, still.status));
    let ok = admin(&gw, "POST", &format!("/v1/approvals/{aid}/approve"), &json!({"approval": sign_pending(&approver, "priya-phone", &ent)}));
    let n_before = up.seen.lock().unwrap().iter().filter(|(p, _, _)| p.contains("/pay/invoice-77")).count();
    let paid = a4.call(&gw, "POST", "/pay/invoice-77", pay_body);
    let again = a4.call(&gw, "POST", "/pay/invoice-77", pay_body);
    let n_after = up.seen.lock().unwrap().iter().filter(|(p, _, _)| p.contains("/pay/invoice-77")).count();
    let used = admin(&gw, "GET", &format!("/v1/approvals/{aid}"), &Value::Null).json();
    o.c(g, "A8", "the approver's signature approves; the agent's retry goes through without carrying anything", ok.status == 200 && ok.json()["decided_by"] == "priya-phone" && paid.status == 200 && n_after == n_before + 1, (ok.status, paid.status, n_before, n_after));
    o.c(g, "A9", "an approval is used once: the next identical payment needs a new one", used["status"] == "used" && again.status == 403 && again.json()["approval_id"].as_str().is_some_and(|x| x != aid), (used["status"].clone(), again.status));
    let other_body = br#"{"to":"Unknown Ltd","amount_eur":99000}"#;
    let p2 = a4.call(&gw, "POST", "/pay/invoice-78", other_body);
    let id2 = p2.json()["approval_id"].as_str().unwrap_or("").to_string();
    let den = admin(&gw, "POST", &format!("/v1/approvals/{id2}/deny"), &json!({"reason":"not our supplier"}));
    let p2b = a4.call(&gw, "POST", "/pay/invoice-78", other_body);
    let ent2 = admin(&gw, "GET", &format!("/v1/approvals/{id2}"), &Value::Null).json();
    let late = admin(&gw, "POST", &format!("/v1/approvals/{id2}/approve"), &json!({"approval": sign_pending(&approver, "priya-phone", &ent2)}));
    o.c(g, "A10", "a denial refuses the agent's retries (403 approval_denied), and cannot be turned into an approval", den.status == 200 && p2b.status == 403 && p2b.json()["error"] == "approval_denied" && late.status == 409, (den.status, p2b.status, late.status));

    // ------------------------------------------------------------ session reset
    let g = "sessions";
    let a5 = mk(5, "entra:priya");
    let _ = a5.call(&gw, "GET", "/page/x", b"");
    let held = a5.call(&gw, "POST", "/pay/a", b"{}").status;
    let sess = admin(&gw, "GET", "/v1/agents", &Value::Null).json()["agents"].as_array().unwrap().iter().find(|a| a["agent"] == "spiffe://acme/agent/5").map(|a| (a["session"].clone(), a["session_state"].clone())).unwrap_or_default();
    let rs_v = viewer(&gw, "POST", "/v1/sessions/reset", &json!({"session": sess.0}));
    let rs = admin(&gw, "POST", "/v1/sessions/reset", &json!({"session": sess.0}));
    let freed = a5.call(&gw, "POST", "/pay/a", b"{}").status;
    o.c(g, "S1", "the agents list shows the session's taint state", sess.1["untrusted_seen"] == true && sess.1["mode"] == "open", sess.1.clone());
    o.c(g, "S2", "an administrator (not the viewer) can clear a session's taint; it is audited", held == 403 && rs_v.status == 403 && rs.status == 200 && freed == 200, (held, rs_v.status, rs.status, freed));

    // ------------------------------------------------------------ configuration
    let g = "config";
    let c = viewer(&gw, "GET", "/v1/config", &Value::Null).json();
    let v0 = c["version"].as_str().unwrap_or("").to_string();
    o.c(g, "C1", "GET /v1/config: the running configuration with a version; the Redis password is redacted", v0.len() == 24 && c["config"]["nonce_store"]["password"] == "<redacted>" && !c.to_string().contains("hunter2"), (v0.clone(), c["config"]["nonce_store"].clone()));
    let mut bad_eff = c["config"].clone();
    bad_eff["routes"][0]["effect"] = json!("teleport");
    let vb = admin(&gw, "POST", "/v1/config/validate", &json!({"config": bad_eff}));
    o.c(g, "C2", "validate refuses an invalid configuration with the start-up error message", vb.status == 400 && vb.json()["detail"].as_str().unwrap_or("").contains("unknown effect teleport"), vb.text());
    let mut listen = c["config"].clone();
    listen["listen"] = json!("127.0.0.1:1");
    listen["limits"]["max_conns"] = json!(7);
    let vr = admin(&gw, "POST", "/v1/config/validate", &json!({"config": listen}));
    let fields: Vec<String> = vr.json()["fields"].as_array().map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect()).unwrap_or_default();
    o.c(g, "C3", "fields that need a restart are named and refused (listen, limits.max_conns)", vr.status == 409 && fields.contains(&"listen".to_string()) && fields.contains(&"limits.max_conns".to_string()), fields);
    let mut aud = c["config"].clone();
    aud["route_policies"] = json!([{"prefix": "/files", "audience": "files-api"}]);
    let va = admin(&gw, "POST", "/v1/config/validate", &json!({"config": aud}));
    o.c(g, "C4", "a new token audience needs a restart (it is checked before any route)", va.status == 409, va.text());
    let mut add = c["config"].clone();
    add["routes"].as_array_mut().unwrap().push(json!({"prefix": "/reports", "methods": ["GET"], "effect": "read"}));
    add["limits"]["per_agent_rps"] = json!(1000);
    let before = a1.call(&gw, "GET", "/reports/q4", b"").status;
    let vok = admin(&gw, "POST", "/v1/config/validate", &json!({"config": add}));
    let no_ver = admin(&gw, "POST", "/v1/config/apply", &json!({"config": add}));
    let stale = admin(&gw, "POST", "/v1/config/apply", &json!({"config": add, "if_version": "000000000000000000000000"}));
    let by_v = viewer(&gw, "POST", "/v1/config/apply", &json!({"config": add, "if_version": v0}));
    o.c(g, "C5", "validate shows the change (route added, rate changed) without applying it", vok.status == 200 && vok.json()["changes"]["routes"]["added"][0] == "/reports" && vok.json()["changes"]["other"][0] == "limits.per_agent_rps" && before == 404, vok.text());
    o.c(g, "C6", "apply needs the version it was based on (none: 400, stale: 409 version_conflict); the viewer cannot apply", no_ver.status == 400 && stale.status == 409 && stale.json()["error"] == "version_conflict" && by_v.status == 403, (no_ver.status, stale.status, by_v.status));

    // hot reload under load: requests keep succeeding while configurations are applied
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (st2, a1c, gwa, gwid) = (stop.clone(), a1.clone(), gw.addr, gw.id.clone());
    let load = std::thread::spawn(move || {
        let (mut ok, mut n) = (0, 0);
        while !st2.load(std::sync::atomic::Ordering::SeqCst) {
            let r = raw(gwa, &build("GET", "/files/load", &a1c.headers(&gwid, "GET", "/files/load", b""), b"", true, "application/json"));
            n += 1;
            ok += (r.status == 200) as u32;
        }
        (ok, n)
    });
    let applied = admin(&gw, "POST", "/v1/config/apply", &json!({"config": add, "if_version": v0}));
    let v1 = applied.json()["version"].as_str().unwrap_or("").to_string();
    let mut flips = 0;
    let mut ver = v1.clone();
    for i in 0..10 {
        std::thread::sleep(Duration::from_millis(40)); // let requests run between applies
        let mut x = add.clone();
        x["verbose_errors"] = json!(i % 2 == 0);
        let r = admin(&gw, "POST", "/v1/config/apply", &json!({"config": x, "if_version": ver}));
        if r.status == 200 {
            flips += 1;
            ver = r.json()["version"].as_str().unwrap().to_string();
        }
    }
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let (ok_n, n) = load.join().unwrap();
    let after = a1.call(&gw, "GET", "/reports/q4", b"").status;
    o.c(g, "C7", "apply takes effect at once: a new route answers without a restart", applied.status == 200 && after == 200 && v1 != v0, (applied.status, after));
    o.c(g, "C8", "requests during 11 live applies all succeed (each request uses one configuration snapshot)", flips == 10 && n > 20 && ok_n == n, (flips, ok_n, n));
    let on_disk: Value = serde_json::from_slice(&std::fs::read(&cfg_file).unwrap()).unwrap();
    let prev = std::fs::read(format!("{}.prev", cfg_file.display())).is_ok();
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(&cfg_file).unwrap().permissions().mode() & 0o777
    };
    o.c(g, "C9", "the applied configuration is written to the gateway's config file (with .prev), keeping the real Redis password and the file's owner-only mode", on_disk["routes"].as_array().unwrap().iter().any(|r| r["prefix"] == "/reports") && on_disk["nonce_store"]["password"] == "hunter2-redis" && prev && mode == 0o600, (on_disk["nonce_store"].clone(), format!("{mode:o}")));
    // taint survives an apply; approvers reload
    let a6 = mk(6, "entra:priya");
    let _ = a6.call(&gw, "GET", "/page/y", b"");
    let cur = admin(&gw, "GET", "/v1/config", &Value::Null).json();
    let mut no_appr = cur["config"].clone();
    no_appr["approvers"] = json!([]);
    let ap2 = admin(&gw, "POST", "/v1/config/apply", &json!({"config": no_appr, "if_version": cur["version"]}));
    let held6 = a6.call(&gw, "POST", "/pay/z", b"{}");
    let ent6 = admin(&gw, "GET", &format!("/v1/approvals/{}", held6.json()["approval_id"].as_str().unwrap_or("x")), &Value::Null).json();
    let rej = admin(&gw, "POST", &format!("/v1/approvals/{}/approve", ent6["id"].as_str().unwrap_or("x")), &json!({"approval": sign_pending(&approver, "priya-phone", &ent6)}));
    o.c(g, "C10", "a session's taint survives a configuration apply (the payment is still held)", ap2.status == 200 && held6.status == 403 && held6.json()["error"] == "approval_required", held6.status);
    o.c(g, "C11", "removing an approver takes effect at once: their signature is now refused (UnknownApprover)", rej.status == 403 && rej.json()["detail"] == "UnknownApprover", rej.text());

    // ------------------------------------------------------------ audit + admin events
    let g = "audit";
    let adm_ev = events(&gw, "kind=admin&limit=5000");
    let kinds: Vec<String> = adm_ev.iter().map(|e| e["decision"].as_str().unwrap_or("").to_string()).collect();
    o.c(g, "U1", "administrator actions are events (block, unblock, approve, deny, reset, apply)", ["block.add", "block.remove", "approval.approve", "approval.deny", "approval.reject", "session.reset", "config.apply"].iter().all(|k| kinds.iter().any(|x| x == k)), kinds.iter().collect::<std::collections::BTreeSet<_>>());
    let pk = gw_admin(&gw, "GET", "/audit/pubkey").json();
    let ex = gw_admin(&gw, "GET", "/audit/export").json();
    let vk = VerifyingKey::from_bytes(&aineb_token::tlog::unhex32(pk["pubkey"].as_str().unwrap()).unwrap()).unwrap();
    let recs: Vec<Record> = serde_json::from_value(ex["records"].clone()).unwrap();
    let cps: Vec<SignedCheckpoint> = serde_json::from_value(ex["checkpoints"].clone()).unwrap();
    let mg = recs.iter().filter(|r| r.action.starts_with("mgmt.")).count();
    o.c(g, "U2", "they are in the signed audit log too, and the log verifies", verify_log(&vk, &recs, &cps).is_ok() && mg >= 10, (mg, recs.len()));

    // ------------------------------------------------------------ restart: blocks persist, corrupt file fails closed
    let g = "restart";
    let a3 = mk(3, "entra:li");
    gw.srv.stop();
    drop(gw);
    let gw2 = start_gw(cfg.clone());
    let r3 = a3.call(&gw2, "GET", "/files/a", b"");
    o.c(g, "P1", "blocks survive a restart (the agent blocked before is still refused)", r3.status == 401, r3.status);
    gw2.srv.stop();
    drop(gw2);
    std::fs::write(format!("{}/blocks.json", cfg.audit_dir), b"[{\"kind\":\"agent\"").unwrap();
    let e = aineb_token::server::Server::start(cfg.clone(), aineb_token::server::Secrets { audit_sk: [51; 32], mac_key: [52; 32], canary_key: [53; 32], honey_key: [54; 32], admin_token: "adm".into() }).err();
    o.c(g, "P2", "a blocks file that cannot be read stops the start (blocks are never silently lost)", e.as_deref().is_some_and(|m| m.contains("blocks.json")), e);
    let mut off = cfg.clone();
    off.management.config_apply = false;
    off.audit_dir = tmpdir("p18-off").to_string_lossy().to_string();
    let gw3 = start_gw(off);
    let c3 = admin(&gw3, "GET", "/v1/config", &Value::Null).json();
    let dis = admin(&gw3, "POST", "/v1/config/apply", &json!({"config": c3["config"], "if_version": c3["version"]}));
    o.c(g, "P3", "management.config_apply = false refuses apply (configuration only through signed releases)", dis.status == 403 && dis.json()["error"] == "config_apply_disabled" && c3["apply_enabled"] == false, dis.status);

    let (p, t) = o.save("phase18_management_results.json", "Phase 18 gateway management API");
    assert_eq!(p, t);
}
