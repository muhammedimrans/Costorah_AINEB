//! Phase 21: traffic accounting. Bytes in from agents and out to them, bytes with the protected service, per route,
//! per agent, per decision, request durations; `GET /v1/traffic`, `GET /v1/metrics/prometheus`, and request events
//! that carry their size. Writes results/phase21_traffic_results.json.

mod support;
use aineb_token::canary::hex;
use aineb_token::{issue, Claims};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use support::*;

fn series(text: &str, name_and_labels: &str) -> Option<f64> {
    text.lines().find(|l| l.starts_with(name_and_labels)).and_then(|l| l.rsplit(' ').next()?.parse().ok())
}

#[test]
fn p21_traffic() {
    let mut o = Out::new();
    let svc = SigningKey::from_bytes(&[111; 32]);
    let up = upstream();
    let gw = start_gw(base_cfg("p21", &hex(svc.verifying_key().as_bytes()), "svc", up.addr, None));
    let agent = |n: u8, who: &str| {
        let sk = SigningKey::from_bytes(&[n; 32]);
        let t = now();
        let c = Claims { kid: 1, iss: "svc".into(), aud: "gw".into(), tenant: "acme".into(), agent: format!("spiffe://acme/agent/{n}"), human: who.into(), policy_class: 0, net_class: 0, risk: 0, cnf: sk.verifying_key().to_bytes(), iat: t, exp: t + 280, jti: rnd16() };
        Agent { token: issue(&svc, &c), sk }
    };
    let (a1, a2) = (agent(21, "entra:priya"), agent(22, "entra:sam"));
    let adm = |p: &str| http_json(gw.admin, "GET", p, Some("adm"), &Value::Null);
    let t0 = adm("/v1/traffic").json();
    let g = "counting";
    o.c(g, "T1", "a new gateway has counted nothing", t0["requests"] == 0 && t0["bytes_in"] == 0 && t0["agents"].as_array().map(|a| a.is_empty()) == Some(true), &t0["requests"]);

    let body = vec![b'x'; 4000];
    let mut statuses = Vec::new();
    for _ in 0..5 {
        statuses.push(a1.call(&gw, "GET", "/files/report", b"").status);
    }
    statuses.push(a1.call(&gw, "POST", "/notes", &body).status);
    statuses.push(a2.call(&gw, "GET", "/files/a", b"").status);
    statuses.push(a2.call(&gw, "GET", "/nowhere", b"").status);
    let unauth = raw(gw.addr, &build("GET", "/files/x", &[], b"", true, "application/json")).status;
    let t = adm("/v1/traffic").json();
    let ag = |n: u8| t["agents"].as_array().unwrap().iter().find(|a| a["agent"] == format!("spiffe://acme/agent/{n}")).cloned().unwrap_or(Value::Null);
    o.c(g, "T2", "every answered request is counted, with or without a valid pass", t["requests"] == 9 && statuses.iter().filter(|s| **s == 200).count() == 7 && unauth == 401, (&t["requests"], &statuses, unauth));
    let a1t = ag(21);
    o.c(g, "T3", "inbound counts what the agent sent (the 4000-byte body included); outbound what came back", a1t["requests"] == 6 && a1t["bytes_in"].as_u64().unwrap_or(0) > 4000 && a1t["bytes_out"].as_u64().unwrap_or(0) > 0 && a1t["human"] == "entra:priya", &a1t);
    let sum_in: u64 = t["agents"].as_array().unwrap().iter().map(|a| a["bytes_in"].as_u64().unwrap()).sum();
    o.c(g, "T4", "per-agent bytes add up to the gateway's total", sum_in == t["bytes_in"].as_u64().unwrap(), (sum_in, &t["bytes_in"]));
    let route = |r: &str| t["routes"].as_array().unwrap().iter().find(|x| x["route"] == r).cloned().unwrap_or(Value::Null);
    o.c(g, "T5", "per route: /files, /notes, and refusals without a route", route("/files")["requests"] == 6 && route("/notes")["requests"] == 1 && route("(no route)")["refused"].as_u64().unwrap_or(0) >= 2, (route("/files"), route("(no route)")));
    o.c(g, "T6", "decisions are counted", t["decisions"]["allow"] == 7 && t["decisions"]["unauthenticated"] == 1 && t["decisions"]["deny"] == 1, &t["decisions"]);
    o.c(g, "T7", "bytes with the protected service are counted for requests that reached it", t["upstream_sent"].as_u64().unwrap_or(0) > 4000 && t["upstream_received"].as_u64().unwrap_or(0) > 0, (&t["upstream_sent"], &t["upstream_received"]));
    o.c(g, "T8", "request durations: a histogram and quantiles", t["latency_ms"]["count"] == 9 && t["latency_ms"]["p95"].is_u64(), &t["latency_ms"]["p95"]);
    let m = adm("/v1/metrics").json();
    o.c(g, "T9", "GET /v1/metrics carries the byte totals too", m["bytes_in"] == t["bytes_in"] && m["upstream_bytes_received"] == t["upstream_received"], (&m["bytes_in"], &m["upstream_bytes_received"]));

    let g = "events";
    let ev = adm("/v1/events?kind=request&limit=50").json();
    let post = ev["events"].as_array().unwrap().iter().find(|e| e["method"] == "POST").cloned().unwrap_or(Value::Null);
    o.c(g, "E1", "each request event carries its size in and out, and how long it took", post["bytes_in"].as_u64().unwrap_or(0) > 4000 && post["bytes_out"].as_u64().unwrap_or(0) > 0 && post["ms"].is_u64(), json!({"bytes_in": post["bytes_in"], "bytes_out": post["bytes_out"], "ms": post["ms"]}));

    let g = "prometheus";
    let viewer = "viewer-token-0123456789";
    gw.srv.set_viewer_token(Some(viewer.into()));
    let p = http_json(gw.admin, "GET", "/v1/metrics/prometheus", Some(viewer), &Value::Null);
    let text = p.text();
    let id = &gw.id;
    o.c(g, "P1", "the viewer token reads the Prometheus text format", p.status == 200 && p.h("content-type").is_some_and(|c| c.starts_with("text/plain; version=0.0.4")), (p.status, p.h("content-type").map(String::from)));
    o.c(g, "P2", "traffic in and out, matching /v1/traffic", series(&text, &format!("aineb_traffic_bytes_total{{gw=\"{id}\",direction=\"in\"}}")) == t["bytes_in"].as_f64() && series(&text, &format!("aineb_traffic_requests_total{{gw=\"{id}\"}}")) == Some(9.0), series(&text, &format!("aineb_traffic_bytes_total{{gw=\"{id}\",direction=\"in\"}}")));
    o.c(g, "P3", "per agent (with the person), per route, per decision", text.contains(&format!("aineb_agent_requests_total{{gw=\"{id}\",agent=\"spiffe://acme/agent/21\",human=\"entra:priya\"}} 6")) && text.contains(&format!("aineb_route_requests_total{{gw=\"{id}\",route=\"/files\"}} 6")) && text.contains(&format!("aineb_decisions_total{{gw=\"{id}\",decision=\"allow\"}} 7")), text.lines().filter(|l| l.starts_with("aineb_agent_requests_total")).collect::<Vec<_>>());
    o.c(g, "P4", "a duration histogram with +Inf equal to the count", series(&text, &format!("aineb_request_duration_seconds_bucket{{gw=\"{id}\",le=\"+Inf\"}}")) == Some(9.0) && series(&text, &format!("aineb_request_duration_seconds_count{{gw=\"{id}\"}}")) == Some(9.0), series(&text, &format!("aineb_request_duration_seconds_count{{gw=\"{id}\"}}")));
    o.c(g, "P5", "the gateway's other counters and gauges are there", text.contains("# TYPE aineb_no_route_total counter") && text.contains(&format!("aineb_open_connections{{gw=\"{id}\"}}")) && text.contains(&format!("aineb_fenced{{gw=\"{id}\"}} 0")) && text.contains("aineb_approvals_pending"), text.lines().filter(|l| l.starts_with("aineb_fenced") || l.starts_with("aineb_open")).collect::<Vec<_>>());
    // every sample line parses as name{labels} value
    let bad: Vec<&str> = text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()).filter(|l| l.rsplit_once(' ').map(|(n, v)| v.parse::<f64>().is_err() || !n.starts_with("aineb_")).unwrap_or(true)).collect();
    o.c(g, "P6", "every line is valid exposition format", bad.is_empty(), bad);
    let none = http_json(gw.admin, "GET", "/v1/metrics/prometheus", None, &Value::Null).status;
    o.c(g, "P7", "without a token: 401", none == 401, none);

    let (pp, tt) = o.save("phase21_traffic_results.json", "Phase 21 traffic: bytes in and out, per agent and route, Prometheus");
    assert_eq!(pp, tt);
}
