//! Traffic accounting (phase 21): how much goes through a gateway, in and out, per route, per agent, per decision,
//! and how long requests take. Feeds `GET /v1/traffic` (the console's Traffic page) and
//! `GET /v1/metrics/prometheus` (Prometheus and Grafana).
//!
//! Inbound = what agents send to the gateway (request line, headers, body). Outbound = what the gateway sends back
//! to agents. Upstream sent / received = what the gateway exchanges with the protected service. Per-agent figures are
//! kept for at most `MAX_AGENTS` agents (the rest are summed under "other"), so a flood of new identities cannot grow
//! memory or a Prometheus series count without bound.

use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;

pub const MAX_AGENTS: usize = 500;
pub const MAX_ROUTES: usize = 256;
/// request duration buckets, milliseconds (Prometheus `le` in seconds)
pub const BUCKETS_MS: [u64; 12] = [1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000];

#[derive(Default, Clone, Copy, Debug, PartialEq)]
pub struct Tally {
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub refused: u64,
}
impl Tally {
    fn add(&mut self, b_in: u64, b_out: u64, refused: bool) {
        self.requests += 1;
        self.bytes_in += b_in;
        self.bytes_out += b_out;
        self.refused += refused as u64;
    }
    fn json(&self) -> Value {
        json!({"requests": self.requests, "bytes_in": self.bytes_in, "bytes_out": self.bytes_out, "refused": self.refused})
    }
}

#[derive(Default)]
pub struct Traffic {
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub upstream_sent: AtomicU64,
    pub upstream_received: AtomicU64,
    pub requests: AtomicU64,
    hist: [AtomicU64; BUCKETS_MS.len() + 1],
    sum_us: AtomicU64,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    decisions: BTreeMap<String, u64>,
    routes: BTreeMap<String, Tally>,
    /// agent -> (human, tally)
    agents: HashMap<String, (String, Tally)>,
    other_agents: Tally,
}

/// Bytes an HTTP request or response takes on the wire, near enough: start line, headers, blank line, body.
pub fn wire_size(start_line: usize, headers: &[(String, String)], body: usize) -> u64 {
    (start_line + 2 + headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum::<usize>() + 2 + body) as u64
}

fn refused(decision: &str) -> bool {
    !matches!(decision, "allow" | "would_deny" | "would_hold")
}

impl Traffic {
    pub fn upstream(&self, sent: usize, received: usize) {
        self.upstream_sent.fetch_add(sent as u64, Relaxed);
        self.upstream_received.fetch_add(received as u64, Relaxed);
    }

    /// One request, after the gateway answered it.
    pub fn record(&self, agent: &str, human: &str, route: &str, decision: &str, b_in: u64, b_out: u64, micros: u64) {
        self.requests.fetch_add(1, Relaxed);
        self.bytes_in.fetch_add(b_in, Relaxed);
        self.bytes_out.fetch_add(b_out, Relaxed);
        self.sum_us.fetch_add(micros, Relaxed);
        let ms = micros / 1000;
        let i = BUCKETS_MS.iter().position(|b| ms <= *b).unwrap_or(BUCKETS_MS.len());
        self.hist[i].fetch_add(1, Relaxed);
        let bad = refused(decision);
        let mut g = self.inner.lock().unwrap();
        *g.decisions.entry(decision.to_string()).or_insert(0) += 1;
        let route = if route.is_empty() { "(no route)" } else { route };
        if g.routes.contains_key(route) || g.routes.len() < MAX_ROUTES {
            g.routes.entry(route.to_string()).or_default().add(b_in, b_out, bad);
        }
        let agent = if agent.is_empty() { "(no valid pass)" } else { agent };
        if let Some((_, t)) = g.agents.get_mut(agent) {
            t.add(b_in, b_out, bad);
        } else if g.agents.len() < MAX_AGENTS {
            let mut t = Tally::default();
            t.add(b_in, b_out, bad);
            g.agents.insert(agent.to_string(), (human.to_string(), t));
        } else {
            g.other_agents.add(b_in, b_out, bad);
        }
    }

    fn latency(&self) -> (Vec<(u64, u64)>, u64, u64) {
        let mut cum = 0;
        let mut out = Vec::new();
        for (i, b) in BUCKETS_MS.iter().enumerate() {
            cum += self.hist[i].load(Relaxed);
            out.push((*b, cum));
        }
        let count = cum + self.hist[BUCKETS_MS.len()].load(Relaxed);
        (out, count, self.sum_us.load(Relaxed))
    }

    /// The quantile in milliseconds from the histogram (the upper bound of the bucket it falls in).
    pub fn quantile_ms(&self, q: f64) -> Option<u64> {
        let (b, count, _) = self.latency();
        if count == 0 {
            return None;
        }
        let want = (q * count as f64).ceil() as u64;
        Some(b.iter().find(|(_, c)| *c >= want).map(|(ms, _)| *ms).unwrap_or(BUCKETS_MS[BUCKETS_MS.len() - 1] * 2))
    }

    /// `GET /v1/traffic`: totals, decisions, routes, the busiest agents, latency.
    pub fn json(&self, top: usize) -> Value {
        let g = self.inner.lock().unwrap();
        let mut agents: Vec<(&String, &(String, Tally))> = g.agents.iter().collect();
        agents.sort_by(|a, b| (b.1 .1.bytes_in + b.1 .1.bytes_out).cmp(&(a.1 .1.bytes_in + a.1 .1.bytes_out)).then(a.0.cmp(b.0)));
        let (buckets, count, sum_us) = self.latency();
        json!({
            "requests": self.requests.load(Relaxed),
            "bytes_in": self.bytes_in.load(Relaxed),
            "bytes_out": self.bytes_out.load(Relaxed),
            "upstream_sent": self.upstream_sent.load(Relaxed),
            "upstream_received": self.upstream_received.load(Relaxed),
            "decisions": g.decisions,
            "routes": g.routes.iter().map(|(r, t)| { let mut v = t.json(); v["route"] = json!(r); v }).collect::<Vec<_>>(),
            "agents": agents.iter().take(top).map(|(a, (h, t))| { let mut v = t.json(); v["agent"] = json!(a); v["human"] = json!(h); v }).collect::<Vec<_>>(),
            "agents_tracked": g.agents.len(),
            "other_agents": g.other_agents.json(),
            "latency_ms": {"p50": self.quantile_ms(0.5), "p95": self.quantile_ms(0.95), "p99": self.quantile_ms(0.99),
                           "mean": if count > 0 { Some(sum_us as f64 / count as f64 / 1000.0) } else { None },
                           "buckets": buckets.iter().map(|(ms, c)| json!({"le_ms": ms, "count": c})).collect::<Vec<_>>(), "count": count},
        })
    }

    /// Prometheus text exposition (version 0.0.4). `counters` are the gateway's other counters (name, value).
    pub fn prometheus(&self, gw: &str, counters: &[(String, u64)], gauges: &[(&str, &str, u64)]) -> String {
        let mut s = String::new();
        let l = |extra: &str| if extra.is_empty() { format!("{{gw=\"{}\"}}", esc(gw)) } else { format!("{{gw=\"{}\",{extra}}}", esc(gw)) };
        let help = |s: &mut String, n: &str, t: &str, h: &str| {
            let _ = writeln!(s, "# HELP {n} {h}\n# TYPE {n} {t}");
        };
        help(&mut s, "aineb_traffic_requests_total", "counter", "Requests answered by the gateway.");
        let _ = writeln!(s, "aineb_traffic_requests_total{} {}", l(""), self.requests.load(Relaxed));
        help(&mut s, "aineb_traffic_bytes_total", "counter", "Bytes between agents and the gateway: in = sent by agents, out = sent back to agents.");
        let _ = writeln!(s, "aineb_traffic_bytes_total{} {}", l("direction=\"in\""), self.bytes_in.load(Relaxed));
        let _ = writeln!(s, "aineb_traffic_bytes_total{} {}", l("direction=\"out\""), self.bytes_out.load(Relaxed));
        help(&mut s, "aineb_upstream_bytes_total", "counter", "Bytes between the gateway and the protected service.");
        let _ = writeln!(s, "aineb_upstream_bytes_total{} {}", l("direction=\"sent\""), self.upstream_sent.load(Relaxed));
        let _ = writeln!(s, "aineb_upstream_bytes_total{} {}", l("direction=\"received\""), self.upstream_received.load(Relaxed));
        let g = self.inner.lock().unwrap();
        help(&mut s, "aineb_decisions_total", "counter", "Requests by the gateway's decision.");
        for (d, n) in &g.decisions {
            let _ = writeln!(s, "aineb_decisions_total{} {n}", l(&format!("decision=\"{}\"", esc(d))));
        }
        help(&mut s, "aineb_route_requests_total", "counter", "Requests by route prefix.");
        for (r, t) in &g.routes {
            let _ = writeln!(s, "aineb_route_requests_total{} {}", l(&format!("route=\"{}\"", esc(r))), t.requests);
        }
        help(&mut s, "aineb_route_refused_total", "counter", "Requests refused, held or blocked, by route prefix.");
        for (r, t) in &g.routes {
            let _ = writeln!(s, "aineb_route_refused_total{} {}", l(&format!("route=\"{}\"", esc(r))), t.refused);
        }
        help(&mut s, "aineb_route_bytes_total", "counter", "Bytes by route prefix and direction.");
        for (r, t) in &g.routes {
            let _ = writeln!(s, "aineb_route_bytes_total{} {}", l(&format!("route=\"{}\",direction=\"in\"", esc(r))), t.bytes_in);
            let _ = writeln!(s, "aineb_route_bytes_total{} {}", l(&format!("route=\"{}\",direction=\"out\"", esc(r))), t.bytes_out);
        }
        let mut agents: Vec<_> = g.agents.iter().collect();
        agents.sort_by(|a, b| a.0.cmp(b.0));
        help(&mut s, "aineb_agent_requests_total", "counter", "Requests by agent and the person it acts for.");
        for (a, (h, t)) in &agents {
            let _ = writeln!(s, "aineb_agent_requests_total{} {}", l(&format!("agent=\"{}\",human=\"{}\"", esc(a), esc(h))), t.requests);
        }
        help(&mut s, "aineb_agent_refused_total", "counter", "Requests refused, held or blocked, by agent.");
        for (a, (h, t)) in &agents {
            let _ = writeln!(s, "aineb_agent_refused_total{} {}", l(&format!("agent=\"{}\",human=\"{}\"", esc(a), esc(h))), t.refused);
        }
        help(&mut s, "aineb_agent_bytes_total", "counter", "Bytes by agent and direction.");
        for (a, (h, t)) in &agents {
            let _ = writeln!(s, "aineb_agent_bytes_total{} {}", l(&format!("agent=\"{}\",human=\"{}\",direction=\"in\"", esc(a), esc(h))), t.bytes_in);
            let _ = writeln!(s, "aineb_agent_bytes_total{} {}", l(&format!("agent=\"{}\",human=\"{}\",direction=\"out\"", esc(a), esc(h))), t.bytes_out);
        }
        if g.other_agents.requests > 0 {
            let _ = writeln!(s, "aineb_agent_requests_total{} {}", l("agent=\"(other)\",human=\"\""), g.other_agents.requests);
        }
        drop(g);
        let (buckets, count, sum_us) = self.latency();
        help(&mut s, "aineb_request_duration_seconds", "histogram", "Time from the request read to the answer written, in seconds.");
        for (ms, c) in &buckets {
            let _ = writeln!(s, "aineb_request_duration_seconds_bucket{} {c}", l(&format!("le=\"{}\"", *ms as f64 / 1000.0)));
        }
        let _ = writeln!(s, "aineb_request_duration_seconds_bucket{} {count}", l("le=\"+Inf\""));
        let _ = writeln!(s, "aineb_request_duration_seconds_sum{} {}", l(""), sum_us as f64 / 1e6);
        let _ = writeln!(s, "aineb_request_duration_seconds_count{} {count}", l(""));
        for (name, v) in counters {
            let n = format!("aineb_{name}_total");
            help(&mut s, &n, "counter", "Gateway counter (see GET /v1/metrics).");
            let _ = writeln!(s, "{n}{} {v}", l(""));
        }
        for (name, h, v) in gauges {
            let n = format!("aineb_{name}");
            help(&mut s, &n, "gauge", h);
            let _ = writeln!(s, "{n}{} {v}", l(""));
        }
        s
    }
}

/// Prometheus label value escaping: backslash, double quote, new line. Control characters are dropped.
pub fn esc(v: &str) -> String {
    let mut o = String::with_capacity(v.len());
    for c in v.chars().take(256) {
        match c {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '\n' => o.push_str("\\n"),
            c if c.is_control() => {}
            c => o.push(c),
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn records_and_exposes() {
        let t = Traffic::default();
        t.record("spiffe://a/1", "trial:p", "/files", "allow", 300, 1200, 3_000);
        t.record("spiffe://a/1", "trial:p", "/pay", "approval_required", 500, 80, 40_000);
        t.record("", "", "", "unauthenticated", 200, 60, 500);
        t.upstream(320, 1100);
        let j = t.json(10);
        assert_eq!(j["bytes_in"], 1000);
        assert_eq!(j["bytes_out"], 1340);
        assert_eq!(j["upstream_received"], 1100);
        assert_eq!(j["agents"][0]["agent"], "spiffe://a/1");
        assert_eq!(j["agents"][0]["refused"], 1);
        assert_eq!(j["latency_ms"]["p50"], 5);
        assert_eq!(j["latency_ms"]["p99"], 50);
        let p = t.prometheus("gw\"x", &[("deny".into(), 2)], &[("open_connections", "Open connections.", 3)]);
        assert!(p.contains("aineb_traffic_bytes_total{gw=\"gw\\\"x\",direction=\"in\"} 1000"));
        assert!(p.contains("aineb_route_bytes_total{gw=\"gw\\\"x\",route=\"/pay\",direction=\"in\"} 500"));
        assert!(p.contains("aineb_request_duration_seconds_bucket{gw=\"gw\\\"x\",le=\"+Inf\"} 3"));
        assert!(p.contains("aineb_agent_bytes_total{gw=\"gw\\\"x\",agent=\"(no valid pass)\",human=\"\",direction=\"out\"} 60"));
        assert!(p.contains("aineb_deny_total{gw=\"gw\\\"x\"} 2"));
        assert!(p.contains("aineb_open_connections{gw=\"gw\\\"x\"} 3"));
    }
    #[test]
    fn agents_are_capped() {
        let t = Traffic::default();
        for i in 0..MAX_AGENTS + 20 {
            t.record(&format!("a{i}"), "h", "/r", "allow", 1, 1, 1);
        }
        let j = t.json(5);
        assert_eq!(j["agents_tracked"], MAX_AGENTS);
        assert_eq!(j["other_agents"]["requests"], 20);
    }
}
