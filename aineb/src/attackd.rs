//! Attack runner as a service (phase 20): the live synthetic attacker (attack.rs) behind a small admin API, so the
//! console can run a round on demand, see scheduled rounds, and read every outcome and alert.
//!
//!   GET  /v1/health        target, schedule, whether a round is running, the last round's summary
//!   GET  /v1/runs          round summaries, newest first (kept in memory and in the history file)
//!   GET  /v1/runs/{id}     one round: every attack, its answer and verdict, alerts
//!   POST /v1/run           run a round now (admin; one at a time: 409 while one runs)
//!
//! Bearer tokens as everywhere else: admin, or an optional read-only viewer. Loopback unless allowed otherwise.
//! The attacker only ever holds its canary credential (re-read from file every round), never a signing key.

use crate::attack::{AgenticCfg, AttackConfig, Attacker};
use crate::httpx::{read_request, write_response, Limits, Request};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io::{BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const KEEP: usize = 200;

pub struct AttackService {
    at: Mutex<Attacker>,
    agentic: Option<AgenticCfg>,
    target: String,
    gw_id: String,
    runs: Mutex<VecDeque<Value>>,
    running: AtomicBool,
    next: AtomicU64,
    token: String,
    viewer: Option<String>,
    history: Option<std::path::PathBuf>,
    interval: u64,
    stop: AtomicBool,
}

pub struct Handle {
    pub addr: SocketAddr,
    pub svc: Arc<AttackService>,
}
impl Handle {
    pub fn stop(&self) {
        self.svc.stop.store(true, SeqCst);
        let _ = TcpStream::connect(self.addr);
    }
}

fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut d = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().min(b.len()) {
        d |= a[i] ^ b[i];
    }
    d == 0
}

pub struct ServeCfg {
    pub listen: String,
    pub token: String,
    pub viewer: Option<String>,
    pub allow_remote: bool,
    /// seconds between scheduled rounds; 0 = only on demand
    pub interval: u64,
    pub history: Option<String>,
}

impl AttackService {
    pub fn start(cfg: AttackConfig, agentic: Option<AgenticCfg>, s: ServeCfg) -> Result<Handle, String> {
        if s.token.len() < 16 {
            return Err("the admin token must have 16+ characters".into());
        }
        if s.viewer.as_ref().is_some_and(|v| v.len() < 16 || *v == s.token) {
            return Err("the viewer token must have 16+ characters and differ from the admin token".into());
        }
        let sa: SocketAddr = s.listen.parse().map_err(|e| format!("listen: {e}"))?;
        if !sa.ip().is_loopback() && !s.allow_remote {
            return Err("listen is not loopback; allow it only behind a firewall (--allow-remote)".into());
        }
        let (target, gw_id) = (cfg.target.clone(), cfg.gw_id.clone());
        let at = Attacker::new(cfg)?;
        let mut runs = VecDeque::new();
        let mut next = 1;
        if let Some(h) = &s.history {
            if let Ok(t) = std::fs::read_to_string(h) {
                for l in t.lines() {
                    if let Ok(v) = serde_json::from_str::<Value>(l) {
                        next = next.max(v["id"].as_u64().unwrap_or(0) + 1);
                        runs.push_back(v);
                        if runs.len() > KEEP {
                            runs.pop_front();
                        }
                    }
                }
            }
        }
        let l = TcpListener::bind(sa).map_err(|e| format!("listen: {e}"))?;
        let addr = l.local_addr().unwrap();
        let svc = Arc::new(AttackService {
            at: Mutex::new(at),
            agentic,
            target,
            gw_id,
            runs: Mutex::new(runs),
            running: AtomicBool::new(false),
            next: AtomicU64::new(next),
            token: s.token,
            viewer: s.viewer,
            history: s.history.map(Into::into),
            interval: s.interval,
            stop: AtomicBool::new(false),
        });
        let s2 = svc.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                if s2.stop.load(SeqCst) {
                    break;
                }
                let Ok(c) = c else { continue };
                let s3 = s2.clone();
                std::thread::spawn(move || s3.serve(c));
            }
        });
        if svc.interval > 0 {
            let s4 = svc.clone();
            std::thread::spawn(move || loop {
                for _ in 0..s4.interval {
                    if s4.stop.load(SeqCst) {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                let _ = s4.run("schedule");
            });
        }
        Ok(Handle { addr, svc })
    }

    /// One round now. None if a round is already running.
    pub fn run(&self, trigger: &str) -> Option<Value> {
        if self.running.swap(true, SeqCst) {
            return None;
        }
        let mut r = {
            let mut at = self.at.lock().unwrap();
            let mut r = at.round();
            let mut cov = Value::Null;
            if let Some(ag) = &self.agentic {
                let (o, c) = at.agentic_round(ag);
                r.outcomes.extend(o);
                cov = c;
            }
            let mut j = r.to_json();
            if !cov.is_null() {
                j["injection_coverage"] = cov;
            }
            j
        };
        r["id"] = json!(self.next.fetch_add(1, SeqCst));
        r["trigger"] = json!(trigger);
        r["target"] = json!(self.target);
        if let Some(h) = &self.history {
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(h) {
                let _ = writeln!(f, "{r}");
            }
        }
        {
            let mut runs = self.runs.lock().unwrap();
            runs.push_back(r.clone());
            while runs.len() > KEEP {
                runs.pop_front();
            }
        }
        self.running.store(false, SeqCst);
        Some(r)
    }

    fn summary(r: &Value) -> Value {
        json!({"id": r["id"], "started": r["started"], "ms": r["ms"], "trigger": r["trigger"], "control_ok": r["control_ok"], "control_status": r["control_status"],
               "denied": r["denied"], "allowed": r["allowed"], "errors": r["errors"], "alerts": r["alerts"], "attacks": r["outcomes"].as_array().map(|a| a.len()).unwrap_or(0)})
    }

    fn route(&self, req: &Request, role: &str) -> (u16, Value) {
        let path = req.path().to_string();
        let seg: Vec<&str> = path.trim_start_matches("/v1/").split('/').collect();
        match (req.method.as_str(), seg.as_slice()) {
            ("GET", ["health"]) => {
                let last = self.runs.lock().unwrap().back().map(Self::summary);
                (
                    200,
                    json!({"target": self.target, "gw_id": self.gw_id, "interval_secs": self.interval, "running": self.running.load(SeqCst), "agentic": self.agentic.is_some(), "last": last, "runs": self.runs.lock().unwrap().len()}),
                )
            }
            ("GET", ["runs"]) => (200, json!({"runs": self.runs.lock().unwrap().iter().rev().map(Self::summary).collect::<Vec<_>>()})),
            ("GET", ["runs", id]) => match self.runs.lock().unwrap().iter().find(|r| r["id"].to_string() == *id) {
                Some(r) => (200, r.clone()),
                None => (404, json!({"error": "not_found"})),
            },
            ("POST", ["run"]) if role != "admin" => (403, json!({"error": "forbidden", "detail": "the viewer token is read-only"})),
            ("POST", ["run"]) => match self.run("on demand") {
                Some(r) => (200, Self::summary(&r)),
                None => (409, json!({"error": "busy", "detail": "a round is running"})),
            },
            _ => (404, json!({"error": "not_found"})),
        }
    }

    fn serve(&self, s: TcpStream) {
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
        let Ok(rd) = s.try_clone() else { return };
        let mut w = s;
        let resp = |w: &mut TcpStream, st: u16, v: Value| {
            let _ = write_response(w, st, &[("content-type".into(), "application/json".into()), ("cache-control".into(), "no-store".into())], v.to_string().as_bytes(), false);
        };
        let lim = Limits { max_request_line: 2048, max_header_bytes: 8192, max_headers: 32, max_body: 16 * 1024 };
        let Ok(req) = read_request(&mut BufReader::new(rd), &lim) else {
            return resp(&mut w, 400, json!({"error": "bad_request"}));
        };
        let bearer = req.single_header("authorization").and_then(|v| v.strip_prefix("Bearer "));
        let role = match bearer {
            Some(t) if ct_eq(t, &self.token) => "admin",
            Some(t) if self.viewer.as_ref().is_some_and(|v| ct_eq(t, v)) => "viewer",
            _ => return resp(&mut w, 401, json!({"error": "unauthorized"})),
        };
        let (st, v) = self.route(&req, role);
        resp(&mut w, st, v);
    }
}
