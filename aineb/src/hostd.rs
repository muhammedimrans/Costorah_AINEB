//! aineb-hostd (phase 20): the host agent for confinement. It runs on each machine where people run AI agents and
//! answers one question for the console: which agents on this machine are confined, and which reach AI services
//! without the gateway?
//!
//! A scan reads /proc (no root needed for your own processes; run as root to see everyone's):
//!   * every agent-like process (claude, cursor, codex, MCP servers, LangChain apps ... see discover::agent_like)
//!   * confined = all of: its own network namespace (not the host's), seccomp filter mode (Seccomp: 2),
//!     no_new_privs (NoNewPrivs: 1), and an `aineb-run` launcher among its ancestors. Anything missing is listed.
//!   * its TCP connections: to a gateway (routed) or to a watched AI service directly (bypass)
//!   * for each unconfined agent, the `aineb-run` command that would confine it
//!
//!   GET  /v1/health                 host, last scan time, counts
//!   GET  /v1/host                   the last scan (scans first if there is none)
//!   GET  /v1/events?since=N         what changed between scans: agent.unconfined, agent.confined, agent.gone,
//!                                   bypass.detected, process.stopped
//!   POST /v1/scan                   scan now (admin)
//!   POST /v1/policy                 a Tetragon TracingPolicy for agent pods (hostpolicy.rs), with lint results
//!   POST /v1/processes/{pid}/stop   stop an UNCONFINED agent (admin; only if the operator enabled it). Never pid 1,
//!                                   never itself, never a process that is not an agent-like process from the last
//!                                   scan, never one that was restarted since (start time must match). Audited.

use crate::discover::{agent_like, analyze_host, proc_connections, resolve_watch, Watch};
use crate::httpx::{read_request, write_response, Limits, Request};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufReader, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

#[derive(Deserialize, Clone, Debug)]
pub struct ExtraWatch {
    pub host: String,
    pub ip: IpAddr,
}

#[derive(Deserialize, Clone, Debug)]
pub struct HostdCfg {
    #[serde(default = "d_listen")]
    pub listen: String,
    #[serde(default)]
    pub allow_remote: bool,
    #[serde(default = "d_proc")]
    pub proc_root: String,
    /// gateway addresses (host:port; port 0 = any port on that address)
    #[serde(default)]
    pub gateways: Vec<SocketAddr>,
    /// the gateway address to put in suggested aineb-run commands
    #[serde(default)]
    pub run_gateway: Option<String>,
    /// added to the default watch list (hosted model APIs)
    #[serde(default)]
    pub watch: Vec<Watch>,
    /// fixed host -> IP pairs for watched hosts (internal MCP servers, tests); resolved names are added if `dns`
    #[serde(default)]
    pub watch_ips: Vec<ExtraWatch>,
    #[serde(default = "d_true")]
    pub dns: bool,
    /// seconds between scans; 0 = only on demand
    #[serde(default = "d_interval")]
    pub interval_secs: u64,
    /// the stop action is off unless the operator turns it on
    #[serde(default)]
    pub allow_stop: bool,
    /// append-only record of stop actions (and refusals)
    #[serde(default)]
    pub audit_file: Option<String>,
    /// name shown in the console; default: the kernel host name
    #[serde(default)]
    pub host_name: Option<String>,
}
fn d_listen() -> String {
    "127.0.0.1:9470".into()
}
fn d_proc() -> String {
    "/proc".into()
}
fn d_true() -> bool {
    true
}
fn d_interval() -> u64 {
    30
}

/// What /proc says about one process.
#[derive(Clone, Debug, Default)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub exe: String,
    pub cmdline: String,
    pub netns: u64,
    pub seccomp: u8,
    pub no_new_privs: bool,
    pub start: u64,
}

pub fn read_proc(root: &Path, pid: u32) -> Option<ProcInfo> {
    let d = root.join(pid.to_string());
    let status = std::fs::read_to_string(d.join("status")).ok()?;
    let field = |k: &str| status.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).map(String::from);
    let stat = std::fs::read_to_string(d.join("stat")).ok()?;
    // field 22 (starttime) counts from after the ")" that closes the command name
    let start = stat.rsplit_once(')').and_then(|(_, r)| r.split_whitespace().nth(19)?.parse().ok()).unwrap_or(0);
    Some(ProcInfo {
        pid,
        ppid: field("PPid:").and_then(|v| v.parse().ok()).unwrap_or(0),
        uid: field("Uid:").and_then(|v| v.parse().ok()).unwrap_or(u32::MAX),
        exe: std::fs::read_link(d.join("exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
        cmdline: std::fs::read(d.join("cmdline")).map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string()).unwrap_or_default(),
        netns: netns(&d).unwrap_or(0),
        seccomp: field("Seccomp:").and_then(|v| v.parse().ok()).unwrap_or(0),
        no_new_privs: field("NoNewPrivs:").as_deref() == Some("1"),
        start,
    })
}
fn netns(d: &Path) -> Option<u64> {
    std::fs::read_link(d.join("ns/net")).ok()?.to_str()?.strip_prefix("net:[")?.strip_suffix(']')?.parse().ok()
}
fn shell_quote(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:=@,+".contains(c)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// One scan of the machine.
pub fn scan(cfg: &HostdCfg, watch_ips: &std::collections::HashMap<IpAddr, (String, String)>, host: &str) -> Value {
    let root = Path::new(&cfg.proc_root);
    let me = std::process::id();
    // the host's network namespace: pid 1's, or (where pid 1's cannot be read) this agent's own, which runs on the host
    let host_ns = netns(&root.join("1")).or_else(|| netns(&root.join(me.to_string()))).unwrap_or(0);
    let mut procs: BTreeMap<u32, ProcInfo> = BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir(root) {
        for e in rd.flatten() {
            if let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) {
                if let Some(p) = read_proc(root, pid) {
                    procs.insert(pid, p);
                }
            }
        }
    }
    let conns = proc_connections(root);
    let rep = analyze_host(&conns, watch_ips, &cfg.gateways);
    let gw = cfg.run_gateway.clone().or_else(|| cfg.gateways.first().map(|g| g.to_string())).unwrap_or_else(|| "GATEWAY:8443".into());
    let mut agents = Vec::new();
    let (mut n_conf, mut n_unconf) = (0, 0);
    for p in procs.values() {
        if p.pid == me {
            continue;
        }
        let Some(label) = agent_like(&p.exe, &p.cmdline) else { continue };
        // the launcher itself (aineb-run ... -- claude) is not the agent
        if p.exe.rsplit('/').next() == Some("aineb-run") {
            continue;
        }
        // nearest aineb-run ancestor
        let mut launcher = None;
        let (mut cur, mut hops) = (p.ppid, 0);
        while cur > 1 && hops < 64 {
            let Some(a) = procs.get(&cur) else { break };
            if a.exe.rsplit('/').next() == Some("aineb-run") {
                launcher = Some(a.pid);
                break;
            }
            cur = a.ppid;
            hops += 1;
        }
        let mut missing = Vec::new();
        if p.netns == 0 || p.netns == host_ns {
            missing.push("own network namespace");
        }
        if p.seccomp != 2 {
            missing.push("seccomp filter");
        }
        if !p.no_new_privs {
            missing.push("no_new_privs");
        }
        if launcher.is_none() {
            missing.push("aineb-run launcher");
        }
        let confined = missing.is_empty();
        if confined {
            n_conf += 1;
        } else {
            n_unconf += 1;
        }
        let bypass: Vec<&crate::discover::HostFinding> = rep.bypass.iter().filter(|b| b.pid == p.pid).collect();
        let routed = rep.routed.iter().any(|r| r.0 == p.pid);
        let suggest = (!confined).then(|| format!("aineb-run --gateway {gw} -- {}", p.cmdline.split_whitespace().map(shell_quote).collect::<Vec<_>>().join(" ")));
        agents.push(json!({
            "pid": p.pid, "start": p.start, "label": label, "exe": p.exe, "cmdline": p.cmdline.chars().take(300).collect::<String>(), "uid": p.uid,
            "netns": p.netns, "own_netns": p.netns != host_ns, "seccomp": p.seccomp, "no_new_privs": p.no_new_privs, "launcher_pid": launcher,
            "confined": confined, "missing": missing, "routed": routed, "bypass": bypass, "suggest": suggest,
            "connections": conns.iter().filter(|c| c.pid == p.pid).count(),
        }));
    }
    json!({
        "host": host, "scanned_at": now_ms(), "host_netns": host_ns, "processes": procs.len(), "connections": rep.connections,
        "gateways": cfg.gateways, "watched_ips": watch_ips.len(),
        "counts": {"agents": agents.len(), "confined": n_conf, "unconfined": n_unconf, "bypass": rep.bypass.len(), "routed": rep.routed.len()},
        "agents": agents, "bypass": rep.bypass,
    })
}

pub struct HostAgent {
    cfg: HostdCfg,
    host: String,
    /// resolved at every scan (phase 22 on GCP: resolved only at startup, the list went stale; a connection to
    /// api.anthropic.com from an unconfined agent was then not reported as a bypass). Addresses seen earlier are
    /// kept, so a host that rotates through several addresses stays covered.
    watch_ips: Mutex<std::collections::HashMap<IpAddr, (String, String)>>,
    watch_list: (Vec<Watch>, Vec<(String, IpAddr)>),
    last: Mutex<Option<Value>>,
    events: Mutex<(VecDeque<Value>, u64)>,
    scanning: Mutex<()>,
    token: String,
    viewer: Option<String>,
    stop: AtomicBool,
    scans: AtomicU64,
}

pub struct Handle {
    pub addr: SocketAddr,
    pub agent: Arc<HostAgent>,
}
impl Handle {
    pub fn stop(&self) {
        self.agent.stop.store(true, SeqCst);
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

impl HostAgent {
    pub fn start(cfg: HostdCfg, token: String, viewer: Option<String>) -> Result<Handle, String> {
        if token.len() < 16 {
            return Err("the admin token must have 16+ characters".into());
        }
        if viewer.as_ref().is_some_and(|v| v.len() < 16 || *v == token) {
            return Err("the viewer token must have 16+ characters and differ from the admin token".into());
        }
        let sa: SocketAddr = cfg.listen.parse().map_err(|e| format!("listen: {e}"))?;
        if !sa.ip().is_loopback() && !cfg.allow_remote {
            return Err("listen is not loopback; allow it only behind a firewall (allow_remote)".into());
        }
        if !Path::new(&cfg.proc_root).join("1").exists() {
            return Err(format!("{}: not a proc file system", cfg.proc_root));
        }
        let mut wl = crate::discover::default_watchlist();
        wl.extend(cfg.watch.iter().cloned());
        let extra: Vec<(String, IpAddr)> = cfg.watch_ips.iter().map(|w| (w.host.clone(), w.ip)).collect();
        let watch_ips = resolve_watch(&wl, &extra, cfg.dns);
        let host = cfg.host_name.clone().unwrap_or_else(|| std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "host".into()));
        let l = TcpListener::bind(sa).map_err(|e| format!("listen: {e}"))?;
        let addr = l.local_addr().unwrap();
        let ag = Arc::new(HostAgent {
            cfg,
            host,
            watch_ips: Mutex::new(watch_ips),
            watch_list: (wl, extra),
            last: Mutex::new(None),
            events: Mutex::new((VecDeque::new(), 0)),
            scanning: Mutex::new(()),
            token,
            viewer,
            stop: AtomicBool::new(false),
            scans: AtomicU64::new(0),
        });
        ag.scan_now();
        let a2 = ag.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                if a2.stop.load(SeqCst) {
                    break;
                }
                let Ok(c) = c else { continue };
                let a3 = a2.clone();
                std::thread::spawn(move || a3.serve(c));
            }
        });
        if ag.cfg.interval_secs > 0 {
            let a4 = ag.clone();
            std::thread::spawn(move || loop {
                for _ in 0..a4.cfg.interval_secs {
                    if a4.stop.load(SeqCst) {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                a4.scan_now();
            });
        }
        Ok(Handle { addr, agent: ag })
    }

    fn event(&self, kind: &str, data: Value) {
        let mut g = self.events.lock().unwrap();
        g.1 += 1;
        let e = json!({"seq": g.1, "ts": now_ms(), "host": self.host, "kind": kind, "data": data});
        g.0.push_back(e);
        while g.0.len() > 1000 {
            g.0.pop_front();
        }
    }

    /// Scan, then publish what changed since the previous scan.
    pub fn scan_now(&self) -> Value {
        let _one = self.scanning.lock().unwrap();
        let fresh = resolve_watch(&self.watch_list.0, &self.watch_list.1, self.cfg.dns);
        let w = {
            let mut m = self.watch_ips.lock().unwrap();
            for (ip, v) in fresh {
                m.entry(ip).or_insert(v);
            }
            m.clone()
        };
        let r = scan(&self.cfg, &w, &self.host);
        let key = |a: &Value| (a["pid"].as_u64().unwrap_or(0), a["start"].as_u64().unwrap_or(0));
        let prev: BTreeMap<(u64, u64), Value> = self.last.lock().unwrap().as_ref().and_then(|v| v["agents"].as_array().cloned()).unwrap_or_default().into_iter().map(|a| (key(&a), a)).collect();
        let first = self.scans.fetch_add(1, SeqCst) == 0;
        let brief = |a: &Value| json!({"pid": a["pid"], "label": a["label"], "exe": a["exe"], "cmdline": a["cmdline"], "uid": a["uid"], "missing": a["missing"]});
        let mut now_keys = std::collections::BTreeSet::new();
        for a in r["agents"].as_array().unwrap() {
            now_keys.insert(key(a));
            let was = prev.get(&key(a));
            let conf = a["confined"].as_bool().unwrap_or(false);
            if was.map(|w| w["confined"] != a["confined"]).unwrap_or(true) {
                self.event(if conf { "agent.confined" } else { "agent.unconfined" }, json!({"agent": brief(a), "first_scan": first}));
            }
            for b in a["bypass"].as_array().unwrap() {
                let seen = was.and_then(|w| w["bypass"].as_array()).is_some_and(|wb| wb.iter().any(|x| x["remote"] == b["remote"]));
                if !seen {
                    self.event("bypass.detected", json!({"agent": brief(a), "remote": b["remote"], "service": b["host"], "category": b["category"]}));
                }
            }
        }
        for (k, a) in &prev {
            if !now_keys.contains(k) {
                self.event("agent.gone", json!({"agent": brief(a)}));
            }
        }
        *self.last.lock().unwrap() = Some(r.clone());
        r
    }

    fn audit(&self, v: &Value) {
        if let Some(f) = &self.cfg.audit_file {
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(f) {
                let _ = writeln!(f, "{v}");
            }
        }
    }

    fn stop_process(&self, pid: u32, body: &Value) -> (u16, Value) {
        let reason = body["reason"].as_str().unwrap_or("").trim().to_string();
        let refuse = |st: u16, err: &str, detail: String| {
            self.audit(&json!({"ts": now_ms(), "action": "stop", "pid": pid, "result": "refused", "error": err, "detail": detail, "reason": reason}));
            (st, json!({"error": err, "detail": detail}))
        };
        if !self.cfg.allow_stop {
            return refuse(403, "disabled", "stopping processes is off on this host (allow_stop)".into());
        }
        if reason.is_empty() || reason.len() > 500 {
            return refuse(400, "bad_request", "give a reason (1..500 characters); it goes to the audit record".into());
        }
        if pid <= 1 || pid == std::process::id() {
            return refuse(403, "forbidden", "not this process".into());
        }
        let last = self.last.lock().unwrap().clone().unwrap_or(Value::Null);
        let Some(a) = last["agents"].as_array().and_then(|v| v.iter().find(|a| a["pid"] == pid)).cloned() else {
            return refuse(404, "not_found", "not an agent from the last scan; scan again".into());
        };
        if a["confined"] == true {
            return refuse(409, "confined", "the agent is confined; stop it through whoever launched it".into());
        }
        let cur = read_proc(Path::new(&self.cfg.proc_root), pid);
        if cur.as_ref().map(|c| c.start) != a["start"].as_u64() {
            return refuse(409, "changed", "the process exited or the pid was reused since the scan; scan again".into());
        }
        let sig = if body["force"] == true { libc::SIGKILL } else { libc::SIGTERM };
        let rc = unsafe { libc::kill(pid as i32, sig) };
        if rc != 0 {
            let e = std::io::Error::last_os_error().to_string();
            return refuse(500, "kill_failed", e);
        }
        let rec = json!({"ts": now_ms(), "action": "stop", "pid": pid, "result": "signalled", "signal": if sig == libc::SIGKILL { "KILL" } else { "TERM" }, "agent": {"label": a["label"], "exe": a["exe"], "cmdline": a["cmdline"], "uid": a["uid"]}, "reason": reason});
        self.audit(&rec);
        self.event("process.stopped", rec.clone());
        (200, rec)
    }

    fn route(&self, req: &Request, role: &str, body: &[u8]) -> (u16, Value) {
        let path = req.path().to_string();
        let seg: Vec<&str> = path.trim_start_matches("/v1/").split('/').collect();
        let q = req.target.split_once('?').map(|x| x.1).unwrap_or("");
        let admin = role == "admin";
        let ro = || (403, json!({"error": "forbidden", "detail": "the viewer token is read-only"}));
        let jbody = || serde_json::from_slice::<Value>(if body.is_empty() { b"{}" } else { body });
        match (req.method.as_str(), seg.as_slice()) {
            ("GET", ["health"]) => {
                let last = self.last.lock().unwrap();
                (
                    200,
                    json!({"host": self.host, "scanned_at": last.as_ref().map(|l| l["scanned_at"].clone()), "counts": last.as_ref().map(|l| l["counts"].clone()), "interval_secs": self.cfg.interval_secs, "allow_stop": self.cfg.allow_stop, "gateways": self.cfg.gateways, "watched_ips": self.watch_ips.lock().unwrap().len()}),
                )
            }
            ("GET", ["host"]) => {
                let l = self.last.lock().unwrap().clone();
                (200, l.unwrap_or_else(|| self.scan_now()))
            }
            ("GET", ["events"]) => {
                let since: u64 = q.split('&').find_map(|kv| kv.strip_prefix("since=")).and_then(|v| v.parse().ok()).unwrap_or(0);
                let g = self.events.lock().unwrap();
                (200, json!({"events": g.0.iter().filter(|e| e["seq"].as_u64().unwrap_or(0) > since).cloned().collect::<Vec<_>>(), "cursor": g.1}))
            }
            ("POST", ["scan"]) if !admin => ro(),
            ("POST", ["scan"]) => (200, self.scan_now()),
            ("POST", ["policy"]) => {
                let Ok(b) = jbody() else {
                    return (400, json!({"error": "bad_request", "detail": "body must be JSON"}));
                };
                let list = |k: &str, d: &[&str]| {
                    b[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_else(|| d.iter().map(|s| s.to_string()).collect::<Vec<String>>())
                };
                let labels: Vec<(String, String)> = b["pod_labels"]
                    .as_object()
                    .map(|o| o.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect())
                    .unwrap_or_else(|| vec![("aineb.io/agent".into(), "true".into())]);
                let p = crate::hostpolicy::HostPolicy {
                    name: b["name"].as_str().unwrap_or("aineb-agents").to_string(),
                    pod_labels: labels,
                    write_allowed: list("write_allowed", &["/workspace/", "/tmp/"]),
                    read_denied: list("read_denied", crate::hostpolicy::DEFAULT_READ_DENIED),
                    exec_denied: list("exec_denied", crate::hostpolicy::DEFAULT_EXEC_DENIED),
                    kill: b["kill"] == true,
                };
                match crate::hostpolicy::tetragon(&p) {
                    Ok(v) => {
                        let lint = crate::hostpolicy::lint(&v);
                        (200, json!({"policy": v, "lint": lint}))
                    }
                    Err(e) => (400, json!({"error": "invalid", "detail": e})),
                }
            }
            ("POST", ["processes", pid, "stop"]) if !admin => {
                let _ = pid;
                ro()
            }
            ("POST", ["processes", pid, "stop"]) => {
                let Ok(pid) = pid.parse::<u32>() else {
                    return (400, json!({"error": "bad_request", "detail": "pid"}));
                };
                let Ok(b) = jbody() else {
                    return (400, json!({"error": "bad_request", "detail": "body must be JSON"}));
                };
                self.stop_process(pid, &b)
            }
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
        let lim = Limits { max_request_line: 2048, max_header_bytes: 8192, max_headers: 32, max_body: 64 * 1024 };
        let mut br = BufReader::new(rd);
        let Ok(req) = read_request(&mut br, &lim) else {
            return resp(&mut w, 400, json!({"error": "bad_request"}));
        };
        let bearer = req.single_header("authorization").and_then(|v| v.strip_prefix("Bearer "));
        let role = match bearer {
            Some(t) if ct_eq(t, &self.token) => "admin",
            Some(t) if self.viewer.as_ref().is_some_and(|v| ct_eq(t, v)) => "viewer",
            _ => return resp(&mut w, 401, json!({"error": "unauthorized"})),
        };
        let (st, v) = self.route(&req, role, &req.body);
        resp(&mut w, st, v);
    }
}

pub fn read_secret(p: &str) -> Result<String, String> {
    std::fs::read_to_string(p).map(|s| s.trim().to_string()).map_err(|e| format!("{p}: {e}"))
}
