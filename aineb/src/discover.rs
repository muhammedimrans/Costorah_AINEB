//! Phase 15: agent discovery. AINEB enforces on traffic sent to it; this module finds the agents that do NOT send
//! their traffic through it, and inventories the agent tooling present on a machine.
//!
//!  * flows: network logs (Zeek conn/dns/ssl, AWS VPC flow logs v2, or JSON lines) -> connections to LLM APIs,
//!    MCP servers and other watched services that did not go through a gateway ("bypass"), or were blocked.
//!  * host: a live sensor over /proc (every network namespace on the machine) -> which PROCESS holds a connection to
//!    a watched service without the gateway, plus processes that look like agents or MCP servers.
//!  * configs: MCP client configuration files (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Gemini CLI,
//!    Codex, Continue, Zed) -> every MCP server an agent on this machine can start or reach, with risky settings.
//!  * inventory: joins an IdP agent registry export, the gateway's /agents/seen view and the findings above into
//!    registered-and-routed, registered-but-never-seen, seen-but-unregistered, and active-bypass lists.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};

// ------------------------------------------------------------------ watch list

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Watch {
    /// exact host name, or "*.suffix" for any subdomain of suffix
    pub host: String,
    pub category: String,
}

/// Default watch list: hosted model APIs. Operators add their MCP servers and SaaS APIs.
pub fn default_watchlist() -> Vec<Watch> {
    let w = |h: &str, c: &str| Watch { host: h.into(), category: c.into() };
    vec![
        w("api.openai.com", "llm_api"),
        w("api.anthropic.com", "llm_api"),
        w("generativelanguage.googleapis.com", "llm_api"),
        w("*.aiplatform.googleapis.com", "llm_api"),
        w("*.openai.azure.com", "llm_api"),
        w("*.services.ai.azure.com", "llm_api"),
        w("*.cognitiveservices.azure.com", "llm_api"),
        w("bedrock-runtime.*", "llm_api"),
        w("api.mistral.ai", "llm_api"),
        w("api.cohere.com", "llm_api"),
        w("api.cohere.ai", "llm_api"),
        w("api.groq.com", "llm_api"),
        w("api.deepseek.com", "llm_api"),
        w("api.together.xyz", "llm_api"),
        w("api.fireworks.ai", "llm_api"),
        w("openrouter.ai", "llm_api"),
        w("api.x.ai", "llm_api"),
        w("api.perplexity.ai", "llm_api"),
    ]
}

/// Does `host` match `pattern`? Case-insensitive; "*.s" matches strict subdomains of s; "prefix.*" matches
/// prefix.<anything> (regional endpoints such as bedrock-runtime.<region>.amazonaws.com, AWS only).
pub fn host_match(pattern: &str, host: &str) -> bool {
    let (p, h) = (pattern.to_ascii_lowercase(), host.trim_end_matches('.').to_ascii_lowercase());
    if let Some(suf) = p.strip_prefix("*.") {
        return h.len() > suf.len() + 1 && h.ends_with(&format!(".{suf}"));
    }
    if let Some(pre) = p.strip_suffix(".*") {
        return h.starts_with(&format!("{pre}.")) && h.ends_with(".amazonaws.com");
    }
    p == h
}

pub fn watched<'a>(wl: &'a [Watch], host: &str) -> Option<&'a Watch> {
    wl.iter().find(|w| host_match(&w.host, host))
}

// ------------------------------------------------------------------ flows

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum FlowAction {
    Accept,
    Reject,
}

#[derive(Debug, Clone)]
pub struct Flow {
    pub ts: f64,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub dport: u16,
    pub bytes: u64,
    /// server name already known for this flow (TLS SNI joined from ssl.log, or given in JSON lines)
    pub host: Option<String>,
    pub action: FlowAction,
    pub uid: Option<String>,
}

#[derive(Default, Debug)]
pub struct Parsed {
    pub flows: Vec<Flow>,
    pub bad_lines: usize,
}

/// AWS VPC flow logs, version 2 default format (14 fields), header line optional.
pub fn parse_vpc(text: &str) -> Parsed {
    let mut p = Parsed::default();
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with("version") {
            continue;
        }
        let f: Vec<&str> = l.split_whitespace().collect();
        let ok = (|| -> Option<Flow> {
            if f.len() != 14 || f[0] != "2" {
                return None;
            }
            if f[13] != "OK" {
                return None;
            }
            let proto: u8 = f[7].parse().ok()?;
            if proto != 6 && proto != 17 {
                return None;
            }
            Some(Flow {
                ts: f[10].parse().ok()?,
                src: f[3].parse().ok()?,
                dst: f[4].parse().ok()?,
                dport: f[6].parse().ok()?,
                bytes: f[9].parse().ok()?,
                host: None,
                action: match f[12] {
                    "ACCEPT" => FlowAction::Accept,
                    "REJECT" => FlowAction::Reject,
                    _ => return None,
                },
                uid: None,
            })
        })();
        match ok {
            Some(x) => p.flows.push(x),
            None => p.bad_lines += 1,
        }
    }
    p
}

/// A Zeek log (TSV with a `#fields` header, or JSON lines) as rows of field -> value.
pub fn zeek_rows(text: &str) -> (Vec<HashMap<String, String>>, usize) {
    let (mut rows, mut bad, mut fields): (Vec<HashMap<String, String>>, usize, Vec<String>) = (Vec::new(), 0, Vec::new());
    for l in text.lines() {
        if l.trim().is_empty() {
            continue;
        }
        if let Some(rest) = l.strip_prefix("#fields") {
            fields = rest.trim_start_matches('\t').split('\t').map(String::from).collect();
            continue;
        }
        if l.starts_with('#') {
            continue;
        }
        if l.starts_with('{') {
            match serde_json::from_str::<serde_json::Map<String, Value>>(l) {
                Ok(m) => rows.push(
                    m.into_iter()
                        .map(|(k, v)| {
                            let s = match v {
                                Value::String(s) => s,
                                Value::Array(a) => a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).collect::<Vec<_>>().join(","),
                                o => o.to_string(),
                            };
                            (k, s)
                        })
                        .collect(),
                ),
                Err(_) => bad += 1,
            }
            continue;
        }
        let v: Vec<&str> = l.split('\t').collect();
        if fields.is_empty() || v.len() != fields.len() {
            bad += 1;
            continue;
        }
        rows.push(fields.iter().cloned().zip(v.iter().map(|x| x.to_string())).collect());
    }
    (rows, bad)
}

pub fn parse_zeek_conn(text: &str) -> Parsed {
    let (rows, mut bad) = zeek_rows(text);
    let mut p = Parsed::default();
    for r in rows {
        let g = |k: &str| r.get(k).filter(|v| *v != "-" && !v.is_empty());
        let f = (|| -> Option<Flow> {
            let ob: u64 = g("orig_bytes").and_then(|x| x.parse().ok()).unwrap_or(0);
            let rb: u64 = g("resp_bytes").and_then(|x| x.parse().ok()).unwrap_or(0);
            // Zeek conn_state: REJ = refused / reset, S0 = no answer
            let action = match g("conn_state").map(|s| s.as_str()) {
                Some("REJ") | Some("S0") => FlowAction::Reject,
                _ => FlowAction::Accept,
            };
            Some(Flow {
                ts: g("ts")?.parse().ok()?,
                src: g("id.orig_h")?.parse().ok()?,
                dst: g("id.resp_h")?.parse().ok()?,
                dport: g("id.resp_p")?.parse().ok()?,
                bytes: ob + rb,
                host: None,
                action,
                uid: g("uid").cloned(),
            })
        })();
        match f {
            Some(x) => p.flows.push(x),
            None => bad += 1,
        }
    }
    p.bad_lines = bad;
    p
}

/// Zeek dns.log -> IP -> names it was an answer for.
pub fn parse_zeek_dns(text: &str) -> HashMap<IpAddr, BTreeSet<String>> {
    let mut m: HashMap<IpAddr, BTreeSet<String>> = HashMap::new();
    for r in zeek_rows(text).0 {
        let Some(q) = r.get("query").filter(|q| *q != "-") else { continue };
        for a in r.get("answers").map(|a| a.split(',').collect::<Vec<_>>()).unwrap_or_default() {
            if let Ok(ip) = a.trim().parse::<IpAddr>() {
                m.entry(ip).or_default().insert(q.to_ascii_lowercase());
            }
        }
    }
    m
}

/// Zeek ssl.log -> connection uid -> TLS server name (SNI).
pub fn parse_zeek_ssl(text: &str) -> HashMap<String, String> {
    zeek_rows(text).0.into_iter().filter_map(|r| Some((r.get("uid")?.clone(), r.get("server_name").filter(|s| *s != "-")?.to_ascii_lowercase()))).collect()
}

/// JSON lines: {"ts":..,"src":"10.0.0.5","dst":"1.2.3.4","dport":443,"bytes":123,"host":"api.openai.com","action":"accept"}
pub fn parse_jsonl(text: &str) -> Parsed {
    let mut p = Parsed::default();
    for l in text.lines().filter(|l| !l.trim().is_empty()) {
        let f = (|| -> Option<Flow> {
            let v: Value = serde_json::from_str(l).ok()?;
            Some(Flow {
                ts: v["ts"].as_f64().unwrap_or(0.0),
                src: v["src"].as_str()?.parse().ok()?,
                dst: v["dst"].as_str()?.parse().ok()?,
                dport: v["dport"].as_u64()? as u16,
                bytes: v["bytes"].as_u64().unwrap_or(0),
                host: v["host"].as_str().map(|s| s.to_ascii_lowercase()),
                action: if v["action"].as_str() == Some("reject") { FlowAction::Reject } else { FlowAction::Accept },
                uid: None,
            })
        })();
        match f {
            Some(x) => p.flows.push(x),
            None => p.bad_lines += 1,
        }
    }
    p
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Finding {
    pub src: String,
    pub host: String,
    pub dst: String,
    pub dport: u16,
    pub category: String,
    /// how the destination name was learned: sni | flow | dns | map
    pub matched_by: String,
    pub action: FlowAction,
    pub flows: u64,
    pub bytes: u64,
    pub first: f64,
    pub last: f64,
}

#[derive(Serialize, Debug, Default)]
pub struct FlowReport {
    /// connections to watched services that did not go through a gateway
    pub bypass: Vec<Finding>,
    /// attempts the network refused (egress policy working)
    pub blocked: Vec<Finding>,
    /// sources that sent traffic to a gateway, with flow counts
    pub routed_sources: BTreeMap<String, u64>,
    pub flows: usize,
    pub bad_lines: usize,
}

pub struct FlowCtx<'a> {
    pub watch: &'a [Watch],
    /// gateway addresses: traffic TO them is routed; traffic FROM them is the gateway's own egress
    pub gateways: &'a [IpAddr],
    pub dns: &'a HashMap<IpAddr, BTreeSet<String>>,
    pub sni: &'a HashMap<String, String>,
    pub static_map: &'a HashMap<IpAddr, String>,
}

pub fn analyze_flows(p: &Parsed, cx: &FlowCtx) -> FlowReport {
    let mut rep = FlowReport { flows: p.flows.len(), bad_lines: p.bad_lines, ..Default::default() };
    let mut agg: BTreeMap<(String, String, FlowAction), Finding> = BTreeMap::new();
    for f in &p.flows {
        if cx.gateways.contains(&f.dst) {
            *rep.routed_sources.entry(f.src.to_string()).or_default() += 1;
            continue;
        }
        if cx.gateways.contains(&f.src) {
            continue;
        }
        // candidate names, most reliable first
        let mut names: Vec<(String, &str)> = Vec::new();
        if let Some(s) = f.uid.as_ref().and_then(|u| cx.sni.get(u)) {
            names.push((s.clone(), "sni"));
        }
        if let Some(h) = &f.host {
            names.push((h.clone(), "flow"));
        }
        for n in cx.dns.get(&f.dst).into_iter().flatten() {
            names.push((n.clone(), "dns"));
        }
        if let Some(n) = cx.static_map.get(&f.dst) {
            names.push((n.clone(), "map"));
        }
        let Some((host, how, w)) = names.iter().find_map(|(n, how)| watched(cx.watch, n).map(|w| (n.clone(), *how, w))) else { continue };
        let e = agg.entry((f.src.to_string(), host.clone(), f.action)).or_insert_with(|| Finding {
            src: f.src.to_string(),
            host: host.clone(),
            dst: f.dst.to_string(),
            dport: f.dport,
            category: w.category.clone(),
            matched_by: how.to_string(),
            action: f.action,
            flows: 0,
            bytes: 0,
            first: f.ts,
            last: f.ts,
        });
        e.flows += 1;
        e.bytes += f.bytes;
        e.first = e.first.min(f.ts);
        e.last = e.last.max(f.ts);
    }
    for (_, f) in agg {
        match f.action {
            FlowAction::Accept => rep.bypass.push(f),
            FlowAction::Reject => rep.blocked.push(f),
        }
    }
    rep
}

// ------------------------------------------------------------------ live host sensor (/proc)

#[derive(Serialize, Debug, Clone)]
pub struct ProcConn {
    pub pid: u32,
    pub exe: String,
    pub cmdline: String,
    pub uid: u32,
    pub netns: u64,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: &'static str,
}

fn hex_v4(h: &str) -> Option<Ipv4Addr> {
    let n = u32::from_str_radix(h, 16).ok()?;
    Some(Ipv4Addr::from(n.swap_bytes()))
}
fn hex_v6(h: &str) -> Option<Ipv6Addr> {
    if h.len() != 32 {
        return None;
    }
    let mut b = [0u8; 16];
    for w in 0..4 {
        let n = u32::from_str_radix(&h[w * 8..w * 8 + 8], 16).ok()?;
        b[w * 4..w * 4 + 4].copy_from_slice(&n.swap_bytes().to_be_bytes());
    }
    Some(Ipv6Addr::from(b))
}
fn parse_addr(s: &str, v6: bool) -> Option<SocketAddr> {
    let (a, p) = s.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    let ip: IpAddr = if v6 {
        let x = hex_v6(a)?;
        // IPv4-mapped addresses are reported as IPv4
        x.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(x))
    } else {
        IpAddr::V4(hex_v4(a)?)
    };
    Some(SocketAddr::new(ip, port))
}

/// Parse /proc/<pid>/net/tcp or tcp6 -> (inode, local, remote, state) for ESTABLISHED and SYN_SENT sockets.
pub fn parse_proc_net_tcp(text: &str, v6: bool) -> Vec<(u64, SocketAddr, SocketAddr, &'static str)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 10 {
                return None;
            }
            let st = match f[3] {
                "01" => "established",
                "02" => "syn_sent",
                _ => return None,
            };
            Some((f[9].parse().ok()?, parse_addr(f[1], v6)?, parse_addr(f[2], v6)?, st))
        })
        .collect()
}

/// Every TCP connection on the machine, across network namespaces, with the process that owns it.
pub fn proc_connections(proc_root: &Path) -> Vec<ProcConn> {
    let mut inode_pid: HashMap<u64, u32> = HashMap::new();
    let mut ns_pid: BTreeMap<u64, u32> = BTreeMap::new();
    let mut pid_ns: HashMap<u32, u64> = HashMap::new();
    let Ok(rd) = std::fs::read_dir(proc_root) else { return Vec::new() };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let d = e.path();
        let ns = std::fs::read_link(d.join("ns/net")).ok().and_then(|l| l.to_str().and_then(|s| s.strip_prefix("net:[")?.strip_suffix(']')?.parse::<u64>().ok()));
        if let Some(ns) = ns {
            ns_pid.entry(ns).or_insert(pid);
            pid_ns.insert(pid, ns);
        }
        if let Ok(fds) = std::fs::read_dir(d.join("fd")) {
            for fd in fds.flatten() {
                if let Some(ino) = std::fs::read_link(fd.path()).ok().and_then(|l| l.to_str().and_then(|s| s.strip_prefix("socket:[")?.strip_suffix(']')?.parse::<u64>().ok())) {
                    inode_pid.entry(ino).or_insert(pid);
                }
            }
        }
    }
    let mut out = Vec::new();
    for (ns, pid) in ns_pid {
        for (f, v6) in [("tcp", false), ("tcp6", true)] {
            let Ok(t) = std::fs::read_to_string(proc_root.join(format!("{pid}/net/{f}"))) else { continue };
            for (ino, local, remote, state) in parse_proc_net_tcp(&t, v6) {
                let Some(owner) = inode_pid.get(&ino).copied() else { continue };
                // a socket belongs to the namespace it was created in: report it under its owner's namespace
                if pid_ns.get(&owner).copied().unwrap_or(ns) != ns {
                    continue;
                }
                let pd = proc_root.join(owner.to_string());
                let exe = std::fs::read_link(pd.join("exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                let cmdline = std::fs::read(pd.join("cmdline")).map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string()).unwrap_or_default();
                let uid = std::fs::read_to_string(pd.join("status")).ok().and_then(|s| s.lines().find(|l| l.starts_with("Uid:")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok())).unwrap_or(u32::MAX);
                out.push(ProcConn { pid: owner, exe, cmdline, uid, netns: ns, local, remote, state });
            }
        }
    }
    out
}

/// Does a process look like an agent or an MCP server? Returns a short label.
pub fn agent_like(exe: &str, cmdline: &str) -> Option<&'static str> {
    let base = exe.rsplit('/').next().unwrap_or(exe).to_ascii_lowercase();
    let c = cmdline.to_ascii_lowercase();
    let first = c.split_whitespace().next().unwrap_or("");
    let first_base = first.rsplit('/').next().unwrap_or(first);
    for (pat, label) in [("claude", "claude"), ("cursor", "cursor"), ("codex", "codex"), ("aider", "aider"), ("goose", "goose"), ("gemini", "gemini-cli"), ("windsurf", "windsurf"), ("copilot", "copilot")] {
        if base == pat || first_base == pat || base.starts_with(&format!("{pat}-")) {
            return Some(label);
        }
    }
    let toks: Vec<&str> = c.split(|ch: char| ch.is_whitespace() || ch == '/').collect();
    if toks.iter().any(|t| t.starts_with("mcp-server") || t.starts_with("@modelcontextprotocol") || t.ends_with("-mcp") || t.starts_with("mcp_server")) {
        return Some("mcp-server");
    }
    for (pat, label) in [("langchain", "langchain"), ("langgraph", "langgraph"), ("crewai", "crewai"), ("autogen", "autogen"), ("openai-agents", "openai-agents"), ("llama_index", "llamaindex"), ("smolagents", "smolagents")] {
        if toks.iter().any(|t| t.contains(pat)) {
            return Some(label);
        }
    }
    None
}

#[derive(Serialize, Debug, Clone)]
pub struct HostFinding {
    pub pid: u32,
    pub exe: String,
    pub cmdline: String,
    pub uid: u32,
    pub netns: u64,
    pub remote: String,
    pub host: String,
    pub category: String,
    pub agent_like: Option<&'static str>,
}

#[derive(Serialize, Debug, Default)]
pub struct HostReport {
    pub bypass: Vec<HostFinding>,
    /// processes with a connection to a gateway
    pub routed: Vec<(u32, String)>,
    /// agent-like processes, whatever they are connected to
    pub agents: Vec<(u32, String, &'static str)>,
    pub connections: usize,
}

/// `watch_ips`: remote IP -> (host, category), built by resolving the watch list (see [`resolve_watch`]).
pub fn analyze_host(conns: &[ProcConn], watch_ips: &HashMap<IpAddr, (String, String)>, gateways: &[SocketAddr]) -> HostReport {
    let mut rep = HostReport { connections: conns.len(), ..Default::default() };
    let mut seen_agents: BTreeSet<u32> = BTreeSet::new();
    let mut seen_routed: BTreeSet<u32> = BTreeSet::new();
    for c in conns {
        let al = agent_like(&c.exe, &c.cmdline);
        if let Some(a) = al {
            if seen_agents.insert(c.pid) {
                rep.agents.push((c.pid, c.exe.clone(), a));
            }
        }
        if gateways.iter().any(|g| *g == c.remote || (g.port() == 0 && g.ip() == c.remote.ip())) {
            if seen_routed.insert(c.pid) {
                rep.routed.push((c.pid, c.exe.clone()));
            }
            continue;
        }
        if let Some((host, cat)) = watch_ips.get(&c.remote.ip()) {
            rep.bypass.push(HostFinding { pid: c.pid, exe: c.exe.clone(), cmdline: c.cmdline.chars().take(200).collect(), uid: c.uid, netns: c.netns, remote: c.remote.to_string(), host: host.clone(), category: cat.clone(), agent_like: al });
        }
    }
    rep
}

/// Explicit host=ip pairs, plus (if `dns`) the resolved addresses of the watch list's exact host names (wildcards
/// cannot be resolved).
pub fn resolve_watch(wl: &[Watch], extra: &[(String, IpAddr)], dns: bool) -> HashMap<IpAddr, (String, String)> {
    let mut m = HashMap::new();
    for (h, ip) in extra {
        if let Some(w) = watched(wl, h) {
            m.insert(*ip, (h.clone(), w.category.clone()));
        }
    }
    for w in wl.iter().filter(|w| dns && !w.host.contains('*')) {
        if let Ok(it) = (w.host.as_str(), 443).to_socket_addrs() {
            for a in it {
                m.entry(a.ip()).or_insert((w.host.clone(), w.category.clone()));
            }
        }
    }
    m
}

// ------------------------------------------------------------------ MCP client configurations

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct McpEntry {
    pub client: String,
    pub file: String,
    pub name: String,
    pub transport: String,
    pub command: Option<String>,
    pub url: Option<String>,
    pub via_gateway: Option<bool>,
    pub issues: Vec<String>,
}

fn client_for(path: &Path) -> Option<(&'static str, &'static str)> {
    let name = path.file_name()?.to_str()?;
    let parent = path.parent().and_then(|p| p.file_name()).and_then(|s| s.to_str()).unwrap_or("");
    let full = path.to_string_lossy().to_ascii_lowercase();
    Some(match (name, parent) {
        ("claude_desktop_config.json", _) => ("claude-desktop", "mcpServers"),
        (".claude.json", _) => ("claude-code", "mcpServers"),
        (".mcp.json", _) => ("claude-code-project", "mcpServers"),
        ("mcp.json", ".cursor") => ("cursor", "mcpServers"),
        ("mcp.json", ".vscode") => ("vscode", "servers"),
        ("mcp_config.json", _) if full.contains("windsurf") => ("windsurf", "mcpServers"),
        ("settings.json", ".gemini") => ("gemini-cli", "mcpServers"),
        ("settings.json", "zed") => ("zed", "context_servers"),
        ("config.json", ".continue") => ("continue", "mcpServers"),
        ("config.toml", ".codex") => ("codex", "mcp_servers"),
        _ => return None,
    })
}

/// The few TOML shapes Codex uses for MCP servers: `[mcp_servers.NAME]` with string, string-array and inline-table values.
fn codex_toml(text: &str) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    let mut cur: Option<String> = None;
    for l in text.lines() {
        let l = l.trim();
        if l.starts_with('[') {
            cur = l.trim_matches(|c| c == '[' || c == ']').strip_prefix("mcp_servers.").map(|n| n.trim_matches('"').to_string());
            if let Some(n) = &cur {
                if n.contains('.') {
                    cur = None; // a sub-table such as [mcp_servers.x.env]
                } else {
                    out.insert(n.clone(), json!({}));
                }
            }
            continue;
        }
        let (Some(n), Some((k, v))) = (&cur, l.split_once('=')) else { continue };
        let (k, v) = (k.trim(), v.trim());
        let val = if v.starts_with('"') {
            Value::String(v.trim_matches('"').to_string())
        } else if v.starts_with('[') {
            Value::Array(v.trim_matches(|c| c == '[' || c == ']').split(',').map(|x| x.trim().trim_matches('"')).filter(|x| !x.is_empty()).map(|x| Value::String(x.to_string())).collect())
        } else if v.starts_with('{') {
            Value::Object(v.trim_matches(|c| c == '{' || c == '}').split(',').filter_map(|kv| kv.split_once('=')).map(|(a, b)| (a.trim().trim_matches('"').to_string(), Value::String(b.trim().trim_matches('"').to_string()))).collect())
        } else {
            Value::String(v.to_string())
        };
        if let Some(Value::Object(o)) = out.get_mut(n) {
            o.insert(k.to_string(), val);
        }
    }
    out
}

fn servers_of(v: &Value, key: &str) -> Vec<(String, Value)> {
    match v.get(key) {
        Some(Value::Object(m)) => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        Some(Value::Array(a)) => a.iter().enumerate().map(|(i, x)| (x["name"].as_str().map(String::from).unwrap_or_else(|| format!("#{i}")), x.clone())).collect(),
        _ => Vec::new(),
    }
}

fn url_host(u: &str) -> Option<(bool, String)> {
    let (tls, rest) = if let Some(r) = u.strip_prefix("https://") {
        (true, r)
    } else {
        (false, u.strip_prefix("http://")?)
    };
    let hp = rest.split(['/', '?', '#']).next()?;
    let hp = hp.rsplit('@').next()?;
    let host = if hp.starts_with('[') { hp.split(']').next()?.trim_start_matches('[').to_string() } else { hp.split(':').next()?.to_string() };
    Some((tls, host.to_ascii_lowercase()))
}

fn entry(client: &str, file: &Path, name: &str, s: &Value, gateway_hosts: &[String]) -> McpEntry {
    let command = s["command"].as_str().map(String::from);
    let args: Vec<String> = s["args"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let url = s["url"].as_str().or(s["serverUrl"].as_str()).or(s["httpUrl"].as_str()).map(String::from);
    let transport = if url.is_some() {
        s["type"].as_str().or(s["transport"].as_str()).unwrap_or("http").to_string()
    } else {
        "stdio".to_string()
    };
    let mut issues = Vec::new();
    let mut via_gateway = None;
    if let Some(u) = &url {
        match url_host(u) {
            Some((tls, host)) => {
                let local = host == "localhost" || host == "127.0.0.1" || host == "::1";
                let gw = gateway_hosts.iter().any(|g| g.eq_ignore_ascii_case(&host));
                via_gateway = Some(gw);
                if !tls && !local {
                    issues.push(format!("plaintext http to {host}"));
                }
                if !gw && !local {
                    issues.push(format!("remote MCP server {host} not reached through an AINEB gateway"));
                }
            }
            None => issues.push("unparseable url".into()),
        }
    }
    if let Some(c) = &command {
        if let Some(why) = crate::scan::unpinned_package(c, &args) {
            issues.push(format!("unpinned: {why}"));
        }
    }
    // secrets written into the config (names only are reported)
    for k in ["env", "headers"] {
        if let Some(m) = s[k].as_object() {
            for (n, v) in m {
                let Some(v) = v.as_str() else { continue };
                if v.starts_with("${") || v.starts_with("$env:") || v.is_empty() {
                    continue; // a reference, not a value
                }
                let high = crate::dlp::scan_secrets(v, false).iter().any(|h| h.severity == crate::dlp::Severity::High);
                let named = ["token", "secret", "password", "apikey", "api_key", "authorization", "key"].iter().any(|w| n.to_ascii_lowercase().contains(w));
                if high || (named && v.len() >= 12) {
                    issues.push(format!("credential written in {k}.{n}"));
                }
            }
        }
    }
    McpEntry { client: client.into(), file: file.to_string_lossy().into_owned(), name: name.into(), transport, command: command.map(|c| std::iter::once(c).chain(args).collect::<Vec<_>>().join(" ")), url, via_gateway, issues }
}

/// Find MCP client configuration files under `roots` (depth-limited, skipping build and VCS directories).
pub fn find_mcp_configs(roots: &[PathBuf], gateway_hosts: &[String]) -> Vec<McpEntry> {
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = roots.iter().map(|r| (r.clone(), 0)).collect();
    let mut visited = HashSet::new();
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                let n = e.file_name().to_string_lossy().into_owned();
                if depth < 7 && !["node_modules", ".git", "target", ".cache", "__pycache__", ".venv", "venv", "dist"].contains(&n.as_str()) && visited.insert(p.clone()) {
                    stack.push((p, depth + 1));
                }
                continue;
            }
            let Some((client, key)) = client_for(&p) else { continue };
            let Ok(text) = std::fs::read_to_string(&p) else { continue };
            if text.len() > 4 << 20 {
                continue;
            }
            let v: Value = if client == "codex" {
                json!({"mcp_servers": Value::Object(codex_toml(&text))})
            } else {
                match serde_json::from_str(&text) {
                    Ok(v) => v,
                    Err(_) => continue,
                }
            };
            for (n, s) in servers_of(&v, key) {
                out.push(entry(client, &p, &n, &s, gateway_hosts));
            }
            if client == "claude-code" {
                // per-project servers inside ~/.claude.json
                if let Some(projects) = v["projects"].as_object() {
                    for (proj, pv) in projects {
                        for (n, s) in servers_of(pv, "mcpServers") {
                            out.push(entry(&format!("claude-code:{proj}"), &p, &n, &s, gateway_hosts));
                        }
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| (&a.file, &a.name).cmp(&(&b.file, &b.name)));
    out
}

// ------------------------------------------------------------------ inventory

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct RegAgent {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub source: String,
}

/// Agents from an IdP registry export: Microsoft Graph (`{"value":[{"id","displayName"}]}`), Okta
/// (`[{"id","profile":{"name"}}]`) or the neutral form (`[{"id","name","source"}]`).
pub fn parse_registry(v: &Value) -> Vec<RegAgent> {
    let arr = v.get("value").and_then(Value::as_array).or(v.as_array()).cloned().unwrap_or_default();
    arr.iter()
        .filter_map(|a| {
            let id = a["id"].as_str()?.to_string();
            let (name, source) = if let Some(n) = a["displayName"].as_str() {
                (n.to_string(), "entra")
            } else if let Some(n) = a["profile"]["name"].as_str() {
                (n.to_string(), "okta")
            } else {
                (a["name"].as_str().unwrap_or(&id).to_string(), a["source"].as_str().unwrap_or("registry"))
            };
            Some(RegAgent { id, name, source: source.to_string() })
        })
        .collect()
}

/// `agent_map`: registry id -> AINEB agent id (SPIFFE ID) for agents that should be routed through AINEB.
pub fn inventory(registry: &[RegAgent], agent_map: &HashMap<String, String>, seen: &Value, flows: Option<&FlowReport>, host: Option<&HostReport>) -> Value {
    let seen_agents: BTreeMap<String, Value> = seen["agents"].as_array().map(|a| a.iter().filter_map(|x| Some((x["agent"].as_str()?.to_string(), x.clone()))).collect()).unwrap_or_default();
    let mapped: HashSet<&String> = agent_map.values().collect();
    let (mut routed, mut not_seen, mut unmapped) = (Vec::new(), Vec::new(), Vec::new());
    for r in registry {
        match agent_map.get(&r.id) {
            Some(a) if seen_agents.contains_key(a) => routed.push(json!({"id": r.id, "name": r.name, "source": r.source, "agent": a, "last_seen": seen_agents[a]["last_seen"]})),
            Some(a) => not_seen.push(json!({"id": r.id, "name": r.name, "source": r.source, "agent": a})),
            None => unmapped.push(json!({"id": r.id, "name": r.name, "source": r.source})),
        }
    }
    let unregistered: Vec<Value> = seen_agents.iter().filter(|(a, _)| !mapped.contains(a)).map(|(_, v)| v.clone()).collect();
    let mut bypass: Vec<Value> = Vec::new();
    if let Some(f) = flows {
        for b in &f.bypass {
            bypass.push(json!({"via": "network", "src": b.src, "host": b.host, "category": b.category, "flows": b.flows}));
        }
    }
    if let Some(h) = host {
        for b in &h.bypass {
            bypass.push(json!({"via": "process", "pid": b.pid, "exe": b.exe, "uid": b.uid, "host": b.host, "category": b.category, "agent_like": b.agent_like}));
        }
    }
    json!({
        "registered_and_routed": routed,
        "registered_not_seen_at_gateway": not_seen,
        "registered_not_mapped_to_aineb": unmapped,
        "seen_at_gateway_not_registered": unregistered,
        "active_bypass": bypass,
        "summary": {"registry": registry.len(), "routed": routed.len(), "not_seen": not_seen.len(), "not_mapped": unmapped.len(), "unregistered": unregistered.len(), "bypass": bypass.len()},
    })
}
