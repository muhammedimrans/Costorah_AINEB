//! aineb-discover: find agents that do not go through an AINEB gateway, and the agent tooling on a machine.
//!
//!   aineb-discover flows --format zeek|vpc|jsonl --input FILE [--dns dns.log] [--ssl ssl.log] [--map HOST=IP]...
//!                        --gateway IP[,IP...] [--watch watch.json] [--out report.json]
//!   aineb-discover host  --gateway IP:PORT[,..] [--map HOST=IP]... [--watch watch.json] [--proc /proc] [--no-resolve 1] [--out report.json]
//!   aineb-discover configs --root DIR [--root DIR]... [--gateway-host NAME]... [--out report.json]
//!   aineb-discover inventory --registry FILE [--agent-map FILE] --seen FILE [--flows FILE] [--host FILE] [--out FILE]
//!
//! Exit status: 0 nothing found, 3 bypass traffic / risky MCP configuration found, 2 usage or input error.
use aineb_token::discover::*;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

fn die(m: &str) -> ! {
    eprintln!("aineb-discover: {m}");
    std::process::exit(2)
}
fn read(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_else(|e| die(&format!("{p}: {e}")))
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let cmd = a.get(1).cloned().unwrap_or_default();
    let mut multi: HashMap<String, Vec<String>> = HashMap::new();
    let mut i = 2;
    while i < a.len() {
        let k = a[i].strip_prefix("--").unwrap_or_else(|| die(&format!("unexpected {}", a[i]))).to_string();
        let v = a.get(i + 1).cloned().unwrap_or_else(|| die(&format!("--{k} needs a value")));
        multi.entry(k).or_default().push(v);
        i += 2;
    }
    let one = |k: &str| multi.get(k).and_then(|v| v.last().cloned());
    let all = |k: &str| multi.get(k).cloned().unwrap_or_default();
    let watch: Vec<Watch> = match one("watch") {
        Some(f) => serde_json::from_str(&read(&f)).unwrap_or_else(|e| die(&format!("watch: {e}"))),
        None => default_watchlist(),
    };
    let maps: Vec<(String, IpAddr)> = all("map").iter().map(|m| {
        let (h, ip) = m.split_once('=').unwrap_or_else(|| die("--map HOST=IP"));
        (h.to_ascii_lowercase(), ip.parse().unwrap_or_else(|_| die(&format!("--map {m}: bad IP"))))
    }).collect();
    let (report, found): (Value, bool) = match cmd.as_str() {
        "flows" => {
            let text = read(&one("input").unwrap_or_else(|| die("--input")));
            let parsed = match one("format").as_deref().unwrap_or("zeek") {
                "zeek" => parse_zeek_conn(&text),
                "vpc" => parse_vpc(&text),
                "jsonl" => parse_jsonl(&text),
                f => die(&format!("unknown format {f}")),
            };
            let dns = one("dns").map(|f| parse_zeek_dns(&read(&f))).unwrap_or_default();
            let sni = one("ssl").map(|f| parse_zeek_ssl(&read(&f))).unwrap_or_default();
            let static_map: HashMap<IpAddr, String> = maps.iter().map(|(h, ip)| (*ip, h.clone())).collect();
            let gateways: Vec<IpAddr> = all("gateway").iter().flat_map(|g| g.split(',').map(|x| x.trim().parse().unwrap_or_else(|_| die(&format!("--gateway {x}"))))).collect::<Vec<_>>();
            let rep = analyze_flows(&parsed, &FlowCtx { watch: &watch, gateways: &gateways, dns: &dns, sni: &sni, static_map: &static_map });
            for f in &rep.bypass {
                eprintln!("BYPASS  {} -> {} ({}, {} flows, {} bytes, by {})", f.src, f.host, f.category, f.flows, f.bytes, f.matched_by);
            }
            for f in &rep.blocked {
                eprintln!("BLOCKED {} -> {} ({} attempts)", f.src, f.host, f.flows);
            }
            let found = !rep.bypass.is_empty();
            (serde_json::to_value(&rep).unwrap(), found)
        }
        "host" => {
            let gateways: Vec<SocketAddr> = all("gateway").iter().flat_map(|g| g.split(',').map(|x| x.trim().parse::<SocketAddr>().or_else(|_| x.trim().parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 0))).unwrap_or_else(|_| die(&format!("--gateway {x}"))))).collect();
            let conns = proc_connections(&PathBuf::from(one("proc").unwrap_or_else(|| "/proc".into())));
            let wips = resolve_watch(&watch, &maps, one("no-resolve").is_none());
            let rep = analyze_host(&conns, &wips, &gateways);
            for f in &rep.bypass {
                eprintln!("BYPASS  pid {} {} (uid {}, netns {}) -> {} {}{}", f.pid, f.exe, f.uid, f.netns, f.host, f.remote, f.agent_like.map(|a| format!(" [{a}]")).unwrap_or_default());
            }
            for (pid, exe, l) in &rep.agents {
                eprintln!("AGENT   pid {pid} {exe} [{l}]");
            }
            let found = !rep.bypass.is_empty();
            (serde_json::to_value(&rep).unwrap(), found)
        }
        "configs" => {
            let roots: Vec<PathBuf> = all("root").iter().map(PathBuf::from).collect();
            if roots.is_empty() {
                die("--root");
            }
            let entries = find_mcp_configs(&roots, &all("gateway-host"));
            for e in &entries {
                eprintln!("{:8} {:24} {:28} {}{}", e.transport, e.client, e.name, e.url.clone().or(e.command.clone()).unwrap_or_default(), if e.issues.is_empty() { String::new() } else { format!("  !! {}", e.issues.join("; ")) });
            }
            let risky = entries.iter().filter(|e| !e.issues.is_empty()).count();
            (json!({"servers": entries, "with_issues": risky}), risky > 0)
        }
        "inventory" => {
            let reg = parse_registry(&serde_json::from_str(&read(&one("registry").unwrap_or_else(|| die("--registry")))).unwrap_or_else(|e| die(&format!("registry: {e}"))));
            let amap: HashMap<String, String> = one("agent-map").map(|f| serde_json::from_str(&read(&f)).unwrap_or_else(|e| die(&format!("agent-map: {e}")))).unwrap_or_default();
            let seen: Value = serde_json::from_str(&read(&one("seen").unwrap_or_else(|| die("--seen")))).unwrap_or_else(|e| die(&format!("seen: {e}")));
            // flow / host reports produced by this tool are re-read as JSON
            let flows: Option<FlowReport> = one("flows").map(|f| {
                let v: Value = serde_json::from_str(&read(&f)).unwrap_or_default();
                FlowReport { bypass: v["bypass"].as_array().into_iter().flatten().filter_map(|b| Some(Finding { src: b["src"].as_str()?.into(), host: b["host"].as_str()?.into(), dst: b["dst"].as_str().unwrap_or("").into(), dport: b["dport"].as_u64().unwrap_or(0) as u16, category: b["category"].as_str().unwrap_or("").into(), matched_by: b["matched_by"].as_str().unwrap_or("").into(), action: FlowAction::Accept, flows: b["flows"].as_u64().unwrap_or(0), bytes: b["bytes"].as_u64().unwrap_or(0), first: 0.0, last: 0.0 })).collect(), ..Default::default() }
            });
            let host: Option<HostReport> = one("host").map(|f| {
                let v: Value = serde_json::from_str(&read(&f)).unwrap_or_default();
                HostReport { bypass: v["bypass"].as_array().into_iter().flatten().filter_map(|b| Some(HostFinding { pid: b["pid"].as_u64()? as u32, exe: b["exe"].as_str()?.into(), cmdline: String::new(), uid: b["uid"].as_u64().unwrap_or(0) as u32, netns: b["netns"].as_u64().unwrap_or(0), remote: b["remote"].as_str().unwrap_or("").into(), host: b["host"].as_str().unwrap_or("").into(), category: b["category"].as_str().unwrap_or("").into(), agent_like: None })).collect(), ..Default::default() }
            });
            let inv = inventory(&reg, &amap, &seen, flows.as_ref(), host.as_ref());
            eprintln!("{}", inv["summary"]);
            let found = inv["summary"]["bypass"].as_u64().unwrap_or(0) > 0 || inv["summary"]["unregistered"].as_u64().unwrap_or(0) > 0;
            (inv, found)
        }
        _ => die("usage: aineb-discover flows|host|configs|inventory ... (see the source header)"),
    };
    let text = serde_json::to_string_pretty(&report).unwrap();
    match one("out") {
        Some(f) => std::fs::write(&f, text).unwrap_or_else(|e| die(&format!("{f}: {e}"))),
        None => println!("{text}"),
    }
    let _ = BTreeSet::<u8>::new();
    std::process::exit(if found { 3 } else { 0 });
}
