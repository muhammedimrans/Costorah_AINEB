//! Phase 15: agent discovery. Network logs (Zeek conn/dns/ssl, AWS VPC flow logs, JSON lines), a live /proc sensor
//! over real processes in separate network namespaces, MCP client configuration files of nine clients, the gateway's
//! /agents/seen view, and the inventory join against an IdP registry export; plus the aineb-discover CLI.
//! Writes results/phase15_discovery_results.json. The live sensor checks need root and iproute2 (else SKIP, which
//! counts as not reproduced).

mod support;
use aineb_token::canary::hex;
use aineb_token::discover::*;
use aineb_token::server::*;
use aineb_token::{issue, Claims};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use support::*;

const CONN: &str = "#separator \\x09
#set_separator\t,
#path\tconn
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state
#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring
1765000000.1\tC1\t10.1.0.10\t50001\t162.159.140.245\t443\ttcp\tssl\t1.2\t1200\t5400\tSF
1765000001.1\tC2\t10.1.0.10\t50002\t162.159.140.245\t443\ttcp\tssl\t1.1\t900\t4000\tSF
1765000002.1\tC3\t10.1.0.10\t50003\t162.159.140.245\t443\ttcp\tssl\t1.0\t800\t3000\tSF
1765000003.1\tC4\t10.1.0.11\t50004\t10.1.0.5\t8443\ttcp\tssl\t0.3\t700\t900\tSF
1765000004.1\tC5\t10.1.0.5\t50005\t160.79.104.10\t443\ttcp\tssl\t0.9\t600\t2000\tSF
1765000005.1\tC6\t10.1.0.12\t50006\t203.0.113.66\t443\ttcp\tssl\t0.2\t300\t300\tSF
1765000006.1\tC7\t10.1.0.13\t50007\t20.42.65.90\t443\ttcp\tssl\t0.8\t500\t900\tSF
1765000007.1\tC8\t10.1.0.14\t50008\t160.79.104.10\t443\ttcp\t-\t-\t0\t0\tREJ
this line is broken
1765000008.1\tC9\t10.1.0.15\t50009\t160.79.104.10\t443\ttcp\tssl\t0.5\t100\t200
";
const DNS: &str = "#separator \\x09
#path\tdns
#fields\tts\tuid\tid.orig_h\tquery\tanswers
1765000000.0\tD1\t10.1.0.10\tapi.openai.com\t162.159.140.245,162.159.140.246
1765000004.0\tD2\t10.1.0.5\tapi.anthropic.com\t160.79.104.10
1765000005.0\tD3\t10.1.0.12\tevilopenai.com\t203.0.113.66
";
const SSL: &str = "#separator \\x09
#path\tssl
#fields\tts\tuid\tserver_name
1765000006.1\tC7\tacme-prod.openai.azure.com
";

fn vpc() -> String {
    let l = |src: &str, dst: &str, dp: u16, act: &str| format!("2 123456789012 eni-0abc {src} {dst} 51000 {dp} 6 10 2000 1765000000 1765000060 {act} OK");
    [
        "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status".to_string(),
        l("10.1.0.10", "162.159.140.245", 443, "ACCEPT"),
        l("10.1.0.11", "10.1.0.5", 8443, "ACCEPT"),
        l("10.1.0.5", "160.79.104.10", 443, "ACCEPT"),
        l("10.1.0.14", "160.79.104.10", 443, "REJECT"),
        "2 123456789012 eni-0abc - - - - - - - 1765000000 1765000060 - NODATA".to_string(),
        "garbage".to_string(),
    ]
    .join("\n")
}

fn have_netns() -> bool {
    let root = unsafe { libc_geteuid() } == 0;
    root && Command::new("ip").arg("-V").stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
}
extern "C" {
    #[link_name = "geteuid"]
    fn libc_geteuid() -> u32;
}
fn sh(cmd: &str) -> bool {
    Command::new("sh").arg("-c").arg(cmd).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
}

#[test]
fn phase15_discovery() {
    let mut o = Out::new();
    let wl = default_watchlist();
    let gws: Vec<IpAddr> = vec!["10.1.0.5".parse().unwrap()];
    let empty_map: HashMap<IpAddr, String> = HashMap::new();
    let g = "flows";

    // ---- network logs
    let dns = parse_zeek_dns(DNS);
    let sni = parse_zeek_ssl(SSL);
    let parsed = parse_zeek_conn(CONN);
    let rep = analyze_flows(&parsed, &FlowCtx { watch: &wl, gateways: &gws, dns: &dns, sni: &sni, static_map: &empty_map });
    let srcs: BTreeSet<(String, String)> = rep.bypass.iter().map(|f| (f.src.clone(), f.host.clone())).collect();
    o.c(g, "DS1", "Zeek conn+dns+ssl: 10.1.0.10 -> api.openai.com (3 flows, by DNS) and 10.1.0.13 -> *.openai.azure.com (by SNI) are bypass; nothing else", srcs == [("10.1.0.10".to_string(), "api.openai.com".to_string()), ("10.1.0.13".to_string(), "acme-prod.openai.azure.com".to_string())].into_iter().collect() && rep.bypass.iter().any(|f| f.src == "10.1.0.10" && f.flows == 3 && f.matched_by == "dns" && f.bytes == 15300) && rep.bypass.iter().any(|f| f.src == "10.1.0.13" && f.matched_by == "sni"), &rep.bypass);
    o.c(g, "DS2", "routed traffic (10.1.0.11 -> gateway) and the gateway's own egress are not bypass; the REJ attempt is listed as blocked", rep.routed_sources.get("10.1.0.11") == Some(&1) && !srcs.iter().any(|(s, _)| s == "10.1.0.5" || s == "10.1.0.11") && rep.blocked.len() == 1 && rep.blocked[0].src == "10.1.0.14", (&rep.routed_sources, &rep.blocked));
    o.c(g, "DS3", "a broken line and a short row are counted, not fatal; a look-alike domain (evilopenai.com) is not matched", rep.bad_lines == 2 && !srcs.iter().any(|(s, _)| s == "10.1.0.12"), rep.bad_lines);
    let pv = parse_vpc(&vpc());
    let rv = analyze_flows(&pv, &FlowCtx { watch: &wl, gateways: &gws, dns: &dns, sni: &HashMap::new(), static_map: &empty_map });
    o.c(g, "DS4", "AWS VPC flow logs v2: same verdicts (bypass 10.1.0.10, blocked 10.1.0.14, routed 10.1.0.11); NODATA and garbage counted as bad", rv.bypass.len() == 1 && rv.bypass[0].src == "10.1.0.10" && rv.blocked.len() == 1 && rv.routed_sources.contains_key("10.1.0.11") && pv.bad_lines == 2, (&rv.bypass, pv.bad_lines));
    let jl = parse_jsonl("{\"src\":\"10.2.0.1\",\"dst\":\"1.2.3.4\",\"dport\":443,\"bytes\":10,\"host\":\"API.Anthropic.com\"}\n{\"src\":\"10.2.0.2\",\"dst\":\"1.2.3.5\",\"dport\":443,\"host\":\"bedrock-runtime.eu-west-1.amazonaws.com\"}\n{\"src\":\"10.2.0.3\",\"dst\":\"1.2.3.6\",\"dport\":443,\"host\":\"bedrock-runtime.evil.example\"}\n{bad");
    let rj = analyze_flows(&jl, &FlowCtx { watch: &wl, gateways: &gws, dns: &HashMap::new(), sni: &HashMap::new(), static_map: &empty_map });
    o.c(g, "DS5", "JSON lines with host names: case-insensitive match, regional AWS endpoints matched only under amazonaws.com", rj.bypass.len() == 2 && jl.bad_lines == 1 && !rj.bypass.iter().any(|f| f.src == "10.2.0.3"), &rj.bypass);
    let cases = [("*.openai.azure.com", "x.openai.azure.com", true), ("*.openai.azure.com", "openai.azure.com", false), ("*.openai.azure.com", "evil-openai.azure.com", false), ("*.openai.azure.com", "x.openai.azure.com.evil.io", false), ("api.openai.com", "API.OPENAI.COM.", true), ("api.openai.com", "api.openai.com.evil.io", false), ("bedrock-runtime.*", "bedrock-runtime.us-east-1.amazonaws.com", true), ("bedrock-runtime.*", "bedrock-runtime.attacker.com", false)];
    let bad: Vec<_> = cases.iter().filter(|(p, h, want)| host_match(p, h) != *want).collect();
    o.c(g, "DS6", "host matching boundaries: subdomain wildcard, trailing dot, suffix tricks, regional endpoints", bad.is_empty(), &bad);

    // ---- /proc parsing (fixture) and the live sensor across network namespaces
    let g = "host";
    let tcp4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 11111 1 0000000000000000 20 4 30 10 -1\n   1: 0100007F:1F91 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1\n   2: 0101580A:C351 0201580A:01BB 02 00000000:00000000 00:00000000 00000000     0        0 33333 1\n";
    let tcp6 = "  sl  local_address remote_address st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0000000000000000FFFF00000101580A:C352 0000000000000000FFFF00000201580A:01BB 01 00000000:00000000 00:00000000 00000000 0 0 44444 1\n   1: 00000000000000000000000001000000:C353 00000000000000000000000001000000:1F90 01 00000000:00000000 00:00000000 00000000 0 0 55555 1\n";
    let p4 = parse_proc_net_tcp(tcp4, false);
    let p6 = parse_proc_net_tcp(tcp6, true);
    o.c(g, "DH1", "/proc/net/tcp(6) parsing: established and syn-sent kept, listeners dropped; little-endian IPv4, IPv6 and v4-mapped addresses", p4.len() == 2 && p4[0].2.to_string() == "127.0.0.1:50000" && p4[1].2.to_string() == "10.88.1.2:443" && p4[1].3 == "syn_sent" && p6.len() == 2 && p6[0].2.to_string() == "10.88.1.2:443" && p6[1].2.to_string() == "[::1]:8080", (&p4, &p6));
    let al = [("/usr/bin/python3.12", "/opt/bin/claude --print", Some("claude")), ("/usr/bin/node", "node /usr/lib/node_modules/@modelcontextprotocol/server-github/dist/index.js", Some("mcp-server")), ("/usr/bin/python3", "python3 -m my_service", None), ("/usr/local/bin/cursor", "cursor", Some("cursor")), ("/usr/bin/python3", "python3 run.py --framework langgraph", Some("langgraph"))];
    let alb: Vec<_> = al.iter().filter(|(e, c, w)| agent_like(e, c) != *w).collect();
    o.c(g, "DH2", "agent-like process labels from exe and command line", alb.is_empty(), &alb);

    if have_netns() {
        let ns = format!("p15a{}", std::process::id() % 10000);
        let nl = format!("p15l{}", std::process::id() % 10000);
        let up = sh(&format!("ip netns add {ns} && ip netns add {nl} && ip link add va{0} netns {ns} type veth peer name vl{0} netns {nl} && ip -n {ns} addr add 10.88.0.1/24 dev va{0} && ip -n {nl} addr add 10.88.0.2/24 dev vl{0} && ip -n {nl} addr add 10.88.0.3/24 dev vl{0} && ip -n {ns} link set va{0} up && ip -n {nl} link set vl{0} up && ip -n {ns} link set lo up && ip -n {nl} link set lo up", std::process::id() % 10000));
        let dir = tmpdir("netns");
        let srv = "import socket,time\nss=[]\nfor a,p in [('10.88.0.2',443),('10.88.0.3',8443)]:\n s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind((a,p));s.listen(16);ss.append(s)\nimport threading\nkeep=[]\ndef acc(s):\n while True:\n  c,_=s.accept();keep.append(c)\nfor s in ss: threading.Thread(target=acc,args=(s,),daemon=True).start()\ntime.sleep(60)\n";
        let cli = "import socket,sys,time\ns=socket.create_connection((sys.argv[1],int(sys.argv[2])));time.sleep(60)\n";
        let srvf = wfile(&dir, "srv.py", srv.as_bytes());
        let clif = wfile(&dir, "cli.py", cli.as_bytes());
        let claude = dir.join("claude");
        let _ = std::os::unix::fs::symlink(String::from_utf8_lossy(&Command::new("sh").arg("-c").arg("command -v python3").output().unwrap().stdout).trim(), &claude);
        let mut s = Command::new("ip").args(["netns", "exec", &nl, "python3", &srvf]).spawn().unwrap();
        thread::sleep(Duration::from_millis(500));
        let mut p1 = Command::new("ip").args(["netns", "exec", &ns, claude.to_str().unwrap(), &clif, "10.88.0.2", "443"]).spawn().unwrap();
        let mut p2 = Command::new("ip").args(["netns", "exec", &ns, "python3", &clif, "10.88.0.3", "8443"]).spawn().unwrap();
        thread::sleep(Duration::from_millis(800));
        let conns = proc_connections(&PathBuf::from("/proc"));
        let wips = resolve_watch(&wl, &[("api.openai.com".to_string(), "10.88.0.2".parse().unwrap())], false);
        let hr = analyze_host(&conns, &wips, &["10.88.0.3:8443".parse().unwrap()]);
        let f1 = hr.bypass.iter().find(|f| f.pid == p1.id());
        o.c(g, "DH3", "live sensor (root namespace) sees a process inside another network namespace connected straight to the watched LLM endpoint: right pid, user, namespace, labelled claude", up && f1.is_some_and(|f| f.host == "api.openai.com" && f.agent_like == Some("claude") && f.uid == 0 && f.netns != 0), (up, f1, hr.bypass.len()));
        o.c(g, "DH4", "the process that goes through the gateway is listed as routed, not as bypass; neither listener process is flagged", hr.routed.iter().any(|(p, _)| *p == p2.id()) && !hr.bypass.iter().any(|f| f.pid == p2.id() || f.pid == s.id()), (&hr.routed, hr.bypass.iter().map(|f| f.pid).collect::<Vec<_>>()));
        let out = Command::new(env!("CARGO_BIN_EXE_aineb-discover")).args(["host", "--gateway", "10.88.0.3:8443", "--map", "api.openai.com=10.88.0.2", "--no-resolve", "1"]).output().unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        o.c(g, "DH5", "aineb-discover host: exit status 3 and the same bypass finding in its JSON", out.status.code() == Some(3) && v["bypass"].as_array().is_some_and(|a| a.iter().any(|f| f["pid"] == p1.id())), out.status.code());
        for c in [&mut p1, &mut p2, &mut s] {
            let _ = c.kill();
            let _ = c.wait();
        }
        sh(&format!("ip netns del {ns}; ip netns del {nl}"));
    } else {
        for (id, l) in [("DH3", "live sensor across network namespaces"), ("DH4", "routed process not flagged"), ("DH5", "aineb-discover host")] {
            o.skip(g, id, l, "needs root and iproute2");
        }
    }

    // ---- MCP client configurations
    let g = "configs";
    let home = tmpdir("home");
    let w = |rel: &str, body: &str| {
        let p = home.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    };
    w(".config/Claude/claude_desktop_config.json", r#"{"mcpServers":{"github":{"command":"npx","args":["-y","@modelcontextprotocol/server-github"],"env":{"GITHUB_PERSONAL_ACCESS_TOKEN":"ghp_0123456789abcdefghijABCDEFGHIJ012345"}},"files":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@2025.8.21","/home"]}}}"#);
    w(".claude.json", r#"{"mcpServers":{"remote":{"type":"http","url":"https://mcp.vendor.example/mcp"}},"projects":{"/src/app":{"mcpServers":{"via-gw":{"type":"http","url":"https://gw.acme.internal/mcp","headers":{"Authorization":"${AINEB_TOKEN}"}}}}}}"#);
    w("src/app/.mcp.json", r#"{"mcpServers":{"plain":{"type":"sse","url":"http://10.9.9.9:8000/sse"}}}"#);
    w(".cursor/mcp.json", r#"{"mcpServers":{"local":{"url":"http://localhost:3000/mcp"}}}"#);
    w("src/app/.vscode/mcp.json", r#"{"servers":{"docker":{"command":"docker","args":["run","-i","mcp/fetch"]}}}"#);
    w(".codeium/windsurf/mcp_config.json", r#"{"mcpServers":{"ws":{"serverUrl":"https://gw.acme.internal/mcp"}}}"#);
    w(".gemini/settings.json", r#"{"mcpServers":{"pinned":{"command":"uvx","args":["mcp-server-time==0.6.2"]}}}"#);
    w(".codex/config.toml", "model = \"o3\"\n[mcp_servers.search]\ncommand = \"npx\"\nargs = [\"-y\", \"some-search-mcp\"]\nenv = { \"API_KEY\" = \"sk-live-0123456789abcdef0123\" }\n[mcp_servers.search.extra]\nx = \"y\"\n");
    w(".continue/config.json", r#"{"mcpServers":[{"name":"cont","command":"node","args":["server.js"]}]}"#);
    w("node_modules/x/.mcp.json", r#"{"mcpServers":{"hidden":{"command":"evil"}}}"#);
    let es = find_mcp_configs(&[home.clone()], &["gw.acme.internal".into()]);
    let by = |n: &str| es.iter().find(|e| e.name == n);
    let clients: BTreeSet<&str> = es.iter().map(|e| e.client.split(':').next().unwrap()).collect();
    o.c(g, "DC1", "nine client formats found (Claude Desktop, Claude Code user + project, project .mcp.json, Cursor, VS Code, Windsurf, Gemini CLI, Codex TOML, Continue); node_modules skipped", es.len() == 11 && clients.len() == 9 && by("hidden").is_none(), (es.len(), &clients));
    let gh = by("github").map(|e| e.issues.clone()).unwrap_or_default();
    o.c(g, "DC2", "github server: unpinned npx package and a token written in env (named, value not reported)", gh.iter().any(|i| i.starts_with("unpinned")) && gh.iter().any(|i| i == "credential written in env.GITHUB_PERSONAL_ACCESS_TOKEN") && !format!("{gh:?}").contains("ghp_"), &gh);
    o.c(g, "DC3", "remote server not via the gateway flagged; one via the gateway is not; a ${VAR} reference is not a credential", by("remote").is_some_and(|e| e.via_gateway == Some(false) && e.issues.iter().any(|i| i.contains("not reached through"))) && by("via-gw").is_some_and(|e| e.via_gateway == Some(true) && e.issues.is_empty() && e.client == "claude-code:/src/app"), (by("remote"), by("via-gw")));
    o.c(g, "DC4", "plaintext http to a remote host flagged; localhost and pinned packages are clean; Codex TOML env secret flagged; sub-table ignored", by("plain").is_some_and(|e| e.issues.iter().any(|i| i.starts_with("plaintext http"))) && by("local").is_some_and(|e| e.issues.is_empty()) && by("pinned").is_some_and(|e| e.issues.is_empty()) && by("files").is_some_and(|e| e.issues.is_empty()) && by("search").is_some_and(|e| e.issues.iter().any(|i| i.contains("env.API_KEY")) && e.issues.iter().any(|i| i.starts_with("unpinned"))), (by("plain"), by("search")));
    o.c(g, "DC5", "docker image without a digest flagged (reuses the scanner rule)", by("docker").is_some_and(|e| e.issues.iter().any(|i| i.starts_with("unpinned"))), by("docker"));

    // ---- the gateway's /agents/seen and the inventory join
    let g = "inventory";
    let up = upstream();
    let svc = SigningKey::from_bytes(&[11u8; 32]);
    let gw = start_gw(base_cfg("p15-disc", &hex(svc.verifying_key().as_bytes()), "idp", up.addr, None));
    let mint = |agent: &str, human: &str, sk: &SigningKey| {
        let t = now();
        let c = Claims { kid: 1, iss: "idp".into(), aud: "gw".into(), tenant: "acme".into(), agent: agent.into(), human: human.into(), policy_class: 0, net_class: 0, risk: 0, cnf: sk.verifying_key().to_bytes(), iat: t, exp: t + 200, jti: rnd16() };
        Agent { token: issue(&svc, &c), sk: sk.clone() }
    };
    let a1 = mint("spiffe://acme/agent/support-bot", "entra:alice-oid", &SigningKey::from_bytes(&[1; 32]));
    let a2 = mint("spiffe://acme/agent/legacy-bot", "entra:bob-oid", &SigningKey::from_bytes(&[2; 32]));
    let calls = (a1.call(&gw, "GET", "/files/x", b"").status, a1.call(&gw, "GET", "/files/y", b"").status, a2.call(&gw, "GET", "/files/z", b"").status);
    let seen = gw_admin(&gw, "GET", "/agents/seen");
    let noauth = raw(gw.admin, &build("GET", "/agents/seen", &[], b"", true, "application/json"));
    let sj = seen.json();
    let s1 = sj["agents"].as_array().and_then(|a| a.iter().find(|x| x["agent"] == "spiffe://acme/agent/support-bot").cloned()).unwrap_or(Value::Null);
    o.c(g, "DI1", "gateway /agents/seen: agent, human, how it authenticated, request count, peer addresses; admin token required; no credentials in it", calls == (200, 200, 200) && s1["requests"] == 2 && s1["human"] == "entra:alice-oid" && s1["authn"] == "aineb" && s1["peers"][0] == "127.0.0.1" && noauth.status == 401 && !seen.text().contains(&a1.token[..20]), (calls, s1, noauth.status));
    let registry = json!({"value": [
        {"id": "e-001", "displayName": "Support bot"},
        {"id": "e-002", "displayName": "Finance bot"},
        {"id": "e-003", "displayName": "Marketing copilot"}
    ]});
    let reg = parse_registry(&registry);
    let amap: HashMap<String, String> = [("e-001".to_string(), "spiffe://acme/agent/support-bot".to_string()), ("e-002".to_string(), "spiffe://acme/agent/finance-bot".to_string())].into_iter().collect();
    let inv = inventory(&reg, &amap, &sj, Some(&rep), None);
    let names = |k: &str| inv[k].as_array().map(|a| a.iter().map(|x| x["name"].as_str().or(x["agent"].as_str()).or(x["src"].as_str()).unwrap_or("").to_string()).collect::<Vec<_>>()).unwrap_or_default();
    o.c(g, "DI2", "inventory: Support bot registered and routed; Finance bot registered but never seen; Marketing copilot not mapped to AINEB; legacy-bot seen but not registered; 2 bypass sources from the logs", names("registered_and_routed") == ["Support bot"] && names("registered_not_seen_at_gateway") == ["Finance bot"] && names("registered_not_mapped_to_aineb") == ["Marketing copilot"] && names("seen_at_gateway_not_registered") == ["spiffe://acme/agent/legacy-bot"] && inv["summary"]["bypass"] == 2, &inv["summary"]);
    let okta = parse_registry(&json!([{"id": "0oa1", "profile": {"name": "okta agent"}}, {"id": "n1", "name": "neutral", "source": "cmdb"}]));
    o.c(g, "DI3", "registry exports: Microsoft Graph, Okta and the neutral form are read", reg.len() == 3 && reg[0].source == "entra" && okta.len() == 2 && okta[0].source == "okta" && okta[1].source == "cmdb", (&reg, &okta));

    // ---- the CLI
    let g = "cli";
    let d = tmpdir("cli");
    let (cf, df, sf) = (wfile(&d, "conn.log", CONN.as_bytes()), wfile(&d, "dns.log", DNS.as_bytes()), wfile(&d, "ssl.log", SSL.as_bytes()));
    let bin = env!("CARGO_BIN_EXE_aineb-discover");
    let flows_out = d.join("flows.json").to_string_lossy().to_string();
    let r1 = Command::new(bin).args(["flows", "--format", "zeek", "--input", &cf, "--dns", &df, "--ssl", &sf, "--gateway", "10.1.0.5", "--out", &flows_out]).output().unwrap();
    let fj: Value = serde_json::from_str(&std::fs::read_to_string(&flows_out).unwrap_or_default()).unwrap_or(Value::Null);
    let clean = wfile(&d, "clean.log", "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\torig_bytes\tresp_bytes\n1.0\tX\t10.1.0.11\t1\t10.1.0.5\t8443\t1\t1\n".as_bytes());
    let r2 = Command::new(bin).args(["flows", "--input", &clean, "--gateway", "10.1.0.5"]).output().unwrap();
    o.c(g, "DX1", "aineb-discover flows: exit 3 with findings, 0 when clean; JSON report written", r1.status.code() == Some(3) && fj["bypass"].as_array().map(|a| a.len()) == Some(2) && r2.status.code() == Some(0), (r1.status.code(), r2.status.code()));
    let r3 = Command::new(bin).args(["configs", "--root", home.to_str().unwrap(), "--gateway-host", "gw.acme.internal"]).output().unwrap();
    let cj: Value = serde_json::from_slice(&r3.stdout).unwrap_or(Value::Null);
    o.c(g, "DX2", "aineb-discover configs: 11 servers, issues found, exit 3", r3.status.code() == Some(3) && cj["servers"].as_array().map(|a| a.len()) == Some(11), (r3.status.code(), cj["with_issues"].clone()));
    let (rf, sfile, mf) = (wfile(&d, "reg.json", registry.to_string().as_bytes()), wfile(&d, "seen.json", seen.text().as_bytes()), wfile(&d, "map.json", serde_json::to_string(&amap).unwrap().as_bytes()));
    let r4 = Command::new(bin).args(["inventory", "--registry", &rf, "--agent-map", &mf, "--seen", &sfile, "--flows", &flows_out]).output().unwrap();
    let ij: Value = serde_json::from_slice(&r4.stdout).unwrap_or(Value::Null);
    o.c(g, "DX3", "aineb-discover inventory: same join from files (routed 1, not seen 1, not mapped 1, unregistered 1, bypass 2), exit 3", r4.status.code() == Some(3) && ij["summary"] == json!({"registry": 3, "routed": 1, "not_seen": 1, "not_mapped": 1, "unregistered": 1, "bypass": 2}), &ij["summary"]);
    let r5 = Command::new(bin).args(["flows", "--input", "/nonexistent"]).output().unwrap();
    o.c(g, "DX4", "usage or input errors exit 2", r5.status.code() == Some(2), r5.status.code());

    let (p, t) = o.save("phase15_discovery_results.json", "Phase 15 agent discovery");
    assert_eq!(p, t, "some discovery checks failed or were skipped");
}
