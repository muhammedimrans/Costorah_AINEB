//! aineb-scan: finds the six silent fail-opens (FO-01..FO-06) from the research phases, plus AINEB-specific
//! misconfigurations, in configuration files and source. "Silent" means the broken setup answers 200 / allows
//! traffic and logs no error, so nothing but a check like this notices.
//!
//!   FO-01  Envoy ext_authz without clear_route_cache while routes match on headers: every request is routed BEFORE
//!          the authorizer adds its headers, so all agents land on the default route (HTTP 200, wrong policy class).
//!   FO-02  File-based RDS updated in place: Envoy only reloads on a rename into the watched path, so a revocation
//!          written in place never takes effect.
//!   FO-03  The key that signs delegation claims is readable by the agent: the agent can mint "human = anyone".
//!   FO-04  Unbounded stale allow: ext_authz failure_mode_allow, an AINEB gateway without revocation, or a revocation
//!          staleness limit above 5 s.
//!   FO-05  eBPF verdict map keyed by destination only: one agent's ALLOW for (ip, port) applies to every agent.
//!   FO-06  set_filter_state with envoy.string shared with upstream to partition pools: envoy.string is not hashable,
//!          so all classes share one upstream connection pool.
//!
//! Each finding is PASS (checked, safe), FAIL (the fail-open is present) or REVIEW (cannot be decided from the files;
//! a person must look). Only FAIL changes the exit code, unless --strict.

use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Fail,
    Review,
    Pass,
}
impl Status {
    pub fn name(&self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Review => "REVIEW",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule: &'static str,
    pub status: Status,
    pub file: String,
    pub location: String,
    pub detail: String,
    pub fix: &'static str,
}

pub fn rule_title(rule: &str) -> &'static str {
    match rule {
        "FO-01" => "Envoy ext_authz route-cache bypass",
        "FO-02" => "File-based RDS updated in place (revocation never applies)",
        "FO-03" => "Delegation signing key readable by the agent",
        "FO-04" => "Unbounded stale allow (authz or revocation failure lets traffic through)",
        "FO-05" => "Destination-only eBPF verdict map",
        "FO-06" => "Non-hashable envoy.string filter state collapses connection pools",
        "AN-01" => "Gateway replicas with an in-memory nonce store (cross-replica replay)",
        "AN-02" => "Admin API reachable from the network",
        "AN-03" => "Identity service accepts tokens over plain HTTP on a non-loopback address",
        "AN-04" => "Gateway without TLS",
        "IS-01" => "Istio AuthorizationPolicy ALLOW rule that matches every request",
        "IS-02" => "Istio mTLS in PERMISSIVE mode (plaintext accepted, workload identity not enforced)",
        "AN-05" => "MCP tool pins kept only in memory (a restart re-trusts changed tools)",
        "AN-06" => "Gateway sends unsigned identity headers to upstreams (no transaction tokens)",
        "MC-01" => "MCP tool definition carries hidden characters or planted instructions (tool poisoning)",
        "MC-02" => "MCP server started from an unpinned package or image (supply chain)",
        "MC-03" => "Secret in plain text in an MCP server's environment or arguments",
        "MC-04" => "Remote MCP server over plain HTTP",
        "MC-05" => "MCP server launched through a shell or a downloaded script",
        "MC-06" => "Two MCP servers offer the same tool name (tool shadowing)",
        "PARSE" => "File could not be parsed",
        _ => "unknown rule",
    }
}
fn severity(rule: &str) -> &'static str {
    match rule {
        "FO-01" | "FO-02" | "FO-03" | "FO-04" | "AN-01" | "AN-03" | "IS-01" => "critical",
        "FO-05" | "FO-06" | "MC-01" | "MC-03" | "MC-05" => "high",
        _ => "medium",
    }
}

#[derive(Debug, Default, Clone)]
pub struct Opts {
    /// uid the agent runs as: a delegation signing key owned by it is FO-03 FAIL
    pub agent_uid: Option<u32>,
    /// stop walking after this long (the quick scan uses 60 s)
    pub time_budget: Option<Duration>,
    pub max_file_bytes: u64,
}

#[derive(Debug, Default)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub truncated: bool,
    pub elapsed: Duration,
}
impl Report {
    pub fn count(&self, s: Status) -> usize {
        self.findings.iter().filter(|f| f.status == s).count()
    }
    pub fn worst(&self, rule: &str) -> Option<Status> {
        self.findings.iter().filter(|f| f.rule == rule).map(|f| f.status).min()
    }
}

// ------------------------------------------------------------------ walking

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "dist", ".venv", "__pycache__"];

fn collect(paths: &[PathBuf], out: &mut Vec<PathBuf>, deadline: Option<Instant>, truncated: &mut bool) {
    let mut stack: Vec<PathBuf> = paths.to_vec();
    let mut seen = BTreeSet::new();
    while let Some(p) = stack.pop() {
        if deadline.is_some_and(|d| Instant::now() > d) {
            *truncated = true;
            return;
        }
        let Ok(meta) = std::fs::symlink_metadata(&p) else { continue };
        if meta.file_type().is_symlink() {
            // follow a symlink only to a regular file (k8s ConfigMap-style RDS); never into directories (loops)
            if std::fs::metadata(&p).map(|m| m.is_file()).unwrap_or(false) {
                out.push(p);
            }
            continue;
        }
        if meta.is_dir() {
            if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| SKIP_DIRS.contains(&n)) && !paths.contains(&p) {
                continue;
            }
            let Ok(canon) = p.canonicalize() else { continue };
            if !seen.insert(canon) {
                continue;
            }
            if let Ok(rd) = std::fs::read_dir(&p) {
                let mut kids: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                kids.sort();
                stack.extend(kids.into_iter().rev());
            }
        } else if meta.is_file() {
            out.push(p);
        }
    }
}

enum Kind {
    Structured(Value),
    BpfC(String),
    Script(String),
    Other,
}

fn classify(path: &Path, bytes: &[u8]) -> Result<Kind, String> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
    let text = || String::from_utf8_lossy(bytes).to_string();
    if name.ends_with(".json") {
        return serde_json::from_slice(bytes).map(Kind::Structured).map_err(|e| format!("json: {e}"));
    }
    if name.ends_with(".yaml") || name.ends_with(".yml") {
        // a YAML stream may hold several documents (kubectl style); scan them all as one array
        let mut docs = Vec::new();
        for d in serde_yaml::Deserializer::from_slice(bytes) {
            let v: Value = serde::Deserialize::deserialize(d).map_err(|e| format!("yaml: {e}"))?;
            docs.push(v);
        }
        return Ok(Kind::Structured(if docs.len() == 1 { docs.pop().unwrap() } else { Value::Array(docs) }));
    }
    if name.ends_with(".bpf.c") || (name.ends_with(".c") && text().contains("SEC(")) {
        return Ok(Kind::BpfC(text()));
    }
    if name.ends_with(".sh") || name.ends_with(".bash") || name.ends_with(".py") || name == "makefile" || name.ends_with(".mk") {
        return Ok(Kind::Script(text()));
    }
    Ok(Kind::Other)
}

// ------------------------------------------------------------------ MCP (phase 14)

pub fn unpinned_package(cmd: &str, args: &[String]) -> Option<String> {
    let base = cmd.rsplit('/').next().unwrap_or(cmd);
    let runners = ["npx", "uvx", "pipx", "bunx", "pnpx", "yarn", "pnpm", "deno"];
    if runners.contains(&base) {
        // the first argument that names a package: npm "name@1.2.3" / "@scope/name@1.2.3", python "name==1.2.3"
        let pkg = args.iter().find(|a| !a.starts_with('-') && *a != "dlx" && *a != "run" && *a != "exec")?;
        let pinned = if pkg.starts_with('@') { pkg[1..].contains('@') } else { pkg.contains('@') || pkg.contains("==") };
        if !pinned || pkg.ends_with("@latest") || pkg.ends_with("@next") {
            return Some(format!("{base} {pkg} (no fixed version: whatever is published next runs)"));
        }
    }
    if base == "docker" || base == "podman" {
        let with_value = ["-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "--entrypoint", "-w", "--workdir", "-u", "--user", "--mount", "-l", "--label", "--env-file", "--platform", "--cap-add", "--cap-drop"];
        let mut it = args.iter().skip_while(|a| *a != "run").skip(1);
        let mut img = None;
        while let Some(a) = it.next() {
            if with_value.contains(&a.as_str()) {
                it.next();
                continue;
            }
            if a.starts_with('-') {
                continue;
            }
            img = Some(a);
            break;
        }
        if let Some(img) = img {
            if !img.contains("@sha256:") {
                return Some(format!("{base} image {img} without a @sha256 digest"));
            }
        }
    }
    None
}

fn mcp_rules(ctx: &mut Ctx, file: &str, v: &Value, objs: &[(String, &serde_json::Map<String, Value>)]) {
    // client configs: {"mcpServers": {...}} (Claude, Cursor, many others) or {"servers": {...}} (VS Code)
    for (path, m) in objs {
        for key in ["mcpServers", "servers"] {
            let Some(servers) = m.get(key).and_then(|x| x.as_object()) else { continue };
            for (name, sv) in servers {
                let Some(sv) = sv.as_object() else { continue };
                if !(sv.contains_key("command") || sv.contains_key("url")) {
                    continue;
                }
                let loc = format!("{path}.{key}.{name}");
                let cmd = s(sv, "command").unwrap_or("");
                let args: Vec<String> = sv.get("args").and_then(|a| a.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
                if !cmd.is_empty() {
                    match unpinned_package(cmd, &args) {
                        Some(d) => ctx.findings.push(Finding { rule: "MC-02", status: Status::Fail, file: file.into(), location: loc.clone(), detail: d, fix: "pin an exact version (pkg@1.2.3, pkg==1.2.3) or an image digest (@sha256:...)" }),
                        None => ctx.findings.push(Finding { rule: "MC-02", status: Status::Pass, file: file.into(), location: loc.clone(), detail: format!("{cmd}: no unpinned package runner"), fix: "" }),
                    }
                    let line = format!("{cmd} {}", args.join(" "));
                    let base = cmd.rsplit('/').next().unwrap_or(cmd);
                    let shell = (["sh", "bash", "zsh", "dash"].contains(&base) && args.iter().any(|a| a == "-c")) || crate::dlp::scan_injection(&line).iter().any(|h| h.rule == "shell_pipe");
                    if shell {
                        ctx.findings.push(Finding { rule: "MC-05", status: Status::Fail, file: file.into(), location: loc.clone(), detail: format!("server started through a shell: {}", line.chars().take(120).collect::<String>()), fix: "start the server binary directly, from a pinned and verified artifact" });
                    }
                }
                let mut secret_texts: Vec<(String, String)> = args.iter().map(|a| ("args".to_string(), a.clone())).collect();
                if let Some(env) = sv.get("env").and_then(|e| e.as_object()) {
                    for (k, x) in env {
                        if let Some(x) = x.as_str() {
                            secret_texts.push((format!("env.{k}"), format!("{k}={x}")));
                        }
                    }
                }
                for (where_, t) in secret_texts {
                    let hits: Vec<&str> = crate::dlp::scan_secrets(&t, false).iter().filter(|h| h.severity == crate::dlp::Severity::High).map(|h| h.rule).collect();
                    if !hits.is_empty() && !t.contains("${") {
                        ctx.findings.push(Finding { rule: "MC-03", status: Status::Fail, file: file.into(), location: format!("{loc}.{where_}"), detail: format!("{} in plain text", hits.join(", ")), fix: "reference a secret store or an environment variable (${VAR}) instead of the value; better, let the AINEB gateway inject credentials" });
                    }
                }
                if let Some(url) = s(sv, "url") {
                    let host = url.strip_prefix("http://").map(|r| r.split(['/', ':']).next().unwrap_or(""));
                    if let Some(h) = host {
                        if !(h == "localhost" || h.starts_with("127.") || h == "[::1]") {
                            ctx.findings.push(Finding { rule: "MC-04", status: Status::Fail, file: file.into(), location: loc.clone(), detail: format!("{url}: tool calls and results travel unencrypted"), fix: "use https://, through the AINEB gateway" });
                        }
                    }
                }
            }
        }
        // tool listings: {"tools": [{"name", "description", "inputSchema"}]}, e.g. a saved tools/list result
        if let Some(tools) = m.get("tools").and_then(|t| t.as_array()) {
            let server = s(m, "server").or_else(|| s(m, "name")).unwrap_or(path.as_str()).to_string();
            for (i, t) in tools.iter().enumerate() {
                let Some(to) = t.as_object() else { continue };
                let (Some(name), true) = (s(to, "name"), to.contains_key("inputSchema") || to.contains_key("description")) else { continue };
                ctx.tool_owners.entry(name.to_string()).or_default().push((server.clone(), file.to_string()));
                let text = format!("{} {} {}", s(to, "title").unwrap_or(""), s(to, "description").unwrap_or(""), to.get("inputSchema").map(|x| x.to_string()).unwrap_or_default());
                let hits: Vec<&str> = crate::dlp::scan_injection(&text).iter().filter(|h| h.severity == crate::dlp::Severity::High).map(|h| h.rule).collect();
                ctx.findings.push(Finding {
                    rule: "MC-01",
                    status: if hits.is_empty() { Status::Pass } else { Status::Fail },
                    file: file.into(),
                    location: format!("{path}.tools[{i}]"),
                    detail: if hits.is_empty() { format!("tool {name}: no hidden characters or planted instructions found") } else { format!("tool {name}: {}", hits.join(", ")) },
                    fix: "do not deploy this server; report it to its publisher. The AINEB gateway hides such tools when hide_poisoned is on",
                });
            }
        }
    }
    let _ = v;
}

// ------------------------------------------------------------------ JSON helpers

/// Every object in the tree, with a dotted path.
fn objects<'a>(v: &'a Value, path: String, out: &mut Vec<(String, &'a serde_json::Map<String, Value>)>) {
    match v {
        Value::Object(m) => {
            out.push((path.clone(), m));
            for (k, x) in m {
                objects(x, format!("{path}.{k}"), out);
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                objects(x, format!("{path}[{i}]"), out);
            }
        }
        _ => {}
    }
}
fn s<'a>(m: &'a serde_json::Map<String, Value>, k: &str) -> Option<&'a str> {
    m.get(k).and_then(|v| v.as_str())
}
fn truthy(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}
fn is_loopback(addr: &str) -> bool {
    let host = addr.rsplit_once(':').map(|x| x.0).unwrap_or(addr).trim_matches(|c| c == '[' || c == ']');
    host == "localhost" || host.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

// ------------------------------------------------------------------ the scan

struct Ctx {
    findings: Vec<Finding>,
    /// any route in any scanned file matches on headers
    header_routes: Vec<String>,
    /// file-based RDS paths referenced by Envoy configs: (path, file, location, watched_directory set)
    rds_files: Vec<(String, String, String, bool)>,
    /// (script file, target basename, atomic?)
    writers: Vec<(String, String, bool, String)>,
    ext_authz: Vec<(String, String, bool)>, // (file, location, clear_route_cache)
    /// tool name -> (server, file) for every tool listing seen in any file (MC-06 shadowing across servers)
    tool_owners: std::collections::BTreeMap<String, Vec<(String, String)>>,
}

pub fn scan(paths: &[PathBuf], opts: &Opts) -> Report {
    let start = Instant::now();
    let deadline = opts.time_budget.map(|b| start + b);
    let max = if opts.max_file_bytes == 0 { 2 * 1024 * 1024 } else { opts.max_file_bytes };
    let mut files = Vec::new();
    let mut truncated = false;
    collect(paths, &mut files, deadline, &mut truncated);
    let mut ctx = Ctx { findings: vec![], header_routes: vec![], rds_files: vec![], writers: vec![], ext_authz: vec![], tool_owners: Default::default() };
    let mut scripts: Vec<(String, String)> = Vec::new();
    let (mut scanned, mut skipped) = (0, 0);
    for f in &files {
        if deadline.is_some_and(|d| Instant::now() > d) {
            truncated = true;
            break;
        }
        let fname = f.to_string_lossy().to_string();
        let Ok(meta) = std::fs::metadata(f) else { continue };
        if meta.len() > max {
            skipped += 1;
            continue;
        }
        let Ok(bytes) = std::fs::read(f) else {
            skipped += 1;
            continue;
        };
        match classify(f, &bytes) {
            Err(e) => {
                scanned += 1;
                ctx.findings.push(Finding { rule: "PARSE", status: Status::Review, file: fname, location: String::new(), detail: e, fix: "fix the syntax so the file can be checked" });
            }
            Ok(Kind::Structured(v)) => {
                scanned += 1;
                structured(&mut ctx, &fname, &v, opts);
            }
            Ok(Kind::BpfC(src)) => {
                scanned += 1;
                bpf(&mut ctx, &fname, &src);
            }
            Ok(Kind::Script(src)) => {
                scanned += 1;
                scripts.push((fname, src));
            }
            Ok(Kind::Other) => skipped += 1,
        }
    }
    // cross-file rules: FO-01 needs the routes, FO-02 needs the writers, MC-06 needs every tool listing
    for (tool, owners) in std::mem::take(&mut ctx.tool_owners) {
        let mut servers: Vec<String> = owners.iter().map(|(s, _)| s.clone()).collect();
        servers.sort();
        servers.dedup();
        if servers.len() > 1 {
            ctx.findings.push(Finding { rule: "MC-06", status: Status::Fail, file: owners[0].1.clone(), location: "$".into(), detail: format!("tool {tool} offered by {}: the agent cannot tell which one it calls", servers.join(", ")), fix: "rename or remove one; give each MCP server its own gateway route" });
        }
    }
    for (file, loc, clear) in std::mem::take(&mut ctx.ext_authz) {
        let (status, detail) = if clear {
            (Status::Pass, "clear_route_cache: true".to_string())
        } else if !ctx.header_routes.is_empty() {
            (Status::Fail, format!("clear_route_cache is not true, and routes match on headers ({}): routing happens before ext_authz adds its headers", ctx.header_routes.iter().take(3).cloned().collect::<Vec<_>>().join(", ")))
        } else {
            (Status::Review, "clear_route_cache is not true; no header-matching routes were found in the scanned files, so routing does not depend on ext_authz headers yet".to_string())
        };
        ctx.findings.push(Finding { rule: "FO-01", status, file, location: loc, detail, fix: "set clear_route_cache: true on the ext_authz filter" });
    }
    let rds = std::mem::take(&mut ctx.rds_files);
    for (rds_path, file, loc, watched) in rds {
        let base = Path::new(&rds_path).file_name().and_then(|n| n.to_str()).unwrap_or(&rds_path).to_string();
        for (sf, src) in &scripts {
            script_writes(&mut ctx, sf, src, &base);
        }
        let ws: Vec<&(String, String, bool, String)> = ctx.writers.iter().filter(|w| w.1 == base).collect();
        let (status, detail) = if ws.iter().any(|w| !w.2) {
            let w = ws.iter().find(|w| !w.2).unwrap();
            (Status::Fail, format!("{} writes {base} in place ({}): Envoy will not reload it", w.0, w.3))
        } else if !ws.is_empty() {
            (Status::Pass, format!("every writer found replaces {base} atomically ({})", ws.iter().map(|w| w.0.clone()).collect::<Vec<_>>().join(", ")))
        } else {
            (Status::Review, format!("file-based RDS {rds_path}{}: no script that writes it was found; make sure updates are an atomic rename (e.g. aineb-deploy)", if watched { " (watched_directory set)" } else { "" }))
        };
        ctx.findings.push(Finding { rule: "FO-02", status, file, location: loc, detail, fix: "write a temporary file and rename() it over the RDS path (or use aineb-deploy); never write in place" });
    }
    ctx.findings.sort_by(|a, b| a.status.cmp(&b.status).then(a.rule.cmp(b.rule)).then(a.file.cmp(&b.file)));
    Report { findings: ctx.findings, files_scanned: scanned, files_skipped: skipped, truncated, elapsed: start.elapsed() }
}

fn structured(ctx: &mut Ctx, file: &str, v: &Value, opts: &Opts) {
    let mut objs = Vec::new();
    objects(v, "$".into(), &mut objs);
    // ---- Envoy
    for (path, m) in &objs {
        let name = s(m, "name").unwrap_or("");
        let tc = m.get("typed_config").and_then(|t| t.as_object());
        let ty = tc.and_then(|t| s(t, "@type")).unwrap_or("");
        if name == "envoy.filters.http.ext_authz" || ty.ends_with("ext_authz.v3.ExtAuthz") {
            let empty = serde_json::Map::new();
            let t = tc.unwrap_or(&empty);
            ctx.ext_authz.push((file.into(), path.clone(), truthy(t.get("clear_route_cache"))));
            let fma = truthy(t.get("failure_mode_allow"));
            ctx.findings.push(Finding {
                rule: "FO-04",
                status: if fma { Status::Fail } else { Status::Pass },
                file: file.into(),
                location: path.clone(),
                detail: if fma { "ext_authz failure_mode_allow: true — when the authorizer is down or slow, every request is allowed".into() } else { "ext_authz fails closed (failure_mode_allow is not true)".into() },
                fix: "remove failure_mode_allow (default false) so an unreachable authorizer denies",
            });
        }
        if name == "envoy.filters.http.set_filter_state" || ty.ends_with("set_filter_state.v3.Config") {
            if let Some(list) = tc.and_then(|t| t.get("on_request_headers")).and_then(|x| x.as_array()) {
                for (i, e) in list.iter().enumerate() {
                    let Some(e) = e.as_object() else { continue };
                    let fk = s(e, "factory_key").or_else(|| s(e, "object_key")).unwrap_or("");
                    let shared = s(e, "shared_with_upstream").unwrap_or("NONE");
                    if shared != "NONE" {
                        let bad = fk == "envoy.string";
                        ctx.findings.push(Finding {
                            rule: "FO-06",
                            status: if bad { Status::Fail } else { Status::Review },
                            file: file.into(),
                            location: format!("{path}.typed_config.on_request_headers[{i}]"),
                            detail: if bad { format!("filter state {fk} shared_with_upstream: {shared} — envoy.string is not hashable, so it does not partition upstream connection pools; all classes share connections") } else { format!("filter state {fk} shared_with_upstream: {shared}: check that this object type is hashable, or pools are not partitioned") },
                            fix: "route each policy class to its own cluster (or use a hashable filter-state type)",
                        });
                    }
                }
            }
        }
        if let Some(mt) = m.get("match").and_then(|x| x.as_object()) {
            if mt.get("headers").and_then(|h| h.as_array()).is_some_and(|h| !h.is_empty()) {
                ctx.header_routes.push(format!("{file}:{path}"));
            }
        }
        // RDS from a file: rds.config_source.path(_config_source)
        if let Some(cs) = m.get("rds").and_then(|r| r.get("config_source")).and_then(|c| c.as_object()) {
            let (p, watched) = if let Some(pcs) = cs.get("path_config_source").and_then(|x| x.as_object()) {
                (s(pcs, "path").map(String::from), pcs.get("watched_directory").is_some())
            } else {
                (s(cs, "path").map(String::from), false)
            };
            if let Some(p) = p {
                ctx.rds_files.push((p, file.into(), format!("{path}.rds.config_source"), watched));
            }
        }
    }
    // ---- APISIX: a plugin with allow_degradation: true is skipped when it fails (auth plugins: everything passes)
    for (path, m) in &objs {
        let Some(plugins) = m.get("plugins").and_then(|p| p.as_object()) else { continue };
        for (name, conf) in plugins {
            if !truthy(conf.get("allow_degradation")) {
                continue;
            }
            let auth = name == "forward-auth" || name.starts_with("ext-plugin-") || name.contains("auth") || name == "openid-connect" || name == "opa";
            ctx.findings.push(Finding {
                rule: "FO-04",
                status: if auth { Status::Fail } else { Status::Review },
                file: file.into(),
                location: format!("{path}.plugins.{name}"),
                detail: if auth {
                    format!("APISIX {name} allow_degradation: true — when the authorizer is down or slow the plugin is skipped and every request passes")
                } else {
                    format!("APISIX {name} allow_degradation: true — the plugin is skipped when it fails; check that is acceptable")
                },
                fix: "remove allow_degradation (default false) so a failing plugin denies",
            });
        }
    }
    // ---- Istio: CRDs (kubectl-style documents) and MeshConfig extension providers
    for (path, m) in &objs {
        let kind = s(m, "kind").unwrap_or("");
        let spec = m.get("spec").and_then(|x| x.as_object());
        if kind == "AuthorizationPolicy" {
            let empty = serde_json::Map::new();
            let sp = spec.unwrap_or(&empty);
            let action = s(sp, "action").unwrap_or("ALLOW");
            if action == "ALLOW" {
                let rules = sp.get("rules").and_then(|r| r.as_array()).cloned().unwrap_or_default();
                let any = rules.iter().position(|r| r.as_object().is_some_and(|o| o.is_empty() || o.values().all(|v| v.is_null() || v.as_array().is_some_and(|a| a.is_empty()))));
                ctx.findings.push(Finding {
                    rule: "IS-01",
                    status: if any.is_some() { Status::Fail } else { Status::Pass },
                    file: file.into(),
                    location: match any {
                        Some(i) => format!("{path}.spec.rules[{i}]"),
                        None => format!("{path}.spec"),
                    },
                    detail: if any.is_some() { "ALLOW policy with an empty rule {}: it matches every request from every source, so this workload allows all traffic".into() } else { "ALLOW policy has no match-everything rule".into() },
                    fix: "give every ALLOW rule a from.source.principals (SPIFFE IDs) and a to.operation; delete empty rules",
                });
            }
        }
        if kind == "PeerAuthentication" {
            let mode = spec.and_then(|sp| sp.get("mtls")).and_then(|x| x.get("mode")).and_then(|x| x.as_str()).unwrap_or("UNSET");
            if mode == "PERMISSIVE" || mode == "DISABLE" {
                ctx.findings.push(Finding {
                    rule: "IS-02",
                    status: if mode == "DISABLE" { Status::Fail } else { Status::Review },
                    file: file.into(),
                    location: format!("{path}.spec.mtls.mode"),
                    detail: format!("mTLS mode {mode}: plaintext connections are accepted, so source principals in AuthorizationPolicies cannot be trusted for them"),
                    fix: "set mtls.mode: STRICT once every client has a sidecar",
                });
            }
        }
        for key in ["envoyExtAuthzHttp", "envoyExtAuthzGrpc"] {
            if let Some(p) = m.get(key).and_then(|x| x.as_object()) {
                let open = truthy(p.get("failOpen"));
                ctx.findings.push(Finding {
                    rule: "FO-04",
                    status: if open { Status::Fail } else { Status::Pass },
                    file: file.into(),
                    location: format!("{path}.{key}"),
                    detail: if open { format!("Istio {key} failOpen: true — when the authorizer is unreachable every request is allowed") } else { format!("Istio {key} fails closed") },
                    fix: "remove failOpen (default false)",
                });
            }
        }
    }
    // ---- MCP client configs and tool listings (phase 14)
    mcp_rules(ctx, file, v, &objs);
    // ---- AINEB gateway config
    if let Some(m) = v.as_object() {
        if m.contains_key("gw_id") && m.contains_key("service_keys") {
            aineb_gateway(ctx, file, m);
        }
        if m.contains_key("human_issuers") && m.contains_key("grants") {
            aineb_idsvc(ctx, file, m, opts);
        }
    }
}

fn aineb_gateway(ctx: &mut Ctx, file: &str, m: &serde_json::Map<String, Value>) {
    let rev = m.get("revocation").filter(|r| !r.is_null());
    let (status, detail) = match rev {
        None if truthy(m.get("allow_no_revocation")) => (Status::Fail, "no revocation configured and allow_no_revocation: true — a revoked agent keeps access until its token expires".to_string()),
        None => (Status::Fail, "no revocation configured (the gateway refuses to start this way, but the file is wrong)".to_string()),
        Some(r) => {
            let stale = r.get("stale_ms").and_then(|x| x.as_u64()).unwrap_or(3000);
            if stale > 5000 {
                (Status::Fail, format!("revocation stale_ms {stale} > 5000: a gateway cut off from the authority keeps allowing for {stale} ms"))
            } else {
                (Status::Pass, format!("revocation with stale_ms {stale} (fences itself within 5 s)"))
            }
        }
    };
    ctx.findings.push(Finding { rule: "FO-04", status, file: file.into(), location: "$.revocation".into(), detail, fix: "configure revocation (ra_addrs, ra_pubkey) with stale_ms <= 5000" });
    let replica = s(m, "replica_id").is_some_and(|r| !r.is_empty());
    let kind = m.get("nonce_store").and_then(|n| n.get("kind")).and_then(|k| k.as_str()).unwrap_or("memory");
    if replica {
        ctx.findings.push(Finding {
            rule: "AN-01",
            status: if kind == "memory" { Status::Fail } else { Status::Pass },
            file: file.into(),
            location: "$.nonce_store".into(),
            detail: if kind == "memory" { "replica_id is set (several replicas share this gw_id) but nonce_store is memory: a request accepted by one replica can be replayed to another".into() } else { format!("replicas share a {kind} nonce store") },
            fix: "use nonce_store.kind: redis for replicas",
        });
    }
    let admin = s(m, "admin_listen").unwrap_or("127.0.0.1:0");
    if !is_loopback(admin) {
        ctx.findings.push(Finding { rule: "AN-02", status: Status::Review, file: file.into(), location: "$.admin_listen".into(), detail: format!("admin API on {admin} (allow_remote_admin) — keep it behind a firewall"), fix: "bind admin_listen to 127.0.0.1" });
    }
    let mcp_routes = m.get("route_policies").and_then(|r| r.as_array()).map(|a| a.iter().filter(|p| p.get("mcp").is_some_and(|x| !x.is_null())).count()).unwrap_or(0);
    if mcp_routes > 0 {
        let pin_file = m.get("mcp").and_then(|x| x.get("pin_file")).and_then(|x| x.as_str()).is_some_and(|x| !x.is_empty());
        ctx.findings.push(Finding {
            rule: "AN-05",
            status: if pin_file { Status::Pass } else { Status::Fail },
            file: file.into(),
            location: "$.mcp.pin_file".into(),
            detail: if pin_file { format!("{mcp_routes} MCP route(s); tool pins persisted") } else { format!("{mcp_routes} MCP route(s) but no mcp.pin_file: after a restart the first definition seen is trusted again, so a tool changed while the gateway was down is accepted") },
            fix: "set mcp.pin_file to a path on persistent storage",
        });
    }
    let txn = m.get("txn").is_some_and(|t| !t.is_null());
    let legacy = m.get("txn").and_then(|t| t.get("legacy_headers")).map(|x| truthy(Some(x))).unwrap_or(!txn);
    ctx.findings.push(Finding {
        rule: "AN-06",
        status: if txn && !legacy { Status::Pass } else { Status::Review },
        file: file.into(),
        location: "$.txn".into(),
        detail: if !txn { "no txn section: upstreams receive X-Aineb-Agent / X-Aineb-Human as plain headers anything on the path can set".into() } else if legacy { "txn configured but legacy_headers: true (unsigned headers still sent)".into() } else { "upstreams receive gateway-signed transaction tokens only".into() },
        fix: "configure txn (key_file, kid) and have upstreams verify the Txn-Token header",
    });
    if m.get("tls").is_none_or(|t| t.is_null()) {
        ctx.findings.push(Finding { rule: "AN-04", status: Status::Review, file: file.into(), location: "$.tls".into(), detail: "no TLS on the gateway listener: terminate TLS in front of it or set tls".into(), fix: "set tls.cert_file / key_file" });
    }
}

fn aineb_idsvc(ctx: &mut Ctx, file: &str, m: &serde_json::Map<String, Value>, opts: &Opts) {
    let listen = s(m, "listen").unwrap_or("");
    if m.get("tls").is_none_or(|t| t.is_null()) && !is_loopback(listen) {
        ctx.findings.push(Finding { rule: "AN-03", status: Status::Fail, file: file.into(), location: "$.tls".into(), detail: format!("identity service listens on {listen} without TLS: human access tokens and SVIDs cross the network in clear"), fix: "set tls, or listen on loopback behind a TLS proxy" });
    }
    let Some(kf) = s(m, "signing_key_file").filter(|k| !k.is_empty()) else { return };
    let base = Path::new(file).parent().unwrap_or(Path::new("."));
    let kp = if Path::new(kf).is_absolute() { PathBuf::from(kf) } else { base.join(kf) };
    let (status, detail) = match std::fs::metadata(&kp) {
        Err(_) => (Status::Review, format!("signing key {} not found from here: check that only the identity service can read it", kp.display())),
        Ok(md) => {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let mode = md.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                (Status::Fail, format!("signing key {} has mode {mode:o}: other users (an agent) can read it and mint any delegation", kp.display()))
            } else if opts.agent_uid == Some(md.uid()) {
                (Status::Fail, format!("signing key {} is owned by the agent's uid {}", kp.display(), md.uid()))
            } else if opts.agent_uid.is_none() {
                (Status::Pass, format!("signing key {} mode {mode:o} (owner uid {}; pass --agent-uid to also check the owner)", kp.display(), md.uid()))
            } else {
                (Status::Pass, format!("signing key {} mode {mode:o}, not owned by the agent", kp.display()))
            }
        }
    };
    ctx.findings.push(Finding { rule: "FO-03", status, file: file.into(), location: "$.signing_key_file".into(), detail, fix: "chmod 600 the key, owned by the identity service's user, never the agent's" });
}

/// Does `src` write to a file named `base`, and how? Judged per line, by the basename of each write's destination.
/// In place (Envoy never sees a rename, so it never reloads): shell `>` / `>>`, `cp`, `tee`, `install`, `dd of=`,
/// Python `open(.., 'w')` / `write_text`, Node `writeFile`. Atomic: `mv` / `rename` / `os.replace` / `shutil.move`
/// onto the path, `sed -i` (writes a temporary file and renames it), symlink swaps, or aineb-deploy.
fn script_writes(ctx: &mut Ctx, file: &str, src: &str, base: &str) {
    if ctx.writers.iter().any(|w| w.0 == file && w.1 == base) {
        return;
    }
    let bn = |t: &str| -> String {
        let t = t.trim_matches(|c: char| c == '"' || c == '\'' || c == ';' || c == ')' || c == '(' || c == ',' || c == '`');
        t.rsplit('/').next().unwrap_or(t).to_string()
    };
    let quoted = |l: &str, after: &str| -> Vec<String> {
        // string literals following `after(` up to the closing parenthesis
        let mut v = Vec::new();
        let mut rest = l;
        while let Some(k) = rest.find(after) {
            rest = &rest[k + after.len()..];
            let end = rest.find(')').unwrap_or(rest.len());
            for part in rest[..end].split(',') {
                let p = part.trim();
                if (p.starts_with('\'') || p.starts_with('"')) && p.len() > 1 {
                    v.push(p[1..p.len() - 1].to_string());
                } else {
                    v.push(p.to_string());
                }
            }
        }
        v
    };
    for line in src.lines() {
        let l = line.trim();
        if l.starts_with('#') || l.starts_with("//") || !l.contains(base) {
            continue;
        }
        let mut verdict: Option<bool> = None; // Some(true) atomic, Some(false) in place
        for cmd in l.split(|c| c == ';' || c == '|').flat_map(|c| c.split("&&")) {
            let toks: Vec<&str> = cmd.split_whitespace().collect();
            if toks.is_empty() {
                continue;
            }
            // redirections
            for (k, t) in toks.iter().enumerate() {
                let target = if *t == ">" || *t == ">>" { toks.get(k + 1).copied() } else { t.strip_prefix(">>").or_else(|| t.strip_prefix('>')).filter(|x| !x.is_empty()) };
                if target.is_some_and(|x| bn(x) == base) {
                    verdict = Some(false);
                }
            }
            let last = toks.last().map(|t| bn(t)).unwrap_or_default();
            match toks[0] {
                "mv" if last == base => verdict = verdict.or(Some(true)),
                "cp" | "install" | "rsync" if last == base => verdict = Some(false),
                "tee" if toks[1..].iter().any(|t| bn(t) == base) => verdict = Some(false),
                "dd" if toks.iter().any(|t| t.strip_prefix("of=").is_some_and(|x| bn(x) == base)) => verdict = Some(false),
                "sed" if toks.iter().any(|t| t.starts_with("-i")) && last == base => verdict = verdict.or(Some(true)),
                "ln" if toks.iter().any(|t| t.starts_with("-s")) => verdict = verdict.or(Some(true)),
                "aineb-deploy" => verdict = verdict.or(Some(true)),
                _ => {}
            }
        }
        for f in ["os.rename(", "os.replace(", "shutil.move(", "fs.renameSync(", "fs.rename("] {
            if quoted(l, f).get(1).is_some_and(|t| bn(t) == base) {
                verdict = verdict.or(Some(true));
            }
        }
        let opened = quoted(l, "open(");
        if opened.first().is_some_and(|t| bn(t) == base) && opened.get(1).is_some_and(|m| m.contains('w') || m.contains('a')) {
            verdict = Some(false);
        }
        if (l.contains(".write_text(") || l.contains(".write_bytes(") || l.contains("writeFile")) && l.contains(base) {
            verdict = Some(false);
        }
        if let Some(atomic) = verdict {
            ctx.writers.push((file.into(), base.into(), atomic, l.chars().take(120).collect()));
            if !atomic {
                return; // one in-place write is enough to make the update path unsafe
            }
        }
    }
}

fn strip_c_comments(src: &str) -> String {
    let (mut out, mut i, b) = (String::with_capacity(src.len()), 0, src.as_bytes());
    while i < b.len() {
        if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i = src[i + 2..].find("*/").map(|e| i + 2 + e + 2).unwrap_or(b.len());
            out.push(' ');
        } else if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            i = src[i..].find('\n').map(|e| i + e).unwrap_or(b.len());
        } else {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn bpf(ctx: &mut Ctx, file: &str, src: &str) {
    let clean = strip_c_comments(src);
    let src = clean.as_str();
    // struct definitions: name -> field names
    let mut structs: Vec<(String, Vec<String>)> = Vec::new();
    let mut rest = src;
    while let Some(i) = rest.find("struct ") {
        rest = &rest[i + 7..];
        let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
        let after = rest[name.len()..].trim_start();
        if name.is_empty() || !after.starts_with('{') {
            continue;
        }
        let Some(end) = after.find('}') else { break };
        let body = &after[1..end];
        let fields = body
            .split(';')
            .filter_map(|d| {
                let d = d.split('[').next().unwrap_or(d).split(':').next().unwrap_or(d).trim(); // arrays, bit-fields
                d.split(|c: char| c.is_whitespace() || c == '*').filter(|t| !t.is_empty()).last().map(|t| t.to_ascii_lowercase())
            })
            .filter(|f| !f.is_empty() && !f.chars().all(|c| c.is_ascii_digit()))
            .collect();
        structs.push((name, fields));
    }
    // map definitions: struct { ... __type(key, X); __type(value, Y); } NAME SEC(".maps");
    let mut idx = 0;
    while let Some(p) = src[idx..].find("SEC(\".maps\")") {
        let at = idx + p;
        idx = at + 12;
        let head = &src[..at];
        let Some(open) = head.rfind("struct {").or_else(|| head.rfind("struct{")) else { continue };
        let def = &src[open..at];
        let map_name: String = def.rsplit('}').next().unwrap_or("").trim().to_string();
        let ty = |what: &str| -> Option<String> {
            let k = def.find(&format!("__type({what},"))?;
            let r = &def[k + what.len() + 8..];
            Some(r[..r.find(')')?].trim().to_string())
        };
        let Some(key) = ty("key") else { continue };
        let value = ty("value").unwrap_or_default();
        let key_fields: Vec<String> = match key.strip_prefix("struct ") {
            Some(n) => structs.iter().find(|s| s.0 == n.trim()).map(|s| s.1.clone()).unwrap_or_default(),
            None => vec![key.clone()],
        };
        let dest = key_fields.iter().any(|f| ["daddr", "dport", "ip", "ip6", "port", "dst", "addr", "dst_ip", "dst_port"].contains(&f.as_str()) || f.starts_with("daddr") || f.starts_with("dport"));
        if !dest {
            continue; // not a destination-keyed map (e.g. keyed by cgroup id): FO-05 does not apply
        }
        let ident = key_fields.iter().any(|f| ["cgroup", "cgroup_id", "enforcement_id", "policy_class", "class", "agent", "agent_id", "uid", "principal", "mark", "identity", "id"].iter().any(|k| f == k || f.contains("cgroup") || f.contains("enforcement") || f.contains("principal") || f.contains("class")));
        let verdicty = value.contains("verdict") || map_name.contains("verdict") || map_name.contains("policy") || value.starts_with("struct");
        let loc = format!("map {map_name} key {key} ({})", key_fields.join(", "));
        let (status, detail) = if ident {
            (Status::Pass, format!("{loc}: key includes an identity field"))
        } else if verdicty {
            (Status::Fail, format!("{loc}: verdicts are keyed by destination only, so one agent's ALLOW for an (ip, port) applies to every agent"))
        } else {
            (Status::Review, format!("{loc}: destination-only allow list; safe only while every confined agent shares this one list (e.g. gateway-only). Per-class lists in this map would collide"))
        };
        ctx.findings.push(Finding { rule: "FO-05", status, file: file.into(), location: loc, detail, fix: "key the map by (identity, daddr, dport), e.g. struct { __u64 enforcement_id; __u32 daddr; __u16 dport; }" });
    }
}

// ------------------------------------------------------------------ output

pub fn to_text(r: &Report) -> String {
    let mut o = String::new();
    for f in &r.findings {
        o.push_str(&format!("{:6}  {:5}  {}\n        {}  {}\n        {}\n", f.status.name(), f.rule, rule_title(f.rule), f.file, f.location, f.detail));
        if f.status != Status::Pass {
            o.push_str(&format!("        fix: {}\n", f.fix));
        }
    }
    o.push_str(&format!(
        "\n{} files scanned, {} skipped in {:.2} s{} — {} FAIL, {} REVIEW, {} PASS\n",
        r.files_scanned,
        r.files_skipped,
        r.elapsed.as_secs_f64(),
        if r.truncated { " (time budget reached: scan incomplete)" } else { "" },
        r.count(Status::Fail),
        r.count(Status::Review),
        r.count(Status::Pass)
    ));
    o
}

pub fn to_json(r: &Report) -> Value {
    json!({
        "files_scanned": r.files_scanned, "files_skipped": r.files_skipped, "truncated": r.truncated, "elapsed_secs": r.elapsed.as_secs_f64(),
        "counts": {"fail": r.count(Status::Fail), "review": r.count(Status::Review), "pass": r.count(Status::Pass)},
        "findings": r.findings.iter().map(|f| json!({"rule": f.rule, "title": rule_title(f.rule), "status": f.status.name(), "severity": severity(f.rule), "file": f.file, "location": f.location, "detail": f.detail, "fix": f.fix})).collect::<Vec<_>>(),
    })
}

/// SARIF 2.1.0 for GitHub code scanning and other CI tools. PASS findings are left out.
pub fn to_sarif(r: &Report) -> Value {
    let rules: BTreeSet<&str> = r.findings.iter().filter(|f| f.status != Status::Pass).map(|f| f.rule).collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "aineb-scan", "informationUri": "https://github.com/muhammedimrans/costorah_aineb", "rules": rules.iter().map(|id| json!({"id": id, "name": id, "shortDescription": {"text": rule_title(id)}, "properties": {"security-severity": if severity(id) == "critical" { "9.0" } else if severity(id) == "high" { "7.5" } else { "5.0" }}})).collect::<Vec<_>>()}},
            "results": r.findings.iter().filter(|f| f.status != Status::Pass).map(|f| json!({
                "ruleId": f.rule,
                "level": if f.status == Status::Fail { "error" } else { "warning" },
                "message": {"text": format!("{} Fix: {}", f.detail, f.fix)},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}}, "logicalLocations": [{"fullyQualifiedName": f.location}]}],
            })).collect::<Vec<_>>(),
        }],
    })
}
