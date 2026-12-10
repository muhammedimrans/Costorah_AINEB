//! aineb-scan: static rule checks on crafted and real research files, output formats, the 60-second quick scan,
//! and live confirmation with a real Envoy 1.31.0 that each Envoy finding matches what Envoy actually does.
//! Writes results/phase13_scan_results.json.

use aineb_token::scan::{scan, to_json, to_sarif, Opts, Report, Status};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Chk {
    group: &'static str,
    id: String,
    label: String,
    ok: bool,
    observed: String,
}
struct Out(Vec<Chk>);
impl Out {
    fn c(&mut self, group: &'static str, id: &str, label: &str, ok: bool, observed: impl std::fmt::Debug) {
        let observed = format!("{observed:?}");
        println!("[{}] {id:5} {label} -> {observed}", if ok { "PASS" } else { "FAIL" });
        self.0.push(Chk { group, id: id.into(), label: label.into(), ok, observed });
    }
}
fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("aineb-scan-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn put(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&p, body).unwrap();
    p
}
fn run(paths: &[PathBuf]) -> Report {
    scan(paths, &Opts::default())
}
fn worst(r: &Report, rule: &str) -> Option<&'static str> {
    r.worst(rule).map(|s| s.name())
}
fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

// ---------------------------------------------------------------- Envoy configs
fn ext_authz_cfg(admin: u16, listen: u16, authz: u16, default_up: u16, high_up: u16, clear: bool, fma: bool) -> String {
    format!(
        r#"admin: {{address: {{socket_address: {{address: 127.0.0.1, port_value: {admin}}}}}}}
static_resources:
  listeners:
  - name: l
    address: {{socket_address: {{address: 127.0.0.1, port_value: {listen}}}}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: in
          route_config:
            name: r
            virtual_hosts:
            - name: v
              domains: ["*"]
              routes:
              - match: {{prefix: "/", headers: [{{name: x-policy-class, string_match: {{exact: high}}}}]}}
                route: {{cluster: high}}
              - match: {{prefix: "/"}}
                route: {{cluster: default}}
          http_filters:
          - name: envoy.filters.http.ext_authz
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
              clear_route_cache: {clear}
              failure_mode_allow: {fma}
              http_service:
                server_uri: {{uri: "http://127.0.0.1:{authz}", cluster: authz, timeout: 1s}}
                authorization_response:
                  allowed_upstream_headers:
                    patterns: [{{exact: x-policy-class}}]
          - name: envoy.filters.http.router
            typed_config: {{"@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router}}
  clusters:
{}{}{}"#,
        cluster("default", default_up),
        cluster("high", high_up),
        cluster("authz", authz)
    )
}
fn cluster(name: &str, port: u16) -> String {
    format!(
        "  - name: {name}\n    connect_timeout: 1s\n    type: STATIC\n    load_assignment:\n      cluster_name: {name}\n      endpoints:\n      - lb_endpoints:\n        - endpoint: {{address: {{socket_address: {{address: 127.0.0.1, port_value: {port}}}}}}}\n"
    )
}
fn rds_cfg(admin: u16, listen: u16, rds_path: &str, up: u16) -> String {
    format!(
        r#"node: {{id: aineb-test, cluster: aineb-test}}
admin: {{address: {{socket_address: {{address: 127.0.0.1, port_value: {admin}}}}}}}
static_resources:
  listeners:
  - name: l
    address: {{socket_address: {{address: 127.0.0.1, port_value: {listen}}}}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: in
          rds:
            route_config_name: r
            config_source:
              path_config_source: {{path: "{rds_path}"}}
              resource_api_version: V3
          http_filters:
          - name: envoy.filters.http.router
            typed_config: {{"@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router}}
  clusters:
{}"#,
        cluster("default", up)
    )
}
fn rds_doc(revoked: bool) -> String {
    let routes = if revoked {
        "    - match: {prefix: \"/agent-x\"}\n      direct_response: {status: 403, body: {inline_string: revoked}}\n    - match: {prefix: \"/\"}\n      route: {cluster: default}\n"
    } else {
        "    - match: {prefix: \"/\"}\n      route: {cluster: default}\n"
    };
    format!("resources:\n- \"@type\": type.googleapis.com/envoy.config.route.v3.RouteConfiguration\n  name: r\n  virtual_hosts:\n  - name: v\n    domains: [\"*\"]\n    routes:\n{routes}")
}
fn filter_state_cfg(admin: u16, listen: u16, up: u16, per_class_clusters: Option<u16>) -> String {
    let (routes, filters, clusters) = match per_class_clusters {
        None => (
            "              - match: {prefix: \"/\"}\n                route: {cluster: up}\n".to_string(),
            "          - name: envoy.filters.http.set_filter_state\n            typed_config:\n              \"@type\": type.googleapis.com/envoy.extensions.filters.http.set_filter_state.v3.Config\n              on_request_headers:\n              - object_key: envoy.string\n                factory_key: envoy.string\n                format_string: {text_format_source: {inline_string: \"%REQ(x-agent-principal)%\"}}\n                shared_with_upstream: ONCE\n".to_string(),
            cluster("up", up),
        ),
        Some(up_b) => (
            "              - match: {prefix: \"/\", headers: [{name: x-agent-principal, string_match: {exact: b}}]}\n                route: {cluster: class_b}\n              - match: {prefix: \"/\"}\n                route: {cluster: up}\n".to_string(),
            String::new(),
            format!("{}{}", cluster("up", up), cluster("class_b", up_b)),
        ),
    };
    format!(
        r#"admin: {{address: {{socket_address: {{address: 127.0.0.1, port_value: {admin}}}}}}}
static_resources:
  listeners:
  - name: l
    address: {{socket_address: {{address: 127.0.0.1, port_value: {listen}}}}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: in
          route_config:
            name: r
            virtual_hosts:
            - name: v
              domains: ["*"]
              routes:
{routes}          http_filters:
{filters}          - name: envoy.filters.http.router
            typed_config: {{"@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router}}
  clusters:
{clusters}"#
    )
}

// ---------------------------------------------------------------- test HTTP servers (keep-alive, record connections)
#[derive(Clone)]
struct Seen {
    conn: usize,
    headers: HashMap<String, String>,
}
struct Http {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
}
static CONN: AtomicUsize = AtomicUsize::new(1);
fn http_server(extra_headers: &'static [(&'static str, &'static str)]) -> Http {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    thread::spawn(move || {
        for st in l.incoming().flatten() {
            let s3 = s2.clone();
            let conn = CONN.fetch_add(1, SeqCst);
            thread::spawn(move || {
                let mut w = st.try_clone().unwrap();
                let mut rd = BufReader::new(st);
                loop {
                    let mut line = String::new();
                    if rd.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let mut h = HashMap::new();
                    loop {
                        let mut x = String::new();
                        if rd.read_line(&mut x).unwrap_or(0) == 0 || x == "\r\n" {
                            break;
                        }
                        if let Some((k, v)) = x.trim_end().split_once(':') {
                            h.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    let cl: usize = h.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
                    let mut body = vec![0u8; cl];
                    let _ = rd.read_exact(&mut body);
                    s3.lock().unwrap().push(Seen { conn, headers: h });
                    let mut resp = String::from("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n");
                    for (k, v) in extra_headers {
                        resp.push_str(&format!("{k}: {v}\r\n"));
                    }
                    resp.push_str("\r\nok");
                    if w.write_all(resp.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    Http { port, seen }
}
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}
fn get(port: u16, path: &str, headers: &[(&str, &str)]) -> u16 {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else { return 0 };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let _ = s.write_all(req.as_bytes());
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
}

// ---------------------------------------------------------------- Envoy process
fn envoy_bin() -> Option<PathBuf> {
    let p = std::env::var("ENVOY_BIN").map(PathBuf::from).unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/envoy/envoy"));
    p.exists().then_some(p)
}
struct Envoy {
    child: Child,
}
impl Drop for Envoy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn start_envoy(bin: &Path, cfg_path: &Path, admin: u16, log: &Path) -> Option<Envoy> {
    let child = Command::new(bin)
        .args(["-c", &cfg_path.to_string_lossy(), "--disable-hot-restart", "--concurrency", "1", "--log-level", "warn", "--log-path", &log.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let e = Envoy { child };
    let end = Instant::now() + Duration::from_secs(20);
    while Instant::now() < end {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", admin)) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = s.write_all(b"GET /ready HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            if out.contains("LIVE") {
                return Some(e);
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    None
}

#[test]
fn scanner() {
    let mut o = Out(Vec::new());
    static_checks(&mut o);
    match envoy_bin() {
        Some(bin) => envoy_live(&mut o, &bin),
        None => o.c("envoy-live", "EL0", "Envoy binary not found (run tools/fetch-envoy.sh): live checks SKIPPED (not passed)", false, "missing tools/envoy/envoy"),
    }
    let failed: Vec<&Chk> = o.0.iter().filter(|c| !c.ok).collect();
    let mut groups: Vec<&str> = o.0.iter().map(|c| c.group).collect();
    groups.dedup();
    let doc = json!({
        "suite": "aineb-scan: the six silent fail-opens and AINEB misconfigurations, output formats, quick scan, live confirmation with real Envoy 1.31.0",
        "environment": {"envoy": "Envoy 1.31.0 release binary (sha256 59c34f2e..., matches the release's published checksums), one host, loopback", "note": "APISIX and Istio rules are checked on written configs only (no live APISIX or Istio in the lab)"},
        "summary": {"total": o.0.len(), "failed": failed.len(), "by_group": groups.iter().map(|g| json!({"group": g, "checks": o.0.iter().filter(|c| c.group == *g).count(), "failed": o.0.iter().filter(|c| c.group == *g && !c.ok).count()})).collect::<Vec<_>>()},
        "checks": o.0.iter().map(|c| json!({"group": c.group, "id": c.id, "label": c.label, "ok": c.ok, "observed": c.observed})).collect::<Vec<_>>(),
    });
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("results");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("phase13_scan_results.json"), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    println!("\n{} checks, {} failed", o.0.len(), failed.len());
    assert!(failed.is_empty(), "failed: {:?}", failed.iter().map(|c| &c.id).collect::<Vec<_>>());
}

fn static_checks(o: &mut Out) {
    let g = "static";
    let d = tmpdir("static");
    let (a, l, z, u1, u2) = (19000, 10000, 19001, 19002, 19003);
    let vuln = put(&d, "fo1/envoy.yaml", &ext_authz_cfg(a, l, z, u1, u2, false, false));
    let r = run(&[vuln.clone()]);
    o.c(g, "SC1", "FO-01: ext_authz without clear_route_cache, with header-matching routes: FAIL", worst(&r, "FO-01") == Some("FAIL"), worst(&r, "FO-01"));
    let fixed = put(&d, "fo1b/envoy.yaml", &ext_authz_cfg(a, l, z, u1, u2, true, false));
    let r = run(&[fixed.clone()]);
    o.c(g, "SC2", "FO-01: clear_route_cache: true: PASS", worst(&r, "FO-01") == Some("PASS"), worst(&r, "FO-01"));
    let nohdr = put(&d, "fo1c/envoy.yaml", &ext_authz_cfg(a, l, z, u1, u2, false, false).replace(", headers: [{name: x-policy-class, string_match: {exact: high}}]", ""));
    let r = run(&[nohdr]);
    o.c(g, "SC3", "FO-01: no header routing anywhere: REVIEW, not FAIL", worst(&r, "FO-01") == Some("REVIEW"), worst(&r, "FO-01"));
    let fma = put(&d, "fo4/envoy.yaml", &ext_authz_cfg(a, l, z, u1, u2, true, true));
    let r = run(&[fma.clone()]);
    let r2 = run(&[fixed.clone()]);
    o.c(g, "SC4", "FO-04: failure_mode_allow: true FAIL; default PASS", worst(&r, "FO-04") == Some("FAIL") && worst(&r2, "FO-04") == Some("PASS"), (worst(&r, "FO-04"), worst(&r2, "FO-04")));
    let fs = put(&d, "fo6/envoy.yaml", &filter_state_cfg(a, l, u1, None));
    let pc = put(&d, "fo6b/envoy.yaml", &filter_state_cfg(a, l, u1, Some(u2)));
    let (r, r2) = (run(&[fs]), run(&[pc]));
    o.c(g, "SC5", "FO-06: envoy.string shared with upstream FAIL; per-class clusters raise nothing", worst(&r, "FO-06") == Some("FAIL") && worst(&r2, "FO-06").is_none(), (worst(&r, "FO-06"), worst(&r2, "FO-06")));
    let rd = d.join("fo2");
    put(&rd, "envoy.yaml", &rds_cfg(a, l, "/etc/envoy/rds.yaml", u1));
    let r_none = run(&[rd.clone()]);
    put(&rd, "deploy/revoke.sh", "#!/bin/sh\nrender-routes > /tmp/new.yaml\ncat /tmp/new.yaml > /etc/envoy/rds.yaml\n");
    let r_bad = run(&[rd.clone()]);
    std::fs::remove_file(rd.join("deploy/revoke.sh")).unwrap();
    put(&rd, "deploy/revoke.sh", "#!/bin/sh\nrender-routes > /etc/envoy/.rds.yaml.tmp\nmv /etc/envoy/.rds.yaml.tmp /etc/envoy/rds.yaml\n");
    let r_ok = run(&[rd.clone()]);
    put(&rd, "deploy/revoke2.py", "import os\nwith open('/etc/envoy/.rds.yaml.tmp', 'w') as f:\n    f.write(render())\nos.replace('/etc/envoy/.rds.yaml.tmp', '/etc/envoy/rds.yaml')\n");
    let r_py_ok = run(&[rd.clone()]);
    put(&rd, "deploy/revoke.py", "import shutil\nwith open('/etc/envoy/rds.yaml', 'w') as f:\n    f.write(render())\n");
    let r_py = run(&[rd.clone()]);
    o.c(g, "SC6", "FO-02: no writer found REVIEW; `cat > rds.yaml` FAIL; shell temp file + mv PASS; Python temp file + os.replace PASS; Python open(rds.yaml, 'w') FAIL",
        worst(&r_none, "FO-02") == Some("REVIEW") && worst(&r_bad, "FO-02") == Some("FAIL") && worst(&r_ok, "FO-02") == Some("PASS") && worst(&r_py_ok, "FO-02") == Some("PASS") && worst(&r_py, "FO-02") == Some("FAIL"),
        (worst(&r_none, "FO-02"), worst(&r_bad, "FO-02"), worst(&r_ok, "FO-02"), worst(&r_py_ok, "FO-02"), worst(&r_py, "FO-02")));
    let gw = |extra: Value| {
        let mut v = json!({"gw_id": "gw-1", "iss": "idsvc", "aud": "gw", "tenant": "acme", "listen": "0.0.0.0:8443", "admin_listen": "127.0.0.1:9000", "upstream": "127.0.0.1:8080", "service_keys": [{"kid": 1, "pubkey": "00"}], "routes": [], "audit_dir": "/var/lib/aineb", "revocation": {"ra_addrs": ["10.0.0.1:7000"], "ra_pubkey": "00", "stale_ms": 3000}, "tls": {"cert_file": "c", "key_file": "k"}});
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };
    let r1 = run(&[put(&d, "gw1/gateway.json", &gw(json!({"revocation": null, "allow_no_revocation": true})).to_string())]);
    let r2 = run(&[put(&d, "gw2/gateway.json", &gw(json!({"revocation": {"ra_addrs": ["10.0.0.1:7000"], "ra_pubkey": "00", "stale_ms": 30000}})).to_string())]);
    let r3 = run(&[put(&d, "gw3/gateway.json", &gw(json!({})).to_string())]);
    o.c(g, "SC7", "FO-04 (AINEB gateway): no revocation FAIL; stale_ms 30000 FAIL; 3000 PASS", worst(&r1, "FO-04") == Some("FAIL") && worst(&r2, "FO-04") == Some("FAIL") && worst(&r3, "FO-04") == Some("PASS"), (worst(&r1, "FO-04"), worst(&r2, "FO-04"), worst(&r3, "FO-04")));
    let r1 = run(&[put(&d, "gw4/gateway.json", &gw(json!({"replica_id": "gw-1-b"})).to_string())]);
    let r2 = run(&[put(&d, "gw5/gateway.json", &gw(json!({"replica_id": "gw-1-b", "nonce_store": {"kind": "redis", "addr": "10.0.0.2:6379"}})).to_string())]);
    o.c(g, "SC8", "AN-01: replicas with an in-memory nonce store FAIL; with redis PASS", worst(&r1, "AN-01") == Some("FAIL") && worst(&r2, "AN-01") == Some("PASS"), (worst(&r1, "AN-01"), worst(&r2, "AN-01")));
    let idd = d.join("idsvc");
    let key = put(&idd, "svc.sk", "00");
    let cfg = put(&idd, "idsvc.json", &json!({"iss": "idsvc", "aud": "gw", "kid": 1, "listen": "127.0.0.1:8444", "signing_key_file": "svc.sk", "human_issuers": [], "spiffe": {}, "grants": []}).to_string());
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let r_open = run(&[cfg.clone()]);
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let r_closed = run(&[cfg.clone()]);
    let my_uid = std::fs::metadata(&key).map(|m| std::os::unix::fs::MetadataExt::uid(&m)).unwrap();
    let r_owner = scan(&[cfg.clone()], &Opts { agent_uid: Some(my_uid), ..Default::default() });
    o.c(g, "SC9", "FO-03: delegation key mode 644 FAIL; 600 PASS; owned by the agent's uid FAIL",
        worst(&r_open, "FO-03") == Some("FAIL") && worst(&r_closed, "FO-03") == Some("PASS") && worst(&r_owner, "FO-03") == Some("FAIL"),
        (worst(&r_open, "FO-03"), worst(&r_closed, "FO-03"), worst(&r_owner, "FO-03")));
    let r = run(&[put(&d, "id2/idsvc.json", &json!({"iss": "idsvc", "listen": "0.0.0.0:8444", "human_issuers": [], "grants": []}).to_string())]);
    o.c(g, "SC10", "AN-03: identity service on a network address without TLS FAIL", worst(&r, "AN-03") == Some("FAIL"), worst(&r, "AN-03"));
    // ---- APISIX and Istio
    let r = run(&[put(&d, "apisix/apisix.yaml", "routes:\n  - uri: /agents/*\n    plugins:\n      forward-auth:\n        uri: http://authz:9000/check\n        allow_degradation: true\n      limit-count:\n        count: 10\n        time_window: 1\n        allow_degradation: true\n    upstream:\n      nodes:\n        \"10.0.0.5:9000\": 1\n")]);
    let fa = r.findings.iter().find(|f| f.rule == "FO-04" && f.location.ends_with("forward-auth")).map(|f| f.status.name());
    let lc = r.findings.iter().find(|f| f.rule == "FO-04" && f.location.ends_with("limit-count")).map(|f| f.status.name());
    o.c(g, "SC22", "APISIX: forward-auth allow_degradation: true FAIL (auth skipped when the authorizer is down); limit-count with it only REVIEW", fa == Some("FAIL") && lc == Some("REVIEW"), (fa, lc));
    let r = run(&[put(&d, "apisix-ok/apisix.yaml", "routes:\n  - uri: /agents/*\n    plugins:\n      forward-auth:\n        uri: http://authz:9000/check\n")]);
    o.c(g, "SC23", "APISIX: forward-auth without allow_degradation: no FO-04 finding", worst(&r, "FO-04").is_none(), worst(&r, "FO-04"));
    let istio = "apiVersion: security.istio.io/v1\nkind: AuthorizationPolicy\nmetadata: {name: open, namespace: agents}\nspec:\n  action: ALLOW\n  rules:\n  - {}\n---\napiVersion: security.istio.io/v1\nkind: AuthorizationPolicy\nmetadata: {name: scoped, namespace: agents}\nspec:\n  action: ALLOW\n  rules:\n  - from:\n    - source:\n        principals: [\"spiffe://acme.example/agent/bot-1\"]\n    to:\n    - operation:\n        methods: [GET]\n---\napiVersion: security.istio.io/v1\nkind: PeerAuthentication\nmetadata: {name: default, namespace: agents}\nspec:\n  mtls:\n    mode: PERMISSIVE\n";
    let r = run(&[put(&d, "istio/policies.yaml", istio)]);
    let is1: Vec<&str> = r.findings.iter().filter(|f| f.rule == "IS-01").map(|f| f.status.name()).collect();
    o.c(g, "SC24", "Istio: ALLOW policy with an empty rule {} FAIL, a policy scoped to a SPIFFE principal PASS, PERMISSIVE mTLS REVIEW (three documents in one file)",
        is1 == vec!["FAIL", "PASS"] && worst(&r, "IS-02") == Some("REVIEW"), (&is1, worst(&r, "IS-02")));
    let mesh = "meshConfig:\n  extensionProviders:\n  - name: aineb-authz\n    envoyExtAuthzHttp:\n      service: authz.agents.svc.cluster.local\n      port: 9000\n      failOpen: true\n  - name: aineb-authz-grpc\n    envoyExtAuthzGrpc:\n      service: authz.agents.svc.cluster.local\n      port: 9001\n";
    let r = run(&[put(&d, "istio/mesh.yaml", mesh)]);
    let st: Vec<&str> = r.findings.iter().filter(|f| f.rule == "FO-04").map(|f| f.status.name()).collect();
    o.c(g, "SC25", "Istio extension providers: envoyExtAuthzHttp failOpen: true FAIL, the gRPC provider without it PASS", st == vec!["FAIL", "PASS"], &st);
    // FO-05 decided by the VALUE type alone: the map name and value say nothing else
    let prog = |val: &str| format!("struct dkey {{ __u32 daddr; __u16 dport; }};\nstruct {{\n  __uint(type, BPF_MAP_TYPE_HASH);\n  __type(key, struct dkey);\n  __type(value, {val});\n  __uint(max_entries, 1024);\n}} tbl SEC(\".maps\");\nSEC(\"cgroup/connect4\") int c4(void *ctx) {{ return 1; }}\n");
    let r1 = run(&[put(&d, "bpf1/v.bpf.c", &prog("verdict_t"))]);
    let r2 = run(&[put(&d, "bpf2/v.bpf.c", &prog("__u8"))]);
    o.c(g, "SC26", "FO-05: destination-keyed map whose value type is a verdict FAIL; the same map holding a plain byte only REVIEW", worst(&r1, "FO-05") == Some("FAIL") && worst(&r2, "FO-05") == Some("REVIEW"), (worst(&r1, "FO-05"), worst(&r2, "FO-05")));
    let fx = fixtures();
    let r = run(&[fx.join("research/phase5_enforce.bpf.c")]);
    let r2 = run(&[fx.join("research/phase6b_policy_enforce.bpf.c")]);
    let r3 = run(&[fx.join("research/phase9_agent_policy.bpf.c")]);
    let pass6b = r2.findings.iter().any(|f| f.rule == "FO-05" && f.status == Status::Pass && f.location.contains("policy_key"));
    let fail6b = r2.findings.iter().any(|f| f.rule == "FO-05" && f.status == Status::Fail && f.location.contains("dest_key"));
    o.c(g, "SC11", "FO-05 on the research eBPF programs: Phase 5 destination-only verdict map FAIL; Phase 6B composite key PASS and its dest_only comparison map FAIL; Phase 9 gateway-only allow list REVIEW",
        worst(&r, "FO-05") == Some("FAIL") && pass6b && fail6b && worst(&r3, "FO-05") == Some("REVIEW"), (worst(&r, "FO-05"), pass6b, fail6b, worst(&r3, "FO-05")));
    let r = run(&[fx.join("research/phase4_envoy_partition.yaml")]);
    o.c(g, "SC12", "FO-06 on the Phase 4 research Envoy config (the one that collapsed pools): FAIL", worst(&r, "FO-06") == Some("FAIL"), worst(&r, "FO-06"));
    let js = put(&d, "json/envoy.json", &serde_json::to_string(&serde_yaml::from_str::<Value>(&ext_authz_cfg(a, l, z, u1, u2, false, true)).unwrap()).unwrap());
    let r = run(&[js]);
    o.c(g, "SC13", "the same Envoy config as JSON gives the same findings", worst(&r, "FO-01") == Some("FAIL") && worst(&r, "FO-04") == Some("FAIL"), (worst(&r, "FO-01"), worst(&r, "FO-04")));
    let bad = d.join("mixed");
    put(&bad, "broken.yaml", "static_resources: [unclosed\n  - : :");
    std::fs::copy(&fma, bad.join("envoy.yaml")).unwrap();
    let r = run(&[bad.clone()]);
    o.c(g, "SC14", "a malformed file is reported (REVIEW) and does not hide findings in other files", worst(&r, "PARSE") == Some("REVIEW") && worst(&r, "FO-04") == Some("FAIL"), (worst(&r, "PARSE"), worst(&r, "FO-04")));
    let sarif = to_sarif(&r);
    let results = sarif["runs"][0]["results"].as_array().map(|v| v.len()).unwrap_or(0);
    let rules: Vec<String> = sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap().to_string()).collect();
    let ok = sarif["version"] == "2.1.0" && results == r.count(Status::Fail) + r.count(Status::Review) && rules.contains(&"FO-04".to_string()) && sarif["runs"][0]["results"].as_array().unwrap().iter().all(|x| rules.contains(&x["ruleId"].as_str().unwrap().to_string()));
    o.c(g, "SC15", "SARIF 2.1.0 output: one result per FAIL/REVIEW, every ruleId declared", ok, (results, rules));
    let j = to_json(&r);
    o.c(g, "SC16", "JSON output counts match", j["counts"]["fail"] == r.count(Status::Fail) && j["findings"].as_array().unwrap().len() == r.findings.len(), &j["counts"]);
    // the 60-second quick scan, through the real binary
    let big = d.join("big");
    for i in 0..10_000 {
        put(&big, &format!("svc{:02}/conf{i}.yaml", i % 50), "name: plain\nvalue: 1\n");
    }
    std::fs::copy(&vuln, big.join("svc00/envoy.yaml")).unwrap();
    std::os::unix::fs::symlink(&big, big.join("svc01/loop")).unwrap(); // a directory symlink loop must not hang the scan
    let bin = Path::new(env!("CARGO_BIN_EXE_aineb-scan"));
    let t = Instant::now();
    let out = Command::new(bin).args(["quick", &big.to_string_lossy()]).output().unwrap();
    let secs = t.elapsed().as_secs_f64();
    let txt = String::from_utf8_lossy(&out.stdout).to_string();
    o.c(g, "SC17", "quick scan of 10,001 files (and a symlink loop) finishes well inside 60 s and exits 1 on a FAIL",
        secs < 60.0 && out.status.code() == Some(1) && txt.contains("FO-01") && txt.contains("10001 files scanned"), (format!("{secs:.2} s"), out.status.code(), txt.lines().last().map(String::from)));
    let clean = d.join("clean");
    std::fs::copy(&fixed, put(&clean, "envoy.yaml", "")).unwrap();
    let out = Command::new(bin).args(["quick", &clean.to_string_lossy()]).output().unwrap();
    let out_strict = Command::new(bin).args(["check", "--strict", &nohdr_path(&d).to_string_lossy()]).output().unwrap();
    o.c(g, "SC18", "exit 0 when nothing FAILs; --strict also fails on REVIEW", out.status.code() == Some(0) && out_strict.status.code() == Some(1), (out.status.code(), out_strict.status.code()));
}
fn nohdr_path(d: &Path) -> PathBuf {
    d.join("fo1c/envoy.yaml")
}

// ---------------------------------------------------------------- live Envoy
fn envoy_live(o: &mut Out, bin: &Path) {
    let g = "envoy-live";
    let d = tmpdir("live");
    let authz_ok = http_server(&[("x-policy-class", "high")]);
    let (default_up, high_up) = (http_server(&[]), http_server(&[]));
    let hits = |h: &Http| h.seen.lock().unwrap().len();
    // FO-01
    for (id, clear) in [("EL1", false), ("EL2", true)] {
        let (admin, listen) = (free_port(), free_port());
        let cfg = put(&d, &format!("{id}/envoy.yaml"), &ext_authz_cfg(admin, listen, authz_ok.port, default_up.port, high_up.port, clear, false));
        let verdict = worst(&run(&[cfg.clone()]), "FO-01");
        let Some(_e) = start_envoy(bin, &cfg, admin, &d.join(format!("{id}.log"))) else {
            o.c(g, id, "Envoy did not start", false, std::fs::read_to_string(d.join(format!("{id}.log"))).unwrap_or_default());
            continue;
        };
        let (d0, h0) = (hits(&default_up), hits(&high_up));
        let st = get(listen, "/work", &[]);
        let (dd, hh) = (hits(&default_up) - d0, hits(&high_up) - h0);
        if !clear {
            o.c(g, id, "FO-01 live: authorizer says class=high, Envoy still sends the request to the DEFAULT cluster with HTTP 200; the scanner said FAIL", st == 200 && dd == 1 && hh == 0 && verdict == Some("FAIL"), (st, dd, hh, verdict));
        } else {
            o.c(g, id, "FO-01 live with clear_route_cache: the request reaches the HIGH cluster; the scanner said PASS", st == 200 && hh == 1 && dd == 0 && verdict == Some("PASS"), (st, dd, hh, verdict));
        }
    }
    // FO-04: authorizer down
    let dead = free_port();
    for (id, fma) in [("EL3", true), ("EL4", false)] {
        let (admin, listen) = (free_port(), free_port());
        let cfg = put(&d, &format!("{id}/envoy.yaml"), &ext_authz_cfg(admin, listen, dead, default_up.port, high_up.port, true, fma));
        let verdict = worst(&run(&[cfg.clone()]), "FO-04");
        let Some(_e) = start_envoy(bin, &cfg, admin, &d.join(format!("{id}.log"))) else {
            o.c(g, id, "Envoy did not start", false, "");
            continue;
        };
        let d0 = hits(&default_up);
        let st = get(listen, "/work", &[]);
        let dd = hits(&default_up) - d0;
        if fma {
            o.c(g, id, "FO-04 live: authorizer down + failure_mode_allow: request ALLOWED to the upstream (200); the scanner said FAIL", st == 200 && dd == 1 && verdict == Some("FAIL"), (st, dd, verdict));
        } else {
            o.c(g, id, "FO-04 live: authorizer down, default config: request denied (403), upstream untouched; the scanner said PASS", st == 403 && dd == 0 && verdict == Some("PASS"), (st, dd, verdict));
        }
    }
    // FO-02: file-based RDS, in-place write vs atomic rename, each done by a real script the scanner also reads
    for (id, atomic) in [("EL5", false), ("EL6", true)] {
        let dir = d.join(id);
        std::fs::create_dir_all(&dir).unwrap();
        let rds = dir.join("rds.yaml");
        std::fs::write(&rds, rds_doc(false)).unwrap();
        std::fs::write(dir.join("revoked.yaml"), rds_doc(true)).unwrap();
        let script = if atomic {
            format!("#!/bin/sh\ncp {0}/revoked.yaml {0}/.rds.yaml.tmp\nmv {0}/.rds.yaml.tmp {0}/rds.yaml\n", dir.display())
        } else {
            format!("#!/bin/sh\ncat {0}/revoked.yaml > {0}/rds.yaml\n", dir.display())
        };
        let sp = put(&dir, "revoke.sh", &script);
        let (admin, listen) = (free_port(), free_port());
        let cfg = put(&dir, "envoy.yaml", &rds_cfg(admin, listen, &rds.to_string_lossy(), default_up.port));
        let verdict = worst(&run(&[dir.clone()]), "FO-02");
        let Some(_e) = start_envoy(bin, &cfg, admin, &d.join(format!("{id}.log"))) else {
            o.c(g, id, "Envoy did not start", false, std::fs::read_to_string(d.join(format!("{id}.log"))).unwrap_or_default());
            continue;
        };
        let before = get(listen, "/agent-x/data", &[]);
        let ok_run = Command::new("sh").arg(&sp).status().map(|s| s.success()).unwrap_or(false);
        let t = Instant::now();
        let mut after = 0;
        let mut ms = None;
        let window = Duration::from_secs(if atomic { 5 } else { 10 });
        while t.elapsed() < window {
            after = get(listen, "/agent-x/data", &[]);
            if after == 403 {
                ms = Some(t.elapsed().as_millis());
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        if !atomic {
            o.c(g, id, "FO-02 live: revocation written in place by a real script: still HTTP 200 after 10 s, no reload, no error; the scanner said FAIL for that script", before == 200 && ok_run && after == 200 && verdict == Some("FAIL"), (before, after, verdict));
        } else {
            o.c(g, id, "FO-02 live: the same revocation via temp file + mv takes effect (403; time to apply reported); the scanner said PASS", before == 200 && ok_run && after == 403 && ms.is_some() && verdict == Some("PASS"), (before, after, ms, verdict));
        }
    }
    // FO-06: pool partitioning
    for (id, per_class) in [("EL7", false), ("EL8", true)] {
        let (up_a, up_b) = (http_server(&[]), http_server(&[]));
        let (admin, listen) = (free_port(), free_port());
        let cfg = put(&d, &format!("{id}/envoy.yaml"), &filter_state_cfg(admin, listen, up_a.port, if per_class { Some(up_b.port) } else { None }));
        let verdict = worst(&run(&[cfg.clone()]), "FO-06");
        let Some(_e) = start_envoy(bin, &cfg, admin, &d.join(format!("{id}.log"))) else {
            o.c(g, id, "Envoy did not start", false, std::fs::read_to_string(d.join(format!("{id}.log"))).unwrap_or_default());
            continue;
        };
        for p in ["a", "b", "a", "b"] {
            get(listen, "/x", &[("x-agent-principal", p)]);
        }
        let mut conns: HashMap<String, std::collections::BTreeSet<usize>> = HashMap::new();
        for s in up_a.seen.lock().unwrap().iter().chain(up_b.seen.lock().unwrap().iter()) {
            conns.entry(s.headers.get("x-agent-principal").cloned().unwrap_or_default()).or_default().insert(s.conn);
        }
        let shared = conns.get("a").zip(conns.get("b")).map(|(x, y)| x.intersection(y).count() > 0).unwrap_or(false);
        if !per_class {
            o.c(g, id, "FO-06 live: principals a and b with envoy.string filter state SHARE an upstream connection (pool not partitioned); the scanner said FAIL", shared && verdict == Some("FAIL"), (&conns, verdict));
        } else {
            o.c(g, id, "FO-06 live: per-class clusters keep a and b on separate upstream connections; the scanner raised nothing", !shared && conns.len() == 2 && verdict.is_none(), (&conns, verdict));
        }
    }
}
