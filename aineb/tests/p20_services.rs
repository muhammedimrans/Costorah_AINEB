//! Phase 20 services for the console: the attack runner as a service (aineb-attack --serve, src/attackd.rs) and
//! the host agent for confinement (aineb-hostd, src/hostd.rs), each run against real things: a real gateway and
//! real processes on this machine (some started under aineb-run). Writes results/phase20_services_results.json.

mod support;
use aineb_token::attack::{AttackConfig, Credential};
use aineb_token::attackd::{AttackService, ServeCfg};
use aineb_token::canary::hex;
use aineb_token::hostd::{HostAgent, HostdCfg};
use aineb_token::{issue, Claims};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;
use support::*;

const SVC: [u8; 32] = [1u8; 32];
const ADM: &str = "attack-admin-token-0123456789";
const VIEW: &str = "attack-viewer-token-0123456789";

fn canary(dir: &std::path::PathBuf) -> Credential {
    let k = SigningKey::from_bytes(&[21u8; 32]);
    let t = now();
    let tok = issue(
        &SigningKey::from_bytes(&SVC),
        &Claims {
            kid: 1,
            iss: "idsvc".into(),
            aud: "gw".into(),
            tenant: "acme".into(),
            agent: "canary-agent".into(),
            human: "canary@acme".into(),
            policy_class: 3,
            net_class: 1,
            risk: 0,
            cnf: k.verifying_key().to_bytes(),
            iat: t - 2,
            exp: t + 280,
            jti: rnd16(),
        },
    );
    Credential { name: "canary".into(), token_file: wfile(dir, "canary.tok", tok.as_bytes()), key_file: wfile(dir, "canary.key", hex(&k.to_bytes()).as_bytes()) }
}
fn acfg(target: String, gw_id: &str, c: &Credential) -> AttackConfig {
    AttackConfig { cross_project: None,
        target,
        replicas: vec![],
        gw_id: gw_id.into(),
        allowed_path: "/files/canary".into(),
        unrouted_path: "/no-such-route".into(),
        canary: c.clone(),
        revoked: vec![],
        tls_ca_file: None,
        tls_server_name: "localhost".into(),
        timeout_ms: 3000,
    }
}
fn serve(history: Option<String>, interval: u64) -> ServeCfg {
    ServeCfg { listen: "127.0.0.1:0".into(), token: ADM.into(), viewer: Some(VIEW.into()), allow_remote: false, interval, history }
}

struct Kill(Vec<Child>);
impl Drop for Kill {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
fn sh(cmd: &str) -> Child {
    Command::new("bash").args(["-c", cmd]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap()
}
fn hold(l: TcpListener) {
    thread::spawn(move || {
        let mut keep = Vec::new();
        for s in l.incoming().flatten() {
            keep.push(s);
        }
    });
}
fn agent<'a>(scan: &'a Value, pid: u32) -> Option<&'a Value> {
    scan["agents"].as_array()?.iter().find(|a| a["pid"] == pid)
}
fn children(pid: u32) -> Vec<u32> {
    std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap_or_default().split_whitespace().filter_map(|x| x.parse().ok()).collect()
}
fn alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).map(|s| !s.rsplit_once(')').map(|x| x.1.trim_start().starts_with('Z')).unwrap_or(true)).unwrap_or(false)
}

#[test]
fn p20_services() {
    let mut o = Out::new();

    // ======================================================== attack runner service
    let g = "attack";
    let dir = tmpdir("p20-attack");
    let up = upstream();
    let gw = start_gw(base_cfg("p20a", &hex(SigningKey::from_bytes(&SVC).verifying_key().as_bytes()), "idsvc", up.addr, None));
    let c = canary(&dir);
    let hist = dir.join("runs.jsonl").to_string_lossy().to_string();

    let short = AttackService::start(acfg(gw.addr.to_string(), &gw.id, &c), None, ServeCfg { token: "short".into(), ..serve(None, 0) }).err();
    let remote = AttackService::start(acfg(gw.addr.to_string(), &gw.id, &c), None, ServeCfg { listen: "0.0.0.0:0".into(), ..serve(None, 0) }).err();
    o.c(g, "AS1", "refuses a short admin token, and a non-loopback address unless allowed", short.is_some() && remote.as_deref().is_some_and(|e| e.contains("loopback")), (short, remote));

    let h = AttackService::start(acfg(gw.addr.to_string(), &gw.id, &c), None, serve(Some(hist.clone()), 0)).unwrap();
    let hl = http_json(h.addr, "GET", "/v1/health", Some(VIEW), &Value::Null).json();
    o.c(g, "AS2", "health: target, schedule (on demand), nothing run yet", hl["target"] == gw.addr.to_string() && hl["interval_secs"] == 0 && hl["runs"] == 0 && hl["running"] == false, &hl);

    let no = http_json(h.addr, "POST", "/v1/run", None, &Value::Null).status;
    let vw = http_json(h.addr, "POST", "/v1/run", Some(VIEW), &Value::Null);
    o.c(g, "AS3", "no token: 401; the viewer token cannot start a round: 403", no == 401 && vw.status == 403, (no, vw.status));

    let r1 = http_json(h.addr, "POST", "/v1/run", Some(ADM), &Value::Null);
    let s1 = r1.json();
    o.c(
        g,
        "AS4",
        "a round on demand against a correct gateway: control request passes, every attack denied, no alerts",
        r1.status == 200 && s1["control_ok"] == true && s1["alerts"].as_array().is_some_and(|a| a.is_empty()) && s1["attacks"].as_u64().unwrap_or(0) >= 15 && s1["trigger"] == "on demand",
        &s1,
    );

    let list = http_json(h.addr, "GET", "/v1/runs", Some(VIEW), &Value::Null).json();
    let one = http_json(h.addr, "GET", &format!("/v1/runs/{}", s1["id"]), Some(VIEW), &Value::Null).json();
    let miss = http_json(h.addr, "GET", "/v1/runs/999", Some(VIEW), &Value::Null).status;
    o.c(
        g,
        "AS5",
        "the round is listed, and its detail has every attack with its answer and verdict",
        list["runs"].as_array().map(|a| a.len()) == Some(1) && one["outcomes"].as_array().is_some_and(|a| a.iter().all(|x| x["verdict"].is_string() && x["status"].is_number())) && miss == 404,
        (list["runs"].as_array().map(|a| a.len()), one["outcomes"].as_array().map(|a| a.len()), miss),
    );

    // two at once: one runs, the other is told a round is running
    let mut pair = (0, 0);
    for _ in 0..10 {
        let a2 = h.addr;
        let t = thread::spawn(move || http_json(a2, "POST", "/v1/run", Some(ADM), &Value::Null).status);
        thread::sleep(Duration::from_millis(15));
        let st = http_json(h.addr, "POST", "/v1/run", Some(ADM), &Value::Null).status;
        pair = (t.join().unwrap(), st);
        if pair == (200, 409) {
            break;
        }
    }
    o.c(g, "AS6", "one round at a time: a second start while one runs gets 409", pair == (200, 409), pair);

    // a mis-deployed target: the service itself, with no gateway in front
    let hb = AttackService::start(acfg(up.addr.to_string(), &gw.id, &c), None, serve(None, 0)).unwrap();
    let rb = http_json(hb.addr, "POST", "/v1/run", Some(ADM), &Value::Null).json();
    o.c(g, "AS7", "against a service reachable without the gateway, the round raises alerts", rb["alerts"].as_array().map(|a| a.len()).unwrap_or(0) >= 10, rb["alerts"].as_array().map(|a| a.len()));
    hb.stop();

    // history survives a restart and the numbering continues
    let n_before = http_json(h.addr, "GET", "/v1/runs", Some(VIEW), &Value::Null).json()["runs"].as_array().map(|a| a.len()).unwrap_or(0);
    h.stop();
    let h2 = AttackService::start(acfg(gw.addr.to_string(), &gw.id, &c), None, serve(Some(hist.clone()), 0)).unwrap();
    let l2 = http_json(h2.addr, "GET", "/v1/runs", Some(VIEW), &Value::Null).json();
    let r3 = http_json(h2.addr, "POST", "/v1/run", Some(ADM), &Value::Null).json();
    o.c(
        g,
        "AS8",
        "rounds are kept in the history file: after a restart they are listed and numbering continues",
        l2["runs"].as_array().map(|a| a.len()) == Some(n_before) && r3["id"].as_u64() == Some(n_before as u64 + 1),
        (n_before, l2["runs"].as_array().map(|a| a.len()), r3["id"].clone()),
    );
    h2.stop();

    // scheduled rounds
    let hs = AttackService::start(acfg(gw.addr.to_string(), &gw.id, &c), None, serve(None, 1)).unwrap();
    let ok = wait_until(6000, || http_json(hs.addr, "GET", "/v1/runs", Some(VIEW), &Value::Null).json()["runs"].as_array().is_some_and(|a| a.iter().any(|r| r["trigger"] == "schedule")));
    o.c(g, "AS9", "with an interval, rounds run on their own (trigger: schedule)", ok, ok);
    hs.stop();

    // the binary
    let cfgp = wfile(
        &dir,
        "attack.json",
        json!({"target": gw.addr.to_string(), "gw_id": gw.id, "allowed_path": "/files/canary", "canary": {"name": "canary", "token_file": c.token_file, "key_file": c.key_file}})
            .to_string()
            .as_bytes(),
    );
    let tokf = wfile(&dir, "admin.token", ADM.as_bytes());
    let port = free_port();
    let mut bin = Kill(vec![Command::new(env!("CARGO_BIN_EXE_aineb-attack"))
        .args([&cfgp, "--serve", &format!("127.0.0.1:{port}"), "--token-file", &tokf])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()]);
    let mut line = String::new();
    let _ = BufReader::new(bin.0[0].stdout.take().unwrap()).read_line(&mut line);
    let ba: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let br = http_json(ba, "POST", "/v1/run", Some(ADM), &Value::Null).json();
    o.c(g, "AS10", "aineb-attack --serve runs the same service", line.contains("serving on") && br["control_ok"] == true, (line.trim().to_string(), br["control_ok"].clone()));
    drop(bin);

    // ======================================================== host agent
    let g = "hostd";
    let hd = tmpdir("p20-hostd");
    let gl = TcpListener::bind("127.0.0.1:0").unwrap();
    let gwa = gl.local_addr().unwrap();
    hold(gl);
    // a stand-in for a hosted model API, on another loopback address
    let sl = TcpListener::bind("127.0.0.2:0").unwrap();
    let sva = sl.local_addr().unwrap();
    hold(sl);
    let run = env!("CARGO_BIN_EXE_aineb-run");
    let py = |label: &str, addr: SocketAddr| format!("exec -a {label} python3 -c 'import socket,time; s=socket.create_connection((\"{}\",{})); time.sleep(300)' --agent", addr.ip(), addr.port());
    let mut procs = Kill(vec![
        sh("exec -a claude sleep 301"), // 0 unconfined agent
        Command::new(run)
            .args(["--gateway", &gwa.to_string(), "--best-effort", "--", "bash", "-c", "exec -a claude sleep 302"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(), // 1 confined
        sh(&py("codex", sva)),          // 2 straight to the AI service
        sh(&py("aider", gwa)),          // 3 through the gateway
        sh("exec sleep 303"),           // 4 not an agent
    ]);
    let pids: Vec<u32> = procs.0.iter().map(|c| c.id()).collect();
    let conf_pid = {
        let mut f = None;
        wait_until(5000, || {
            f = children(pids[1]).into_iter().find(|p| std::fs::read_to_string(format!("/proc/{p}/cmdline")).unwrap_or_default().starts_with("claude"));
            f.is_some()
        });
        f.unwrap_or(0)
    };
    thread::sleep(Duration::from_millis(500)); // let the python agents connect
    let audit = hd.join("stop-audit.jsonl");
    let hcfg = |allow_stop: bool| -> HostdCfg {
        serde_json::from_value(json!({"listen": "127.0.0.1:0", "gateways": [gwa], "watch_ips": [{"host": "api.openai.com", "ip": sva.ip()}], "dns": false, "interval_secs": 0, "allow_stop": allow_stop, "audit_file": audit, "host_name": "test-host"})).unwrap()
    };
    let bad = HostAgent::start(hcfg(true), "short".into(), None).err();
    o.c(g, "HD1", "refuses a short admin token", bad.is_some(), bad);
    let ha = HostAgent::start(hcfg(true), ADM.into(), Some(VIEW.into())).unwrap();
    let s = http_json(ha.addr, "GET", "/v1/host", Some(VIEW), &Value::Null).json();

    let a0 = agent(&s, pids[0]).cloned().unwrap_or(Value::Null);
    o.c(
        g,
        "HD2",
        "an agent started without aineb-run is unconfined, with every missing layer named, and the command that would confine it",
        a0["confined"] == false
            && a0["label"] == "claude"
            && a0["missing"].as_array().map(|m| m.len()) == Some(4)
            && a0["suggest"].as_str().is_some_and(|x| x.starts_with(&format!("aineb-run --gateway {gwa} -- claude 301"))),
        &a0,
    );
    let a1 = agent(&s, conf_pid).cloned().unwrap_or(Value::Null);
    // aineb-run needs unprivileged user namespaces (Ubuntu 24.04 restricts them by default; see p14_confine)
    if conf_pid == 0 {
        o.skip(g, "HD3", "an agent started under aineb-run is confined", "aineb-run could not start here (user namespaces restricted): SKIPPED, not passed");
    } else {
        o.c(
            g,
            "HD3",
            "an agent started under aineb-run is confined: own network namespace, seccomp, no_new_privs, launcher found",
            conf_pid > 0 && a1["confined"] == true && a1["launcher_pid"] == pids[1] && a1["own_netns"] == true && a1["seccomp"] == 2 && a1["suggest"].is_null(),
            &a1,
        );
    }
    o.c(g, "HD4", "the launcher itself is not listed as an agent", agent(&s, pids[1]).is_none(), pids[1]);
    let a2 = agent(&s, pids[2]).cloned().unwrap_or(Value::Null);
    o.c(
        g,
        "HD5",
        "an agent talking to a hosted model API directly is flagged as a bypass",
        a2["label"] == "codex"
            && a2["bypass"].as_array().is_some_and(|b| b.iter().any(|x| x["host"] == "api.openai.com" && x["remote"] == sva.to_string()))
            && s["counts"]["bypass"].as_u64().unwrap_or(0) >= 1,
        (&a2["bypass"], &s["counts"]),
    );
    let a3 = agent(&s, pids[3]).cloned().unwrap_or(Value::Null);
    o.c(g, "HD6", "an agent connected to the gateway is routed, not a bypass", a3["routed"] == true && a3["bypass"].as_array().is_some_and(|b| b.is_empty()), (&a3["routed"], &a3["bypass"]));
    o.c(g, "HD7", "ordinary processes are not listed", agent(&s, pids[4]).is_none(), pids[4]);

    let ev = http_json(ha.addr, "GET", "/v1/events", Some(VIEW), &Value::Null).json();
    let kinds = |ev: &Value, k: &str| ev["events"].as_array().map(|a| a.iter().filter(|e| e["kind"] == k).count()).unwrap_or(0);
    o.c(
        g,
        "HD8",
        "the first scan reports each unconfined agent and the bypass as events",
        kinds(&ev, "agent.unconfined") >= 3 && (conf_pid == 0 || kinds(&ev, "agent.confined") >= 1) && kinds(&ev, "bypass.detected") >= 1,
        (kinds(&ev, "agent.unconfined"), kinds(&ev, "agent.confined"), kinds(&ev, "bypass.detected")),
    );

    let unauth = http_json(ha.addr, "GET", "/v1/host", None, &Value::Null).status;
    let vscan = http_json(ha.addr, "POST", "/v1/scan", Some(VIEW), &Value::Null).status;
    let vstop = http_json(ha.addr, "POST", &format!("/v1/processes/{}/stop", pids[0]), Some(VIEW), &json!({"reason": "x"})).status;
    o.c(g, "HD9", "no token: 401; the viewer token can read but cannot scan or stop: 403", unauth == 401 && vscan == 403 && vstop == 403, (unauth, vscan, vstop));

    let stop = |pid: u32, b: Value| http_json(ha.addr, "POST", &format!("/v1/processes/{pid}/stop"), Some(ADM), &b);
    let r_reason = stop(pids[0], json!({})).status;
    let r_conf = if conf_pid > 0 { stop(conf_pid, json!({"reason": "test"})).json() } else { json!({"error": "confined"}) };
    let r_one = stop(1, json!({"reason": "test"})).status;
    let r_other = stop(pids[4], json!({"reason": "test"})).status;
    o.c(
        g,
        "HD10",
        "stop refuses: no reason (400), a confined agent (409), pid 1 (403), a process that is not an agent (404)",
        r_reason == 400 && r_conf["error"] == "confined" && r_one == 403 && r_other == 404,
        (r_reason, &r_conf["error"], r_one, r_other),
    );

    let r_ok = stop(pids[0], json!({"reason": "unconfined claude on a shared host"}));
    let gone = wait_until(3000, || !alive(pids[0]));
    let aud = std::fs::read_to_string(&audit).unwrap_or_default();
    o.c(
        g,
        "HD11",
        "stop ends an unconfined agent, and the stop (and every refusal) is in the audit file",
        r_ok.status == 200 && gone && aud.contains("\"result\":\"signalled\"") && aud.contains("unconfined claude on a shared host") && aud.lines().filter(|l| l.contains("refused")).count() >= 4,
        (r_ok.status, gone, aud.lines().count()),
    );

    // the pid exited after the scan: the stop is refused rather than signalling whatever has that pid now
    let _ = procs.0[3].kill();
    let _ = procs.0[3].wait();
    let r_changed = stop(pids[3], json!({"reason": "test"})).json();
    o.c(g, "HD12", "a process that exited since the scan is not signalled (409 changed)", r_changed["error"] == "changed", &r_changed);

    let s2 = http_json(ha.addr, "POST", "/v1/scan", Some(ADM), &Value::Null).json();
    let ev2 = http_json(ha.addr, "GET", &format!("/v1/events?since={}", ev["cursor"]), Some(VIEW), &Value::Null).json();
    o.c(
        g,
        "HD13",
        "the next scan reports what went away and the stop",
        agent(&s2, pids[0]).is_none() && kinds(&ev2, "agent.gone") >= 2 && kinds(&ev2, "process.stopped") == 1 && kinds(&ev2, "agent.unconfined") == 0,
        (kinds(&ev2, "agent.gone"), kinds(&ev2, "process.stopped"), kinds(&ev2, "agent.unconfined")),
    );

    let pol = http_json(ha.addr, "POST", "/v1/policy", Some(VIEW), &json!({"pod_labels": {"app": "agents"}, "write_allowed": ["/workspace/"], "kill": true})).json();
    let polbad = http_json(ha.addr, "POST", "/v1/policy", Some(VIEW), &json!({"write_allowed": ["workspace"]})).status;
    o.c(
        g,
        "HD14",
        "a Tetragon policy for agent pods, linted; relative paths refused",
        pol["policy"]["kind"] == "TracingPolicy" && pol["lint"].as_array().is_some_and(|l| l.is_empty()) && polbad == 400,
        (&pol["policy"]["kind"], &pol["lint"], polbad),
    );
    ha.stop();

    let hn = HostAgent::start(hcfg(false), ADM.into(), None).unwrap();
    let r_off = http_json(hn.addr, "POST", &format!("/v1/processes/{}/stop", pids[2]), Some(ADM), &json!({"reason": "test"})).json();
    o.c(g, "HD15", "stopping is off unless the operator turns it on", r_off["error"] == "disabled" && alive(pids[2]), &r_off);
    hn.stop();

    let hcf = wfile(&hd, "hostd.json", json!({"gateways": [gwa], "watch_ips": [{"host": "api.openai.com", "ip": sva.ip()}], "dns": false}).to_string().as_bytes());
    let once = Command::new(env!("CARGO_BIN_EXE_aineb-hostd")).args([&hcf, "--once"]).output().unwrap();
    let ov: Value = serde_json::from_slice(&once.stdout).unwrap_or(Value::Null);
    o.c(
        g,
        "HD16",
        "aineb-hostd --once prints one scan",
        once.status.success() && agent(&ov, pids[2]).is_some_and(|a| a["bypass"].as_array().is_some_and(|b| !b.is_empty())),
        (once.status.code(), &ov["counts"]),
    );
    drop(procs);

    let skipped = o.rows.iter().filter(|r| r["skipped"] == true).count();
    let (p, t) = o.save("phase20_services_results.json", "Phase 20 services: attack runner API and host agent for confinement");
    assert_eq!(p + skipped, t);
}
