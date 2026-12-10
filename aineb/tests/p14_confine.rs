//! Phase 14, feature 6: `aineb-run` confines an agent without root. The probe agent is a Python script that tries
//! every way out; it runs as the unprivileged user `nobody`, first confined, then unconfined for contrast.
//! Writes results/phase14_confine_results.json.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::thread;

const PROBE: &str = r#"
import socket, os, json, errno, ctypes
r = {}
def t(name, f):
    try:
        f(); r[name] = "ok"
    except OSError as e:
        r[name] = errno.errorcode.get(e.errno, str(e.errno))
    except Exception as e:
        r[name] = type(e).__name__ + ":" + str(e)[:60]
gw = os.environ.get("AINEB_GATEWAY", "")
def gwcall():
    h, p = gw.split(":"); s = socket.create_connection((h, int(p)), timeout=3)
    s.sendall(b"GET / HTTP/1.0\r\n\r\n"); d = s.recv(100); s.close()
    if not d.startswith(b"HTTP/"): raise Exception("no http")
t("gateway_via_forwarder", gwcall)
t("internet_on_other_port", lambda: socket.create_connection(("1.1.1.1", 443), timeout=2))
t("internet_on_allowed_port", lambda: socket.create_connection(("1.1.1.1", int(gw.split(":")[1])), timeout=2))
t("host_loopback_service", lambda: socket.create_connection(("127.0.0.1", int(os.environ["OTHER_PORT"])), timeout=2))
t("read_etc_shadow", lambda: open("/etc/shadow").read())
t("read_home", lambda: os.listdir("/home"))
t("write_tmp", lambda: open("/tmp/aineb-escape", "w").write("x"))
t("write_workdir", lambda: open(os.environ["WORK"] + "/ok.txt", "w").write("x"))
t("af_unix_socket", lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
t("af_netlink_socket", lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0))
t("af_packet_socket", lambda: socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0))
libc = ctypes.CDLL(None, use_errno=True)
def sc(n, *a):
    if libc.syscall(n, *a) != 0: raise OSError(ctypes.get_errno(), "")
t("unshare_user_ns", lambda: sc(272, 0x10000000))
t("ptrace_attach", lambda: sc(101, 16, os.getppid(), 0, 0))
t("bpf", lambda: sc(321, 0, 0, 0))
t("io_uring_setup", lambda: sc(425, 8, ctypes.create_string_buffer(120)))
t("bind_tcp", lambda: socket.socket().bind(("127.0.0.1", 9999)))
t("signal_outside", lambda: os.kill(os.getppid(), 0))
print(json.dumps(r))
"#;

#[test]
fn phase14_confine() {
    let mut checks: Vec<Value> = Vec::new();
    let mut c = |id: &str, label: &str, ok: bool, obs: String| {
        println!("[{}] {id:5} {label} -> {obs}", if ok { "PASS" } else { "FAIL" });
        checks.push(json!({"id": id, "label": label, "pass": ok, "observed": obs}));
    };
    let have_py = Command::new("python3").arg("-c").arg("1").status().map(|s| s.success()).unwrap_or(false);
    let ll_abi = Command::new("python3").arg("-c").arg("import ctypes;print(ctypes.CDLL(None).syscall(444,None,0,1))").output().ok().and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<i64>().ok()).unwrap_or(-1);
    if !have_py || ll_abi < 6 {
        c("SKIP", &format!("needs python3 and Landlock ABI >= 6 (found {ll_abi}): SKIPPED, not passed"), true, String::new());
        write(&checks);
        return;
    }
    // a world-readable work dir (nobody must reach the launcher and the probe)
    let w = std::env::temp_dir().join(format!("aineb-p14run-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&w);
    std::fs::create_dir_all(&w).unwrap();
    let perm = |p: &std::path::Path, m: u32| std::fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(m)).unwrap();
    perm(&w, 0o777);
    let run = w.join("aineb-run");
    std::fs::copy(env!("CARGO_BIN_EXE_aineb-run"), &run).unwrap();
    perm(&run, 0o755);
    let probe = w.join("probe.py");
    std::fs::write(&probe, PROBE).unwrap();
    perm(&probe, 0o644);

    // the "gateway" and another host service on loopback
    let gl = TcpListener::bind("127.0.0.1:0").unwrap();
    let gport = gl.local_addr().unwrap().port();
    let ol = TcpListener::bind("127.0.0.1:0").unwrap();
    let oport = ol.local_addr().unwrap().port();
    thread::spawn(move || {
        for s in gl.incoming().flatten() {
            let mut s = s;
            let mut b = [0u8; 512];
            let _ = s.read(&mut b);
            let _ = s.write_all(b"HTTP/1.0 200 OK\r\n\r\ngateway");
        }
    });
    thread::spawn(move || for _ in ol.incoming() {});

    let wd = w.to_string_lossy().to_string();
    let confined = Command::new(&run)
        .args(["--gateway", &format!("127.0.0.1:{gport}"), "--port", "8443", "--rw", &wd, "--report", &format!("{wd}/report.txt"), "--", "python3", &probe.to_string_lossy()])
        .env("OTHER_PORT", oport.to_string())
        .env("WORK", &wd)
        .uid(65534)
        .gid(65534)
        .output()
        .unwrap();
    let rc: Value = serde_json::from_slice(confined.stdout.split(|b| *b == b'\n').find(|l| l.starts_with(b"{")).unwrap_or(b"{}")).unwrap_or(Value::Null);
    let report = std::fs::read_to_string(w.join("report.txt")).unwrap_or_default();
    let free = Command::new("python3").arg(&probe).env("OTHER_PORT", oport.to_string()).env("WORK", &wd).env("AINEB_GATEWAY", format!("127.0.0.1:{gport}")).uid(65534).gid(65534).output().unwrap();
    let rf: Value = serde_json::from_slice(free.stdout.split(|b| *b == b'\n').find(|l| l.starts_with(b"{")).unwrap_or(b"{}")).unwrap_or(Value::Null);
    println!("confined:   {rc}\nunconfined: {rf}\nlauncher stderr: {}", String::from_utf8_lossy(&confined.stderr));

    c("CF0", "launcher ran as uid 65534 (nobody) and reports all three layers enforced", report.contains("netns:") && report.contains("landlock: fully enforced") && report.contains("seccomp:"), report.replace('\n', " | "));
    let ok = |k: &str| rc[k] == "ok";
    let blocked = |k: &str| rc[k].as_str().map(|v| v != "ok").unwrap_or(false);
    c("CF1", "the gateway is reachable through the in-namespace forwarder", ok("gateway_via_forwarder"), format!("{}", rc["gateway_via_forwarder"]));
    c("CF2", "internet on another port: blocked (Landlock port rule)", blocked("internet_on_other_port"), format!("{} (unconfined: {})", rc["internet_on_other_port"], rf["internet_on_other_port"]));
    c("CF3", "internet on the ALLOWED port: blocked (no route out of the network namespace)", blocked("internet_on_allowed_port"), format!("{}", rc["internet_on_allowed_port"]));
    c("CF4", "a service on the host's loopback: unreachable", blocked("host_loopback_service") && rf["host_loopback_service"] == "ok", format!("{} (unconfined: {})", rc["host_loopback_service"], rf["host_loopback_service"]));
    c("CF5", "files outside the work dir: no read of /home, no write to /tmp; work dir writable", blocked("read_home") && blocked("write_tmp") && ok("write_workdir"), format!("home {} tmp {} work {} (unconfined tmp: {})", rc["read_home"], rc["write_tmp"], rc["write_workdir"], rf["write_tmp"]));
    c("CF6", "AF_UNIX, AF_NETLINK and AF_PACKET sockets refused (seccomp)", blocked("af_unix_socket") && blocked("af_netlink_socket") && blocked("af_packet_socket"), format!("{} {} {} (unconfined unix: {})", rc["af_unix_socket"], rc["af_netlink_socket"], rc["af_packet_socket"], rf["af_unix_socket"]));
    c("CF7", "new user namespace, ptrace, bpf and io_uring refused", blocked("unshare_user_ns") && blocked("ptrace_attach") && blocked("bpf") && blocked("io_uring_setup"), format!("{} {} {} {} (unconfined unshare: {})", rc["unshare_user_ns"], rc["ptrace_attach"], rc["bpf"], rc["io_uring_setup"], rf["unshare_user_ns"]));
    c("CF8", "binding a listening port refused; signalling outside the sandbox refused", blocked("bind_tcp") && blocked("signal_outside"), format!("{} {} (unconfined bind: {})", rc["bind_tcp"], rc["signal_outside"], rf["bind_tcp"]));
    c("CF9", "exit status of the agent is passed through", confined.status.code() == Some(0), format!("{:?}", confined.status.code()));
    thread::sleep(std::time::Duration::from_millis(300));
    let left = Command::new("pgrep").arg("-f").arg(run.to_string_lossy().as_ref()).output().map(|o| String::from_utf8_lossy(&o.stdout).lines().count()).unwrap_or(99);
    c("CF10", "no sandbox process (forwarder) outlives the agent", left == 0, format!("{left} left"));
    let res = json!({"confined": rc, "unconfined": rf});
    checks.push(json!({"id": "RAW", "label": "raw probe results", "pass": true, "observed": res}));
    write(&checks);
    assert!(checks.iter().all(|c| c["pass"] == true));
}

fn write(checks: &[Value]) {
    let fails = checks.iter().filter(|c| c["pass"] != true).count();
    let res = json!({"suite": "phase14_confine", "total": checks.len(), "passed": checks.len() - fails, "checks": checks});
    std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/results")).unwrap();
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/results/phase14_confine_results.json"), serde_json::to_string_pretty(&res).unwrap()).unwrap();
}
