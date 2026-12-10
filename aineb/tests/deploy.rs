//! aineb-deploy: signed, atomic, reversible config releases, checked on its own and against a real Envoy 1.31.0
//! reading routes from the deployed files. Writes results/phase13_deploy_results.json.

use aineb_token::deploy::*;
use ed25519_dalek::SigningKey;
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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
    let d = std::env::temp_dir().join(format!("aineb-deploy-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn bundle(dir: &Path, files: &[(&str, &str)], sk: &SigningKey, version: u64) -> PathBuf {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    for (n, b) in files {
        std::fs::write(dir.join(n), b).unwrap();
    }
    sign_bundle(dir, sk, version).unwrap();
    dir.to_path_buf()
}
fn dep(root: &Path, sk: &SigningKey, mode: Mode) -> Deployer {
    Deployer { root: root.into(), vk: sk.verifying_key(), mode, validate: None, health: None, health_timeout: Duration::from_secs(10) }
}
fn live(root: &Path, name: &str) -> String {
    std::fs::read_to_string(root.join("current").join(name)).unwrap_or_default()
}
fn current(root: &Path) -> Option<String> {
    read_state(root).current
}

#[test]
fn deploy() {
    let mut o = Out(Vec::new());
    unit(&mut o);
    match envoy_bin() {
        Some(bin) => envoy_live(&mut o, &bin),
        None => o.c("envoy-live", "DL0", "Envoy binary not found (run tools/fetch-envoy.sh): live checks SKIPPED (not passed)", false, "missing"),
    }
    let failed: Vec<&Chk> = o.0.iter().filter(|c| !c.ok).collect();
    let mut groups: Vec<&str> = o.0.iter().map(|c| c.group).collect();
    groups.dedup();
    let doc = json!({
        "suite": "aineb-deploy: Ed25519-signed config bundles, anti-rollback, atomic activation, validation and health-checked automatic rollback; live with Envoy 1.31.0 file-based RDS",
        "environment": {"note": "one host; Envoy 1.31.0 release binary; release key in a file (no HSM)"},
        "summary": {"total": o.0.len(), "failed": failed.len(), "by_group": groups.iter().map(|g| json!({"group": g, "checks": o.0.iter().filter(|c| c.group == *g).count(), "failed": o.0.iter().filter(|c| c.group == *g && !c.ok).count()})).collect::<Vec<_>>()},
        "checks": o.0.iter().map(|c| json!({"group": c.group, "id": c.id, "label": c.label, "ok": c.ok, "observed": c.observed})).collect::<Vec<_>>(),
    });
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("results");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("phase13_deploy_results.json"), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    println!("\n{} checks, {} failed", o.0.len(), failed.len());
    assert!(failed.is_empty(), "failed: {:?}", failed.iter().map(|c| &c.id).collect::<Vec<_>>());
}

fn unit(o: &mut Out) {
    let g = "bundle";
    let d = tmpdir("unit");
    let sk = SigningKey::from_bytes(&[5u8; 32]);
    let other = SigningKey::from_bytes(&[6u8; 32]);
    let root = d.join("root");
    let dp = dep(&root, &sk, Mode::Symlink);
    let b1 = bundle(&d.join("b1"), &[("rds.yaml", "v1"), ("policy.json", "{\"v\":1}")], &sk, 1);
    let r = dp.apply(&b1);
    o.c(g, "D1", "signed bundle applied: `current` points at the release and serves its files", r.is_ok() && live(&root, "rds.yaml") == "v1" && read_state(&root).max_version == 1, (&r, live(&root, "rds.yaml")));
    let before = current(&root);
    let b2 = bundle(&d.join("b2"), &[("rds.yaml", "v2")], &sk, 2);
    std::fs::write(b2.join("rds.yaml"), "v2-tampered").unwrap();
    let r = dp.apply(&b2);
    o.c(g, "D2", "a file changed after signing: refused, live release untouched", r.is_err() && current(&root) == before && live(&root, "rds.yaml") == "v1", &r);
    let b3 = bundle(&d.join("b3"), &[("rds.yaml", "v3")], &sk, 3);
    std::fs::write(b3.join("extra.yaml"), "smuggled").unwrap();
    let r = dp.apply(&b3);
    o.c(g, "D3", "an unsigned extra file in the bundle: refused", r.is_err(), &r);
    let b4 = bundle(&d.join("b4"), &[("rds.yaml", "v4")], &other, 4);
    let r = dp.apply(&b4);
    o.c(g, "D4", "bundle signed with another key: refused", r.is_err(), &r);
    let b5 = bundle(&d.join("b5"), &[("rds.yaml", "v5")], &sk, 5);
    let m = std::fs::read_to_string(b5.join(MANIFEST)).unwrap().replace("\"version\": 5", "\"version\": 50");
    std::fs::write(b5.join(MANIFEST), m).unwrap();
    let r = dp.apply(&b5);
    o.c(g, "D5", "manifest edited after signing (version bumped): refused", r.is_err(), &r);
    let b6 = bundle(&d.join("b6"), &[("rds.yaml", "v6")], &sk, 6);
    std::os::unix::fs::symlink("/etc/passwd", b6.join("link.yaml")).unwrap();
    let r = dp.apply(&b6);
    o.c(g, "D6", "a symlink inside the bundle: refused", r.is_err(), &r);
    // D6b: a SIGNED file swapped for a symlink to an outside file with the same bytes. The hash still matches (it
    // follows the link), but the target can change between the check and the copy: must be refused as not a plain file.
    let b6b = bundle(&d.join("b6b"), &[("rds.yaml", "v6b")], &sk, 6);
    let outside = d.join("outside-rds.yaml");
    std::fs::write(&outside, "v6b").unwrap();
    std::fs::remove_file(b6b.join("rds.yaml")).unwrap();
    std::os::unix::fs::symlink(&outside, b6b.join("rds.yaml")).unwrap();
    let r = dp.apply(&b6b);
    o.c(g, "D6b", "a signed file replaced by a symlink to identical bytes elsewhere: refused (not a plain file)", r.as_ref().err().is_some_and(|e| e.contains("not a plain file")), &r);
    {
        // a buggy or malicious signer lists a path outside the release
        let b7 = d.join("b7");
        std::fs::create_dir_all(&b7).unwrap();
        let mf = json!({"version": 7, "created": 1, "files": {"../evil": "00"}}).to_string();
        std::fs::write(b7.join(MANIFEST), &mf).unwrap();
        use ed25519_dalek::Signer;
        let sig = sk.sign(&[BUNDLE_SIG, mf.as_bytes()].concat());
        std::fs::write(b7.join(SIGFILE), sig.to_bytes().iter().map(|x| format!("{x:02x}")).collect::<String>()).unwrap();
        let r = dp.apply(&b7);
        o.c(g, "D7", "a validly signed manifest naming ../evil: refused", r.is_err() && !d.join("root/evil").exists(), &r);
        // D7b: a hidden file that IS present and correctly signed: in file mode it would be renamed over root/.env
        let b7b = d.join("b7b");
        std::fs::create_dir_all(&b7b).unwrap();
        std::fs::write(b7b.join(".env"), "TOKEN=x").unwrap();
        let h: String = <sha2::Sha256 as sha2::Digest>::digest(b"TOKEN=x").iter().map(|x| format!("{x:02x}")).collect();
        let mf = json!({"version": 7, "created": 1, "files": {".env": h}}).to_string();
        std::fs::write(b7b.join(MANIFEST), &mf).unwrap();
        let sig = sk.sign(&[BUNDLE_SIG, mf.as_bytes()].concat());
        std::fs::write(b7b.join(SIGFILE), sig.to_bytes().iter().map(|x| format!("{x:02x}")).collect::<String>()).unwrap();
        let r = dp.apply(&b7b);
        o.c(g, "D7b", "a validly signed, present hidden file (.env): refused as an invalid name", r.as_ref().err().is_some_and(|e| e.contains("invalid file name")), &r);
    }
    let b8 = bundle(&d.join("b8"), &[("rds.yaml", "v8")], &sk, 8);
    let r8 = dp.apply(&b8);
    let r_old = dp.apply(&b1);
    let b8x = bundle(&d.join("b8x"), &[("rds.yaml", "v8-other")], &sk, 8);
    let r_same = dp.apply(&b8x);
    let r_again = dp.apply(&b8);
    o.c(g, "D8", "anti-rollback: replaying the older signed v1 after v8 refused; a different bundle also claiming v8 refused; re-applying the same v8 allowed",
        r8.is_ok() && r_old.is_err() && r_same.is_err() && r_again.is_ok() && live(&root, "rds.yaml") == "v8", (&r_old, &r_same, &r_again));
    let mut dv = dep(&root, &sk, Mode::Symlink);
    dv.validate = Some("grep -q valid \"$AINEB_RELEASE_DIR/rds.yaml\"".into());
    let b9 = bundle(&d.join("b9"), &[("rds.yaml", "broken")], &sk, 9);
    let r = dv.apply(&b9);
    o.c(g, "D9", "validation command fails: release not activated", r.is_err() && live(&root, "rds.yaml") == "v8", &r);
    let mut dh = dep(&root, &sk, Mode::Symlink);
    dh.health = Some("grep -q healthy \"$AINEB_RELEASE_DIR/rds.yaml\"".into());
    let b10 = bundle(&d.join("b10"), &[("rds.yaml", "v10 broken")], &sk, 10);
    let r = dh.apply(&b10);
    o.c(g, "D10", "health check fails after activation: previous release restored automatically", r.is_err() && live(&root, "rds.yaml") == "v8" && r.as_ref().err().is_some_and(|e| e.contains("rolled back")), &r);
    let b11 = bundle(&d.join("b11"), &[("rds.yaml", "v11")], &sk, 11);
    let b12 = bundle(&d.join("b12"), &[("rds.yaml", "v12")], &sk, 12);
    dp.apply(&b11).unwrap();
    dp.apply(&b12).unwrap();
    let r1 = dp.rollback();
    let after1 = live(&root, "rds.yaml");
    let r2 = dp.rollback();
    let after2 = live(&root, "rds.yaml");
    o.c(g, "D11", "rollback goes to the previous release, a second rollback further back (not forward again)", r1.is_ok() && after1 == "v11" && r2.is_ok() && after2 == "v8", (after1, after2));
    let st = read_state(&root);
    let prev = st.history.last().cloned().unwrap();
    std::fs::write(root.join("releases").join(&prev).join("rds.yaml"), "tampered on disk").unwrap();
    let r = dp.rollback();
    o.c(g, "D12", "a previous release altered on disk: rollback refused", r.is_err() && live(&root, "rds.yaml") == "v8", &r);
    // another process holds the lock
    let holder = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(root.join(".deploy.lock")).unwrap();
    holder.lock().unwrap();
    let b13 = bundle(&d.join("b13"), &[("rds.yaml", "v13")], &sk, 13);
    let r = dp.apply(&b13);
    holder.unlock().unwrap();
    o.c(g, "D13", "a second deploy while one is running: refused by the lock", r.is_err() && r.as_ref().err().is_some_and(|e| e.contains("another deploy")), &r);
    // a crash between copying and activating (separate process, killed at that point)
    let bin = env!("CARGO_BIN_EXE_aineb-deploy");
    let pubhex: String = sk.verifying_key().to_bytes().iter().map(|x| format!("{x:02x}")).collect();
    let st = Command::new(bin).args(["apply", "--pubkey", &pubhex, "--root", &root.to_string_lossy(), "--bundle", &b13.to_string_lossy()]).env("AINEB_DEPLOY_CRASH_AT", "after_copy").status().unwrap();
    let partial = std::fs::read_dir(root.join("releases")).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with(".partial-"));
    let live_after_crash = live(&root, "rds.yaml");
    // a deploy that is then REFUSED (bundle signed with the wrong key) must still clear the leftover: after a
    // successful deploy pruning would hide a missing cleanup, a refused one would not
    let bad = bundle(&d.join("b13bad"), &[("rds.yaml", "x")], &other, 13);
    let r_bad = Command::new(bin).args(["apply", "--pubkey", &pubhex, "--root", &root.to_string_lossy(), "--bundle", &bad.to_string_lossy()]).status().unwrap();
    let partial_after_refused = std::fs::read_dir(root.join("releases")).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with(".partial-"));
    // the next deploy is a DIFFERENT bundle, so it cannot clear the leftover just by reusing its directory name
    let b13b = bundle(&d.join("b13b"), &[("rds.yaml", "v13"), ("extra.yaml", "x")], &sk, 13);
    let st2 = Command::new(bin).args(["apply", "--pubkey", &pubhex, "--root", &root.to_string_lossy(), "--bundle", &b13b.to_string_lossy()]).status().unwrap();
    let partial2 = std::fs::read_dir(root.join("releases")).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with(".partial-"));
    o.c(g, "D14", "crash after copying, before activation: live release untouched; the crashed process's lock dies with it, the next deploy clears the leftover even when that deploy is refused, and a later one succeeds",
        st.code() == Some(3) && partial && live_after_crash == "v8" && !r_bad.success() && !partial_after_refused && st2.success() && !partial2 && live(&root, "rds.yaml") == "v13", (st.code(), partial, live_after_crash, r_bad.code(), partial_after_refused, st2.code(), partial2));
    for v in 14..22 {
        dp.apply(&bundle(&d.join(format!("b{v}")), &[("rds.yaml", &format!("v{v}"))], &sk, v)).unwrap();
    }
    let n = std::fs::read_dir(root.join("releases")).unwrap().count();
    o.c(g, "D15", "old releases pruned: current + 5 kept for rollback", n == 6 && read_state(&root).history.len() == 5, n);
    // file mode replaces each live file by rename (new inode), never by writing into it
    let froot = d.join("froot");
    let fd = dep(&froot, &sk, Mode::File);
    fd.apply(&bundle(&d.join("f1"), &[("rds.yaml", "f1")], &sk, 1)).unwrap();
    let ino1 = std::fs::metadata(froot.join("rds.yaml")).unwrap().ino();
    fd.apply(&bundle(&d.join("f2"), &[("rds.yaml", "f2")], &sk, 2)).unwrap();
    let ino2 = std::fs::metadata(froot.join("rds.yaml")).unwrap().ino();
    o.c(g, "D16", "file mode: the live file is replaced by rename (new inode), never written in place", ino1 != ino2 && std::fs::read_to_string(froot.join("rds.yaml")).unwrap() == "f2", (ino1, ino2));
    let scan = aineb_token::scan::scan(&[froot.clone()], &Default::default());
    let _ = scan; // the scanner treats `aineb-deploy` invocations as atomic writers (checked in tests/scan.rs)
}

// ---------------------------------------------------------------- live Envoy
fn envoy_bin() -> Option<PathBuf> {
    let p = std::env::var("ENVOY_BIN").map(PathBuf::from).unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/envoy/envoy"));
    p.exists().then_some(p)
}
struct Envoy(Child);
impl Drop for Envoy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}
fn get(port: u16, path: &str) -> u16 {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else { return 0 };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let _ = s.write_all(format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n").as_bytes());
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
}
fn upstream() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for st in l.incoming().flatten() {
            thread::spawn(move || {
                let mut w = st.try_clone().unwrap();
                let mut rd = BufReader::new(st);
                loop {
                    let mut line = String::new();
                    if rd.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    loop {
                        let mut x = String::new();
                        if rd.read_line(&mut x).unwrap_or(0) == 0 || x == "\r\n" {
                            break;
                        }
                    }
                    if w.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}
fn start_envoy(bin: &Path, cfg: &Path, admin: u16, log: &Path) -> Option<Envoy> {
    let e = Envoy(Command::new(bin).args(["-c", &cfg.to_string_lossy(), "--disable-hot-restart", "--concurrency", "1", "--log-level", "warn", "--log-path", &log.to_string_lossy()]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().ok()?);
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
fn rds(routes: &str) -> String {
    format!("resources:\n- \"@type\": type.googleapis.com/envoy.config.route.v3.RouteConfiguration\n  name: r\n  virtual_hosts:\n  - name: v\n    domains: [\"*\"]\n    routes:\n{routes}")
}
const OPEN: &str = "    - match: {prefix: \"/\"}\n      route: {cluster: up}\n";
const REVOKED: &str = "    - match: {prefix: \"/agent-x\"}\n      direct_response: {status: 403, body: {inline_string: revoked}}\n    - match: {prefix: \"/\"}\n      route: {cluster: up}\n";
const BROKEN_ROUTE: &str = "    - match: {prefix: \"/\"}\n      route: {cluster: does-not-exist}\n";
fn bootstrap(admin: u16, listen: u16, up: u16, path: &str, watched: Option<&str>) -> String {
    let pcs = match watched {
        Some(w) => format!("{{path: \"{path}\", watched_directory: {{path: \"{w}\"}}}}"),
        None => format!("{{path: \"{path}\"}}"),
    };
    format!(
        "node: {{id: t, cluster: t}}\nadmin: {{address: {{socket_address: {{address: 127.0.0.1, port_value: {admin}}}}}}}\nstatic_resources:\n  listeners:\n  - name: l\n    address: {{socket_address: {{address: 127.0.0.1, port_value: {listen}}}}}\n    filter_chains:\n    - filters:\n      - name: envoy.filters.network.http_connection_manager\n        typed_config:\n          \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n          stat_prefix: in\n          rds:\n            route_config_name: r\n            config_source:\n              path_config_source: {pcs}\n              resource_api_version: V3\n          http_filters:\n          - name: envoy.filters.http.router\n            typed_config: {{\"@type\": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router}}\n  clusters:\n  - name: up\n    connect_timeout: 1s\n    type: STATIC\n    load_assignment:\n      cluster_name: up\n      endpoints:\n      - lb_endpoints:\n        - endpoint: {{address: {{socket_address: {{address: 127.0.0.1, port_value: {up}}}}}}}\n"
    )
}
fn wait_status(port: u16, path: &str, want: u16, secs: u64) -> Option<u128> {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(secs) {
        if get(port, path) == want {
            return Some(t.elapsed().as_millis());
        }
        thread::sleep(Duration::from_millis(20));
    }
    None
}

fn envoy_live(o: &mut Out, bin: &Path) {
    let g = "envoy-live";
    let d = tmpdir("live");
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let up = upstream();
    // symlink mode: Envoy reads ROOT/current/rds.yaml and watches ROOT for the `current` swap
    let root = d.join("root");
    let dp = dep(&root, &sk, Mode::Symlink);
    dp.apply(&bundle(&d.join("v1"), &[("rds.yaml", &rds(OPEN))], &sk, 1)).unwrap();
    let (admin, listen) = (free_port(), free_port());
    let cfg = d.join("envoy.yaml");
    std::fs::write(&cfg, bootstrap(admin, listen, up, &root.join("current/rds.yaml").to_string_lossy(), Some(&root.to_string_lossy()))).unwrap();
    let Some(_e) = start_envoy(bin, &cfg, admin, &d.join("envoy.log")) else {
        o.c(g, "DL1", "Envoy did not start", false, std::fs::read_to_string(d.join("envoy.log")).unwrap_or_default());
        return;
    };
    let before = get(listen, "/agent-x/data");
    let r = dp.apply(&bundle(&d.join("v2"), &[("rds.yaml", &rds(REVOKED))], &sk, 2));
    let ms = wait_status(listen, "/agent-x/data", 403, 5);
    o.c(g, "DL1", "revocation shipped as a signed bundle (symlink swap, Envoy watched_directory): Envoy denies the agent", before == 200 && r.is_ok() && ms.is_some() && get(listen, "/other") == 200, (before, &r, ms));
    let mut dh = dep(&root, &sk, Mode::Symlink);
    dh.health = Some(format!("sleep 1.5; curl -sf -o /dev/null http://127.0.0.1:{listen}/healthz"));
    let r = dh.apply(&bundle(&d.join("v3"), &[("rds.yaml", &rds(BROKEN_ROUTE))], &sk, 3));
    let back = wait_status(listen, "/agent-x/data", 403, 5);
    o.c(g, "DL2", "a bad release (routes to a missing cluster) fails the live health check and is rolled back: Envoy serves the previous routes again",
        r.as_ref().err().is_some_and(|e| e.contains("rolled back")) && back.is_some() && get(listen, "/other") == 200, (&r, back));
    let mut dv = dep(&root, &sk, Mode::Symlink);
    dv.validate = Some(format!("{} --mode validate -c \"$AINEB_RELEASE_DIR/bootstrap.yaml\" >/dev/null 2>&1", bin.display()));
    let live_rds = root.join("current/rds.yaml").to_string_lossy().to_string();
    let bad_boot = bootstrap(admin, listen, up, &live_rds, None).replace("stat_prefix: in", "stat_prefix: in\n          no_such_field: 1");
    let r = dv.apply(&bundle(&d.join("v4"), &[("rds.yaml", &rds(OPEN)), ("bootstrap.yaml", &bad_boot)], &sk, 4));
    o.c(g, "DL3", "`envoy --mode validate` as the validation step rejects a broken bootstrap before anything goes live", r.as_ref().err().is_some_and(|e| e.contains("validation failed")) && get(listen, "/agent-x/data") == 403, &r);
    let good_boot = bootstrap(admin, listen, up, &live_rds, None);
    let r = dv.apply(&bundle(&d.join("v5"), &[("rds.yaml", &rds(OPEN)), ("bootstrap.yaml", &good_boot)], &sk, 5));
    let ms = wait_status(listen, "/agent-x/data", 200, 5);
    o.c(g, "DL4", "a valid bundle passes `envoy --mode validate` and goes live (agent allowed again)", r.is_ok() && ms.is_some(), (&r, ms));
    drop(_e);
    // file mode: plain path_config_source, each file renamed over the live path
    let froot = d.join("froot");
    let fd = dep(&froot, &sk, Mode::File);
    fd.apply(&bundle(&d.join("f1"), &[("rds.yaml", &rds(OPEN))], &sk, 1)).unwrap();
    let (admin, listen) = (free_port(), free_port());
    let cfg = d.join("envoy-file.yaml");
    std::fs::write(&cfg, bootstrap(admin, listen, up, &froot.join("rds.yaml").to_string_lossy(), None)).unwrap();
    let Some(_e2) = start_envoy(bin, &cfg, admin, &d.join("envoy2.log")) else {
        o.c(g, "DL5", "Envoy did not start", false, std::fs::read_to_string(d.join("envoy2.log")).unwrap_or_default());
        return;
    };
    let before = get(listen, "/agent-x/data");
    let r = fd.apply(&bundle(&d.join("f2"), &[("rds.yaml", &rds(REVOKED))], &sk, 2));
    let ms = wait_status(listen, "/agent-x/data", 403, 5);
    o.c(g, "DL5", "file mode on a plain RDS path: the renamed file takes effect in Envoy", before == 200 && r.is_ok() && ms.is_some(), (before, &r, ms));
}
