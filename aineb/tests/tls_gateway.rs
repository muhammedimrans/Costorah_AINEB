//! TLS 1.3 termination in the gateway, optional mutual TLS, kill-on-revoke over TLS, handshake abuse.
//! Certificates are generated with the openssl CLI. Writes results/phase11_tls_results.json.

use aineb_token::canary::hex;
use aineb_token::client::{fresh_nonce, sign_request};
use aineb_token::revocation::{Ra, K_AGENT};
use aineb_token::server::*;
use aineb_token::{issue, Claims};
use ed25519_dalek::SigningKey;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}
fn wait_until(ms: u64, f: impl Fn() -> bool) -> bool {
    let end = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < end {
        if f() {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    f()
}
struct Chk {
    id: String,
    label: String,
    ok: bool,
    observed: String,
}
fn c(id: &str, label: &str, ok: bool, observed: impl ToString) -> Chk {
    Chk { id: id.into(), label: label.into(), ok, observed: observed.to_string() }
}

// ---------------------------------------------------------------- certificates
struct Pki {
    dir: PathBuf,
}
impl Pki {
    fn sh(&self, args: &[&str]) {
        let o = Command::new("openssl").current_dir(&self.dir).args(args).output().expect("openssl");
        assert!(o.status.success(), "openssl {:?}: {}", args, String::from_utf8_lossy(&o.stderr));
    }
    fn new(tag: &str) -> Pki {
        let dir = std::env::temp_dir().join(format!("aineb-pki-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = Pki { dir };
        for ca in ["ca", "evilca"] {
            p.sh(&["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", &format!("{ca}.key"), "-out", &format!("{ca}.crt"), "-subj", &format!("/CN=test-{ca}"), "-days", "2"]);
        }
        std::fs::write(p.dir.join("server.ext"), "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n").unwrap();
        std::fs::write(p.dir.join("client.ext"), "basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n").unwrap();
        for (name, ca, ext) in [("server", "ca", "server.ext"), ("client", "ca", "client.ext"), ("evilclient", "evilca", "client.ext")] {
            p.sh(&["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", &format!("{name}.key"), "-out", &format!("{name}.csr"), "-subj", &format!("/CN={name}")]);
            p.sh(&["x509", "-req", "-in", &format!("{name}.csr"), "-CA", &format!("{ca}.crt"), "-CAkey", &format!("{ca}.key"), "-CAcreateserial", "-out", &format!("{name}.crt"), "-days", "2", "-extfile", ext]);
        }
        p
    }
    fn f(&self, n: &str) -> String {
        self.dir.join(n).to_string_lossy().to_string()
    }
    fn certs(&self, n: &str) -> Vec<CertificateDer<'static>> {
        rustls_pemfile::certs(&mut BufReader::new(File::open(self.f(n)).unwrap())).collect::<Result<_, _>>().unwrap()
    }
    fn key(&self, n: &str) -> PrivateKeyDer<'static> {
        rustls_pemfile::private_key(&mut BufReader::new(File::open(self.f(n)).unwrap())).unwrap().unwrap()
    }
    fn client_cfg(&self, tls12_only: bool, client: Option<&str>) -> Arc<rustls::ClientConfig> {
        self.client_cfg_kx(tls12_only, client, "hybrid")
    }
    /// kx = "hybrid": offers X25519MLKEM768 first; "classical": never offers the hybrid group
    fn client_cfg_kx(&self, tls12_only: bool, client: Option<&str>, kx: &str) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        for c in self.certs("ca.crt") {
            roots.add(c).unwrap();
        }
        let mut p = rustls::crypto::aws_lc_rs::default_provider();
        if kx == "classical" {
            p.kx_groups.retain(|g| g.name() != rustls::NamedGroup::X25519MLKEM768);
        }
        let provider = Arc::new(p);
        let versions: Vec<&'static rustls::SupportedProtocolVersion> = if tls12_only { vec![&rustls::version::TLS12] } else { vec![&rustls::version::TLS13] };
        let b = rustls::ClientConfig::builder_with_provider(provider).with_protocol_versions(&versions).unwrap().with_root_certificates(roots);
        Arc::new(match client {
            Some(n) => b.with_client_auth_cert(self.certs(&format!("{n}.crt")), self.key(&format!("{n}.key"))).unwrap(),
            None => b.with_no_client_auth(),
        })
    }
}

// ---------------------------------------------------------------- upstream + env
struct Upstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
}
fn start_upstream() -> Upstream {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h2 = hits.clone();
    thread::spawn(move || {
        for st in l.incoming().flatten() {
            let h3 = h2.clone();
            thread::spawn(move || {
                let mut st = st;
                let _ = st.set_read_timeout(Some(Duration::from_secs(3)));
                let mut rd = BufReader::new(st.try_clone().unwrap());
                let mut line = String::new();
                if rd.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                loop {
                    let mut h = String::new();
                    if rd.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                }
                h3.fetch_add(1, SeqCst);
                let body = br#"{"ok":true}"#;
                let _ = st.write_all(format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes());
                let _ = st.write_all(body);
            });
        }
    });
    Upstream { addr, hits }
}
const GW: &str = "gw-tls";
struct Agent {
    sk: SigningKey,
    token: String,
}
fn agent(svc: &SigningKey, name: &str) -> Agent {
    let sk = SigningKey::from_bytes(&<[u8; 32]>::from(Sha256::digest(name.as_bytes())));
    let t = now();
    let token = issue(svc, &Claims { kid: 1, iss: "idp".into(), aud: "gw".into(), tenant: "acme".into(), agent: name.into(), human: "h@acme".into(), policy_class: 1, net_class: 1, risk: 0, cnf: sk.verifying_key().to_bytes(), iat: t - 5, exp: t + 250, jti: fresh_nonce() });
    Agent { sk, token }
}
fn signed(a: &Agent, target: &str, close: bool) -> Vec<u8> {
    let h = sign_request(&a.token, &a.sk, "GET", target, GW, b"", now());
    let mut s = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n{}", if close { "Connection: close\r\n" } else { "" });
    for (k, v) in h {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("\r\n");
    s.into_bytes()
}
static CTR: AtomicUsize = AtomicUsize::new(0);
struct Env {
    up: Upstream,
    ra: Arc<Ra>,
    svc: SigningKey,
    pki: Pki,
}
impl Env {
    fn new() -> Env {
        Env { up: start_upstream(), ra: Ra::start(SigningKey::from_bytes(&[9u8; 32]), Duration::from_millis(50)), svc: SigningKey::from_bytes(&[1u8; 32]), pki: Pki::new("t") }
    }
    fn server(&self, tls: Option<TlsCfg>, tweak: impl FnOnce(&mut Config)) -> Result<Server, String> {
        let dir = std::env::temp_dir().join(format!("aineb-tls-{}-{}", std::process::id(), CTR.fetch_add(1, SeqCst)));
        let mut cfg = Config {
            gw_id: GW.into(), iss: "idp".into(), aud: "gw".into(), tenant: "acme".into(), listen: "127.0.0.1:0".into(), admin_listen: "127.0.0.1:0".into(), upstream: self.up.addr.to_string(),
            service_keys: vec![ServiceKey { kid: 1, pubkey: hex(self.svc.verifying_key().as_bytes()) }],
            revocation: Some(RevCfg { ra_addr: self.ra.addr.to_string(), ra_pubkey: hex(self.ra.vk().as_bytes()), stale_ms: 3000, ..Default::default() }),
            routes: vec![Route { prefix: "/echo".into(), methods: vec![], effect: "read".into(), response_untrusted: false, response_sensitive: false, plant_canary: false, waf: None }],
            limits: Lim { per_agent_rps: 0, header_timeout_ms: 700, ..Lim::default() },
            audit_dir: dir.to_string_lossy().to_string(), checkpoint_every: 50, tls, ..Default::default()
        };
        tweak(&mut cfg);
        let sec = Secrets { audit_sk: [51; 32], mac_key: [52; 32], canary_key: [53; 32], honey_key: [54; 32], admin_token: "adm".into() };
        let s = Server::start(cfg, sec)?;
        assert!(wait_until(5000, || !s.is_fenced()));
        Ok(s)
    }
    fn tls_cfg(&self, mtls: bool) -> TlsCfg {
        TlsCfg { cert_file: self.pki.f("server.crt"), key_file: self.pki.f("server.key"), client_ca_file: if mtls { Some(self.pki.f("ca.crt")) } else { None }, ..Default::default() }
    }
}

// ---------------------------------------------------------------- TLS client
type TlsStream = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;
fn tls_connect(addr: SocketAddr, cfg: Arc<rustls::ClientConfig>) -> BufReader<TlsStream> {
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    tcp.set_nodelay(true).unwrap();
    let conn = rustls::ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    BufReader::new(rustls::StreamOwned::new(conn, tcp))
}
fn read_resp<R: BufRead>(r: &mut R) -> Option<(u16, Vec<u8>)> {
    let mut line = String::new();
    if r.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let status: u16 = line.split(' ').nth(1)?.parse().ok()?;
    let mut cl = 0usize;
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).ok()? == 0 || h == "\r\n" {
            break;
        }
        if let Some((k, v)) = h.trim_end().split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                cl = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut b = vec![0u8; cl];
    r.read_exact(&mut b).ok()?;
    Some((status, b))
}
fn tls_call(br: &mut BufReader<TlsStream>, req: &[u8]) -> Option<u16> {
    br.get_mut().write_all(req).ok()?;
    br.get_mut().flush().ok()?;
    read_resp(br).map(|r| r.0)
}
fn metrics(s: &Server) -> serde_json::Value {
    let mut st = TcpStream::connect(s.admin_addr).unwrap();
    st.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    st.write_all(b"GET /metrics HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer adm\r\nConnection: close\r\n\r\n").unwrap();
    read_resp(&mut BufReader::new(st)).map(|(_, b)| serde_json::from_slice(&b).unwrap_or_default()).unwrap_or_default()
}
fn plain_call(addr: SocketAddr, req: &[u8]) -> Option<u16> {
    let mut s = TcpStream::connect(addr).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(4))).ok()?;
    s.write_all(req).ok()?;
    read_resp(&mut BufReader::new(s)).map(|r| r.0)
}

#[test]
fn tls_gateway() {
    let have = Command::new("openssl").arg("version").output().is_ok();
    let mut v: Vec<Chk> = vec![];
    if !have {
        v.push(c("SKIP", "openssl CLI not installed: TLS tests SKIPPED (not passed)", true, "skipped"));
    } else {
        run(&mut v);
    }
    let failed: Vec<&Chk> = v.iter().filter(|x| !x.ok).collect();
    for x in &v {
        println!("[{}] {:<5} {}  {}", if x.ok { "ok" } else { "FAIL" }, x.id, x.label, if x.observed.len() < 160 { x.observed.clone() } else { String::new() });
    }
    println!("\nchecks={} failed={}", v.len(), failed.len());
    let doc = json!({
        "suite": "Gateway TLS 1.3 termination, mutual TLS, revocation over TLS",
        "environment": {"tls": "rustls 0.23 with the aws-lc-rs backend, TLS 1.3 only; test CA made with openssl", "post_quantum": "hybrid X25519MLKEM768 key exchange (protects recorded traffic against a future quantum computer). Certificates and signatures are still classical (ECDSA). The hybrid group was tested rustls<->rustls only; the lab OpenSSL 3.0 has no ML-KEM."},
        "summary": {"total": v.len(), "failed": failed.len(), "skipped": !have},
        "checks": v.iter().map(|x| json!({"id": x.id, "label": x.label, "ok": x.ok, "observed": x.observed})).collect::<Vec<_>>()
    });
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("results");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("phase11_tls_results.json"), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    assert!(failed.is_empty(), "failed: {:?}", failed.iter().map(|x| &x.id).collect::<Vec<_>>());
}

fn run(v: &mut Vec<Chk>) {
    let e = Env::new();
    let srv = e.server(Some(e.tls_cfg(false)), |_| {}).unwrap();
    let ag = agent(&e.svc, "agent-1");
    let good = e.pki.client_cfg(false, None);

    let mut br = tls_connect(srv.addr, good.clone());
    let st = tls_call(&mut br, &signed(&ag, "/echo/1", false));
    let ver = br.get_ref().conn.protocol_version();
    v.push(c("TL1", "signed request over TLS 1.3 is served (200) and the upstream is reached", st == Some(200) && e.up.hits.load(SeqCst) == 1, format!("{st:?} {ver:?}")));
    v.push(c("TL1b", "the negotiated protocol is TLS 1.3", ver == Some(rustls::ProtocolVersion::TLSv1_3), format!("{ver:?}")));
    let st2 = tls_call(&mut br, &signed(&ag, "/echo/2", false));
    v.push(c("TL2", "keep-alive works over TLS (second request on the same connection)", st2 == Some(200), format!("{st2:?}")));

    thread::sleep(Duration::from_millis(1200)); // longer than the 0.7 s first-request timeout, far below the 15 s idle limit
    let st3 = tls_call(&mut br, &signed(&ag, "/echo/2b", false));
    v.push(c("TL2b", "a keep-alive connection that pauses 1.2 s between requests is NOT cut off (idle limit is separate)", st3 == Some(200), format!("{st3:?}")));
    let plain = plain_call(srv.addr, &signed(&ag, "/echo/3", true));
    v.push(c("TL3", "plain HTTP sent to the TLS port gets no HTTP answer; upstream untouched", plain.is_none() && e.up.hits.load(SeqCst) == 3, format!("{plain:?}")));
    let mut g = TcpStream::connect(srv.addr).unwrap();
    g.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let _ = g.write_all(&[0x16, 0x03, 0x01, 0x00, 0x05, 0xde, 0xad, 0xbe, 0xef, 0x00]);
    let mut b1 = [0u8; 64];
    let n = g.read(&mut b1).unwrap_or(0);
    v.push(c("TL4", "garbage that looks like a TLS record is rejected (alert or close, never HTTP)", !String::from_utf8_lossy(&b1[..n]).contains("HTTP/1.1"), format!("{n} bytes back")));

    // TLS 1.2-only client must be refused
    let mut old = tls_connect(srv.addr, e.pki.client_cfg(true, None));
    let r12 = tls_call(&mut old, &signed(&ag, "/echo/4", true));
    v.push(c("TL5", "a TLS 1.2-only client is refused", r12.is_none() && e.up.hits.load(SeqCst) == 3, format!("{r12:?}")));

    // slowloris against the handshake
    let t0 = Instant::now();
    let mut s = TcpStream::connect(srv.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let _ = s.write_all(&[0x16, 0x03, 0x01]);
    let mut b2 = [0u8; 8];
    let r = s.read(&mut b2);
    v.push(c("TL6", "a client that starts a handshake and goes silent is cut off by the header timeout (0.7 s limit; about 2x that over TLS)", matches!(r, Ok(0) | Err(_)) && t0.elapsed() < Duration::from_millis(2500) && !matches!(r, Err(ref er) if er.kind() == std::io::ErrorKind::WouldBlock || er.kind() == std::io::ErrorKind::TimedOut), format!("{:?} after {:?}", r.map_err(|e| e.kind()), t0.elapsed())));

    // handshake completes, then the client sends nothing: the request timeout must still cut it off
    {
        let tcp = TcpStream::connect(srv.addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        let conn = rustls::ClientConnection::new(good.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
        let mut st = rustls::StreamOwned::new(conn, tcp);
        while st.conn.is_handshaking() {
            st.conn.complete_io(&mut st.sock).unwrap();
        }
        let t0 = Instant::now();
        let mut b = [0u8; 8];
        let r = st.read(&mut b);
        v.push(c("TL6b", "handshake completed, then silence: cut off by the request timeout", matches!(r, Ok(0) | Err(_)) && !matches!(r, Err(ref er) if er.kind() == std::io::ErrorKind::WouldBlock || er.kind() == std::io::ErrorKind::TimedOut) && t0.elapsed() < Duration::from_millis(2500), format!("{:?} after {:?}", r.map_err(|e| e.kind()), t0.elapsed())));
    }

    // revocation kills an established TLS connection
    let victim = agent(&e.svc, "victim");
    let mut vb = tls_connect(srv.addr, good.clone());
    let s0 = tls_call(&mut vb, &signed(&victim, "/echo/v1", false));
    let t0 = Instant::now();
    e.ra.revoke(K_AGENT, b"victim");
    let _ = vb.get_ref().sock.set_read_timeout(Some(Duration::from_millis(1500)));
    let mut tmp = [0u8; 1];
    let gone = matches!(vb.read(&mut tmp), Ok(0) | Err(_)) && t0.elapsed() < Duration::from_millis(1400);
    v.push(c("TL7", "revoking an agent cuts its established TLS connection", s0 == Some(200) && gone, format!("{:?} after {:?}", s0, t0.elapsed())));
    let mut again = tls_connect(srv.addr, good.clone());
    v.push(c("TL7b", "the revoked agent is refused on a new TLS connection (401)", tls_call(&mut again, &signed(&victim, "/echo/v2", true)) == Some(401), ""));

    // latency: TLS vs plain, new connection per request (informational)
    let plain_srv = e.server(None, |_| {}).unwrap();
    let lat = |f: &dyn Fn(usize) -> Option<u16>| {
        let mut l: Vec<f64> = (0..60).map(|i| {
            let t = Instant::now();
            let _ = f(i);
            t.elapsed().as_secs_f64() * 1000.0
        }).collect();
        l.sort_by(|a, b| a.partial_cmp(b).unwrap());
        (l[30], l[57])
    };
    let (tp50, tp99) = lat(&|i| {
        let mut b = tls_connect(srv.addr, good.clone());
        tls_call(&mut b, &signed(&ag, &format!("/echo/lt{i}"), true))
    });
    let (pp50, pp99) = lat(&|i| plain_call(plain_srv.addr, &signed(&ag, &format!("/echo/lp{i}"), true)));
    v.push(c("PERF", "new connection + one request: TLS vs plain (informational)", true, format!("TLS p50 {tp50:.2} ms p99 {tp99:.2} ms; plain p50 {pp50:.2} ms p99 {pp99:.2} ms")));
    plain_srv.stop();
    srv.stop();

    // mutual TLS
    let msrv = e.server(Some(e.tls_cfg(true)), |_| {}).unwrap();
    let a2 = agent(&e.svc, "agent-m");
    let hits = e.up.hits.load(SeqCst);
    let mut nocert = tls_connect(msrv.addr, e.pki.client_cfg(false, None));
    let r_no = tls_call(&mut nocert, &signed(&a2, "/echo/m1", true));
    v.push(c("TL8", "mutual TLS: a client with NO certificate cannot talk to the gateway", r_no.is_none() && e.up.hits.load(SeqCst) == hits, format!("{r_no:?}")));
    let mut evil = tls_connect(msrv.addr, e.pki.client_cfg(false, Some("evilclient")));
    let r_ev = tls_call(&mut evil, &signed(&a2, "/echo/m2", true));
    v.push(c("TL9", "mutual TLS: a certificate from a DIFFERENT CA is refused", r_ev.is_none() && e.up.hits.load(SeqCst) == hits, format!("{r_ev:?}")));
    let mut okc = tls_connect(msrv.addr, e.pki.client_cfg(false, Some("client")));
    let r_ok = tls_call(&mut okc, &signed(&a2, "/echo/m3", true));
    v.push(c("TL10", "mutual TLS: a certificate from the right CA works (200)", r_ok == Some(200), format!("{r_ok:?}")));
    msrv.stop();

    // configuration safety
    let missing = e.server(Some(TlsCfg { cert_file: "/nonexistent.crt".into(), key_file: e.pki.f("server.key"), ..Default::default() }), |_| {});
    v.push(c("TL11", "missing certificate file: the gateway refuses to start", missing.is_err(), missing.err().unwrap_or_default()));
    let swapped = e.server(Some(TlsCfg { cert_file: e.pki.f("server.crt"), key_file: e.pki.f("client.key"), ..Default::default() }), |_| {});
    v.push(c("TL12", "certificate and key that do not match: the gateway refuses to start", swapped.is_err(), swapped.err().unwrap_or_default()));
    let remote = e.server(None, |c| c.admin_listen = "0.0.0.0:0".into());
    v.push(c("TL13", "admin port on a non-loopback address is refused unless explicitly allowed", remote.is_err(), remote.err().unwrap_or_default()));
    let allowed = e.server(None, |c| {
        c.admin_listen = "0.0.0.0:0".into();
        c.allow_remote_admin = true;
    });
    v.push(c("TL13b", "...and is accepted with allow_remote_admin=true", allowed.is_ok(), ""));
    if let Ok(s) = allowed {
        s.stop();
    }

    // ---------------------------------------------------------------- post-quantum hybrid key exchange
    let pq = |kx: &str| e.server(Some(TlsCfg { cert_file: e.pki.f("server.crt"), key_file: e.pki.f("server.key"), kx: kx.into(), ..Default::default() }), |_| {});
    let kxname = |b: &BufReader<TlsStream>| b.get_ref().conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or_default();
    let ag = agent(&e.svc, "agent-pq");
    let hyb = e.pki.client_cfg_kx(false, None, "hybrid");
    let cls = e.pki.client_cfg_kx(false, None, "classical");

    let s1 = pq("hybrid_preferred").unwrap();
    let mut b = tls_connect(s1.addr, hyb.clone());
    let st = tls_call(&mut b, &signed(&ag, "/echo/pq1", true));
    let (n1, m1) = (kxname(&b), metrics(&s1));
    v.push(c("PQ1", "default policy + hybrid-capable client: key exchange is X25519MLKEM768; request served; the SERVER's own counter agrees", st == Some(200) && n1 == "X25519MLKEM768" && m1["tls_hybrid_handshakes"].as_u64() == Some(1), format!("client saw {n1}; server counters {}/{}", m1["tls_hybrid_handshakes"], m1["tls_classical_handshakes"])));
    let mut b = tls_connect(s1.addr, cls.clone());
    let st = tls_call(&mut b, &signed(&ag, "/echo/pq2", true));
    let (n2, m2) = (kxname(&b), metrics(&s1));
    v.push(c("PQ2", "default policy + classical-only client: falls back to a classical group and still works", st == Some(200) && n2 != "X25519MLKEM768" && !n2.is_empty() && m2["tls_classical_handshakes"].as_u64() == Some(1), format!("client saw {n2}")));
    let ex = Command::new("openssl").current_dir(&e.pki.dir).args(["s_client", "-connect", &s1.addr.to_string(), "-tls1_3", "-CAfile", "ca.crt", "-servername", "localhost", "-ign_eof"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn();
    let out = ex.ok().and_then(|mut ch| {
        ch.stdin.take().unwrap().write_all(&signed(&ag, "/echo/openssl", true)).ok()?;
        let t0 = Instant::now();
        let o = ch.wait_with_output().ok()?;
        (t0.elapsed() < Duration::from_secs(8)).then(|| String::from_utf8_lossy(&o.stdout).to_string())
    }).unwrap_or_default();
    v.push(c("PQ3", "interop with an independent TLS stack: OpenSSL's s_client completes TLS 1.3 and gets the 200", out.contains("TLSv1.3") && out.contains("HTTP/1.1 200 OK"), out.lines().find(|l| l.contains("Temp Key") || l.contains("Negotiated TLS1.3 group")).unwrap_or("").trim()));
    s1.stop();

    let s2 = pq("hybrid_required").unwrap();
    let hits = e.up.hits.load(SeqCst);
    let mut b = tls_connect(s2.addr, cls.clone());
    let r = tls_call(&mut b, &signed(&ag, "/echo/pq4", true));
    thread::sleep(Duration::from_millis(100));
    let m = metrics(&s2);
    v.push(c("PQ4", "hybrid_required: a classical-only client is REFUSED (counted as a handshake failure), upstream untouched", r.is_none() && e.up.hits.load(SeqCst) == hits && m["tls_handshake_failures"].as_u64().unwrap_or(0) >= 1, format!("{r:?}, failures {}", m["tls_handshake_failures"])));
    let mut b = tls_connect(s2.addr, hyb.clone());
    let r = tls_call(&mut b, &signed(&ag, "/echo/pq5", true));
    v.push(c("PQ5", "hybrid_required: a hybrid-capable client works and negotiates X25519MLKEM768", r == Some(200) && kxname(&b) == "X25519MLKEM768", kxname(&b)));
    s2.stop();

    let s3 = pq("classical_only").unwrap();
    let mut b = tls_connect(s3.addr, hyb.clone());
    let r = tls_call(&mut b, &signed(&ag, "/echo/pq6", true));
    let m = metrics(&s3);
    v.push(c("PQ6", "classical_only: even a hybrid-capable client ends up on a classical group (server really does not offer the hybrid)", r == Some(200) && kxname(&b) != "X25519MLKEM768" && m["tls_hybrid_handshakes"].as_u64() == Some(0), kxname(&b)));
    s3.stop();
    let bogus = pq("quantum-magic");
    v.push(c("PQ7", "unknown tls.kx value: the gateway refuses to start", bogus.is_err(), bogus.err().unwrap_or_default()));

    // cost of the hybrid exchange (informational)
    let s4 = pq("hybrid_preferred").unwrap();
    let time = |cfg: &Arc<rustls::ClientConfig>| {
        let mut l: Vec<f64> = (0..40).map(|i| {
            let t = Instant::now();
            let mut b = tls_connect(s4.addr, cfg.clone());
            let _ = tls_call(&mut b, &signed(&ag, &format!("/echo/pc{i}"), true));
            t.elapsed().as_secs_f64() * 1000.0
        }).collect();
        l.sort_by(|a, b| a.partial_cmp(b).unwrap());
        (l[20], l[38])
    };
    let (hp50, hp99) = time(&hyb);
    let (cp50, cp99) = time(&cls);
    v.push(c("PERF-PQ", "new connection + one request, hybrid vs classical key exchange (informational)", true, format!("hybrid p50 {hp50:.2} ms p99 {hp99:.2} ms; classical p50 {cp50:.2} ms p99 {cp99:.2} ms")));
    s4.stop();
}
