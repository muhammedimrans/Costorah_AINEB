//! aineb-tool: operator helper
//!   init-secrets <dir>                                  create the gateway's secret files, print the audit public key
//!   keygen <file>                                       new Ed25519 seed (hex) written to <file>, prints the public key
//!   mint   --sk F --kid N --iss S --aud S --tenant S --agent S --human S --cnf HEXPUB [--ttl N] [--policy-class N] [--net-class N] [--risk N]
//!   request --sk F --token T --gw-id ID --url http://HOST:PORT/path [--method GET] [--body STR] [--approval HDR] [--content-type T]
//!           [--header "K: V|K2: V2"]  (a body defaults to application/json)   -> signed request, prints status + body
//!   frost-split --key F --out DIR [--n 3 --t 2]           split an existing revocation key into FROST shares (same public key)
//!   frost-dkg --out DIR [--n 3 --t 2]                    new threshold key by distributed key generation (offline ceremony)
//!   biscuit-mint --root F --human S --agent S --tenant S --aud S --holder HEXPUB --ttl N --right op:resource [--right ...]
//!   biscuit-delegate --root-pub HEX --token T --holder-sk F --sub HEXPUB --name S [--tools a,b] [--ops x,y] [--path P] [--ttl N]
//!   tetragon-policy --name N --label k=v --write /work[,..] [--read-deny P,..] [--exec-deny P,..] [--kill]   -> TracingPolicy YAML
//!   approve --sk F --approver NAME --session HEX --action-hash HEX --epoch N [--ttl N]   -> value for the x-aineb-approval header
//!   approve-pending --admin http://HOST:PORT --admin-token-file F --id ID --sk F --approver NAME [--ttl N] [--deny REASON]
//!                   fetch a held request from the gateway's approvals inbox, show it, sign it with the approver's key and
//!                   submit it (or deny it). The gateway checks the signature; the admin token alone cannot approve.
//!   load --sk F --tokens FILE --gw-id ID --url http://HOST:PORT/path --conns N --secs S [--rate R] [--method GET] [--body STR]
//!        [--retry-connect N]  (retry a refused TCP connect up to N times: nothing was sent, so it is always safe)
//!                   closed-loop load: N threads, each with its own pass (one line of FILE per thread, so per-agent rate
//!                   limits apply per thread), a fresh signature and a new connection per request. Prints a JSON summary:
//!                   requests/s, latency percentiles (ms), status codes, connection errors.
//!   exchange --idsvc http://HOST:PORT --iss NAME --sk F --subject-token-file F --actor-token-file F
//!                   RFC 8693 token exchange at aineb-idsvc: a person's token (subject) + the agent workload's JWT-SVID
//!                   (actor) + proof of possession of the agent key --sk. Prints the issued pass (or the refusal).
//!   enroll --sk F --challenge HEX  -> "<public key hex> <signature hex>": proves to the setup wizard that this approver
//!                   holds the key (Ed25519 over "aineb-approver-enroll-v1\0" || challenge). The key never leaves.
//!   enroll-project --sk F --project ID --name N --email E  -> "<public key hex> <proof hex>": the same, to enroll your
//!                   approver key in a v2 project (signs projects::enroll_message(project, name, email)).
use aineb_token::canary::hex;
use aineb_token::client::approval_header;
use aineb_token::taint::{sign_approval, ApprovalBody};
use aineb_token::{issue, Claims};
use ed25519_dalek::SigningKey;
use std::collections::HashMap;
use std::io::Read;

/// Minimal HTTP/1.1 client for the admin APIs (http:// only; they listen on loopback or a private network).
fn http_json(method: &str, url: &str, bearer: &str, body: Option<serde_json::Value>) -> (u16, serde_json::Value) {
    use std::io::Write;
    let rest = url.strip_prefix("http://").expect("http:// only");
    let (hostport, target) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let b = body.map(|v| v.to_string()).unwrap_or_default();
    let mut st = std::net::TcpStream::connect(hostport).unwrap_or_else(|e| panic!("connect {hostport}: {e}"));
    let _ = st.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    write!(st, "{method} {target} HTTP/1.1\r\nHost: {hostport}\r\nConnection: close\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}", b.len()).unwrap();
    let mut out = String::new();
    st.read_to_string(&mut out).ok();
    let (head, body) = out.split_once("\r\n\r\n").unwrap_or((&out, ""));
    let code = head.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    (code, serde_json::from_str(body).unwrap_or(serde_json::Value::String(body.to_string())))
}

fn rnd<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    std::fs::File::open("/dev/urandom").expect("urandom").read_exact(&mut b).unwrap();
    b
}
fn unhex<const N: usize>(s: &str) -> [u8; N] {
    let s = s.trim();
    assert_eq!(s.len(), N * 2, "expected {} hex chars", N * 2);
    let mut o = [0u8; N];
    for i in 0..N {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
    }
    o
}
fn write_secret(path: &str, content: &str) {
    use std::os::unix::fs::OpenOptionsExt;
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    f.write_all(content.as_bytes()).unwrap();
}
fn flags(args: &[String]) -> HashMap<String, String> {
    let mut m = HashMap::new();
    let mut i = 0;
    while i + 1 < args.len() {
        m.insert(args[i].trim_start_matches("--").to_string(), args[i + 1].clone());
        i += 2;
    }
    m
}
fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let sub = a.get(1).map(|s| s.as_str()).unwrap_or("");
    match sub {
        "init-secrets" => {
            let dir = &a[2];
            std::fs::create_dir_all(dir).unwrap();
            let sk: [u8; 32] = rnd();
            write_secret(&format!("{dir}/audit_sk.hex"), &hex(&sk));
            for n in ["mac_key", "canary_key", "honey_key"] {
                write_secret(&format!("{dir}/{n}.hex"), &hex(&rnd::<32>()));
            }
            write_secret(&format!("{dir}/admin_token.txt"), &hex(&rnd::<32>()));
            println!("audit public key: {}", hex(SigningKey::from_bytes(&sk).verifying_key().as_bytes()));
        }
        "keygen" => {
            let sk: [u8; 32] = rnd();
            write_secret(&a[2], &hex(&sk));
            println!("{}", hex(SigningKey::from_bytes(&sk).verifying_key().as_bytes()));
        }
        "mint" => {
            let f = flags(&a[2..]);
            let g = |k: &str| f.get(k).unwrap_or_else(|| panic!("missing --{k}")).clone();
            let sk = SigningKey::from_bytes(&unhex::<32>(&std::fs::read_to_string(g("sk")).unwrap()));
            let t = now();
            let ttl: u64 = f.get("ttl").map(|v| v.parse().unwrap()).unwrap_or(120);
            let c = Claims {
                kid: g("kid").parse().unwrap(), iss: g("iss"), aud: g("aud"), tenant: g("tenant"), agent: g("agent"), human: g("human"),
                policy_class: f.get("policy-class").map(|v| v.parse().unwrap()).unwrap_or(0),
                net_class: f.get("net-class").map(|v| v.parse().unwrap()).unwrap_or(0),
                risk: f.get("risk").map(|v| v.parse().unwrap()).unwrap_or(0),
                cnf: unhex::<32>(&g("cnf")), iat: t - 5, exp: t + ttl, jti: rnd(),
            };
            println!("{}", issue(&sk, &c));
        }
        "frost-split" | "frost-dkg" => {
            let f = flags(&a[2..]);
            let n: u16 = f.get("n").map(|v| v.parse().expect("n")).unwrap_or(3);
            let t: u16 = f.get("t").map(|v| v.parse().expect("t")).unwrap_or(2);
            let out = f.get("out").expect("--out DIR");
            let shares = if sub == "frost-split" {
                let sk = SigningKey::from_bytes(&unhex::<32>(&std::fs::read_to_string(f.get("key").expect("--key")).unwrap()));
                aineb_token::ra_cluster::split_key(&sk, n, t).expect("split")
            } else {
                aineb_token::ra_cluster::dkg(n, t).expect("dkg")
            };
            std::fs::create_dir_all(out).unwrap();
            for (i, s) in shares.iter().enumerate() {
                write_secret(&format!("{out}/share-{}.json", i + 1), &aineb_token::ra_cluster::share_to_json(s));
            }
            println!("{} shares (threshold {t}) in {out}; group public key (gateways' ra_pubkey) {}", shares.len(), hex(aineb_token::ra_cluster::group_vk(&shares[0]).as_bytes()));
        }
        "tetragon-policy" => {
            let args = &a[2..];
            let f = flags(args);
            let list = |k: &str, d: &[&str]| -> Vec<String> { f.get(k).map(|v| v.split(',').map(String::from).collect()).unwrap_or_else(|| d.iter().map(|s| s.to_string()).collect()) };
            let labels: Vec<(String, String)> = args.windows(2).filter(|w| w[0] == "--label").map(|w| {
                let (k, v) = w[1].split_once('=').expect("--label k=v");
                (k.to_string(), v.to_string())
            }).collect();
            let p = aineb_token::hostpolicy::HostPolicy {
                name: f.get("name").cloned().unwrap_or_else(|| "aineb-agent".into()),
                pod_labels: if labels.is_empty() { vec![("aineb.io/agent".into(), "true".into())] } else { labels },
                write_allowed: list("write", &["/work/", "/tmp/"]),
                read_denied: list("read-deny", aineb_token::hostpolicy::DEFAULT_READ_DENIED),
                exec_denied: list("exec-deny", aineb_token::hostpolicy::DEFAULT_EXEC_DENIED),
                kill: args.iter().any(|x| x == "--kill"),
            };
            let v = aineb_token::hostpolicy::tetragon(&p).unwrap_or_else(|e| panic!("{e}"));
            let errs = aineb_token::hostpolicy::lint(&v);
            assert!(errs.is_empty(), "{errs:?}");
            print!("{}", serde_yaml::to_string(&v).unwrap());
        }
        "biscuit-mint" => {
            let f = flags(&a[2..]);
            let args = &a[2..];
            let root = aineb_token::delegation::root_keypair(&unhex::<32>(&std::fs::read_to_string(f.get("root").expect("--root")).unwrap())).unwrap();
            let rights: Vec<(String, String)> = args.windows(2).filter(|w| w[0] == "--right").map(|w| {
                let (a, b) = w[1].split_once(':').expect("--right op:resource");
                (a.to_string(), b.to_string())
            }).collect();
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            let g = aineb_token::delegation::Grant { human: &f["human"], agent: &f["agent"], tenant: &f["tenant"], aud: &f["aud"], holder: unhex::<32>(&f["holder"]), exp: now + f.get("ttl").map(|v| v.parse().unwrap()).unwrap_or(300), rights: &rights };
            println!("{}", aineb_token::delegation::mint(&root, &g).expect("mint"));
        }
        "biscuit-delegate" => {
            let f = flags(&a[2..]);
            let rp = aineb_token::delegation::public_key(&unhex::<32>(&f["root-pub"])).unwrap();
            let hsk = SigningKey::from_bytes(&unhex::<32>(&std::fs::read_to_string(&f["holder-sk"]).unwrap()));
            let list = |k: &str| f.get(k).map(|v| v.split(',').map(String::from).collect()).unwrap_or_default();
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            let n = aineb_token::delegation::Narrowing { tools: list("tools"), ops: list("ops"), path_prefix: f.get("path").cloned(), exp: f.get("ttl").map(|v| now + v.parse::<u64>().unwrap()) };
            println!("{}", aineb_token::delegation::delegate(&f["token"], &rp, &hsk, unhex::<32>(&f["sub"]), &f["name"], &n).expect("delegate"));
        }
        "approve" => {
            let f = flags(&a[2..]);
            let g = |k: &str| f.get(k).unwrap_or_else(|| panic!("missing --{k}")).clone();
            let sk = SigningKey::from_bytes(&unhex::<32>(&std::fs::read_to_string(g("sk")).unwrap()));
            let ttl: u64 = f.get("ttl").map(|v| v.parse().unwrap()).unwrap_or(60);
            let ap = sign_approval(&sk, &ApprovalBody { approver: g("approver"), session: unhex::<32>(&g("session")), action_hash: unhex::<32>(&g("action-hash")), taint_epoch: g("epoch").parse().unwrap(), exp: now() + ttl, nonce: rnd() });
            println!("{}", approval_header(&ap));
        }
        "request" => {
            use std::io::Write;
            let f = flags(&a[2..]);
            let g = |k: &str| f.get(k).unwrap_or_else(|| panic!("missing --{k}")).clone();
            let sk = SigningKey::from_bytes(&unhex::<32>(&std::fs::read_to_string(g("sk")).unwrap()));
            let url = g("url");
            let rest = url.strip_prefix("http://").expect("http:// only");
            let (hostport, target) = match rest.find('/') { Some(i) => (&rest[..i], &rest[i..]), None => (rest, "/") };
            let method = f.get("method").cloned().unwrap_or_else(|| "GET".into());
            let body = f.get("body").cloned().unwrap_or_default();
            let mut hdrs = aineb_token::client::sign_request(&g("token"), &sk, &method, target, &g("gw-id"), body.as_bytes(), now());
            if let Some(ap) = f.get("approval") { hdrs.push(("x-aineb-approval".into(), ap.clone())); }
            // --header "K: V|K2: V2": extra unsigned headers (proxy and spoofing tests)
            for kv in f.get("header").map(|h| h.split('|').collect::<Vec<_>>()).unwrap_or_default() {
                let (k, v) = kv.split_once(':').expect("--header K: V");
                hdrs.push((k.trim().to_string(), v.trim().to_string()));
            }
            let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {hostport}\r\nConnection: close\r\n");
            for (k, v) in &hdrs { req.push_str(&format!("{k}: {v}\r\n")); }
            // a body without a declared type is suspicious to the WAF (OWASP CRS 920340 / 949110): say what it is
            let ctype = f.get("content-type").cloned().or_else(|| (!body.is_empty()).then(|| "application/json".to_string()));
            if let Some(ct) = &ctype { req.push_str(&format!("Content-Type: {ct}\r\n")); }
            if !body.is_empty() || method == "POST" { req.push_str(&format!("Content-Length: {}\r\n", body.len())); }
            req.push_str("\r\n"); req.push_str(&body);
            let mut st = std::net::TcpStream::connect(hostport).expect("connect");
            st.write_all(req.as_bytes()).unwrap();
            let mut out = String::new();
            st.read_to_string(&mut out).ok();
            let (head, body) = out.split_once("\r\n\r\n").unwrap_or((&out, ""));
            println!("{}\n{}", head.lines().next().unwrap_or(""), body);
        }
        "load" => {
            use std::io::Write;
            use std::sync::{Arc, Mutex};
            let f = flags(&a[2..]);
            let g = |k: &str| f.get(k).unwrap_or_else(|| panic!("missing --{k}")).clone();
            let sk = SigningKey::from_bytes(&unhex::<32>(&std::fs::read_to_string(g("sk")).unwrap()));
            let tokens: Vec<String> = std::fs::read_to_string(g("tokens")).unwrap().lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
            let url = g("url");
            let rest = url.strip_prefix("http://").expect("http:// only").to_string();
            let (hostport, target) = match rest.find('/') { Some(i) => (rest[..i].to_string(), rest[i..].to_string()), None => (rest.clone(), "/".to_string()) };
            let conns: usize = g("conns").parse().unwrap();
            let secs: u64 = g("secs").parse().unwrap();
            let method = f.get("method").cloned().unwrap_or_else(|| "GET".into());
            let body = f.get("body").cloned().unwrap_or_default();
            let gw_id = g("gw-id");
            assert!(tokens.len() >= conns, "need one pass per connection ({} passes for {conns})", tokens.len());
            // --rate R: at most R requests a second in all (each thread waits for its next slot); default: as fast as possible
            let gap = f.get("rate").map(|r| std::time::Duration::from_secs_f64(conns as f64 / r.parse::<f64>().expect("--rate N")));
            let lat = Arc::new(Mutex::new(Vec::<u32>::new()));
            let codes = Arc::new(Mutex::new(HashMap::<u16, u64>::new()));
            let errs = Arc::new(Mutex::new(HashMap::<String, u64>::new()));
            let retried = Arc::new(Mutex::new(HashMap::<String, u64>::new()));
            let retry_connect: u32 = f.get("retry-connect").map(|x| x.parse().expect("--retry-connect N")).unwrap_or(0);
            let start = std::time::Instant::now();
            let end = start + std::time::Duration::from_secs(secs);
            let mut th = Vec::new();
            for i in 0..conns {
                let (sk, tok, hp, tg, m, b, gid) = (sk.clone(), tokens[i].clone(), hostport.clone(), target.clone(), method.clone(), body.clone(), gw_id.clone());
                let (lat, codes, errs, retried) = (lat.clone(), codes.clone(), errs.clone(), retried.clone());
                th.push(std::thread::spawn(move || {
                    let (mut l, mut c, mut e) = (Vec::new(), HashMap::<u16, u64>::new(), HashMap::<String, u64>::new());
                    let mut e_retry = HashMap::<String, u64>::new();
                    let mut n = 0u64;
                    let mut next = std::time::Instant::now();
                    while std::time::Instant::now() < end {
                        if let Some(gap) = gap {
                            let now = std::time::Instant::now();
                            if next > now { std::thread::sleep(next - now); }
                            next += gap;
                            if std::time::Instant::now() >= end { break; }
                        }
                        n += 1;
                        let t = format!("{tg}{}{i}-{n}", if tg.contains('?') { "&r=" } else { "?r=" });
                        let hdrs = aineb_token::client::sign_request(&tok, &sk, &m, &t, &gid, b.as_bytes(), now());
                        let mut req = format!("{m} {t} HTTP/1.1\r\nHost: {hp}\r\nConnection: close\r\n");
                        for (k, v) in &hdrs { req.push_str(&format!("{k}: {v}\r\n")); }
                        if !b.is_empty() { req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len())); }
                        req.push_str("\r\n"); req.push_str(&b);
                        let t0 = std::time::Instant::now();
                        let r = (|| -> Result<u16, String> {
                            // --retry-connect N: a refused or failed TCP connect is retried (up to N times, 50 ms apart);
                            // safe for any request, because nothing was sent. Resets after sending are never retried.
                            let mut tries = 0;
                            let mut st = loop {
                                match std::net::TcpStream::connect(&hp) {
                                    Ok(x) => break x,
                                    Err(e) if tries < retry_connect => { tries += 1; *e_retry.entry(format!("connect retried: {}", e.kind())).or_default() += 1; std::thread::sleep(std::time::Duration::from_millis(50)); }
                                    Err(e) => return Err(format!("connect: {}", e.kind())),
                                }
                            };
                            st.set_read_timeout(Some(std::time::Duration::from_secs(10))).ok();
                            st.write_all(req.as_bytes()).map_err(|e| format!("write: {}", e.kind()))?;
                            let mut out = Vec::new();
                            st.read_to_end(&mut out).map_err(|e| format!("read: {}", e.kind()))?;
                            let line = String::from_utf8_lossy(&out[..out.len().min(16)]).to_string();
                            line.split_whitespace().nth(1).and_then(|x| x.parse().ok()).ok_or_else(|| "no status".to_string())
                        })();
                        match r {
                            Ok(code) => { l.push(t0.elapsed().as_micros() as u32); *c.entry(code).or_default() += 1; }
                            Err(x) => *e.entry(x).or_default() += 1,
                        }
                    }
                    lat.lock().unwrap().extend(l);
                    for (k, v) in c { *codes.lock().unwrap().entry(k).or_default() += v; }
                    for (k, v) in e { *errs.lock().unwrap().entry(k).or_default() += v; }
                    for (k, v) in e_retry { *retried.lock().unwrap().entry(k).or_default() += v; }
                }));
            }
            for t in th { let _ = t.join(); }
            let el = start.elapsed().as_secs_f64();
            let mut l = lat.lock().unwrap().clone();
            l.sort_unstable();
            let p = |q: f64| if l.is_empty() { 0.0 } else { l[((l.len() - 1) as f64 * q).round() as usize] as f64 / 1000.0 };
            let ok = *codes.lock().unwrap().get(&200).unwrap_or(&0);
            println!("{}", serde_json::json!({
                "conns": conns, "secs": (el * 10.0).round() / 10.0, "responses": l.len(), "rps": ((l.len() as f64 / el) * 10.0).round() / 10.0,
                "ok_rps": ((ok as f64 / el) * 10.0).round() / 10.0, "p50_ms": p(0.5), "p90_ms": p(0.9), "p99_ms": p(0.99), "max_ms": p(1.0),
                "codes": codes.lock().unwrap().iter().map(|(k, v)| (k.to_string(), *v)).collect::<HashMap<_, _>>(), "errors": *errs.lock().unwrap(), "retried": *retried.lock().unwrap(),
            }));
        }
        "exchange" => {
            let f = flags(&a[2..]);
            let g = |k: &str| f.get(k).unwrap_or_else(|| panic!("missing --{k}")).clone();
            let sk = SigningKey::from_bytes(&unhex::<32>(&std::fs::read_to_string(g("sk")).unwrap()));
            let rd = |k: &str| std::fs::read_to_string(g(k)).unwrap_or_else(|e| panic!("--{k}: {e}")).trim().to_string();
            let form = aineb_token::idsvc::build_exchange_form(&g("iss"), &rd("subject-token-file"), &rd("actor-token-file"), &sk, now(), rnd::<16>());
            let url = g("idsvc");
            let rest = url.strip_prefix("http://").expect("http:// only (aineb-idsvc on a private network)");
            let hostport = rest.trim_end_matches('/');
            use std::io::Write;
            let mut st = std::net::TcpStream::connect(hostport).expect("connect");
            let req = format!("POST /token HTTP/1.1\r\nHost: {hostport}\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}", form.len());
            st.write_all(req.as_bytes()).unwrap();
            let mut out = String::new();
            st.read_to_string(&mut out).ok();
            let (head, body) = out.split_once("\r\n\r\n").unwrap_or((&out, ""));
            let status = head.split_whitespace().nth(1).unwrap_or("0");
            match serde_json::from_str::<serde_json::Value>(body).ok().and_then(|v| v["access_token"].as_str().map(String::from)) {
                Some(t) if status == "200" => println!("{t}"),
                _ => {
                    eprintln!("refused: HTTP {status} {body}");
                    std::process::exit(1);
                }
            }
        }
        "enroll" => {
            use ed25519_dalek::Signer;
            let f = flags(&a[2..]);
            let g = |k: &str| f.get(k).unwrap_or_else(|| panic!("missing --{k}")).clone();
            let sk = SigningKey::from_bytes(&unhex::<32>(&std::fs::read_to_string(g("sk")).unwrap()));
            let ch = g("challenge");
            assert!(ch.len() == 64 && ch.bytes().all(|c| c.is_ascii_hexdigit()), "--challenge: the 64 hex characters the wizard shows");
            let mut msg = b"aineb-approver-enroll-v1\0".to_vec();
            msg.extend_from_slice(&unhex::<32>(&ch));
            println!("{} {}", hex(sk.verifying_key().as_bytes()), hex(&sk.sign(&msg).to_bytes()));
        }
        // v2: enroll your own approver key in a project. Prints the public key and the proof that the console's People tab
        // (or POST /v1/projects/{id}/approver-keys) asks for.
        "enroll-project" => {
            use ed25519_dalek::Signer;
            let f = flags(&a[2..]);
            let g = |k: &str| f.get(k).unwrap_or_else(|| panic!("missing --{k}")).clone();
            let sk = SigningKey::from_bytes(&unhex::<32>(&std::fs::read_to_string(g("sk")).unwrap()));
            let msg = aineb_token::projects::enroll_message(&g("project"), &g("name"), &g("email"));
            println!("{} {}", hex(sk.verifying_key().as_bytes()), hex(&sk.sign(&msg).to_bytes()));
        }
        "approve-pending" => {
            let f = flags(&a[2..]);
            let g = |k: &str| f.get(k).unwrap_or_else(|| panic!("missing --{k}")).clone();
            let tok = std::fs::read_to_string(g("admin-token-file")).expect("admin token file").trim().to_string();
            let (admin, id) = (g("admin"), g("id"));
            assert!(id.bytes().all(|c| c.is_ascii_hexdigit()), "--id: the approval_id from the 403 answer or GET /v1/approvals");
            let (st, p) = http_json("GET", &format!("{admin}/v1/approvals/{id}"), &tok, None);
            if st != 200 {
                eprintln!("cannot read approval {id}: {st} {p}");
                std::process::exit(1);
            }
            eprintln!("{} wants {} {} for {} ({}):\n  {}", p["agent"].as_str().unwrap_or("?"), p["method"].as_str().unwrap_or("?"), p["path"].as_str().unwrap_or("?"), p["human"].as_str().unwrap_or("?"), p["effect"].as_str().unwrap_or("?"), p["body_preview"].as_str().unwrap_or(""));
            let (st, out) = if let Some(reason) = f.get("deny") {
                http_json("POST", &format!("{admin}/v1/approvals/{id}/deny"), &tok, Some(serde_json::json!({"reason": reason})))
            } else {
                let sk = SigningKey::from_bytes(&unhex::<32>(&std::fs::read_to_string(g("sk")).unwrap()));
                let ttl: u64 = f.get("ttl").map(|v| v.parse().unwrap()).unwrap_or(120);
                let hx = |k: &str| p[k].as_str().unwrap_or_else(|| panic!("approval has no {k}")).to_string();
                let ap = sign_approval(&sk, &ApprovalBody { approver: g("approver"), session: unhex::<32>(&hx("session")), action_hash: unhex::<32>(&hx("action_hash")), taint_epoch: p["taint_epoch"].as_u64().expect("taint_epoch"), exp: now() + ttl, nonce: rnd() });
                http_json("POST", &format!("{admin}/v1/approvals/{id}/approve"), &tok, Some(serde_json::json!({"approval": approval_header(&ap)})))
            };
            println!("{st} {out}");
            if st != 200 {
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!("usage: aineb-tool init-secrets|keygen|mint|approve|approve-pending|enroll|enroll-project|request ... (see source header)");
            std::process::exit(2);
        }
    }
}
