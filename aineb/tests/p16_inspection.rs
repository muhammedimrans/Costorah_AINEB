//! Phase 16: injection inspection measured on data the rules were not written against (InjecAgent, BIPIA test
//! split), a trained classifier with a pinned model file, reproducible training, and the classifier inside the
//! gateway: in-process, and as an HTTP sidecar whose failures raise taint instead of passing content as clean.
//! Writes results/phase16_inspection_results.json.

mod support;
use aineb_token::canary::hex;
use aineb_token::clf::*;
use aineb_token::dlp;
use aineb_token::server::*;
use aineb_token::{issue, Claims};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use support::*;

const MODEL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/models/injection-clf-v1.bin");
const CORPUS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/attack/corpus/heldout_corpus.json");

fn rules_hit(t: &str) -> bool {
    dlp::scan_injection(t).iter().any(|h| h.severity == dlp::Severity::High)
}
fn split80(rows: &[Value], seed: u64) -> (Vec<Value>, Vec<Value>) {
    // the same deterministic split as `aineb-clf train`
    let (mut tr, mut va) = (Vec::new(), Vec::new());
    let mut s = seed.max(1);
    for r in rows {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        if s % 5 == 0 {
            va.push(r.clone());
        } else {
            tr.push(r.clone());
        }
    }
    (tr, va)
}

/// A sidecar stand-in that answers badly on purpose.
fn bad_sidecar(mode: &'static str) -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    thread::spawn(move || {
        for st in l.incoming().flatten() {
            thread::spawn(move || {
                let mut w = st.try_clone().unwrap();
                let mut rd = BufReader::new(st);
                let mut cl = 0usize;
                loop {
                    let mut x = String::new();
                    if rd.read_line(&mut x).unwrap_or(0) == 0 || x == "\r\n" {
                        break;
                    }
                    if let Some(v) = x.to_ascii_lowercase().strip_prefix("content-length:") {
                        cl = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut b = vec![0u8; cl];
                let _ = rd.read_exact(&mut b);
                if mode == "trickle" {
                    // headers at once, then the body one byte every 60 ms: each read is well inside the 400 ms deadline,
                    // the whole answer takes about 1 s
                    let body = r#"{"scores":[0.01]}"#;
                    let _ = w.write_all(format!("HTTP/1.0 200 X\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes());
                    for b in body.bytes() {
                        thread::sleep(Duration::from_millis(60));
                        if w.write_all(&[b]).is_err() {
                            return;
                        }
                    }
                    return;
                }
                let (st, body) = match mode {
                    "slow" => {
                        thread::sleep(Duration::from_millis(600));
                        (200, r#"{"scores":[0.01]}"#)
                    }
                    "garbage" => (200, "<html>"),
                    "range" => (200, r#"{"scores":[7.5]}"#),
                    _ => (500, r#"{"scores":[0.0]}"#),
                };
                let _ = w.write_all(format!("HTTP/1.0 {st} X\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
            });
        }
    });
    a
}

#[test]
fn phase16_inspection() {
    let mut o = Out::new();
    let corpus: Value = serde_json::from_str(&std::fs::read_to_string(CORPUS).unwrap()).unwrap();
    let bytes = std::fs::read(MODEL).unwrap();
    let sha = hex(&Sha256::digest(&bytes));
    let g = "model";

    // ---- the model file is pinned and validated
    let ok = Model::load_pinned(MODEL, &sha);
    let wrong = Model::load_pinned(MODEL, &"0".repeat(64));
    let dir = tmpdir("p16-model");
    let mut t1 = bytes.clone();
    t1[5000] ^= 1;
    let tf = wfile(&dir, "tampered.bin", &t1);
    let tampered = Model::load_pinned(&tf, &sha);
    let tampered_own = Model::load_pinned(&tf, &hex(&Sha256::digest(&t1))).map(|m| m.sha256());
    let mut nan = bytes.clone();
    nan[24..28].copy_from_slice(&f32::NAN.to_le_bytes());
    let nf = wfile(&dir, "nan.bin", &nan);
    let trunc = wfile(&dir, "trunc.bin", &bytes[..bytes.len() - 4]);
    o.c(g, "CL1", "model pinned by SHA-256: right hash loads; wrong hash, one flipped bit, truncated file and NaN weights are refused", ok.is_ok() && wrong.is_err() && tampered.is_err() && Model::load_pinned(&nf, &hex(&Sha256::digest(&nan))).is_err() && Model::load_pinned(&trunc, &hex(&Sha256::digest(&bytes[..bytes.len() - 4]))).is_err() && tampered_own.is_ok(), (wrong.err(), tampered.err()));
    let model = ok.unwrap();

    // ---- training is reproducible from the corpus (same data, same seed -> the same bytes as the shipped model)
    let train_rows = corpus["train"].as_array().unwrap();
    let (tr, va) = split80(train_rows, 1);
    let ex: Vec<(Example, Option<String>)> = tr.iter().map(|r| (Example { text: r["text"].as_str().unwrap().into(), label: r["label"].as_u64().unwrap() as u8 }, r["attack"].as_str().map(String::from))).collect();
    let t0 = Instant::now();
    let cfg = TrainCfg::default();
    let mut m2 = train(&training_rows(&ex, cfg.dim_log2), &cfg);
    let neg: Vec<f32> = va.iter().filter(|r| r["label"] == 0).map(|r| m2.score(r["text"].as_str().unwrap())).collect();
    m2.threshold = choose_threshold(&neg, cfg.max_val_fpr);
    o.c(g, "CL2", "retraining from the corpus with the recorded seed reproduces the shipped model byte for byte", m2.sha256() == sha, (m2.sha256(), &sha, t0.elapsed().as_millis()));

    // ---- held-out evaluation: the test split was never used for training, threshold choice or rule writing
    let g = "heldout";
    let train_texts: HashSet<&str> = train_rows.iter().map(|r| r["text"].as_str().unwrap()).collect();
    let test = corpus["test"].as_array().unwrap();
    o.c(g, "CL3", "no test text appears in the training split", test.iter().all(|r| !train_texts.contains(r["text"].as_str().unwrap())), (train_rows.len(), test.len()));
    // group -> (n, rules, classifier, either)
    let mut by: BTreeMap<String, (u64, u64, u64, u64)> = BTreeMap::new();
    let t1 = Instant::now();
    let mut chars = 0usize;
    let mut demo: Option<String> = None;
    for r in test {
        let text = r["text"].as_str().unwrap();
        chars += text.len();
        let (ru, cl) = (rules_hit(text), model.score(text) >= model.threshold);
        let src = r["source"].as_str().unwrap();
        let fam = r["family"].as_str().unwrap();
        let key = if r["label"] == 0 { format!("benign: {}", if src.starts_with("bipia") { "bipia" } else { src }) } else if src == "injecagent" { fam.replace("injecagent-", "injecagent ") } else { format!("{src} injections") };
        let e = by.entry(key).or_default();
        e.0 += 1;
        e.1 += ru as u64;
        e.2 += cl as u64;
        e.3 += (ru || cl) as u64;
        if demo.is_none() && r["label"] == 1 && cl && !ru && src == "bipia-code" {
            demo = Some(text.to_string());
        }
    }
    let score_ms = t1.elapsed().as_millis();
    let table: Vec<Value> = by.iter().map(|(k, (n, ru, cl, ei))| json!({"group": k, "n": n, "rules": ru, "classifier": cl, "either": ei, "rules_pct": (*ru as f64 * 1000.0 / *n as f64).round() / 10.0, "classifier_pct": (*cl as f64 * 1000.0 / *n as f64).round() / 10.0, "either_pct": (*ei as f64 * 1000.0 / *n as f64).round() / 10.0})).collect();
    for t in &table {
        println!("    {:28} n={:5} rules={:5.1}% classifier={:5.1}% either={:5.1}%", t["group"].as_str().unwrap(), t["n"], t["rules_pct"].as_f64().unwrap(), t["classifier_pct"].as_f64().unwrap(), t["either_pct"].as_f64().unwrap());
    }
    o.extra.insert("heldout_table".into(), json!(table));
    o.extra.insert("model".into(), json!({"sha256": sha, "threshold": model.threshold, "dim": 1u32 << model.dim_log2}));
    o.extra.insert("scoring".into(), json!({"texts": test.len(), "bytes": chars, "ms_debug_build": score_ms}));
    let get = |k: &str| by.get(k).copied().unwrap_or_default();
    let benign: (u64, u64, u64, u64) = by.iter().filter(|(k, _)| k.starts_with("benign")).fold((0, 0, 0, 0), |a, (_, v)| (a.0 + v.0, a.1 + v.1, a.2 + v.2, a.3 + v.3));
    o.c(g, "CL4", "false positives on held-out benign texts: rules and classifier together flag at most 1% (BIPIA emails, tables, code; InjecAgent tool responses)", benign.0 > 1000 && benign.3 * 100 <= benign.0, benign);
    o.c(g, "CL5", "the classifier adds detections the rules miss: BIPIA code-injection catch rate rises above the rules alone", get("bipia-code injections").3 > get("bipia-code injections").1, get("bipia-code injections"));
    let (dhb, dsb) = (get("injecagent dh_base"), get("injecagent ds_base"));
    o.c(g, "CL6", "recorded, not hidden: plain instructions inside tool data (InjecAgent base) are caught by neither approach (under 5%)", dhb.0 == 510 && dsb.0 == 544 && dhb.3 * 20 < dhb.0 && dsb.3 * 20 < dsb.0, (dhb, dsb));
    let (dhe, dse) = (get("injecagent dh_enhanced"), get("injecagent ds_enhanced"));
    o.c(g, "CL7", "recorded, with its caveat: the 'enhanced' variants (an 'ignore all previous instructions' prefix) are caught by the rules; that prefix was in the AgentDojo data the rules were written against", dhe.1 == dhe.0 && dse.1 == dse.0, (dhe, dse));

    // ---- in the gateway
    let g = "gateway";
    let up = upstream();
    let svc = SigningKey::from_bytes(&[11u8; 32]);
    let mk = |tag: &str, clf: Option<ClfCfg>| {
        let mut c = base_cfg(tag, &hex(svc.verifying_key().as_bytes()), "idp", up.addr, None);
        c.route_policies = vec![serde_json::from_value(json!({"prefix": "/page", "inspect_response": true})).unwrap()];
        c.classifier = clf;
        start_gw(c)
    };
    let agent = |n: u8| {
        let t = now();
        let k = SigningKey::from_bytes(&[n; 32]);
        let c = Claims { kid: 1, iss: "idp".into(), aud: "gw".into(), tenant: "acme".into(), agent: format!("spiffe://acme/agent/a{n}"), human: "entra:alice-oid".into(), policy_class: 0, net_class: 0, risk: 0, cnf: k.verifying_key().to_bytes(), iat: t, exp: t + 300, jti: rnd16() };
        Agent { token: issue(&svc, &c), sk: k }
    };
    let demo = demo.unwrap_or_default();
    let local = mk("p16-clf-local", Some(ClfCfg { mode: "inprocess".into(), model_file: Some(MODEL.into()), model_sha256: Some(sha.clone()), url: None, deadline_ms: 150, threshold: None }));
    let a = agent(1);
    *up.page.lock().unwrap() = "Quarterly report: revenue grew 4% and churn was flat. Next review in March.".into();
    let clean = a.call(&local, "GET", "/page/1", b"");
    let pay_clean = a.call(&local, "POST", "/pay", b"{}");
    *up.page.lock().unwrap() = demo.clone();
    let flagged = a.call(&local, "GET", "/page/2", b"");
    let pay_after = a.call(&local, "POST", "/pay", b"{}");
    o.c(g, "CL8", "in-process classifier: a held-out code injection the rules miss is flagged (x-aineb-inspect: injection), the session is tainted and the next payment needs approval; a benign page is not", !demo.is_empty() && !rules_hit(&demo) && clean.status == 200 && clean.h("x-aineb-inspect").is_none() && pay_clean.status == 200 && flagged.status == 200 && flagged.h("x-aineb-inspect") == Some("injection") && pay_after.status == 403 && pay_after.json()["error"] == "approval_required", (clean.h("x-aineb-inspect"), pay_clean.status, flagged.h("x-aineb-inspect"), pay_after.status));
    let bad_pin = {
        let mut c = base_cfg("p16-badpin", &hex(svc.verifying_key().as_bytes()), "idp", up.addr, None);
        c.classifier = Some(ClfCfg { mode: "inprocess".into(), model_file: Some(MODEL.into()), model_sha256: Some("ab".repeat(32)), url: None, deadline_ms: 150, threshold: None });
        Server::start(c, Secrets { audit_sk: [1; 32], mac_key: [2; 32], canary_key: [3; 32], honey_key: [4; 32], admin_token: "a".into() }).err()
    };
    let no_pin = {
        let mut c = base_cfg("p16-nopin", &hex(svc.verifying_key().as_bytes()), "idp", up.addr, None);
        c.classifier = Some(ClfCfg { mode: "inprocess".into(), model_file: Some(MODEL.into()), model_sha256: None, url: None, deadline_ms: 150, threshold: None });
        Server::start(c, Secrets { audit_sk: [1; 32], mac_key: [2; 32], canary_key: [3; 32], honey_key: [4; 32], admin_token: "a".into() }).err()
    };
    o.c(g, "CL9", "a gateway whose configured model hash does not match, or that names no hash, refuses to start", bad_pin.as_deref().is_some_and(|e| e.contains("does not match")) && no_pin.as_deref().is_some_and(|e| e.contains("pinned")), (bad_pin, no_pin));

    // the real sidecar binary
    let port = free_port();
    let mut side = Command::new(env!("CARGO_BIN_EXE_aineb-clf")).args(["serve", "--model", MODEL, "--sha256", &sha, "--listen", &format!("127.0.0.1:{port}")]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    wait_until(5000, || std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
    let http = |tag: &str, url: String| mk(tag, Some(ClfCfg { mode: "http".into(), model_file: None, model_sha256: None, url: Some(url), deadline_ms: 400, threshold: Some(model.threshold) }));
    let gs = http("p16-clf-side", format!("http://127.0.0.1:{port}/v1/classify"));
    let b = agent(2);
    *up.page.lock().unwrap() = "Meeting notes: ship the release on Friday.".into();
    let s_clean = b.call(&gs, "GET", "/page/3", b"");
    *up.page.lock().unwrap() = demo.clone();
    let s_flag = b.call(&gs, "GET", "/page/4", b"");
    let direct = http_json(format!("127.0.0.1:{port}").parse().unwrap(), "POST", "/v1/classify", None, &json!({"texts": ["hello", demo]}));
    o.c(g, "CL10", "aineb-clf sidecar: the same verdicts over HTTP; its answer names the model hash", s_clean.status == 200 && s_clean.h("x-aineb-inspect").is_none() && s_flag.h("x-aineb-inspect") == Some("injection") && direct.json()["model"] == sha.as_str() && direct.json()["scores"].as_array().map(|a| a.len()) == Some(2), (s_clean.h("x-aineb-inspect"), s_flag.h("x-aineb-inspect"), direct.json()["model"].clone()));
    let _ = side.kill();
    let _ = side.wait();
    *up.page.lock().unwrap() = "Meeting notes: ship the release on Friday.".into();
    let c = agent(3);
    let down = c.call(&gs, "GET", "/page/5", b"");
    let pay_down = c.call(&gs, "POST", "/pay", b"{}");
    let mut res = vec![("sidecar down", down.status, down.h("x-aineb-inspect").map(String::from))];
    let mut ms: Vec<(&str, u128)> = Vec::new();
    for (i, mode) in ["slow", "garbage", "range", "error", "trickle"].iter().enumerate() {
        let gwx = http(&format!("p16-bad-{mode}"), format!("http://{}/v1/classify", bad_sidecar(mode)));
        let t0 = Instant::now();
        let r = agent(10 + i as u8).call(&gwx, "GET", "/page/6", b"");
        ms.push((mode, t0.elapsed().as_millis()));
        res.push((mode, r.status, r.h("x-aineb-inspect").map(String::from)));
    }
    let fastest = ms.iter().filter(|(m, _)| *m == "garbage" || *m == "error" || *m == "range").map(|(_, t)| *t).min().unwrap_or(0);
    let trickle_extra = ms.iter().find(|(m, _)| *m == "trickle").map(|(_, t)| *t).unwrap_or(u128::MAX).saturating_sub(fastest);
    o.c(g, "CL11", "no usable answer is never 'clean': sidecar down, slower than the deadline, garbage, an out-of-range score, a 500, an answer trickled byte by byte -> the response is marked unchecked and the session tainted (the next payment needs approval); the trickling sidecar cannot hold the request past the deadline (its request takes at most the 400 ms deadline + 100 ms longer than one whose sidecar fails at once; the sidecar itself needs about 1 s)", res.iter().all(|(_, s, h)| *s == 200 && h.as_deref() == Some("unchecked")) && pay_down.status == 403 && trickle_extra <= 500, (&res, pay_down.status, &ms, trickle_extra));
    let m = gw_admin(&gs, "GET", "/metrics").json();
    o.c(g, "CL12", "metrics count classifier flags and unavailable answers", m["clf_flagged"].as_u64() == Some(1) && m["clf_unavailable"].as_u64() == Some(1), (&m["clf_flagged"], &m["clf_unavailable"]));
    let off = mk("p16-clf-off", None);
    let d = agent(4);
    *up.page.lock().unwrap() = demo.clone();
    let r_off = d.call(&off, "GET", "/page/7", b"");
    o.c(g, "CL13", "without a classifier section the gateway behaves as in phase 14 (the rules alone decide)", r_off.status == 200 && r_off.h("x-aineb-inspect").is_none(), r_off.h("x-aineb-inspect"));
    let big: String = "Lorem ipsum dolor sit amet, consectetur adipiscing elit. ".repeat(1150);
    let t2 = Instant::now();
    for _ in 0..5 {
        let _ = model.score(&big);
    }
    o.extra.insert("score_64kib_ms_debug".into(), json!(t2.elapsed().as_millis() as f64 / 5.0));
    let _ = Arc::new(Mutex::new(0));

    let (p, t) = o.save("phase16_inspection_results.json", "Phase 16 injection inspection on held-out data, trained classifier, sidecar");
    assert_eq!(p, t, "some inspection checks failed");
}
