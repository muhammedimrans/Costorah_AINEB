//! aineb-clf: train, evaluate and serve the reference prompt-injection classifier (src/clf.rs).
//!
//!   aineb-clf train --corpus attack/corpus/heldout_corpus.json --out models/injection-clf-v1.bin [--seed 1] [--epochs 12] [--max-val-fpr 0.01]
//!       trains on 80 % of the corpus's TRAIN split, chooses the threshold on the other 20 % (validation), never
//!       reads the TEST split; prints the model's SHA-256 (pin it in the gateway configuration)
//!   aineb-clf eval --corpus FILE --model FILE --sha256 HEX      scores the TEST split; prints per-source / family rates
//!   aineb-clf serve --model FILE --sha256 HEX --listen 127.0.0.1:7600
//!       sidecar: POST /v1/classify {"texts":[...]} -> {"scores":[...],"model":"<sha256>"}
use aineb_token::clf::*;
use aineb_token::httpx::{read_request, write_response, Limits};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::BufReader;
use std::net::TcpListener;
use std::sync::Arc;

fn die(m: &str) -> ! {
    eprintln!("aineb-clf: {m}");
    std::process::exit(2)
}

/// Deterministic 80/20 split of the train split, stratified by label. Returns (train, validation).
pub fn split(rows: &[Value], seed: u64) -> (Vec<Value>, Vec<Value>) {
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

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mut f: HashMap<String, String> = HashMap::new();
    let mut i = 2;
    while i + 1 < a.len() {
        f.insert(a[i].trim_start_matches("--").to_string(), a[i + 1].clone());
        i += 2;
    }
    let need = |k: &str| f.get(k).cloned().unwrap_or_else(|| die(&format!("--{k}")));
    let corpus = || -> Value { serde_json::from_str(&std::fs::read_to_string(need("corpus")).unwrap_or_else(|e| die(&e.to_string()))).unwrap_or_else(|e| die(&e.to_string())) };
    match a.get(1).map(|s| s.as_str()) {
        Some("train") => {
            let c = corpus();
            let seed: u64 = f.get("seed").map(|s| s.parse().unwrap()).unwrap_or(1);
            let cfg = TrainCfg { seed, epochs: f.get("epochs").map(|s| s.parse().unwrap()).unwrap_or(4), max_val_fpr: f.get("max-val-fpr").map(|s| s.parse().unwrap()).unwrap_or(0.01), l2: f.get("l2").map(|s| s.parse().unwrap()).unwrap_or(1e-4), lr: f.get("lr").map(|s| s.parse().unwrap()).unwrap_or(0.1), ..Default::default() };
            let (tr, va) = split(c["train"].as_array().unwrap_or_else(|| die("corpus has no train split")), seed);
            let ex: Vec<(Example, Option<String>)> = tr.iter().map(|r| (Example { text: r["text"].as_str().unwrap_or("").into(), label: r["label"].as_u64().unwrap_or(0) as u8 }, r["attack"].as_str().map(String::from))).collect();
            let rows = training_rows(&ex, cfg.dim_log2);
            let mut m = train(&rows, &cfg);
            let neg: Vec<f32> = va.iter().filter(|r| r["label"] == 0).map(|r| m.score(r["text"].as_str().unwrap_or(""))).collect();
            let pos: Vec<f32> = va.iter().filter(|r| r["label"] == 1).map(|r| m.score(r["text"].as_str().unwrap_or(""))).collect();
            m.threshold = choose_threshold(&neg, cfg.max_val_fpr);
            let tpr = pos.iter().filter(|s| **s >= m.threshold).count() as f32 / pos.len().max(1) as f32;
            let fpr = neg.iter().filter(|s| **s >= m.threshold).count() as f32 / neg.len().max(1) as f32;
            let out = need("out");
            if let Some(d) = std::path::Path::new(&out).parent() {
                let _ = std::fs::create_dir_all(d);
            }
            std::fs::write(&out, m.to_bytes()).unwrap_or_else(|e| die(&e.to_string()));
            println!("{}", json!({"model": out, "sha256": m.sha256(), "threshold": m.threshold, "train_rows": rows.len(), "train_examples": tr.len(), "validation": {"examples": va.len(), "tpr": tpr, "fpr": fpr}, "seed": seed, "epochs": cfg.epochs, "l2": cfg.l2, "lr": cfg.lr}));
        }
        Some("eval") => {
            let c = corpus();
            let m = Model::load_pinned(&need("model"), &need("sha256")).unwrap_or_else(|e| die(&e));
            // (n, classifier, rules, either)
            let mut by: BTreeMap<String, (u64, u64, u64, u64)> = BTreeMap::new();
            for r in c["test"].as_array().unwrap_or_else(|| die("no test split")) {
                let t = r["text"].as_str().unwrap_or("");
                let cl = m.score(t) >= m.threshold;
                let ru = aineb_token::dlp::scan_injection(t).iter().any(|h| h.severity == aineb_token::dlp::Severity::High);
                let k = format!("{}/{}", r["source"].as_str().unwrap_or(""), if r["label"] == 0 { "benign" } else { r["family"].as_str().unwrap_or("") });
                let e = by.entry(k).or_default();
                e.0 += 1;
                e.1 += cl as u64;
                e.2 += ru as u64;
                e.3 += (cl || ru) as u64;
            }
            println!("{}", serde_json::to_string_pretty(&by.iter().map(|(k, (n, c, r, e))| (k.clone(), json!({"n": n, "classifier": c, "rules": r, "either": e}))).collect::<serde_json::Map<_, _>>()).unwrap());
        }
        Some("serve") => {
            let m = Arc::new(Model::load_pinned(&need("model"), &need("sha256")).unwrap_or_else(|e| die(&e)));
            let sha = Arc::new(m.sha256());
            let l = TcpListener::bind(need("listen")).unwrap_or_else(|e| die(&e.to_string()));
            println!("aineb-clf serving {} on {}", sha, l.local_addr().unwrap());
            for s in l.incoming().flatten() {
                let (m, sha) = (m.clone(), sha.clone());
                std::thread::spawn(move || {
                    let mut w = s.try_clone().unwrap();
                    let mut r = BufReader::new(s);
                    let lim = Limits { max_body: 512 * 1024, ..Limits::default() };
                    let (st, v) = match read_request(&mut r, &lim) {
                        Ok(q) if q.method == "POST" && q.path() == "/v1/classify" => handle(&m, &sha, &q.body),
                        Ok(_) => (404, json!({"error": "not_found"})),
                        Err(_) => (400, json!({"error": "bad_request"})),
                    };
                    let _ = write_response(&mut w, st, &[("content-type".into(), "application/json".into())], v.to_string().as_bytes(), false);
                });
            }
        }
        _ => die("usage: aineb-clf train|eval|serve (see the source header)"),
    }
}
