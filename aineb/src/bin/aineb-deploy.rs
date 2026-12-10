//! aineb-deploy — signed, atomic, reversible config releases.
//!   aineb-deploy sign     --sk SEEDFILE --dir BUNDLE --version N
//!   aineb-deploy apply    --pubkey HEX --root ROOT --bundle BUNDLE [--mode symlink|file] [--validate CMD] [--health CMD] [--health-timeout SECS]
//!   aineb-deploy rollback --pubkey HEX --root ROOT [--mode symlink|file]
//!   aineb-deploy status   --root ROOT
//! CMD runs under `sh -c` with AINEB_RELEASE_DIR set to the release being applied.
use aineb_token::deploy::{read_state, sign_bundle, Deployer, Mode};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

fn unhex32(s: &str) -> [u8; 32] {
    let s = s.trim();
    assert_eq!(s.len(), 64, "expected 64 hex chars");
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
    }
    o
}
fn die(m: &str) -> ! {
    eprintln!("aineb-deploy: {m}");
    std::process::exit(1)
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let sub = a.get(1).cloned().unwrap_or_default();
    let mut f = HashMap::new();
    let mut i = 2;
    while i + 1 < a.len() {
        f.insert(a[i].trim_start_matches("--").to_string(), a[i + 1].clone());
        i += 2;
    }
    let g = |k: &str| f.get(k).cloned().unwrap_or_else(|| die(&format!("missing --{k}")));
    let deployer = || Deployer {
        root: PathBuf::from(g("root")),
        vk: VerifyingKey::from_bytes(&unhex32(&g("pubkey"))).unwrap_or_else(|e| die(&format!("pubkey: {e}"))),
        mode: match f.get("mode").map(|s| s.as_str()).unwrap_or("symlink") {
            "symlink" => Mode::Symlink,
            "file" => Mode::File,
            m => die(&format!("unknown mode {m}")),
        },
        validate: f.get("validate").cloned(),
        health: f.get("health").cloned(),
        health_timeout: Duration::from_secs(f.get("health-timeout").and_then(|v| v.parse().ok()).unwrap_or(30)),
    };
    match sub.as_str() {
        "sign" => {
            let sk = SigningKey::from_bytes(&unhex32(&std::fs::read_to_string(g("sk")).unwrap_or_else(|e| die(&e.to_string()))));
            let v: u64 = g("version").parse().unwrap_or_else(|_| die("version must be a number"));
            match sign_bundle(&PathBuf::from(g("dir")), &sk, v) {
                Ok(m) => println!("signed version {} ({} files)", m.version, m.files.len()),
                Err(e) => die(&e),
            }
        }
        "apply" => match deployer().apply(&PathBuf::from(g("bundle"))) {
            Ok(n) => println!("active: {n}"),
            Err(e) => die(&e),
        },
        "rollback" => match deployer().rollback() {
            Ok(n) => println!("active: {n}"),
            Err(e) => die(&e),
        },
        "status" => println!("{}", serde_json::to_string_pretty(&read_state(&PathBuf::from(g("root")))).unwrap()),
        _ => {
            eprintln!("usage: aineb-deploy sign|apply|rollback|status ... (see source header)");
            std::process::exit(2)
        }
    }
}
