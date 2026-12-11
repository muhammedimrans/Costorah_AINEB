//! aineb-attack — live synthetic attacker for a running gateway (staging first).
//!   aineb-attack <config.json> [--rounds N] [--interval SECS] [--alert-file FILE] [--on-alert CMD] [--report FILE]
//!   aineb-attack <config.json> --serve ADDR --token-file F [--viewer-token-file F] [--interval SECS] [--history FILE] [--allow-remote]
//!   (phase 20) a service with an admin API for the console: GET /v1/health, /v1/runs, /v1/runs/{id}; POST /v1/run.
//! --rounds 0 runs forever. Each round prints one JSON line. Any alert (an attack that was allowed, or a failed control
//! request) is appended to --alert-file and passed to --on-alert (run under `sh -c` with AINEB_ALERT set).
//! Exit code: 0 no alert in any round, 1 at least one alert, 2 usage/config error.
//! Phase 14: an optional "agentic" section in the same config file adds MCP attacks (OWASP ASI01-ASI06) and an
//! injection-corpus coverage report to every round (see aineb_token::attack::AgenticCfg).
use aineb_token::attack::{AgenticCfg, AttackConfig, Attacker, Verdict};
use std::io::Write;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let Some(cfg_path) = a.first() else {
        eprintln!("usage: aineb-attack <config.json> [--rounds N] [--interval SECS] [--alert-file FILE] [--on-alert CMD] [--report FILE]");
        std::process::exit(2)
    };
    let opt = |k: &str| a.iter().position(|x| x == k).and_then(|i| a.get(i + 1)).cloned();
    let rounds: u64 = opt("--rounds").and_then(|v| v.parse().ok()).unwrap_or(1);
    let interval: u64 = opt("--interval").and_then(|v| v.parse().ok()).unwrap_or(60);
    let cfg: AttackConfig = match std::fs::read_to_string(cfg_path).map_err(|e| e.to_string()).and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string())) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("aineb-attack: {cfg_path}: {e}");
            std::process::exit(2)
        }
    };
    let agentic: Option<AgenticCfg> = std::fs::read_to_string(cfg_path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.get("agentic").cloned())
        .map(|v| serde_json::from_value(v).unwrap_or_else(|e| {
            eprintln!("aineb-attack: agentic section: {e}");
            std::process::exit(2)
        }));
    // phase 20: service mode for the console (admin API; scheduled and on-demand rounds)
    if let Some(listen) = opt("--serve") {
        let rd = |k: &str| opt(k).map(|f| std::fs::read_to_string(&f).unwrap_or_else(|e| panic!("{f}: {e}")).trim().to_string());
        let token = rd("--token-file").unwrap_or_else(|| {
            eprintln!("aineb-attack: --serve needs --token-file");
            std::process::exit(2)
        });
        let sc = aineb_token::attackd::ServeCfg { listen, token, viewer: rd("--viewer-token-file"), allow_remote: a.iter().any(|x| x == "--allow-remote"), interval: opt("--interval").and_then(|v| v.parse().ok()).unwrap_or(0), history: opt("--history") };
        let h = aineb_token::attackd::AttackService::start(cfg, agentic, sc).unwrap_or_else(|e| {
            eprintln!("aineb-attack: {e}");
            std::process::exit(2)
        });
        println!("aineb-attack serving on {}", h.addr);
        loop {
            std::thread::park();
        }
    }
    let mut at = Attacker::new(cfg).unwrap_or_else(|e| {
        eprintln!("aineb-attack: {e}");
        std::process::exit(2)
    });
    let mut any_alert = false;
    let mut i = 0u64;
    let mut all = Vec::new();
    loop {
        let mut r = at.round();
        let mut coverage = serde_json::Value::Null;
        if let Some(ag) = &agentic {
            let (o, c) = at.agentic_round(ag);
            r.outcomes.extend(o);
            coverage = c;
        }
        let mut j = r.to_json();
        if !coverage.is_null() {
            j["injection_coverage"] = coverage;
        }
        let _ = Verdict::Denied;
        println!("{j}");
        all.push(j);
        for alert in r.alerts() {
            any_alert = true;
            if let Some(f) = opt("--alert-file") {
                if let Ok(mut fh) = std::fs::OpenOptions::new().create(true).append(true).open(&f) {
                    let _ = writeln!(fh, "{}", serde_json::json!({"ts": r.started, "alert": alert}));
                }
            }
            if let Some(cmd) = opt("--on-alert") {
                let _ = std::process::Command::new("sh").arg("-c").arg(&cmd).env("AINEB_ALERT", &alert).status();
            }
        }
        i += 1;
        if rounds != 0 && i >= rounds {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(interval));
    }
    if let Some(f) = opt("--report") {
        let _ = std::fs::write(&f, serde_json::to_string_pretty(&all).unwrap());
    }
    std::process::exit(if any_alert { 1 } else { 0 })
}
