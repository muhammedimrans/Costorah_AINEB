//! aineb-hostd: the host agent for confinement (phase 20). See src/hostd.rs.
//!
//!   aineb-hostd <config.json> --token-file F [--viewer-token-file F]
//!   aineb-hostd <config.json> --once        print one scan as JSON and exit (no API)
//!
//! Run it as root (systemd: deploy/aineb-hostd.service) to see every user's processes.
use aineb_token::hostd::{read_secret, scan, HostAgent, HostdCfg};

fn die(m: &str) -> ! {
    eprintln!("aineb-hostd: {m}");
    std::process::exit(2)
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let opt = |k: &str| a.iter().position(|x| x == k).and_then(|i| a.get(i + 1)).cloned();
    let path = a.first().filter(|p| !p.starts_with("--")).unwrap_or_else(|| die("usage: aineb-hostd <config.json> --token-file F [--viewer-token-file F] | --once"));
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    let cfg: HostdCfg = serde_json::from_str(&text).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    if a.iter().any(|x| x == "--once") {
        let mut wl = aineb_token::discover::default_watchlist();
        wl.extend(cfg.watch.iter().cloned());
        let extra: Vec<_> = cfg.watch_ips.iter().map(|w| (w.host.clone(), w.ip)).collect();
        let ips = aineb_token::discover::resolve_watch(&wl, &extra, cfg.dns);
        let host = cfg.host_name.clone().unwrap_or_else(|| std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "host".into()));
        println!("{}", serde_json::to_string_pretty(&scan(&cfg, &ips, &host)).unwrap());
        return;
    }
    let token = opt("--token-file").map(|f| read_secret(&f).unwrap_or_else(|e| die(&e))).unwrap_or_else(|| die("--token-file is required"));
    let viewer = opt("--viewer-token-file").map(|f| read_secret(&f).unwrap_or_else(|e| die(&e)));
    let h = HostAgent::start(cfg, token, viewer).unwrap_or_else(|e| die(&e));
    println!("aineb-hostd serving on {}", h.addr);
    loop {
        std::thread::park();
    }
}
