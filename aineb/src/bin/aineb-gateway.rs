//! aineb-gateway <config.json>
use aineb_token::canary::hex;
use aineb_token::server::{Config, Secrets, Server};
use std::time::Duration;

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: aineb-gateway <config.json>");
        std::process::exit(2)
    });
    let cfg: Config = serde_json::from_str(&std::fs::read_to_string(&path).expect("cannot read config")).expect("invalid config");
    let sec = Secrets::from_dir(&cfg.secrets_dir).expect("cannot load secrets");
    let srv = Server::start(cfg, sec).unwrap_or_else(|e| {
        eprintln!("refusing to start: {e}");
        std::process::exit(1)
    });
    println!("aineb-gateway listening on {} (admin {}); audit public key {}", srv.addr, srv.admin_addr, hex(srv.audit_vk().as_bytes()));
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
