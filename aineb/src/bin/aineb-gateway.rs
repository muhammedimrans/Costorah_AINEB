//! aineb-gateway <config.json>
//! Management API on the admin port: /v1/... (see docs/management-api.md). Optional read-only token:
//! <secrets_dir>/viewer_token.txt (16+ characters).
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
    let viewer = Secrets::viewer_token_from_dir(&cfg.secrets_dir);
    let srv = Server::start(cfg, sec).unwrap_or_else(|e| {
        eprintln!("refusing to start: {e}");
        std::process::exit(1)
    });
    // phase 18: configuration applied through the management API is written back to this file
    srv.set_config_path(&path);
    srv.set_viewer_token(viewer);
    println!("aineb-gateway listening on {} (admin {}); audit public key {}", srv.addr, srv.admin_addr, hex(srv.audit_vk().as_bytes()));
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
