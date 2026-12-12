//! aineb-projects <config.json>
//! v2 projects service (docs/design/v2-projects.md, M1): projects, their people, route change requests, releases
//! and project keys, behind /v1/projects. Keep it on a private network, behind the console. See src/projects_svc.rs.
use aineb_token::projects_svc::{Svc, SvcConfig};

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: aineb-projects <config.json>");
        std::process::exit(2)
    });
    let cfg: SvcConfig = std::fs::read_to_string(&path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        .unwrap_or_else(|e| {
            eprintln!("aineb-projects: {path}: {e}");
            std::process::exit(2)
        });
    let run = Svc::new(cfg).and_then(|s| s.start()).unwrap_or_else(|e| {
        eprintln!("aineb-projects: {e}");
        std::process::exit(1)
    });
    println!("aineb-projects listening on {}", run.addr);
    loop {
        std::thread::park();
    }
}
