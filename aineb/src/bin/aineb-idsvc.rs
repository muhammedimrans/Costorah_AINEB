//! aineb-idsvc <config.json>
//! The identity service: turns (a human's delegated OIDC access token + an agent's SPIFFE JWT-SVID + proof that the
//! agent holds a key) into an AINEB token, if an explicit grant allows that human to delegate to that agent.
//! POST /token (RFC 8693 token exchange, form-encoded), GET /healthz. See src/idsvc.rs.
//! Phase 18: with a `management` section, group grants, a grants file and an admin API (/v1/grants, /v1/people,
//! /v1/events). See src/idmgmt.rs and docs/management-api.md.
//! v2 (M4): with a `projects` section, passes for a project's agents only for its members (signed project table).
//! Phase 15: with a `lifecycle.ssf` section, POST /ssf/events (RFC 8935 push) and GET /ssf/status. See src/ssf.rs.
use aineb_token::idsvc::{IdSvc, IdSvcConfig, IdSvcExt, IdSvcLifecycle};
use ed25519_dalek::SigningKey;

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: aineb-idsvc <config.json>");
        std::process::exit(2)
    });
    let cfg: IdSvcConfig = serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))).unwrap_or_else(|e| panic!("{path}: {e}"));
    let seed = std::fs::read_to_string(&cfg.signing_key_file).unwrap_or_else(|e| panic!("{}: {e}", cfg.signing_key_file));
    let seed = seed.trim();
    assert_eq!(seed.len(), 64, "signing key file must hold 64 hex chars (aineb-tool keygen)");
    let mut sk = [0u8; 32];
    for i in 0..32 {
        sk[i] = u8::from_str_radix(&seed[2 * i..2 * i + 2], 16).expect("hex");
    }
    // phase 14: optional "phase14" section (resource indicators, Biscuit delegation, ID-JAG)
    let ext: IdSvcExt = serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&path).unwrap())
        .ok()
        .and_then(|v| v.get("phase14").cloned())
        .map(|v| serde_json::from_value(v).unwrap_or_else(|e| panic!("{path}: phase14: {e}")))
        .unwrap_or_default();
    // phase 15: optional "lifecycle" section (Shared Signals receiver: CAEP / RISC events from the IdP)
    let lc: IdSvcLifecycle = serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&path).unwrap())
        .ok()
        .and_then(|v| v.get("lifecycle").cloned())
        .map(|v| serde_json::from_value(v).unwrap_or_else(|e| panic!("{path}: lifecycle: {e}")))
        .unwrap_or_default();
    // phase 18: optional "management" section (group grants, grants file, admin API)
    let mg: Option<aineb_token::idmgmt::IdSvcMgmtCfg> = serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&path).unwrap())
        .ok()
        .and_then(|v| v.get("management").cloned())
        .map(|v| serde_json::from_value(v).unwrap_or_else(|e| panic!("{path}: management: {e}")));
    // v2 (M4): optional "projects" section (passes for a project's agents only for its members)
    let pj: Option<aineb_token::idsvc::IdSvcProjectsCfg> = serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&path).unwrap())
        .ok()
        .and_then(|v| v.get("projects").cloned())
        .map(|v| serde_json::from_value(v).unwrap_or_else(|e| panic!("{path}: projects: {e}")));
    let svc = IdSvc::start_projects(cfg, SigningKey::from_bytes(&sk), ext, lc, mg, pj).unwrap_or_else(|e| {
        eprintln!("aineb-idsvc: {e}");
        std::process::exit(1)
    });
    match svc.admin_addr {
        Some(a) => println!("aineb-idsvc listening on {} (admin {a})", svc.addr),
        None => println!("aineb-idsvc listening on {}", svc.addr),
    }
    loop {
        std::thread::park();
    }
}
