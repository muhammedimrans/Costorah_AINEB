//! Phase 17 regression: the audit export after a gateway restart. Found by the multi-host soak (MH11): each gateway
//! process starts a new hash chain (seq 1) appended to the same files, and `/audit/export` used to return every
//! checkpoint in checkpoints.jsonl, including those an earlier process signed over ITS chain. After a restart past a
//! checkpoint, an intact log then failed verification. The export now carries only this process's checkpoints.
//! Writes results/phase17_audit_restart_results.json.

mod support;
use aineb_token::audit::{verify_log, Record, SignedCheckpoint};
use aineb_token::canary::hex;
use aineb_token::{issue, Claims};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::Value;
use support::*;

#[test]
fn phase17_audit_restart() {
    let mut o = Out::new();
    let g = "audit";
    let svc = SigningKey::from_bytes(&[71; 32]);
    let up = upstream();
    let mut cfg = base_cfg("ar", &hex(svc.verifying_key().as_bytes()), "svc", up.addr, None);
    cfg.checkpoint_every = 50;
    let dir = cfg.audit_dir.clone();
    let agent = |n: u8| {
        let sk = SigningKey::from_bytes(&[n; 32]);
        let t = now();
        let c = Claims { kid: 1, iss: "svc".into(), aud: "gw".into(), tenant: "acme".into(), agent: format!("spiffe://t/agent/{n}"), human: "entra:h".into(), policy_class: 0, net_class: 0, risk: 0, cnf: sk.verifying_key().to_bytes(), iat: t, exp: t + 200, jti: rnd16() };
        Agent { token: issue(&svc, &c), sk }
    };
    let export = |gw: &Gw| -> (Vec<Record>, Vec<SignedCheckpoint>, VerifyingKey) {
        let pk = gw_admin(gw, "GET", "/audit/pubkey").json();
        let ex = gw_admin(gw, "GET", "/audit/export").json();
        let vk = VerifyingKey::from_bytes(&aineb_token::tlog::unhex32(pk["pubkey"].as_str().unwrap()).unwrap()).unwrap();
        (serde_json::from_value(ex["records"].clone()).unwrap(), serde_json::from_value(ex["checkpoints"].clone()).unwrap(), vk)
    };

    // first process: 120 requests (two checkpoints at 50 and 100, a third forced by the export)
    let gw1 = start_gw(cfg.clone());
    let a = agent(1);
    let ok1 = (0..120).all(|_| a.call(&gw1, "GET", "/files/x", b"").status == 200);
    let (r1, c1, vk) = export(&gw1);
    let v1 = verify_log(&vk, &r1, &c1);
    gw1.srv.stop();
    drop(gw1);

    // second process, same audit directory: a new chain
    let gw2 = start_gw(cfg.clone());
    let b = agent(2);
    let ok2 = (0..30).all(|_| b.call(&gw2, "GET", "/files/y", b"").status == 200);
    let (r2, c2, vk2) = export(&gw2);
    let v2 = verify_log(&vk2, &r2, &c2);
    let all_file_cps: Vec<SignedCheckpoint> = std::fs::read_to_string(format!("{dir}/checkpoints.jsonl")).unwrap().lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let old_way = verify_log(&vk2, &r2, &all_file_cps);
    let lines: Vec<Value> = std::fs::read_to_string(format!("{dir}/audit.jsonl")).unwrap().lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let segments = lines.iter().filter(|r| r["seq"] == 1).count();

    o.c(g, "AR1", "first process: its export (records + its checkpoints) verifies", ok1 && v1.is_ok() && c1.len() >= 2, (r1.len(), c1.len(), format!("{v1:?}")));
    o.c(g, "AR2", "after a restart on the same audit directory past a checkpoint, the new process's export verifies (only its own checkpoints)", ok2 && v2.is_ok() && !c2.is_empty() && c2.iter().all(|c| c.cp.size <= r2.len() as u64), (r2.len(), c2.len(), format!("{v2:?}")));
    o.c(g, "AR3", "the bug this guards against: the new records checked against EVERY checkpoint in the file fail (the earlier process's checkpoints sign another chain)", old_way.is_err(), format!("{old_way:?}"));
    o.c(g, "AR4", "nothing is lost on disk: the file holds both chains (two segments starting at seq 1) and all checkpoints", segments == 2 && all_file_cps.len() == c1.len() + c2.len(), (segments, all_file_cps.len()));
    let (p, t) = o.save("phase17_audit_restart_results.json", "Phase 17 audit export after restart (regression found by the soak)");
    assert_eq!(p, t);
}
