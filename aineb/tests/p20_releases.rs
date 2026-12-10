//! Phase 20: releases. Every configuration that runs is a release (start-up, apply, rollback, signed bundle,
//! automatic rollback) with who, when, why and what changed. Rollback to a kept release; signed aineb-deploy bundles
//! through the API with anti-rollback, accepted even where plain apply is off; a watch window that puts the previous
//! release back when a new configuration breaks traffic. Writes results/phase20_releases_results.json.

mod support;
use aineb_token::canary::hex;
use aineb_token::{issue, Claims};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use support::*;

fn bundle(dir: &std::path::Path, cfg: &Value, sk: &SigningKey, version: u64) -> Value {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("gateway.json"), serde_json::to_vec_pretty(cfg).unwrap()).unwrap();
    aineb_token::deploy::sign_bundle(dir, sk, version).unwrap();
    json!({
        "manifest": std::fs::read_to_string(dir.join("manifest.json")).unwrap(),
        "signature": std::fs::read_to_string(dir.join("manifest.sig")).unwrap(),
        "files": {"gateway.json": STANDARD.encode(std::fs::read(dir.join("gateway.json")).unwrap())}
    })
}

#[test]
fn phase20_releases() {
    let mut o = Out::new();
    let svc = SigningKey::from_bytes(&[101; 32]);
    let rel_key = SigningKey::from_bytes(&[102; 32]);
    let other_key = SigningKey::from_bytes(&[103; 32]);
    let up = upstream();
    let mut cfg = base_cfg("p20", &hex(svc.verifying_key().as_bytes()), "svc", up.addr, None);
    cfg.management.release_pubkey = Some(hex(rel_key.verifying_key().as_bytes()));
    let gw = start_gw(cfg.clone());
    let a = {
        let sk = SigningKey::from_bytes(&[5; 32]);
        let t = now();
        let c = Claims { kid: 1, iss: "svc".into(), aud: "gw".into(), tenant: "acme".into(), agent: "spiffe://acme/agent/5".into(), human: "entra:h".into(), policy_class: 0, net_class: 0, risk: 0, cnf: sk.verifying_key().to_bytes(), iat: t, exp: t + 280, jti: rnd16() };
        Agent { token: issue(&svc, &c), sk }
    };
    let adm = |m: &str, p: &str, b: &Value| http_json(gw.admin, m, p, Some("adm"), b);
    let cur = || adm("GET", "/v1/config", &Value::Null).json();

    let g = "history";
    let r0 = adm("GET", "/v1/releases", &Value::Null).json();
    o.c(g, "H1", "the start-up configuration is release #1", r0["releases"].as_array().map(|a| a.len()) == Some(1) && r0["releases"][0]["source"] == "startup" && r0["release_key"] == true, r0["releases"][0].clone());
    let c0 = cur();
    let mut c1 = c0["config"].clone();
    c1["routes"].as_array_mut().unwrap().push(json!({"prefix": "/reports", "methods": ["GET"], "effect": "read"}));
    let ap = adm("POST", "/v1/config/apply", &json!({"config": c1, "if_version": c0["version"], "note": "finance asked for reports"}));
    let r1 = adm("GET", "/v1/releases", &Value::Null).json();
    let top = &r1["releases"][0];
    o.c(g, "H2", "an apply is release #2: who, why, what changed, previous version", ap.status == 200 && top["seq"] == 2 && top["actor"] == "admin" && top["note"] == "finance asked for reports" && top["changes"]["routes"]["added"][0] == "/reports" && top["previous"] == c0["version"], top.clone());
    let one = adm("GET", "/v1/releases/1", &Value::Null).json();
    o.c(g, "H3", "a kept release shows its configuration (password redacted) and how it differs from what runs now", one["compared_with_current"]["routes"]["removed"][0] == "/reports" && one["config"]["nonce_store"].is_object(), one["compared_with_current"].clone());

    let g = "rollback";
    let before = a.call(&gw, "GET", "/reports/q4", b"").status;
    let stale = adm("POST", "/v1/releases/1/rollback", &json!({"if_version": c0["version"]}));
    let same = adm("POST", "/v1/releases/2/rollback", &json!({"if_version": cur()["version"]}));
    let rb = adm("POST", "/v1/releases/1/rollback", &json!({"if_version": cur()["version"], "note": "reports leaked"}));
    let after = a.call(&gw, "GET", "/reports/q4", b"").status;
    let r2 = adm("GET", "/v1/releases", &Value::Null).json();
    o.c(g, "R1", "rollback needs the current version (409 when stale) and refuses the live release", stale.status == 409 && same.status == 409, (stale.status, same.status));
    o.c(g, "R2", "rollback puts release #1 back at once and is itself release #3", rb.status == 200 && before == 200 && after == 404 && r2["releases"][0]["source"] == "rollback" && r2["current_version"] == c0["version"], (before, after, r2["releases"][0]["note"].clone()));
    let viewer = {
        gw.srv.set_viewer_token(Some("viewer-token-0123456789".into()));
        http_json(gw.admin, "POST", "/v1/releases/2/rollback", Some("viewer-token-0123456789"), &json!({"if_version": cur()["version"]})).status
    };
    o.c(g, "R3", "the viewer cannot roll back", viewer == 403, viewer);

    let g = "signed";
    let dir = tmpdir("p20-bundle");
    let mut c2: Value = cur()["config"].clone();
    c2["nonce_store"]["password"] = Value::Null;
    c2["routes"].as_array_mut().unwrap().push(json!({"prefix": "/signed", "methods": ["GET"], "effect": "read"}));
    let forged = bundle(&dir, &c2, &other_key, 7);
    let fr = adm("POST", "/v1/releases/signed", &forged);
    o.c(g, "B1", "a bundle not signed by the release key is refused", fr.status == 400 && fr.text().contains("release key"), fr.text());
    let mut tampered = bundle(&dir, &c2, &rel_key, 7);
    let mut c2x = c2.clone();
    c2x["verbose_errors"] = json!(true);
    tampered["files"]["gateway.json"] = json!(STANDARD.encode(serde_json::to_vec_pretty(&c2x).unwrap()));
    let tr = adm("POST", "/v1/releases/signed", &tampered);
    o.c(g, "B2", "a bundle whose gateway.json was changed after signing is refused", tr.status == 400 && tr.text().contains("signed hash"), tr.text());
    let good = bundle(&dir, &c2, &rel_key, 7);
    let gr = adm("POST", "/v1/releases/signed", &good);
    let sig_live = a.call(&gw, "GET", "/signed/x", b"").status;
    let r3 = adm("GET", "/v1/releases", &Value::Null).json();
    o.c(g, "B3", "a correctly signed bundle is applied and recorded with its version", gr.status == 200 && sig_live == 200 && r3["releases"][0]["source"] == "signed" && r3["releases"][0]["signed_version"] == 7 && r3["max_signed_version"] == 7, (gr.status, sig_live));
    let replay = adm("POST", "/v1/releases/signed", &bundle(&dir, &c2, &rel_key, 6));
    let again = adm("POST", "/v1/releases/signed", &good);
    o.c(g, "B4", "anti-rollback: an older or the same signed version is refused (an old bundle cannot be replayed)", replay.status == 409 && again.status == 409, (replay.status, again.status));
    let mut extra = bundle(&dir, &c2, &rel_key, 8);
    extra["files"]["evil.sh"] = json!(STANDARD.encode(b"#!/bin/sh"));
    let er = adm("POST", "/v1/releases/signed", &extra);
    o.c(g, "B5", "a file not listed in the signed manifest is refused", er.status == 400 && er.text().contains("not listed"), er.text());
    gw.srv.stop();
    drop(gw);

    // restart: the history and the anti-rollback version survive; with plain apply off, only signed releases go
    let mut off = cfg.clone();
    off.management.config_apply = false;
    off.routes = serde_json::from_value(c2["routes"].clone()).unwrap();
    let gw2 = start_gw(off);
    let adm2 = |m: &str, p: &str, b: &Value| http_json(gw2.admin, m, p, Some("adm"), b);
    let r4 = adm2("GET", "/v1/releases", &Value::Null).json();
    let replay2 = adm2("POST", "/v1/releases/signed", &bundle(&dir, &c2, &rel_key, 7));
    o.c(g, "B6", "after a restart the history and the highest signed version are kept", r4["max_signed_version"] == 7 && r4["releases"].as_array().map(|a| a.len()) >= Some(5) && replay2.status == 409, (r4["max_signed_version"].clone(), replay2.status));
    let cur2 = adm2("GET", "/v1/config", &Value::Null).json();
    let plain = adm2("POST", "/v1/config/apply", &json!({"config": cur2["config"], "if_version": cur2["version"]}));
    let apply_rel = r4["releases"].as_array().unwrap().iter().find(|r| r["source"] == "apply").map(|r| r["seq"].clone()).unwrap();
    let rb_apply = adm2("POST", &format!("/v1/releases/{apply_rel}/rollback"), &json!({"if_version": cur2["version"]}));
    let mut c3 = c2.clone();
    c3["routes"].as_array_mut().unwrap().push(json!({"prefix": "/v9", "methods": ["GET"], "effect": "read"}));
    c3["management"]["config_apply"] = json!(false); // restart-only fields must match the running gateway
    let s9 = adm2("POST", "/v1/releases/signed", &bundle(&dir, &c3, &rel_key, 9));
    o.c(g, "B7", "with config_apply off: plain apply and rollback to an unsigned release are refused; a signed bundle goes", plain.status == 403 && rb_apply.status == 403 && s9.status == 200, (plain.status, rb_apply.status, s9.status));
    gw2.srv.stop();
    drop(gw2);

    let g = "auto";
    let mut acfg = cfg.clone();
    acfg.audit_dir = tmpdir("p20-auto").to_string_lossy().to_string();
    let gw3 = start_gw(acfg);
    let adm3 = |m: &str, p: &str, b: &Value| http_json(gw3.admin, m, p, Some("adm"), b);
    let c = adm3("GET", "/v1/config", &Value::Null).json();
    let mut broken = c["config"].clone();
    broken["routes"].as_array_mut().unwrap().retain(|r| r["prefix"] != "/files");
    let ap3 = adm3("POST", "/v1/config/apply", &json!({"config": broken, "if_version": c["version"], "watch_secs": 120, "note": "tidy routes"}));
    let w = adm3("GET", "/v1/releases", &Value::Null).json();
    let mut statuses = Vec::new();
    for _ in 0..24 {
        statuses.push(a.call(&gw3, "GET", "/files/report", b"").status);
    }
    let r5 = adm3("GET", "/v1/releases", &Value::Null).json();
    let back = a.call(&gw3, "GET", "/files/report", b"").status;
    o.c(g, "A1", "an apply with a watch window is watched", ap3.status == 200 && w["watching"]["back_to"] == 1, w["watching"].clone());
    o.c(g, "A2", "when half the requests fail (no route), the previous release is put back by itself", r5["releases"][0]["source"] == "auto_rollback" && r5["current_version"] == c["version"] && back == 200 && statuses.iter().filter(|s| **s == 404).count() >= 10, (r5["releases"][0]["note"].clone(), back));
    let ev = adm3("GET", "/v1/events?kind=admin", &Value::Null).json();
    o.c(g, "A3", "the automatic rollback is an administrator event (and in the audit log)", ev["events"].as_array().unwrap().iter().any(|e| e["decision"] == "release.auto_rollback"), ev["events"].as_array().map(|a| a.len()));
    let c4 = adm3("GET", "/v1/config", &Value::Null).json();
    let mut fine = c4["config"].clone();
    fine["verbose_errors"] = json!(true);
    let ap4 = adm3("POST", "/v1/config/apply", &json!({"config": fine, "if_version": c4["version"], "watch_secs": 60}));
    for _ in 0..25 {
        let _ = a.call(&gw3, "GET", "/files/report", b"");
    }
    let r6 = adm3("GET", "/v1/releases", &Value::Null).json();
    o.c(g, "A4", "a healthy release under watch stays", ap4.status == 200 && r6["releases"][0]["source"] == "apply" && r6["watching"]["failures"] == 0, r6["watching"].clone());
    let badw = adm3("POST", "/v1/config/apply", &json!({"config": fine, "if_version": r6["current_version"], "watch_secs": 5}));
    o.c(g, "A5", "watch_secs outside 10..3600 is refused", badw.status == 400, badw.status);
    let c7 = adm3("GET", "/v1/config", &Value::Null).json();
    let n7 = adm3("GET", "/v1/releases", &Value::Null).json()["releases"].as_array().map(|a| a.len());
    let same = adm3("POST", "/v1/config/apply", &json!({"config": c7["config"], "if_version": c7["version"]})).json();
    let n8 = adm3("GET", "/v1/releases", &Value::Null).json()["releases"].as_array().map(|a| a.len());
    o.c(g, "A6", "applying the live configuration again changes nothing and records no release", same["unchanged"] == true && n7 == n8, (same["unchanged"].clone(), n7, n8));

    let g = "startup";
    std::fs::write(format!("{}/releases/index.json", cfg.audit_dir), b"{not json").unwrap();
    let e = aineb_token::server::Server::start(cfg.clone(), aineb_token::server::Secrets { audit_sk: [51; 32], mac_key: [52; 32], canary_key: [53; 32], honey_key: [54; 32], admin_token: "adm".into() }).err();
    o.c(g, "S1", "a release index that cannot be read stops the start (the anti-rollback version must not be lost)", e.as_deref().is_some_and(|m| m.contains("index.json")), e);
    let mut badk = cfg.clone();
    badk.management.release_pubkey = Some("zz".into());
    badk.audit_dir = tmpdir("p20-badk").to_string_lossy().to_string();
    let e2 = aineb_token::server::Server::start(badk, aineb_token::server::Secrets { audit_sk: [51; 32], mac_key: [52; 32], canary_key: [53; 32], honey_key: [54; 32], admin_token: "adm".into() }).err();
    o.c(g, "S2", "a malformed release key stops the start", e2.as_deref().is_some_and(|m| m.contains("release_pubkey")), e2);

    let (p, t) = o.save("phase20_releases_results.json", "Phase 20 releases: history, rollback, signed bundles, automatic rollback");
    assert_eq!(p, t);
}
