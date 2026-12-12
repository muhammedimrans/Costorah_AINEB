//! v2 M4: SaaS-platform agents (Copilot Studio / Agentforce shaped OAuth tokens) in a project. They have no SPIFFE
//! ID, so the gateway's platform configuration names their project; they then see only that project's routes, and
//! only the routes that admit their tier (`platform_tiers`). Writes results/v2_platform_projects_results.json.

mod support;
use aineb_token::canary::hex;
use aineb_token::projects::{route_risk, sign_bundle, valid_route, Decision, Effect, ProjectBundle, ProjectRoute, Risk, WafMode};
use aineb_token::projects_gw::ProjectsCfg;
use aws_lc_rs::rsa::{KeyPair as RsaKey, KeySize};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use support::*;

const COPILOT: &str = "https://login.microsoftonline.com/aaaa-bbbb/v2.0";
const AUD: &str = "api://aineb-gateway";

fn pr(prefix: &str, tiers: &[&str], upstream: &str) -> ProjectRoute {
    ProjectRoute { platform_tiers: tiers.iter().map(|t| t.to_string()).collect(), prefix: prefix.into(), methods: vec!["GET".into()], effect: Effect::Read, upstream: upstream.into(), rule: Decision::Allow, response_untrusted: false, waf: WafMode::Off, rate_per_agent: 1000, tls: false }
}

#[test]
fn v2_platform_projects() {
    let mut o = Out::new();
    let dir = tmpdir("v2-platform");
    let _ = std::fs::remove_dir_all(dir.join("gw-projects"));
    let ms = RsaKey::generate(KeySize::Rsa2048).unwrap();
    let msf = wfile(&dir, "ms.json", json!({"keys": [rsa_jwk(&ms, "ms1")]}).to_string().as_bytes());
    let svc = SigningKey::from_bytes(&[61; 32]);
    let rel = SigningKey::from_bytes(&[62; 32]);
    let (u0, fin_up) = (upstream(), upstream());
    let mut cfg = base_cfg("v2plat", &hex(svc.verifying_key().as_bytes()), "svc", u0.addr, None);
    cfg.verbose_errors = true;
    cfg.projects = Some(ProjectsCfg { release_pubkey: hex(rel.verifying_key().as_bytes()), state_dir: dir.join("gw-projects").to_string_lossy().into(), baseline: serde_json::from_value(json!({"allow_private_upstreams": ["127.0.0.1/32"]})).unwrap(), refuse_unassigned: true, upstream_ca_file: None });
    cfg.platform = Some(
        serde_json::from_value(json!({
            "public_base": "https://gw.acme.test", "rate_per_min": 100,
            "issuers": [{"name": "copilot", "issuer": COPILOT, "audience": AUD, "algs": ["RS256"], "keys": {"file": msf}, "human_claim": "oid", "human_prefix": "entra", "dpop": "optional", "source_cidrs": ["127.0.0.0/8"],
                "agents": {
                    "app-fin": {"agent": "platform:copilot:fin-helper", "tenant": "acme", "project": "finance"},
                    "app-loose": {"agent": "platform:copilot:loose", "tenant": "acme"}}}]
        }))
        .unwrap(),
    );
    // a gateway-wide route that admits platform agents: a project's agent must never fall through to it
    cfg.routes.push(route("/legacy", &["GET"], "read"));
    cfg.route_policies = vec![serde_json::from_value(json!({"prefix": "/legacy", "allow_tiers": ["bearer"]})).unwrap()];
    let gw = start_gw(cfg);
    let fu = fin_up.addr.to_string();
    let fin = ProjectBundle { v: 1, project: "finance".into(), seq: 1, agent_prefix: "spiffe://acme/agent/finance/".into(), active: true, routes: vec![pr("/files", &["bearer"], &fu), pr("/ledger", &[], &fu)], approvers: vec![], rate_per_project: 1000, issued_at: now() };
    let r = http_json(gw.admin, "POST", "/v1/projects/release", Some("adm"), &serde_json::to_value(sign_bundle(&rel, &fin)).unwrap());
    let t = now() as i64;
    let tok = |azp: &str| rsa_jwt(&ms, "ms1", &json!({"iss": COPILOT, "aud": AUD, "azp": azp, "oid": "alice-oid", "iat": t - 5, "exp": t + 1800, "jti": format!("j-{}", hex(&rnd16()))}));
    let get = |azp: &str, path: &str| raw(gw.addr, &build("GET", path, &[("authorization".into(), format!("Bearer {}", tok(azp)))], b"", true, "application/json"));

    let g = "platform";
    let before = fin_up.seen.lock().unwrap().len();
    let a = get("app-fin", "/files/q3");
    let reached = fin_up.seen.lock().unwrap().len() > before;
    o.c(g, "P1", "a platform agent configured in finance reaches finance's route that admits its tier, at finance's upstream", r.status == 200 && a.status == 200 && reached, (r.status, a.status, reached));
    let b = get("app-fin", "/ledger/x");
    o.c(g, "P2", "a finance route that lists no platform tier refuses it", b.status == 403 && b.json()["error"] == "tier_not_allowed", (b.status, b.text()));
    let c = get("app-fin", "/legacy/x");
    let c0 = u0.seen.lock().unwrap().len();
    o.c(g, "P3", "it never falls through to a gateway-wide route, even one that admits its tier", c.status == 404 && c0 == 0, (c.status, c.text(), c0));
    let d = get("app-loose", "/files/q3");
    o.c(g, "P4", "a platform agent in no project is refused (refuse_unassigned)", d.status == 403 && d.json()["error"] == "no_project", (d.status, d.text()));
    let ev = http_json(gw.admin, "GET", "/v1/events?project=finance&limit=50", Some("adm"), &Value::Null).json();
    let tagged = ev["events"].as_array().is_some_and(|e| e.iter().any(|x| x["agent"] == "platform:copilot:fin-helper" && x["project"] == "finance"));
    o.c(g, "P5", "its decisions are recorded under the project", tagged, ev["events"].as_array().map(|e| e.len()));
    let archived = ProjectBundle { seq: 2, active: false, ..fin.clone() };
    http_json(gw.admin, "POST", "/v1/projects/release", Some("adm"), &serde_json::to_value(sign_bundle(&rel, &archived)).unwrap());
    let e = get("app-fin", "/files/q3");
    o.c(g, "P6", "archiving the project stops its platform agents too", e.status == 403 && e.json()["error"] == "project_archived", (e.status, e.text()));

    let g = "rules";
    let base = pr("/files", &[], &fu);
    let risks = (route_risk(Some(&base), Some(&pr("/files", &["dpop"], &fu)), false), route_risk(Some(&base), Some(&pr("/files", &["bearer"], &fu)), false), route_risk(Some(&pr("/files", &["dpop", "bearer"], &fu)), Some(&base), false));
    o.c(g, "R1", "admitting dpop loosens, admitting bearer is high risk, removing tiers tightens; unknown tiers are refused", risks == (Risk::Loosens, Risk::High, Risk::Tightens) && valid_route(&pr("/x", &["magic"], &fu)).is_err(), risks);
    let bad = serde_json::from_value::<aineb_token::platform::PlatformCfg>(json!({"public_base": "https://x", "issuers": [{"name": "c", "issuer": COPILOT, "audience": AUD, "algs": ["RS256"], "keys": {"file": "x"}, "human_claim": "oid", "agents": {"a": {"agent": "platform:c:a", "tenant": "acme", "project": "Not A Project"}}}]})).map(|c| aineb_token::platform::Platform::new(&c).err());
    o.c(g, "R2", "a platform agent's project must be a valid project id", matches!(&bad, Ok(Some(e)) if e.contains("project")), format!("{bad:?}"));

    let (p, t) = o.save("v2_platform_projects_results.json", "v2 M4: platform (SaaS) agents in a project");
    assert_eq!(p, t, "all checks pass");
}
