//! Phase 16: agents inside SaaS platforms (Copilot Studio / Agentforce shaped) reaching MCP tools through the
//! gateway with the platform's own OAuth tokens, in the DPoP and bearer tiers, and every refusal path.
//! Writes results/phase16_platform_results.json.

mod support;
use aineb_token::canary::hex;
use aineb_token::platform::{in_cidr, make_dpop_es256};
use aineb_token::revocation::{Ra, K_AGENT};
use aineb_token::server::*;
use aineb_token::{issue, Claims};
use aws_lc_rs::rsa::{KeyPair as RsaKey, KeySize};
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::io::Write;
use std::net::TcpStream;
use std::time::Duration;
use support::*;

const COPILOT: &str = "https://login.microsoftonline.com/aaaa-bbbb/v2.0";
const STRICT: &str = "https://login.microsoftonline.com/strict-tenant/v2.0";
const AGENTFORCE: &str = "https://login.salesforce.test";
const AUD: &str = "api://aineb-gateway";
const BASE: &str = "https://gw.acme.test";

fn rpc(name: &str, args: Value) -> Vec<u8> {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}).to_string().into_bytes()
}
fn call(gw: &Gw, method: &str, target: &str, hdrs: &[(String, String)], body: &[u8]) -> Resp {
    raw(gw.addr, &build(method, target, hdrs, body, true, "application/json"))
}
fn bearer(t: &str) -> Vec<(String, String)> {
    vec![("authorization".into(), format!("Bearer {t}"))]
}
fn dpop_hdrs(t: &str, proof: &str) -> Vec<(String, String)> {
    vec![("authorization".into(), format!("DPoP {t}")), ("dpop".into(), proof.into())]
}
fn txn_claims(up: &Upstream) -> Value {
    let seen = up.seen.lock().unwrap();
    let Some((_, h, _)) = seen.last() else { return Value::Null };
    let Some((_, t)) = h.iter().find(|(k, _)| k == "txn-token") else { return Value::Null };
    serde_json::from_slice(&B64.decode(t.split('.').nth(1).unwrap_or("")).unwrap_or_default()).unwrap_or(Value::Null)
}

#[test]
fn phase16_platform() {
    let mut o = Out::new();
    let dir = tmpdir("platform");
    let ms = RsaKey::generate(KeySize::Rsa2048).unwrap();
    let sf = RsaKey::generate(KeySize::Rsa2048).unwrap();
    let jwks = |k: &RsaKey, kid: &str, n: &str| wfile(&dir, n, json!({"keys": [rsa_jwk(k, kid)]}).to_string().as_bytes());
    let (msf, sff) = (jwks(&ms, "ms1", "ms.json"), jwks(&sf, "sf1", "sf.json"));
    let ra = Ra::start(SigningKey::from_bytes(&[31u8; 32]), Duration::from_millis(50));
    let up = upstream();
    let svc = SigningKey::from_bytes(&[11u8; 32]);
    let mut cfg = base_cfg("p16-plat", &hex(svc.verifying_key().as_bytes()), "idp", up.addr, Some(RevCfg { ra_addr: ra.addr.to_string(), ra_pubkey: hex(ra.vk().as_bytes()), stale_ms: 3000, ..Default::default() }));
    cfg.verbose_errors = true;
    cfg.txn = Some(TxnCfg { key_file: wfile(&dir, "txn.hex", hex(&[71u8; 32]).as_bytes()), kid: "txn-1".into(), ttl_secs: 30, audience: "svc-tools".into(), legacy_headers: false });
    let platform: Value = json!({
        "public_base": BASE,
        "rate_per_min": 20,
        "issuers": [
            {"name": "copilot", "issuer": COPILOT, "audience": AUD, "algs": ["RS256"], "keys": {"file": msf}, "human_claim": "oid", "human_prefix": "entra", "dpop": "optional", "source_cidrs": ["127.0.0.0/8"],
             "agents": {
                "app-hr": {"agent": "platform:copilot:hr-helper", "tenant": "acme", "tools": ["echo", "fetch_page", "transfer"]},
                "app-ops": {"agent": "platform:copilot:ops-bot", "tenant": "acme", "sponsor": "entra:ops-lead-oid"},
                "app-burst": {"agent": "platform:copilot:burst", "tenant": "acme"},
                "app-other": {"agent": "platform:copilot:other-tenant", "tenant": "globex"}}},
            {"name": "copilot-strict", "issuer": STRICT, "audience": AUD, "algs": ["RS256"], "keys": {"file": msf}, "human_claim": "oid", "human_prefix": "entra", "source_cidrs": ["10.0.0.0/8"],
             "agents": {"app-hr": {"agent": "platform:strict:hr", "tenant": "acme"}}},
            {"name": "agentforce", "issuer": AGENTFORCE, "audience": AUD, "algs": ["RS256"], "keys": {"file": sff}, "client_claims": ["client_id"], "human_claim": "sub", "human_prefix": "sfdc", "dpop": "required",
             "agents": {"sf-agent": {"agent": "platform:agentforce:case-bot", "tenant": "acme"}}}
        ]
    });
    cfg.platform = Some(serde_json::from_value(platform.clone()).unwrap());
    let pol = |prefix: &str, tiers: &[&str], mcp: Option<Value>| -> RoutePolicy {
        let mut v = json!({"prefix": prefix, "allow_tiers": tiers});
        if let Some(m) = mcp {
            v["mcp"] = m;
        }
        serde_json::from_value(v).unwrap()
    };
    let mcp = json!({"tools": [
        {"name": "echo", "args": {"text": {"type": "string", "max_len": 5000}}},
        {"name": "fetch_page"},
        {"name": "transfer", "effect": "money", "args": {"amount": {"type": "number", "min": 0, "max": 1000}}},
        {"name": "delete_repo", "effect": "write_irreversible"}
    ]});
    cfg.route_policies = vec![pol("/mcp", &["dpop", "bearer"], Some(mcp.clone())), pol("/files", &["dpop"], None)];
    cfg.mcp = Some(serde_json::from_value(json!({"pin_file": dir.join("pins.json").to_string_lossy(), "public_base": BASE})).unwrap());
    let gw = start_gw(cfg.clone());
    let g = "tiers";
    let t = now() as i64;
    let ms_tok = |iss: &str, azp: &str, oid: Option<&str>, extra: Value| {
        let mut c = json!({"iss": iss, "aud": AUD, "azp": azp, "iat": t - 5, "exp": t + 1800, "jti": format!("jti-{}", hex(&rnd16()))});
        if let Some(u) = oid {
            c["oid"] = json!(u);
        }
        if let Value::Object(m) = extra {
            for (k, v) in m {
                c[&k] = v;
            }
        }
        rsa_jwt(&ms, "ms1", &c)
    };
    // MCP tools must be listed (pinned) before they can be called
    let listed = call(&gw, "POST", "/mcp", &bearer(&ms_tok(COPILOT, "app-hr", Some("alice-oid"), json!({}))), &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string().into_bytes());

    // ---- bearer tier
    let hr = ms_tok(COPILOT, "app-hr", Some("alice-oid"), json!({}));
    let r = call(&gw, "POST", "/mcp", &bearer(&hr), &rpc("echo", json!({"text": "hello"})));
    let tc = txn_claims(&up);
    o.c(g, "SA1", "bearer tier: a Copilot-Studio-shaped delegated token calls an MCP tool; the upstream's transaction token names the agent, alice, and tier platform-bearer", listed.status == 200 && r.status == 200 && tc["req_wl"] == "platform:copilot:hr-helper" && tc["sub"] == "entra:alice-oid" && tc["tctx"]["tier"] == "platform-bearer" && tc["tctx"]["untrusted_input_seen"] == true, (listed.status, r.status, &tc["sub"], &tc["tctx"]));
    let (r1, r2) = (call(&gw, "GET", "/files/a", &bearer(&hr), b""), call(&gw, "POST", "/notes", &bearer(&hr), b"{}"));
    o.c(g, "SA2", "routes admit tiers explicitly: bearer refused on a DPoP-only route and on a route that lists no tier (403 tier_not_allowed)", r1.status == 403 && r1.json()["error"] == "tier_not_allowed" && r2.status == 403, (r1.status, r2.status));
    let strict = ms_tok(STRICT, "app-hr", Some("alice-oid"), json!({}));
    let rs = call(&gw, "POST", "/mcp", &bearer(&strict), &rpc("echo", json!({"text": "x"})));
    o.c(g, "SA3", "bearer from outside the platform's egress ranges: 401 SourceNotPlatformEgress", rs.status == 401 && rs.text().contains("SourceNotPlatformEgress"), rs.text());
    let rm = call(&gw, "POST", "/mcp", &bearer(&hr), &rpc("transfer", json!({"amount": 50})));
    o.c(g, "SA4", "a money action by a platform agent needs a human approval even on a clean session (the session starts tainted)", rm.status == 403 && rm.json()["error"] == "approval_required", (rm.status, rm.json()["error"].clone()));
    let rd = call(&gw, "POST", "/mcp", &bearer(&hr), &rpc("echo", json!({"text": "key AKIAIOSFODNN7EXAMPLE"})));
    o.c(g, "SA5", "data-loss prevention is at least block for platform agents (route has no dlp setting)", rd.status == 403 && rd.json()["error"] == "dlp_blocked", (rd.status, rd.json()));
    let rt = call(&gw, "POST", "/mcp", &bearer(&hr), &rpc("delete_repo", json!({})));
    o.c(g, "SA6", "per-agent tool allow-list: delete_repo is allowed by the route but not for this agent (403 platform_tool_not_allowed)", rt.status == 403 && rt.text().contains("platform_tool_not_allowed"), rt.text());

    // ---- DPoP tier
    let g = "dpop";
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let (_, jkt) = make_dpop_es256(&key, "GET", "x", "x", "x", now());
    let sf_tok = |client: &str, sub: &str, cnf: Option<&str>| {
        let mut c = json!({"iss": AGENTFORCE, "aud": AUD, "client_id": client, "sub": sub, "iat": t - 5, "exp": t + 1800, "jti": format!("sf-{}", hex(&rnd16()))});
        if let Some(j) = cnf {
            c["cnf"] = json!({"jkt": j});
        }
        rsa_jwt(&sf, "sf1", &c)
    };
    let at = sf_tok("sf-agent", "005xx-bob", Some(&jkt));
    let proof = |m: &str, path: &str, tok: &str, k: &EcdsaKeyPair, iat: u64| make_dpop_es256(k, m, &format!("{BASE}{path}"), tok, &hex(&rnd16()), iat).0;
    let p1 = proof("GET", "/files/x", &at, &key, now());
    let r = call(&gw, "GET", "/files/x", &dpop_hdrs(&at, &p1), b"");
    let r_replay = call(&gw, "GET", "/files/x", &dpop_hdrs(&at, &p1), b"");
    o.c(g, "SD1", "DPoP tier: an Agentforce-shaped token bound to a key (cnf.jkt) plus a fresh proof works on the DPoP-only route; the same proof again is a replay (401)", r.status == 200 && r_replay.status == 401 && r_replay.text().contains("DpopReplay"), (r.status, r_replay.text()));
    let checks = [
        ("other URL", call(&gw, "GET", "/files/y", &dpop_hdrs(&at, &proof("GET", "/files/x", &at, &key, now())), b"")),
        ("other method", call(&gw, "GET", "/files/x", &dpop_hdrs(&at, &proof("POST", "/files/x", &at, &key, now())), b"")),
        ("proof for another token", call(&gw, "GET", "/files/x", &dpop_hdrs(&at, &proof("GET", "/files/x", &sf_tok("sf-agent", "005xx-bob", Some(&jkt)), &key, now())), b"")),
        ("stolen token, thief's own key", {
            let thief = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
            call(&gw, "GET", "/files/x", &dpop_hdrs(&at, &proof("GET", "/files/x", &at, &thief, now())), b"")
        }),
        ("stale proof", call(&gw, "GET", "/files/x", &dpop_hdrs(&at, &proof("GET", "/files/x", &at, &key, now() - 300)), b"")),
        ("no proof", call(&gw, "GET", "/files/x", &[("authorization".into(), format!("DPoP {at}"))], b"")),
        ("DPoP-bound token sent as Bearer", call(&gw, "GET", "/files/x", &bearer(&at), b"")),
        ("Bearer to a DPoP-required platform", call(&gw, "POST", "/mcp", &bearer(&sf_tok("sf-agent", "005xx-bob", None)), &rpc("echo", json!({"text": "x"})))),
    ];
    let bad: Vec<(&str, u16, String)> = checks.iter().filter(|(_, r)| r.status != 401).map(|(n, r)| (*n, r.status, r.text())).collect();
    o.c(g, "SD2", "DPoP refusals (401 each): proof for another URL / method / token, thief's key, stale proof, no proof, DPoP-bound token as bearer, bearer where DPoP is required", bad.is_empty(), (&bad, checks.iter().map(|(n, r)| format!("{n}: {}", r.json()["code"])).collect::<Vec<_>>()));
    let tampered = {
        let p = proof("GET", "/files/x", &at, &key, now());
        let mut parts: Vec<String> = p.split('.').map(String::from).collect();
        let mut c: Value = serde_json::from_slice(&B64.decode(&parts[1]).unwrap()).unwrap();
        c["htu"] = json!(format!("{BASE}/files/z"));
        parts[1] = B64.encode(c.to_string());
        parts.join(".")
    };
    let rtp = call(&gw, "GET", "/files/z", &dpop_hdrs(&at, &tampered), b"");
    o.c(g, "SD3", "a proof whose claims were edited after signing: 401 (signature)", rtp.status == 401 && rtp.text().contains("signature"), rtp.text());
    // where DPoP is optional, a token bound to a key must still never be accepted as a bearer token (RFC 9449 §7.1)
    let bound_ms = ms_tok(COPILOT, "app-hr", Some("alice-oid"), json!({"cnf": {"jkt": jkt}}));
    let rb = call(&gw, "POST", "/mcp", &bearer(&bound_ms), &rpc("echo", json!({"text": "x"})));
    let pb = proof("POST", "/mcp", &bound_ms, &key, now());
    let rbd = call(&gw, "POST", "/mcp", &dpop_hdrs(&bound_ms, &pb), &rpc("echo", json!({"text": "x"})));
    o.c(g, "SD4", "DPoP optional: a key-bound token used as Bearer is refused (DpopBoundTokenAsBearer); the same token with its proof works in the dpop tier", rb.status == 401 && rb.text().contains("DpopBoundTokenAsBearer") && rbd.status == 200 && txn_claims(&up)["tctx"]["tier"] == "platform-dpop", (rb.text(), rbd.status));

    // ---- identity of platform agents
    let g = "identity";
    let app_only = ms_tok(COPILOT, "app-ops", None, json!({}));
    let r = call(&gw, "POST", "/mcp", &bearer(&app_only), &rpc("echo", json!({"text": "x"})));
    let tc = txn_claims(&up);
    let r2 = call(&gw, "POST", "/mcp", &bearer(&ms_tok(COPILOT, "app-hr", None, json!({}))), &rpc("echo", json!({"text": "x"})));
    o.c(g, "SI1", "app-only token: the configured sponsor is the accountable human; an app-only token for an agent with no sponsor is refused (NoAccountableHuman)", r.status == 200 && tc["sub"] == "entra:ops-lead-oid" && r2.status == 401 && r2.text().contains("NoAccountableHuman"), (r.status, &tc["sub"], r2.text()));
    let other_rsa = RsaKey::generate(KeySize::Rsa2048).unwrap();
    let hs = format!("{}.{}.", B64.encode(json!({"alg": "none"}).to_string()), B64.encode(json!({"iss": COPILOT, "aud": AUD, "azp": "app-hr", "oid": "alice-oid", "iat": t, "exp": t + 600}).to_string()));
    let cases = [
        ("unknown client", ms_tok(COPILOT, "app-unknown", Some("alice-oid"), json!({}))),
        ("unknown issuer", rsa_jwt(&ms, "ms1", &json!({"iss": "https://evil.test", "aud": AUD, "azp": "app-hr", "oid": "a", "iat": t, "exp": t + 600}))),
        ("wrong audience", rsa_jwt(&ms, "ms1", &json!({"iss": COPILOT, "aud": "api://other", "azp": "app-hr", "oid": "a", "iat": t, "exp": t + 600}))),
        ("forged signature", rsa_jwt(&other_rsa, "ms1", &json!({"iss": COPILOT, "aud": AUD, "azp": "app-hr", "oid": "a", "iat": t, "exp": t + 600}))),
        ("alg none", hs),
        ("expired", rsa_jwt(&ms, "ms1", &json!({"iss": COPILOT, "aud": AUD, "azp": "app-hr", "oid": "a", "iat": t - 7200, "exp": t - 3600}))),
        ("lifetime over the cap", rsa_jwt(&ms, "ms1", &json!({"iss": COPILOT, "aud": AUD, "azp": "app-hr", "oid": "a", "iat": t, "exp": t + 86400}))),
        ("agent of another tenant", ms_tok(COPILOT, "app-other", Some("alice-oid"), json!({}))),
    ];
    let bad: Vec<(&str, u16)> = cases.iter().map(|(n, tk)| (*n, call(&gw, "POST", "/mcp", &bearer(tk), &rpc("echo", json!({"text": "x"}))).status)).filter(|(_, s)| *s != 401).collect();
    o.c(g, "SI2", "token refusals (401 each): unknown client app, unknown issuer, wrong audience, forged signature, alg none, expired, lifetime over the cap, agent of another tenant", bad.is_empty(), &bad);
    let native = {
        let tt = now();
        let c = Claims { kid: 1, iss: "idp".into(), aud: "gw".into(), tenant: "acme".into(), agent: "spiffe://acme/agent/native".into(), human: "entra:alice-oid".into(), policy_class: 0, net_class: 0, risk: 0, cnf: SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes(), iat: tt, exp: tt + 200, jti: rnd16() };
        Agent { token: issue(&svc, &c), sk: SigningKey::from_bytes(&[5; 32]) }
    };
    let rn = native.call(&gw, "GET", "/files/n", b"");
    let mut mixed_h = native.headers(&gw.id, "GET", "/files/n", b"");
    mixed_h.push(("authorization".into(), format!("Bearer {hr}")));
    let rmx = call(&gw, "GET", "/files/n", &mixed_h, b"");
    o.c(g, "SI3", "a native AINEB agent is unaffected; AINEB token and platform token in one request: refused (MultipleCredentialKinds)", rn.status == 200 && rmx.status == 401 && rmx.text().contains("MultipleCredentialKinds"), (rn.status, rmx.text()));

    // ---- revocation, rate, compatibility, configuration
    let g = "operations";
    let mut s = TcpStream::connect(gw.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(&build("POST", "/mcp", &bearer(&hr), &rpc("echo", json!({"text": "keep"})), false, "application/json")).unwrap();
    let first = read_one(&mut s).map(|r| r.status);
    ra.revoke(K_AGENT, b"platform:copilot:hr-helper");
    let mut b = [0u8; 1];
    let closed = matches!(std::io::Read::read(&mut s, &mut b), Ok(0) | Err(_));
    let after = call(&gw, "POST", "/mcp", &bearer(&hr), &rpc("echo", json!({"text": "x"})));
    o.c(g, "SO1", "revoking the platform agent closes its open connection and refuses its token (RevokedAgent)", first == Some(200) && closed && after.status == 401 && after.text().contains("RevokedAgent"), (first, closed, after.text()));
    let burst = ms_tok(COPILOT, "app-burst", Some("carol-oid"), json!({}));
    let statuses: Vec<u16> = (0..26).map(|_| call(&gw, "POST", "/mcp", &bearer(&burst), &rpc("echo", json!({"text": "x"}))).status).collect();
    o.c(g, "SO2", "platform agents have their own rate (20 per minute here): the 21st request is refused (429)", statuses.iter().filter(|s| **s == 200).count() == 20 && statuses.iter().filter(|s| **s == 429).count() == 6, &statuses);
    let mut plain = cfg.clone();
    plain.platform = None;
    plain.route_policies = vec![];
    plain.gw_id = "gw-p16-plain".into();
    plain.audit_dir = tmpdir("plain-audit").to_string_lossy().to_string();
    let gw2 = start_gw(plain);
    let rp = call(&gw2, "GET", "/files/a", &bearer(&hr), b"");
    let rn2 = native.call(&gw2, "GET", "/files/n", b"");
    o.c(g, "SO3", "compatibility: without a platform section an Authorization header is not a credential (401 MissingToken, as in phase 14); native agents work", rp.status == 401 && rp.text().contains("MissingToken") && rn2.status == 200, (rp.text(), rn2.status));
    let mut badc = cfg.clone();
    let mut pv = platform.clone();
    pv["issuers"][0]["agents"]["app-x"] = json!({"agent": "platform:copilot:x", "tenant": "acme"});
    pv["issuers"][0]["human_claim"] = Value::Null;
    badc.platform = Some(serde_json::from_value(pv).unwrap());
    let e1 = Server::start(badc, Secrets { audit_sk: [1; 32], mac_key: [2; 32], canary_key: [3; 32], honey_key: [4; 32], admin_token: "a".into() }).err();
    let mut badt = cfg.clone();
    badt.route_policies = vec![pol("/files", &["anything"], None)];
    let e2 = Server::start(badt, Secrets { audit_sk: [1; 32], mac_key: [2; 32], canary_key: [3; 32], honey_key: [4; 32], admin_token: "a".into() }).err();
    o.c(g, "SO4", "configuration refused at start: a platform agent with no accountable human; an unknown tier name", e1.as_deref().is_some_and(|e| e.contains("accountable human")) && e2.as_deref().is_some_and(|e| e.contains("unknown tier")), (e1, e2));
    let cidr = [("127.0.0.1", "127.0.0.0/8", true), ("10.1.2.3", "10.0.0.0/8", true), ("11.0.0.1", "10.0.0.0/8", false), ("2001:db8::1", "2001:db8::/32", true), ("2001:db9::1", "2001:db8::/32", false), ("10.0.0.1", "2001:db8::/32", false)];
    let bad: Vec<_> = cidr.iter().filter(|(ip, net, want)| {
        let (n, l) = net.split_once('/').unwrap();
        in_cidr(ip.parse().unwrap(), (n.parse().unwrap(), l.parse().unwrap())) != *want
    }).collect();
    o.c(g, "SO5", "egress range matching (IPv4, IPv6, mixed families)", bad.is_empty(), &bad);
    let m = gw_admin(&gw, "GET", "/metrics").json();
    o.c(g, "SO6", "metrics count platform requests and refusals", m["platform_requests"].as_u64().unwrap_or(0) > 20 && m["platform_denied"].as_u64().unwrap_or(0) > 5, (&m["platform_requests"], &m["platform_denied"]));

    let (p, tt) = o.save("phase16_platform_results.json", "Phase 16 platform (SaaS) agents: DPoP and bearer tiers");
    assert_eq!(p, tt, "some platform checks failed");
}
