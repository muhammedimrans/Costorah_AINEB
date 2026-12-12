//! Phase 16: agents that run inside a SaaS platform (Copilot Studio, Agentforce, Foundry, ...) and cannot sign AINEB
//! proof-of-possession requests. They reach tools behind the gateway with the platform's own OAuth access token, in
//! one of two lower trust tiers:
//!
//!  * `dpop`: the access token is sender-constrained with DPoP (RFC 9449): each request carries a fresh proof signed
//!    by the key the token is bound to (`cnf.jkt`), over the method, the URL and the token itself. A stolen token is
//!    useless without the key; a proof is single use.
//!  * `bearer`: a plain bearer token. Compensating controls: the request must come from the platform's published
//!    egress ranges (if configured), and the route must explicitly allow the tier.
//!
//! Both tiers: the token is verified strictly (issuer, audience, configured algorithms and keys, lifetime cap); the
//! client application must be a configured platform agent with an accountable human (the user in a delegated token,
//! else the agent's configured sponsor); routes admit a tier only when they list it; the session starts tainted
//! (the gateway cannot see what the agent read inside the platform), so money and irreversible actions need a
//! human approval; data-loss prevention is at least `block`; an optional per-agent tool allow-list narrows MCP.

use crate::idsvc::{KeySource, KeySourceCfg};
use crate::jose::{self, Alg, KeySetKind, Policy};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;

fn d_dpop() -> String {
    "optional".into()
}
fn d_life() -> u64 {
    3600
}
fn d_rate() -> u32 {
    60
}
fn d_clients() -> Vec<String> {
    vec!["azp".into(), "appid".into(), "client_id".into()]
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PlatformAgent {
    /// the AINEB agent id this platform application acts as (e.g. "platform:copilot-studio:hr-helper")
    pub agent: String,
    /// accountable human when the token carries no user (app-only tokens), as an AINEB human id
    #[serde(default)]
    pub sponsor: Option<String>,
    pub tenant: String,
    /// MCP tools this agent may call (unset: whatever the route allows)
    #[serde(default)]
    pub tools: Option<Vec<String>>,
    /// v2 (M4): the project this platform agent belongs to (it has no SPIFFE ID to map by prefix). It then sees only
    /// that project's routes, and only routes that admit its tier (`platform_tiers`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PlatformIssuer {
    pub name: String,
    pub issuer: String,
    pub audience: String,
    pub algs: Vec<String>,
    pub keys: KeySourceCfg,
    /// claims that name the client application, first present wins
    #[serde(default = "d_clients")]
    pub client_claims: Vec<String>,
    /// claim holding the signed-in user in delegated tokens (e.g. "oid"); unset: only sponsors
    #[serde(default)]
    pub human_claim: Option<String>,
    /// prefix of AINEB human ids made from `human_claim` (e.g. "entra" -> "entra:<oid>")
    #[serde(default)]
    pub human_prefix: String,
    /// "required" | "optional" | "off"
    #[serde(default = "d_dpop")]
    pub dpop: String,
    /// platform egress ranges (CIDR) a bearer-tier request must come from; empty: no source restriction
    #[serde(default)]
    pub source_cidrs: Vec<String>,
    #[serde(default = "d_life")]
    pub max_lifetime_secs: u64,
    pub agents: HashMap<String, PlatformAgent>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PlatformCfg {
    pub issuers: Vec<PlatformIssuer>,
    /// external base URL of this gateway as clients see it (DPoP `htu` is checked against base + path)
    pub public_base: String,
    /// requests per minute per platform agent
    #[serde(default = "d_rate")]
    pub rate_per_min: u32,
}

struct Iss {
    cfg: PlatformIssuer,
    algs: Vec<Alg>,
    keys: KeySource,
    cidrs: Vec<(IpAddr, u8)>,
}

pub struct Platform {
    iss: Vec<Iss>,
    pub public_base: String,
    pub rate_per_min: u32,
}

#[derive(Debug, Clone)]
pub struct PlatformIdent {
    pub tier: &'static str,
    pub agent: String,
    pub human: String,
    pub tenant: String,
    pub tools: Option<Vec<String>>,
    /// credential id for revocation (from the token's jti / uti, else its hash)
    pub cred: [u8; 16],
    /// session key: the DPoP key thumbprint, or the credential for bearer
    pub sess: [u8; 32],
    /// DPoP proof replay key and its time-to-live
    pub proof_jti: Option<([u8; 48], u64)>,
    pub exp: u64,
}

fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    let (a, l) = s.split_once('/').unwrap_or((s, if s.contains(':') { "128" } else { "32" }));
    let ip: IpAddr = a.parse().map_err(|_| format!("bad CIDR {s}"))?;
    let len: u8 = l.parse().map_err(|_| format!("bad CIDR {s}"))?;
    if (ip.is_ipv4() && len > 32) || len > 128 {
        return Err(format!("bad CIDR {s}"));
    }
    Ok((ip, len))
}
pub fn in_cidr(ip: IpAddr, (net, len): (IpAddr, u8)) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let m = if len == 0 { 0 } else { u32::MAX << (32 - len as u32) };
            (u32::from(a) & m) == (u32::from(b) & m)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let m = if len == 0 { 0 } else { u128::MAX << (128 - len as u32) };
            (u128::from(a) & m) == (u128::from(b) & m)
        }
        _ => false,
    }
}

/// RFC 7638 thumbprint of a public JWK (EC P-256 or OKP Ed25519), base64url.
pub fn jwk_thumbprint(jwk: &Map<String, Value>) -> Result<String, &'static str> {
    let s = |k: &str| jwk.get(k).and_then(Value::as_str).ok_or("jwk member");
    let canon = match s("kty")? {
        "EC" => {
            if s("crv")? != "P-256" {
                return Err("jwk curve");
            }
            format!(r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#, s("x")?, s("y")?)
        }
        "OKP" => {
            if s("crv")? != "Ed25519" {
                return Err("jwk curve");
            }
            format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, s("x")?)
        }
        _ => return Err("jwk kty"),
    };
    Ok(B64.encode(Sha256::digest(canon.as_bytes())))
}

/// Verify a DPoP proof (RFC 9449 §4.3) for `method` + `htu` and `access_token`. Returns (jkt, jti, iat).
pub fn verify_dpop(proof: &str, method: &str, htu: &str, access_token: &str, now: u64) -> Result<(String, String, u64), &'static str> {
    let p: Vec<&str> = proof.split('.').collect();
    if p.len() != 3 || proof.len() > 8192 {
        return Err("dpop format");
    }
    let h = jose::parse_strict_object(&jose::b64url(p[0]).map_err(|_| "dpop b64")?).map_err(|_| "dpop header")?;
    if h.get("typ").and_then(Value::as_str) != Some("dpop+jwt") {
        return Err("dpop typ");
    }
    for k in ["jku", "x5u", "x5c", "kid", "crit"] {
        if h.contains_key(k) {
            return Err("dpop header member");
        }
    }
    let jwk = h.get("jwk").and_then(Value::as_object).ok_or("dpop jwk")?;
    if jwk.contains_key("d") {
        return Err("dpop private key"); // a private key in the proof header
    }
    let sig = jose::b64url(p[2]).map_err(|_| "dpop b64")?;
    let signed = &proof.as_bytes()[..p[0].len() + 1 + p[1].len()];
    match (h.get("alg").and_then(Value::as_str), jwk.get("kty").and_then(Value::as_str)) {
        (Some("ES256"), Some("EC")) => {
            if jwk.get("crv").and_then(Value::as_str) != Some("P-256") || sig.len() != 64 {
                return Err("dpop key");
            }
            let x = jose::b64url(jwk.get("x").and_then(Value::as_str).ok_or("dpop key")?).map_err(|_| "dpop key")?;
            let y = jose::b64url(jwk.get("y").and_then(Value::as_str).ok_or("dpop key")?).map_err(|_| "dpop key")?;
            if x.len() != 32 || y.len() != 32 {
                return Err("dpop key");
            }
            let mut pt = vec![4u8];
            pt.extend_from_slice(&x);
            pt.extend_from_slice(&y);
            aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED, &pt).verify(signed, &sig).map_err(|_| "dpop signature")?;
        }
        (Some("EdDSA"), Some("OKP")) => {
            if jwk.get("crv").and_then(Value::as_str) != Some("Ed25519") {
                return Err("dpop key");
            }
            let x: [u8; 32] = jose::b64url(jwk.get("x").and_then(Value::as_str).ok_or("dpop key")?).map_err(|_| "dpop key")?.try_into().map_err(|_| "dpop key")?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&x).map_err(|_| "dpop key")?;
            let s: [u8; 64] = sig.as_slice().try_into().map_err(|_| "dpop signature")?;
            vk.verify_strict(signed, &ed25519_dalek::Signature::from_bytes(&s)).map_err(|_| "dpop signature")?;
        }
        _ => return Err("dpop alg"),
    }
    let c = jose::parse_strict_object(&jose::b64url(p[1]).map_err(|_| "dpop b64")?).map_err(|_| "dpop claims")?;
    if c.get("htm").and_then(Value::as_str) != Some(method) {
        return Err("dpop htm");
    }
    // htu: the request URI without query and fragment
    let want = htu.split(['?', '#']).next().unwrap_or("");
    if c.get("htu").and_then(Value::as_str).map(|u| u.split(['?', '#']).next().unwrap_or("")) != Some(want) {
        return Err("dpop htu");
    }
    let iat = c.get("iat").and_then(Value::as_u64).ok_or("dpop iat")?;
    if iat > now + 5 || now.saturating_sub(iat) > 60 {
        return Err("dpop iat");
    }
    let jti = c.get("jti").and_then(Value::as_str).filter(|j| !j.is_empty() && j.len() <= 128).ok_or("dpop jti")?;
    let ath = B64.encode(Sha256::digest(access_token.as_bytes()));
    if c.get("ath").and_then(Value::as_str) != Some(ath.as_str()) {
        return Err("dpop ath");
    }
    Ok((jwk_thumbprint(jwk)?, jti.to_string(), iat))
}

impl Platform {
    pub fn new(cfg: &PlatformCfg) -> Result<Platform, String> {
        let mut iss = Vec::new();
        for i in &cfg.issuers {
            if !["required", "optional", "off"].contains(&i.dpop.as_str()) {
                return Err(format!("platform {}: dpop must be required | optional | off", i.name));
            }
            if i.agents.is_empty() {
                return Err(format!("platform {}: no agents", i.name));
            }
            for (cid, a) in &i.agents {
                if !a.agent.starts_with("platform:") {
                    return Err(format!("platform {}: agent for client {cid} must be named platform:...", i.name));
                }
                if a.project.as_deref().is_some_and(|p| !crate::projects::valid_project_id(p)) {
                    return Err(format!("platform {}: agent {}: project is not a valid project id", i.name, a.agent));
                }
                if a.sponsor.is_none() && i.human_claim.is_none() {
                    return Err(format!("platform {}: agent {} has no accountable human (set human_claim or a sponsor)", i.name, a.agent));
                }
            }
            let algs: Vec<Alg> = i.algs.iter().map(|a| Alg::parse(a).ok_or(format!("platform {}: algorithm {a}", i.name))).collect::<Result<_, _>>()?;
            iss.push(Iss { algs, keys: KeySource::new(i.keys.clone(), KeySetKind::Oidc)?, cidrs: i.source_cidrs.iter().map(|c| parse_cidr(c)).collect::<Result<_, _>>()?, cfg: i.clone() });
        }
        Ok(Platform { iss, public_base: cfg.public_base.trim_end_matches('/').to_string(), rate_per_min: cfg.rate_per_min })
    }

    /// v2 (M4): the project a platform agent belongs to, if any.
    pub fn project_of(&self, agent: &str) -> Option<String> {
        self.iss.iter().flat_map(|i| i.cfg.agents.values()).find(|a| a.agent == agent).and_then(|a| a.project.clone())
    }

    /// Authenticate a platform agent from `Authorization: Bearer|DPoP <token>` (+ `DPoP: <proof>`).
    pub fn authenticate(&self, scheme: &str, token: &str, dpop: Option<&str>, method: &str, target: &str, peer: IpAddr, now: u64) -> Result<PlatformIdent, String> {
        let (iss, kid) = jose::peek_unverified(token).map_err(|e| format!("Token:{e}"))?;
        let iss = iss.ok_or("Token:NoIssuer")?;
        let i = self.iss.iter().find(|x| x.cfg.issuer == iss).ok_or("UnknownPlatform")?;
        let keys = i.keys.keys_for(kid.as_deref(), now).map_err(|_| "PlatformKeysUnavailable".to_string())?;
        let pol = Policy { issuer: Some(&i.cfg.issuer), audience: &i.cfg.audience, single_audience: false, algs: &i.algs, leeway_secs: 60, max_lifetime_secs: i.cfg.max_lifetime_secs };
        let v = jose::verify(token, &keys, &pol, now).map_err(|e| format!("Token:{e}"))?;
        let client = i.cfg.client_claims.iter().find_map(|k| v.claims.get(k).and_then(Value::as_str)).ok_or("NoClientId")?;
        let a = i.cfg.agents.get(client).ok_or("UnknownPlatformAgent")?;
        let user = i.cfg.human_claim.as_ref().and_then(|k| v.claims.get(k).and_then(Value::as_str)).filter(|u| !u.is_empty() && u.len() <= 128 && u.bytes().all(|c| (0x21..0x7f).contains(&c)));
        let human = match (user, &a.sponsor) {
            (Some(u), _) => format!("{}:{u}", i.cfg.human_prefix),
            (None, Some(s)) => s.clone(),
            (None, None) => return Err("NoAccountableHuman".into()),
        };
        let jkt_bound = v.claims.get("cnf").and_then(|c| c.get("jkt")).and_then(Value::as_str).map(String::from);
        let cred_src = v.claims.get("jti").or(v.claims.get("uti")).and_then(Value::as_str).map(String::from).unwrap_or_else(|| crate::canary::hex(&Sha256::digest(token.as_bytes())));
        let mut cred = [0u8; 16];
        cred.copy_from_slice(&Sha256::digest(format!("{}|{cred_src}", i.cfg.issuer).as_bytes())[..16]);
        let (tier, sess, proof_jti) = match scheme {
            "DPoP" => {
                if i.cfg.dpop == "off" {
                    return Err("DpopNotAccepted".into());
                }
                let proof = dpop.ok_or("DpopProofMissing")?;
                let htu = format!("{}{}", self.public_base, target);
                let (jkt, jti, iat) = verify_dpop(proof, method, &htu, token, now).map_err(|e| format!("Dpop:{e}"))?;
                if jkt_bound.as_deref() != Some(jkt.as_str()) {
                    return Err("Dpop:key does not match the token's cnf.jkt".into());
                }
                let mut key = [0u8; 48];
                key[..32].copy_from_slice(&Sha256::digest(format!("dpop|{jkt}|{jti}").as_bytes()));
                key[32..40].copy_from_slice(b"dpop-jti");
                let mut s = [0u8; 32];
                s.copy_from_slice(&Sha256::digest(format!("platform-dpop|{jkt}").as_bytes()));
                ("dpop", s, Some((key, (iat + 70).saturating_sub(now).max(1))))
            }
            "Bearer" => {
                if i.cfg.dpop == "required" {
                    return Err("DpopRequired".into());
                }
                if jkt_bound.is_some() {
                    return Err("DpopBoundTokenAsBearer".into()); // RFC 9449 §7.1: a DPoP-bound token is never a bearer token
                }
                if !i.cidrs.is_empty() && !i.cidrs.iter().any(|c| in_cidr(peer, *c)) {
                    return Err("SourceNotPlatformEgress".into());
                }
                let mut s = [0u8; 32];
                s.copy_from_slice(&Sha256::digest(format!("platform-bearer|{}|{}", a.agent, crate::canary::hex(&cred)).as_bytes()));
                ("bearer", s, None)
            }
            _ => return Err("AuthorizationScheme".into()),
        };
        let _ = dpop.filter(|_| scheme == "Bearer").map(|_| ());
        Ok(PlatformIdent { tier, agent: a.agent.clone(), human, tenant: a.tenant.clone(), tools: a.tools.clone(), cred, sess, proof_jti, exp: v.exp })
    }
}

/// A DPoP proof, for clients and tests.
pub fn make_dpop_es256(key: &aws_lc_rs::signature::EcdsaKeyPair, method: &str, htu: &str, access_token: &str, jti: &str, iat: u64) -> (String, String) {
    use aws_lc_rs::signature::KeyPair;
    let p = key.public_key().as_ref();
    let jwk = json!({"kty": "EC", "crv": "P-256", "x": B64.encode(&p[1..33]), "y": B64.encode(&p[33..65])});
    let jkt = jwk_thumbprint(jwk.as_object().unwrap()).unwrap();
    let h = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk});
    let c = json!({"htm": method, "htu": htu, "iat": iat, "jti": jti, "ath": B64.encode(Sha256::digest(access_token.as_bytes()))});
    let si = format!("{}.{}", B64.encode(h.to_string()), B64.encode(c.to_string()));
    let sig = key.sign(&aws_lc_rs::rand::SystemRandom::new(), si.as_bytes()).unwrap();
    (format!("{si}.{}", B64.encode(sig.as_ref())), jkt)
}
