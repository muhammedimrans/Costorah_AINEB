//! WIMSE workload proof tokens as an accepted credential (phase 14, feature 8), after draft-ietf-wimse-wpt-02.
//!
//!   Workload-Identity-Token: <WIT>      JWT, typ wit+jwt, signed by the trust domain's issuer, cnf.jwk = workload key
//!   Authorization: WPT <WPT>            JWT, typ wpt+jwt, signed by the workload key:
//!                                        aud = target URI (no query), exp (short), jti (unique), wth = b64url(SHA-256(WIT))
//!
//! This is an INTEROP mode for workloads that already speak WIMSE. It is weaker than AINEB's own proof of possession:
//! a WPT does not cover the method or the body, so a WPT captured in flight could be replayed with a different body to
//! the same URI until its `jti` is remembered. The gateway therefore (1) keeps every jti until expiry in the same
//! shared replay store it uses for AINEB nonces, (2) caps WPT lifetime at `max_wpt_secs` (default 60), and (3) only
//! admits WIMSE callers that are mapped to a responsible human, because AINEB never runs an agent without one.
//!
//! Only Ed25519 (EdDSA) keys are accepted, for both the WIT issuer and the workload key.

use crate::jose::{b64url, parse_strict_object};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn d_wpt() -> u64 {
    60
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Subject {
    /// agent name AINEB uses for this workload (policy, audit, revocation)
    pub agent: String,
    /// the human accountable for this workload
    pub human: String,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WimseCfg {
    pub issuer: String,
    pub trust_domain: String,
    /// JWKS file with the issuer's OKP/Ed25519 keys
    pub issuer_jwks_file: String,
    /// scheme://host[:port] the WPT `aud` must start with; the rest is the request path
    pub audience_base: String,
    #[serde(default = "d_wpt")]
    pub max_wpt_secs: u64,
    /// WIT `sub` -> (agent, human). Workloads not listed are refused.
    pub subjects: BTreeMap<String, Subject>,
}

#[derive(Debug, Clone)]
pub struct Workload {
    pub sub: String,
    pub agent: String,
    pub human: String,
    pub key: [u8; 32],
    /// credential id for revocation: SHA-256(WIT)[..16]
    pub cred_id: [u8; 16],
    pub jti_key: [u8; 48],
    pub wpt_exp: u64,
}

pub struct Jws {
    pub header: Map<String, Value>,
    pub claims: Map<String, Value>,
    pub signing_input: String,
    pub sig: [u8; 64],
}
pub fn parse_jws(t: &str) -> Result<Jws, String> {
    if t.len() > 8192 {
        return Err("too long".into());
    }
    let p: Vec<&str> = t.split('.').collect();
    if p.len() != 3 {
        return Err("not a JWS".into());
    }
    let header = parse_strict_object(&b64url(p[0]).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let claims = parse_strict_object(&b64url(p[1]).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let sig: [u8; 64] = b64url(p[2]).map_err(|e| e.to_string())?.try_into().map_err(|_| "signature length")?;
    for bad in ["jwk", "jku", "x5u", "x5c", "crit"] {
        if header.contains_key(bad) {
            return Err(format!("header {bad} not allowed"));
        }
    }
    Ok(Jws { header, claims, signing_input: format!("{}.{}", p[0], p[1]), sig })
}

pub fn okp_key(v: &Value) -> Result<[u8; 32], String> {
    if v.get("kty").and_then(Value::as_str) != Some("OKP") || v.get("crv").and_then(Value::as_str) != Some("Ed25519") {
        return Err("only OKP Ed25519 keys".into());
    }
    let x = b64url(v.get("x").and_then(Value::as_str).ok_or("x")?).map_err(|e| e.to_string())?;
    x.try_into().map_err(|_| "x length".into())
}

pub struct Verifier {
    cfg: WimseCfg,
    keys: Vec<(String, VerifyingKey)>,
}
impl Verifier {
    pub fn new(cfg: WimseCfg) -> Result<Verifier, String> {
        let s = std::fs::read(&cfg.issuer_jwks_file).map_err(|e| format!("wimse.issuer_jwks_file: {e}"))?;
        let v: Value = serde_json::from_slice(&s).map_err(|e| format!("wimse jwks: {e}"))?;
        let mut keys = Vec::new();
        for k in v.get("keys").and_then(Value::as_array).ok_or("wimse jwks: keys")? {
            let kid = k.get("kid").and_then(Value::as_str).ok_or("wimse jwks: kid")?.to_string();
            if keys.iter().any(|(x, _): &(String, VerifyingKey)| *x == kid) {
                return Err(format!("wimse jwks: duplicate kid {kid}"));
            }
            keys.push((kid, VerifyingKey::from_bytes(&okp_key(k)?).map_err(|e| e.to_string())?));
        }
        if cfg.max_wpt_secs == 0 || cfg.max_wpt_secs > 300 {
            return Err("wimse.max_wpt_secs must be 1..=300".into());
        }
        Ok(Verifier { cfg, keys })
    }

    /// `path` is the request target; its query is not part of `aud`.
    pub fn verify(&self, wit: &str, authz: &str, path: &str, now: u64) -> Result<Workload, String> {
        let wpt = authz.strip_prefix("WPT ").ok_or("Authorization scheme must be WPT")?;
        // ---- WIT
        let w = parse_jws(wit).map_err(|e| format!("wit: {e}"))?;
        if w.header.get("alg").and_then(Value::as_str) != Some("EdDSA") || w.header.get("typ").and_then(Value::as_str) != Some("wit+jwt") {
            return Err("wit: alg must be EdDSA and typ wit+jwt".into());
        }
        let kid = w.header.get("kid").and_then(Value::as_str).ok_or("wit: kid")?;
        let ivk = self.keys.iter().find(|(k, _)| k == kid).map(|(_, v)| v).ok_or("wit: unknown kid")?;
        ivk.verify_strict(w.signing_input.as_bytes(), &Signature::from_bytes(&w.sig)).map_err(|_| "wit: bad signature")?;
        if w.claims.get("iss").and_then(Value::as_str) != Some(self.cfg.issuer.as_str()) {
            return Err("wit: issuer".into());
        }
        let sub = w.claims.get("sub").and_then(Value::as_str).ok_or("wit: sub")?;
        let (td, _) = crate::jose::parse_spiffe_id(sub).map_err(|e| format!("wit: sub {e}"))?;
        if td != self.cfg.trust_domain {
            return Err("wit: sub outside trust domain".into());
        }
        let wexp = w.claims.get("exp").and_then(Value::as_u64).ok_or("wit: exp")?;
        if now >= wexp || wexp > now + 86_400 {
            return Err("wit: expired or lifetime too long".into());
        }
        let jwk = w.claims.get("cnf").and_then(|c| c.get("jwk")).ok_or("wit: cnf.jwk")?;
        let key = okp_key(jwk).map_err(|e| format!("wit: cnf.jwk {e}"))?;
        let wvk = VerifyingKey::from_bytes(&key).map_err(|_| "wit: cnf key invalid")?;
        if wvk.is_weak() {
            return Err("wit: weak cnf key".into());
        }
        let subj = self.cfg.subjects.get(sub).ok_or("wit: workload has no accountable human configured")?;
        // ---- WPT
        let p = parse_jws(wpt).map_err(|e| format!("wpt: {e}"))?;
        if p.header.get("alg").and_then(Value::as_str) != Some("EdDSA") || p.header.get("typ").and_then(Value::as_str) != Some("wpt+jwt") {
            return Err("wpt: alg must be EdDSA (the WIT key's alg) and typ wpt+jwt".into());
        }
        wvk.verify_strict(p.signing_input.as_bytes(), &Signature::from_bytes(&p.sig)).map_err(|_| "wpt: bad signature")?;
        let want_aud = format!("{}{}", self.cfg.audience_base, path.split('?').next().unwrap_or(path));
        if p.claims.get("aud").and_then(Value::as_str) != Some(want_aud.as_str()) {
            return Err("wpt: aud is not this request's target URI".into());
        }
        let exp = p.claims.get("exp").and_then(Value::as_u64).ok_or("wpt: exp")?;
        if now >= exp || exp > now + self.cfg.max_wpt_secs {
            return Err("wpt: expired or lifetime too long".into());
        }
        let wth = p.claims.get("wth").and_then(Value::as_str).ok_or("wpt: wth")?;
        if wth != B64.encode(Sha256::digest(wit.as_bytes())) {
            return Err("wpt: wth does not match the WIT".into());
        }
        if p.claims.contains_key("tth") || p.claims.contains_key("oth") {
            return Err("wpt: tth/oth bind tokens this gateway does not accept from callers".into());
        }
        let jti = p.claims.get("jti").and_then(Value::as_str).ok_or("wpt: jti")?;
        if b64url(jti).map(|b| b.len()).unwrap_or(0) < 16 {
            return Err("wpt: jti must carry at least 128 bits".into());
        }
        let mut jti_key = [0u8; 48];
        jti_key[..32].copy_from_slice(&Sha256::digest(sub.as_bytes()));
        jti_key[32..].copy_from_slice(&Sha256::digest(jti.as_bytes())[..16]);
        let mut cred_id = [0u8; 16];
        cred_id.copy_from_slice(&Sha256::digest(wit.as_bytes())[..16]);
        Ok(Workload { sub: sub.into(), agent: subj.agent.clone(), human: subj.human.clone(), key, cred_id, jti_key, wpt_exp: exp })
    }
}

/// Client side (tests and examples): sign a JWS with an Ed25519 key.
pub fn sign_jws(sk: &ed25519_dalek::SigningKey, header: &Value, claims: &Value) -> String {
    use ed25519_dalek::Signer;
    let si = format!("{}.{}", B64.encode(header.to_string()), B64.encode(claims.to_string()));
    let s = sk.sign(si.as_bytes());
    format!("{si}.{}", B64.encode(s.to_bytes()))
}
