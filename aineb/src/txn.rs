//! Gateway-signed transaction tokens (phase 14, feature 2), after draft-ietf-oauth-transaction-tokens-11.
//!
//! Before phase 14 the gateway told the upstream who was calling with plain `X-Aineb-Agent` / `X-Aineb-Human`
//! headers. Anything that reached the upstream without passing the gateway could set them. Now the gateway signs a
//! short-lived JWS per request and sends it in the `Txn-Token` header:
//!
//!   header  {"alg":"EdDSA","typ":"txntoken+jwt","kid":<kid>}
//!   claims  iss (gateway group), aud (the upstream), iat, exp (seconds later), txn (unique request id),
//!           sub (the human), req_wl (the agent / workload), scope (only ever narrowed: the route effect or tool),
//!           tctx (taint, approval, delegation chain), rctx (how the caller was authenticated),
//!           req (method, path and SHA-256 of the body actually forwarded: the token is useless for any other request)
//!
//! Upstreams verify with `verify` (or any JOSE library that does EdDSA) against the key set the gateway publishes at
//! `/.well-known/aineb/txn-jwks.json`. One fixed algorithm; `alg`, `typ` and `kid` must all match.

use crate::canary::hex;
use crate::jose::{b64url, parse_strict_object};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const TYP: &str = "txntoken+jwt";
pub const HEADER: &str = "Txn-Token";
pub const MAX_TTL: u64 = 300;

pub struct Minter {
    pub iss: String,
    pub kid: String,
    sk: SigningKey,
    pub ttl: u64,
}

pub struct Txn<'a> {
    pub aud: &'a str,
    pub human: &'a str,
    pub agent: &'a str,
    pub scope: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub body: &'a [u8],
    pub tctx: Value,
    pub rctx: Value,
}

impl Minter {
    pub fn new(iss: &str, kid: &str, sk: SigningKey, ttl: u64) -> Result<Minter, String> {
        if ttl == 0 || ttl > MAX_TTL {
            return Err(format!("txn ttl must be 1..={MAX_TTL} seconds"));
        }
        Ok(Minter { iss: iss.into(), kid: kid.into(), sk, ttl })
    }
    pub fn vk(&self) -> VerifyingKey {
        self.sk.verifying_key()
    }
    pub fn mint(&self, t: &Txn, now: u64) -> (String, String) {
        let mut id = [0u8; 16];
        crate::idsvc::fill_random(&mut id);
        let txn = hex(&id);
        let h = json!({"alg": "EdDSA", "typ": TYP, "kid": self.kid});
        let c = json!({
            "iss": self.iss, "aud": t.aud, "iat": now, "exp": now + self.ttl, "txn": txn,
            "sub": t.human, "req_wl": t.agent, "scope": t.scope,
            "tctx": t.tctx, "rctx": t.rctx,
            "req": {"method": t.method, "path": t.path, "body_sha256": B64.encode(Sha256::digest(t.body))},
        });
        let si = format!("{}.{}", B64.encode(h.to_string()), B64.encode(c.to_string()));
        let sig = self.sk.sign(si.as_bytes());
        (format!("{si}.{}", B64.encode(sig.to_bytes())), txn)
    }
    pub fn jwks(&self) -> Value {
        json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": B64.encode(self.vk().as_bytes()), "kid": self.kid, "alg": "EdDSA", "use": "sig"}]})
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum TxnErr {
    Format,
    Header,
    UnknownKid,
    BadSignature,
    Claims(&'static str),
    Expired,
    Audience,
    Issuer,
    RequestMismatch(&'static str),
}

/// What an upstream checks. `req` = (method, path, body) of the request it actually received, when it wants the
/// token bound to that request (recommended).
pub fn verify(tok: &str, keys: &[(String, VerifyingKey)], iss: &str, aud: &str, now: u64, req: Option<(&str, &str, &[u8])>) -> Result<Map<String, Value>, TxnErr> {
    if tok.len() > 8192 {
        return Err(TxnErr::Format);
    }
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() != 3 {
        return Err(TxnErr::Format);
    }
    let h = parse_strict_object(&b64url(parts[0]).map_err(|_| TxnErr::Format)?).map_err(|_| TxnErr::Format)?;
    if h.get("alg").and_then(Value::as_str) != Some("EdDSA") || h.get("typ").and_then(Value::as_str) != Some(TYP) || h.len() != 3 {
        return Err(TxnErr::Header);
    }
    let kid = h.get("kid").and_then(Value::as_str).ok_or(TxnErr::Header)?;
    let vk = keys.iter().find(|(k, _)| k == kid).map(|(_, v)| v).ok_or(TxnErr::UnknownKid)?;
    let sig: [u8; 64] = b64url(parts[2]).map_err(|_| TxnErr::Format)?.try_into().map_err(|_| TxnErr::Format)?;
    vk.verify_strict(format!("{}.{}", parts[0], parts[1]).as_bytes(), &Signature::from_bytes(&sig)).map_err(|_| TxnErr::BadSignature)?;
    let c = parse_strict_object(&b64url(parts[1]).map_err(|_| TxnErr::Format)?).map_err(|_| TxnErr::Format)?;
    for k in ["iss", "aud", "iat", "exp", "txn", "sub", "req_wl", "scope"] {
        if !c.contains_key(k) {
            return Err(TxnErr::Claims(k));
        }
    }
    if c.get("iss").and_then(Value::as_str) != Some(iss) {
        return Err(TxnErr::Issuer);
    }
    if c.get("aud").and_then(Value::as_str) != Some(aud) {
        return Err(TxnErr::Audience);
    }
    let (iat, exp) = (c.get("iat").and_then(Value::as_u64).ok_or(TxnErr::Claims("iat"))?, c.get("exp").and_then(Value::as_u64).ok_or(TxnErr::Claims("exp"))?);
    if exp <= iat || exp - iat > MAX_TTL || now >= exp || iat > now + 5 {
        return Err(TxnErr::Expired);
    }
    if let Some((m, p, body)) = req {
        let r = c.get("req").and_then(Value::as_object).ok_or(TxnErr::Claims("req"))?;
        if r.get("method").and_then(Value::as_str) != Some(m) {
            return Err(TxnErr::RequestMismatch("method"));
        }
        if r.get("path").and_then(Value::as_str) != Some(p) {
            return Err(TxnErr::RequestMismatch("path"));
        }
        if r.get("body_sha256").and_then(Value::as_str) != Some(&B64.encode(Sha256::digest(body))) {
            return Err(TxnErr::RequestMismatch("body"));
        }
    }
    Ok(c)
}

/// Parse a JWKS published by `Minter::jwks` (OKP / Ed25519 only).
pub fn parse_jwks(v: &Value) -> Result<Vec<(String, VerifyingKey)>, String> {
    let mut out = Vec::new();
    for k in v.get("keys").and_then(Value::as_array).ok_or("keys")? {
        if k.get("kty").and_then(Value::as_str) != Some("OKP") || k.get("crv").and_then(Value::as_str) != Some("Ed25519") {
            return Err("only OKP/Ed25519 keys".into());
        }
        let x: [u8; 32] = b64url(k.get("x").and_then(Value::as_str).ok_or("x")?).map_err(|_| "x")?.try_into().map_err(|_| "x len")?;
        out.push((k.get("kid").and_then(Value::as_str).ok_or("kid")?.to_string(), VerifyingKey::from_bytes(&x).map_err(|e| e.to_string())?));
    }
    Ok(out)
}
