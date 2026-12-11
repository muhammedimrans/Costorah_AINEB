//! AINEB token verifier: identity-service-signed claims + agent proof-of-possession (PoP).
//!
//! Design rules (each one is exercised by tests/rq_p7_02.rs):
//!  * No `alg` field. One fixed algorithm (Ed25519), so alg confusion cannot exist.
//!  * Only the identity service signs claims (`human`, classes, risk). The agent key
//!    signs only a per-request PoP, never claims.
//!  * Strict parsing: size cap, no trailing bytes, canonical re-encode must match.
//!  * Check order is fixed so every denial has one explicit reason.

pub mod attack;
pub mod delegation;
pub mod dlp;
pub mod mcp;
pub mod pdp;
pub mod tlog;
pub mod txn;
pub mod wimse;
pub mod ssf;
pub mod discover;
pub mod platform;
pub mod clf;
pub mod audit;
pub mod client;
pub mod confine;
pub mod deploy;
pub mod httpx;
pub mod idsvc;
pub mod jose;
pub mod nonce_redis;
pub mod pq;
pub mod server;
pub mod canary;
pub mod engine;
pub mod mgmt;
pub mod idmgmt;
pub mod attackd;
pub mod hostd;
pub mod traffic;
pub mod hostpolicy;
pub mod ra_cluster;
pub mod revocation;
pub mod scan;
pub mod taint;
pub mod projects;
pub mod projects_svc;
pub mod projects_gw;
pub mod project_audit;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

pub const TOK: &[u8] = b"aineb-token-v1\0";
pub const POP: &[u8] = b"aineb-pop-v2\0"; // v2: PoP is bound to the target gateway id
pub const MAX_TOKEN_LEN: usize = 1024;
pub const MAX_TTL_SECS: u64 = 300;
pub const POP_SKEW_SECS: u64 = 5;
/// Nonce must be remembered until its PoP can no longer pass the skew check: ts may be
/// up to +5 s ahead of the gateway clock and is accepted until ts+5 s, so 10 s is the minimum.
pub const NONCE_TTL_SECS: u64 = 2 * POP_SKEW_SECS + 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    pub kid: u8,
    pub iss: String,
    pub aud: String,
    pub tenant: String,
    pub agent: String,
    pub human: String, // set ONLY by the identity service
    pub policy_class: u32,
    pub net_class: u32,
    pub risk: u8,
    pub cnf: [u8; 32], // agent's PoP public key
    pub iat: u64,
    pub exp: u64,
    pub jti: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deny {
    MissingToken,
    DuplicateHeader,
    Malformed,
    UnknownKid,
    BadSig,
    Issuer,
    Audience,
    Tenant,
    TtlInvalid,
    Expired,
    NotYetValid,
    RevokedCredential,
    RevokedAgent,
    RevokedHuman,
    Skew,
    BadPop,
    Replay,
    StoreUnavailable,
}

/// Identity service: the only place a token is signed.
pub fn issue(svc: &SigningKey, c: &Claims) -> String {
    let body = postcard::to_allocvec(c).expect("encode");
    sign_body(svc, &body)
}

/// Sign arbitrary body bytes (used by tests to simulate a buggy/malicious issuer).
pub fn sign_body(svc: &SigningKey, body: &[u8]) -> String {
    let sig = svc.sign(&[TOK, body].concat());
    format!("{}.{}", B64.encode(body), B64.encode(sig.to_bytes()))
}

/// Agent signs this per request with its own key (PoP only, no claims).
pub fn pop_input(method: &str, path: &str, gw_id: &str, body: &[u8], nonce: &[u8; 16], ts: u64) -> Vec<u8> {
    let mut v = POP.to_vec();
    v.extend_from_slice(method.as_bytes());
    v.push(0);
    v.extend_from_slice(path.as_bytes());
    v.push(0);
    v.extend_from_slice(gw_id.as_bytes()); // a request captured for gateway A fails PoP at gateway B
    v.push(0);
    v.extend_from_slice(&Sha256::digest(body));
    v.extend_from_slice(nonce);
    v.extend_from_slice(&ts.to_be_bytes());
    v
}

/// Exactly one `x-agent-token` header (case-insensitive) or deny.
pub fn extract_token<'a>(headers: &[(&'a str, &'a str)]) -> Result<&'a str, Deny> {
    let mut it = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("x-agent-token"));
    let first = it.next().ok_or(Deny::MissingToken)?;
    if it.next().is_some() {
        return Err(Deny::DuplicateHeader);
    }
    Ok(first.1)
}

#[derive(Default)]
pub struct Revocations {
    pub credentials: HashSet<[u8; 16]>,
    pub agents: HashSet<String>,
    pub humans: HashSet<String>,
}

#[derive(Debug)]
pub struct StoreError;

/// Shared nonce store. `insert_if_absent` MUST be atomic across every gateway replica in a
/// group (e.g. Redis `SET key 1 NX EX <ttl>`). Ok(true)=fresh, Ok(false)=seen, Err=unavailable.
pub trait NonceStore: Send + Sync {
    fn insert_if_absent(&self, key: [u8; 48], now: u64, ttl_secs: u64) -> Result<bool, StoreError>;
}

/// In-memory store. Share one `Arc<MemStore>` between replicas to model a shared store in tests.
#[derive(Default)]
pub struct MemStore(Mutex<HashMap<[u8; 48], u64>>);

impl NonceStore for MemStore {
    fn insert_if_absent(&self, key: [u8; 48], now: u64, ttl_secs: u64) -> Result<bool, StoreError> {
        let mut m = self.0.lock().map_err(|_| StoreError)?;
        m.retain(|_, exp| *exp > now);
        if m.contains_key(&key) {
            return Ok(false);
        }
        m.insert(key, now + ttl_secs);
        Ok(true)
    }
}

pub struct Presented<'a> {
    pub token: &'a str,
    pub pop_sig: [u8; 64],
    pub nonce: [u8; 16],
    pub ts: u64,
    pub method: &'a str,
    pub path: &'a str,
    pub body: &'a [u8],
}

pub struct Gateway {
    pub gw_id: String, // identity of this gateway GROUP (replicas share it and share a store)
    pub iss: String,
    pub aud: String,
    pub tenant: String,
    pub keys: Vec<(u8, VerifyingKey)>,
    pub revoked: Revocations,
    pub store: Arc<dyn NonceStore>,
    /// Optional live revocation view (the control-plane gateway); consulted in addition to `revoked`.
    pub oracle: Option<Arc<dyn Fn(&Claims) -> Option<Deny> + Send + Sync>>,
    /// further audiences accepted besides `aud` (phase 14: per-resource tokens, RFC 8707 style). Routes that name an
    /// audience then require exactly that one.
    pub alt_aud: Vec<String>,
}

impl Gateway {
    pub fn new(
        gw_id: &str,
        iss: &str,
        aud: &str,
        tenant: &str,
        keys: Vec<(u8, VerifyingKey)>,
        store: Arc<dyn NonceStore>,
    ) -> Self {
        Self {
            gw_id: gw_id.into(),
            iss: iss.into(),
            aud: aud.into(),
            tenant: tenant.into(),
            keys,
            revoked: Revocations::default(),
            store,
            oracle: None,
            alt_aud: Vec::new(),
        }
    }

    pub fn verify(&self, now: u64, p: &Presented) -> Result<Claims, Deny> {
        // 1. strict parse
        if p.token.len() > MAX_TOKEN_LEN {
            return Err(Deny::Malformed);
        }
        let (b, s) = p.token.split_once('.').ok_or(Deny::Malformed)?;
        let bytes = B64.decode(b).map_err(|_| Deny::Malformed)?;
        let sig: [u8; 64] = B64
            .decode(s)
            .map_err(|_| Deny::Malformed)?
            .try_into()
            .map_err(|_| Deny::Malformed)?;
        let (c, rest): (Claims, &[u8]) =
            postcard::take_from_bytes(&bytes).map_err(|_| Deny::Malformed)?;
        if !rest.is_empty() {
            return Err(Deny::Malformed);
        }
        if postcard::to_allocvec(&c).map_err(|_| Deny::Malformed)? != bytes {
            return Err(Deny::Malformed); // non-canonical encoding
        }

        // 2. service signature (key chosen by kid; no algorithm agility)
        let vk = self
            .keys
            .iter()
            .find(|(k, _)| *k == c.kid)
            .map(|(_, v)| v)
            .ok_or(Deny::UnknownKid)?;
        vk.verify_strict(&[TOK, &bytes[..]].concat(), &Signature::from_bytes(&sig))
            .map_err(|_| Deny::BadSig)?;

        // 3. claim validation
        if c.iss != self.iss {
            return Err(Deny::Issuer);
        }
        if c.aud != self.aud && !self.alt_aud.contains(&c.aud) {
            return Err(Deny::Audience);
        }
        if c.tenant != self.tenant {
            return Err(Deny::Tenant);
        }
        if c.exp <= c.iat || c.exp - c.iat > MAX_TTL_SECS {
            return Err(Deny::TtlInvalid);
        }
        if now >= c.exp {
            return Err(Deny::Expired);
        }
        if now < c.iat {
            return Err(Deny::NotYetValid);
        }

        // 4. revocation (lookup only; propagation latency is RQ-P7-03, not tested here)
        if self.revoked.credentials.contains(&c.jti) {
            return Err(Deny::RevokedCredential);
        }
        if self.revoked.agents.contains(&c.agent) {
            return Err(Deny::RevokedAgent);
        }
        if self.revoked.humans.contains(&c.human) {
            return Err(Deny::RevokedHuman);
        }
        if let Some(o) = &self.oracle {
            if let Some(d) = o(&c) {
                return Err(d);
            }
        }

        // 5. proof of possession, bound to this exact request
        if now.abs_diff(p.ts) > POP_SKEW_SECS {
            return Err(Deny::Skew);
        }
        let avk = VerifyingKey::from_bytes(&c.cnf).map_err(|_| Deny::BadPop)?;
        avk.verify_strict(
            &pop_input(p.method, p.path, &self.gw_id, p.body, &p.nonce, p.ts),
            &Signature::from_bytes(&p.pop_sig),
        )
        .map_err(|_| Deny::BadPop)?;

        // 6. replay (only after PoP verified, so nobody can burn a victim's nonce)
        let mut key = [0u8; 48];
        key[..32].copy_from_slice(&c.cnf);
        key[32..].copy_from_slice(&p.nonce);
        match self.store.insert_if_absent(key, now, NONCE_TTL_SECS) {
            Ok(true) => {}
            Ok(false) => return Err(Deny::Replay),
            Err(_) => return Err(Deny::StoreUnavailable), // fail closed
        }
        Ok(c)
    }
}
