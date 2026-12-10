//! Client-side helper: builds the four auth headers for one request (token + proof of possession).
use crate::pop_input;
use crate::taint::Approval;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};

static CTR: AtomicU64 = AtomicU64::new(1);

/// Unique per-request nonce (counter + clock + pid, hashed). Production agents should use the OS RNG.
pub fn fresh_nonce() -> [u8; 16] {
    let n = CTR.fetch_add(1, Ordering::SeqCst);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let mut h = Sha256::new();
    h.update(n.to_be_bytes());
    h.update(t.to_be_bytes());
    h.update(std::process::id().to_be_bytes());
    let d = h.finalize();
    let mut o = [0u8; 16];
    o.copy_from_slice(&d[..16]);
    o
}

pub fn sign_request(token: &str, agent_sk: &SigningKey, method: &str, target: &str, gw_id: &str, body: &[u8], now: u64) -> Vec<(String, String)> {
    let nonce = fresh_nonce();
    let sig = agent_sk.sign(&pop_input(method, target, gw_id, body, &nonce, now)).to_bytes();
    vec![
        ("x-agent-token".into(), token.into()),
        ("x-aineb-pop".into(), B64.encode(sig)),
        ("x-aineb-nonce".into(), B64.encode(nonce)),
        ("x-aineb-ts".into(), now.to_string()),
    ]
}

/// Value for the `x-aineb-approval` header.
pub fn approval_header(a: &Approval) -> String {
    format!("{}.{}", B64.encode(&a.body), B64.encode(&a.sig))
}
