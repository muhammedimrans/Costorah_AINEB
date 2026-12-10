//! Canary tokens: unguessable strings planted in an agent's context. Seeing one in
//! outbound traffic proves data left through the agent. Decoders cover common encodings;
//! split / reversed / encrypted exfiltration is NOT detected (see tests: known misses).

use base64::{engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD}, Engine};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug)]
pub struct Hit {
    pub token: String,
    pub owner: [u8; 32],
    pub label: String,
    pub via: &'static str,
}

pub struct CanaryRegistry {
    key: [u8; 32],
    counter: AtomicU64,
    minted: Mutex<HashMap<String, ([u8; 32], String)>>,
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn hex_decode(b: &[u8]) -> Option<Vec<u8>> {
    let s: Vec<u8> = b.iter().cloned().filter(|c| !c.is_ascii_whitespace()).collect();
    if s.is_empty() || s.len() % 2 != 0 || !s.iter().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(s.chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap()).collect())
}
fn percent_decode(b: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
            o.push(u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap(), 16).unwrap());
            i += 3;
        } else {
            o.push(b[i]);
            i += 1;
        }
    }
    o
}
fn b64(b: &[u8]) -> Option<Vec<u8>> {
    for e in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(v) = e.decode(b) {
            return Some(v);
        }
    }
    None
}

impl CanaryRegistry {
    pub fn new(key: [u8; 32]) -> Self {
        CanaryRegistry { key, counter: AtomicU64::new(1), minted: Mutex::new(HashMap::new()) }
    }
    pub fn mint(&self, owner: &[u8; 32], label: &str) -> String {
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        let mut m = HmacSha256::new_from_slice(&self.key).unwrap();
        m.update(owner);
        m.update(label.as_bytes());
        m.update(&n.to_be_bytes());
        let tag = m.finalize().into_bytes();
        let token = format!("cnry_{}", hex(&tag[..16]));
        self.minted.lock().unwrap().insert(token.clone(), (*owner, label.to_string()));
        token
    }

    fn find(&self, bytes: &[u8], via: &'static str, hits: &mut Vec<Hit>) {
        let m = self.minted.lock().unwrap();
        let mut i = 0;
        while i + 37 <= bytes.len() {
            if bytes[i].eq_ignore_ascii_case(&b'c') && bytes[i..i + 5].eq_ignore_ascii_case(b"cnry_") {
                let h = &bytes[i + 5..i + 37];
                if h.iter().all(|c| c.is_ascii_hexdigit()) {
                    let token = format!("cnry_{}", String::from_utf8_lossy(h).to_ascii_lowercase());
                    if let Some((owner, label)) = m.get(&token) {
                        if !hits.iter().any(|x| x.token == token) {
                            hits.push(Hit { token, owner: *owner, label: label.clone(), via });
                        }
                    }
                }
                i += 5;
            } else {
                i += 1;
            }
        }
    }

    pub fn scan(&self, payload: &[u8]) -> Vec<Hit> {
        let mut hits = Vec::new();
        self.find(payload, "plain", &mut hits);
        self.find(&percent_decode(payload), "percent", &mut hits);
        if let Some(d) = b64(payload) {
            self.find(&d, "base64", &mut hits);
        }
        // '=' is a separator too: form bodies look like `blob=<base64>`; unpadded decoders handle the rest
        for part in payload.split(|c| !(c.is_ascii_alphanumeric() || b"+/-_".contains(c))) {
            if part.len() >= 24 {
                if let Some(d) = b64(part) {
                    self.find(&d, "base64-part", &mut hits);
                }
            }
        }
        if let Some(d) = hex_decode(payload) {
            self.find(&d, "hex", &mut hits);
        }
        // hex-encoded token embedded inside a larger payload: hex("cnry_") = 636e72795f
        let lower = payload.to_ascii_lowercase();
        let marker = b"636e72795f";
        let mut i = 0;
        while i + 74 <= lower.len() {
            if &lower[i..i + 10] == marker {
                if let Some(d) = hex_decode(&lower[i..i + 74]) {
                    self.find(&d, "hex-embedded", &mut hits);
                }
                i += 10;
            } else {
                i += 1;
            }
        }
        hits
    }
}
