//! Tamper-evident audit log: hash chain + Ed25519-signed checkpoints.
//! Record details are stored as HMAC(tenant key, detail), never as a plain hash
//! (a plain hash of low-entropy content can be reversed by dictionary).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const CP_DOMAIN: &[u8] = b"aineb-audit-checkpoint-v1\0";
type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub seq: u64,
    pub ts: u64,
    pub actor: String,
    pub action: String,
    pub decision: String,
    pub detail_mac: [u8; 32],
    pub prev: [u8; 32],
}

pub fn record_hash(r: &Record) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(postcard::to_allocvec(r).unwrap());
    h.finalize().into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Checkpoint {
    pub size: u64,
    pub head: [u8; 32],
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub cp: Checkpoint,
    pub sig: Vec<u8>,
}

pub struct Log {
    recs: Vec<Record>,
    head: [u8; 32],
    sk: SigningKey,
    mac_key: [u8; 32],
}

impl Log {
    pub fn new(sk: SigningKey, mac_key: [u8; 32]) -> Self {
        Log { recs: Vec::new(), head: [0u8; 32], sk, mac_key }
    }
    pub fn detail_mac(&self, detail: &[u8]) -> [u8; 32] {
        let mut m = HmacSha256::new_from_slice(&self.mac_key).unwrap();
        m.update(detail);
        m.finalize().into_bytes().into()
    }
    pub fn append(&mut self, ts: u64, actor: &str, action: &str, decision: &str, detail: &[u8]) -> u64 {
        let r = Record {
            seq: self.recs.len() as u64 + 1,
            ts,
            actor: actor.into(),
            action: action.into(),
            decision: decision.into(),
            detail_mac: self.detail_mac(detail),
            prev: self.head,
        };
        self.head = record_hash(&r);
        let seq = r.seq;
        self.recs.push(r);
        seq
    }
    pub fn checkpoint(&self) -> SignedCheckpoint {
        let cp = Checkpoint { size: self.recs.len() as u64, head: self.head };
        let body = postcard::to_allocvec(&cp).unwrap();
        let sig = self.sk.sign(&[CP_DOMAIN, &body[..]].concat()).to_bytes().to_vec();
        SignedCheckpoint { cp, sig }
    }
    pub fn records(&self) -> &[Record] {
        &self.recs
    }
    pub fn len(&self) -> usize {
        self.recs.len()
    }
}

/// Test helper: sign a checkpoint with an arbitrary key (an attacker's, in tests).
pub fn sign_checkpoint(sk: &SigningKey, cp: &Checkpoint) -> SignedCheckpoint {
    let body = postcard::to_allocvec(cp).unwrap();
    let sig = sk.sign(&[CP_DOMAIN, &body[..]].concat()).to_bytes().to_vec();
    SignedCheckpoint { cp: cp.clone(), sig }
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuditErr {
    BadSeq(u64),
    BrokenChain(u64),
    BadCheckpointSig,
    Truncated { checkpoint: u64, have: u64 },
    Diverged(u64),
}

/// Verify chain integrity and every checkpoint the verifier holds.
pub fn verify_log(vk: &VerifyingKey, recs: &[Record], cps: &[SignedCheckpoint]) -> Result<(), AuditErr> {
    let mut prev = [0u8; 32];
    let mut hashes = Vec::with_capacity(recs.len());
    for (i, r) in recs.iter().enumerate() {
        if r.seq != i as u64 + 1 {
            return Err(AuditErr::BadSeq(r.seq));
        }
        if r.prev != prev {
            return Err(AuditErr::BrokenChain(r.seq));
        }
        prev = record_hash(r);
        hashes.push(prev);
    }
    for c in cps {
        let arr = <[u8; 64]>::try_from(&c.sig[..]).map_err(|_| AuditErr::BadCheckpointSig)?;
        let body = postcard::to_allocvec(&c.cp).unwrap();
        vk.verify_strict(&[CP_DOMAIN, &body[..]].concat(), &Signature::from_bytes(&arr))
            .map_err(|_| AuditErr::BadCheckpointSig)?;
        if c.cp.size > recs.len() as u64 {
            return Err(AuditErr::Truncated { checkpoint: c.cp.size, have: recs.len() as u64 });
        }
        let h = if c.cp.size == 0 { [0u8; 32] } else { hashes[c.cp.size as usize - 1] };
        if h != c.cp.head {
            return Err(AuditErr::Diverged(c.cp.size));
        }
    }
    Ok(())
}
