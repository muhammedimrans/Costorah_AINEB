//! Post-quantum signatures for long-lived evidence (phase 14, later item): ML-DSA-65 (FIPS 204), hybrid with Ed25519.
//!
//! Per-request proof of possession stays Ed25519: a PoP is worthless 5 seconds after it is made, so a future quantum
//! computer gains nothing by breaking it. Evidence is different — audit checkpoints anchored in a transparency log,
//! receipts, signed deploy bundles — someone may need to trust them in ten years. Those get BOTH signatures: an
//! attacker must break Ed25519 AND ML-DSA-65 to forge one.
//!
//! The ML-DSA context string carries the AINEB domain (e.g. `aineb-audit-head-v1`), so a signature made for one kind
//! of evidence never verifies as another. Implementation: RustCrypto `ml-dsa` 0.1.3 (pure Rust; not FIPS-validated,
//! no side-channel audit known to us — see the lab step).

use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey};

pub const PUBKEY_LEN: usize = 1952;
pub const SIG_LEN: usize = 3309;

pub struct PqKey {
    sk: SigningKey<MlDsa65>,
}
impl PqKey {
    /// Deterministic from a 32-byte seed (FIPS 204 KeyGen_internal), so the key file is just the seed.
    pub fn from_seed(seed: &[u8; 32]) -> PqKey {
        PqKey { sk: SigningKey::<MlDsa65>::from_seed(&(*seed).into()) }
    }
    pub fn public(&self) -> Vec<u8> {
        use ml_dsa::Keypair;
        self.sk.verifying_key().encode().to_vec()
    }
    pub fn sign(&self, domain: &str, msg: &[u8]) -> Vec<u8> {
        self.sk.expanded_key().sign_deterministic(msg, domain.as_bytes()).expect("ml-dsa sign").encode().to_vec()
    }
}

pub fn verify(public: &[u8], domain: &str, msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = <&EncodedVerifyingKey<MlDsa65>>::try_from(public) else { return false };
    let vk = VerifyingKey::<MlDsa65>::decode(pk);
    let Ok(es) = sig.try_into() else { return false };
    let Some(s) = Signature::<MlDsa65>::decode(es) else { return false };
    vk.verify_with_context(msg, domain.as_bytes(), &s)
}
