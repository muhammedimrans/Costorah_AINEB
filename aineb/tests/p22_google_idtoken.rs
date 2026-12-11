//! Phase 22: a Google-shaped OpenID Connect ID token as the human's token in aineb-idsvc.
//! Google ID tokens carry no delegated scope (`scp`) and `email_verified` is a JSON boolean, so an issuer can be
//! marked `id_token: true`. Checked here: accepted only then, only for its own audience, only with a verified e-mail
//! (boolean compared as JSON text), and never with a foreign audience or a missing subject claim.
use aineb_token::idsvc::*;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKey, KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

const GOOGLE: &str = "https://accounts.google.com";
const CLIENT: &str = "123456789-abc.apps.googleusercontent.com";

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

struct Rsa(RsaKey);
impl Rsa {
    fn jwk(&self) -> Value {
        let p = PublicKeyComponents::<Vec<u8>>::from(self.0.public_key());
        json!({"kty": "RSA", "kid": "g1", "use": "sig", "alg": "RS256", "n": B64.encode(&p.n), "e": B64.encode(&p.e)})
    }
    fn jwt(&self, claims: &Value) -> String {
        let si = format!("{}.{}", B64.encode(json!({"alg": "RS256", "kid": "g1", "typ": "JWT"}).to_string()), B64.encode(claims.to_string()));
        let mut sig = vec![0u8; self.0.public_modulus_len()];
        self.0.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), si.as_bytes(), &mut sig).unwrap();
        format!("{si}.{}", B64.encode(sig))
    }
}

fn issuer(keys_file: &str, id_token: bool, claims: &[(&str, &str)]) -> HumanIssuerCfg {
    HumanIssuerCfg {
        email_claim: None,        name: "google".into(),
        issuer: GOOGLE.into(),
        audience: CLIENT.into(),
        algs: vec!["RS256".into()],
        keys: KeySourceCfg { file: Some(keys_file.into()), url: None, ca_file: None, refresh_secs: 300, unknown_kid_refetch_secs: 1, max_stale_secs: 86400 },
        subject_claim: "email".into(),
        required_scope: "agent.delegate".into(),
        id_token,
        required_claims: claims.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<HashMap<_, _>>(),
        leeway_secs: 60,
        max_lifetime_secs: 3600,
    }
}

#[test]
fn google_id_token() {
    let dir = std::env::temp_dir().join(format!("aineb-p22-google-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = Rsa(RsaKey::generate(KeySize::Rsa2048).unwrap());
    let kf = dir.join("google-jwks.json");
    std::fs::write(&kf, json!({"keys": [key.jwk()]}).to_string()).unwrap();
    let kf = kf.to_string_lossy().to_string();
    let bundle = dir.join("bundle.json");
    std::fs::write(&bundle, json!({"keys": [], "spiffe_sequence": 1}).to_string()).unwrap();
    let cfg = IdSvcConfig {
        iss: "aineb-idsvc".into(), aud: "gw".into(), kid: 1, signing_key_file: String::new(), listen: "127.0.0.1:0".into(), tls: None, token_ttl_secs: 120,
        human_issuers: vec![], audit_file: None, grants: vec![],
        spiffe: SpiffeCfg { trust_domain: "aineb.lab".into(), audience: "aineb-idsvc".into(), bundle: KeySourceCfg { file: Some(bundle.to_string_lossy().to_string()), url: None, ca_file: None, refresh_secs: 300, unknown_kid_refetch_secs: 1, max_stale_secs: 86400 }, leeway_secs: 30, max_lifetime_secs: 3600 },
    };
    let core = Core::new(cfg, SigningKey::from_bytes(&[3u8; 32])).unwrap();
    let t = now();
    let tok = |aud: &str, verified: Value, email: Option<&str>| {
        let mut c = json!({"iss": GOOGLE, "aud": aud, "azp": aud, "sub": "110248495921238986420", "email_verified": verified, "iat": t - 5, "exp": t + 3000});
        if let Some(e) = email {
            c["email"] = json!(e);
        }
        key.jwt(&c)
    };
    let verified = [("email_verified", "true")];
    let good = tok(CLIENT, json!(true), Some("person@example.com"));
    let mut fails = Vec::new();
    let mut chk = |label: &str, ok: bool, got: &Result<Value, String>| {
        println!("{} {label}   [{}]", if ok { "ok  " } else { "FAIL" }, match got { Ok(v) => v.to_string(), Err(e) => e.clone() });
        if !ok {
            fails.push(label.to_string());
        }
    };
    let r = core.check_issuer(issuer(&kf, true, &verified), None, Some(&good), t);
    chk("id_token issuer: a Google ID token for our client, verified e-mail: accepted", r.is_ok(), &r);
    let r = core.check_issuer(issuer(&kf, false, &verified), None, Some(&good), t);
    chk("the same token with id_token off: refused (no delegated scope)", r.as_ref().is_err_and(|e| e.contains("scope")), &r);
    let r = core.check_issuer(issuer(&kf, true, &verified), None, Some(&tok("32555940559.apps.googleusercontent.com", json!(true), Some("person@example.com"))), t);
    chk("a Google ID token for ANOTHER client (gcloud's): refused", r.is_err(), &r);
    let r = core.check_issuer(issuer(&kf, true, &verified), None, Some(&tok(CLIENT, json!(false), Some("person@example.com"))), t);
    chk("email_verified false (a JSON boolean): refused", r.as_ref().is_err_and(|e| e.contains("email_verified")), &r);
    let r = core.check_issuer(issuer(&kf, true, &verified), None, Some(&tok(CLIENT, json!("true"), Some("person@example.com"))), t);
    chk("email_verified as the string \"true\" still matches", r.is_ok(), &r);
    let r = core.check_issuer(issuer(&kf, true, &verified), None, Some(&tok(CLIENT, json!(true), None)), t);
    chk("no e-mail claim (the subject claim): refused", r.as_ref().is_err_and(|e| e.contains("subject")), &r);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(fails.is_empty(), "failed: {fails:?}");
}
