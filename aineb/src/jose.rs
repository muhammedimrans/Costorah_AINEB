//! Strict JWT (JWS compact) verification for tokens that come from OUTSIDE: Entra / Okta OIDC access tokens
//! and SPIFFE JWT-SVIDs. AINEB's own tokens do not use JOSE (see lib.rs); this module exists only to take in
//! identities from other systems, so it accepts the smallest safe subset and refuses everything else:
//!
//!  * algorithms: only those configured per issuer, from {RS256, ES256}. `none`, HS*, PS*, RS384/512 are refused,
//!    so a public RSA key can never be used as an HMAC secret (alg confusion).
//!  * the key comes ONLY from the configured key set, chosen by `kid`. Headers that carry or point to keys
//!    (`jwk`, `jku`, `x5u`, `x5c`) and `crit` are refused. A kid that matches two keys is refused.
//!  * the key must fit the algorithm (RSA >= 2048 bits with e = 65537 for RS256, P-256 for ES256), and the key's own
//!    `alg` / `use`, if present, must agree.
//!  * strict base64url (no padding, no stray characters), exactly three segments, a size cap, and JSON objects with
//!    NO duplicate member names anywhere (two `aud` members could be read differently by two parsers).
//!  * ES256 signatures are the 64-byte JOSE form (r || s), not DER.
//!  * time: `exp` required, `nbf` honoured, bounded leeway, bounded remaining lifetime.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

pub const MAX_JWT_LEN: usize = 16 * 1024;
pub const MAX_LEEWAY_SECS: u64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    RS256,
    ES256,
}
impl Alg {
    pub fn parse(s: &str) -> Option<Alg> {
        match s {
            "RS256" => Some(Alg::RS256),
            "ES256" => Some(Alg::ES256),
            _ => None,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Alg::RS256 => "RS256",
            Alg::ES256 => "ES256",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyMaterial {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// uncompressed P-256 point: 0x04 || x || y
    P256 { point: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jwk {
    pub kid: String,
    pub alg: Option<String>,
    pub key_use: Option<String>,
    pub key: KeyMaterial,
}

/// Which `use` values a key set may carry for signing keys: "sig" for OIDC JWKS, "jwt-svid" for SPIFFE bundles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySetKind {
    Oidc,
    SpiffeBundle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtErr {
    TooLong,
    Format,
    Base64,
    Json,
    DuplicateMember,
    Alg,
    ForbiddenHeader,
    NoKid,
    UnknownKid,
    AmbiguousKid,
    KeyMismatch,
    BadSignature,
    Expired,
    NotYetValid,
    NoExpiry,
    LifetimeTooLong,
    Issuer,
    Audience,
    Claim(&'static str),
}
impl fmt::Display for JwtErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

// ------------------------------------------------------------------ JSON with duplicate-member detection

/// Deserializes any JSON value, failing if any object (at any depth) repeats a member name.
struct Strict(Value);
impl<'de> serde::Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(Strict)
    }
}
struct StrictVisitor;
impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(v).map(Value::Number).unwrap_or(Value::Null))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut v = Vec::new();
        while let Some(Strict(x)) = a.next_element()? {
            v.push(x);
        }
        Ok(Value::Array(v))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut m = Map::new();
        while let Some(k) = a.next_key::<String>()? {
            let Strict(v) = a.next_value()?;
            if m.insert(k, v).is_some() {
                return Err(de::Error::custom("duplicate member"));
            }
        }
        Ok(Value::Object(m))
    }
}

/// Parse JSON text into an object, refusing duplicate member names at any depth.
pub fn parse_strict_object(bytes: &[u8]) -> Result<Map<String, Value>, JwtErr> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let v = match <Strict as serde::Deserialize>::deserialize(&mut de) {
        Ok(Strict(v)) => v,
        Err(e) if e.to_string().contains("duplicate member") => return Err(JwtErr::DuplicateMember),
        Err(_) => return Err(JwtErr::Json),
    };
    de.end().map_err(|_| JwtErr::Json)?;
    match v {
        Value::Object(m) => Ok(m),
        _ => Err(JwtErr::Json),
    }
}

/// Strict base64url: the URL-safe alphabet only, no padding, canonical trailing bits.
pub fn b64url(s: &str) -> Result<Vec<u8>, JwtErr> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
        return Err(JwtErr::Base64);
    }
    B64.decode(s).map_err(|_| JwtErr::Base64)
}

// ------------------------------------------------------------------ key sets

fn jwk_str<'a>(o: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    o.get(k).and_then(|v| v.as_str())
}

/// Parse a JWKS (`{"keys":[...]}`) or a SPIFFE bundle (same shape, keys tagged `use`).
/// Keys this module cannot use (other kty/crv, encryption keys, X.509-SVID keys) are skipped, not errors:
/// real key sets mix them. A usable key without a kid is skipped too (it could never be selected safely).
pub fn parse_key_set(json: &[u8], kind: KeySetKind) -> Result<Vec<Jwk>, String> {
    let root = parse_strict_object(json).map_err(|e| format!("key set: {e}"))?;
    let keys = root.get("keys").and_then(|k| k.as_array()).ok_or("key set: no keys array")?;
    let mut out = Vec::new();
    for k in keys {
        let Some(o) = k.as_object() else { continue };
        let key_use = jwk_str(o, "use").map(|s| s.to_string());
        let wanted_use = match kind {
            KeySetKind::Oidc => key_use.as_deref().map(|u| u == "sig").unwrap_or(true),
            KeySetKind::SpiffeBundle => key_use.as_deref() == Some("jwt-svid"),
        };
        if !wanted_use {
            continue;
        }
        let Some(kid) = jwk_str(o, "kid").filter(|s| !s.is_empty()) else { continue };
        let key = match jwk_str(o, "kty") {
            Some("RSA") => {
                let (Some(n), Some(e)) = (jwk_str(o, "n"), jwk_str(o, "e")) else { continue };
                let (Ok(n), Ok(e)) = (b64url(n), b64url(e)) else { continue };
                KeyMaterial::Rsa { n, e }
            }
            Some("EC") if jwk_str(o, "crv") == Some("P-256") => {
                let (Some(x), Some(y)) = (jwk_str(o, "x"), jwk_str(o, "y")) else { continue };
                let (Ok(x), Ok(y)) = (b64url(x), b64url(y)) else { continue };
                if x.len() != 32 || y.len() != 32 {
                    continue;
                }
                let mut p = vec![4u8];
                p.extend_from_slice(&x);
                p.extend_from_slice(&y);
                KeyMaterial::P256 { point: p }
            }
            _ => continue,
        };
        out.push(Jwk { kid: kid.to_string(), alg: jwk_str(o, "alg").map(|s| s.to_string()), key_use, key });
    }
    Ok(out)
}

// ------------------------------------------------------------------ verification

/// What the caller requires of a token.
#[derive(Debug, Clone)]
pub struct Policy<'a> {
    pub issuer: Option<&'a str>, // None: checked by the caller (SPIFFE JWT-SVIDs have no fixed iss)
    pub audience: &'a str,
    /// SPIFFE: the aud claim must be exactly one value. OIDC: an array that contains ours is accepted.
    pub single_audience: bool,
    pub algs: &'a [Alg],
    pub leeway_secs: u64,
    /// refuse tokens whose exp is further than this in the future (long-lived tokens are a theft risk)
    pub max_lifetime_secs: u64,
}

#[derive(Debug, Clone)]
pub struct Verified {
    pub header: Map<String, Value>,
    pub claims: Map<String, Value>,
    pub kid: String,
    pub alg: Alg,
    pub exp: u64,
}

/// Read the `iss` and `kid` of a token WITHOUT verifying it, only to choose which issuer configuration and key
/// set to verify it with. Nothing returned here may be trusted.
pub fn peek_unverified(token: &str) -> Result<(Option<String>, Option<String>), JwtErr> {
    let parts = split(token)?;
    let h = parse_strict_object(&b64url(parts[0])?)?;
    let c = parse_strict_object(&b64url(parts[1])?)?;
    Ok((jwk_str(&c, "iss").map(String::from), jwk_str(&h, "kid").map(String::from)))
}

fn split(token: &str) -> Result<[&str; 3], JwtErr> {
    if token.len() > MAX_JWT_LEN {
        return Err(JwtErr::TooLong);
    }
    let p: Vec<&str> = token.split('.').collect();
    if p.len() != 3 {
        return Err(JwtErr::Format);
    }
    Ok([p[0], p[1], p[2]])
}

fn num(c: &Map<String, Value>, k: &str) -> Result<Option<u64>, JwtErr> {
    match c.get(k) {
        None => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or(JwtErr::Claim("numeric date")),
    }
}

/// Verify `token` against `keys` under `pol`. `now` is unix seconds. Returns the verified header and claims.
pub fn verify(token: &str, keys: &[Jwk], pol: &Policy, now: u64) -> Result<Verified, JwtErr> {
    let parts = split(token)?;
    let header = parse_strict_object(&b64url(parts[0])?)?;
    // 1. algorithm: exactly one of the allowed ones
    let alg = jwk_str(&header, "alg").and_then(Alg::parse).ok_or(JwtErr::Alg)?;
    if !pol.algs.contains(&alg) {
        return Err(JwtErr::Alg);
    }
    // 2. never take keys, key URLs or critical extensions from the token itself
    for h in ["jwk", "jku", "x5u", "x5c", "crit"] {
        if header.contains_key(h) {
            return Err(JwtErr::ForbiddenHeader);
        }
    }
    // 3. key selection by kid, from the configured set only
    let kid = jwk_str(&header, "kid").ok_or(JwtErr::NoKid)?.to_string();
    let mut matching = keys.iter().filter(|k| k.kid == kid);
    let key = matching.next().ok_or(JwtErr::UnknownKid)?;
    if matching.next().is_some() {
        return Err(JwtErr::AmbiguousKid);
    }
    if key.alg.as_deref().is_some_and(|a| a != alg.name()) {
        return Err(JwtErr::KeyMismatch);
    }
    // 4. signature over the exact bytes received
    let sig = b64url(parts[2])?;
    let signed = &token.as_bytes()[..parts[0].len() + 1 + parts[1].len()];
    verify_sig(alg, &key.key, signed, &sig)?;
    // 5. claims (only now, after the signature, is the payload parsed for use)
    let claims = parse_strict_object(&b64url(parts[1])?)?;
    let leeway = pol.leeway_secs.min(MAX_LEEWAY_SECS);
    let exp = num(&claims, "exp")?.ok_or(JwtErr::NoExpiry)?;
    if now >= exp.saturating_add(leeway) {
        return Err(JwtErr::Expired);
    }
    if exp > now.saturating_add(pol.max_lifetime_secs) {
        return Err(JwtErr::LifetimeTooLong);
    }
    if let Some(nbf) = num(&claims, "nbf")? {
        if nbf > now.saturating_add(leeway) {
            return Err(JwtErr::NotYetValid);
        }
    }
    if let Some(iat) = num(&claims, "iat")? {
        if iat > now.saturating_add(leeway) {
            return Err(JwtErr::NotYetValid);
        }
    }
    if let Some(iss) = pol.issuer {
        if jwk_str(&claims, "iss") != Some(iss) {
            return Err(JwtErr::Issuer);
        }
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => a == pol.audience,
        Some(Value::Array(v)) if pol.single_audience => v.len() == 1 && v[0].as_str() == Some(pol.audience),
        Some(Value::Array(v)) => !v.is_empty() && v.iter().all(|x| x.is_string()) && v.iter().any(|x| x.as_str() == Some(pol.audience)),
        _ => false,
    };
    if !aud_ok {
        return Err(JwtErr::Audience);
    }
    Ok(Verified { header, claims, kid, alg, exp })
}

fn verify_sig(alg: Alg, key: &KeyMaterial, msg: &[u8], sig: &[u8]) -> Result<(), JwtErr> {
    use aws_lc_rs::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
    match (alg, key) {
        (Alg::RS256, KeyMaterial::Rsa { n, e }) => {
            if e.as_slice() != [1, 0, 1] {
                return Err(JwtErr::KeyMismatch); // only e = 65537
            }
            // RSA_PKCS1_2048_8192_SHA256 refuses moduli outside 2048..8192 bits
            RsaPublicKeyComponents { n: n.as_slice(), e: e.as_slice() }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
                .map_err(|_| JwtErr::BadSignature)
        }
        (Alg::ES256, KeyMaterial::P256 { point }) => {
            if sig.len() != 64 {
                return Err(JwtErr::BadSignature);
            }
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point).verify(msg, sig).map_err(|_| JwtErr::BadSignature)
        }
        _ => Err(JwtErr::KeyMismatch),
    }
}

/// True if the `scp` claim (space-separated string, as Entra and Okta both may send, or an array) holds `scope`.
pub fn has_scope(claims: &Map<String, Value>, scope: &str) -> bool {
    match claims.get("scp") {
        Some(Value::String(s)) => s.split(' ').any(|x| x == scope),
        Some(Value::Array(v)) => v.iter().any(|x| x.as_str() == Some(scope)),
        _ => false,
    }
}

// ------------------------------------------------------------------ SPIFFE IDs

/// Validate a SPIFFE ID per the SPIFFE ID spec and return (trust_domain, path).
/// Refused: other schemes, upper case, ports, userinfo, query, fragment, percent-encoding, empty / dot segments,
/// trailing slash, and anything longer than 2048 bytes.
pub fn parse_spiffe_id(id: &str) -> Result<(&str, &str), &'static str> {
    if id.len() > 2048 {
        return Err("too long");
    }
    let rest = id.strip_prefix("spiffe://").ok_or("scheme")?;
    let (td, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if td.is_empty() || td.len() > 255 || !td.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-' || c == b'_') {
        return Err("trust domain");
    }
    if path.is_empty() {
        return Err("no path (a trust domain alone is not a workload)");
    }
    for seg in path[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err("path segment");
        }
        if !seg.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-' || c == b'_') {
            return Err("path character");
        }
    }
    Ok((td, path))
}

// ------------------------------------------------------------------ phase 15: Security Event Tokens (RFC 8417)

/// Verify a Security Event Token (RFC 8417) from an SSF transmitter. Same header and key rules as [`verify`]
/// (configured algorithms only, key chosen by `kid` from the configured set, no keys or URLs from the token), plus:
/// `typ` must be `secevent+jwt`; `iss`, `aud`, `iat`, `jti` and a non-empty `events` object are required; a SET
/// older than `max_age_secs` or issued in the future is refused; `exp` is optional (SETs normally carry none) but
/// honoured if present. The returned `exp` is 0.
pub fn verify_set(token: &str, keys: &[Jwk], algs: &[Alg], issuer: &str, audience: &str, now: u64, max_age_secs: u64, leeway_secs: u64) -> Result<Verified, JwtErr> {
    let parts = split(token)?;
    let header = parse_strict_object(&b64url(parts[0])?)?;
    let alg = jwk_str(&header, "alg").and_then(Alg::parse).ok_or(JwtErr::Alg)?;
    if !algs.contains(&alg) {
        return Err(JwtErr::Alg);
    }
    for h in ["jwk", "jku", "x5u", "x5c", "crit"] {
        if header.contains_key(h) {
            return Err(JwtErr::ForbiddenHeader);
        }
    }
    let typ = jwk_str(&header, "typ").map(|t| t.to_ascii_lowercase());
    if !matches!(typ.as_deref(), Some("secevent+jwt") | Some("application/secevent+jwt")) {
        return Err(JwtErr::Claim("typ"));
    }
    let kid = jwk_str(&header, "kid").ok_or(JwtErr::NoKid)?.to_string();
    let mut matching = keys.iter().filter(|k| k.kid == kid);
    let key = matching.next().ok_or(JwtErr::UnknownKid)?;
    if matching.next().is_some() {
        return Err(JwtErr::AmbiguousKid);
    }
    if key.alg.as_deref().is_some_and(|a| a != alg.name()) {
        return Err(JwtErr::KeyMismatch);
    }
    let sig = b64url(parts[2])?;
    let signed = &token.as_bytes()[..parts[0].len() + 1 + parts[1].len()];
    verify_sig(alg, &key.key, signed, &sig)?;
    let claims = parse_strict_object(&b64url(parts[1])?)?;
    let leeway = leeway_secs.min(MAX_LEEWAY_SECS);
    if jwk_str(&claims, "iss") != Some(issuer) {
        return Err(JwtErr::Issuer);
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => a == audience,
        Some(Value::Array(v)) => !v.is_empty() && v.iter().all(|x| x.is_string()) && v.iter().any(|x| x.as_str() == Some(audience)),
        _ => false,
    };
    if !aud_ok {
        return Err(JwtErr::Audience);
    }
    let iat = num(&claims, "iat")?.ok_or(JwtErr::Claim("iat"))?;
    if iat > now.saturating_add(leeway) {
        return Err(JwtErr::NotYetValid);
    }
    if now.saturating_sub(iat) > max_age_secs {
        return Err(JwtErr::Expired);
    }
    if let Some(exp) = num(&claims, "exp")? {
        if now >= exp.saturating_add(leeway) {
            return Err(JwtErr::Expired);
        }
    }
    match jwk_str(&claims, "jti") {
        Some(j) if !j.is_empty() && j.len() <= 256 => {}
        _ => return Err(JwtErr::Claim("jti")),
    }
    match claims.get("events") {
        Some(Value::Object(e)) if !e.is_empty() && e.values().all(|v| v.is_object()) => {}
        _ => return Err(JwtErr::Claim("events")),
    }
    Ok(Verified { header, claims, kid, alg, exp: 0 })
}
