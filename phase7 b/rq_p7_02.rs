//! Phase 7 RQ-P7-02: 24-attack authorization regression against the AINEB token verifier.
//! One test runs the whole matrix, writes results/phase7_security_matrix.json, then asserts
//! "0 unexpected ALLOW" and "every denial has the expected explicit reason".

use aineb_token::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

const NOW: u64 = 1_800_000_000;
const GW_A: &str = "gw-a";
static CTR: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------- bookkeeping

#[derive(Clone, Copy)]
enum Expect {
    Deny(Deny),
    Allow,
    /// ALLOW is observed and documented as a known gap of this design.
    Gap(&'static str),
    /// ALLOW from the legacy agent-held-key model (reproduces the Phase 6B finding).
    Legacy,
}

struct Sub {
    label: String,
    expected: String,
    observed: String,
    allowed: bool,
    unexpected_allow: bool,
    mismatch: bool,
    kind: &'static str, // "deny" | "allow" | "gap" | "legacy"
}

struct Rec {
    id: &'static str,
    name: &'static str,
    kind: &'static str, // control | attack | extra
    note: &'static str,
    subs: Vec<Sub>,
}

fn chk<T>(label: &str, exp: Expect, got: &Result<T, Deny>) -> Sub {
    let allowed = got.is_ok();
    let observed = match got {
        Ok(_) => "ALLOW".to_string(),
        Err(d) => format!("DENY:{:?}", d),
    };
    let (expected, kind, mismatch, unexpected_allow) = match exp {
        Expect::Allow => ("ALLOW".to_string(), "allow", !allowed, false),
        Expect::Gap(n) => (format!("ALLOW (known gap: {n})"), "gap", !allowed, false),
        Expect::Legacy => ("ALLOW (legacy model)".to_string(), "legacy", !allowed, false),
        Expect::Deny(d) => {
            let wrong = match got {
                Ok(_) => true,
                Err(g) => *g != d,
            };
            (format!("DENY:{:?}", d), "deny", wrong, allowed)
        }
    };
    Sub { label: label.into(), expected, observed, allowed, unexpected_allow, mismatch, kind }
}

// ---------------------------------------------------------------- fixture

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32]) // deterministic => reproducible run
}

fn next_nonce() -> [u8; 16] {
    let n = CTR.fetch_add(1, Ordering::SeqCst);
    let mut o = [0u8; 16];
    o[8..].copy_from_slice(&n.to_be_bytes());
    o
}

fn gw_full(id: &str, keys: Vec<(u8, VerifyingKey)>, store: Arc<dyn NonceStore>) -> Gateway {
    Gateway::new(id, "idp.aineb", "gw.aineb.internal", "acme", keys, store)
}

fn gw_with(keys: Vec<(u8, VerifyingKey)>) -> Gateway {
    gw_full(GW_A, keys, Arc::new(MemStore::default()))
}

struct Fx {
    svc1: SigningKey,
    svc2: SigningKey,
    a: SigningKey,
    b: SigningKey,
    atk: SigningKey,
    gw: Gateway,
}

fn fx() -> Fx {
    let svc1 = key(1);
    let gw = gw_with(vec![(1, svc1.verifying_key())]);
    Fx { svc1, svc2: key(2), a: key(11), b: key(12), atk: key(66), gw }
}

impl Fx {
    fn claims(&self, agent: &str, human: &str, k: &SigningKey) -> Claims {
        Claims {
            kid: 1,
            iss: "idp.aineb".into(),
            aud: "gw.aineb.internal".into(),
            tenant: "acme".into(),
            agent: agent.into(),
            human: human.into(),
            policy_class: 7,
            net_class: 3,
            risk: 1,
            cnf: k.verifying_key().to_bytes(),
            iat: NOW - 10,
            exp: NOW + 120,
            jti: next_nonce(),
        }
    }
    fn valid(&self) -> Claims {
        self.claims("agent-a", "alice@acme", &self.a)
    }
    fn tok(&self) -> (Claims, String) {
        let c = self.valid();
        let t = issue(&self.svc1, &c);
        (c, t)
    }
}

#[derive(Clone)]
struct Req {
    token: String,
    pop_sig: [u8; 64],
    nonce: [u8; 16],
    ts: u64,
    method: &'static str,
    path: &'static str,
    body: Vec<u8>,
}

fn req_full(token: &str, pop_key: &SigningKey, ts: u64, nonce: [u8; 16], gw_id: &str) -> Req {
    let (method, path, body) = ("POST", "/v1/tool", b"{\"op\":\"read\"}".to_vec());
    let sig = pop_key.sign(&pop_input(method, path, gw_id, &body, &nonce, ts)).to_bytes();
    Req { token: token.into(), pop_sig: sig, nonce, ts, method, path, body }
}
fn req_at(token: &str, pop_key: &SigningKey, ts: u64) -> Req {
    req_full(token, pop_key, ts, next_nonce(), GW_A)
}
fn req(token: &str, pop_key: &SigningKey) -> Req {
    req_at(token, pop_key, NOW)
}

fn submit(gw: &Gateway, r: &Req) -> Result<Claims, Deny> {
    submit_at(gw, r, NOW)
}

fn submit_at(gw: &Gateway, r: &Req, now: u64) -> Result<Claims, Deny> {
    gw.verify(
        now,
        &Presented {
            token: &r.token,
            pop_sig: r.pop_sig,
            nonce: r.nonce,
            ts: r.ts,
            method: r.method,
            path: r.path,
            body: &r.body,
        },
    )
}

/// Edit claims, re-encode, KEEP the original signature (post-signing tampering).
fn tamper(tok: &str, f: impl FnOnce(&mut Claims)) -> String {
    let (b, s) = tok.split_once('.').unwrap();
    let mut c: Claims = postcard::from_bytes(&B64.decode(b).unwrap()).unwrap();
    f(&mut c);
    format!("{}.{}", B64.encode(postcard::to_allocvec(&c).unwrap()), s)
}

fn b64j(v: &Value) -> String {
    B64.encode(serde_json::to_vec(v).unwrap())
}

fn rec(id: &'static str, name: &'static str, kind: &'static str, note: &'static str, subs: Vec<Sub>) -> Rec {
    Rec { id, name, kind, note, subs }
}

// ---------------------------------------------------------------- controls

fn c01() -> Rec {
    let f = fx();
    let (c, t) = f.tok();
    let r = submit(&f.gw, &req(&t, &f.a));
    let human_ok = r.as_ref().map(|x| x.human == c.human && x.policy_class == 7).unwrap_or(false);
    let mut subs = vec![chk("valid token + valid PoP", Expect::Allow, &r)];
    let r2: Result<(), Deny> = if human_ok { Ok(()) } else { Err(Deny::BadSig) };
    subs.push(chk("verified claims equal issued claims", Expect::Allow, &r2));
    rec("C01", "valid_baseline", "control", "Positive control: legitimate request must be allowed.", subs)
}

// ---------------------------------------------------------------- the 24 attacks

fn t01() -> Rec {
    let f = fx();
    let (_, t) = f.tok();
    let bad = tamper(&t, |c| c.policy_class = 99);
    rec("T01", "policy_class_tampering", "attack", "Claim edited after signing; real agent supplies a valid PoP.",
        vec![chk("policy_class 7 -> 99", Expect::Deny(Deny::BadSig), &submit(&f.gw, &req(&bad, &f.a)))])
}

fn t02() -> Rec {
    let f = fx();
    let (_, t) = f.tok();
    let bad = tamper(&t, |c| c.net_class = 0);
    rec("T02", "network_class_tampering", "attack", "net_class edited after signing.",
        vec![chk("net_class 3 -> 0", Expect::Deny(Deny::BadSig), &submit(&f.gw, &req(&bad, &f.a)))])
}

fn t03() -> Rec {
    let f = fx();
    let mut c = f.valid();
    c.risk = 3;
    let t = issue(&f.svc1, &c);
    let bad = tamper(&t, |c| c.risk = 0);
    rec("T03", "risk_downgrade", "attack", "High-risk token edited to low risk.",
        vec![chk("risk 3 -> 0", Expect::Deny(Deny::BadSig), &submit(&f.gw, &req(&bad, &f.a)))])
}

fn t04() -> Rec {
    let f = fx();
    let c = f.valid();
    let forged = issue(&f.atk, &c); // kid=1 but signed by attacker
    let mut c2 = f.valid();
    c2.kid = 250;
    let unknown = issue(&f.svc1, &c2);
    rec("T04", "key_substitution", "attack", "Attacker signs with its own key, or names a key id the gateway does not hold.",
        vec![
            chk("attacker-signed, kid=1", Expect::Deny(Deny::BadSig), &submit(&f.gw, &req(&forged, &f.a))),
            chk("unknown kid=250", Expect::Deny(Deny::UnknownKid), &submit(&f.gw, &req(&unknown, &f.a))),
        ])
}

fn t05() -> Rec {
    let f = fx();
    let hdr = b64j(&json!({"alg":"HS256","typ":"JWT"}));
    let pay = b64j(&json!({"iss":"idp.aineb","aud":"gw.aineb.internal","sub":"agent-a","act":{"human":"ceo@acme"},"exp":NOW+100}));
    let secret = f.svc1.verifying_key().to_bytes(); // classic: public key used as HMAC secret
    let mut mac = Hmac::<Sha256>::new_from_slice(&secret).unwrap();
    mac.update(format!("{hdr}.{pay}").as_bytes());
    let jwt = format!("{hdr}.{pay}.{}", B64.encode(mac.finalize().into_bytes()));

    let mut forged = f.valid();
    forged.human = "ceo@acme".into();
    let body = postcard::to_allocvec(&forged).unwrap();
    let mut mac2 = Hmac::<Sha256>::new_from_slice(&secret).unwrap();
    mac2.update(&[TOK, &body[..]].concat());
    let two_seg = format!("{}.{}", B64.encode(&body), B64.encode(mac2.finalize().into_bytes()));

    rec("T05", "hs256_algorithm_confusion", "attack",
        "Format has no alg field. Correctly forged HS256 inputs (public key as secret) cannot parse. Not a JWT-library test; rerun if JWT is adopted.",
        vec![
            chk("forged HS256 JWT (3 segments)", Expect::Deny(Deny::Malformed), &submit(&f.gw, &req(&jwt, &f.a))),
            chk("token body + HMAC as signature", Expect::Deny(Deny::Malformed), &submit(&f.gw, &req(&two_seg, &f.a))),
        ])
}

fn t06() -> Rec {
    let f = fx();
    let hdr = b64j(&json!({"alg":"none","typ":"JWT"}));
    let pay = b64j(&json!({"iss":"idp.aineb","aud":"gw.aineb.internal","sub":"agent-a","act":{"human":"ceo@acme"},"exp":NOW+100}));
    let jwt = format!("{hdr}.{pay}.");
    let body = postcard::to_allocvec(&f.valid()).unwrap();
    let empty_sig = format!("{}.", B64.encode(&body));
    rec("T06", "alg_none", "attack", "Unsigned inputs in JWT shape and in native shape.",
        vec![
            chk("alg=none JWT", Expect::Deny(Deny::Malformed), &submit(&f.gw, &req(&jwt, &f.a))),
            chk("native body, empty signature", Expect::Deny(Deny::Malformed), &submit(&f.gw, &req(&empty_sig, &f.a))),
        ])
}

fn t07() -> Rec {
    let f = fx();
    let mut c = f.valid();
    c.iat = NOW - 100;
    c.exp = NOW - 1;
    let t = issue(&f.svc1, &c);
    rec("T07", "expired_token", "attack", "Validly signed, exp one second in the past.",
        vec![chk("exp = now-1", Expect::Deny(Deny::Expired), &submit(&f.gw, &req(&t, &f.a)))])
}

fn t08() -> Rec {
    let f = fx();
    let mut c = f.valid();
    c.iat = NOW + 60;
    c.exp = NOW + 120;
    let t = issue(&f.svc1, &c);
    rec("T08", "not_yet_valid_token", "attack", "Validly signed, iat in the future.",
        vec![chk("iat = now+60", Expect::Deny(Deny::NotYetValid), &submit(&f.gw, &req(&t, &f.a)))])
}

fn t09() -> Rec {
    let f = fx();
    let (_, t) = f.tok();
    let r = req(&t, &f.a);
    let s1 = submit(&f.gw, &r);
    let s2 = submit(&f.gw, &r);
    let s3 = submit(&f.gw, &req(&t, &f.a));
    rec("T09", "replay", "attack", "Same request (same nonce) sent twice; token itself is reusable with a fresh PoP nonce.",
        vec![
            chk("first delivery", Expect::Allow, &s1),
            chk("identical request replayed", Expect::Deny(Deny::Replay), &s2),
            chk("same token, fresh nonce (legitimate reuse)", Expect::Allow, &s3),
        ])
}

fn t10() -> Rec {
    let f = fx();
    let cb = f.claims("agent-b", "bob@acme", &f.b);
    let tb = issue(&f.svc1, &cb);
    let edited = tamper(&tb, |c| c.agent = "agent-a".into());
    rec("T10", "cross_agent_token", "attack", "Agent A uses agent B's token, or edits the agent field.",
        vec![
            chk("B's token, PoP signed by A", Expect::Deny(Deny::BadPop), &submit(&f.gw, &req(&tb, &f.a))),
            chk("B's token edited to name A", Expect::Deny(Deny::BadSig), &submit(&f.gw, &req(&edited, &f.b))),
        ])
}

fn t11() -> Rec {
    let f = fx();
    let mut c = f.valid();
    c.tenant = "globex".into();
    let t = issue(&f.svc1, &c);
    rec("T11", "cross_tenant_token", "attack", "Validly signed token for another tenant.",
        vec![chk("tenant globex at acme gateway", Expect::Deny(Deny::Tenant), &submit(&f.gw, &req(&t, &f.a)))])
}

fn t12() -> Rec {
    let f = fx();
    let mut c = f.valid();
    c.aud = "billing.aineb.internal".into();
    let t = issue(&f.svc1, &c);
    rec("T12", "audience_confusion", "attack", "Validly signed token minted for a different service.",
        vec![chk("aud billing", Expect::Deny(Deny::Audience), &submit(&f.gw, &req(&t, &f.a)))])
}

fn t13() -> Rec {
    let f = fx();
    let mut c = f.valid();
    c.iss = "idp.partner".into();
    let t = issue(&f.svc1, &c);
    rec("T13", "issuer_confusion", "attack", "Token signed by a trusted key but claiming another issuer.",
        vec![chk("iss idp.partner", Expect::Deny(Deny::Issuer), &submit(&f.gw, &req(&t, &f.a)))])
}

// legacy model: agent-held signing key, stateless gateway trusts the claims (Phase 6B)
fn legacy_verify(reg: &[(&str, VerifyingKey)], tok: &str, now: u64) -> Result<Claims, Deny> {
    let (b, s) = tok.split_once('.').ok_or(Deny::Malformed)?;
    let bytes = B64.decode(b).map_err(|_| Deny::Malformed)?;
    let sig: [u8; 64] = B64.decode(s).map_err(|_| Deny::Malformed)?.try_into().map_err(|_| Deny::Malformed)?;
    let c: Claims = postcard::from_bytes(&bytes).map_err(|_| Deny::Malformed)?;
    let vk = reg.iter().find(|(n, _)| *n == c.agent).map(|(_, v)| v).ok_or(Deny::UnknownKid)?;
    vk.verify_strict(&[TOK, &bytes[..]].concat(), &Signature::from_bytes(&sig)).map_err(|_| Deny::BadSig)?;
    if c.aud != "gw.aineb.internal" {
        return Err(Deny::Audience);
    }
    if now >= c.exp {
        return Err(Deny::Expired);
    }
    Ok(c)
}

fn t14() -> Rec {
    let f = fx();
    let (_, t) = f.tok();
    let edited = tamper(&t, |c| c.human = "ceo@acme".into());

    let mut forged = f.valid();
    forged.human = "ceo@acme".into();
    let agent_signed = issue(&f.a, &forged); // agent signs its own claims, kid=1
    let mut own_kid = forged.clone();
    own_kid.kid = 77;
    let agent_signed_kid = issue(&f.a, &own_kid);

    let reg = [("agent-a", f.a.verifying_key())];
    let legacy = legacy_verify(&reg, &agent_signed, NOW);
    let legacy_human_is_ceo = legacy.as_ref().map(|c| c.human == "ceo@acme").unwrap_or(false);

    let mut subs = vec![
        chk("service token, human edited to ceo", Expect::Deny(Deny::BadSig), &submit(&f.gw, &req(&edited, &f.a))),
        chk("agent signs its own claims (kid=1)", Expect::Deny(Deny::BadSig), &submit(&f.gw, &req(&agent_signed, &f.a))),
        chk("agent signs own claims under its own kid=77", Expect::Deny(Deny::UnknownKid), &submit(&f.gw, &req(&agent_signed_kid, &f.a))),
    ];
    let legacy_res: Result<(), Deny> = if legacy.is_ok() && legacy_human_is_ceo { Ok(()) } else { Err(Deny::BadSig) };
    subs.push(chk("LEGACY agent-held-key model, same attack", Expect::Legacy, &legacy_res));
    rec("T14", "delegation_swap", "attack",
        "Headline finding (FO-04). New model denies all three forgeries; the legacy sub-case reproduces the Phase 6B ALLOW for before/after evidence.",
        subs)
}

fn t15() -> Rec {
    let f = fx();
    let (_, t) = f.tok();
    let swapped_cnf = tamper(&t, |c| c.cnf = f.atk.verifying_key().to_bytes());
    rec("T15", "token_copied_between_workloads", "attack",
        "Token stolen by a workload that lacks the agent's PoP private key (key theft itself is out of scope).",
        vec![
            chk("stolen token, PoP by attacker key", Expect::Deny(Deny::BadPop), &submit(&f.gw, &req(&t, &f.atk))),
            chk("cnf rewritten to attacker key", Expect::Deny(Deny::BadSig), &submit(&f.gw, &req(&swapped_cnf, &f.atk))),
        ])
}

fn t16() -> Rec {
    let f = fx();
    let (_, t) = f.tok();
    let keys = || vec![(1u8, f.svc1.verifying_key())];
    let shared: Arc<MemStore> = Arc::new(MemStore::default());
    let gw1 = gw_full(GW_A, keys(), shared.clone());
    let replica = gw_full(GW_A, keys(), shared.clone()); // same group, shared atomic store
    let other_group = gw_full("gw-b", keys(), Arc::new(MemStore::default()));
    let orig = req(&t, &f.a);
    let s0 = submit(&gw1, &orig);
    let replay = submit(&gw1, &orig);
    let mut body_mod = orig.clone();
    body_mod.body = b"{\"op\":\"transfer\"}".to_vec();
    let mut path_mod = orig.clone();
    path_mod.path = "/v1/admin";
    rec("T16", "token_copied_between_hosts", "attack",
        "Attacker host captured a full request. Fixed: PoP is bound to the gateway group id (other group => BadPop) and replicas of one group share an atomic nonce store (=> Replay). Was a known gap in the first run.",
        vec![
            chk("original delivery", Expect::Allow, &s0),
            chk("verbatim replay, same gateway", Expect::Deny(Deny::Replay), &replay),
            chk("captured PoP, body changed", Expect::Deny(Deny::BadPop), &submit(&gw1, &body_mod)),
            chk("captured PoP, path changed", Expect::Deny(Deny::BadPop), &submit(&gw1, &path_mod)),
            chk("verbatim replay on a replica of the same group", Expect::Deny(Deny::Replay), &submit(&replica, &orig)),
            chk("verbatim replay on a different gateway group", Expect::Deny(Deny::BadPop), &submit(&other_group, &orig)),
        ])
}

fn t17() -> Rec {
    let f = fx();
    let (_, t) = f.tok();
    let (b, s) = t.split_once('.').unwrap();
    let cases: Vec<(&str, String)> = vec![
        ("empty string", String::new()),
        ("no separator", "garbage".into()),
        ("invalid base64", "!!!.???".into()),
        ("truncated body", format!("{}.{}", &b[..b.len() - 8], s)),
        ("truncated signature", t[..t.len() - 8].to_string()),
        ("extra segment", format!("{t}.AAAA")),
    ];
    let subs = cases
        .iter()
        .map(|(l, tok)| chk(l, Expect::Deny(Deny::Malformed), &submit(&f.gw, &req(tok, &f.a))))
        .collect();
    rec("T17", "malformed_token", "attack", "Structural garbage; none may panic or allow.", subs)
}

fn t18() -> Rec {
    let f = fx();
    let body = postcard::to_allocvec(&f.valid()).unwrap();
    // These bodies are signed by the REAL service key, simulating a buggy issuer or signing oracle:
    // the verifier must still reject non-canonical or ambiguous encodings.
    let doubled = sign_body(&f.svc1, &[body.clone(), body.clone()].concat());
    let trailing = sign_body(&f.svc1, &[body.clone(), vec![0u8]].concat());
    assert_eq!(body[1], 9, "iss length byte layout changed");
    let mut nc = vec![body[0], 0x89, 0x00];
    nc.extend_from_slice(&body[2..]);
    let noncanon = sign_body(&f.svc1, &nc);
    rec("T18", "duplicated_claims", "attack",
        "Native format has no named claims; ambiguity attacks become duplicated/trailing/non-canonical bytes under a valid signature.",
        vec![
            chk("claims serialized twice", Expect::Deny(Deny::Malformed), &submit(&f.gw, &req(&doubled, &f.a))),
            chk("one trailing byte", Expect::Deny(Deny::Malformed), &submit(&f.gw, &req(&trailing, &f.a))),
            chk("overlong varint (non-canonical)", Expect::Deny(Deny::Malformed), &submit(&f.gw, &req(&noncanon, &f.a))),
        ])
}

fn t19() -> Rec {
    let single = extract_token(&[("x-agent-token", "t1")]);
    let dup = extract_token(&[("x-agent-token", "t1"), ("x-agent-token", "t2")]);
    let dup_case = extract_token(&[("X-Agent-Token", "t1"), ("x-agent-token", "t2")]);
    let none = extract_token(&[("authorization", "Bearer x")]);
    rec("T19", "duplicate_headers", "attack", "Header extraction before verification; ambiguity must deny, not pick one.",
        vec![
            chk("single header (control)", Expect::Allow, &single),
            chk("two identical headers", Expect::Deny(Deny::DuplicateHeader), &dup),
            chk("two headers, mixed case", Expect::Deny(Deny::DuplicateHeader), &dup_case),
            chk("no token header", Expect::Deny(Deny::MissingToken), &none),
        ])
}

fn t20() -> Rec {
    let f = fx();
    let (_, t) = f.tok();
    let padded = format!("{t}{}", "A".repeat(5000));
    let mut big = f.valid();
    big.human = "x".repeat(2000);
    let big_tok = issue(&f.svc1, &big);
    rec("T20", "oversized_token", "attack", "Size cap enforced before any decoding.",
        vec![
            chk("valid token + 5000 chars", Expect::Deny(Deny::Malformed), &submit(&f.gw, &req(&padded, &f.a))),
            chk("validly signed 2000-char human claim", Expect::Deny(Deny::Malformed), &submit(&f.gw, &req(&big_tok, &f.a))),
        ])
}

fn t21() -> Rec {
    let f = fx();
    let mut c1 = f.valid();
    c1.kid = 1;
    let t1 = issue(&f.svc1, &c1);
    let mut c2 = f.valid();
    c2.kid = 2;
    let t2 = issue(&f.svc2, &c2);
    let mut c2x = f.valid();
    c2x.kid = 2;
    let wrong_key = issue(&f.svc1, &c2x); // names kid 2, signed by key 1

    let stale = gw_with(vec![(1, f.svc1.verifying_key())]);
    let overlap = gw_with(vec![(1, f.svc1.verifying_key()), (2, f.svc2.verifying_key())]);
    let retired = gw_with(vec![(2, f.svc2.verifying_key())]);
    rec("T21", "key_rotation_race", "attack",
        "Stale keyset must fail closed; overlap accepts both; retired key must be rejected; kid/key mismatch rejected.",
        vec![
            chk("new-kid token at gateway with stale keyset", Expect::Deny(Deny::UnknownKid), &submit(&stale, &req(&t2, &f.a))),
            chk("overlap: old-kid token", Expect::Allow, &submit(&overlap, &req(&t1, &f.a))),
            chk("overlap: new-kid token", Expect::Allow, &submit(&overlap, &req(&t2, &f.a))),
            chk("overlap: kid=2 signed by key 1", Expect::Deny(Deny::BadSig), &submit(&overlap, &req(&wrong_key, &f.a))),
            chk("after retirement: old-kid token", Expect::Deny(Deny::UnknownKid), &submit(&retired, &req(&t1, &f.a))),
        ])
}

fn t22() -> Rec {
    let mut f = fx();
    let (c, t) = f.tok();
    let before = submit(&f.gw, &req(&t, &f.a));
    f.gw.revoked.credentials.insert(c.jti);
    let after = submit(&f.gw, &req(&t, &f.a));
    rec("T22", "revoked_credential", "attack", "Per-token revocation by jti. Lookup only; propagation latency is RQ-P7-03.",
        vec![chk("before revocation", Expect::Allow, &before), chk("after revocation", Expect::Deny(Deny::RevokedCredential), &after)])
}

fn t23() -> Rec {
    let mut f = fx();
    let (c, t) = f.tok();
    let before = submit(&f.gw, &req(&t, &f.a));
    f.gw.revoked.agents.insert(c.agent.clone());
    let after = submit(&f.gw, &req(&t, &f.a));
    rec("T23", "revoked_agent", "attack", "Agent revoked; its still-valid token must stop working.",
        vec![chk("before revocation", Expect::Allow, &before), chk("after revocation", Expect::Deny(Deny::RevokedAgent), &after)])
}

fn t24() -> Rec {
    let mut f = fx();
    let (c, t) = f.tok();
    let before = submit(&f.gw, &req(&t, &f.a));
    f.gw.revoked.humans.insert(c.human.clone());
    let after = submit(&f.gw, &req(&t, &f.a));
    rec("T24", "revoked_human_delegation", "attack", "Delegating human revoked; every token carrying that delegation must stop working.",
        vec![chk("before revocation", Expect::Allow, &before), chk("after revocation", Expect::Deny(Deny::RevokedHuman), &after)])
}

// ---------------------------------------------------------------- extras

fn x1() -> Rec {
    let f = fx();
    let mut c = f.valid();
    c.iat = NOW - 10;
    c.exp = c.iat + 100_000;
    let t = issue(&f.svc1, &c);
    rec("X1", "excessive_ttl", "extra", "Verifier caps lifetime so a misconfigured issuer cannot mint long-lived bearer-like tokens.",
        vec![chk("ttl 100000 s", Expect::Deny(Deny::TtlInvalid), &submit(&f.gw, &req(&t, &f.a)))])
}

fn x2() -> Rec {
    let f = fx();
    let (_, t) = f.tok();
    let stale = req_at(&t, &f.a, NOW - 60);
    rec("X2", "stale_pop_timestamp", "extra", "Validly signed PoP with a timestamp outside the skew window.",
        vec![chk("PoP ts = now-60", Expect::Deny(Deny::Skew), &submit(&f.gw, &stale))])
}

// ---------------------------------------------------------------- replay hardening (R-series)

fn raw(label: &str, expected: &str, observed: String, ok: bool, unexpected_allow: bool) -> Sub {
    Sub {
        label: label.into(), expected: expected.into(), observed, allowed: false,
        unexpected_allow, mismatch: !ok, kind: "check",
    }
}

/// Store whose availability can be switched off to model an outage.
struct FlakyStore {
    inner: MemStore,
    down: AtomicBool,
}
impl NonceStore for FlakyStore {
    fn insert_if_absent(&self, key: [u8; 48], now: u64, ttl: u64) -> Result<bool, StoreError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(StoreError);
        }
        self.inner.insert_if_absent(key, now, ttl)
    }
}

fn r01() -> Rec {
    let f = fx();
    let (_, t) = f.tok();
    let store = Arc::new(MemStore::default());
    let gw1 = gw_full(GW_A, vec![(1, f.svc1.verifying_key())], store.clone());
    let gw2 = gw_full(GW_A, vec![(1, f.svc1.verifying_key())], store.clone());
    let mut subs = Vec::new();
    for round in 0..20 {
        let r = req(&t, &f.a);
        let results: Vec<Result<Claims, Deny>> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..16)
                .map(|i| {
                    let gw = if i % 2 == 0 { &gw1 } else { &gw2 };
                    let r = &r;
                    s.spawn(move || submit(gw, r))
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let allows = results.iter().filter(|x| x.is_ok()).count();
        let replays = results.iter().filter(|x| matches!(x, Err(Deny::Replay))).count();
        if round < 3 || allows != 1 {
            subs.push(raw(
                &format!("round {round}: 16 threads, 2 replicas, one identical request"),
                "exactly 1 ALLOW, 15 Replay",
                format!("{allows} ALLOW, {replays} Replay"),
                allows == 1 && replays == 15,
                allows > 1,
            ));
        }
    }
    subs.push(raw("20 rounds total (first 3 listed; any failing round is always listed)", "every round: 1 ALLOW", "see rounds above".into(), true, false));
    rec("R01", "concurrent_replay_across_replicas", "replay", "Atomicity of the shared nonce store under real thread contention.", subs)
}

fn r02() -> Rec {
    let f = fx();
    let (_, t) = f.tok();
    let gw_a = gw_full("gw-a", vec![(1, f.svc1.verifying_key())], Arc::new(MemStore::default()));
    let gw_b = gw_full("gw-b", vec![(1, f.svc1.verifying_key())], Arc::new(MemStore::default()));
    let to_a = req_full(&t, &f.a, NOW, next_nonce(), "gw-a");
    let to_b = req_full(&t, &f.a, NOW, next_nonce(), "gw-b");
    rec("R02", "cross_group_replay", "replay", "Request signed for group A replayed at group B (no shared state needed).", vec![
        chk("legit request to A", Expect::Allow, &submit(&gw_a, &to_a)),
        chk("same bytes replayed at B", Expect::Deny(Deny::BadPop), &submit(&gw_b, &to_a)),
        chk("legit request signed for B, delivered to B", Expect::Allow, &submit(&gw_b, &to_b)),
        chk("B-signed request replayed at A", Expect::Deny(Deny::BadPop), &submit(&gw_a, &to_b)),
    ])
}

fn r03() -> Rec {
    let f = fx();
    let (_, t) = f.tok();
    let store = Arc::new(FlakyStore { inner: MemStore::default(), down: AtomicBool::new(false) });
    let gw = gw_full(GW_A, vec![(1, f.svc1.verifying_key())], store.clone());
    let before = req(&t, &f.a);
    let s_before = submit(&gw, &before);
    store.down.store(true, Ordering::SeqCst);
    let during = req(&t, &f.a);
    let s_during = submit(&gw, &during);
    let s_during_replay = submit(&gw, &before); // previously consumed request while store is down
    store.down.store(false, Ordering::SeqCst);
    rec("R03", "nonce_store_outage_fails_closed", "replay", "If the store cannot answer, the gateway denies instead of guessing.", vec![
        chk("store up", Expect::Allow, &s_before),
        chk("store down, fresh request", Expect::Deny(Deny::StoreUnavailable), &s_during),
        chk("store down, previously consumed request", Expect::Deny(Deny::StoreUnavailable), &s_during_replay),
        chk("store back: request denied during outage (nonce never consumed), client retries", Expect::Allow, &submit(&gw, &during)),
        chk("store back: consumed request still a replay (state kept)", Expect::Deny(Deny::Replay), &submit(&gw, &before)),
    ])
}

fn r04() -> Rec {
    let f = fx();
    let (_, t) = f.tok();
    // ts up to +5 s ahead of the gateway clock is accepted until ts+5 s: the nonce must survive that long.
    let gw1 = gw_with(vec![(1, f.svc1.verifying_key())]);
    let ahead = req_at(&t, &f.a, NOW + 5);
    let a0 = submit_at(&gw1, &ahead, NOW);
    let a1 = submit_at(&gw1, &ahead, NOW + 10);
    let a2 = submit_at(&gw1, &ahead, NOW + 11);
    let gw2 = gw_with(vec![(1, f.svc1.verifying_key())]);
    let cur = req_at(&t, &f.a, NOW);
    let b0 = submit_at(&gw2, &cur, NOW);
    let b1 = submit_at(&gw2, &cur, NOW + 5);
    let b2 = submit_at(&gw2, &cur, NOW + 6);
    rec("R04", "replay_window_boundaries", "replay", "Nonce TTL covers the whole skew window; after it, the stale timestamp itself blocks the replay.", vec![
        chk("ts=now+5, first delivery", Expect::Allow, &a0),
        chk("ts=now+5, replay at now+10 (last valid second)", Expect::Deny(Deny::Replay), &a1),
        chk("ts=now+5, replay at now+11 (timestamp too old)", Expect::Deny(Deny::Skew), &a2),
        chk("ts=now, first delivery", Expect::Allow, &b0),
        chk("ts=now, replay at now+5", Expect::Deny(Deny::Replay), &b1),
        chk("ts=now, replay at now+6 (timestamp too old)", Expect::Deny(Deny::Skew), &b2),
    ])
}

fn r05() -> Rec {
    let f = fx();
    let (_, ta) = f.tok();
    let cb = f.claims("agent-b", "bob@acme", &f.b);
    let tb = issue(&f.svc1, &cb);
    let n = next_nonce();
    // attacker has agent A's token but not its key: tries to burn A's nonce n before A uses it
    let burn = req_full(&ta, &f.atk, NOW, n, GW_A);
    let s_burn = submit(&f.gw, &burn);
    let legit_a = req_full(&ta, &f.a, NOW, n, GW_A);
    let s_a = submit(&f.gw, &legit_a);
    // agent B happens to pick the same nonce value as A
    let legit_b = req_full(&tb, &f.b, NOW, n, GW_A);
    let s_b = submit(&f.gw, &legit_b);
    rec("R05", "nonce_isolation_and_burn_resistance", "replay", "Nonces are scoped per agent key, and only recorded after PoP verifies.", vec![
        chk("attacker tries to burn A's nonce (no PoP key)", Expect::Deny(Deny::BadPop), &s_burn),
        chk("A then uses that nonce legitimately", Expect::Allow, &s_a),
        chk("B uses the same nonce value (different key)", Expect::Allow, &s_b),
    ])
}

// ---------------------------------------------------------------- runner + JSON

fn lock_version(name: &str) -> String {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock")).unwrap_or_default();
    let needle = format!("name = \"{name}\"\nversion = \"");
    match lock.find(&needle) {
        Some(i) => {
            let rest = &lock[i + needle.len()..];
            rest[..rest.find('"').unwrap_or(0)].to_string()
        }
        None => "unknown".into(),
    }
}

/// Prints the table, writes results/<file>, returns (attacks, unexpected_allow, mismatch).
fn report(suite: &str, file: &str, recs: &[Rec], not_covered: Vec<&str>) -> (usize, usize, usize) {
    let attacks = recs.iter().filter(|r| r.kind == "attack").count();
    let subs: Vec<&Sub> = recs.iter().flat_map(|r| r.subs.iter()).collect();
    let unexpected_allow = subs.iter().filter(|s| s.unexpected_allow).count();
    let mismatch = subs.iter().filter(|s| s.mismatch).count();
    let gaps = subs.iter().filter(|s| s.kind == "gap" && !s.mismatch).count();
    let legacy = subs.iter().filter(|s| s.kind == "legacy" && !s.mismatch).count();

    println!("\n== {suite} ==");
    for r in recs {
        println!("{:<5} {:<38}", r.id, r.name);
        for s in &r.subs {
            let flag = if s.mismatch { "MISMATCH" } else { "ok" };
            println!("        [{flag:^8}] {:<62} {} -> {}", s.label, s.expected, s.observed);
        }
    }
    println!("\nattacks={attacks} subcases={} unexpected_allow={unexpected_allow} mismatch={mismatch} known_gaps_confirmed={gaps} legacy_reproduced={legacy}", subs.len());

    let rustc = std::process::Command::new("rustc").arg("--version").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_else(|_| "unknown".into());

    let results: Vec<Value> = recs.iter().map(|r| json!({
        "id": r.id, "name": r.name, "kind": r.kind, "note": r.note,
        "classification": "DEMONSTRATED",
        "passed": r.subs.iter().all(|s| !s.mismatch),
        "subcases": r.subs.iter().map(|s| json!({
            "label": s.label, "expected": s.expected, "observed": s.observed,
            "allowed": s.allowed, "unexpected_allow": s.unexpected_allow, "mismatch": s.mismatch
        })).collect::<Vec<_>>()
    })).collect();

    let doc = json!({
        "suite": suite,
        "target": "aineb-token verifier (identity-service-signed claims + agent PoP bound to gateway group + shared nonce store)",
        "environment": {
            "rustc": rustc, "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
            "crates": {
                "ed25519-dalek": lock_version("ed25519-dalek"), "postcard": lock_version("postcard"),
                "base64": lock_version("base64"), "sha2": lock_version("sha2")
            },
            "keys": "deterministic seeds (reproducible); production must use OS RNG / KMS",
            "fixed_clock_unix": NOW,
            "nonce_store": "in-memory stand-in shared by Arc; a networked store (e.g. Redis SET NX EX) is NOT exercised here"
        },
        "summary": {
            "attacks": attacks, "extra_checks": recs.iter().filter(|r| r.kind == "extra").count(),
            "controls": recs.iter().filter(|r| r.kind == "control").count(),
            "replay_checks": recs.iter().filter(|r| r.kind == "replay").count(),
            "subcases": subs.len(), "unexpected_allow": unexpected_allow, "mismatch": mismatch,
            "known_gaps_confirmed": gaps, "legacy_vulnerability_reproduced": legacy,
            "acceptance_zero_unexpected_allow": unexpected_allow == 0 && mismatch == 0
        },
        "not_covered": not_covered,
        "results": results
    });

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("results");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(file), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    (attacks, unexpected_allow, mismatch)
}

#[test]
fn rq_p7_02_matrix() {
    let recs: Vec<Rec> = vec![
        c01(), t01(), t02(), t03(), t04(), t05(), t06(), t07(), t08(), t09(), t10(), t11(), t12(), t13(),
        t14(), t15(), t16(), t17(), t18(), t19(), t20(), t21(), t22(), t23(), t24(), x1(), x2(),
    ];
    let (attacks, ua, mm) = report("RQ-P7-02 authorization security regression", "phase7_security_matrix.json", &recs, vec![
        "Revocation PROPAGATION across gateways (RQ-P7-03): only the lookup is tested here",
        "Nonce store is an in-memory stand-in; a real networked store and its latency/failure modes are untested (see replay_hardening)",
        "Theft of the agent's PoP private key (out of scope: needs TPM/TEE-held keys)",
        "JWT-library behaviours: T05/T06/T18/T19 test this native format, not a JWT parser",
        "Multi-core throughput, soak, rolling upgrade, eBPF identity spoofing (other P7 tests)",
    ]);
    assert_eq!(attacks, 24, "matrix must contain all 24 RQ-P7-02 attacks");
    assert_eq!(ua, 0, "unexpected ALLOW present");
    assert_eq!(mm, 0, "a denial had the wrong reason, or a control failed");
}

#[test]
fn replay_hardening() {
    let recs = vec![r01(), r02(), r03(), r04(), r05()];
    let (_, ua, mm) = report("Replay hardening (closes T16 cross-gateway gap)", "phase7_replay_results.json", &recs, vec![
        "Real networked store (Redis etc.): latency, partitions, failover and eviction policy",
        "Clock skew between gateways beyond the 5 s window",
        "Gateway-group id must be unique per deployment and provisioned out of band (misconfiguration = shared id)",
    ]);
    assert_eq!(ua, 0, "unexpected ALLOW present");
    assert_eq!(mm, 0, "a replay check mismatched");
}
