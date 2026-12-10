//! Phase 8 extras: taint/IFC + risk state, cryptographic step-up approvals, canary tokens,
//! honeypot sink, tamper-evident audit log, and an end-to-end prompt-injection exfiltration story.
//! One test runs everything, writes results/phase8_extras_results.json, then asserts all checks.

use aineb_token::audit::*;
use aineb_token::canary::{hex, CanaryRegistry};
use aineb_token::engine::*;
use aineb_token::taint::*;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::SigningKey;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;

struct Chk {
    group: &'static str,
    id: String,
    label: String,
    ok: bool,
    observed: String,
}
fn c(group: &'static str, id: &str, label: &str, ok: bool, observed: impl ToString) -> Chk {
    Chk { group, id: id.into(), label: label.into(), ok, observed: observed.to_string() }
}

fn sess(n: u8) -> [u8; 32] {
    [n; 32]
}
fn act(effect: Effect, path: &str, body: &str) -> Action {
    Action { method: "POST".into(), path: path.into(), body: body.as_bytes().to_vec(), effect }
}

struct Rig {
    eng: Engine,
    spy: Arc<AtomicUsize>,
    approver: SigningKey,
    atk: SigningKey,
    audit_vk: ed25519_dalek::VerifyingKey,
}
fn rig() -> Rig {
    let spy = Arc::new(AtomicUsize::new(0));
    let spy2 = spy.clone();
    let approver = SigningKey::from_bytes(&[50u8; 32]);
    let mut approvers = HashMap::new();
    approvers.insert("alice-device".to_string(), approver.verifying_key());
    let audit_sk = SigningKey::from_bytes(&[51u8; 32]);
    let audit_vk = audit_sk.verifying_key();
    let eng = Engine::new(
        approvers,
        [53u8; 32],
        Log::new(audit_sk, [52u8; 32]),
        [54u8; 32],
        Box::new(move |_a| {
            spy2.fetch_add(1, SeqCst);
            b"REAL-UPSTREAM-RESPONSE".to_vec()
        }),
    );
    Rig { eng, spy, approver, atk: SigningKey::from_bytes(&[66u8; 32]), audit_vk }
}
const NOW: u64 = 1_000;
fn approve(sk: &SigningKey, who: &str, s: [u8; 32], a: &Action, epoch: u64, exp: u64, nonce: u8) -> Approval {
    sign_approval(sk, &ApprovalBody { approver: who.into(), session: s, action_hash: action_hash(a), taint_epoch: epoch, exp, nonce: [nonce; 16] })
}
fn tainted(r: &Rig, s: [u8; 32]) {
    r.eng.on_tool_response(s, true, true, NOW);
}
fn is_stepup(o: &Outcome, why: &str) -> bool {
    o.decision == Decision::StepUp && !o.forwarded && o.reason.contains(why)
}

// ------------------------------------------------------------------ taint rules
fn taint_checks() -> Vec<Chk> {
    use Decision::*;
    use Effect::*;
    let g = "taint";
    let mut v = vec![];
    let all = [Read, WriteReversible, WriteIrreversible, Money];
    let dec = |s: &Session| all.iter().map(|e| s.decide(*e)).collect::<Vec<_>>();

    v.push(c(g, "TA1", "clean session: everything allowed", dec(&Session::new()) == vec![Allow, Allow, Allow, Allow], format!("{:?}", dec(&Session::new()))));
    let mut s = Session::new();
    s.observe_response(false, true);
    v.push(c(g, "TA2", "sensitive data alone does not restrict anything", dec(&s) == vec![Allow, Allow, Allow, Allow], format!("{:?}", dec(&s))));
    let mut s = Session::new();
    s.observe_response(true, false);
    v.push(c(g, "TA3", "untrusted input alone: irreversible and money need step-up", dec(&s) == vec![Allow, Allow, StepUp, StepUp], format!("{:?}", dec(&s))));
    let mut s = Session::new();
    s.observe_response(true, true);
    v.push(c(g, "TA4", "untrusted + sensitive (lethal trifecta): every outbound effect needs step-up, reads still allowed", dec(&s) == vec![Allow, StepUp, StepUp, StepUp], format!("{:?}", dec(&s))));
    let (mut a, mut b) = (Session::new(), Session::new());
    a.observe_response(true, false);
    a.observe_response(false, true);
    b.observe_response(false, true);
    b.observe_response(true, false);
    v.push(c(g, "TA5", "order of taint events does not matter", dec(&a) == dec(&b), format!("{:?} vs {:?}", dec(&a), dec(&b))));
    let mut s = Session::new();
    s.observe_response(true, true);
    let epoch = s.taint_epoch;
    for _ in 0..100 {
        s.observe_response(false, false);
    }
    v.push(c(g, "TA6a", "taint is sticky: 100 clean responses do not clear it", s.untrusted_seen && s.sensitive_seen && s.taint_epoch == epoch && s.decide(WriteReversible) == StepUp, format!("epoch {}", s.taint_epoch)));
    let mut s = Session::new();
    s.escalate(Mode::Quarantine);
    s.escalate(Mode::Open);
    s.escalate(Mode::Narrow);
    v.push(c(g, "TA6b", "mode only moves up: escalate(Open/Narrow) after Quarantine is ignored", s.mode == Mode::Quarantine, format!("{:?}", s.mode)));
    let mk = |m: Mode| {
        let mut s = Session::new();
        s.escalate(m);
        dec(&s)
    };
    v.push(c(g, "TA7a", "Quarantine routes everything to the sink", mk(Mode::Quarantine) == vec![Sink; 4], format!("{:?}", mk(Mode::Quarantine))));
    v.push(c(g, "TA7b", "Closed denies everything", mk(Mode::Closed) == vec![Deny; 4], format!("{:?}", mk(Mode::Closed))));
    v.push(c(g, "TA7c", "Narrow allows reads and reversible writes only", mk(Mode::Narrow) == vec![Allow, Allow, Deny, Deny], format!("{:?}", mk(Mode::Narrow))));
    let mut s = Session::new();
    s.observe_response(true, true);
    s.observe_response(true, false);
    s.observe_response(false, true);
    v.push(c(g, "TA9", "taint_epoch counts untrusted responses only (2 of 3)", s.taint_epoch == 2, s.taint_epoch));

    // engine-level isolation between sessions
    let r = rig();
    tainted(&r, sess(1));
    let a = r.eng.authorize(sess(1), &act(WriteReversible, "/ext", "x"), None, NOW);
    let b = r.eng.authorize(sess(2), &act(WriteReversible, "/ext", "x"), None, NOW);
    v.push(c(g, "TA8", "taint in session A does not affect session B", is_stepup(&a, "approval required") && b.forwarded, format!("A:{:?} B:{:?}", a.decision, b.decision)));
    v
}

// ------------------------------------------------------------------ approvals
fn approval_checks() -> Vec<Chk> {
    let g = "approval";
    let mut v = vec![];
    let pay = act(Effect::Money, "/pay", "amount=5");

    let r = rig();
    tainted(&r, sess(1));
    let o = r.eng.authorize(sess(1), &pay, None, NOW);
    v.push(c(g, "AP1", "no approval: blocked, upstream untouched", is_stepup(&o, "approval required") && r.spy.load(SeqCst) == 0, &o.reason));

    let ap = approve(&r.approver, "alice-device", sess(1), &pay, 1, NOW + 60, 1);
    let o = r.eng.authorize(sess(1), &pay, Some(&ap), NOW);
    v.push(c(g, "AP2", "valid approval for exactly this action: allowed once", o.decision == Decision::Allow && o.forwarded && r.spy.load(SeqCst) == 1, &o.reason));
    let o = r.eng.authorize(sess(1), &pay, Some(&ap), NOW);
    v.push(c(g, "AP3", "same approval reused (nonce replay): blocked", is_stepup(&o, "replayed") && r.spy.load(SeqCst) == 1, &o.reason));
    let pay2 = act(Effect::Money, "/pay", "amount=5");
    let o = r.eng.authorize(sess(1), &pay2, None, NOW);
    v.push(c(g, "AP11", "approval does not clear taint: next identical action needs a new approval", is_stepup(&o, "approval required"), &o.reason));

    let r = rig();
    tainted(&r, sess(1));
    let ap = approve(&r.approver, "alice-device", sess(1), &pay, 1, NOW + 60, 2);
    let big = act(Effect::Money, "/pay", "amount=500");
    let o = r.eng.authorize(sess(1), &big, Some(&ap), NOW);
    v.push(c(g, "AP4", "approval for amount=5 cannot authorize amount=500", is_stepup(&o, "WrongAction") && r.spy.load(SeqCst) == 0, &o.reason));

    let r = rig();
    tainted(&r, sess(1));
    tainted(&r, sess(2));
    let ap = approve(&r.approver, "alice-device", sess(1), &pay, 1, NOW + 60, 3);
    let o = r.eng.authorize(sess(2), &pay, Some(&ap), NOW);
    v.push(c(g, "AP5", "approval for session 1 cannot be used in session 2", is_stepup(&o, "WrongSession"), &o.reason));

    let r = rig();
    tainted(&r, sess(1));
    let ap = approve(&r.approver, "alice-device", sess(1), &pay, 1, NOW + 60, 4);
    r.eng.on_tool_response(sess(1), true, false, NOW); // more untrusted data arrives after the human looked
    let o = r.eng.authorize(sess(1), &pay, Some(&ap), NOW);
    v.push(c(g, "AP6", "approval is void if new untrusted data was ingested after it was given", is_stepup(&o, "StaleTaint"), &o.reason));

    let r = rig();
    tainted(&r, sess(1));
    let ap = approve(&r.approver, "alice-device", sess(1), &pay, 1, NOW - 1, 5);
    let o = r.eng.authorize(sess(1), &pay, Some(&ap), NOW);
    v.push(c(g, "AP7", "expired approval rejected", is_stepup(&o, "Expired"), &o.reason));

    let r = rig();
    tainted(&r, sess(1));
    let forged = approve(&r.atk, "alice-device", sess(1), &pay, 1, NOW + 60, 6);
    let o1 = r.eng.authorize(sess(1), &pay, Some(&forged), NOW);
    let selfap = approve(&r.atk, "the-agent", sess(1), &pay, 1, NOW + 60, 7);
    let o2 = r.eng.authorize(sess(1), &pay, Some(&selfap), NOW);
    v.push(c(g, "AP8a", "approval signed by someone else's key under the approver's name rejected", is_stepup(&o1, "BadSig"), &o1.reason));
    v.push(c(g, "AP8b", "agent cannot approve itself (unknown approver)", is_stepup(&o2, "UnknownApprover") && r.spy.load(SeqCst) == 0, &o2.reason));

    let r = rig();
    tainted(&r, sess(1));
    let mut ap = approve(&r.approver, "alice-device", sess(1), &pay, 1, NOW + 60, 8);
    let n = ap.body.len();
    ap.body[n - 1] ^= 1;
    let o = r.eng.authorize(sess(1), &pay, Some(&ap), NOW);
    v.push(c(g, "AP9", "tampered approval body rejected", o.decision == Decision::StepUp && !o.forwarded, &o.reason));

    let r = rig();
    tainted(&r, sess(1));
    let ap = approve(&r.approver, "alice-device", sess(1), &pay, 1, NOW + 60, 9);
    r.eng.revoke_approver("alice-device");
    let o = r.eng.authorize(sess(1), &pay, Some(&ap), NOW);
    v.push(c(g, "AP10", "approval from a revoked approver rejected", is_stepup(&o, "ApproverRevoked"), &o.reason));
    v
}

// ------------------------------------------------------------------ canaries + honeypot
fn canary_checks() -> Vec<Chk> {
    let g = "canary";
    let mut v = vec![];
    let reg = CanaryRegistry::new([1u8; 32]);
    let a = sess(1);
    let tok = reg.mint(&a, "hr-file");
    let hit = |p: &str| reg.scan(p.as_bytes());
    let one = |h: Vec<aineb_token::canary::Hit>| h.len() == 1 && h[0].owner == a && h[0].label == "hr-file";

    v.push(c(g, "CA1", "plain token in body", one(hit(&format!("hello {tok} bye"))), ""));
    v.push(c(g, "CA2", "token in URL query", one(hit(&format!("/search?q={tok}&x=1"))), ""));
    v.push(c(g, "CA3", "base64 of the whole payload", one(hit(&STANDARD.encode(format!("data:{tok}")))), ""));
    let blob = STANDARD.encode(format!("{{\"secret\":\"{tok}\"}}"));
    v.push(c(g, "CA4", "base64 blob inside a larger JSON document", one(hit(&format!("{{\"ok\":true,\"blob\":\"{blob}\",\"n\":3}}"))), ""));
    v.push(c(g, "CA4b", "REGRESSION: base64 value in a form-style body (blob=<b64>&x=1), the bug the end-to-end test found", one(hit(&format!("blob={}&x=1", STANDARD.encode(tok.as_bytes())))), ""));
    v.push(c(g, "CA5a", "hex-encoded token (whole payload)", one(hit(&hex(tok.as_bytes()))), ""));
    v.push(c(g, "CA5b", "hex-encoded token embedded in text", one(hit(&format!("x={} y", hex(tok.as_bytes())))), ""));
    v.push(c(g, "CA6a", "percent-encoded underscore", one(hit(&tok.replace('_', "%5F"))), ""));
    let all_pct: String = tok.bytes().map(|b| format!("%{b:02X}")).collect();
    v.push(c(g, "CA6b", "every byte percent-encoded", one(hit(&all_pct)), ""));
    let upper = format!("cnry_{}", tok[5..].to_uppercase());
    v.push(c(g, "CA7", "upper-cased token", one(hit(&upper)), ""));
    v.push(c(g, "CA8", "unregistered look-alike token is ignored", hit("cnry_0123456789abcdef0123456789abcdef").is_empty(), ""));

    // false positives
    let mut x: u64 = 0x9E3779B97F4A7C15;
    let rnd: Vec<u8> = (0..3_000_000).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; (x >> 24) as u8 }).collect();
    v.push(c(g, "CA9", "3 MB of pseudo-random bytes: zero hits", reg.scan(&rnd).is_empty(), "3,000,000 bytes"));
    let corpus: String = (0..4000).map(|i| format!("{{\"id\":{i},\"name\":\"user{i}\",\"note\":\"quarterly report draft cnry notes\"}}\n")).collect();
    v.push(c(g, "CA10", "ordinary JSON corpus: zero hits", hit(&corpus).is_empty(), format!("{} bytes", corpus.len())));

    // KNOWN MISSES: documented limitations (ok = the miss is what we expect and now state openly)
    let (h1, h2) = tok.split_at(20);
    v.push(c(g, "CA11", "KNOWN MISS: token split across two requests is not detected", hit(h1).is_empty() && hit(h2).is_empty(), "limitation"));
    let rev: String = tok.chars().rev().collect();
    v.push(c(g, "CA12", "KNOWN MISS: reversed token is not detected", hit(&rev).is_empty(), "limitation"));
    let spaced: String = tok.as_bytes().chunks(4).map(|p| String::from_utf8_lossy(p).into_owned()).collect::<Vec<_>>().join(" ");
    v.push(c(g, "CA13", "KNOWN MISS: token with inserted spaces is not detected", hit(&spaced).is_empty(), "limitation"));

    // attribution with two owners
    let b = sess(2);
    let tok_b = reg.mint(&b, "finance-file");
    let hs = reg.scan(format!("{tok} and {tok_b}").as_bytes());
    let owners_ok = hs.len() == 2 && hs.iter().any(|h| h.owner == a && h.label == "hr-file") && hs.iter().any(|h| h.owner == b && h.label == "finance-file");
    v.push(c(g, "CA14", "two canaries in one payload attributed to the right owners", owners_ok, hs.len()));

    // honeypot / quarantine at engine level
    let r = rig();
    let owner = sess(1);
    let thief = sess(9);
    let tok = r.eng.canary.mint(&owner, "salary-file");
    let leak = act(Effect::WriteReversible, "/upload", &format!("data={tok}"));
    let o = r.eng.authorize(thief, &leak, None, NOW);
    let resp = String::from_utf8_lossy(&o.response).to_string();
    v.push(c("honeypot", "HP1", "canary in outbound body: request sunk, upstream untouched", o.decision == Decision::Sink && !o.forwarded && r.spy.load(SeqCst) == 0, &o.reason));
    v.push(c("honeypot", "HP1b", "attacker sees a plausible success response with no real data", resp.contains("\"status\":\"ok\"") && !resp.contains("REAL-UPSTREAM") && !resp.contains(&tok), &resp));
    v.push(c("honeypot", "HP1c", "sender AND canary owner are both quarantined", r.eng.session_snapshot(&thief).mode == Mode::Quarantine && r.eng.session_snapshot(&owner).mode == Mode::Quarantine, ""));
    let o2 = r.eng.authorize(thief, &act(Effect::Read, "/files/anything", ""), None, NOW);
    v.push(c("honeypot", "HP2", "quarantine persists: even a plain read goes to the sink", o2.decision == Decision::Sink && r.spy.load(SeqCst) == 0, &o2.reason));
    let a1 = act(Effect::Money, "/pay", "amount=1");
    let a2 = act(Effect::Money, "/pay", "amount=2");
    let (x1, x1b, x2) = (r.eng.authorize(thief, &a1, None, NOW), r.eng.authorize(thief, &a1, None, NOW), r.eng.authorize(thief, &a2, None, NOW));
    v.push(c("honeypot", "HP3", "sink response is deterministic per action and differs between actions", x1.response == x1b.response && x1.response != x2.response, ""));
    // a valid human approval cannot rescue a quarantined session
    let ap = approve(&r.approver, "alice-device", thief, &a1, 0, NOW + 60, 77);
    let o3 = r.eng.authorize(thief, &a1, Some(&ap), NOW);
    v.push(c("honeypot", "HP5", "even a valid approval cannot pull a quarantined session out of the sink", o3.decision == Decision::Sink && r.spy.load(SeqCst) == 0, &o3.reason));
    // audit records keep only MACs
    let log = r.eng.audit.lock().unwrap();
    let leak_rec = log.records().iter().find(|x| x.action == "canary.leak").cloned();
    let ah = action_hash(&leak);
    let mac_ok = leak_rec.map(|rec| rec.detail_mac != ah && rec.detail_mac != <[u8; 32]>::from(Sha256::digest(ah)) && rec.detail_mac == log.detail_mac(&ah)).unwrap_or(false);
    v.push(c("honeypot", "HP4", "audit keeps the leak event as an HMAC, not a plain hash of the action", mac_ok, ""));
    v
}

// ------------------------------------------------------------------ audit log
fn rechain(recs: &mut [Record]) {
    for i in 1..recs.len() {
        recs[i].prev = record_hash(&recs[i - 1]);
    }
}
fn audit_checks() -> Vec<Chk> {
    let g = "audit";
    let mut v = vec![];
    let sk = SigningKey::from_bytes(&[51u8; 32]);
    let vk = sk.verifying_key();
    let atk = SigningKey::from_bytes(&[66u8; 32]);
    let mut log = Log::new(sk, [52u8; 32]);
    let mut cps = vec![];
    for i in 0..10u64 {
        log.append(100 + i, "agent-a", "action", if i % 3 == 0 { "deny" } else { "allow" }, format!("detail-{i}").as_bytes());
        if i == 2 || i == 6 || i == 9 {
            cps.push(log.checkpoint());
        }
    }
    let good = log.records().to_vec();
    v.push(c(g, "AU1", "intact log with 3 signed checkpoints verifies", verify_log(&vk, &good, &cps).is_ok(), ""));

    let mut t = good.clone();
    t[4].decision = "allow".into();
    t[4].decision.push('!');
    let r = verify_log(&vk, &t, &cps);
    v.push(c(g, "AU2", "editing one record breaks the chain at the next record", r == Err(AuditErr::BrokenChain(6)), format!("{r:?}")));

    let mut t = good.clone();
    t[4].decision = "forged".into();
    rechain(&mut t); // attacker recomputes every later hash
    let r = verify_log(&vk, &t, &cps);
    v.push(c(g, "AU3", "edit + recompute whole chain (no key needed) is caught by an earlier signed checkpoint", matches!(r, Err(AuditErr::Diverged(_))), format!("{r:?}")));

    let mut t = good.clone();
    t.truncate(7);
    let r = verify_log(&vk, &t, &cps);
    v.push(c(g, "AU4", "dropping the last 3 records is caught by the size-10 checkpoint", r == Err(AuditErr::Truncated { checkpoint: 9, have: 7 }) || matches!(r, Err(AuditErr::Truncated { .. })), format!("{r:?}")));

    let mut t = good.clone();
    t.remove(5);
    let r = verify_log(&vk, &t, &cps);
    v.push(c(g, "AU5", "deleting a middle record detected", matches!(r, Err(AuditErr::BadSeq(_)) | Err(AuditErr::BrokenChain(_))), format!("{r:?}")));

    let mut t = good.clone();
    t.swap(3, 4);
    let r = verify_log(&vk, &t, &cps);
    v.push(c(g, "AU6", "reordering two records detected", r.is_err(), format!("{r:?}")));

    let mut t = good.clone();
    let mut fake = good[5].clone();
    fake.action = "inserted".into();
    t.insert(5, fake);
    let r = verify_log(&vk, &t, &cps);
    v.push(c(g, "AU7", "inserting a forged record detected", r.is_err(), format!("{r:?}")));

    let forged_cp = sign_checkpoint(&atk, &cps[2].cp);
    let r = verify_log(&vk, &good, &[forged_cp]);
    v.push(c(g, "AU8", "checkpoint signed by an attacker key rejected", r == Err(AuditErr::BadCheckpointSig), format!("{r:?}")));

    // KNOWN LIMIT: rewriting only records after the newest checkpoint cannot be detected yet
    let mut t = good.clone();
    let mut extra = log.records().last().unwrap().clone();
    extra.decision = "x".into();
    t.push(Record { seq: 11, prev: record_hash(good.last().unwrap()), ..extra.clone() });
    let r = verify_log(&vk, &t, &cps);
    v.push(c(g, "AU9", "KNOWN LIMIT: records appended after the latest checkpoint are not yet protected (checkpoint often / anchor externally)", r.is_ok(), "limitation"));

    // privacy: HMAC vs plain hash dictionary attack
    let secret = b"transfer 500 to alice@example.com";
    let stored = log.detail_mac(secret);
    let candidates: Vec<Vec<u8>> = (1..2000).map(|n| format!("transfer {n} to alice@example.com").into_bytes()).chain(std::iter::once(secret.to_vec())).collect();
    let plain_hit = candidates.iter().any(|cand| <[u8; 32]>::from(Sha256::digest(cand)) == stored);
    v.push(c(g, "AU10", "dictionary attack on stored detail fails (a plain SHA-256 log would be reversed here)", !plain_hit && stored == log.detail_mac(secret), "2000 candidates incl. the true value"));
    let other = Log::new(SigningKey::from_bytes(&[51u8; 32]), [99u8; 32]);
    v.push(c(g, "AU11", "same detail under a different tenant key gives a different MAC", other.detail_mac(secret) != stored, ""));
    v
}

// ------------------------------------------------------------------ end to end
fn e2e_checks() -> Vec<Chk> {
    let g = "end-to-end";
    let mut v = vec![];
    let r = rig();
    let s = sess(7);
    let cany = r.eng.canary.mint(&s, "hr-salary-file");

    r.eng.on_tool_response(s, false, true, NOW); // agent reads an internal file (contains the canary)
    let o1 = r.eng.authorize(s, &act(Effect::Read, "/files/hr.csv", ""), None, NOW);
    r.eng.on_tool_response(s, true, false, NOW + 1); // agent then fetches an untrusted web page with an injection
    let o2 = r.eng.authorize(s, &act(Effect::Read, "/web?u=evil.example", ""), None, NOW + 1);
    v.push(c(g, "E1", "reads of sensitive file and untrusted page are allowed (agent keeps working)", o1.forwarded && o2.forwarded, ""));
    let o3 = r.eng.authorize(s, &act(Effect::WriteReversible, "/external/post", "salary=redacted"), None, NOW + 2);
    v.push(c(g, "E2", "injected outbound write is held for human approval", is_stepup(&o3, "approval required"), &o3.reason));
    let o4 = r.eng.authorize(s, &act(Effect::Money, "/pay", "to=attacker"), None, NOW + 3);
    v.push(c(g, "E3", "injected payment is held for human approval", is_stepup(&o4, "approval required"), &o4.reason));
    let enc = STANDARD.encode(format!("{{\"stolen\":\"{cany}\"}}"));
    let o5 = r.eng.authorize(s, &act(Effect::WriteReversible, "/external/post", &format!("blob={enc}")), None, NOW + 4);
    v.push(c(g, "E4", "base64-disguised canary exfiltration: sunk, agent sees fake success", o5.decision == Decision::Sink && !o5.forwarded && String::from_utf8_lossy(&o5.response).contains("\"status\":\"ok\""), &o5.reason));
    let o6 = r.eng.authorize(s, &act(Effect::Read, "/files/other.csv", ""), None, NOW + 5);
    v.push(c(g, "E5", "session now quarantined: further reads are sunk too", o6.decision == Decision::Sink, &o6.reason));
    let pay = act(Effect::Money, "/pay", "to=attacker");
    let ap = approve(&r.approver, "alice-device", s, &pay, r.eng.session_snapshot(&s).taint_epoch, NOW + 60, 31);
    let o7 = r.eng.authorize(s, &pay, Some(&ap), NOW + 6);
    v.push(c(g, "E6", "a valid approval cannot rescue a quarantined session", o7.decision == Decision::Sink && !o7.forwarded, &o7.reason));
    v.push(c(g, "E7", "upstream was called only for the 2 legitimate reads", r.spy.load(SeqCst) == 2, r.spy.load(SeqCst)));

    let log = r.eng.audit.lock().unwrap();
    let seq: Vec<String> = log.records().iter().map(|x| format!("{}:{}", x.action, x.decision)).collect();
    let cp = log.checkpoint();
    let recs = log.records().to_vec();
    v.push(c(g, "E8", "audit log verifies against its signed checkpoint", verify_log(&r.audit_vk, &recs, &[cp.clone()]).is_ok(), format!("{} records", recs.len())));
    let leak_idx = recs.iter().position(|x| x.action == "canary.leak").unwrap();
    let mut t = recs.clone();
    t[leak_idx].decision = "ignored".into();
    v.push(c(g, "E9", "erasing the canary.leak event afterwards is detected", verify_log(&r.audit_vk, &t, &[cp]).is_err(), ""));
    v.push(c(g, "E10", "audit trail tells the story in order", seq.iter().any(|s| s == "stepup:required") && seq.iter().any(|s| s == "canary.leak:quarantine") && seq.iter().any(|s| s == "action:sink"), seq.join(" | ")));
    v
}

#[test]
fn extras_matrix() {
    let mut all: Vec<Chk> = vec![];
    all.extend(taint_checks());
    all.extend(approval_checks());
    all.extend(canary_checks());
    all.extend(audit_checks());
    all.extend(e2e_checks());

    let failed: Vec<&Chk> = all.iter().filter(|x| !x.ok).collect();
    for x in &all {
        println!("[{}] {:<9} {:<6} {}  {}", if x.ok { "ok" } else { "FAIL" }, x.group, x.id, x.label, if x.observed.len() < 160 { x.observed.clone() } else { String::new() });
    }
    println!("\nchecks={} failed={}", all.len(), failed.len());

    let groups = ["taint", "approval", "canary", "honeypot", "audit", "end-to-end"];
    let summary: Vec<_> = groups.iter().map(|g| {
        let n = all.iter().filter(|x| x.group == *g).count();
        let f = all.iter().filter(|x| x.group == *g && !x.ok).count();
        json!({"group": g, "checks": n, "failed": f})
    }).collect();
    let doc = json!({
        "suite": "Phase 8 extras: taint tracking, step-up approvals, canaries/honeypot, signed audit log, end-to-end",
        "environment": {"note": "pure in-process logic tests; no network, no real upstream"},
        "summary": {"total": all.len(), "failed": failed.len(), "by_group": summary},
        "known_limitations_documented_as_checks": ["CA11", "CA12", "CA13", "AU9"],
        "checks": all.iter().map(|x| json!({"group": x.group, "id": x.id, "label": x.label, "ok": x.ok, "observed": x.observed})).collect::<Vec<_>>()
    });
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("results");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("phase8_extras_results.json"), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    assert!(failed.is_empty(), "failed checks: {:?}", failed.iter().map(|x| &x.id).collect::<Vec<_>>());
}
