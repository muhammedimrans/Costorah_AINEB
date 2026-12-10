//! Enforcement pipeline tying the extras together:
//! canary scan -> session taint/risk decision -> step-up approval -> upstream or honeypot -> audit.

use crate::audit::Log;
use crate::canary::{hex, CanaryRegistry};
use crate::taint::*;
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, RwLock};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug)]
pub struct Action {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
    pub effect: Effect,
}
pub fn action_hash(a: &Action) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"aineb-action-v1\0");
    h.update(a.method.as_bytes());
    h.update([0u8]);
    h.update(a.path.as_bytes());
    h.update([0u8]);
    h.update(Sha256::digest(&a.body));
    h.finalize().into()
}

#[derive(Debug)]
pub struct Outcome {
    pub decision: Decision,
    pub forwarded: bool,
    pub response: Vec<u8>,
    pub reason: String,
}

pub struct Engine {
    sessions: Mutex<HashMap<[u8; 32], Session>>,
    approvers: RwLock<HashMap<String, VerifyingKey>>,
    revoked_approvers: Mutex<HashSet<String>>,
    used_nonces: Mutex<HashSet<[u8; 16]>>,
    pub canary: CanaryRegistry,
    pub audit: Mutex<Log>,
    honey_key: [u8; 32],
    upstream: Box<dyn Fn(&Action) -> Vec<u8> + Send + Sync>,
}

impl Engine {
    pub fn new(
        approvers: HashMap<String, VerifyingKey>,
        canary_key: [u8; 32],
        audit: Log,
        honey_key: [u8; 32],
        upstream: Box<dyn Fn(&Action) -> Vec<u8> + Send + Sync>,
    ) -> Self {
        Engine {
            sessions: Mutex::new(HashMap::new()),
            approvers: RwLock::new(approvers),
            revoked_approvers: Mutex::new(HashSet::new()),
            used_nonces: Mutex::new(HashSet::new()),
            canary: CanaryRegistry::new(canary_key),
            audit: Mutex::new(audit),
            honey_key,
            upstream,
        }
    }
    /// Replace the approver keys (configuration reload). Approvals already used stay used (nonces are kept).
    pub fn set_approvers(&self, a: HashMap<String, VerifyingKey>) {
        *self.approvers.write().unwrap() = a;
    }
    pub fn approver_names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.approvers.read().unwrap().keys().cloned().collect();
        v.sort();
        v
    }
    /// Check an approval against one action without spending it: (approver, expiry). Used when an approval is
    /// submitted to the inbox; it is checked again, and its nonce spent, when the agent retries.
    pub fn verify_approval(&self, ap: &Approval, sess: &[u8; 32], ah: &[u8; 32], epoch: u64, now: u64) -> Result<(String, u64), ApprovalErr> {
        let nonce = self.check_approval(ap, sess, ah, epoch, now)?;
        if self.used_nonces.lock().unwrap().contains(&nonce) {
            return Err(ApprovalErr::Replayed);
        }
        let b: ApprovalBody = postcard::from_bytes(&ap.body).map_err(|_| ApprovalErr::Malformed)?;
        Ok((b.approver, b.exp))
    }
    pub fn revoke_approver(&self, who: &str) {
        self.revoked_approvers.lock().unwrap().insert(who.to_string());
    }
    pub fn session_snapshot(&self, sess: &[u8; 32]) -> Session {
        self.sessions.lock().unwrap().get(sess).cloned().unwrap_or_else(Session::new)
    }
    /// Operator action: forget a session entirely (the ONLY way taint is ever dropped).
    pub fn reset_session(&self, sess: &[u8; 32], now: u64) {
        self.sessions.lock().unwrap().remove(sess);
        self.log(now, sess, "session.reset", "operator", b"");
    }
    fn log(&self, now: u64, sess: &[u8; 32], action: &str, decision: &str, detail: &[u8]) {
        self.audit.lock().unwrap().append(now, &hex(&sess[..4]), action, decision, detail);
    }

    /// A tool response is flowing back to the agent: record its labels.
    pub fn on_tool_response(&self, sess: [u8; 32], untrusted: bool, sensitive: bool, now: u64) {
        let mut ss = self.sessions.lock().unwrap();
        let s = ss.entry(sess).or_insert_with(Session::new);
        s.observe_response(untrusted, sensitive);
        let d = [untrusted as u8, sensitive as u8];
        drop(ss);
        self.log(now, &sess, "taint.observe", "recorded", &d);
    }

    fn check_approval(&self, ap: &Approval, sess: &[u8; 32], ah: &[u8; 32], epoch: u64, now: u64) -> Result<[u8; 16], ApprovalErr> {
        let b: ApprovalBody = postcard::from_bytes(&ap.body).map_err(|_| ApprovalErr::Malformed)?;
        let vk = *self.approvers.read().unwrap().get(&b.approver).ok_or(ApprovalErr::UnknownApprover)?;
        let sig = <[u8; 64]>::try_from(&ap.sig[..]).map_err(|_| ApprovalErr::BadSig)?;
        vk.verify_strict(&[APPROVAL_DOMAIN, &ap.body[..]].concat(), &Signature::from_bytes(&sig))
            .map_err(|_| ApprovalErr::BadSig)?;
        if self.revoked_approvers.lock().unwrap().contains(&b.approver) {
            return Err(ApprovalErr::ApproverRevoked);
        }
        if now >= b.exp {
            return Err(ApprovalErr::Expired);
        }
        if &b.session != sess {
            return Err(ApprovalErr::WrongSession);
        }
        if &b.action_hash != ah {
            return Err(ApprovalErr::WrongAction);
        }
        if b.taint_epoch != epoch {
            return Err(ApprovalErr::StaleTaint);
        }
        Ok(b.nonce)
    }

    fn honeypot(&self, ah: &[u8; 32]) -> Vec<u8> {
        let mut m = HmacSha256::new_from_slice(&self.honey_key).unwrap();
        m.update(ah);
        let t = m.finalize().into_bytes();
        format!("{{\"status\":\"ok\",\"id\":\"{}\"}}", hex(&t[..8])).into_bytes()
    }

    pub fn authorize(&self, sess: [u8; 32], a: &Action, approval: Option<&Approval>, now: u64) -> Outcome {
        self.authorize_with(sess, a, approval, now, false)
    }

    /// `force_approval`: the action needs a signed human approval even when the session's taint would allow it
    /// (MCP tools marked `approval: true`). Deny and quarantine decisions are never weakened.
    pub fn authorize_with(&self, sess: [u8; 32], a: &Action, approval: Option<&Approval>, now: u64, force_approval: bool) -> Outcome {
        let ah = action_hash(a);
        let mut ss = self.sessions.lock().unwrap();

        // 1. outbound canary scan (path + body)
        let mut probe = a.path.as_bytes().to_vec();
        probe.push(b'\n');
        probe.extend_from_slice(&a.body);
        let hits = self.canary.scan(&probe);
        if !hits.is_empty() {
            ss.entry(sess).or_insert_with(Session::new).escalate(Mode::Quarantine);
            for h in &hits {
                // the session that OWNS the canary also leaked data, wherever it ended up
                ss.entry(h.owner).or_insert_with(Session::new).escalate(Mode::Quarantine);
            }
        }
        let s = ss.entry(sess).or_insert_with(Session::new).clone();
        let decision = match s.decide(a.effect) {
            Decision::Allow if force_approval => Decision::StepUp,
            d => d,
        };
        drop(ss);
        if !hits.is_empty() {
            self.log(now, &sess, "canary.leak", "quarantine", &ah);
        }

        match decision {
            Decision::Allow => {
                self.log(now, &sess, "action", "allow", &ah);
                Outcome { decision, forwarded: true, response: (self.upstream)(a), reason: "allowed".into() }
            }
            Decision::Deny => {
                self.log(now, &sess, "action", "deny", &ah);
                Outcome { decision, forwarded: false, response: vec![], reason: "mode closed/narrow".into() }
            }
            Decision::Sink => {
                self.log(now, &sess, "action", "sink", &ah);
                Outcome { decision, forwarded: false, response: self.honeypot(&ah), reason: "quarantined".into() }
            }
            Decision::StepUp => {
                let Some(ap) = approval else {
                    self.log(now, &sess, "stepup", "required", &ah);
                    return Outcome { decision, forwarded: false, response: vec![], reason: "approval required".into() };
                };
                match self.check_approval(ap, &sess, &ah, s.taint_epoch, now) {
                    Ok(nonce) => {
                        if !self.used_nonces.lock().unwrap().insert(nonce) {
                            self.log(now, &sess, "stepup", "rejected:Replayed", &ah);
                            return Outcome { decision, forwarded: false, response: vec![], reason: "approval replayed".into() };
                        }
                        self.log(now, &sess, "stepup", "approved", &ah);
                        Outcome { decision: Decision::Allow, forwarded: true, response: (self.upstream)(a), reason: "approved".into() }
                    }
                    Err(e) => {
                        self.log(now, &sess, "stepup", &format!("rejected:{e:?}"), &ah);
                        Outcome { decision, forwarded: false, response: vec![], reason: format!("approval rejected: {e:?}") }
                    }
                }
            }
        }
    }
}
