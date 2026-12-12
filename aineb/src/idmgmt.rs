//! Identity-service management (phase 18): grants by GROUP as well as by person, agent prefixes, a grants file the
//! admin API edits, an explain endpoint, the people who exchanged tokens, and an event stream of exchanges.
//!
//! How a grant is chosen for (issuer, person, groups, agent):
//!   1. candidates: same issuer, (subject == person) or (group in the person's groups), and the agent matches
//!      (exact SPIFFE ID, or a prefix written `spiffe://td/path/*`, matched at a path boundary)
//!   2. the most specific candidates win: person + exact agent > person + prefix > group + exact agent > group + prefix
//!   3. if the winners do not all give the same tenant, policy_class, net_class and risk, the exchange is REFUSED
//!      (ambiguous grants are an operator error; guessing would hand out the wrong rights)
//! Group membership comes only from the verified token's groups claim. When Entra ID leaves the groups out of the
//! token because the person is in too many ("groups overage": `_claim_names.groups` or `hasgroups`), no group grant
//! can match and the person needs a grant of their own: unknown membership is never treated as membership.

use crate::mgmt::{atomic_write, Event, EventBus, Filter};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Mutex, RwLock};

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct IdSvcMgmtCfg {
    /// the admin API's address (loopback unless allow_remote_admin)
    pub admin_listen: Option<String>,
    /// bearer token for the admin API (required with admin_listen)
    pub admin_token_file: Option<String>,
    /// optional read-only bearer token (dashboards)
    pub viewer_token_file: Option<String>,
    pub allow_remote_admin: bool,
    /// grants added through the admin API are kept here (the config file's own grants stay as they are)
    pub grants_file: Option<String>,
    /// issuer name -> the claim that lists the person's groups (Entra ID: "groups", Okta: "groups")
    pub groups_claims: HashMap<String, String>,
    /// exchange events kept for GET /v1/events (default 4096)
    pub event_buffer: usize,
    /// phase 19: issuers added through the admin API (setup wizard) are kept here
    pub issuers_file: Option<String>,
}

/// An issuer added through the admin API: the same settings as a config-file issuer, plus its groups claim.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ManagedIssuer {
    #[serde(flatten)]
    pub cfg: crate::idsvc::HumanIssuerCfg,
    #[serde(default)]
    pub groups_claim: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Grant {
    #[serde(default)]
    pub id: String,
    /// human issuer name
    pub issuer: String,
    /// one person (the issuer's subject claim) ...
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subject: String,
    /// ... or everyone in a group (an id from the issuer's groups claim)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    /// v2 (M4) ... or one person by their verified e-mail address (issuer "*": any issuer that proves it)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
    /// v2 (M4): the project this grant belongs to. Its agent must be inside the project's agent prefix, it names an
    /// e-mail or a group in the project, and it never matches another project's agents.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub project: String,
    /// exact SPIFFE ID, or `spiffe://<trust domain>/<path>/*` for every agent under that path
    pub agent: String,
    /// required, except in a project grant (the identity service's projects.tenant then)
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub policy_class: u32,
    #[serde(default)]
    pub net_class: u32,
    #[serde(default)]
    pub risk: u8,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// config (from the config file, read-only here) | managed (added through the admin API)
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub created: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created_by: String,
}
impl Grant {
    fn outcome(&self) -> (String, u32, u32, u8) {
        (self.tenant.clone(), self.policy_class, self.net_class, self.risk)
    }
    fn rank(&self) -> u8 {
        (if self.subject.is_empty() && self.email.is_empty() { 0 } else { 2 }) + (if self.agent.ends_with("/*") { 0 } else { 1 })
    }
}

pub fn agent_matches(pattern: &str, agent: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) if prefix.ends_with('/') => agent.len() > prefix.len() && agent.starts_with(prefix),
        _ => pattern == agent,
    }
}

/// v2 (M4): what else an exchange knows about the person and the agent.
#[derive(Default, Clone, Debug)]
pub struct Scope {
    /// the person's verified e-mail address (lowercase), when their token proves one
    pub email: Option<String>,
    /// the project the agent belongs to, when the service knows the projects
    pub project: Option<String>,
}

pub enum Pick {
    One(Grant),
    Ambiguous(Vec<Grant>),
    None,
}

pub struct GrantStore {
    config: Vec<Grant>,
    managed: RwLock<Vec<Grant>>,
    file: Option<PathBuf>,
    write: Mutex<()>,
    trust_domain: String,
    issuers: RwLock<HashSet<String>>,
    group_issuers: RwLock<HashSet<String>>,
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    crate::idsvc::fill_random(&mut b);
    crate::canary::hex(&b)
}

impl GrantStore {
    /// `config`: the config file's grants (already validated by Core::new). `file`: managed grants, loaded if present;
    /// a file that cannot be parsed or holds an invalid grant stops the start.
    pub fn new(config: Vec<Grant>, file: Option<PathBuf>, trust_domain: &str, issuers: HashSet<String>, group_issuers: HashSet<String>) -> Result<GrantStore, String> {
        let config = config
            .into_iter()
            .enumerate()
            .map(|(i, mut g)| {
                g.id = format!("cfg-{}", i + 1);
                g.source = "config".into();
                g
            })
            .collect();
        let s = GrantStore { config, managed: RwLock::new(Vec::new()), file, write: Mutex::new(()), trust_domain: trust_domain.into(), issuers: RwLock::new(issuers), group_issuers: RwLock::new(group_issuers) };
        if let Some(f) = &s.file {
            match std::fs::read(f) {
                Ok(b) => {
                    let v: Vec<Grant> = serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", f.display()))?;
                    for g in &v {
                        s.validate(g).map_err(|e| format!("{}: grant {}: {e}", f.display(), g.id))?;
                    }
                    *s.managed.write().unwrap() = v.into_iter().map(|mut g| {
                        g.source = "managed".into();
                        g
                    }).collect();
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", f.display())),
            }
        }
        Ok(s)
    }

    pub fn validate(&self, g: &Grant) -> Result<(), String> {
        let any_issuer = g.issuer == "*";
        if !any_issuer && !self.issuers.read().unwrap().contains(&g.issuer) {
            return Err(format!("unknown issuer {}", g.issuer));
        }
        match (g.subject.is_empty(), g.group.is_empty(), g.email.is_empty()) {
            (true, true, true) => return Err("name a subject (one person), a group or an e-mail address".into()),
            (false, true, true) | (true, false, true) | (true, true, false) => {}
            _ => return Err("name one of subject, group or e-mail".into()),
        }
        if any_issuer && g.email.is_empty() {
            return Err("issuer \"*\" is only for grants by e-mail address".into());
        }
        if !g.group.is_empty() && !self.group_issuers.read().unwrap().contains(&g.issuer) {
            return Err(format!("issuer {} has no groups claim configured (management.groups_claims)", g.issuer));
        }
        if !g.email.is_empty() && (g.email != g.email.to_ascii_lowercase() || g.email.split('@').count() != 2 || g.email.starts_with('@') || !g.email.split('@').nth(1).unwrap_or("").contains('.')) {
            return Err("email: a lowercase e-mail address".into());
        }
        if !g.project.is_empty() && !crate::projects::valid_project_id(&g.project) {
            return Err("project: not a valid project id".into());
        }
        for (k, v) in [("subject", &g.subject), ("group", &g.group), ("email", &g.email)] {
            if v.len() > 256 || v.chars().any(|c| c.is_control()) {
                return Err(format!("{k}: at most 256 printable characters"));
            }
        }
        let base = g.agent.strip_suffix("/*").unwrap_or(&g.agent);
        let (td, _) = crate::jose::parse_spiffe_id(base).map_err(|e| format!("agent {}: {e}", g.agent))?;
        if td != self.trust_domain {
            return Err(format!("agent {} is outside trust domain {}", g.agent, self.trust_domain));
        }
        if g.tenant.is_empty() || g.tenant.len() > 128 || g.tenant.chars().any(|c| c.is_control()) {
            return Err("tenant: 1-128 printable characters".into());
        }
        if g.note.len() > 512 {
            return Err("note: at most 512 characters".into());
        }
        Ok(())
    }

    /// Phase 19: an issuer added (or changed) through the admin API.
    pub fn set_issuer(&self, name: &str, has_groups: bool) {
        self.issuers.write().unwrap().insert(name.to_string());
        let mut g = self.group_issuers.write().unwrap();
        if has_groups {
            g.insert(name.to_string());
        } else {
            g.remove(name);
        }
    }
    pub fn remove_issuer(&self, name: &str) {
        self.issuers.write().unwrap().remove(name);
        self.group_issuers.write().unwrap().remove(name);
    }

    /// Phase 19: what adding `cand` would change for the people seen so far (nothing is stored).
    /// Each entry: person, agent, before (grant id or none/ambiguous), after.
    pub fn preview(&self, cand: &Grant, people: &[Person]) -> Result<Vec<Value>, String> {
        self.validate(cand)?;
        let mut c = cand.clone();
        c.id = "new".into();
        c.source = "preview".into();
        let mut out = Vec::new();
        let word = |p: &Pick| match p {
            Pick::One(g) => g.id.clone(),
            Pick::Ambiguous(_) => "ambiguous".into(),
            Pick::None => "none".into(),
        };
        for p in people {
            let Some((iss, sub)) = p.human.split_once(':') else { continue };
            if iss != c.issuer {
                continue;
            }
            for a in &p.agents {
                let before = self.select_with(None, iss, sub, &p.groups, a, &Scope::default());
                let after = self.select_with(Some(&c), iss, sub, &p.groups, a, &Scope::default());
                let (b, af) = (word(&before), word(&after));
                if b != af {
                    out.push(json!({"person": p.human, "agent": a, "before": b, "after": af, "groups_overage": p.groups_overage}));
                }
            }
        }
        Ok(out)
    }

    pub fn list(&self) -> Vec<Grant> {
        let mut v = self.config.clone();
        v.extend(self.managed.read().unwrap().iter().cloned());
        v
    }
    pub fn version(&self) -> String {
        use sha2::{Digest, Sha256};
        crate::canary::hex(&Sha256::digest(serde_json::to_vec(&self.list()).unwrap())[..12])
    }

    pub fn select(&self, issuer: &str, subject: &str, groups: &[String], agent: &str) -> Pick {
        self.select_with(None, issuer, subject, groups, agent, &Scope::default())
    }
    /// v2 (M4): with the person's verified e-mail and the agent's project. A grant of another project never matches.
    pub fn select_in(&self, issuer: &str, subject: &str, groups: &[String], agent: &str, scope: &Scope) -> Pick {
        self.select_with(None, issuer, subject, groups, agent, scope)
    }
    fn select_with(&self, extra: Option<&Grant>, issuer: &str, subject: &str, groups: &[String], agent: &str, scope: &Scope) -> Pick {
        let managed = self.managed.read().unwrap();
        let cands: Vec<&Grant> = self
            .config
            .iter()
            .chain(managed.iter())
            .chain(extra)
            .filter(|g| {
                let who = (g.issuer == issuer && ((!g.subject.is_empty() && g.subject == subject) || (!g.group.is_empty() && groups.iter().any(|x| *x == g.group))))
                    || (!g.email.is_empty() && (g.issuer == "*" || g.issuer == issuer) && scope.email.as_deref() == Some(g.email.as_str()));
                who && agent_matches(&g.agent, agent) && (g.project.is_empty() || scope.project.as_deref() == Some(g.project.as_str()))
            })
            .collect();
        let Some(best) = cands.iter().map(|g| g.rank()).max() else { return Pick::None };
        let top: Vec<Grant> = cands.into_iter().filter(|g| g.rank() == best).cloned().collect();
        let outcomes: BTreeSet<(String, u32, u32, u8)> = top.iter().map(|g| g.outcome()).collect();
        if outcomes.len() == 1 {
            Pick::One(top[0].clone())
        } else {
            Pick::Ambiguous(top)
        }
    }

    fn persist(&self, v: &[Grant]) -> Result<(), String> {
        match &self.file {
            Some(f) => atomic_write(f, &serde_json::to_vec_pretty(v).unwrap()),
            None => Ok(()),
        }
    }
    pub fn persisted(&self) -> bool {
        self.file.is_some()
    }
    pub fn add(&self, mut g: Grant, by: &str, now: u64) -> Result<Grant, String> {
        self.validate(&g)?;
        let _w = self.write.lock().unwrap();
        let same = |x: &Grant| x.issuer == g.issuer && x.subject == g.subject && x.group == g.group && x.email == g.email && x.agent == g.agent && x.project == g.project;
        if self.list().iter().any(same) {
            return Err("duplicate: a grant for this issuer, person or group, and agent exists".into());
        }
        let mut next = self.managed.read().unwrap().clone();
        if next.len() >= 50_000 {
            return Err("too many grants".into());
        }
        g.id = format!("g-{}", random_hex(6));
        g.source = "managed".into();
        g.created = now;
        g.created_by = by.into();
        next.push(g.clone());
        self.persist(&next)?;
        *self.managed.write().unwrap() = next;
        Ok(g)
    }
    pub fn remove(&self, id: &str) -> Result<Option<Grant>, String> {
        if self.config.iter().any(|g| g.id == id) {
            return Err("this grant comes from the config file; change it there".into());
        }
        let _w = self.write.lock().unwrap();
        let mut next = self.managed.read().unwrap().clone();
        let Some(i) = next.iter().position(|g| g.id == id) else { return Ok(None) };
        let old = next.remove(i);
        self.persist(&next)?;
        *self.managed.write().unwrap() = next;
        Ok(Some(old))
    }
}

/// Groups from a verified token, and whether the IdP left them out (Entra ID groups overage).
pub fn token_groups(claims: &Value, claim: Option<&str>) -> (Vec<String>, bool) {
    let Some(c) = claim else { return (Vec::new(), false) };
    let overage = claims["_claim_names"].get(c).is_some() || claims["hasgroups"] == json!(true) || claims["hasgroups"] == json!("true");
    let groups = match &claims[c] {
        Value::Array(a) => a.iter().filter_map(|x| x.as_str()).filter(|s| !s.is_empty() && s.len() <= 256).take(500).map(String::from).collect(),
        Value::String(s) if !s.is_empty() && s.len() <= 256 => vec![s.clone()],
        _ => Vec::new(),
    };
    // with overage the token's list is absent or incomplete: the caller must not use it
    (groups, overage)
}

#[derive(Clone, Default, Serialize)]
pub struct Person {
    pub human: String,
    pub agents: BTreeSet<String>,
    pub groups: Vec<String>,
    pub groups_overage: bool,
    pub issued: u64,
    pub refused: u64,
    pub last_seen: u64,
    pub last_result: String,
    pub last_grant: String,
}

/// What the admin API serves besides grants: people and exchange events.
pub struct IdMgmt {
    pub cfg: IdSvcMgmtCfg,
    pub issuers_write: Mutex<()>,
    pub events: EventBus,
    pub people: Mutex<BTreeMap<String, Person>>,
    pub admin_token: Option<String>,
    pub viewer_token: Option<String>,
    pub streams: std::sync::atomic::AtomicUsize,
}
impl IdMgmt {
    pub fn new(cfg: IdSvcMgmtCfg) -> Result<IdMgmt, String> {
        let rd = |f: &Option<String>| -> Result<Option<String>, String> {
            match f {
                Some(p) => Ok(Some(std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?.trim().to_string()).filter(|t| !t.is_empty())),
                None => Ok(None),
            }
        };
        let admin_token = rd(&cfg.admin_token_file)?;
        let viewer_token = rd(&cfg.viewer_token_file)?;
        if cfg.admin_listen.is_some() && admin_token.as_ref().is_none_or(|t| t.len() < 16) {
            return Err("management.admin_listen needs admin_token_file with a token of 16+ characters".into());
        }
        if viewer_token.as_ref().is_some_and(|v| v.len() < 16 || Some(v) == admin_token.as_ref()) {
            return Err("management.viewer_token_file: 16+ characters, different from the admin token".into());
        }
        if let Some(a) = &cfg.admin_listen {
            let sa: std::net::SocketAddr = a.parse().map_err(|e| format!("management.admin_listen: {e}"))?;
            if !sa.ip().is_loopback() && !cfg.allow_remote_admin {
                return Err("management.admin_listen is not loopback; set allow_remote_admin only behind a firewall".into());
            }
        }
        let buf = if cfg.event_buffer == 0 { 4096 } else { cfg.event_buffer };
        Ok(IdMgmt { issuers_write: Mutex::new(()), events: EventBus::new(buf), people: Mutex::new(BTreeMap::new()), admin_token, viewer_token, streams: std::sync::atomic::AtomicUsize::new(0), cfg })
    }

    /// One exchange: update the person and publish an event. `human` may be empty when the request failed before the
    /// person's token was verified.
    #[allow(clippy::too_many_arguments)]
    pub fn record(&self, now: u64, human: &str, agent: &str, groups: &[String], overage: bool, ok: bool, reason: &str, grant: &str) {
        if !human.is_empty() {
            let mut p = self.people.lock().unwrap();
            if p.len() < 100_000 || p.contains_key(human) {
                let e = p.entry(human.to_string()).or_insert_with(|| Person { human: human.into(), ..Default::default() });
                if !agent.is_empty() && e.agents.len() < 64 {
                    e.agents.insert(agent.into());
                }
                e.groups = groups.iter().take(50).cloned().collect();
                e.groups_overage = overage;
                if ok {
                    e.issued += 1;
                } else {
                    e.refused += 1;
                }
                e.last_seen = now;
                e.last_result = if ok { "issued".into() } else { reason.chars().take(120).collect() };
                e.last_grant = grant.into();
            }
        }
        self.events.publish(Event {
            ts: now,
            kind: "exchange".into(),
            decision: if ok { "issued".into() } else { "refused".into() },
            reason: reason.chars().take(200).collect(),
            agent: agent.into(),
            human: human.into(),
            grant: grant.into(),
            ..Default::default()
        });
    }
    pub fn filter(q: &HashMap<String, String>) -> Filter {
        Filter::from_query(q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> GrantStore {
        let g = |s: &str, grp: &str, a: &str, pc: u32| Grant { issuer: "entra".into(), subject: s.into(), group: grp.into(), agent: a.into(), tenant: "acme".into(), policy_class: pc, ..Default::default() };
        let st = GrantStore::new(vec![g("alice", "", "spiffe://acme/agent/ledger", 1)], None, "acme", ["entra".to_string()].into(), ["entra".to_string()].into()).unwrap();
        st.add(g("", "finance", "spiffe://acme/agent/*", 2), "t", 1).unwrap();
        st.add(g("", "finance", "spiffe://acme/agent/ledger", 3), "t", 1).unwrap();
        st.add(g("", "audit", "spiffe://acme/agent/ledger", 4), "t", 1).unwrap();
        st
    }

    #[test]
    fn specificity_and_ambiguity() {
        let s = store();
        let pc = |p: Pick| match p {
            Pick::One(g) => g.policy_class as i32,
            Pick::Ambiguous(_) => -1,
            Pick::None => 0,
        };
        assert_eq!(pc(s.select("entra", "alice", &["finance".into()], "spiffe://acme/agent/ledger")), 1, "the person's own grant wins");
        assert_eq!(pc(s.select("entra", "bob", &["finance".into()], "spiffe://acme/agent/ledger")), 3, "exact agent beats prefix");
        assert_eq!(pc(s.select("entra", "bob", &["finance".into()], "spiffe://acme/agent/payroll")), 2, "prefix");
        assert_eq!(pc(s.select("entra", "bob", &["finance".into(), "audit".into()], "spiffe://acme/agent/ledger")), -1, "two group grants, different rights: refused");
        assert_eq!(pc(s.select("entra", "bob", &[], "spiffe://acme/agent/ledger")), 0);
        assert_eq!(pc(s.select("okta", "alice", &[], "spiffe://acme/agent/ledger")), 0, "other issuer");
        assert_eq!(pc(s.select("entra", "bob", &["finance".into()], "spiffe://acme/agent")), 0, "prefix matches at a path boundary only");
        assert!(!agent_matches("spiffe://acme/agent/*", "spiffe://acme/agentx/y"));
        assert!(agent_matches("spiffe://acme/agent/*", "spiffe://acme/agent/a/b"));
    }

    // v2 (M4): grants by verified e-mail, and grants of a project match only that project's agents
    #[test]
    fn email_and_project_grants() {
        let s = store();
        let g = |email: &str, agent: &str, project: &str, pc: u32| Grant { issuer: "*".into(), email: email.into(), agent: agent.into(), tenant: "acme".into(), project: project.into(), policy_class: pc, ..Default::default() };
        s.add(g("priya@acme.com", "spiffe://acme/agent/finance/*", "finance", 7), "t", 1).unwrap();
        let pc = |p: Pick| match p {
            Pick::One(g) => g.policy_class as i32,
            Pick::Ambiguous(_) => -1,
            Pick::None => 0,
        };
        let sc = |e: Option<&str>, p: Option<&str>| Scope { email: e.map(String::from), project: p.map(String::from) };
        let a = "spiffe://acme/agent/finance/bot";
        assert_eq!(pc(s.select_in("entra", "x", &[], a, &sc(Some("priya@acme.com"), Some("finance")))), 7);
        assert_eq!(pc(s.select_in("okta", "y", &[], a, &sc(Some("priya@acme.com"), Some("finance")))), 7, "issuer * : any issuer that proves the address");
        assert_eq!(pc(s.select_in("entra", "x", &[], a, &sc(None, Some("finance")))), 0, "no verified address, no match");
        assert_eq!(pc(s.select_in("entra", "x", &[], a, &sc(Some("priya@acme.com"), Some("support")))), 0, "another project's agent");
        assert_eq!(pc(s.select_in("entra", "x", &[], a, &sc(Some("priya@acme.com"), None))), 0, "a project grant needs the project");
        assert!(s.validate(&g("Priya@acme.com", "spiffe://acme/agent/x", "", 1)).is_err(), "lowercase");
        assert!(s.validate(&Grant { issuer: "*".into(), group: "g".into(), agent: "spiffe://acme/a".into(), tenant: "acme".into(), ..Default::default() }).is_err(), "* only with e-mail");
        assert!(s.validate(&Grant { subject: "s".into(), ..g("a@b.co", "spiffe://acme/a", "", 1) }).is_err(), "one principal");
    }

    #[test]
    fn validation_and_overage() {
        let s = store();
        let base = Grant { issuer: "entra".into(), group: "g".into(), agent: "spiffe://acme/a".into(), tenant: "acme".into(), ..Default::default() };
        assert!(s.validate(&base).is_ok());
        assert!(s.validate(&Grant { subject: "x".into(), ..base.clone() }).is_err(), "subject and group");
        assert!(s.validate(&Grant { group: String::new(), ..base.clone() }).is_err(), "neither");
        assert!(s.validate(&Grant { agent: "spiffe://other/a".into(), ..base.clone() }).is_err(), "trust domain");
        assert!(s.validate(&Grant { agent: "spiffe://acme/*".into(), ..base.clone() }).is_err(), "a whole trust domain is too broad");
        assert!(s.validate(&Grant { issuer: "okta".into(), ..base.clone() }).is_err());
        assert!(s.add(Grant { group: "finance".into(), agent: "spiffe://acme/agent/*".into(), ..base.clone() }, "t", 2).is_err(), "duplicate");
        assert!(s.remove("cfg-1").is_err(), "config grants are read-only here");
        let (g, o) = token_groups(&json!({"groups": ["a", "b"]}), Some("groups"));
        assert_eq!((g.len(), o), (2, false));
        let (_, o) = token_groups(&json!({"_claim_names": {"groups": "src1"}}), Some("groups"));
        assert!(o, "Entra overage");
        let (_, o) = token_groups(&json!({"hasgroups": true}), Some("groups"));
        assert!(o);
    }
}
