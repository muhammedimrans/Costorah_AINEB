//! v2 projects (docs/design/v2-projects.md, M1): the `aineb-projects` service.
//!
//! Holds projects, their people, route change requests, releases and project keys, and serves `/v1/projects`.
//! Every change is an event in an append-only, hash-chained log (`<state_dir>/projects.log`); the state is the log
//! replayed. A broken chain stops the service from starting. The rules themselves are in `projects`.
//!
//! Who is calling:
//!  * the console, with its service token, names the signed-in person in `x-aineb-actor` (a verified e-mail) and
//!    their identity-provider groups in `x-aineb-groups` ("issuer:id", comma separated). The console has already
//!    checked the person's sign-in; only a caller holding the console token can name a person.
//!  * automation, with a project key `aineb_pk_<kid>_<secret>`: read and propose only, in its own project only.
//! Company admins are listed in the service's configuration. Projects you are not part of answer 404, not 403.
//!
//! M1 keeps everything here. From M2 an enforced change becomes a signed project release on the gateways.

use crate::httpx::{read_request, write_response, Limits, Request};
use crate::projects::{self as rules, Action, Baseline, ProjectRoute, Risk, Role};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ------------------------------------------------------------------ configuration

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct SvcConfig {
    pub listen: String,
    pub state_dir: String,
    /// the console's service token (32+ characters); only a caller holding it may name a person
    pub console_token_file: String,
    /// verified e-mail addresses of the company admins
    pub company_admins: Vec<String>,
    #[serde(default = "d_admins")]
    pub max_admins: u8,
    /// when set, every agent prefix must start with it, e.g. "spiffe://acme/agent/"
    #[serde(default)]
    pub agent_prefix_root: Option<String>,
    #[serde(default)]
    pub baseline: Baseline,
    // ---- M2b: signed bundles pushed to the gateways
    /// 64 hex characters: the seed of the project release key (the gateways trust its public half for project
    /// bundles only: `projects.release_pubkey` in gateway.json). Without it nothing is pushed.
    #[serde(default)]
    pub release_key_file: Option<String>,
    /// the gateways' admin APIs, for pushing bundles and blocks and for each project's events and approvals
    #[serde(default)]
    pub gateways: Vec<GatewayRef>,
    /// requests a second across one project's agents, on each gateway
    #[serde(default = "d_rate")]
    pub rate_per_project: u32,
    /// how often bundles that did not reach every gateway are pushed again
    #[serde(default = "d_push")]
    pub push_interval_secs: u64,
    // ---- M4: the identity service
    /// its admin API: the signed project table goes there, and each project's grants are managed there
    #[serde(default)]
    pub idsvc: Option<IdSvcRef>,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct IdSvcRef {
    /// http://host:port (keep it on a private network)
    pub url: String,
    /// the identity service's admin token
    pub token_file: String,
}
fn d_admins() -> u8 {
    2
}
fn d_rate() -> u32 {
    1000
}
fn d_push() -> u64 {
    10
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct GatewayRef {
    pub name: String,
    /// the gateway's admin API: http://host:port (keep it on a private network)
    pub url: String,
    /// the gateway's admin token
    pub token_file: String,
}

// ------------------------------------------------------------------ state

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum PState {
    Requested,
    Active,
    Rejected,
    Archived,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub purpose: String,
    pub agent_prefix: String,
    pub state: PState,
    pub owner: String,
    pub admins: Vec<String>,
    pub requested_by: String,
    pub requested_at: u64,
    pub decided_by: Option<String>,
    pub reason: Option<String>,
    pub archive_requested_by: Option<String>,
    pub members_see_bodies: bool,
    pub release: u64,
    /// M2b: the signed bundle the gateways should hold (its number, a hash of its content, when it was issued)
    #[serde(default)]
    pub bundle_seq: u64,
    #[serde(default)]
    pub bundle_sha: String,
    #[serde(default)]
    pub bundle_at: u64,
}

/// An approver's own key, enrolled with proof that they hold it (projects::enroll_message).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ApproverKey {
    /// shown to gateways as "<project>/<name>"
    pub name: String,
    pub person: String,
    /// the group that made them an approver, if it was a group
    pub via_group: Option<String>,
    pub pubkey: String,
    pub enrolled_at: u64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Principal {
    /// a verified e-mail address, lowercase
    Person(String),
    /// "issuer:group id"
    Group(String),
}
impl Principal {
    fn key(&self) -> String {
        match self {
            Principal::Person(p) => format!("person:{p}"),
            Principal::Group(g) => format!("group:{g}"),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Member {
    pub principal: Principal,
    pub roles: Vec<Role>,
    pub added_by: String,
    pub added_at: u64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RouteChange {
    Add(ProjectRoute),
    Remove { prefix: String },
    Replace { prefix: String, route: ProjectRoute },
    MembersSeeBodies(bool),
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum CState {
    Proposed,
    /// approved; in watch-only until a project admin enforces it
    Watching,
    Enforced,
    Rejected,
    /// another release went live first; propose it again
    Stale,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Change {
    pub id: u64,
    pub project: String,
    pub author: String,
    pub note: String,
    pub diff: Vec<RouteChange>,
    pub risk: Risk,
    pub state: CState,
    pub base_release: u64,
    pub created_at: u64,
    pub approvals: Vec<(String, u64)>,
    pub decided_by: Option<String>,
    pub reason: Option<String>,
    pub release: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Release {
    pub seq: u64,
    pub change: u64,
    pub by: String,
    pub at: u64,
    pub routes: Vec<ProjectRoute>,
    pub members_see_bodies: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum KeyScope {
    Read,
    Propose,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Key {
    pub id: String,
    pub project: String,
    pub label: String,
    pub scopes: Vec<KeyScope>,
    pub created_by: String,
    pub created_at: u64,
    pub expires_at: u64,
    /// SHA-256 of the secret, hex; the secret itself is shown once and never stored
    pub secret_sha256: String,
    pub revoked_by: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Ev {
    Requested(Project),
    Approved { id: String },
    Rejected { id: String, reason: String },
    ArchiveRequested { id: String },
    Archived { id: String },
    MemberSet { project: String, member: Member },
    MemberRemoved { project: String, principal: Principal },
    OwnerSet { project: String, person: String },
    Proposed(Change),
    ChangeApproved { id: u64 },
    ChangeRejected { id: u64, reason: String },
    ChangeStale { id: u64 },
    Released { project: String, release: Release },
    KeyCreated(Key),
    KeyRevoked { id: String },
    ApproverKeyAdded { project: String, key: ApproverKey },
    ApproverKeyRemoved { project: String, name: String },
    BundleIssued { project: String, seq: u64, sha: String, at: u64 },
    /// M4: grants live in the identity service; these records say who changed them through a project
    GrantAdded { project: String, grant: String, who: String, agent: String },
    GrantRemoved { project: String, grant: String },
}

#[derive(Default)]
pub struct State {
    pub projects: BTreeMap<String, Project>,
    pub members: BTreeMap<String, Vec<Member>>,
    pub changes: BTreeMap<u64, Change>,
    pub releases: BTreeMap<String, Vec<Release>>,
    pub keys: BTreeMap<String, Key>,
    pub approver_keys: BTreeMap<String, Vec<ApproverKey>>,
}

impl State {
    fn apply(&mut self, actor: &str, ts: u64, ev: &Ev) {
        match ev {
            Ev::Requested(p) => {
                self.projects.insert(p.id.clone(), p.clone());
            }
            Ev::Approved { id } => {
                if let Some(p) = self.projects.get_mut(id) {
                    p.state = PState::Active;
                    p.decided_by = Some(actor.into());
                    let mut ms = vec![Member { principal: Principal::Person(p.owner.clone()), roles: vec![Role::Owner], added_by: actor.into(), added_at: ts }];
                    for a in &p.admins {
                        if let Some(m) = ms.iter_mut().find(|m| m.principal == Principal::Person(a.clone())) {
                            m.roles.push(Role::ProjectAdmin);
                        } else {
                            ms.push(Member { principal: Principal::Person(a.clone()), roles: vec![Role::ProjectAdmin], added_by: actor.into(), added_at: ts });
                        }
                    }
                    self.members.insert(id.clone(), ms);
                    self.releases.insert(id.clone(), vec![Release { seq: 0, change: 0, by: actor.into(), at: ts, routes: vec![], members_see_bodies: false }]);
                }
            }
            Ev::Rejected { id, reason } => {
                if let Some(p) = self.projects.get_mut(id) {
                    p.state = PState::Rejected;
                    p.decided_by = Some(actor.into());
                    p.reason = Some(reason.clone());
                }
            }
            Ev::ArchiveRequested { id } => {
                if let Some(p) = self.projects.get_mut(id) {
                    p.archive_requested_by = Some(actor.into());
                }
            }
            Ev::Archived { id } => {
                if let Some(p) = self.projects.get_mut(id) {
                    p.state = PState::Archived;
                }
                for k in self.keys.values_mut().filter(|k| &k.project == id && k.revoked_by.is_none()) {
                    k.revoked_by = Some(actor.into());
                }
            }
            Ev::MemberSet { project, member } => {
                let ms = self.members.entry(project.clone()).or_default();
                match ms.iter_mut().find(|m| m.principal == member.principal) {
                    Some(m) => *m = member.clone(),
                    None => ms.push(member.clone()),
                }
            }
            Ev::MemberRemoved { project, principal } => {
                if let Some(ms) = self.members.get_mut(project) {
                    ms.retain(|m| &m.principal != principal);
                }
            }
            Ev::OwnerSet { project, person } => {
                let ms = self.members.entry(project.clone()).or_default();
                // the previous owner stays in the project as a member until someone removes them
                for m in ms.iter_mut() {
                    if m.roles.contains(&Role::Owner) {
                        m.roles.retain(|r| *r != Role::Owner);
                        if m.roles.is_empty() {
                            m.roles.push(Role::Member);
                        }
                    }
                }
                let who = Principal::Person(person.clone());
                match ms.iter_mut().find(|m| m.principal == who) {
                    Some(m) => m.roles.insert(0, Role::Owner),
                    None => ms.push(Member { principal: who, roles: vec![Role::Owner], added_by: actor.into(), added_at: ts }),
                }
                ms.retain(|m| !m.roles.is_empty());
                if let Some(p) = self.projects.get_mut(project) {
                    p.owner = person.clone();
                }
            }
            Ev::Proposed(c) => {
                self.changes.insert(c.id, c.clone());
            }
            Ev::ChangeApproved { id } => {
                if let Some(c) = self.changes.get_mut(id) {
                    c.approvals.push((actor.into(), ts));
                    c.state = CState::Watching;
                }
            }
            Ev::ChangeRejected { id, reason } => {
                if let Some(c) = self.changes.get_mut(id) {
                    c.state = CState::Rejected;
                    c.decided_by = Some(actor.into());
                    c.reason = Some(reason.clone());
                }
            }
            Ev::ChangeStale { id } => {
                if let Some(c) = self.changes.get_mut(id) {
                    c.state = CState::Stale;
                }
            }
            Ev::Released { project, release } => {
                if let Some(c) = self.changes.get_mut(&release.change) {
                    if c.state == CState::Proposed {
                        c.approvals.push((actor.into(), ts));
                    }
                    c.state = CState::Enforced;
                    c.release = Some(release.seq);
                }
                if let Some(p) = self.projects.get_mut(project) {
                    p.release = release.seq;
                    p.members_see_bodies = release.members_see_bodies;
                }
                self.releases.entry(project.clone()).or_default().push(release.clone());
            }
            Ev::KeyCreated(k) => {
                self.keys.insert(k.id.clone(), k.clone());
            }
            Ev::KeyRevoked { id } => {
                if let Some(k) = self.keys.get_mut(id) {
                    k.revoked_by = Some(actor.into());
                }
            }
            Ev::ApproverKeyAdded { project, key } => {
                let v = self.approver_keys.entry(project.clone()).or_default();
                v.retain(|k| k.name != key.name);
                v.push(key.clone());
            }
            Ev::ApproverKeyRemoved { project, name } => {
                if let Some(v) = self.approver_keys.get_mut(project) {
                    v.retain(|k| &k.name != name);
                }
            }
            Ev::BundleIssued { project, seq, sha, at } => {
                if let Some(p) = self.projects.get_mut(project) {
                    p.bundle_seq = *seq;
                    p.bundle_sha = sha.clone();
                    p.bundle_at = *at;
                }
            }
            Ev::GrantAdded { .. } | Ev::GrantRemoved { .. } => {}
        }
    }

    /// Does this approver key still belong to someone with the approver role? (Checked each time a bundle is made,
    /// so removing the role or the person takes their key off the gateways.)
    fn key_counts(&self, project: &str, k: &ApproverKey) -> bool {
        self.members.get(project).into_iter().flatten().any(|m| {
            m.roles.contains(&Role::Approver)
                && match &m.principal {
                    Principal::Person(p) => *p == k.person,
                    Principal::Group(gr) => k.via_group.as_deref() == Some(gr.as_str()),
                }
        })
    }

    /// The bundle the gateways should hold for a project, with seq and issued_at left out (for the content hash).
    fn bundle_content(&self, p: &Project, rate: u32) -> rules::ProjectBundle {
        let live = self.live(&p.id);
        let approvers = self.approver_keys.get(&p.id).into_iter().flatten().filter(|k| self.key_counts(&p.id, k)).map(|k| rules::BundleApprover { name: k.name.clone(), pubkey: k.pubkey.clone() }).collect();
        rules::ProjectBundle { v: 1, project: p.id.clone(), seq: 0, agent_prefix: p.agent_prefix.clone(), active: p.state == PState::Active, routes: live.routes, approvers, rate_per_project: rate, issued_at: 0 }
    }

    fn live(&self, project: &str) -> Release {
        self.releases.get(project).and_then(|r| r.last().cloned()).unwrap_or(Release { seq: 0, change: 0, by: String::new(), at: 0, routes: vec![], members_see_bodies: false })
    }
}

// ------------------------------------------------------------------ the hash-chained log

#[derive(Serialize, Deserialize)]
struct Rec {
    seq: u64,
    ts: u64,
    actor: String,
    ev: Ev,
    prev: String,
    hash: String,
}

fn rec_hash(prev: &str, seq: u64, ts: u64, actor: &str, ev: &Ev) -> String {
    let mut h = Sha256::new();
    h.update(b"aineb-projects-log-v1\0");
    h.update(prev.as_bytes());
    h.update(serde_json::to_vec(&(seq, ts, actor, ev)).expect("encode"));
    hex(&h.finalize())
}

pub struct Log {
    file: File,
    seq: u64,
    head: String,
}

impl Log {
    /// Opens the log, replays it into a state and refuses a log whose chain does not verify.
    pub fn open(path: &PathBuf) -> Result<(Log, State), String> {
        let mut st = State::default();
        let (mut seq, mut head) = (0u64, "0".repeat(64));
        if path.exists() {
            let f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
            for (i, line) in BufReader::new(f).lines().enumerate() {
                let line = line.map_err(|e| format!("{}: {e}", path.display()))?;
                if line.trim().is_empty() {
                    continue;
                }
                let r: Rec = serde_json::from_str(&line).map_err(|e| format!("{} line {}: {e}", path.display(), i + 1))?;
                if r.seq != seq + 1 || r.prev != head || r.hash != rec_hash(&r.prev, r.seq, r.ts, &r.actor, &r.ev) {
                    return Err(format!("{} line {}: the hash chain is broken; refusing to start", path.display(), i + 1));
                }
                st.apply(&r.actor, r.ts, &r.ev);
                seq = r.seq;
                head = r.hash;
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok((Log { file, seq, head }, st))
    }

    fn append(&mut self, actor: &str, ts: u64, ev: &Ev) -> Result<(), String> {
        let seq = self.seq + 1;
        let hash = rec_hash(&self.head, seq, ts, actor, ev);
        let r = Rec { seq, ts, actor: actor.into(), ev: ev.clone(), prev: self.head.clone(), hash: hash.clone() };
        let mut line = serde_json::to_vec(&r).map_err(|e| e.to_string())?;
        line.push(b'\n');
        self.file.write_all(&line).and_then(|_| self.file.sync_data()).map_err(|e| format!("projects.log: {e}"))?;
        self.seq = seq;
        self.head = hash;
        Ok(())
    }
}

// ------------------------------------------------------------------ the service

struct Inner {
    log: Log,
    st: State,
}

pub struct Svc {
    cfg: SvcConfig,
    console_token: String,
    inner: Mutex<Inner>,
    // M2b
    release_sk: Option<SigningKey>,
    gateways: Vec<(GatewayRef, String)>,
    push: Mutex<BTreeMap<(String, String), PushStatus>>,
    kick: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    // M4
    idsvc: Option<(IdSvcRef, String)>,
    /// the last table the identity service accepted: its content hash, and how the last push went
    table_push: Mutex<(String, PushStatus)>,
}

/// What one gateway holds of one project, as far as this service knows.
#[derive(Serialize, Clone, Debug, Default)]
pub struct PushStatus {
    pub seq: u64,
    pub ok: bool,
    pub error: Option<String>,
    pub at: u64,
}

pub struct Running {
    pub addr: SocketAddr,
    pub svc: Arc<Svc>,
}

enum Caller {
    Person { id: String, groups: Vec<String>, company_admin: bool },
    Key { kid: String, project: String, scopes: Vec<KeyScope> },
}
impl Caller {
    fn name(&self) -> String {
        match self {
            Caller::Person { id, .. } => id.clone(),
            Caller::Key { kid, .. } => format!("key:{kid}"),
        }
    }
}

type Out = (u16, Value);
fn err(st: u16, code: &str, msg: &str) -> Out {
    (st, json!({"error": code, "message": msg}))
}
fn not_found() -> Out {
    err(404, "not_found", "no such project, or you are not part of it")
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut d = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().min(b.len()) {
        d |= a[i] ^ b[i];
    }
    d == 0
}
fn valid_email(s: &str) -> bool {
    let s = s.trim();
    s.len() <= 254 && s.split_once('@').is_some_and(|(l, d)| !l.is_empty() && d.contains('.') && !d.starts_with('.')) && !s.chars().any(|c| c.is_whitespace() || c.is_control() || c == ',')
}
fn random_hex(n: usize) -> String {
    use rand::RngCore;
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex(&b)
}

impl Svc {
    pub fn new(cfg: SvcConfig) -> Result<Svc, String> {
        let console_token = std::fs::read_to_string(&cfg.console_token_file).map_err(|e| format!("console_token_file: {e}"))?.trim().to_string();
        if console_token.len() < 32 {
            return Err("console_token_file: the token must have 32 or more characters".into());
        }
        if cfg.company_admins.is_empty() || cfg.company_admins.iter().any(|a| !valid_email(a)) {
            return Err("company_admins: one or more verified e-mail addresses".into());
        }
        if !(1..=5).contains(&cfg.max_admins) {
            return Err("max_admins: 1 to 5".into());
        }
        if let Some(r) = &cfg.agent_prefix_root {
            rules::valid_agent_prefix(r).map_err(|e| format!("agent_prefix_root: {e}"))?;
        }
        for c in &cfg.baseline.allow_private_upstreams {
            if !c.contains('/') || !rules::cidr_contains(c, c.split('/').next().unwrap().parse().map_err(|_| format!("baseline: {c} is not a CIDR"))?) {
                return Err(format!("baseline: {c} is not a CIDR"));
            }
        }
        std::fs::create_dir_all(&cfg.state_dir).map_err(|e| format!("state_dir: {e}"))?;
        let (log, st) = Log::open(&PathBuf::from(&cfg.state_dir).join("projects.log"))?;
        let release_sk = match &cfg.release_key_file {
            Some(f) => {
                let hexs = std::fs::read_to_string(f).map_err(|e| format!("release_key_file: {e}"))?;
                Some(SigningKey::from_bytes(&rules::unhex32(hexs.trim()).ok_or("release_key_file: 64 hex characters")?))
            }
            None => None,
        };
        let mut gateways = vec![];
        for gw in &cfg.gateways {
            let ok = gw.url.strip_prefix("http://").is_some_and(|hp| hp.rsplit_once(':').is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok()));
            if !ok || gw.name.is_empty() || gateways.iter().any(|(g, _): &(GatewayRef, String)| g.name == gw.name) {
                return Err(format!("gateways: {} needs a unique name and a url http://host:port", gw.name));
            }
            let tok = std::fs::read_to_string(&gw.token_file).map_err(|e| format!("gateways {}: token_file: {e}", gw.name))?.trim().to_string();
            gateways.push((gw.clone(), tok));
        }
        if !gateways.is_empty() && release_sk.is_none() {
            return Err("gateways need release_key_file (the project release key)".into());
        }
        let idsvc = match &cfg.idsvc {
            Some(r) => {
                let ok = r.url.strip_prefix("http://").is_some_and(|hp| hp.rsplit_once(':').is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok()));
                if !ok {
                    return Err("idsvc.url: http://host:port".into());
                }
                if release_sk.is_none() {
                    return Err("idsvc needs release_key_file (the project table is signed with the project release key)".into());
                }
                Some((r.clone(), std::fs::read_to_string(&r.token_file).map_err(|e| format!("idsvc.token_file: {e}"))?.trim().to_string()))
            }
            None => None,
        };
        Ok(Svc { cfg, console_token, inner: Mutex::new(Inner { log, st }), release_sk, gateways, push: Mutex::new(BTreeMap::new()), kick: Mutex::new(None), idsvc, table_push: Mutex::new((String::new(), PushStatus::default())) })
    }

    pub fn start(self) -> Result<Running, String> {
        let l = TcpListener::bind(&self.cfg.listen).map_err(|e| format!("listen {}: {e}", self.cfg.listen))?;
        let addr = l.local_addr().map_err(|e| e.to_string())?;
        let svc = Arc::new(self);
        {
            let mut g = svc.inner.lock().unwrap();
            svc.reissue(&mut g);
        }
        if !svc.gateways.is_empty() || svc.idsvc.is_some() {
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            *svc.kick.lock().unwrap() = Some(tx);
            let s3 = svc.clone();
            std::thread::spawn(move || loop {
                s3.push_pending();
                match rx.recv_timeout(Duration::from_secs(s3.cfg.push_interval_secs.max(1))) {
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    _ => while rx.try_recv().is_ok() {},
                }
            });
        }
        let s2 = svc.clone();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let s = s2.clone();
                std::thread::spawn(move || s.serve(c));
            }
        });
        Ok(Running { addr, svc })
    }

    fn serve(&self, s: TcpStream) {
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
        let Ok(rd) = s.try_clone() else { return };
        let mut w = s;
        let lim = Limits { max_request_line: 4096, max_header_bytes: 16384, max_headers: 64, max_body: 256 * 1024 };
        let (st, body) = match read_request(&mut BufReader::new(rd), &lim) {
            Ok(req) => self.handle(&req),
            Err(_) => err(400, "bad_request", "malformed request"),
        };
        let _ = write_response(&mut w, st, &[("content-type".into(), "application/json".into()), ("cache-control".into(), "no-store".into())], body.to_string().as_bytes(), false);
    }

    fn caller(&self, req: &Request, st: &State) -> Option<Caller> {
        let t = req.single_header("authorization")?.strip_prefix("Bearer ")?.trim();
        if let Some(rest) = t.strip_prefix("aineb_pk_") {
            let (kid, secret) = rest.split_once('_')?;
            let k = st.keys.get(kid)?;
            let h = hex(&Sha256::digest(secret.as_bytes()));
            let p = st.projects.get(&k.project)?;
            return (ct_eq(&h, &k.secret_sha256) && k.revoked_by.is_none() && k.expires_at > now() && p.state == PState::Active).then(|| Caller::Key { kid: kid.into(), project: k.project.clone(), scopes: k.scopes.clone() });
        }
        if !ct_eq(t, &self.console_token) {
            return None;
        }
        let id = req.single_header("x-aineb-actor")?.trim().to_ascii_lowercase();
        if !valid_email(&id) {
            return None;
        }
        let groups = req.single_header("x-aineb-groups").map(|g| g.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()).unwrap_or_default();
        let company_admin = self.cfg.company_admins.iter().any(|a| a.eq_ignore_ascii_case(&id));
        Some(Caller::Person { id, groups, company_admin })
    }

    /// The caller's roles in a project (company admin included).
    fn roles(&self, st: &State, c: &Caller, project: &str) -> Vec<Role> {
        let Caller::Person { id, groups, company_admin } = c else { return vec![] };
        let mut out: Vec<Role> = vec![];
        if *company_admin {
            out.push(Role::CompanyAdmin);
        }
        for m in st.members.get(project).into_iter().flatten() {
            let hit = match &m.principal {
                Principal::Person(p) => p == id,
                Principal::Group(g) => groups.iter().any(|x| x == g),
            };
            if hit {
                out.extend(m.roles.iter().copied());
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Can the caller see this project at all? (Otherwise it answers 404.)
    fn visible(&self, st: &State, c: &Caller, p: &Project) -> bool {
        match c {
            Caller::Key { project, .. } => project == &p.id,
            Caller::Person { id, company_admin, .. } => {
                *company_admin
                    || (p.state == PState::Requested && (&p.requested_by == id || &p.owner == id || p.admins.contains(id)))
                    || !self.roles(st, c, &p.id).is_empty()
            }
        }
    }

    /// 404 if the caller can't see the project, 403 if they can but may not do `action`.
    fn need(&self, st: &State, c: &Caller, id: &str, action: Action) -> Result<Vec<Role>, Out> {
        let Some(p) = st.projects.get(id) else { return Err(not_found()) };
        if !self.visible(st, c, p) {
            return Err(not_found());
        }
        let ok = match c {
            Caller::Key { scopes, .. } => match action {
                Action::ViewProject => scopes.contains(&KeyScope::Read),
                Action::ProposeChange => scopes.contains(&KeyScope::Propose),
                _ => false,
            },
            Caller::Person { .. } => {
                let roles = self.roles(st, c, id);
                (p.state == PState::Requested && action == Action::ViewProject) || rules::allowed(&roles, action, p.members_see_bodies)
            }
        };
        if ok {
            Ok(self.roles(st, c, id))
        } else {
            Err(err(403, "forbidden", "your role in this project does not allow this"))
        }
    }

    fn active(st: &State, id: &str) -> Result<(), Out> {
        match st.projects.get(id).map(|p| p.state) {
            Some(PState::Active) => Ok(()),
            _ => Err(err(409, "project_not_active", "the project is not active")),
        }
    }

    fn commit(inner: &mut Inner, actor: &str, ev: Ev) -> Result<(), Out> {
        let ts = now();
        inner.log.append(actor, ts, &ev).map_err(|e| err(500, "log_write_failed", &e))?;
        inner.st.apply(actor, ts, &ev);
        Ok(())
    }

    pub fn handle(&self, req: &Request) -> Out {
        let segs: Vec<&str> = req.path().trim_matches('/').split('/').collect();
        // views backed by the gateways: authorize under the lock, then call the gateways without it
        if let Some(o) = self.gateway_view(req, &segs) {
            return o;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if req.method == "GET" && segs == ["healthz"] {
            return (200, json!({"status": "ok", "projects": g.st.projects.len(), "log_seq": g.log.seq}));
        }
        let Some(c) = self.caller(req, &g.st) else { return err(401, "unauthorized", "sign in through the console, or use a valid project key") };
        let body: Value = if req.body.is_empty() { json!({}) } else {
            match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(_) => return err(400, "bad_json", "the body is not JSON"),
            }
        };
        let before = g.log.seq;
        // a member named in the query (`?principal=group:<issuer URL>:<id>`, percent-encoded): a group's issuer is a URL,
        // which cannot be a path segment
        let principal_q = req.target.split_once('?').and_then(|(_, q)| crate::idsvc::parse_form(q.as_bytes()).ok()).and_then(|q| q.get("principal").cloned());
        if req.method == "DELETE" && segs.len() == 4 && segs[..2] == ["v1", "projects"] && segs[3] == "members" {
            if let Some(who) = principal_q {
                let id = segs[2].to_string();
                let before = g.log.seq;
                let out = match self.remove_member(&mut g, &c, &id, &who) {
                    Ok(o) | Err(o) => o,
                };
                if self.reissue(&mut g) || g.log.seq != before {
                    self.kick();
                }
                return out;
            }
        }
        let out = match self.route(&mut g, &c, req.method.as_str(), &segs, &body) {
            Ok(o) | Err(o) => o,
        };
        // any change (a person removed, a project archived) goes to the gateways and the identity service at once
        if self.reissue(&mut g) || g.log.seq != before {
            self.kick();
        }
        out
    }

    // ------------------------------------------------------------------ M2b: bundles for the gateways

    /// Issue a new bundle number for every project whose gateway content changed. True if any did.
    fn reissue(&self, g: &mut Inner) -> bool {
        let mut todo = vec![];
        for p in g.st.projects.values().filter(|p| matches!(p.state, PState::Active | PState::Archived)) {
            let body = g.st.bundle_content(p, self.cfg.rate_per_project);
            let sha = hex(&Sha256::digest(serde_json::to_vec(&body).unwrap()));
            if sha != p.bundle_sha {
                todo.push((p.id.clone(), p.bundle_seq + 1, sha));
            }
        }
        let any = !todo.is_empty();
        for (project, seq, sha) in todo {
            let _ = Self::commit(g, "aineb-projects", Ev::BundleIssued { project, seq, sha, at: now() });
        }
        any
    }

    fn kick(&self) {
        if let Some(tx) = self.kick.lock().unwrap().as_ref() {
            let _ = tx.send(());
        }
    }

    /// The signed bundle for a project as last issued.
    fn signed_bundle(&self, st: &State, id: &str) -> Option<(u64, rules::SignedBundle)> {
        let sk = self.release_sk.as_ref()?;
        let p = st.projects.get(id)?;
        if p.bundle_seq == 0 {
            return None;
        }
        let mut b = st.bundle_content(p, self.cfg.rate_per_project);
        b.seq = p.bundle_seq;
        b.issued_at = p.bundle_at;
        Some((p.bundle_seq, rules::sign_bundle(sk, &b)))
    }

    /// M4: every project the identity service must know (active and archived), with its members.
    fn table(&self, g: &Inner) -> rules::ProjectTable {
        let projects = g
            .st
            .projects
            .values()
            .filter(|p| matches!(p.state, PState::Active | PState::Archived))
            .map(|p| rules::TableProject { id: p.id.clone(), agent_prefix: p.agent_prefix.clone(), active: p.state == PState::Active, members: g.st.members.get(&p.id).into_iter().flatten().map(|m| m.principal.key()).collect() })
            .collect();
        // the log only grows, and every change to a project or its people is a record: its number orders tables
        rules::ProjectTable { v: 1, seq: g.log.seq.max(1), issued_at: now(), projects }
    }

    /// M4: send the identity service the project table if it changed since it last accepted one. Returns whether the
    /// identity service now holds the current table.
    pub fn push_table(&self) -> bool {
        let (Some((r, tok)), Some(sk)) = (&self.idsvc, &self.release_sk) else { return false };
        let t = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.table(&g)
        };
        let sha = hex(&Sha256::digest(serde_json::to_vec(&t.projects).unwrap()));
        let (held_sha, held_seq) = {
            let tp = self.table_push.lock().unwrap();
            (tp.0.clone(), tp.1.seq)
        };
        // unchanged: only check the identity service still holds it (it may have been restarted without its file)
        if held_sha == sha && matches!(http(&r.url, "GET", "/v1/projects/table", tok, None), Ok((200, v)) if v["seq"].as_u64().is_some_and(|s| s >= held_seq)) {
            return true;
        }
        let sb = rules::sign_table(sk, &t);
        let st = match http(&r.url, "PUT", "/v1/projects/table", tok, Some(&serde_json::to_value(&sb).unwrap())) {
            // 409: it already holds this table or a newer one (after a restart, nothing changed in between)
            Ok((200, _)) | Ok((409, _)) => PushStatus { seq: t.seq, ok: true, error: None, at: now() },
            Ok((code, v)) => PushStatus { seq: t.seq, ok: false, error: Some(format!("{code} {}", v["detail"].as_str().or(v["error"].as_str()).unwrap_or(""))), at: now() },
            Err(e) => PushStatus { seq: t.seq, ok: false, error: Some(e), at: now() },
        };
        let ok = st.ok;
        *self.table_push.lock().unwrap() = (if ok { sha } else { String::new() }, st);
        ok
    }

    /// Push every bundle a gateway does not hold yet. Network calls run without the state lock.
    pub fn push_pending(&self) {
        self.push_table();
        let work: Vec<(String, u64, rules::SignedBundle)> = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.st.projects.keys().filter_map(|id| self.signed_bundle(&g.st, id).map(|(seq, b)| (id.clone(), seq, b))).collect()
        };
        for (gw, tok) in &self.gateways {
            for (id, seq, b) in &work {
                let key = (id.clone(), gw.name.clone());
                if self.push.lock().unwrap().get(&key).is_some_and(|s| s.ok && s.seq >= *seq) {
                    continue;
                }
                let st = match http(&gw.url, "POST", "/v1/projects/release", tok, Some(&serde_json::to_value(b).unwrap())) {
                    Ok((200, _)) => PushStatus { seq: *seq, ok: true, error: None, at: now() },
                    Ok((code, v)) => PushStatus { seq: *seq, ok: false, error: Some(format!("{code} {}", v["error"].as_str().unwrap_or(""))), at: now() },
                    Err(e) => PushStatus { seq: *seq, ok: false, error: Some(e), at: now() },
                };
                self.push.lock().unwrap().insert(key, st);
            }
        }
    }

    fn route(&self, g: &mut Inner, c: &Caller, m: &str, segs: &[&str], b: &Value) -> Result<Out, Out> {
        match (m, segs) {
            ("GET", ["v1", "baseline"]) => Ok((200, serde_json::to_value(&self.cfg.baseline).unwrap())),
            ("GET", ["v1", "projects"]) => {
                let v: Vec<Value> = g.st.projects.values().filter(|p| self.visible(&g.st, c, p)).map(|p| self.project_json(&g.st, c, p)).collect();
                Ok((200, json!({"projects": v})))
            }
            ("POST", ["v1", "projects"]) => self.request_project(g, c, b),
            ("GET", ["v1", "projects", id]) => {
                self.need(&g.st, c, id, Action::ViewProject)?;
                Ok((200, self.project_json(&g.st, c, &g.st.projects[*id])))
            }
            ("POST", ["v1", "projects", id, "approve"]) => self.decide_project(g, c, id, true, b),
            ("POST", ["v1", "projects", id, "reject"]) => self.decide_project(g, c, id, false, b),
            ("POST", ["v1", "projects", id, "archive"]) => self.archive(g, c, id),
            ("GET", ["v1", "projects", id, "members"]) => {
                self.need(&g.st, c, id, Action::ViewProject)?;
                Ok((200, json!({"members": g.st.members.get(*id).cloned().unwrap_or_default(), "max_admins": self.cfg.max_admins})))
            }
            ("POST", ["v1", "projects", id, "members"]) => self.set_member(g, c, id, b),
            ("DELETE", ["v1", "projects", id, "members", who]) => self.remove_member(g, c, id, who),
            ("POST", ["v1", "projects", id, "owner"]) => self.transfer_owner(g, c, id, b),
            ("GET", ["v1", "projects", id, "routes"]) => {
                self.need(&g.st, c, id, Action::ViewProject)?;
                let live = g.st.live(id);
                Ok((200, json!({"release": live.seq, "routes": live.routes, "members_see_bodies": live.members_see_bodies})))
            }
            ("GET", ["v1", "projects", id, "changes"]) => {
                self.need(&g.st, c, id, Action::ViewProject)?;
                let v: Vec<&Change> = g.st.changes.values().filter(|x| &x.project == id).collect();
                Ok((200, json!({"changes": v})))
            }
            ("POST", ["v1", "projects", id, "changes"]) => self.propose(g, c, id, b),
            ("POST", ["v1", "projects", id, "changes", cid, verb]) => self.decide_change(g, c, id, cid, verb, b),
            ("GET", ["v1", "projects", id, "releases"]) => {
                self.need(&g.st, c, id, Action::ViewProject)?;
                Ok((200, json!({"releases": g.st.releases.get(*id).cloned().unwrap_or_default()})))
            }
            ("POST", ["v1", "projects", id, "releases", seq, "rollback"]) => self.rollback(g, c, id, seq),
            ("GET", ["v1", "projects", id, "keys"]) => {
                self.need(&g.st, c, id, Action::CreateKey)?;
                let v: Vec<Value> = g.st.keys.values().filter(|k| &k.project == id).map(|k| json!({"id": k.id, "label": k.label, "scopes": k.scopes, "created_by": k.created_by, "created_at": k.created_at, "expires_at": k.expires_at, "revoked_by": k.revoked_by})).collect();
                Ok((200, json!({"keys": v})))
            }
            ("POST", ["v1", "projects", id, "keys"]) => self.create_key(g, c, id, b),
            ("GET", ["v1", "projects", id, "approver-keys"]) => {
                self.need(&g.st, c, id, Action::ViewProject)?;
                let v: Vec<Value> = g.st.approver_keys.get(*id).into_iter().flatten().map(|k| json!({"name": k.name, "person": k.person, "pubkey": k.pubkey, "enrolled_at": k.enrolled_at, "on_gateways": g.st.key_counts(id, k)})).collect();
                Ok((200, json!({"approver_keys": v})))
            }
            ("POST", ["v1", "projects", id, "approver-keys"]) => self.enroll(g, c, id, b),
            ("DELETE", ["v1", "projects", id, "approver-keys", name]) => {
                self.need(&g.st, c, id, Action::ViewProject)?;
                let k = g.st.approver_keys.get(*id).and_then(|v| v.iter().find(|k| k.name == *name)).cloned().ok_or_else(|| err(404, "not_found", "no such approver key"))?;
                let own = matches!(c, Caller::Person { id: me, .. } if *me == k.person);
                if !own {
                    self.need(&g.st, c, id, Action::ManagePeople)?;
                }
                Self::commit(g, &c.name(), Ev::ApproverKeyRemoved { project: id.to_string(), name: name.to_string() })?;
                Ok((200, json!({"removed": name})))
            }
            ("GET", ["v1", "projects", id, "gateways"]) => {
                self.need(&g.st, c, id, Action::ViewProject)?;
                let p = &g.st.projects[*id];
                let mut v = self.push_json(id);
                v["bundle_seq"] = json!(p.bundle_seq);
                if self.idsvc.is_some() {
                    v["idsvc"] = serde_json::to_value(&self.table_push.lock().unwrap().1).unwrap();
                }
                Ok((200, v))
            }
            ("DELETE", ["v1", "projects", id, "keys", kid]) => {
                self.need(&g.st, c, id, Action::CreateKey)?;
                match g.st.keys.get(*kid) {
                    Some(k) if &k.project == id => {}
                    _ => return Err(err(404, "not_found", "no such key in this project")),
                }
                Self::commit(g, &c.name(), Ev::KeyRevoked { id: kid.to_string() })?;
                Ok((200, json!({"revoked": kid})))
            }
            _ => Err(err(404, "not_found", "no such endpoint")),
        }
    }

    fn project_json(&self, st: &State, c: &Caller, p: &Project) -> Value {
        let mut v = serde_json::to_value(p).unwrap();
        v["my_roles"] = json!(self.roles(st, c, &p.id));
        v["changes_waiting"] = json!(st.changes.values().filter(|x| x.project == p.id && matches!(x.state, CState::Proposed | CState::Watching)).count());
        v
    }

    fn person<'a>(c: &'a Caller) -> Result<&'a str, Out> {
        match c {
            Caller::Person { id, .. } => Ok(id),
            Caller::Key { .. } => Err(err(403, "forbidden", "a project key can only read and propose changes")),
        }
    }

    fn request_project(&self, g: &mut Inner, c: &Caller, b: &Value) -> Result<Out, Out> {
        let me = Self::person(c)?.to_string();
        let is_ca = matches!(c, Caller::Person { company_admin: true, .. });
        let s = |k: &str| b[k].as_str().unwrap_or("").trim().to_string();
        let (id, name, purpose, prefix, owner) = (s("id"), s("name"), s("purpose"), s("agent_prefix"), s("owner").to_ascii_lowercase());
        let admins: Vec<String> = b["admins"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).map(|x| x.trim().to_ascii_lowercase()).collect()).unwrap_or_default();
        if !rules::valid_project_id(&id) {
            return Err(err(400, "bad_id", "id: 3 to 40 characters, lowercase letters, digits and '-', starting with a letter"));
        }
        if name.is_empty() || name.chars().count() > 80 || purpose.chars().count() > 500 {
            return Err(err(400, "bad_name", "name: 1 to 80 characters; purpose: at most 500"));
        }
        rules::valid_agent_prefix(&prefix).map_err(|e| err(400, "bad_agent_prefix", e))?;
        if let Some(root) = &self.cfg.agent_prefix_root {
            if !prefix.starts_with(root.as_str()) || prefix == *root {
                return Err(err(400, "bad_agent_prefix", &format!("agent prefixes in this company start with {root}")));
            }
        }
        if !valid_email(&owner) || admins.iter().any(|a| !valid_email(a)) {
            return Err(err(400, "bad_people", "owner and admins are e-mail addresses"));
        }
        if admins.is_empty() || admins.len() > self.cfg.max_admins as usize || admins.iter().enumerate().any(|(i, a)| admins[..i].contains(a)) {
            return Err(err(400, "bad_admins", &format!("one to {} different project admins", self.cfg.max_admins)));
        }
        if !is_ca && me != owner && !admins.contains(&me) {
            return Err(err(403, "forbidden", "request a project as its owner or one of its admins"));
        }
        if g.st.projects.contains_key(&id) {
            return Err(err(409, "id_taken", "that project id is taken (ids are never reused)"));
        }
        if let Some(o) = g.st.projects.values().find(|o| o.state != PState::Rejected && rules::prefixes_overlap(&o.agent_prefix, &prefix)) {
            return Err(err(409, "prefix_overlaps", &format!("the agent prefix overlaps project {}'s", o.id)));
        }
        let p = Project { id: id.clone(), name, purpose, agent_prefix: prefix, state: PState::Requested, owner, admins, requested_by: me.clone(), requested_at: now(), decided_by: None, reason: None, archive_requested_by: None, members_see_bodies: false, release: 0, bundle_seq: 0, bundle_sha: String::new(), bundle_at: 0 };
        Self::commit(g, &me, Ev::Requested(p))?;
        Ok((201, self.project_json(&g.st, c, &g.st.projects[&id])))
    }

    fn decide_project(&self, g: &mut Inner, c: &Caller, id: &str, approve: bool, b: &Value) -> Result<Out, Out> {
        self.need(&g.st, c, id, Action::ReviewProject)?;
        let p = g.st.projects[id].clone();
        if p.state != PState::Requested {
            return Err(err(409, "not_requested", "the project is not waiting for a decision"));
        }
        let me = c.name();
        if approve {
            if let Some(o) = g.st.projects.values().find(|o| o.id != p.id && matches!(o.state, PState::Active | PState::Archived) && rules::prefixes_overlap(&o.agent_prefix, &p.agent_prefix)) {
                return Err(err(409, "prefix_overlaps", &format!("the agent prefix overlaps project {}'s", o.id)));
            }
            Self::commit(g, &me, Ev::Approved { id: id.into() })?;
        } else {
            let reason = b["reason"].as_str().unwrap_or("").trim().to_string();
            if reason.is_empty() {
                return Err(err(400, "reason_required", "say why, so the requester can fix it"));
            }
            Self::commit(g, &me, Ev::Rejected { id: id.into(), reason })?;
        }
        Ok((200, self.project_json(&g.st, c, &g.st.projects[id])))
    }

    fn archive(&self, g: &mut Inner, c: &Caller, id: &str) -> Result<Out, Out> {
        let roles = self.need(&g.st, c, id, Action::RequestArchive)?;
        Self::active(&g.st, id)?;
        let me = c.name();
        if rules::allowed(&roles, Action::ArchiveProject, false) {
            Self::commit(g, &me, Ev::Archived { id: id.into() })?;
        } else {
            Self::commit(g, &me, Ev::ArchiveRequested { id: id.into() })?;
        }
        Ok((200, self.project_json(&g.st, c, &g.st.projects[id])))
    }

    fn principal(b: &Value) -> Result<Principal, Out> {
        match (b["person"].as_str(), b["group"].as_str()) {
            (Some(p), None) if valid_email(p) => Ok(Principal::Person(p.trim().to_ascii_lowercase())),
            (None, Some(gr)) if gr.contains(':') && gr.len() <= 300 && !gr.contains(',') => Ok(Principal::Group(gr.trim().to_string())),
            _ => Err(err(400, "bad_principal", "give \"person\": an e-mail address, or \"group\": \"issuer:group id\"")),
        }
    }

    fn admins_after(st: &State, id: &str, who: &Principal, roles: &[Role]) -> usize {
        st.members.get(id).into_iter().flatten().filter(|m| &m.principal != who && m.roles.contains(&Role::ProjectAdmin)).count() + roles.contains(&Role::ProjectAdmin) as usize
    }

    fn set_member(&self, g: &mut Inner, c: &Caller, id: &str, b: &Value) -> Result<Out, Out> {
        self.need(&g.st, c, id, Action::ManagePeople)?;
        Self::active(&g.st, id)?;
        let who = Self::principal(b)?;
        let mut roles: Vec<Role> = serde_json::from_value(b["roles"].clone()).map_err(|_| err(400, "bad_roles", "roles: member, approver and/or project_admin"))?;
        if roles.is_empty() || roles.iter().any(|r| matches!(r, Role::CompanyAdmin | Role::Owner)) {
            return Err(err(400, "bad_roles", "roles: member, approver and/or project_admin (owners change with /owner; company admins are set on the service)"));
        }
        if roles.contains(&Role::ProjectAdmin) {
            self.need(&g.st, c, id, Action::ManageAdmins)?;
            if Self::admins_after(&g.st, id, &who, &roles) > self.cfg.max_admins as usize {
                return Err(err(409, "too_many_admins", &format!("a project has at most {} project admins", self.cfg.max_admins)));
            }
        }
        let existing = g.st.members.get(id).and_then(|ms| ms.iter().find(|m| m.principal == who)).cloned();
        if existing.as_ref().is_some_and(|m| m.roles.contains(&Role::Owner)) {
            roles.insert(0, Role::Owner);
        }
        roles.sort();
        roles.dedup();
        let m = Member { principal: who, roles, added_by: c.name(), added_at: existing.map(|e| e.added_at).unwrap_or_else(now) };
        Self::commit(g, &c.name(), Ev::MemberSet { project: id.into(), member: m.clone() })?;
        Ok((200, json!({"member": m})))
    }

    fn remove_member(&self, g: &mut Inner, c: &Caller, id: &str, who: &str) -> Result<Out, Out> {
        self.need(&g.st, c, id, Action::ManagePeople)?;
        Self::active(&g.st, id)?;
        let m = g.st.members.get(id).and_then(|ms| ms.iter().find(|m| m.principal.key() == who)).cloned().ok_or_else(|| err(404, "not_found", "no such member"))?;
        if m.roles.contains(&Role::Owner) {
            return Err(err(409, "transfer_owner_first", "give the project a new owner before removing this person"));
        }
        if m.roles.contains(&Role::ProjectAdmin) {
            self.need(&g.st, c, id, Action::ManageAdmins)?;
        }
        Self::commit(g, &c.name(), Ev::MemberRemoved { project: id.into(), principal: m.principal })?;
        Ok((200, json!({"removed": who})))
    }

    fn transfer_owner(&self, g: &mut Inner, c: &Caller, id: &str, b: &Value) -> Result<Out, Out> {
        self.need(&g.st, c, id, Action::TransferOwner)?;
        Self::active(&g.st, id)?;
        let Principal::Person(p) = Self::principal(b)? else { return Err(err(400, "bad_principal", "the owner is a person")) };
        Self::commit(g, &c.name(), Ev::OwnerSet { project: id.into(), person: p })?;
        Ok((200, self.project_json(&g.st, c, &g.st.projects[id])))
    }

    /// Applies a diff to a release: the new routes and setting, and the risk of each part. Validates everything.
    fn diff_result(&self, live: &Release, diff: &[RouteChange]) -> Result<(Vec<ProjectRoute>, bool, Risk), Out> {
        if diff.is_empty() || diff.len() > 100 {
            return Err(err(400, "bad_diff", "a change has 1 to 100 parts"));
        }
        let mut routes = live.routes.clone();
        let mut bodies = live.members_see_bodies;
        let mut risks = vec![];
        let mut touched: Vec<String> = vec![];
        let mut once = |p: &str| -> Result<(), Out> {
            if touched.iter().any(|t| t == p) {
                return Err(err(400, "bad_diff", &format!("{p} appears twice in one change")));
            }
            touched.push(p.into());
            Ok(())
        };
        for d in diff {
            match d {
                RouteChange::Add(r) | RouteChange::Replace { route: r, .. } => {
                    rules::valid_route(r).map_err(|e| err(400, "bad_route", &e))?;
                    let internal = rules::check_upstream(&r.upstream, &self.cfg.baseline).map_err(|e| err(400, "upstream_refused", &e))?;
                    let old = match d {
                        RouteChange::Replace { prefix, .. } => {
                            once(prefix)?;
                            if prefix != &r.prefix {
                                once(&r.prefix)?;
                            }
                            let i = routes.iter().position(|x| &x.prefix == prefix).ok_or_else(|| err(404, "no_such_route", &format!("{prefix} is not a route")))?;
                            Some(routes.remove(i))
                        }
                        _ => {
                            once(&r.prefix)?;
                            None
                        }
                    };
                    if routes.iter().any(|x| x.prefix == r.prefix) {
                        return Err(err(409, "route_exists", &format!("{} is already a route", r.prefix)));
                    }
                    risks.push(rules::route_risk(old.as_ref(), Some(r), internal));
                    routes.push(r.clone());
                }
                RouteChange::Remove { prefix } => {
                    once(prefix)?;
                    let i = routes.iter().position(|x| &x.prefix == prefix).ok_or_else(|| err(404, "no_such_route", &format!("{prefix} is not a route")))?;
                    let old = routes.remove(i);
                    risks.push(rules::route_risk(Some(&old), None, false));
                }
                RouteChange::MembersSeeBodies(on) => {
                    once("#members_see_bodies")?;
                    if *on == bodies {
                        return Err(err(400, "bad_diff", "members_see_bodies already has that value"));
                    }
                    bodies = *on;
                    risks.push(rules::bodies_risk(*on));
                }
            }
        }
        routes.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        Ok((routes, bodies, rules::change_risk(risks)))
    }

    fn new_change(&self, g: &mut Inner, c: &Caller, id: &str, diff: Vec<RouteChange>, note: String) -> Result<Out, Out> {
        let live = g.st.live(id);
        let (_, _, risk) = self.diff_result(&live, &diff)?;
        let ch = Change { id: g.st.changes.keys().max().copied().unwrap_or(0) + 1, project: id.into(), author: c.name(), note, diff, risk, state: CState::Proposed, base_release: live.seq, created_at: now(), approvals: vec![], decided_by: None, reason: None, release: None };
        let needs = match risk {
            Risk::Tightens => "any project admin can apply it",
            Risk::Loosens => "another project admin or a company admin must approve it, then it runs watch-only before enforcing",
            Risk::High => "a company admin (not the author) must approve it, then it runs watch-only before enforcing",
        };
        Self::commit(g, &c.name(), Ev::Proposed(ch.clone()))?;
        Ok((201, json!({"change": ch, "needs": needs})))
    }

    fn propose(&self, g: &mut Inner, c: &Caller, id: &str, b: &Value) -> Result<Out, Out> {
        self.need(&g.st, c, id, Action::ProposeChange)?;
        Self::active(&g.st, id)?;
        let diff: Vec<RouteChange> = serde_json::from_value(b["diff"].clone()).map_err(|e| err(400, "bad_diff", &format!("diff: {e}")))?;
        let note = b["note"].as_str().unwrap_or("").chars().take(500).collect();
        self.new_change(g, c, id, diff, note)
    }

    fn release(&self, g: &mut Inner, c: &Caller, id: &str, ch: &Change) -> Result<Out, Out> {
        let live = g.st.live(id);
        let (routes, bodies, _) = self.diff_result(&live, &ch.diff)?;
        let rel = Release { seq: live.seq + 1, change: ch.id, by: c.name(), at: now(), routes, members_see_bodies: bodies };
        Self::commit(g, &c.name(), Ev::Released { project: id.into(), release: rel })?;
        Ok((200, json!({"change": g.st.changes[&ch.id], "release": live.seq + 1})))
    }

    fn decide_change(&self, g: &mut Inner, c: &Caller, id: &str, cid: &str, verb: &str, b: &Value) -> Result<Out, Out> {
        self.need(&g.st, c, id, Action::ViewProject)?;
        let ch = cid.parse::<u64>().ok().and_then(|n| g.st.changes.get(&n)).filter(|x| x.project == id).cloned().ok_or_else(|| err(404, "not_found", "no such change in this project"))?;
        let me = Self::person(c)?.to_string();
        let roles = self.roles(&g.st, c, id);
        Self::active(&g.st, id)?;
        let stale = |g: &mut Inner| -> Result<(), Out> {
            if g.st.live(id).seq != ch.base_release {
                Self::commit(g, &me, Ev::ChangeStale { id: ch.id })?;
                return Err(err(409, "stale", "another release went live after this change was proposed; propose it again"));
            }
            Ok(())
        };
        match verb {
            "approve" => {
                if ch.state != CState::Proposed {
                    return Err(err(409, "not_proposed", "this change is not waiting for approval"));
                }
                rules::can_apply(ch.risk, &ch.author, &me, &roles).map_err(|e| err(403, "forbidden", e))?;
                stale(g)?;
                if ch.risk == Risk::Tightens {
                    return self.release(g, c, id, &ch);
                }
                Self::commit(g, &me, Ev::ChangeApproved { id: ch.id })?;
                Ok((200, json!({"change": g.st.changes[&ch.id], "next": "watch-only: check what it would have done, then enforce"})))
            }
            "enforce" => {
                if !rules::allowed(&roles, Action::Enforce, false) {
                    return Err(err(403, "forbidden", "project admins and company admins enforce changes"));
                }
                if ch.state != CState::Watching {
                    return Err(err(409, "not_watching", "only an approved change in watch-only can be enforced"));
                }
                stale(g)?;
                self.release(g, c, id, &ch)
            }
            "reject" => {
                if !rules::allowed(&roles, Action::Enforce, false) {
                    return Err(err(403, "forbidden", "project admins and company admins reject changes"));
                }
                if !matches!(ch.state, CState::Proposed | CState::Watching) {
                    return Err(err(409, "decided", "this change was already decided"));
                }
                let reason = b["reason"].as_str().unwrap_or("").trim().to_string();
                if reason.is_empty() {
                    return Err(err(400, "reason_required", "say why"));
                }
                Self::commit(g, &me, Ev::ChangeRejected { id: ch.id, reason })?;
                Ok((200, json!({"change": g.st.changes[&ch.id]})))
            }
            _ => Err(err(404, "not_found", "no such endpoint")),
        }
    }

    fn rollback(&self, g: &mut Inner, c: &Caller, id: &str, seq: &str) -> Result<Out, Out> {
        self.need(&g.st, c, id, Action::Rollback)?;
        Self::active(&g.st, id)?;
        let target = seq.parse::<u64>().ok().and_then(|n| g.st.releases.get(id)?.iter().find(|r| r.seq == n).cloned()).ok_or_else(|| err(404, "not_found", "no such release"))?;
        let live = g.st.live(id);
        let mut diff = vec![];
        for r in &live.routes {
            match target.routes.iter().find(|t| t.prefix == r.prefix) {
                None => diff.push(RouteChange::Remove { prefix: r.prefix.clone() }),
                Some(t) if t != r => diff.push(RouteChange::Replace { prefix: r.prefix.clone(), route: t.clone() }),
                _ => {}
            }
        }
        for t in &target.routes {
            if !live.routes.iter().any(|r| r.prefix == t.prefix) {
                diff.push(RouteChange::Add(t.clone()));
            }
        }
        if target.members_see_bodies != live.members_see_bodies {
            diff.push(RouteChange::MembersSeeBodies(target.members_see_bodies));
        }
        if diff.is_empty() {
            return Err(err(409, "nothing_to_change", "the live release already matches that one"));
        }
        self.new_change(g, c, id, diff, format!("roll back to release {}", target.seq))
    }

    fn create_key(&self, g: &mut Inner, c: &Caller, id: &str, b: &Value) -> Result<Out, Out> {
        self.need(&g.st, c, id, Action::CreateKey)?;
        Self::active(&g.st, id)?;
        let me = Self::person(c)?.to_string();
        let scopes: Vec<KeyScope> = serde_json::from_value(b["scopes"].clone()).map_err(|_| err(400, "bad_scopes", "scopes: read and/or propose"))?;
        let days = b["days"].as_u64().unwrap_or(30);
        if scopes.is_empty() || !(1..=90).contains(&days) {
            return Err(err(400, "bad_key", "scopes: read and/or propose; days: 1 to 90"));
        }
        let label: String = b["label"].as_str().unwrap_or("").chars().take(80).collect();
        let (kid, secret) = (random_hex(8), random_hex(32));
        let k = Key { id: kid.clone(), project: id.into(), label, scopes, created_by: me.clone(), created_at: now(), expires_at: now() + days * 86_400, secret_sha256: hex(&Sha256::digest(secret.as_bytes())), revoked_by: None };
        Self::commit(g, &me, Ev::KeyCreated(k.clone()))?;
        Ok((201, json!({"key": format!("aineb_pk_{kid}_{secret}"), "id": kid, "expires_at": k.expires_at, "scopes": k.scopes, "note": "shown once; store it as a secret"})))
    }
}

/// A small HTTP/1.1 client for the gateways' admin APIs (plain HTTP on a private network).
fn http(base: &str, method: &str, path: &str, token: &str, body: Option<&Value>) -> Result<(u16, Value), String> {
    let hp = base.strip_prefix("http://").ok_or("url: http://host:port")?;
    let addr = std::net::ToSocketAddrs::to_socket_addrs(hp).map_err(|e| e.to_string())?.next().ok_or("no address")?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| format!("connect: {e}"))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
    let b = body.map(|v| v.to_string()).unwrap_or_default();
    let req = format!("{method} {path} HTTP/1.1\r\nHost: {hp}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len());
    s.write_all(req.as_bytes()).map_err(|e| format!("write: {e}"))?;
    let mut out = Vec::new();
    (&mut s).take(32 << 20).read_to_end(&mut out).map_err(|e| format!("read: {e}"))?;
    let text = String::from_utf8_lossy(&out);
    let (head, body) = text.split_once("\r\n\r\n").ok_or("bad response")?;
    let code: u16 = head.split(' ').nth(1).and_then(|c| c.parse().ok()).ok_or("bad status")?;
    Ok((code, serde_json::from_str(body).unwrap_or(Value::Null)))
}

/// Strip what a person without SeeBodies must not see from a held request.
fn hide_body(p: &mut Value) {
    if let Some(o) = p.as_object_mut() {
        for k in ["body_preview", "arguments"] {
            if o.contains_key(k) {
                o.insert(k.into(), json!("hidden"));
            }
        }
        o.insert("body_hidden".into(), json!(true));
    }
}

impl Svc {
    /// Authorize a gateway-backed call under the state lock: the caller, their roles and the project.
    fn authz(&self, req: &Request, id: &str, action: Action) -> Result<(Caller, Vec<Role>, Project), Out> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let c = self.caller(req, &g.st).ok_or_else(|| err(401, "unauthorized", "sign in through the console, or use a valid project key"))?;
        let roles = self.need(&g.st, &c, id, action)?;
        Ok((c, roles, g.st.projects[id].clone()))
    }

    fn gw(&self, name: &str) -> Option<&(GatewayRef, String)> {
        self.gateways.iter().find(|(g, _)| g.name == name)
    }

    /// The views and actions that go to the gateways. None: not one of them.
    fn gateway_view(&self, req: &Request, segs: &[&str]) -> Option<Out> {
        let m = req.method.as_str();
        let body = || serde_json::from_slice::<Value>(&req.body).unwrap_or(json!({}));
        let q: BTreeMap<String, String> = req.target.split_once('?').map(|(_, q)| q.split('&').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()).unwrap_or_default();
        let out = match (m, segs) {
            // ---- M4: who may get passes for this project's agents (grants in the identity service)
            ("GET", ["v1", "projects", id, "grants"]) => (|| {
                self.authz(req, id, Action::ViewProject)?;
                let (r, tok) = self.idsvc.as_ref().ok_or_else(|| err(501, "idsvc_not_configured", "this service is not connected to the identity service"))?;
                match http(&r.url, "GET", "/v1/grants", tok, None) {
                    Ok((200, v)) => {
                        let gs: Vec<Value> = v["grants"].as_array().into_iter().flatten().filter(|g| g["project"].as_str() == Some(id)).cloned().collect();
                        Ok((200, json!({"grants": gs, "table": self.table_push.lock().unwrap().1})))
                    }
                    Ok((c, v)) => Err(err(502, "idsvc_error", &format!("the identity service answered {c} {}", v["error"].as_str().unwrap_or("")))),
                    Err(e) => Err(err(502, "idsvc_unreachable", &e)),
                }
            })(),
            ("POST", ["v1", "projects", id, "grants"]) => (|| {
                let (c, _, p) = self.authz(req, id, Action::ManageGrants)?;
                if p.state != PState::Active {
                    return Err(err(409, "project_not_active", "the project is not active"));
                }
                let (r, tok) = self.idsvc.as_ref().ok_or_else(|| err(501, "idsvc_not_configured", "this service is not connected to the identity service"))?;
                let b = body();
                let agent = b["agent"].as_str().unwrap_or("").trim().to_string();
                if !rules::grant_in_prefix(&agent, &p.agent_prefix) {
                    return Err(err(400, "bad_agent", &format!("agent: one agent, or <path>/* for several, inside {}", p.agent_prefix)));
                }
                let who = Self::principal(&b)?;
                {
                    let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if !g.st.members.get(*id).into_iter().flatten().any(|m| m.principal == who) {
                        return Err(err(400, "not_a_member", "add them to the project first: passes are only for its members"));
                    }
                }
                // the identity service checks membership against the signed table: make sure it holds the latest
                if !self.push_table() {
                    return Err(err(502, "idsvc_unreachable", "the identity service did not take the current project table"));
                }
                let num = |k: &str, max: u64| b[k].as_u64().unwrap_or(0).min(max);
                let mut grant = json!({"issuer": "*", "agent": agent, "project": id, "tenant": "", "policy_class": num("policy_class", u32::MAX as u64), "net_class": num("net_class", u32::MAX as u64), "risk": num("risk", 255), "note": b["note"].as_str().unwrap_or("").chars().take(200).collect::<String>()});
                match &who {
                    Principal::Person(e) => grant["email"] = json!(e),
                    Principal::Group(gr) => grant["group"] = json!(gr),
                }
                match http(&r.url, "POST", "/v1/grants", tok, Some(&json!({"grant": grant}))) {
                    Ok((201, v)) => {
                        let gid = v["grant"]["id"].as_str().unwrap_or("").to_string();
                        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        Self::commit(&mut g, &c.name(), Ev::GrantAdded { project: id.to_string(), grant: gid, who: who.key(), agent })?;
                        Ok((201, json!({"grant": v["grant"]})))
                    }
                    Ok((code, v)) => Err((if code == 409 { 409 } else { 400 }, json!({"error": v["error"], "message": v["detail"]}))),
                    Err(e) => Err(err(502, "idsvc_unreachable", &e)),
                }
            })(),
            ("DELETE", ["v1", "projects", id, "grants", gid]) => (|| {
                let (c, _, _) = self.authz(req, id, Action::ManageGrants)?;
                let (r, tok) = self.idsvc.as_ref().ok_or_else(|| err(501, "idsvc_not_configured", "this service is not connected to the identity service"))?;
                let mine = match http(&r.url, "GET", "/v1/grants", tok, None) {
                    Ok((200, v)) => v["grants"].as_array().into_iter().flatten().any(|g| g["id"].as_str() == Some(gid) && g["project"].as_str() == Some(id)),
                    Ok((code, _)) => return Err(err(502, "idsvc_error", &format!("the identity service answered {code}"))),
                    Err(e) => return Err(err(502, "idsvc_unreachable", &e)),
                };
                if !mine {
                    return Err(err(404, "not_found", "no such grant in this project"));
                }
                match http(&r.url, "DELETE", &format!("/v1/grants/{gid}"), tok, None) {
                    Ok((200, _)) => {
                        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        Self::commit(&mut g, &c.name(), Ev::GrantRemoved { project: id.to_string(), grant: gid.to_string() })?;
                        Ok((200, json!({"removed": gid})))
                    }
                    Ok((code, _)) => Err(err(502, "idsvc_error", &format!("the identity service answered {code}"))),
                    Err(e) => Err(err(502, "idsvc_unreachable", &e)),
                }
            })(),
            ("POST", ["v1", "projects", id, "push"]) => (|| {
                self.authz(req, id, Action::Enforce)?;
                self.push_pending();
                Ok::<Out, Out>((200, self.push_json(id)))
            })(),
            ("GET", ["v1", "projects", id, "events"]) => (|| {
                self.authz(req, id, Action::ViewProject)?;
                let limit: usize = q.get("limit").and_then(|l| l.parse().ok()).unwrap_or(200).clamp(1, 1000);
                let mut all = vec![];
                let mut errors = serde_json::Map::new();
                for (gw, tok) in &self.gateways {
                    match http(&gw.url, "GET", &format!("/v1/events?project={id}&limit=5000"), tok, None) {
                        Ok((200, v)) => {
                            let evs = v["events"].as_array().cloned().unwrap_or_default();
                            for mut e in evs.into_iter().rev().take(limit) {
                                e["gateway"] = json!(gw.name);
                                all.push(e);
                            }
                        }
                        Ok((c, _)) => {
                            errors.insert(gw.name.clone(), json!(format!("{c}")));
                        }
                        Err(e) => {
                            errors.insert(gw.name.clone(), json!(e));
                        }
                    }
                }
                // a gateway's answer is trusted only for this project
                all.retain(|e| e["project"].as_str() == Some(id));
                all.sort_by(|a, b| b["ts"].as_u64().cmp(&a["ts"].as_u64()));
                all.truncate(limit);
                Ok((200, json!({"events": all, "unreachable": errors})))
            })(),
            ("GET", ["v1", "projects", id, "approvals"]) => (|| {
                let (_, roles, p) = self.authz(req, id, Action::ViewProject)?;
                let see = rules::allowed(&roles, Action::SeeBodies, p.members_see_bodies);
                let status = q.get("status").map(|s| format!("&status={s}")).unwrap_or_default();
                let mut all = vec![];
                let mut errors = serde_json::Map::new();
                for (gw, tok) in &self.gateways {
                    match http(&gw.url, "GET", &format!("/v1/approvals?project={id}{status}"), tok, None) {
                        Ok((200, v)) => {
                            for mut a in v["approvals"].as_array().cloned().unwrap_or_default() {
                                if a["project"].as_str() != Some(id) {
                                    continue;
                                }
                                a["gateway"] = json!(gw.name);
                                if !see {
                                    hide_body(&mut a);
                                }
                                all.push(a);
                            }
                        }
                        Ok((c, _)) => {
                            errors.insert(gw.name.clone(), json!(format!("{c}")));
                        }
                        Err(e) => {
                            errors.insert(gw.name.clone(), json!(e));
                        }
                    }
                }
                Ok((200, json!({"approvals": all, "bodies_hidden": !see, "unreachable": errors})))
            })(),
            ("POST", ["v1", "projects", id, "approvals", gwn, aid, verb]) if *verb == "approve" || *verb == "deny" => (|| {
                let action = if *verb == "approve" { Action::ApproveHeldAction } else { Action::DenyHeldAction };
                let (c, _, _) = self.authz(req, id, action)?;
                let (gw, tok) = self.gw(gwn).ok_or_else(|| err(404, "not_found", "no such gateway"))?;
                // the held request must belong to this project, whatever the caller says
                match http(&gw.url, "GET", &format!("/v1/approvals/{aid}"), tok, None) {
                    Ok((200, v)) if v["project"].as_str() == Some(id) => {}
                    Ok(_) => return Err(err(404, "not_found", "no such held request in this project")),
                    Err(e) => return Err(err(502, "gateway_unreachable", &e)),
                }
                let b = body();
                let fwd = if *verb == "approve" {
                    json!({"approval": b["approval"]})
                } else {
                    json!({"reason": format!("{} (by {})", b["reason"].as_str().unwrap_or(""), c.name())})
                };
                match http(&gw.url, "POST", &format!("/v1/approvals/{aid}/{verb}"), tok, Some(&fwd)) {
                    Ok((code, v)) => Ok((code, v)),
                    Err(e) => Err(err(502, "gateway_unreachable", &e)),
                }
            })(),
            ("GET", ["v1", "projects", id, "audit"]) => (|| {
                self.authz(req, id, Action::ExportAudit)?;
                let with_records = q.get("records").is_some_and(|v| v == "1");
                let mut per = serde_json::Map::new();
                for (gw, tok) in &self.gateways {
                    let v = match http(&gw.url, "GET", &format!("/v1/projects/{id}/audit"), tok, None) {
                        Ok((200, v)) if v["project"].as_str() == Some(id) => {
                            let recs: Vec<crate::audit::Record> = serde_json::from_value(v["records"].clone()).unwrap_or_default();
                            let cps: Vec<crate::audit::SignedCheckpoint> = serde_json::from_value(v["checkpoints"].clone()).unwrap_or_default();
                            let vk = v["pubkey"].as_str().and_then(rules::unhex32).and_then(|k| ed25519_dalek::VerifyingKey::from_bytes(&k).ok());
                            let verified = match vk {
                                Some(k) => crate::audit::verify_log(&k, &recs, &cps).map_err(|e| format!("{e:?}")),
                                None => Err("no audit public key".into()),
                            };
                            let mut o = json!({"records": recs.len(), "checkpoints": cps.len(), "pubkey": v["pubkey"], "verified": verified.is_ok(), "error": verified.err()});
                            if with_records {
                                o["log"] = json!({"records": v["records"], "checkpoints": v["checkpoints"]});
                            }
                            o
                        }
                        Ok((404, _)) => json!({"records": 0, "note": "no log for this project on this gateway yet"}),
                        Ok((c, _)) => json!({"error": format!("{c}")}),
                        Err(e) => json!({"error": e}),
                    };
                    per.insert(gw.name.clone(), v);
                }
                Ok((200, json!({"project": id, "gateways": per})))
            })(),
            ("GET", ["v1", "projects", id, "agents"]) => (|| {
                let (_, _, p) = self.authz(req, id, Action::ViewProject)?;
                let mut all = vec![];
                for (gw, tok) in &self.gateways {
                    if let Ok((200, v)) = http(&gw.url, "GET", "/v1/agents", tok, None) {
                        for mut a in v["agents"].as_array().cloned().unwrap_or_default() {
                            if a["agent"].as_str().is_some_and(|x| x.starts_with(&p.agent_prefix)) {
                                a["gateway"] = json!(gw.name);
                                all.push(a);
                            }
                        }
                    }
                }
                Ok((200, json!({"agents": all})))
            })(),
            ("POST", ["v1", "projects", id, "blocks"]) | ("DELETE", ["v1", "projects", id, "blocks"]) => (|| {
                let (c, _, p) = self.authz(req, id, Action::BlockInProject)?;
                let b = if m == "POST" { body() } else { json!({"kind": q.get("kind"), "subject": q.get("subject").map(|s| s.replace("%20", " ").replace("%3A", ":"))}) };
                let subject = b["subject"].as_str().unwrap_or("").to_string();
                let (kind, sub) = match b["kind"].as_str().unwrap_or("") {
                    "project" => ("project", id.to_string()),
                    "agent" if subject.starts_with(&p.agent_prefix) => ("project_agent", format!("{id} {subject}")),
                    "agent" => return Err(err(400, "not_in_project", "that agent is not under this project's agent prefix")),
                    "human" if !subject.is_empty() && !subject.contains(' ') => ("project_human", format!("{id} {subject}")),
                    _ => return Err(err(400, "bad_block", "kind: agent (an agent of this project), human or project")),
                };
                let mut res = serde_json::Map::new();
                for (gw, tok) in &self.gateways {
                    let r = if m == "POST" {
                        let mut fwd = json!({"kind": kind, "subject": sub, "reason": format!("{} (by {})", b["reason"].as_str().unwrap_or(""), c.name())});
                        if let Some(t) = b["ttl_secs"].as_u64() {
                            fwd["ttl_secs"] = json!(t);
                        }
                        http(&gw.url, "POST", "/v1/blocks", tok, Some(&fwd))
                    } else {
                        http(&gw.url, "DELETE", &format!("/v1/blocks?kind={kind}&subject={}", sub.replace(' ', "%20")), tok, None)
                    };
                    res.insert(gw.name.clone(), match r {
                        Ok((code, _)) => json!(code),
                        Err(e) => json!(e),
                    });
                }
                Ok((200, json!({"kind": kind, "subject": sub, "gateways": res})))
            })(),
            _ => return None,
        };
        Some(match out {
            Ok(o) | Err(o) => o,
        })
    }

    fn push_json(&self, id: &str) -> Value {
        let p = self.push.lock().unwrap();
        let v: serde_json::Map<String, Value> = self.gateways.iter().map(|(gw, _)| (gw.name.clone(), serde_json::to_value(p.get(&(id.to_string(), gw.name.clone())).cloned().unwrap_or_default()).unwrap())).collect();
        json!({"gateways": v})
    }

    fn enroll(&self, g: &mut Inner, c: &Caller, id: &str, b: &Value) -> Result<Out, Out> {
        self.need(&g.st, c, id, Action::ApproveHeldAction)?;
        Self::active(&g.st, id)?;
        let Caller::Person { id: me, groups, .. } = c else { return Err(err(403, "forbidden", "approvers enroll their own key")) };
        let name = b["name"].as_str().unwrap_or("").trim().to_string();
        if name.is_empty() || name.len() > 64 || !name.bytes().all(|x| x.is_ascii_alphanumeric() || b"._-".contains(&x)) {
            return Err(err(400, "bad_name", "name: 1 to 64 letters, digits, '.', '_' or '-'"));
        }
        let pk = b["pubkey"].as_str().and_then(rules::unhex32).and_then(|k| ed25519_dalek::VerifyingKey::from_bytes(&k).ok()).ok_or_else(|| err(400, "bad_key", "pubkey: 64 hex characters, an Ed25519 public key"))?;
        let sig = b["proof"].as_str().filter(|x| x.len() == 128).and_then(|x| (0..64).map(|i| u8::from_str_radix(&x[2 * i..2 * i + 2], 16).ok()).collect::<Option<Vec<u8>>>()).ok_or_else(|| err(400, "bad_proof", "proof: 128 hex characters, the key's signature over the enrollment message"))?;
        let sig = ed25519_dalek::Signature::from_bytes(&sig.try_into().unwrap());
        pk.verify_strict(&rules::enroll_message(id, &name, me), &sig).map_err(|_| err(403, "bad_proof", "the proof does not verify: sign projects::enroll_message(project, name, your e-mail) with this key"))?;
        if let Some(k) = g.st.approver_keys.get(id).and_then(|v| v.iter().find(|k| k.name == name)) {
            if &k.person != me {
                return Err(err(409, "name_taken", "another approver uses that name"));
            }
        }
        // which membership made them an approver: their own entry, else a group they are in
        let direct = g.st.members.get(id).into_iter().flatten().any(|m| m.principal == Principal::Person(me.clone()) && m.roles.contains(&Role::Approver));
        let via_group = if direct {
            None
        } else {
            g.st.members.get(id).into_iter().flatten().find_map(|m| match &m.principal {
                Principal::Group(gr) if groups.contains(gr) && m.roles.contains(&Role::Approver) => Some(gr.clone()),
                _ => None,
            })
        };
        let key = ApproverKey { name: name.clone(), person: me.clone(), via_group, pubkey: b["pubkey"].as_str().unwrap().to_ascii_lowercase(), enrolled_at: now() };
        Self::commit(g, me, Ev::ApproverKeyAdded { project: id.into(), key: key.clone() })?;
        Ok((201, json!({"approver": format!("{id}/{name}"), "key": key})))
    }
}
