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
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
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
}
fn d_admins() -> u8 {
    2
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
}

#[derive(Default)]
pub struct State {
    pub projects: BTreeMap<String, Project>,
    pub members: BTreeMap<String, Vec<Member>>,
    pub changes: BTreeMap<u64, Change>,
    pub releases: BTreeMap<String, Vec<Release>>,
    pub keys: BTreeMap<String, Key>,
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
        }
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
        Ok(Svc { cfg, console_token, inner: Mutex::new(Inner { log, st }) })
    }

    pub fn start(self) -> Result<Running, String> {
        let l = TcpListener::bind(&self.cfg.listen).map_err(|e| format!("listen {}: {e}", self.cfg.listen))?;
        let addr = l.local_addr().map_err(|e| e.to_string())?;
        let svc = Arc::new(self);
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
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let segs: Vec<&str> = req.path().trim_matches('/').split('/').collect();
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
        match self.route(&mut g, &c, req.method.as_str(), &segs, &body) {
            Ok(o) | Err(o) => o,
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
        let p = Project { id: id.clone(), name, purpose, agent_prefix: prefix, state: PState::Requested, owner, admins, requested_by: me.clone(), requested_at: now(), decided_by: None, reason: None, archive_requested_by: None, members_see_bodies: false, release: 0 };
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
