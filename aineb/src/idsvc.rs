//! aineb-idsvc: the identity service. It is the ONLY component that signs AINEB tokens, and it signs one only
//! after an OAuth 2.0 token exchange (RFC 8693 request shape) that proves three things at once:
//!
//!  1. a HUMAN delegated: `subject_token` is a delegated access token from a configured OIDC issuer
//!     (Entra ID, Okta, ...), verified against that issuer's JWKS, for our audience, with the required scope,
//!     from the right tenant. App-only tokens (no scope / no user subject) are refused.
//!  2. a specific AGENT WORKLOAD asked: `actor_token` is a SPIFFE JWT-SVID, verified against the SPIFFE trust
//!     bundle, for our audience, with a well-formed SPIFFE ID in our trust domain.
//!  3. the caller HOLDS THE KEY the new token will be bound to: `pop` is an Ed25519 signature by the `cnf` key over
//!     both tokens, the key, this service's name, a timestamp and a nonce.
//!
//! Then the (human, agent) pair must match an explicit grant, which fixes tenant, policy_class, net_class and risk.
//! Nothing the caller sends can choose those. The issued token never outlives either input credential.
//! Every failure is a refusal; a key source that cannot be loaded or is too stale answers 503, never an allow.

use crate::canary::hex;
use crate::httpx::{read_request, write_response, Limits, ParseErr, Request};
use crate::jose::{self, Alg, Jwk, KeySetKind, Policy};
use crate::server::{build_tls, TlsCfg};
use crate::{issue, Claims, MAX_TTL_SECS};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const EXCHANGE_POP: &[u8] = b"aineb-exchange-v1\0";
pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const SUBJECT_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
pub const ACTOR_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
pub const ISSUED_TYPE: &str = "urn:aineb:token-type:wpt";
pub const POP_SKEW_SECS: u64 = 30;
/// The issued token must still be usable for at least this long, or the exchange is refused.
pub const MIN_ISSUED_SECS: u64 = 10;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

// ------------------------------------------------------------------ configuration

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct KeySourceCfg {
    /// a file holding a JWKS / SPIFFE bundle, re-read when it changes
    #[serde(default)]
    pub file: Option<String>,
    /// an https:// JWKS URL (Entra: https://login.microsoftonline.com/<tid>/discovery/v2.0/keys)
    #[serde(default)]
    pub url: Option<String>,
    /// PEM CA file to trust for `url`; without it the public web PKI roots are used
    #[serde(default)]
    pub ca_file: Option<String>,
    #[serde(default = "d300")]
    pub refresh_secs: u64,
    /// a kid we do not know triggers at most one early refresh per this many seconds (no fetch amplification)
    #[serde(default = "d30")]
    pub unknown_kid_refetch_secs: u64,
    /// keys older than this (no successful refresh) are no longer used: 503 instead
    #[serde(default = "d86400")]
    pub max_stale_secs: u64,
}
fn d300() -> u64 {
    300
}
fn d30() -> u64 {
    30
}
fn d86400() -> u64 {
    86400
}
fn d60() -> u64 {
    60
}
fn d3600() -> u64 {
    3600
}
fn d120() -> u64 {
    120
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HumanIssuerCfg {
    /// short name used as the prefix of the human id in issued tokens: "<name>:<subject>"
    pub name: String,
    pub issuer: String,
    pub audience: String,
    pub algs: Vec<String>,
    pub keys: KeySourceCfg,
    /// claim that names the person (Entra: "oid", Okta: "uid"); app-only tokens lack it and are refused
    pub subject_claim: String,
    /// scope a delegated token must carry in `scp`
    pub required_scope: String,
    /// the issuer's tokens are OpenID Connect ID tokens (Google): they carry no delegated scope, so `required_scope`
    /// is not checked. The person's consent is the sign-in to YOUR application: `audience` must be your own OAuth
    /// client ID (never a shared one such as gcloud's). Off by default: access tokens must carry the scope.
    #[serde(default)]
    pub id_token: bool,
    /// optional exact-match claims, e.g. {"tid": "<tenant id>", "ver": "2.0"}
    #[serde(default)]
    pub required_claims: HashMap<String, String>,
    #[serde(default = "d60")]
    pub leeway_secs: u64,
    #[serde(default = "d3600")]
    pub max_lifetime_secs: u64,
    /// v2 (M4): the claim that holds the person's e-mail address. Unset: `email`, used only when the token also says
    /// `email_verified: true`. Set it only to a claim this issuer guarantees (e.g. Entra ID `upn` in your own tenant):
    /// it is then trusted as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_claim: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SpiffeCfg {
    pub trust_domain: String,
    pub audience: String,
    pub bundle: KeySourceCfg,
    #[serde(default = "d60")]
    pub leeway_secs: u64,
    #[serde(default = "d3600")]
    pub max_lifetime_secs: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GrantCfg {
    /// issuer name (HumanIssuerCfg.name)
    pub issuer: String,
    /// value of that issuer's subject claim
    pub subject: String,
    /// exact SPIFFE ID of the agent workload
    pub agent: String,
    pub tenant: String,
    #[serde(default)]
    pub policy_class: u32,
    #[serde(default)]
    pub net_class: u32,
    #[serde(default)]
    pub risk: u8,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct IdSvcConfig {
    /// this service's name: the `iss` of issued tokens, and part of what the caller's PoP signs
    pub iss: String,
    /// `aud` of issued tokens (the gateways)
    pub aud: String,
    pub kid: u8,
    #[serde(default)]
    pub signing_key_file: String, // used by the binary only
    pub listen: String,
    #[serde(default)]
    pub tls: Option<TlsCfg>,
    #[serde(default = "d120")]
    pub token_ttl_secs: u64,
    pub human_issuers: Vec<HumanIssuerCfg>,
    pub spiffe: SpiffeCfg,
    pub grants: Vec<GrantCfg>,
    #[serde(default)]
    pub audit_file: Option<String>,
}

/// Phase 14 options, read from an optional `phase14` section of the same config file (IdSvcConfig itself is unchanged).
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct IdSvcExt {
    /// RFC 8707: resource indicators the service may put in `aud` (a token for one resource fails at another)
    #[serde(default)]
    pub resources: Vec<String>,
    /// 64 hex chars: seed of the Biscuit root key (enables requested_token_type urn:aineb:token-type:biscuit)
    #[serde(default)]
    pub biscuit_root_key_file: Option<String>,
    /// agent SPIFFE ID -> rights in its Biscuit, each "op:resource" (e.g. "tools/call:read_file", "GET:/files/")
    #[serde(default)]
    pub biscuit_rights: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub idjag: Option<IdJagCfg>,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct IdJagCfg {
    /// PKCS#8 DER file of the P-256 key that signs ID-JAGs (ES256)
    pub key_file: String,
    pub kid: String,
    /// authorization servers (issuer URLs) an ID-JAG may be addressed to
    pub audiences: Vec<String>,
    #[serde(default = "d_idjag_ttl")]
    pub ttl_secs: u64,
}
fn d_idjag_ttl() -> u64 {
    300
}
/// Phase 15 options, read from an optional `lifecycle` section of the same config file.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct IdSvcLifecycle {
    /// Shared Signals receiver: IdP account and session events suspend humans and revoke their live credentials
    #[serde(default)]
    pub ssf: Option<crate::ssf::SsfCfg>,
}

/// v2 (M4), read from an optional `projects` section of the same config file: passes for a project's agents only
/// for the project's members.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct IdSvcProjectsCfg {
    /// hex Ed25519 public key of the project release key (the table pushed by aineb-projects is signed with it)
    pub release_pubkey: String,
    /// the last table received, kept across restarts
    pub table_file: String,
    /// `tenant` of passes issued under project grants that name none
    pub tenant: String,
    /// refuse agents that belong to no project (default). Off: such agents use the older grants as before.
    #[serde(default = "yes")]
    pub require: bool,
}
fn yes() -> bool {
    true
}

pub struct ProjectsState {
    pub cfg: IdSvcProjectsCfg,
    vk: VerifyingKey,
    pub table: std::sync::RwLock<Option<crate::projects::ProjectTable>>,
    write: Mutex<()>,
}

impl ProjectsState {
    pub fn new(cfg: IdSvcProjectsCfg) -> Result<ProjectsState, String> {
        let pk = crate::projects::unhex32(cfg.release_pubkey.trim()).ok_or("projects.release_pubkey: 64 hex characters")?;
        let vk = VerifyingKey::from_bytes(&pk).map_err(|_| "projects.release_pubkey: not an Ed25519 public key")?;
        if cfg.tenant.is_empty() || cfg.tenant.len() > 128 {
            return Err("projects.tenant: 1-128 characters".into());
        }
        let table = match std::fs::read(&cfg.table_file) {
            Ok(b) => {
                let sb: crate::projects::SignedBundle = serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", cfg.table_file))?;
                Some(crate::projects::open_table(&vk, &sb).map_err(|e| format!("{}: {e}; refusing to start", cfg.table_file))?)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("{}: {e}", cfg.table_file)),
        };
        Ok(ProjectsState { cfg, vk, table: std::sync::RwLock::new(table), write: Mutex::new(()) })
    }

    /// A table from aineb-projects: signed with the project release key, and newer than the one held.
    pub fn install(&self, sb: &crate::projects::SignedBundle) -> Result<u64, (u16, String)> {
        let t = crate::projects::open_table(&self.vk, sb).map_err(|e| (400, e))?;
        let _w = self.write.lock().unwrap();
        let held = self.table.read().unwrap().as_ref().map(|t| t.seq).unwrap_or(0);
        if t.seq <= held {
            return Err((409, format!("stale: table {} is not newer than the one held ({held})", t.seq)));
        }
        crate::mgmt::atomic_write(std::path::Path::new(&self.cfg.table_file), &serde_json::to_vec(sb).unwrap()).map_err(|e| (500, e))?;
        let seq = t.seq;
        *self.table.write().unwrap() = Some(t);
        Ok(seq)
    }
}

pub const BISCUIT_TYPE: &str = "urn:aineb:token-type:biscuit";
pub const IDJAG_TYPE: &str = "urn:ietf:params:oauth:token-type:id-jag";

// ------------------------------------------------------------------ key sources (JWKS / SPIFFE bundle)

struct KsState {
    keys: Vec<Jwk>,
    loaded_ok_at: Option<u64>,
    last_attempt: u64,
    last_unknown_kid_fetch: u64,
    file_mtime: Option<SystemTime>,
}

pub struct KeySource {
    cfg: KeySourceCfg,
    kind: KeySetKind,
    st: Mutex<KsState>,
    pub fetches: AtomicU64,
    pub fetch_failures: AtomicU64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum KeysErr {
    /// never loaded, or last good load older than max_stale_secs
    Unavailable,
}

impl KeySource {
    pub fn new(cfg: KeySourceCfg, kind: KeySetKind) -> Result<KeySource, String> {
        if cfg.file.is_some() == cfg.url.is_some() {
            return Err("key source: set exactly one of file or url".into());
        }
        if let Some(u) = &cfg.url {
            if !u.starts_with("https://") {
                return Err(format!("key source url must be https: {u}"));
            }
        }
        Ok(KeySource {
            cfg,
            kind,
            st: Mutex::new(KsState { keys: vec![], loaded_ok_at: None, last_attempt: 0, last_unknown_kid_fetch: 0, file_mtime: None }),
            fetches: AtomicU64::new(0),
            fetch_failures: AtomicU64::new(0),
        })
    }

    fn load(&self) -> Result<Vec<Jwk>, String> {
        self.fetches.fetch_add(1, SeqCst);
        let bytes = match (&self.cfg.file, &self.cfg.url) {
            (Some(f), _) => std::fs::read(f).map_err(|e| format!("{f}: {e}"))?,
            (_, Some(u)) => https_get(u, self.cfg.ca_file.as_deref())?,
            _ => unreachable!(),
        };
        let keys = jose::parse_key_set(&bytes, self.kind)?;
        if keys.is_empty() {
            return Err("key set holds no usable signing key".into());
        }
        Ok(keys)
    }

    fn refresh(&self, st: &mut KsState, now: u64) {
        st.last_attempt = now;
        match self.load() {
            Ok(k) => {
                st.keys = k;
                st.loaded_ok_at = Some(now);
                if let Some(f) = &self.cfg.file {
                    st.file_mtime = std::fs::metadata(f).and_then(|m| m.modified()).ok();
                }
            }
            Err(_) => {
                // keep the last good keys; staleness is judged below
                self.fetch_failures.fetch_add(1, SeqCst);
            }
        }
    }

    /// Keys to verify a token whose header names `kid`. Refreshes on schedule, when a file changed, or (rate-limited)
    /// when `kid` is unknown. Fails closed when there are no keys or they are too stale.
    pub fn keys_for(&self, kid: Option<&str>, now: u64) -> Result<Vec<Jwk>, KeysErr> {
        let mut st = self.st.lock().unwrap();
        let file_changed = self.cfg.file.as_ref().is_some_and(|f| std::fs::metadata(f).and_then(|m| m.modified()).ok() != st.file_mtime);
        let due = st.loaded_ok_at.is_none() || now >= st.last_attempt.saturating_add(self.cfg.refresh_secs) || file_changed;
        // a failed load is retried no more than once per unknown_kid_refetch_secs, so an unreachable IdP is not hammered
        let retry_ok = st.loaded_ok_at.is_some() || now >= st.last_attempt.saturating_add(self.cfg.unknown_kid_refetch_secs) || st.last_attempt == 0;
        let mut fetched_now = false;
        if due && retry_ok {
            self.refresh(&mut st, now);
            fetched_now = true;
        }
        if let Some(k) = kid {
            // the key set may predate a rotation the issuer just published: one early refresh, rate-limited
            if !fetched_now && !st.keys.iter().any(|x| x.kid == k) && now >= st.last_unknown_kid_fetch.saturating_add(self.cfg.unknown_kid_refetch_secs) {
                st.last_unknown_kid_fetch = now;
                self.refresh(&mut st, now);
            }
        }
        match st.loaded_ok_at {
            Some(t) if now <= t.saturating_add(self.cfg.max_stale_secs) => Ok(st.keys.clone()),
            _ => Err(KeysErr::Unavailable),
        }
    }

    pub fn status(&self, now: u64) -> Value {
        let st = self.st.lock().unwrap();
        json!({"keys": st.keys.len(), "age_secs": st.loaded_ok_at.map(|t| now.saturating_sub(t)), "fetches": self.fetches.load(SeqCst), "failures": self.fetch_failures.load(SeqCst)})
    }
}

/// Minimal HTTPS GET (TLS 1.2/1.3 via rustls, HTTP/1.0 so the body ends at close). Body capped at 256 KB.
pub fn https_get(url: &str, ca_file: Option<&str>) -> Result<Vec<u8>, String> {
    use rustls::pki_types::ServerName;
    let rest = url.strip_prefix("https://").ok_or("https only")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') || h.ends_with(']') => (h.trim_matches(|c| c == '[' || c == ']'), p.parse::<u16>().map_err(|_| "port")?),
        _ => (hostport, 443),
    };
    let mut roots = rustls::RootCertStore::empty();
    match ca_file {
        Some(f) => {
            let mut rd = BufReader::new(std::fs::File::open(f).map_err(|e| format!("{f}: {e}"))?);
            for c in rustls_pemfile::certs(&mut rd) {
                roots.add(c.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let provider = crate::server::tls_provider("hybrid_preferred")?;
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    let addr = std::net::ToSocketAddrs::to_socket_addrs(&(host, port)).map_err(|e| e.to_string())?.next().ok_or("resolve")?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let req = format!("GET {path} HTTP/1.0\r\nHost: {hostport}\r\nAccept: application/json\r\nUser-Agent: aineb-idsvc\r\n\r\n");
    tls.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let r = (&mut tls).take(256 * 1024 + 8192).read_to_end(&mut buf);
    if let Err(e) = r {
        // some servers close without close_notify; accept only if a full response is already here
        if buf.is_empty() {
            return Err(e.to_string());
        }
    }
    let idx = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad http response")?;
    let head = std::str::from_utf8(&buf[..idx]).map_err(|_| "bad http head")?;
    let status: u16 = head.split(' ').nth(1).and_then(|c| c.parse().ok()).ok_or("bad status")?;
    if status != 200 {
        return Err(format!("http status {status}"));
    }
    if head.lines().any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:")) {
        return Err("chunked response refused".into());
    }
    let body = buf[idx + 4..].to_vec();
    if body.len() > 256 * 1024 {
        return Err("response too large".into());
    }
    Ok(body)
}

// ------------------------------------------------------------------ the exchange

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// malformed request: 400 invalid_request
    Request(&'static str),
    /// a token or the PoP failed: 400 invalid_grant
    Grant(String),
    /// verified, but no grant for this (human, agent): 403 access_denied
    Denied(&'static str),
    /// keys unavailable: 503 temporarily_unavailable
    Unavailable(&'static str),
    /// unknown resource / audience: 400 invalid_target (RFC 8707)
    Target(&'static str),
}

pub struct Issued {
    pub token: String,
    pub claims: Claims,
    /// the RFC 8693 issued_token_type
    pub token_type: &'static str,
}

struct Human {
    cfg: HumanIssuerCfg,
    algs: Vec<Alg>,
    keys: KeySource,
}
impl Human {
    fn new(cfg: HumanIssuerCfg) -> Result<Human, String> {
        if cfg.name.is_empty() || cfg.name.contains(':') {
            return Err(format!("human issuer name '{}' must be non-empty, without ':'", cfg.name));
        }
        Ok(Human { algs: parse_algs(&cfg.algs)?, keys: KeySource::new(cfg.keys.clone(), KeySetKind::Oidc)?, cfg })
    }
}

/// What a verified person token says, for the setup wizard's "test with a real token" step.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TokenFacts {
    pub issuer: String,
    /// v2: the issuer's URL (groups are matched to projects as `<issuer URL>:<group id>`)
    pub issuer_url: String,
    pub subject: String,
    /// v2: the person's e-mail address, lowercase, only when the token proves it (see HumanIssuerCfg.email_claim)
    pub email: Option<String>,
    pub exp: u64,
    pub groups: Vec<String>,
    pub groups_overage: bool,
    pub claims: serde_json::Map<String, Value>,
}

pub struct Core {
    cfg: IdSvcConfig,
    sk: SigningKey,
    humans: Vec<Human>,
    /// phase 19: issuers added through the admin API (issuers file), with their groups claim
    managed_humans: std::sync::RwLock<Vec<(Arc<Human>, Option<String>)>>,
    spiffe: KeySource,
    nonces: Mutex<HashMap<[u8; 16], u64>>,
    pub issued: AtomicU64,
    pub refused: AtomicU64,
    audit: Mutex<Option<std::fs::File>>,
    ext: IdSvcExt,
    biscuit_root: Option<biscuit_auth::KeyPair>,
    idjag_key: Option<aws_lc_rs::signature::EcdsaKeyPair>,
    pub ssf: Option<Arc<crate::ssf::Ssf>>,
    // phase 18: grants (config + managed, by person or group), the admin API's state
    pub grants: crate::idmgmt::GrantStore,
    pub mgmt: Option<crate::idmgmt::IdMgmt>,
    /// v2 (M4)
    pub projects: Option<ProjectsState>,
}

/// What one exchange got as far as verifying (for people and events).
#[derive(Default)]
struct ExCtx {
    human: String,
    agent: String,
    groups: Vec<String>,
    overage: bool,
    grant: String,
}

fn grant_of(g: &GrantCfg) -> crate::idmgmt::Grant {
    crate::idmgmt::Grant { issuer: g.issuer.clone(), subject: g.subject.clone(), agent: g.agent.clone(), tenant: g.tenant.clone(), policy_class: g.policy_class, net_class: g.net_class, risk: g.risk, ..Default::default() }
}

fn parse_algs(v: &[String]) -> Result<Vec<Alg>, String> {
    if v.is_empty() {
        return Err("algs must not be empty".into());
    }
    v.iter().map(|a| Alg::parse(a).ok_or(format!("unsupported alg {a} (only RS256, ES256)"))).collect()
}

/// Bytes the caller signs with its `cnf` key.
pub fn exchange_pop_input(svc_iss: &str, subject_token: &str, actor_token: &str, cnf: &[u8; 32], ts: u64, nonce: &[u8; 16]) -> Vec<u8> {
    let mut v = EXCHANGE_POP.to_vec();
    v.extend_from_slice(svc_iss.as_bytes());
    v.push(0);
    v.extend_from_slice(&Sha256::digest(subject_token.as_bytes()));
    v.extend_from_slice(&Sha256::digest(actor_token.as_bytes()));
    v.extend_from_slice(cnf);
    v.extend_from_slice(&ts.to_be_bytes());
    v.extend_from_slice(nonce);
    v
}

fn valid_subject(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.chars().all(|c| !c.is_control())
}

fn fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    let v = B64.decode(s).ok()?;
    v.try_into().ok()
}

impl Core {
    pub fn new(cfg: IdSvcConfig, sk: SigningKey) -> Result<Core, String> {
        let mut humans = Vec::new();
        let mut names = std::collections::HashSet::new();
        for h in &cfg.human_issuers {
            if h.name.is_empty() || h.name.contains(':') || !names.insert(h.name.clone()) {
                return Err(format!("human issuer name '{}' must be unique, non-empty, without ':'", h.name));
            }
            humans.push(Human { algs: parse_algs(&h.algs)?, keys: KeySource::new(h.keys.clone(), KeySetKind::Oidc)?, cfg: h.clone() });
        }
        if cfg.spiffe.trust_domain.is_empty() || jose::parse_spiffe_id(&format!("spiffe://{}/x", cfg.spiffe.trust_domain)).is_err() {
            return Err("spiffe.trust_domain is not a valid trust domain".into());
        }
        for g in &cfg.grants {
            let (td, _) = jose::parse_spiffe_id(&g.agent).map_err(|e| format!("grant agent {}: {e}", g.agent))?;
            if td != cfg.spiffe.trust_domain {
                return Err(format!("grant agent {} is outside trust domain {}", g.agent, cfg.spiffe.trust_domain));
            }
            if !names.contains(&g.issuer) {
                return Err(format!("grant names unknown issuer {}", g.issuer));
            }
        }
        if cfg.token_ttl_secs == 0 || cfg.token_ttl_secs > MAX_TTL_SECS {
            return Err(format!("token_ttl_secs must be 1..={MAX_TTL_SECS}"));
        }
        let spiffe = KeySource::new(cfg.spiffe.bundle.clone(), KeySetKind::SpiffeBundle)?;
        let audit = match &cfg.audit_file {
            Some(f) => Some(std::fs::OpenOptions::new().create(true).append(true).open(f).map_err(|e| format!("{f}: {e}"))?),
            None => None,
        };
        let grants = crate::idmgmt::GrantStore::new(cfg.grants.iter().map(grant_of).collect(), None, &cfg.spiffe.trust_domain, names.clone(), HashSet::new())?;
        Ok(Core { cfg, sk, humans, managed_humans: std::sync::RwLock::new(Vec::new()), spiffe, nonces: Mutex::new(HashMap::new()), issued: AtomicU64::new(0), refused: AtomicU64::new(0), audit: Mutex::new(audit), ext: IdSvcExt::default(), biscuit_root: None, idjag_key: None, ssf: None, grants, mgmt: None, projects: None })
    }

    /// Phase 14 options. Validates and loads keys; call before serving.
    pub fn with_ext(mut self, ext: IdSvcExt) -> Result<Core, String> {
        if let Some(f) = &ext.biscuit_root_key_file {
            let h = std::fs::read_to_string(f).map_err(|e| format!("biscuit_root_key_file: {e}"))?;
            let seed = crate::tlog::unhex32(h.trim())?;
            if seed == self.sk.to_bytes() {
                return Err("the Biscuit root key must differ from the AINEB token key".into());
            }
            self.biscuit_root = Some(crate::delegation::root_keypair(&seed)?);
        }
        for (agent, rights) in &ext.biscuit_rights {
            for r in rights {
                if r.split_once(':').is_none() {
                    return Err(format!("biscuit_rights for {agent}: '{r}' is not op:resource"));
                }
            }
        }
        if let Some(j) = &ext.idjag {
            let der = std::fs::read(&j.key_file).map_err(|e| format!("idjag.key_file: {e}"))?;
            self.idjag_key = Some(aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(&aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &der).map_err(|_| "idjag.key_file: not a PKCS#8 P-256 key")?);
            if j.ttl_secs == 0 || j.ttl_secs > 300 {
                return Err("idjag.ttl_secs must be 1..=300".into());
            }
        }
        self.ext = ext;
        Ok(self)
    }

    /// JWKS of the ID-JAG signing key, for resource authorization servers.
    pub fn with_lifecycle(mut self, lc: IdSvcLifecycle) -> Result<Core, String> {
        if let Some(c) = lc.ssf {
            let his: Vec<(String, String)> = self.humans.iter().map(|h| (h.cfg.name.clone(), h.cfg.issuer.clone())).collect();
            self.ssf = Some(crate::ssf::Ssf::new(c, &his)?);
        }
        Ok(self)
    }

    /// Phase 18: group grants, the grants file and the admin API's state (call before serving).
    pub fn with_mgmt(mut self, m: crate::idmgmt::IdSvcMgmtCfg) -> Result<Core, String> {
        let names: HashSet<String> = self.humans.iter().map(|h| h.cfg.name.clone()).collect();
        for (iss, claim) in &m.groups_claims {
            if !names.contains(iss) {
                return Err(format!("management.groups_claims: unknown issuer {iss}"));
            }
            if claim.is_empty() {
                return Err(format!("management.groups_claims.{iss}: empty claim name"));
            }
        }
        let mut gi: HashSet<String> = m.groups_claims.keys().cloned().collect();
        let mut names = names;
        // phase 19: issuers added through the admin API
        if let Some(f) = &m.issuers_file {
            match std::fs::read(f) {
                Ok(b) => {
                    let v: Vec<crate::idmgmt::ManagedIssuer> = serde_json::from_slice(&b).map_err(|e| format!("{f}: {e}"))?;
                    let mut list = Vec::new();
                    for mi in v {
                        if !names.insert(mi.cfg.name.clone()) || self.humans.iter().any(|h| h.cfg.issuer == mi.cfg.issuer) {
                            return Err(format!("{f}: issuer {} clashes with another issuer", mi.cfg.name));
                        }
                        if mi.groups_claim.is_some() {
                            gi.insert(mi.cfg.name.clone());
                        }
                        list.push((Arc::new(Human::new(mi.cfg).map_err(|e| format!("{f}: {e}"))?), mi.groups_claim));
                    }
                    *self.managed_humans.write().unwrap() = list;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{f}: {e}")),
            }
        }
        self.grants = crate::idmgmt::GrantStore::new(self.cfg.grants.iter().map(grant_of).collect(), m.grants_file.as_ref().map(std::path::PathBuf::from), &self.cfg.spiffe.trust_domain, names, gi)?;
        self.mgmt = Some(crate::idmgmt::IdMgmt::new(m)?);
        Ok(self)
    }

    /// v2 (M4): projects (call before serving).
    pub fn with_projects(mut self, p: Option<IdSvcProjectsCfg>) -> Result<Core, String> {
        if let Some(c) = p {
            self.projects = Some(ProjectsState::new(c)?);
        }
        Ok(self)
    }

    /// The URL of an issuer by its name (config file or managed).
    fn issuer_url_of(&self, name: &str) -> Option<String> {
        self.humans.iter().find(|h| h.cfg.name == name).map(|h| h.cfg.issuer.clone()).or_else(|| self.managed_humans.read().unwrap().iter().find(|(h, _)| h.cfg.name == name).map(|(h, _)| h.cfg.issuer.clone()))
    }

    /// v2 (M4): a grant that names a project must stay inside it: the project exists and is active, the agent is in
    /// its prefix, and the grant names an e-mail address or a group that is a member. A group may be written
    /// `<issuer URL>:<group id>` with issuer "*" (as aineb-projects knows groups); it is resolved to the issuer here.
    pub fn check_project_grant(&self, g: &mut crate::idmgmt::Grant) -> Result<(), String> {
        if g.project.is_empty() {
            return Ok(());
        }
        let ps = self.projects.as_ref().ok_or("this identity service has no projects section")?;
        if g.issuer == "*" && !g.group.is_empty() {
            let all: Vec<(String, String)> = self.humans.iter().map(|h| (h.cfg.name.clone(), h.cfg.issuer.clone())).chain(self.managed_humans.read().unwrap().iter().map(|(h, _)| (h.cfg.name.clone(), h.cfg.issuer.clone()))).collect();
            let (name, rest) = all.iter().find_map(|(n, u)| g.group.strip_prefix(&format!("{u}:")).map(|r| (n.clone(), r.to_string()))).ok_or("group: <issuer URL>:<group id>, for an issuer this service knows")?;
            g.issuer = name;
            g.group = rest;
        }
        if !g.subject.is_empty() {
            return Err("a project grant names an e-mail address or a group (membership is checked by those)".into());
        }
        let tab = ps.table.read().unwrap();
        let t = tab.as_ref().ok_or("the project table has not been received yet")?;
        let p = t.get(&g.project).ok_or("no such project")?;
        if !p.active {
            return Err("the project is archived".into());
        }
        if !crate::projects::grant_in_prefix(&g.agent, &p.agent_prefix) {
            return Err(format!("agent {} is outside the project's agent prefix {}", g.agent, p.agent_prefix));
        }
        let member = if !g.email.is_empty() {
            p.has_member(Some(&g.email), &[])
        } else {
            let url = self.issuer_url_of(&g.issuer).ok_or("unknown issuer")?;
            p.has_member(None, &[format!("{url}:{}", g.group)])
        };
        if !member {
            return Err("the person or group is not a member of the project".into());
        }
        Ok(())
    }

    pub fn idjag_jwks(&self) -> Option<Value> {
        use aws_lc_rs::signature::KeyPair;
        let (k, j) = (self.idjag_key.as_ref()?, self.ext.idjag.as_ref()?);
        let p = k.public_key().as_ref();
        Some(json!({"keys": [{"kty": "EC", "crv": "P-256", "x": B64.encode(&p[1..33]), "y": B64.encode(&p[33..65]), "kid": j.kid, "alg": "ES256", "use": "sig"}]}))
    }

    pub fn status(&self) -> Value {
        let t = now();
        let mut h = serde_json::Map::new();
        for x in &self.humans {
            h.insert(x.cfg.name.clone(), x.keys.status(t));
        }
        for (x, _) in self.managed_humans.read().unwrap().iter() {
            h.insert(x.cfg.name.clone(), x.keys.status(t));
        }
        json!({"human_issuers": h, "spiffe": self.spiffe.status(t), "issued": self.issued.load(SeqCst), "refused": self.refused.load(SeqCst),
               "signing_key": {"kid": self.cfg.kid, "pubkey": hex(self.sk.verifying_key().as_bytes())}, "iss": self.cfg.iss, "aud": self.cfg.aud})
    }

    /// Every issuer (config file and managed) as the admin API shows it.
    pub fn issuers(&self) -> Vec<Value> {
        let t = now();
        let mut v: Vec<Value> = self.humans.iter().map(|h| json!({"source": "config", "config": h.cfg, "groups_claim": self.mgmt.as_ref().and_then(|m| m.cfg.groups_claims.get(&h.cfg.name)), "keys": h.keys.status(t)})).collect();
        for (h, g) in self.managed_humans.read().unwrap().iter() {
            v.push(json!({"source": "managed", "config": h.cfg, "groups_claim": g, "keys": h.keys.status(t)}));
        }
        v
    }

    fn groups_claim_of(&self, name: &str) -> Option<String> {
        if let Some(c) = self.mgmt.as_ref().and_then(|m| m.cfg.groups_claims.get(name)) {
            return Some(c.clone());
        }
        self.managed_humans.read().unwrap().iter().find(|(h, _)| h.cfg.name == name).and_then(|(_, g)| g.clone())
    }

    /// Verify a person's token against ONE issuer (shared by token exchange and the wizard's test).
    fn check_person_token(h: &Human, tok: &str, kid: Option<&str>, now: u64, groups_claim: Option<&str>) -> Result<TokenFacts, Refusal> {
        let keys = h.keys.keys_for(kid, now).map_err(|_| Refusal::Unavailable("issuer keys unavailable"))?;
        let pol = Policy { issuer: Some(&h.cfg.issuer), audience: &h.cfg.audience, single_audience: false, algs: &h.algs, leeway_secs: h.cfg.leeway_secs, max_lifetime_secs: h.cfg.max_lifetime_secs };
        let v = jose::verify(tok, &keys, &pol, now).map_err(|e| Refusal::Grant(format!("subject_token: {e}")))?;
        if !h.cfg.id_token && !jose::has_scope(&v.claims, &h.cfg.required_scope) {
            return Err(Refusal::Grant("subject_token: missing delegated scope".into()));
        }
        for (k, want) in &h.cfg.required_claims {
            // strings exactly; booleans and numbers by their JSON text (Google: "email_verified": true)
            let got = v.claims.get(k).and_then(|x| match x {
                Value::String(s) => Some(s.clone()),
                Value::Bool(b) => Some(b.to_string()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            });
            if got.as_deref() != Some(want.as_str()) {
                return Err(Refusal::Grant(format!("subject_token: claim {k}")));
            }
        }
        let sub = v.claims.get(&h.cfg.subject_claim).and_then(|x| x.as_str()).filter(|s| valid_subject(s)).ok_or(Refusal::Grant("subject_token: no user subject (app-only token?)".into()))?;
        // phase 18: group membership only from the verified token; with an overage the list is not used at all
        let (groups, overage) = crate::idmgmt::token_groups(&Value::Object(v.claims.clone()), groups_claim);
        let email = match &h.cfg.email_claim {
            Some(c) => v.claims.get(c).and_then(|x| x.as_str()).map(|e| e.trim().to_ascii_lowercase()),
            None => (v.claims.get("email_verified") == Some(&Value::Bool(true)) || v.claims.get("email_verified").and_then(|x| x.as_str()) == Some("true"))
                .then(|| v.claims.get("email").and_then(|x| x.as_str()).map(|e| e.trim().to_ascii_lowercase()))
                .flatten(),
        }
        .filter(|e| e.len() <= 254 && e.split('@').count() == 2 && !e.starts_with('@') && e.split('@').nth(1).is_some_and(|d| d.contains('.')));
        Ok(TokenFacts { issuer: h.cfg.name.clone(), issuer_url: h.cfg.issuer.clone(), email, subject: sub.to_string(), exp: v.exp, groups: if overage { Vec::new() } else { groups }, groups_overage: overage, claims: v.claims })
    }

    /// Phase 19 (setup wizard): load an issuer's keys and, with a sample token, verify it exactly as an exchange
    /// would. Nothing is stored. Errors name the failing check.
    pub fn check_issuer(&self, cfg: HumanIssuerCfg, groups_claim: Option<String>, token: Option<&str>, now: u64) -> Result<Value, String> {
        let h = Human::new(cfg)?;
        let st = {
            let _ = h.keys.keys_for(None, now);
            h.keys.status(now)
        };
        if st["keys"].as_u64().unwrap_or(0) == 0 {
            return Err(format!("no signing keys could be loaded ({})", if h.cfg.keys.url.is_some() { "check the keys URL and that this service can reach it" } else { "check the keys file" }));
        }
        let Some(tok) = token.filter(|t| !t.is_empty()) else { return Ok(json!({"keys": st})) };
        let (iss, kid) = jose::peek_unverified(tok).map_err(|e| format!("not a JWT: {e}"))?;
        if iss.as_deref() != Some(h.cfg.issuer.as_str()) {
            return Err(format!("the token's issuer is {} but this issuer is {}", iss.unwrap_or_default(), h.cfg.issuer));
        }
        let f = Self::check_person_token(&h, tok, kid.as_deref(), now, groups_claim.as_deref()).map_err(|e| match e {
            Refusal::Grant(m) => m,
            Refusal::Unavailable(m) | Refusal::Denied(m) | Refusal::Request(m) | Refusal::Target(m) => m.to_string(),
        })?;
        let pick = |k: &str| f.claims.get(k).cloned().unwrap_or(Value::Null);
        Ok(json!({"keys": st, "token": {"person": format!("{}:{}", f.issuer, f.subject), "subject": f.subject, "name": pick("name"), "username": pick("preferred_username"),
            "tenant": pick("tid"), "scope": pick("scp"), "roles": pick("roles"), "expires": f.exp, "groups": f.groups.iter().take(50).collect::<Vec<_>>(), "groups_count": f.groups.len(), "groups_overage": f.groups_overage}}))
    }

    /// Phase 19: add or replace a managed issuer (written to the issuers file first), usable at once.
    pub fn put_issuer(&self, cfg: HumanIssuerCfg, groups_claim: Option<String>) -> Result<Value, String> {
        let m = self.mgmt.as_ref().ok_or("no management section")?;
        if self.humans.iter().any(|h| h.cfg.name == cfg.name) {
            return Err(format!("issuer {} comes from the config file; change it there", cfg.name));
        }
        if self.humans.iter().any(|h| h.cfg.issuer == cfg.issuer) {
            return Err(format!("the config file already has an issuer for {}", cfg.issuer));
        }
        if groups_claim.as_deref() == Some("") {
            return Err("groups_claim: empty".into());
        }
        let h = Arc::new(Human::new(cfg.clone())?);
        let _w = m.issuers_write.lock().unwrap();
        let mut next: Vec<(Arc<Human>, Option<String>)> = self.managed_humans.read().unwrap().clone();
        if next.iter().any(|(x, _)| x.cfg.issuer == cfg.issuer && x.cfg.name != cfg.name) {
            return Err(format!("another managed issuer already uses {}", cfg.issuer));
        }
        next.retain(|(x, _)| x.cfg.name != cfg.name);
        next.push((h, groups_claim.clone()));
        if let Some(f) = &m.cfg.issuers_file {
            let v: Vec<crate::idmgmt::ManagedIssuer> = next.iter().map(|(x, g)| crate::idmgmt::ManagedIssuer { cfg: x.cfg.clone(), groups_claim: g.clone() }).collect();
            crate::mgmt::atomic_write(std::path::Path::new(f), &serde_json::to_vec_pretty(&v).unwrap())?;
        }
        *self.managed_humans.write().unwrap() = next;
        self.grants.set_issuer(&cfg.name, groups_claim.is_some());
        Ok(json!({"issuer": cfg, "groups_claim": groups_claim, "persisted": m.cfg.issuers_file.is_some()}))
    }

    /// Phase 19: remove a managed issuer. Refused while any grant names it.
    pub fn delete_issuer(&self, name: &str) -> Result<bool, String> {
        let m = self.mgmt.as_ref().ok_or("no management section")?;
        if self.humans.iter().any(|h| h.cfg.name == name) {
            return Err(format!("issuer {name} comes from the config file; change it there"));
        }
        if self.grants.list().iter().any(|g| g.issuer == name) {
            return Err(format!("grants still name issuer {name}; remove them first"));
        }
        let _w = m.issuers_write.lock().unwrap();
        let mut next = self.managed_humans.read().unwrap().clone();
        let before = next.len();
        next.retain(|(x, _)| x.cfg.name != name);
        if next.len() == before {
            return Ok(false);
        }
        if let Some(f) = &m.cfg.issuers_file {
            let v: Vec<crate::idmgmt::ManagedIssuer> = next.iter().map(|(x, g)| crate::idmgmt::ManagedIssuer { cfg: x.cfg.clone(), groups_claim: g.clone() }).collect();
            crate::mgmt::atomic_write(std::path::Path::new(f), &serde_json::to_vec_pretty(&v).unwrap())?;
        }
        *self.managed_humans.write().unwrap() = next;
        self.grants.remove_issuer(name);
        Ok(true)
    }

    pub fn human_key_source(&self, name: &str) -> Option<&KeySource> {
        self.humans.iter().find(|h| h.cfg.name == name).map(|h| &h.keys)
    }

    /// Verify the human's delegated access token. Returns (issuer name, subject, exp, groups, groups overage).
    fn verify_human(&self, tok: &str, now: u64) -> Result<TokenFacts, Refusal> {
        let (iss, kid) = jose::peek_unverified(tok).map_err(|e| Refusal::Grant(format!("subject_token: {e}")))?;
        let iss = iss.ok_or(Refusal::Grant("subject_token: no iss".into()))?;
        let f = match self.humans.iter().find(|h| h.cfg.issuer == iss) {
            Some(h) => Self::check_person_token(h, tok, kid.as_deref(), now, self.groups_claim_of(&h.cfg.name).as_deref())?,
            None => {
                let m = self.managed_humans.read().unwrap().iter().find(|(h, _)| h.cfg.issuer == iss).cloned();
                let (h, g) = m.ok_or(Refusal::Grant("subject_token: unknown issuer".into()))?;
                Self::check_person_token(&h, tok, kid.as_deref(), now, g.as_deref())?
            }
        };
        Ok(f)
    }

    /// Verify the agent's JWT-SVID. Returns (spiffe id, exp).
    fn verify_agent(&self, tok: &str, now: u64) -> Result<(String, u64), Refusal> {
        let (_, kid) = jose::peek_unverified(tok).map_err(|e| Refusal::Grant(format!("actor_token: {e}")))?;
        let keys = self.spiffe.keys_for(kid.as_deref(), now).map_err(|_| Refusal::Unavailable("spiffe bundle unavailable"))?;
        let s = &self.cfg.spiffe;
        let pol = Policy { issuer: None, audience: &s.audience, single_audience: true, algs: &[Alg::RS256, Alg::ES256], leeway_secs: s.leeway_secs, max_lifetime_secs: s.max_lifetime_secs };
        let v = jose::verify(tok, &keys, &pol, now).map_err(|e| Refusal::Grant(format!("actor_token: {e}")))?;
        let sub = v.claims.get("sub").and_then(|x| x.as_str()).ok_or(Refusal::Grant("actor_token: no sub".into()))?;
        let (td, _) = jose::parse_spiffe_id(sub).map_err(|e| Refusal::Grant(format!("actor_token: spiffe id {e}")))?;
        if td != s.trust_domain {
            return Err(Refusal::Grant("actor_token: foreign trust domain".into()));
        }
        Ok((sub.to_string(), v.exp))
    }

    fn check_nonce(&self, nonce: [u8; 16], now: u64) -> bool {
        let mut n = self.nonces.lock().unwrap();
        if n.len() > 100_000 {
            n.retain(|_, exp| *exp > now);
        }
        match n.get(&nonce) {
            Some(exp) if *exp > now => false,
            _ => {
                n.insert(nonce, now + 2 * POP_SKEW_SECS + 1);
                true
            }
        }
    }

    /// Run one token exchange. `form` are the decoded form parameters (each name at most once).
    pub fn exchange(&self, form: &HashMap<String, String>, now: u64) -> Result<Issued, Refusal> {
        let mut ctx = ExCtx::default();
        let mut r = self.exchange_inner(form, now, &mut ctx);
        // phase 15: every credential is recorded so an IdP event can revoke it early; the record is refused (and the
        // credential withheld) if the human was suspended while it was being issued
        if let (Ok(i), Some(s)) = (&r, &self.ssf) {
            let cred = match i.token_type {
                ISSUED_TYPE => Some(hex(&i.claims.jti)),
                BISCUIT_TYPE => self.biscuit_root.as_ref().and_then(|k| crate::ssf::biscuit_cred(&i.token, &k.public())),
                _ => None, // ID-JAG: redeemed at the resource AS, not at the gateways
            };
            let rec = crate::ssf::Rec { human: i.claims.human.clone(), agent: i.claims.agent.clone(), cred: cred.unwrap_or_default(), exp: i.claims.exp, kind: i.token_type.to_string() };
            if !s.record(rec) {
                r = Err(Refusal::Denied("human suspended by the identity provider"));
            }
        }
        match &r {
            Ok(i) => {
                self.issued.fetch_add(1, SeqCst);
                self.audit(json!({"ts": now, "result": "issued", "human": i.claims.human, "agent": i.claims.agent, "jti": hex(&i.claims.jti), "exp": i.claims.exp, "grant": ctx.grant}));
            }
            Err(e) => {
                self.refused.fetch_add(1, SeqCst);
                self.audit(json!({"ts": now, "result": "refused", "reason": format!("{e:?}"), "human": ctx.human, "agent": ctx.agent}));
            }
        }
        if let Some(m) = &self.mgmt {
            let reason = match &r {
                Ok(_) => "issued".to_string(),
                Err(e) => format!("{e:?}"),
            };
            m.record(now, &ctx.human, &ctx.agent, &ctx.groups, ctx.overage, r.is_ok(), &reason, &ctx.grant);
        }
        r
    }

    fn exchange_inner(&self, form: &HashMap<String, String>, now: u64, ctx: &mut ExCtx) -> Result<Issued, Refusal> {
        let get = |k: &'static str| form.get(k).map(|s| s.as_str()).filter(|s| !s.is_empty()).ok_or(Refusal::Request(k));
        if get("grant_type")? != GRANT_TYPE {
            return Err(Refusal::Request("grant_type"));
        }
        if get("subject_token_type")? != SUBJECT_TYPE {
            return Err(Refusal::Request("subject_token_type"));
        }
        if get("actor_token_type")? != ACTOR_TYPE {
            return Err(Refusal::Request("actor_token_type"));
        }
        let subject_token = get("subject_token")?;
        let actor_token = get("actor_token")?;
        let cnf: [u8; 32] = fixed(get("cnf")?).ok_or(Refusal::Request("cnf"))?;
        let nonce: [u8; 16] = fixed(get("nonce")?).ok_or(Refusal::Request("nonce"))?;
        let pop: [u8; 64] = fixed(get("pop")?).ok_or(Refusal::Request("pop"))?;
        let ts: u64 = get("ts")?.parse().map_err(|_| Refusal::Request("ts"))?;

        // the caller holds the private half of cnf, and signed exactly these tokens for this service, just now
        let vk = VerifyingKey::from_bytes(&cnf).map_err(|_| Refusal::Grant("cnf: not a valid Ed25519 key".into()))?;
        if vk.is_weak() {
            return Err(Refusal::Grant("cnf: weak key".into()));
        }
        if ts + POP_SKEW_SECS < now || ts > now + POP_SKEW_SECS {
            return Err(Refusal::Grant("pop: timestamp outside the allowed skew".into()));
        }
        let msg = exchange_pop_input(&self.cfg.iss, subject_token, actor_token, &cnf, ts, &nonce);
        vk.verify_strict(&msg, &Signature::from_bytes(&pop)).map_err(|_| Refusal::Grant("pop: bad signature".into()))?;

        let facts = self.verify_human(subject_token, now)?;
        let (issuer, subject, human_exp, groups, overage) = (facts.issuer.clone(), facts.subject.clone(), facts.exp, facts.groups.clone(), facts.groups_overage);
        ctx.human = format!("{issuer}:{subject}");
        (ctx.groups, ctx.overage) = (groups.clone(), overage);
        let (agent, agent_exp) = self.verify_agent(actor_token, now)?;
        ctx.agent = agent.clone();
        // nonce only after everything verified, so junk requests cannot fill the cache
        if !self.check_nonce(nonce, now) {
            return Err(Refusal::Grant("pop: nonce replayed".into()));
        }
        if self.ssf.as_ref().is_some_and(|s| s.is_suspended(&format!("{issuer}:{subject}"))) {
            return Err(Refusal::Denied("human suspended by the identity provider"));
        }
        // v2 (M4): an agent of a project gets a pass only for a member of that project (from the signed table)
        let mut scope = crate::idmgmt::Scope { email: facts.email.clone(), project: None };
        if let Some(ps) = &self.projects {
            let tab = ps.table.read().unwrap();
            // no table yet: fail closed when projects are required; otherwise (an upgrade in progress) as before
            let hit = match tab.as_ref() {
                Some(t) => t.for_agent(&agent),
                None if ps.cfg.require => return Err(Refusal::Unavailable("the project table has not been received yet")),
                None => None,
            };
            match hit {
                Some(p) => {
                    if !p.active {
                        return Err(Refusal::Denied("the agent's project is archived"));
                    }
                    let gs: Vec<String> = groups.iter().map(|g| format!("{}:{g}", facts.issuer_url)).collect();
                    if !p.has_member(facts.email.as_deref(), &gs) {
                        return Err(Refusal::Denied("the person is not a member of the agent's project"));
                    }
                    scope.project = Some(p.id.clone());
                }
                None if ps.cfg.require => return Err(Refusal::Denied("the agent belongs to no project")),
                None => {}
            }
        }
        // phase 18: the person's own grant, or a group grant, most specific first; ambiguous grants refuse
        let g = match self.grants.select_in(&issuer, &subject, &groups, &agent, &scope) {
            crate::idmgmt::Pick::One(g) => g,
            crate::idmgmt::Pick::Ambiguous(gs) => {
                ctx.grant = gs.iter().map(|g| g.id.as_str()).collect::<Vec<_>>().join(",");
                return Err(Refusal::Denied("ambiguous grants: several equally specific grants give different rights"));
            }
            crate::idmgmt::Pick::None if overage => return Err(Refusal::Denied("no grant for this human and agent (the token left out the person's groups: groups overage)")),
            crate::idmgmt::Pick::None => return Err(Refusal::Denied("no grant for this human and agent")),
        };
        ctx.grant = g.id.clone();
        // never outlive the human's delegation or the agent's SVID
        let exp = (now + self.cfg.token_ttl_secs).min(human_exp).min(agent_exp);
        if exp < now + MIN_ISSUED_SECS {
            return Err(Refusal::Grant("input credentials expire too soon".into()));
        }
        let mut jti = [0u8; 16];
        fill_random(&mut jti);
        // RFC 8707: a resource indicator narrows the audience to one known resource
        let aud = match form.get("resource").map(|s| s.as_str()).filter(|s| !s.is_empty()) {
            None => self.cfg.aud.clone(),
            Some(r) if self.ext.resources.iter().any(|x| x == r) => r.to_string(),
            Some(_) => return Err(Refusal::Target("resource")),
        };
        let claims = Claims {
            kid: self.cfg.kid,
            iss: self.cfg.iss.clone(),
            aud,
            tenant: if g.tenant.is_empty() { self.projects.as_ref().map(|p| p.cfg.tenant.clone()).unwrap_or_default() } else { g.tenant.clone() },
            agent,
            human: format!("{issuer}:{subject}"),
            policy_class: g.policy_class,
            net_class: g.net_class,
            risk: g.risk,
            cnf,
            iat: now,
            exp,
            jti,
        };
        match form.get("requested_token_type").map(|s| s.as_str()).unwrap_or(ISSUED_TYPE) {
            ISSUED_TYPE => Ok(Issued { token: issue(&self.sk, &claims), claims, token_type: ISSUED_TYPE }),
            BISCUIT_TYPE => {
                let root = self.biscuit_root.as_ref().ok_or(Refusal::Request("requested_token_type"))?;
                let rights: Vec<(String, String)> = self.ext.biscuit_rights.get(&claims.agent).cloned().unwrap_or_default().iter().filter_map(|r| r.split_once(':').map(|(a, b)| (a.to_string(), b.to_string()))).collect();
                if rights.is_empty() {
                    return Err(Refusal::Denied("no biscuit rights configured for this agent"));
                }
                let g = crate::delegation::Grant { human: &claims.human, agent: &claims.agent, tenant: &claims.tenant, aud: &claims.aud, holder: claims.cnf, exp: claims.exp, rights: &rights };
                let token = crate::delegation::mint(root, &g).map_err(|_| Refusal::Unavailable("biscuit mint"))?;
                Ok(Issued { token, claims, token_type: BISCUIT_TYPE })
            }
            IDJAG_TYPE => {
                let (key, j) = (self.idjag_key.as_ref().ok_or(Refusal::Request("requested_token_type"))?, self.ext.idjag.as_ref().unwrap());
                let audience = form.get("audience").map(|s| s.as_str()).filter(|s| !s.is_empty()).ok_or(Refusal::Request("audience"))?;
                if !j.audiences.iter().any(|a| a == audience) {
                    return Err(Refusal::Target("audience"));
                }
                let exp = (now + j.ttl_secs).min(claims.exp + j.ttl_secs).min(human_exp);
                let mut c = json!({"iss": self.cfg.iss, "sub": claims.human, "aud": audience, "client_id": claims.agent, "jti": hex(&claims.jti), "iat": now, "exp": exp,
                    "act": {"sub": claims.agent}, "tenant": claims.tenant});
                if let Some(r) = form.get("resource").filter(|s| !s.is_empty()) {
                    c["resource"] = json!(r);
                }
                if let Some(sc) = form.get("scope").filter(|s| !s.is_empty()) {
                    c["scope"] = json!(sc);
                }
                let h = json!({"alg": "ES256", "typ": "oauth-id-jag+jwt", "kid": j.kid});
                let si = format!("{}.{}", B64.encode(h.to_string()), B64.encode(c.to_string()));
                let sig = key.sign(&aws_lc_rs::rand::SystemRandom::new(), si.as_bytes()).map_err(|_| Refusal::Unavailable("idjag sign"))?;
                Ok(Issued { token: format!("{si}.{}", B64.encode(sig.as_ref())), claims, token_type: IDJAG_TYPE })
            }
            _ => Err(Refusal::Request("requested_token_type")),
        }
    }

    fn audit(&self, v: Value) {
        if let Some(f) = self.audit.lock().unwrap().as_mut() {
            let _ = writeln!(f, "{v}");
        }
    }
}

pub fn fill_random(b: &mut [u8]) {
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(b)).expect("urandom");
}

/// Strict application/x-www-form-urlencoded: each name at most once (RFC 6749 3.2), valid percent-encoding, UTF-8.
pub fn parse_form(body: &[u8]) -> Result<HashMap<String, String>, &'static str> {
    let s = std::str::from_utf8(body).map_err(|_| "form: not utf-8")?;
    let mut m = HashMap::new();
    if s.is_empty() {
        return Ok(m);
    }
    for pair in s.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let (k, v) = (pct(k)?, pct(v)?);
        if m.insert(k, v).is_some() {
            return Err("form: repeated parameter");
        }
    }
    Ok(m)
}
fn pct(s: &str) -> Result<String, &'static str> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let h = b.get(i + 1..i + 3).ok_or("form: bad escape")?;
                let h = std::str::from_utf8(h).map_err(|_| "form: bad escape")?;
                out.push(u8::from_str_radix(h, 16).map_err(|_| "form: bad escape")?);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).map_err(|_| "form: not utf-8")
}

pub fn form_encode(pairs: &[(&str, &str)]) -> String {
    let enc = |s: &str| {
        s.bytes()
            .map(|c| if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) { (c as char).to_string() } else { format!("%{c:02X}") })
            .collect::<String>()
    };
    pairs.iter().map(|(k, v)| format!("{}={}", enc(k), enc(v))).collect::<Vec<_>>().join("&")
}

// ------------------------------------------------------------------ HTTP service

pub struct IdSvc {
    pub addr: SocketAddr,
    /// phase 18: the admin API, when management.admin_listen is set
    pub admin_addr: Option<SocketAddr>,
    pub core: Arc<Core>,
    stop: Arc<AtomicBool>,
}

impl IdSvc {
    pub fn start(cfg: IdSvcConfig, sk: SigningKey) -> Result<IdSvc, String> {
        Self::start_ext(cfg, sk, IdSvcExt::default())
    }
    pub fn start_ext(cfg: IdSvcConfig, sk: SigningKey, ext: IdSvcExt) -> Result<IdSvc, String> {
        Self::start_full(cfg, sk, ext, IdSvcLifecycle::default())
    }
    pub fn start_full(cfg: IdSvcConfig, sk: SigningKey, ext: IdSvcExt, lc: IdSvcLifecycle) -> Result<IdSvc, String> {
        Self::start_managed(cfg, sk, ext, lc, None)
    }
    /// Phase 18: with a `management` section (group grants, grants file, admin API).
    pub fn start_managed(cfg: IdSvcConfig, sk: SigningKey, ext: IdSvcExt, lc: IdSvcLifecycle, m: Option<crate::idmgmt::IdSvcMgmtCfg>) -> Result<IdSvc, String> {
        Self::start_projects(cfg, sk, ext, lc, m, None)
    }
    /// v2 (M4): with a `projects` section.
    pub fn start_projects(cfg: IdSvcConfig, sk: SigningKey, ext: IdSvcExt, lc: IdSvcLifecycle, m: Option<crate::idmgmt::IdSvcMgmtCfg>, p: Option<IdSvcProjectsCfg>) -> Result<IdSvc, String> {
        let tls = match &cfg.tls {
            Some(t) => Some(build_tls(t)?),
            None => None,
        };
        let l = TcpListener::bind(&cfg.listen).map_err(|e| format!("listen: {e}"))?;
        let addr = l.local_addr().unwrap();
        let mut core = Core::new(cfg, sk)?.with_ext(ext)?.with_lifecycle(lc)?;
        if let Some(m) = m {
            core = core.with_mgmt(m)?;
        }
        if p.is_some() && core.mgmt.as_ref().and_then(|m| m.cfg.admin_listen.as_ref()).is_none() {
            return Err("projects needs management.admin_listen (aineb-projects pushes the project table there)".into());
        }
        core = core.with_projects(p)?;
        let core = Arc::new(core);
        let stop = Arc::new(AtomicBool::new(false));
        let admin_addr = match core.mgmt.as_ref().and_then(|m| m.cfg.admin_listen.clone()) {
            Some(a) => {
                let al = TcpListener::bind(&a).map_err(|e| format!("management.admin_listen: {e}"))?;
                let aa = al.local_addr().unwrap();
                let (c3, s3) = (core.clone(), stop.clone());
                let n = Arc::new(AtomicUsize::new(0));
                thread::spawn(move || {
                    for s in al.incoming() {
                        if s3.load(SeqCst) {
                            break;
                        }
                        let Ok(s) = s else { continue };
                        if n.load(SeqCst) >= 64 {
                            continue;
                        }
                        n.fetch_add(1, SeqCst);
                        let (c, n2, st) = (c3.clone(), n.clone(), s3.clone());
                        thread::spawn(move || {
                            admin_serve(&c, s, &st);
                            n2.fetch_sub(1, SeqCst);
                        });
                    }
                });
                Some(aa)
            }
            None => None,
        };
        let (c2, s2) = (core.clone(), stop.clone());
        let active = Arc::new(AtomicUsize::new(0));
        thread::spawn(move || {
            for s in l.incoming() {
                if s2.load(SeqCst) {
                    break;
                }
                let Ok(s) = s else { continue };
                if active.load(SeqCst) >= 256 {
                    continue; // dropped: too many connections
                }
                active.fetch_add(1, SeqCst);
                let (c, t, a) = (c2.clone(), tls.clone(), active.clone());
                thread::spawn(move || {
                    serve(&c, s, t);
                    a.fetch_sub(1, SeqCst);
                });
            }
        });
        Ok(IdSvc { addr, admin_addr, core, stop })
    }
    pub fn stop(&self) {
        self.stop.store(true, SeqCst);
        if let Some(m) = &self.core.mgmt {
            m.events.wake_all();
        }
        if let Some(a) = self.admin_addr {
            let _ = TcpStream::connect(a);
        }
        if let Some(s) = &self.core.ssf {
            s.stop();
        }
        let _ = TcpStream::connect(self.addr);
    }
}

fn serve(core: &Core, s: TcpStream, tls: Option<Arc<rustls::ServerConfig>>) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    match tls {
        None => serve_io(core, s),
        Some(cfg) => {
            let Ok(conn) = rustls::ServerConnection::new(cfg) else { return };
            serve_io(core, rustls::StreamOwned::new(conn, s));
        }
    }
}

fn serve_io<S: Read + Write>(core: &Core, io: S) {
    let lim = Limits { max_request_line: 1024, max_header_bytes: 8192, max_headers: 32, max_body: 64 * 1024 };
    let mut rd = BufReader::new(io);
    let req = match read_request(&mut rd, &lim) {
        Ok(r) => r,
        Err(ParseErr::Eof) | Err(ParseErr::Io) | Err(ParseErr::Timeout) => return,
        Err(_) => {
            let _ = respond(rd.get_mut(), 400, json!({"error": "invalid_request", "error_description": "bad http"}));
            return;
        }
    };
    let (status, body) = route(core, &req);
    let _ = respond(rd.get_mut(), status, body);
}

fn respond<W: Write>(w: &mut W, status: u16, body: Value) -> std::io::Result<()> {
    write_response(w, status, &[("content-type".into(), "application/json".into()), ("cache-control".into(), "no-store".into())], body.to_string().as_bytes(), false)
}

pub fn route(core: &Core, req: &Request) -> (u16, Value) {
    match (req.method.as_str(), req.path()) {
        ("GET", "/healthz") => (200, core.status()),
        ("GET", "/.well-known/idjag-jwks.json") => match core.idjag_jwks() {
            Some(j) => (200, j),
            None => (404, json!({"error": "not_found"})),
        },
        ("POST", "/ssf/events") => match &core.ssf {
            Some(s) => s.push(req, now()),
            None => (404, json!({"error": "not_found"})),
        },
        ("GET", "/ssf/status") => match &core.ssf {
            // the same bearer the transmitter uses: the status names suspended humans
            Some(s) if s.authorized(req) => (200, s.status()),
            Some(_) => (401, json!({"error": "unauthorized"})),
            None => (404, json!({"error": "not_found"})),
        },
        ("POST", "/token") => {
            if req.single_header("content-type").map(|c| c.split(';').next().unwrap_or("").trim()) != Some("application/x-www-form-urlencoded") {
                return (400, json!({"error": "invalid_request", "error_description": "content-type"}));
            }
            let form = match parse_form(&req.body) {
                Ok(f) => f,
                Err(e) => return (400, json!({"error": "invalid_request", "error_description": e})),
            };
            match core.exchange(&form, now()) {
                Ok(i) => (
                    200,
                    json!({"access_token": i.token, "issued_token_type": i.token_type, "token_type": "N_A", "expires_in": i.claims.exp.saturating_sub(i.claims.iat), "human": i.claims.human, "agent": i.claims.agent}),
                ),
                Err(Refusal::Request(r)) => (400, json!({"error": "invalid_request", "error_description": r})),
                Err(Refusal::Grant(r)) => (400, json!({"error": "invalid_grant", "error_description": r})),
                Err(Refusal::Denied(r)) => (403, json!({"error": "access_denied", "error_description": r})),
                Err(Refusal::Unavailable(r)) => (503, json!({"error": "temporarily_unavailable", "error_description": r})),
                Err(Refusal::Target(r)) => (400, json!({"error": "invalid_target", "error_description": r})),
            }
        }
        _ => (404, json!({"error": "not_found"})),
    }
}

// ------------------------------------------------------------------ phase 18: admin API

fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut d = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().min(b.len()) {
        d |= a[i] ^ b[i];
    }
    d == 0
}

fn admin_serve(core: &Core, s: TcpStream, stop: &AtomicBool) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(rd) = s.try_clone() else { return };
    let mut w = s;
    let lim = Limits { max_request_line: 4096, max_header_bytes: 16384, max_headers: 64, max_body: 256 * 1024 };
    let Ok(req) = read_request(&mut BufReader::new(rd), &lim) else {
        let _ = respond(&mut w, 400, json!({"error": "bad_request"}));
        return;
    };
    let m = core.mgmt.as_ref().unwrap();
    let bearer = req.single_header("authorization").and_then(|v| v.strip_prefix("Bearer "));
    let role = match bearer {
        Some(t) if m.admin_token.as_ref().is_some_and(|a| ct_eq(t, a)) => "admin",
        Some(t) if m.viewer_token.as_ref().is_some_and(|v| ct_eq(t, v)) => "viewer",
        _ => {
            let _ = respond(&mut w, 401, json!({"error": "unauthorized"}));
            return;
        }
    };
    if req.method == "GET" && req.path() == "/v1/events/stream" {
        let Some(_slot) = crate::mgmt::Slot::take(&m.streams, 8) else {
            let _ = respond(&mut w, 429, json!({"error": "too_many_streams"}));
            return;
        };
        let q = admin_query(&req);
        let cursor = req.single_header("last-event-id").and_then(|s| s.trim().parse().ok()).or_else(|| q.get("since").and_then(|s| s.parse().ok())).unwrap_or_else(|| m.events.last_seq());
        crate::mgmt::serve_sse(&m.events, &mut w, cursor, &crate::idmgmt::IdMgmt::filter(&q), stop);
        return;
    }
    let (st, body) = admin_route(core, &req, role);
    let _ = respond(&mut w, st, body);
}

fn admin_query(req: &Request) -> HashMap<String, String> {
    req.target.split_once('?').and_then(|(_, q)| parse_form(q.as_bytes()).ok()).unwrap_or_default()
}

/// The identity service's management API (admin port, bearer token). Reads for both roles, changes for admin only.
pub fn admin_route(core: &Core, req: &Request, role: &str) -> (u16, Value) {
    let m = core.mgmt.as_ref().unwrap();
    if req.method != "GET" && role != "admin" {
        return (403, json!({"error": "forbidden", "detail": "the viewer token is read-only"}));
    }
    let t = now();
    let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
    let path = req.path().to_string();
    let seg: Vec<&str> = path.trim_start_matches("/v1/").split('/').collect();
    match (req.method.as_str(), seg.as_slice()) {
        ("GET", ["health"]) => {
            let mut s = core.status();
            s["grants"] = json!({"total": core.grants.list().len(), "version": core.grants.version(), "persisted": core.grants.persisted()});
            s["people_seen"] = json!(m.people.lock().unwrap().len());
            s["events_last_seq"] = json!(m.events.last_seq());
            s["suspended"] = json!(core.ssf.as_ref().map(|x| x.status()["suspended"].clone()));
            (200, s)
        }
        ("GET", ["grants"]) => (200, json!({"version": core.grants.version(), "persisted": core.grants.persisted(), "groups_claims": m.cfg.groups_claims, "grants": core.grants.list()})),
        ("POST", ["grants"]) => {
            let mut g: crate::idmgmt::Grant = match serde_json::from_value(body.get("grant").cloned().unwrap_or(body.clone())) {
                Ok(g) => g,
                Err(e) => return (400, json!({"error": "invalid_grant_spec", "detail": e.to_string()})),
            };
            if let Err(e) = core.check_project_grant(&mut g) {
                return (400, json!({"error": "invalid_grant_spec", "detail": e}));
            }
            if g.tenant.is_empty() && !g.project.is_empty() {
                g.tenant = core.projects.as_ref().map(|p| p.cfg.tenant.clone()).unwrap_or_default();
            }
            match core.grants.add(g, role, t) {
                Ok(g) => {
                    m.events.publish(crate::mgmt::Event { ts: t, kind: "admin".into(), decision: "grant.add".into(), grant: g.id.clone(), human: if !g.email.is_empty() { g.email.clone() } else if g.subject.is_empty() { format!("group:{}", g.group) } else { format!("{}:{}", g.issuer, g.subject) }, agent: g.agent.clone(), actor: role.into(), ..Default::default() });
                    core.audit(json!({"ts": t, "result": "grant.add", "grant": g}));
                    (201, json!({"grant": g, "persisted": core.grants.persisted()}))
                }
                Err(e) if e.starts_with("duplicate") => (409, json!({"error": "duplicate", "detail": e})),
                Err(e) => (400, json!({"error": "invalid_grant_spec", "detail": e})),
            }
        }
        ("DELETE", ["grants", id]) => match core.grants.remove(id) {
            Ok(Some(g)) => {
                m.events.publish(crate::mgmt::Event { ts: t, kind: "admin".into(), decision: "grant.remove".into(), grant: g.id.clone(), agent: g.agent.clone(), actor: role.into(), ..Default::default() });
                core.audit(json!({"ts": t, "result": "grant.remove", "grant": g}));
                (200, json!({"removed": g}))
            }
            Ok(None) => (404, json!({"error": "not_found"})),
            Err(e) => (409, json!({"error": "read_only", "detail": e})),
        },
        ("POST", ["grants", "explain"]) | ("GET", ["grants", "explain"]) => {
            // which grant an exchange by this person, with these groups, for this agent would use (nothing is issued)
            let (iss, sub, agent) = (body["issuer"].as_str().unwrap_or(""), body["subject"].as_str().unwrap_or(""), body["agent"].as_str().unwrap_or(""));
            let groups: Vec<String> = body["groups"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            match core.grants.select(iss, sub, &groups, agent) {
                crate::idmgmt::Pick::One(g) => (200, json!({"decision": "grant", "grant": g})),
                crate::idmgmt::Pick::Ambiguous(gs) => (200, json!({"decision": "ambiguous", "detail": "refused: equally specific grants give different rights", "candidates": gs})),
                crate::idmgmt::Pick::None => (200, json!({"decision": "none", "detail": "refused: no grant for this person (or their groups) and agent"})),
            }
        }
        // ---- v2 (M4): the signed project table from aineb-projects
        ("PUT", ["projects", "table"]) => {
            let Some(ps) = &core.projects else { return (404, json!({"error": "projects_not_configured"})) };
            let sb: crate::projects::SignedBundle = match serde_json::from_value(body.clone()) {
                Ok(s) => s,
                Err(e) => return (400, json!({"error": "invalid_table", "detail": e.to_string()})),
            };
            match ps.install(&sb) {
                Ok(seq) => {
                    m.events.publish(crate::mgmt::Event { ts: t, kind: "admin".into(), decision: "projects.table".into(), reason: format!("seq {seq}"), actor: role.into(), ..Default::default() });
                    core.audit(json!({"ts": t, "result": "projects.table", "seq": seq}));
                    (200, json!({"seq": seq}))
                }
                Err((c, e)) => (c, json!({"error": if c == 409 { "stale_table" } else { "invalid_table" }, "detail": e})),
            }
        }
        ("GET", ["projects", "table"]) => match &core.projects {
            None => (404, json!({"error": "projects_not_configured"})),
            Some(ps) => {
                let tab = ps.table.read().unwrap();
                (200, json!({"seq": tab.as_ref().map(|t| t.seq), "projects": tab.as_ref().map(|t| t.projects.iter().map(|p| json!({"id": p.id, "agent_prefix": p.agent_prefix, "active": p.active, "members": p.members.len()})).collect::<Vec<_>>()), "require": ps.cfg.require}))
            }
        },
        // ---- phase 19: identity providers (setup wizard)
        ("GET", ["issuers"]) => (200, json!({"issuers": core.issuers()})),
        ("POST", ["issuers", "check"]) => {
            let cfg: HumanIssuerCfg = match serde_json::from_value(body["issuer"].clone()) {
                Ok(c) => c,
                Err(e) => return (400, json!({"error": "invalid_issuer", "detail": e.to_string()})),
            };
            let gc = body["groups_claim"].as_str().filter(|s| !s.is_empty()).map(String::from);
            match core.check_issuer(cfg, gc, body["token"].as_str(), t) {
                Ok(v) => (200, json!({"ok": true, "result": v})),
                Err(e) => (200, json!({"ok": false, "detail": e})),
            }
        }
        ("PUT", ["issuers", name]) => {
            let cfg: HumanIssuerCfg = match serde_json::from_value(body["issuer"].clone()) {
                Ok(c) => c,
                Err(e) => return (400, json!({"error": "invalid_issuer", "detail": e.to_string()})),
            };
            if cfg.name != *name {
                return (400, json!({"error": "invalid_issuer", "detail": "the issuer's name must match the URL"}));
            }
            let gc = body["groups_claim"].as_str().filter(|s| !s.is_empty()).map(String::from);
            match core.put_issuer(cfg, gc) {
                Ok(v) => {
                    m.events.publish(crate::mgmt::Event { ts: t, kind: "admin".into(), decision: "issuer.put".into(), agent: name.to_string(), actor: role.into(), ..Default::default() });
                    core.audit(json!({"ts": t, "result": "issuer.put", "issuer": v}));
                    (200, v)
                }
                Err(e) => (409, json!({"error": "issuer_refused", "detail": e})),
            }
        }
        ("DELETE", ["issuers", name]) => match core.delete_issuer(name) {
            Ok(true) => {
                m.events.publish(crate::mgmt::Event { ts: t, kind: "admin".into(), decision: "issuer.remove".into(), agent: name.to_string(), actor: role.into(), ..Default::default() });
                core.audit(json!({"ts": t, "result": "issuer.remove", "issuer": name}));
                (200, json!({"removed": name}))
            }
            Ok(false) => (404, json!({"error": "not_found"})),
            Err(e) => (409, json!({"error": "issuer_refused", "detail": e})),
        },
        ("POST", ["grants", "preview"]) => {
            let g: crate::idmgmt::Grant = match serde_json::from_value(body.get("grant").cloned().unwrap_or(body.clone())) {
                Ok(g) => g,
                Err(e) => return (400, json!({"error": "invalid_grant_spec", "detail": e.to_string()})),
            };
            let people: Vec<crate::idmgmt::Person> = m.people.lock().unwrap().values().cloned().collect();
            match core.grants.preview(&g, &people) {
                Ok(ch) => (200, json!({"valid": true, "people_seen": people.len(), "changes": ch})),
                Err(e) => (400, json!({"error": "invalid_grant_spec", "detail": e})),
            }
        }
        ("GET", ["people"]) => {
            let p: Vec<crate::idmgmt::Person> = m.people.lock().unwrap().values().cloned().collect();
            let susp = core.ssf.as_ref().map(|x| x.status()["suspended"].clone()).unwrap_or(Value::Null);
            (200, json!({"people": p, "suspended": susp}))
        }
        ("GET", ["events"]) => {
            let q = admin_query(req);
            let since = q.get("since").and_then(|s| s.parse().ok()).unwrap_or(0);
            let limit = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(500usize).clamp(1, 5000);
            let pg = m.events.since(since, limit, &crate::idmgmt::IdMgmt::filter(&q));
            (200, json!({"events": pg.events, "cursor": pg.cursor, "gap": pg.gap, "last_seq": m.events.last_seq()}))
        }
        _ => (404, json!({"error": "not_found"})),
    }
}

/// Client side of the exchange: build the form body an agent sends.
pub fn build_exchange_form(svc_iss: &str, subject_token: &str, actor_token: &str, agent_sk: &SigningKey, ts: u64, nonce: [u8; 16]) -> String {
    use ed25519_dalek::Signer;
    let cnf = agent_sk.verifying_key().to_bytes();
    let pop = agent_sk.sign(&exchange_pop_input(svc_iss, subject_token, actor_token, &cnf, ts, &nonce)).to_bytes();
    form_encode(&[
        ("grant_type", GRANT_TYPE),
        ("subject_token", subject_token),
        ("subject_token_type", SUBJECT_TYPE),
        ("actor_token", actor_token),
        ("actor_token_type", ACTOR_TYPE),
        ("cnf", &B64.encode(cnf)),
        ("ts", &ts.to_string()),
        ("nonce", &B64.encode(nonce)),
        ("pop", &B64.encode(pop)),
    ])
}
