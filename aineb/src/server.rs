//! AINEB gateway: the single endpoint a confined agent may talk to.
//! Request path:  strict HTTP parse -> token + proof-of-possession -> revocation -> connection binding
//!                -> per-agent rate limit -> route (default deny) -> taint/approval/canary engine
//!                -> upstream (or honeypot) -> response labels -> audit (persisted + signed checkpoints).

use crate::audit::Log;
use crate::canary::hex;
use crate::engine::{action_hash, Action, Engine};
use crate::httpx::{read_request, write_response, Limits, ParseErr, Request};
use crate::nonce_redis::RedisStore;
use crate::revocation::Gw as RevGw;
use crate::taint::{Approval, Decision, Effect};
use crate::{extract_token, Deny, Gateway, MemStore, NonceStore, Presented};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ------------------------------------------------------------------ configuration

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ServiceKey {
    pub kid: u8,
    pub pubkey: String, // hex, 32 bytes
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ApproverCfg {
    pub name: String,
    pub pubkey: String,
}
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct RevCfg {
    /// single authority (ignored when `ra_addrs` is set)
    #[serde(default)]
    pub ra_addr: String,
    /// authority CLUSTER: connect to every node; only the current leader talks to us
    #[serde(default)]
    pub ra_addrs: Vec<String>,
    pub ra_pubkey: String,
    pub stale_ms: u64,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Route {
    pub prefix: String,
    #[serde(default)]
    pub methods: Vec<String>,
    pub effect: String, // read | write_reversible | write_irreversible | money
    #[serde(default)]
    pub response_untrusted: bool,
    #[serde(default)]
    pub response_sensitive: bool,
    #[serde(default)]
    pub plant_canary: bool,
    /// WAF mode for this route: "off", "monitor" (log what the WAF would block, never block) or "enforce"
    /// (block). Unset = `waf.default_mode`. Staged rollout: start a route in monitor, read the would-block
    /// counts, add exclusions for false positives, then switch it to enforce with a signed config release.
    #[serde(default)]
    pub waf: Option<String>,
}
fn d_waf_timeout() -> u64 {
    250
}
fn d_waf_mode() -> String {
    "monitor".into()
}
/// The Coraza + OWASP CRS sidecar (`waf/aineb-waf`), asked once per authenticated request.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WafCfg {
    pub addr: String,
    #[serde(default = "d_waf_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "d_waf_mode")]
    pub default_mode: String,
}
// ------------------------------------------------------------------ phase 14 configuration
// Routes are extended by prefix in `route_policies` (the Route struct is unchanged so existing configs and code that
// builds routes keep working). Every phase 14 section is optional; without them the gateway behaves as in phase 13.

/// Per-route phase 14 settings, matched to a route by its exact `prefix`.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct RoutePolicy {
    pub prefix: String,
    /// the route carries MCP JSON-RPC: per-tool rules, tool pinning, session binding
    #[serde(default)]
    pub mcp: Option<crate::mcp::McpRoute>,
    /// outbound data-loss prevention: "off" | "monitor" | "redact" | "block" (unset = dlp.default_mode)
    #[serde(default)]
    pub dlp: Option<String>,
    /// scan responses for planted instructions / secrets and raise the session's taint (unset = dlp.inspect_responses,
    /// always on for MCP routes)
    #[serde(default)]
    pub inspect_response: Option<bool>,
    /// ask the policy decision point (unset = yes when a pdp section exists)
    #[serde(default)]
    pub pdp: Option<bool>,
    /// the token audience this route requires (per-resource tokens). For MCP routes, `mcp.resource` is used if unset.
    #[serde(default)]
    pub audience: Option<String>,
    /// `aud` of the transaction token sent to this route's upstream (unset = txn.audience)
    #[serde(default)]
    pub txn_audience: Option<String>,
    /// phase 16: platform-agent tiers this route admits ("dpop", "bearer"); empty = AINEB credentials only
    #[serde(default)]
    pub allow_tiers: Vec<String>,
}
fn d_off() -> String {
    "off".into()
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DlpCfg {
    #[serde(default = "d_off")]
    pub default_mode: String,
    /// also report high-entropy strings (low severity: audit only, never blocks)
    #[serde(default)]
    pub entropy: bool,
    #[serde(default)]
    pub inspect_responses: bool,
}
fn d_txn_ttl() -> u64 {
    30
}
fn d_txn_aud() -> String {
    "upstream".into()
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TxnCfg {
    /// 64 hex chars: Ed25519 seed of the transaction-token key (separate from the audit key)
    pub key_file: String,
    pub kid: String,
    #[serde(default = "d_txn_ttl")]
    pub ttl_secs: u64,
    #[serde(default = "d_txn_aud")]
    pub audience: String,
    /// keep sending the unsigned X-Aineb-Agent / X-Aineb-Human headers too (migration only)
    #[serde(default)]
    pub legacy_headers: bool,
}
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct McpGlobalCfg {
    /// where tool pins are kept across restarts (strongly recommended)
    #[serde(default)]
    pub pin_file: Option<String>,
    /// authorization servers advertised in RFC 9728 protected-resource metadata
    #[serde(default)]
    pub authorization_servers: Vec<String>,
    /// externally visible base URL of this gateway, e.g. https://gw.acme.internal
    #[serde(default)]
    pub public_base: String,
}
fn d_depth() -> usize {
    2
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DelegationCfg {
    /// hex Ed25519 public key of the Biscuit root (held by the identity service)
    pub root_pubkey: String,
    #[serde(default = "d_depth")]
    pub max_depth: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Lim {
    pub max_body: usize,
    pub max_header_bytes: usize,
    pub max_conns: usize,
    pub max_requests_per_conn: usize,
    pub header_timeout_ms: u64,
    pub idle_timeout_ms: u64,
    pub upstream_connect_ms: u64,
    pub upstream_read_ms: u64,
    pub max_upstream_response: usize,
    pub per_agent_rps: u32, // 0 = unlimited
}
impl Default for Lim {
    fn default() -> Self {
        Lim {
            max_body: 1 << 20,
            max_header_bytes: 16384,
            max_conns: 512,
            max_requests_per_conn: 100,
            header_timeout_ms: 10_000,
            idle_timeout_ms: 15_000,
            upstream_connect_ms: 1_000,
            upstream_read_ms: 5_000,
            max_upstream_response: 4 << 20,
            per_agent_rps: 50,
        }
    }
}
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct NonceCfg {
    pub kind: String, // "memory" (single process only) | "redis" (shared by all replicas of a group)
    pub addr: String,
    pub password: Option<String>,
    pub prefix: String,
    pub blackout_secs: u64,
    pub timeout_ms: u64,
}
impl Default for NonceCfg {
    fn default() -> Self {
        NonceCfg { kind: "memory".into(), addr: String::new(), password: None, prefix: "aineb:nonce:".into(), blackout_secs: 11, timeout_ms: 200 }
    }
}
fn default_kx() -> String {
    "hybrid_preferred".into()
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TlsCfg {
    pub cert_file: String,
    pub key_file: String,
    #[serde(default)]
    pub client_ca_file: Option<String>, // set => mutual TLS: only clients with a certificate from this CA may connect
    /// key exchange policy: "hybrid_preferred" (X25519+ML-KEM-768 when the client offers it, classical otherwise),
    /// "hybrid_required" (clients that cannot do the hybrid are refused), "classical_only"
    #[serde(default = "default_kx")]
    pub kx: String,
}
impl Default for TlsCfg {
    fn default() -> Self {
        TlsCfg { cert_file: String::new(), key_file: String::new(), client_ca_file: None, kx: default_kx() }
    }
}
fn d50() -> usize {
    50
}
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Config {
    pub gw_id: String,
    pub iss: String,
    pub aud: String,
    pub tenant: String,
    pub listen: String,
    pub admin_listen: String,
    pub upstream: String,
    pub service_keys: Vec<ServiceKey>,
    #[serde(default)]
    pub approvers: Vec<ApproverCfg>,
    #[serde(default)]
    pub revocation: Option<RevCfg>,
    #[serde(default)]
    pub allow_no_revocation: bool,
    pub routes: Vec<Route>,
    #[serde(default)]
    pub limits: Lim,
    pub audit_dir: String,
    #[serde(default = "d50")]
    pub checkpoint_every: usize,
    #[serde(default)]
    pub verbose_errors: bool,
    #[serde(default)]
    pub secrets_dir: String, // used by the binary only
    #[serde(default)]
    pub nonce_store: NonceCfg,
    #[serde(default)]
    pub tls: Option<TlsCfg>,
    /// name this replica uses towards the revocation authority (replicas of one gw_id need different ones)
    #[serde(default)]
    pub replica_id: String,
    #[serde(default)]
    pub allow_remote_admin: bool,
    #[serde(default)]
    pub waf: Option<WafCfg>,
    // ---- phase 14 (all optional)
    #[serde(default)]
    pub route_policies: Vec<RoutePolicy>,
    #[serde(default)]
    pub dlp: Option<DlpCfg>,
    #[serde(default)]
    pub txn: Option<TxnCfg>,
    #[serde(default)]
    pub mcp: Option<McpGlobalCfg>,
    #[serde(default)]
    pub pdp: Option<crate::pdp::PdpCfg>,
    #[serde(default)]
    pub delegation: Option<DelegationCfg>,
    #[serde(default)]
    pub wimse: Option<crate::wimse::WimseCfg>,
    #[serde(default)]
    pub tlog: Option<crate::tlog::TlogCfg>,
    /// sign an `x-aineb-receipt` for every response (request hash, decision, status, audit position)
    #[serde(default)]
    pub receipts: bool,
    // ---- phase 16 (all optional)
    /// SaaS-platform agents with OAuth tokens (DPoP or bearer tiers); routes must list a tier in `allow_tiers`
    #[serde(default)]
    pub platform: Option<crate::platform::PlatformCfg>,
    /// a trained injection classifier (in-process, pinned model) or a classifier sidecar, on inspected responses
    #[serde(default)]
    pub classifier: Option<crate::clf::ClfCfg>,
    // ---- phase 18 (optional)
    /// management API: event stream, blocks, approvals inbox, configuration apply
    #[serde(default)]
    pub management: crate::mgmt::MgmtCfg,
    // ---- phase 19
    /// watch-only (rollout): route, WAF, DLP, policy-point and taint decisions are recorded as would_deny /
    /// would_hold and the request goes through. Identity is still enforced: credentials, proof of possession,
    /// replay, revocation, blocks, rate limits, audiences, MCP rules and platform tiers.
    #[serde(default)]
    pub watch_only: bool,
    // ---- v2: projects (docs/design/v2-projects.md)
    /// each project's routes, upstreams and approvers come as signed bundles; see projects_gw.rs
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projects: Option<crate::projects_gw::ProjectsCfg>,
}

pub struct Secrets {
    pub audit_sk: [u8; 32],
    pub mac_key: [u8; 32],
    pub canary_key: [u8; 32],
    pub honey_key: [u8; 32],
    pub admin_token: String,
}

fn unhex32(s: &str) -> Result<[u8; 32], String> {
    let s = s.trim();
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("expected 64 hex chars".into());
    }
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    Ok(o)
}
impl Secrets {
    pub fn from_dir(dir: &str) -> Result<Secrets, String> {
        let rd = |n: &str| std::fs::read_to_string(format!("{dir}/{n}")).map_err(|e| format!("{dir}/{n}: {e}"));
        Ok(Secrets {
            audit_sk: unhex32(&rd("audit_sk.hex")?)?,
            mac_key: unhex32(&rd("mac_key.hex")?)?,
            canary_key: unhex32(&rd("canary_key.hex")?)?,
            honey_key: unhex32(&rd("honey_key.hex")?)?,
            admin_token: rd("admin_token.txt")?.trim().to_string(),
        })
    }
}

// ------------------------------------------------------------------ state

#[derive(Default)]
struct Metrics {
    watch_passed: AtomicU64,
    requests: AtomicU64,
    auth_fail: AtomicU64,
    allowed: AtomicU64,
    stepup: AtomicU64,
    sink: AtomicU64,
    deny: AtomicU64,
    upstream_err: AtomicU64,
    bad_request: AtomicU64,
    rate_limited: AtomicU64,
    fenced: AtomicU64,
    conns_rejected: AtomicU64,
    no_route: AtomicU64,
    unauth_audit_dropped: AtomicU64,
    store_unavailable: AtomicU64,
    tls_hybrid: AtomicU64,
    tls_classical: AtomicU64,
    tls_failures: AtomicU64,
    waf_inspected: AtomicU64,
    waf_blocked: AtomicU64,
    waf_would_block: AtomicU64,
    waf_errors: AtomicU64,
    mcp_denied: AtomicU64,
    mcp_tools_hidden: AtomicU64,
    mcp_pin_changes: AtomicU64,
    dlp_blocked: AtomicU64,
    dlp_redacted: AtomicU64,
    dlp_monitored: AtomicU64,
    injection_flagged: AtomicU64,
    pdp_denied: AtomicU64,
    pdp_errors: AtomicU64,
    delegated_requests: AtomicU64,
    wimse_requests: AtomicU64,
    txn_minted: AtomicU64,
    anchors_ok: AtomicU64,
    anchor_errors: AtomicU64,
    platform_requests: AtomicU64,
    platform_denied: AtomicU64,
    clf_flagged: AtomicU64,
    clf_unavailable: AtomicU64,
}

struct AuditOut {
    audit: File,
    cps: File,
    persisted: usize,
    last_cp: usize,
    /// checkpoints signed by THIS process. Each process starts a new chain at seq 1 (appended to the same files), so
    /// checkpoints of an earlier process do not belong to the records this process exports.
    own_cps: Vec<crate::audit::SignedCheckpoint>,
    /// audit.jsonl as opened by this process, and its length then: this process's records start there (the export
    /// reads them back from the file, because the in-memory log forgets persisted records)
    audit_path: String,
    start_offset: u64,
}

struct Bound {
    agent: String,
    human: String,
    rids: Vec<u64>,
}

/// Who is calling, however they authenticated (AINEB token, Biscuit delegation chain, or WIMSE WIT + WPT).
struct Ident {
    kind: &'static str,
    agent: String,
    human: String,
    tenant: String,
    aud: String,
    cnf: [u8; 32],
    #[allow(dead_code)]
    jti: [u8; 16],
    /// (agent, credential id) pairs registered for revocation: one per delegation hop
    regs: Vec<(String, [u8; 16])>,
    chain: Option<(biscuit_auth::Biscuit, crate::delegation::Chain)>,
    /// platform agents: their own MCP tool allow-list
    platform_tools: Option<Vec<String>>,
}

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    close: bool,
}
fn jr(status: u16, v: Value) -> Resp {
    Resp { status, headers: vec![("content-type".into(), "application/json".into())], body: v.to_string().into_bytes(), close: false }
}

struct Up {
    status: u16,
    ctype: Option<String>,
    labels: String,
    body: Vec<u8>,
    mcp_sid: Option<String>,
}

struct St {
    /// the configuration the gateway started with. Fields that hot-reload are read from `live`, never from here.
    cfg: Config,
    /// phase 18: the hot-reloadable part of the configuration (routes, route policies, approvers, ...)
    live: RwLock<Arc<Live>>,
    mgmt: Mgmt,
    lim: Limits,
    gw: Gateway,
    rev: Option<RevGw>,
    engine: Engine,
    upstream: SocketAddr,
    audit_vk: VerifyingKey,
    admin_token: String,
    out: Mutex<AuditOut>,
    rate: Mutex<HashMap<String, (u64, u32)>>,
    unauth: Mutex<(u64, u32)>,
    nconns: AtomicUsize,
    stop: AtomicBool,
    m: Metrics,
    /// phase 21: bytes in and out, per route, per agent, latency
    traffic: crate::traffic::Traffic,
    tls: Option<Arc<rustls::ServerConfig>>,
    waf: Option<SocketAddr>,
    // phase 14
    txn: Option<crate::txn::Minter>,
    pins: Option<crate::mcp::PinStore>,
    mcp_sessions: crate::mcp::Sessions,
    tool_rate: crate::mcp::ToolRate,
    pdp: Option<crate::pdp::Pdp>,
    biscuit_root: Option<biscuit_auth::PublicKey>,
    wimse: Option<crate::wimse::Verifier>,
    anchor_tx: Mutex<Option<std::sync::mpsc::Sender<crate::audit::SignedCheckpoint>>>,
    anchors: Arc<Mutex<Vec<crate::tlog::Anchor>>>,
    receipt_sk: SigningKey,
    // phase 15: which agents this gateway has seen (for discovery / inventory joins)
    seen: Mutex<HashMap<String, Seen>>,
    // phase 16
    platform: Option<crate::platform::Platform>,
    clf: Option<crate::clf::Clf>,
    // v2
    projects: Option<crate::projects_gw::ProjGw>,
    /// M3: one log file (hash chain, checkpoints) per project
    paudit: Option<crate::project_audit::ProjectAudit>,
}

/// One agent as seen by this gateway: who it acts for, how it authenticated, from where, how often.
#[derive(Clone)]
struct Seen {
    human: String,
    kind: &'static str,
    first: u64,
    last: u64,
    requests: u64,
    peers: std::collections::BTreeSet<String>,
    // phase 18
    decisions: std::collections::BTreeMap<String, u64>,
    last_decision: String,
    last_route: String,
    session: [u8; 32],
}

/// Phase 18: the part of the configuration that can change while the gateway runs (`POST /v1/config/apply`).
/// Requests take one snapshot at their start, so a request never mixes two configurations.
struct Live {
    config: Config,
    version: String,
    policies: HashMap<String, RoutePolicy>,
}
impl Live {
    fn waf_mode<'a>(&'a self, r: &'a Route) -> &'a str {
        waf_mode(&self.config, r)
    }
}

/// Phase 18 management state (see mgmt.rs).
struct Mgmt {
    events: crate::mgmt::EventBus,
    blocks: crate::mgmt::Blocks,
    inbox: crate::mgmt::Inbox,
    viewer_token: RwLock<Option<String>>,
    config_path: RwLock<Option<String>>,
    streams: AtomicUsize,
    started: u64,
    apply: Mutex<()>,
    // phase 20
    releases: crate::mgmt::Releases,
    guard: Mutex<Option<crate::mgmt::Guard>>,
}

/// What one request was, for its event: filled in along the pipeline (one thread serves one connection).
#[derive(Default)]
struct EvCtx {
    public: bool,
    agent: String,
    human: String,
    route: String,
    decision: String,
    reason: String,
    approval_id: Option<String>,
    project: String,
}
thread_local! {
    static EV: std::cell::RefCell<EvCtx> = std::cell::RefCell::new(EvCtx::default());
}
fn ev(f: impl FnOnce(&mut EvCtx)) {
    EV.with(|c| f(&mut c.borrow_mut()));
}

pub const REDACTED: &str = "<redacted>";
/// Top-level configuration fields that `POST /v1/config/apply` may change without a restart. Inside `limits` only
/// `per_agent_rps`, inside `waf` only `default_mode`.
pub const RELOADABLE: &[&str] = &["routes", "route_policies", "approvers", "verbose_errors", "dlp", "limits.per_agent_rps", "waf.default_mode", "watch_only"];

/// The configuration as the API shows it: secrets replaced.
fn redacted(c: &Config) -> Value {
    let mut v = serde_json::to_value(c).unwrap();
    if v["nonce_store"]["password"].is_string() {
        v["nonce_store"]["password"] = json!(REDACTED);
    }
    v
}
pub fn config_version(c: &Config) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(redacted(c).to_string().as_bytes())[..12])
}

/// Everything a configuration's policy part turns into, checked without touching the network or any port.
struct Derived {
    approvers: HashMap<String, VerifyingKey>,
    policies: HashMap<String, RoutePolicy>,
    alt_aud: Vec<String>,
}

/// Validate the policy part of a configuration (routes, route policies, approvers, DLP, tiers). Shared by start and
/// by configuration apply, so both refuse exactly the same things.
fn validate_policy(cfg: &Config) -> Result<Derived, String> {
    for r in &cfg.routes {
        parse_effect(&r.effect).ok_or(format!("route {}: unknown effect {}", r.prefix, r.effect))?;
        let mode = waf_mode(cfg, r);
        if !matches!(mode, "off" | "monitor" | "enforce") {
            return Err(format!("route {}: unknown waf mode {mode}", r.prefix));
        }
        // a route that asks for a WAF with no WAF configured would silently go uninspected: refuse to start
        if mode != "off" && cfg.waf.is_none() {
            return Err(format!("route {}: waf mode {mode} but no waf section configured", r.prefix));
        }
    }
    let mut approvers = HashMap::new();
    for a in &cfg.approvers {
        if a.name.contains('/') {
            return Err(format!("approver {}: names have no '/' (project approvers are named <project>/<name>)", a.name));
        }
        approvers.insert(a.name.clone(), VerifyingKey::from_bytes(&unhex32(&a.pubkey)?).map_err(|e| format!("approver {}: {e}", a.name))?);
    }
    let mut policies = HashMap::new();
    let mut alt_aud = Vec::new();
    for p in &cfg.route_policies {
        if !cfg.routes.iter().any(|r| r.prefix == p.prefix) {
            return Err(format!("route_policies: no route with prefix {}", p.prefix));
        }
        if policies.insert(p.prefix.clone(), p.clone()).is_some() {
            return Err(format!("route_policies: prefix {} listed twice", p.prefix));
        }
        if let Some(m) = p.dlp.as_deref() {
            if !matches!(m, "off" | "monitor" | "redact" | "block") {
                return Err(format!("route {}: unknown dlp mode {m}", p.prefix));
            }
        }
        if let Some(mc) = &p.mcp {
            if !matches!(mc.pin_mode.as_str(), "tofu" | "strict") {
                return Err(format!("route {}: mcp.pin_mode must be tofu or strict", p.prefix));
            }
            for t in &mc.tools {
                if let Some(e) = &t.effect {
                    parse_effect(e).ok_or(format!("route {}: tool {}: unknown effect {e}", p.prefix, t.name))?;
                }
                for (k, a) in &t.args {
                    if let Some(pat) = &a.pattern {
                        regex::Regex::new(pat).map_err(|e| format!("route {}: tool {} arg {k}: {e}", p.prefix, t.name))?;
                    }
                }
            }
        }
        if let Some(a) = p.audience.clone().or_else(|| p.mcp.as_ref().and_then(|m| m.resource.clone())) {
            if a != cfg.aud && !alt_aud.contains(&a) {
                alt_aud.push(a);
            }
        }
        if p.pdp == Some(true) && cfg.pdp.is_none() {
            return Err(format!("route {}: pdp requested but no pdp section configured", p.prefix));
        }
    }
    if let Some(d) = &cfg.dlp {
        if !matches!(d.default_mode.as_str(), "off" | "monitor" | "redact" | "block") {
            return Err(format!("dlp.default_mode: unknown mode {}", d.default_mode));
        }
    }
    for p in &cfg.route_policies {
        if let Some(t) = p.allow_tiers.iter().find(|t| *t != "dpop" && *t != "bearer") {
            return Err(format!("route_policies {}: unknown tier {t}", p.prefix));
        }
    }
    Ok(Derived { approvers, policies, alt_aud })
}

/// Which restart-only fields differ between two configurations (empty: the change can be applied live).
fn restart_fields(old: &Config, new: &Config, old_d: &[String], new_d: &[String]) -> Vec<String> {
    let strip = |c: &Config| {
        let mut v = serde_json::to_value(c).unwrap();
        let m = v.as_object_mut().unwrap();
        for k in ["routes", "route_policies", "approvers", "verbose_errors", "dlp", "watch_only"] {
            m.remove(k);
        }
        if let Some(l) = m.get_mut("limits").and_then(|l| l.as_object_mut()) {
            l.remove("per_agent_rps");
        }
        if let Some(w) = m.get_mut("waf").and_then(|w| w.as_object_mut()) {
            w.remove("default_mode");
        }
        v
    };
    let (a, b) = (strip(old), strip(new));
    let mut out = Vec::new();
    for (k, va) in a.as_object().unwrap() {
        let vb = &b[k];
        if va != vb {
            match (va.as_object(), vb.as_object()) {
                (Some(x), Some(y)) => {
                    let mut keys: Vec<&String> = x.keys().chain(y.keys()).collect();
                    keys.sort();
                    keys.dedup();
                    for f in keys {
                        if x.get(f) != y.get(f) {
                            out.push(format!("{k}.{f}"));
                        }
                    }
                }
                _ => out.push(k.clone()),
            }
        }
    }
    // a route policy's audience is checked while the token is verified, before any route is known: new audiences
    // (and MCP routes on a gateway that had none, which need the pin store) take a restart
    let (mut x, mut y) = (old_d.to_vec(), new_d.to_vec());
    x.sort();
    y.sort();
    if x != y {
        out.push("route_policies (audiences)".into());
    }
    let mcp = |c: &Config| c.route_policies.iter().any(|p| p.mcp.is_some());
    if !mcp(old) && mcp(new) {
        out.push("route_policies (first MCP route)".into());
    }
    out
}

pub struct Server {
    pub addr: SocketAddr,
    pub admin_addr: SocketAddr,
    st: Arc<St>,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut d = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().min(b.len()) {
        d |= a[i] ^ b[i];
    }
    d == 0
}
fn parse_effect(s: &str) -> Option<Effect> {
    Some(match s {
        "read" => Effect::Read,
        "write_reversible" => Effect::WriteReversible,
        "write_irreversible" => Effect::WriteIrreversible,
        "money" => Effect::Money,
        _ => return None,
    })
}
fn waf_mode<'a>(cfg: &'a Config, r: &'a Route) -> &'a str {
    match (&r.waf, &cfg.waf) {
        (Some(m), _) => m.as_str(),
        (None, Some(w)) => w.default_mode.as_str(),
        (None, None) => "off",
    }
}
fn route_matches(prefix: &str, path: &str) -> bool {
    path == prefix || (path.starts_with(prefix) && (prefix.ends_with('/') || path.as_bytes()[prefix.len()] == b'/'))
}
fn safe_hdr(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| (0x21..=0x7e).contains(&c))
}
fn b64_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    B64.decode(s).ok()?.try_into().ok()
}
fn parse_approval(v: &str) -> Option<Approval> {
    let (b, s) = v.split_once('.')?;
    Some(Approval { body: B64.decode(b).ok()?, sig: B64.decode(s).ok()? })
}
pub(crate) fn tls_provider(kx: &str) -> Result<Arc<rustls::crypto::CryptoProvider>, String> {
    use rustls::NamedGroup;
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    match kx {
        "hybrid_preferred" => {}
        "hybrid_required" => p.kx_groups.retain(|g| g.name() == NamedGroup::X25519MLKEM768),
        "classical_only" => p.kx_groups.retain(|g| g.name() != NamedGroup::X25519MLKEM768),
        other => return Err(format!("unknown tls.kx {other}")),
    }
    Ok(Arc::new(p))
}

pub(crate) fn build_tls(t: &TlsCfg) -> Result<Arc<rustls::ServerConfig>, String> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let open = |p: &str| File::open(p).map(BufReader::new).map_err(|e| format!("{p}: {e}"));
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut open(&t.cert_file)?).collect::<Result<_, _>>().map_err(|e| format!("tls cert: {e}"))?;
    if certs.is_empty() {
        return Err("tls cert_file holds no certificate".into());
    }
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut open(&t.key_file)?).map_err(|e| format!("tls key: {e}"))?.ok_or("no private key in key_file")?;
    let provider = tls_provider(&t.kx)?;
    let b = rustls::ServerConfig::builder_with_provider(provider.clone()).with_protocol_versions(&[&rustls::version::TLS13]).map_err(|e| e.to_string())?;
    let cfg = if let Some(ca) = &t.client_ca_file {
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls_pemfile::certs(&mut open(ca)?) {
            roots.add(c.map_err(|e| format!("client ca: {e}"))?).map_err(|e| format!("client ca: {e}"))?;
        }
        let v = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build().map_err(|e| e.to_string())?;
        b.with_client_cert_verifier(v).with_single_cert(certs, key)
    } else {
        b.with_no_client_auth().with_single_cert(certs, key)
    }
    .map_err(|e| format!("tls: {e}"))?;
    Ok(Arc::new(cfg))
}

/// v2: an approval counts only from an approver of the agent's own project ("<project>/<name>"); an agent in no
/// project only takes the gateway's own approvers (names without '/').
fn approver_fits(a: &Approval, project: Option<&str>) -> bool {
    let Ok(b) = postcard::from_bytes::<crate::taint::ApprovalBody>(&a.body) else { return false };
    match project {
        Some(p) => b.approver.strip_prefix(p).is_some_and(|r| r.starts_with('/')),
        None => !b.approver.contains('/'),
    }
}

pub fn fnv32(s: &str) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

impl Server {
    pub fn start(cfg: Config, sec: Secrets) -> Result<Server, String> {
        if cfg.revocation.is_none() && !cfg.allow_no_revocation {
            return Err("revocation is not configured; set allow_no_revocation=true to run without it (NOT recommended)".into());
        }
        let Derived { approvers, policies, alt_aud } = validate_policy(&cfg)?;
        let waf = match &cfg.waf {
            Some(w) => {
                let a: SocketAddr = w.addr.parse().map_err(|e| format!("waf.addr: {e}"))?;
                if !a.ip().is_loopback() {
                    return Err("waf.addr must be loopback: the sidecar API has no authentication".into());
                }
                Some(a)
            }
            None => None,
        };
        let mut keys = vec![];
        for k in &cfg.service_keys {
            let vk = VerifyingKey::from_bytes(&unhex32(&k.pubkey)?).map_err(|e| format!("service key {}: {e}", k.kid))?;
            keys.push((k.kid, vk));
        }
        let admin_sa: SocketAddr = cfg.admin_listen.parse().map_err(|e| format!("admin_listen: {e}"))?;
        if !admin_sa.ip().is_loopback() && !cfg.allow_remote_admin {
            return Err("admin_listen is not a loopback address; set allow_remote_admin=true only behind a firewall".into());
        }
        let store: Arc<dyn NonceStore> = match cfg.nonce_store.kind.as_str() {
            "memory" => Arc::new(MemStore::default()),
            "redis" => Arc::new(RedisStore::new(&cfg.nonce_store.addr, cfg.nonce_store.password.clone(), &cfg.nonce_store.prefix, cfg.nonce_store.blackout_secs, cfg.nonce_store.timeout_ms)?),
            other => return Err(format!("unknown nonce_store.kind {other}")),
        };
        let tls = match &cfg.tls {
            Some(t) => Some(build_tls(t)?),
            None => None,
        };
        // ---- phase 14 sections: validated above (validate_policy); build the rest before binding any port
        let txn = match &cfg.txn {
            Some(t) => {
                let seed = unhex32(&std::fs::read_to_string(&t.key_file).map_err(|e| format!("txn.key_file: {e}"))?)?;
                if seed == sec.audit_sk {
                    return Err("txn key must differ from the audit key".into());
                }
                Some(crate::txn::Minter::new(&cfg.gw_id, &t.kid, SigningKey::from_bytes(&seed), t.ttl_secs)?)
            }
            None => None,
        };
        let any_mcp = cfg.route_policies.iter().any(|p| p.mcp.is_some());
        let pins = if any_mcp { Some(crate::mcp::PinStore::open(cfg.mcp.as_ref().and_then(|m| m.pin_file.clone()))?) } else { None };
        let pdp = match &cfg.pdp {
            Some(p) => Some(crate::pdp::Pdp::new(p)?),
            None => None,
        };
        let biscuit_root = match &cfg.delegation {
            Some(d) => {
                if d.max_depth > crate::delegation::MAX_DEPTH_LIMIT {
                    return Err(format!("delegation.max_depth must be <= {}", crate::delegation::MAX_DEPTH_LIMIT));
                }
                Some(crate::delegation::public_key(&unhex32(&d.root_pubkey)?)?)
            }
            None => None,
        };
        let wimse = match &cfg.wimse {
            Some(w) => Some(crate::wimse::Verifier::new(w.clone())?),
            None => None,
        };
        let anchorer = match &cfg.tlog {
            Some(t) => Some(crate::tlog::Anchorer::new(t.clone())?),
            None => None,
        };

        let mut gw = Gateway::new(&cfg.gw_id, &cfg.iss, &cfg.aud, &cfg.tenant, keys, store);
        gw.alt_aud = alt_aud;
        let rev = match &cfg.revocation {
            Some(rc) => {
                let list: Vec<String> = if rc.ra_addrs.is_empty() { vec![rc.ra_addr.clone()] } else { rc.ra_addrs.clone() };
                let mut ras: Vec<SocketAddr> = Vec::new();
                for a in &list {
                    ras.push(a.parse().map_err(|e| format!("revocation address {a}: {e}"))?);
                }
                let vk = VerifyingKey::from_bytes(&unhex32(&rc.ra_pubkey)?).map_err(|e| format!("ra_pubkey: {e}"))?;
                Some(RevGw::start_multi(fnv32(if cfg.replica_id.is_empty() { &cfg.gw_id } else { &cfg.replica_id }), ras, vk, Duration::from_millis(rc.stale_ms), false, true))
            }
            None => None,
        };
        if let Some(r) = &rev {
            let rc = r.clone();
            gw.oracle = Some(Arc::new(move |c| rc.check_identity(&c.agent, &c.human, &c.jti)));
        }
        // phase 16
        let platform = match &cfg.platform {
            Some(p) => Some(crate::platform::Platform::new(p)?),
            None => None,
        };
        let clf = match &cfg.classifier {
            Some(c) => Some(crate::clf::Clf::new(c).map_err(|e| format!("classifier: {e}"))?),
            None => None,
        };
        // ---- phase 18: management state. A blocks file that cannot be read stops the start (fail closed).
        let state_dir = if cfg.management.state_dir.is_empty() { cfg.audit_dir.clone() } else { cfg.management.state_dir.clone() };
        std::fs::create_dir_all(&state_dir).map_err(|e| format!("management.state_dir: {e}"))?;
        let mgmt = Mgmt {
            events: crate::mgmt::EventBus::new(cfg.management.event_buffer),
            blocks: crate::mgmt::Blocks::open(Some(std::path::Path::new(&state_dir).join("blocks.json")))?,
            inbox: crate::mgmt::Inbox::new(cfg.management.max_pending),
            viewer_token: RwLock::new(None),
            config_path: RwLock::new(None),
            streams: AtomicUsize::new(0),
            started: unix_now(),
            apply: Mutex::new(()),
            releases: crate::mgmt::Releases::open(std::path::Path::new(&state_dir).join("releases"), cfg.management.keep_releases)?,
            guard: Mutex::new(None),
        };
        if let Some(k) = &cfg.management.release_pubkey {
            unhex32(k).and_then(|k| VerifyingKey::from_bytes(&k).map_err(|e| e.to_string())).map_err(|e| format!("management.release_pubkey: {e}"))?;
        }
        // phase 20: the configuration this process starts with is a release too (unless it is the last one recorded)
        {
            let v = config_version(&cfg);
            if mgmt.releases.last().map(|r| r.version != v).unwrap_or(true) {
                let prev = mgmt.releases.last().map(|r| r.version);
                let rec = crate::mgmt::ReleaseRec { seq: 0, version: v, previous: prev, ts: unix_now(), actor: "config file".into(), source: "startup".into(), note: String::new(), signed_version: None, changes: Value::Null };
                mgmt.releases.record(&serde_json::to_value(&cfg).unwrap(), rec)?;
            }
        }
        let audit_sk = SigningKey::from_bytes(&sec.audit_sk);
        let receipt_sk = audit_sk.clone();
        let audit_vk = audit_sk.verifying_key();
        let mut log = Log::new(audit_sk, sec.mac_key);
        log.set_retain_all(false); // persisted records are dropped from memory (bounded memory for long runs)
        // v2: projects (signed bundles, verified again here; one that fails stops the start)
        let projects = match &cfg.projects {
            Some(p) => Some(crate::projects_gw::ProjGw::open(p)?),
            None => None,
        };
        let mut approvers = approvers;
        if let Some(pg) = &projects {
            approvers.extend(pg.approvers());
        }
        let paudit = match &projects {
            Some(_) => Some(crate::project_audit::ProjectAudit::open(&cfg.audit_dir, SigningKey::from_bytes(&sec.audit_sk), sec.mac_key, cfg.checkpoint_every)?),
            None => None,
        };
        let engine = Engine::new(approvers, sec.canary_key, log, sec.honey_key, Box::new(|_| Vec::new()));
        std::fs::create_dir_all(&cfg.audit_dir).map_err(|e| format!("audit_dir: {e}"))?;
        let open = |n: &str| OpenOptions::new().create(true).append(true).open(format!("{}/{}", cfg.audit_dir, n)).map_err(|e| format!("{n}: {e}"));
        let audit_path = format!("{}/audit.jsonl", cfg.audit_dir);
        let audit_file = open("audit.jsonl")?;
        let start_offset = audit_file.metadata().map(|m| m.len()).unwrap_or(0);
        let out = AuditOut { audit: audit_file, cps: open("checkpoints.jsonl")?, persisted: 0, last_cp: 0, own_cps: Vec::new(), audit_path, start_offset };
        let upstream: SocketAddr = cfg.upstream.parse().map_err(|e| format!("upstream: {e}"))?;
        let l = TcpListener::bind(&cfg.listen).map_err(|e| format!("listen: {e}"))?;
        let al = TcpListener::bind(&cfg.admin_listen).map_err(|e| format!("admin_listen: {e}"))?;
        let (addr, admin_addr) = (l.local_addr().unwrap(), al.local_addr().unwrap());
        let lim = Limits { max_request_line: 8192, max_header_bytes: cfg.limits.max_header_bytes, max_headers: 64, max_body: cfg.limits.max_body };
        let live = Live { version: config_version(&cfg), config: cfg.clone(), policies };
        let st = Arc::new(St {
            live: RwLock::new(Arc::new(live)),
            mgmt,
            lim,
            gw,
            rev,
            engine,
            upstream,
            audit_vk,
            admin_token: sec.admin_token,
            out: Mutex::new(out),
            rate: Mutex::new(HashMap::new()),
            unauth: Mutex::new((0, 0)),
            nconns: AtomicUsize::new(0),
            stop: AtomicBool::new(false),
            m: Metrics::default(),
            traffic: crate::traffic::Traffic::default(),
            tls,
            waf,
            txn,
            pins,
            mcp_sessions: crate::mcp::Sessions::default(),
            tool_rate: crate::mcp::ToolRate::default(),
            pdp,
            biscuit_root,
            wimse,
            anchor_tx: Mutex::new(None),
            anchors: Arc::new(Mutex::new(Vec::new())),
            receipt_sk,
            seen: Mutex::new(HashMap::new()),
            platform,
            clf,
            projects,
            paudit,
            cfg,
        });
        // transparency-log anchoring runs off the request path: checkpoints are queued, the newest is anchored
        if let Some(a) = anchorer {
            let (tx, rx) = std::sync::mpsc::channel::<crate::audit::SignedCheckpoint>();
            *st.anchor_tx.lock().unwrap() = Some(tx);
            let st2 = st.clone();
            let file = format!("{}/anchors.jsonl", st.cfg.audit_dir);
            thread::spawn(move || {
                while let Ok(mut cp) = rx.recv() {
                    while let Ok(newer) = rx.try_recv() {
                        cp = newer; // a later checkpoint covers every earlier one
                    }
                    match a.anchor(&a.statement(&st2.cfg.gw_id, &cp)) {
                        Ok(an) => {
                            st2.m.anchors_ok.fetch_add(1, SeqCst);
                            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&file) {
                                let _ = writeln!(f, "{}", serde_json::to_string(&an).unwrap());
                                let _ = f.sync_data();
                            }
                            st2.anchors.lock().unwrap().push(an);
                        }
                        Err(e) => {
                            st2.m.anchor_errors.fetch_add(1, SeqCst);
                            st2.engine.audit.lock().unwrap().append(unix_now(), "tlog", "anchor", &format!("error:{}", e.chars().take(80).collect::<String>()), b"");
                        }
                    }
                    if st2.stop.load(SeqCst) {
                        break;
                    }
                }
            });
        }
        for (listener, admin) in [(l, false), (al, true)] {
            let st = st.clone();
            thread::spawn(move || accept_loop(st, listener, admin));
        }
        Ok(Server { addr, admin_addr, st })
    }
    pub fn audit_vk(&self) -> VerifyingKey {
        self.st.audit_vk
    }
    pub fn open_connections(&self) -> usize {
        self.st.nconns.load(SeqCst)
    }
    pub fn registered_connections(&self) -> usize {
        self.st.rev.as_ref().map(|r| r.conn_count()).unwrap_or(0)
    }
    pub fn is_fenced(&self) -> bool {
        self.st.rev.as_ref().map(|r| r.is_fenced()).unwrap_or(false)
    }
    pub fn stop(&self) {
        self.st.stop.store(true, SeqCst);
        self.st.mgmt.events.wake_all();
        if let Some(r) = &self.st.rev {
            r.stop();
        }
        self.st.persist_audit(true);
    }
}

fn accept_loop(st: Arc<St>, l: TcpListener, admin: bool) {
    let _ = l.set_nonblocking(true);
    loop {
        if st.stop.load(SeqCst) {
            break;
        }
        match l.accept() {
            Ok((s, peer)) => {
                let _ = s.set_nonblocking(false);
                let st = st.clone();
                if admin {
                    thread::spawn(move || st.handle_admin(s));
                } else if st.nconns.load(SeqCst) >= st.cfg.limits.max_conns {
                    st.m.conns_rejected.fetch_add(1, SeqCst);
                    let mut s = s;
                    let _ = write_response(&mut s, 503, &[], b"{\"error\":\"too_many_connections\"}", false);
                } else {
                    st.nconns.fetch_add(1, SeqCst);
                    thread::spawn(move || {
                        st.serve_conn(s, peer);
                        st.nconns.fetch_sub(1, SeqCst);
                    });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(2)),
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}

impl St {
    // ---------------------------------------------------------------- connection loop
    fn serve_conn(&self, stream: TcpStream, peer: SocketAddr) {
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let Ok(raw) = stream.try_clone() else { return };
        match &self.tls {
            None => self.serve_io(stream, raw, peer),
            Some(cfg) => {
                let Ok(mut conn) = rustls::ServerConnection::new(cfg.clone()) else { return };
                let mut tcp = stream;
                let _ = raw.set_read_timeout(Some(Duration::from_millis(self.cfg.limits.header_timeout_ms)));
                while conn.is_handshaking() {
                    if conn.complete_io(&mut tcp).is_err() {
                        self.m.tls_failures.fetch_add(1, SeqCst);
                        let _ = raw.shutdown(Shutdown::Both);
                        return;
                    }
                }
                match conn.negotiated_key_exchange_group().map(|g| g.name()) {
                    Some(rustls::NamedGroup::X25519MLKEM768) => self.m.tls_hybrid.fetch_add(1, SeqCst),
                    _ => self.m.tls_classical.fetch_add(1, SeqCst),
                };
                self.serve_io(rustls::StreamOwned::new(conn, tcp), raw, peer);
            }
        }
    }

    /// `io` is the (possibly TLS-wrapped) byte stream; `raw` is the underlying socket, used for timeouts and so a
    /// revocation can kill the connection no matter what protocol runs on top.
    fn serve_io<S: Read + Write>(&self, io: S, raw: TcpStream, peer: SocketAddr) {
        let mut reader = BufReader::new(io);
        let mut bound: Option<Bound> = None;
        let mut n = 0usize;
        let simple = |w: &mut S, status: u16, e: &str| {
            let _ = write_response(w, status, &[("content-type".into(), "application/json".into())], format!("{{\"error\":\"{e}\"}}").as_bytes(), false);
        };
        loop {
            if n >= self.cfg.limits.max_requests_per_conn || self.stop.load(SeqCst) {
                break;
            }
            let t = if n == 0 { self.cfg.limits.header_timeout_ms } else { self.cfg.limits.idle_timeout_ms };
            let _ = raw.set_read_timeout(Some(Duration::from_millis(t)));
            let req = match read_request(&mut reader, &self.lim) {
                Ok(r) => r,
                Err(ParseErr::Eof) | Err(ParseErr::Io) => break,
                Err(ParseErr::Timeout) => {
                    // over TLS nothing can be written before the handshake completes, so just drop the connection
                    if n == 0 && self.tls.is_none() {
                        simple(reader.get_mut(), 408, "request_timeout");
                    }
                    break;
                }
                Err(ParseErr::Bad(why)) => {
                    self.m.bad_request.fetch_add(1, SeqCst);
                    self.audit_unauth(&peer, why.as_bytes(), &format!("deny:bad_request:{why}"));
                    simple(reader.get_mut(), 400, "bad_request");
                    break;
                }
                Err(ParseErr::HeaderTooLarge) => {
                    self.m.bad_request.fetch_add(1, SeqCst);
                    simple(reader.get_mut(), 431, "headers_too_large");
                    break;
                }
                Err(ParseErr::BodyTooLarge) => {
                    self.m.bad_request.fetch_add(1, SeqCst);
                    simple(reader.get_mut(), 413, "body_too_large");
                    break;
                }
            };
            n += 1;
            let keep = req.header("connection").map(|v| !v.eq_ignore_ascii_case("close")).unwrap_or(true);
            let resp = self.handle(&req, &peer, &mut bound, &raw);
            let ka = keep && !resp.close;
            if write_response(reader.get_mut(), resp.status, &resp.headers, &resp.body, ka).is_err() || !ka {
                break;
            }
        }
        if let (Some(b), Some(r)) = (&bound, &self.rev) {
            for id in &b.rids {
                r.unregister_conn(*id);
            }
        }
        let _ = raw.shutdown(Shutdown::Both);
    }

    // ---------------------------------------------------------------- audit helpers
    fn audit_unauth(&self, peer: &SocketAddr, detail: &[u8], decision: &str) {
        let now = unix_now();
        {
            let mut u = self.unauth.lock().unwrap();
            if u.0 != now {
                *u = (now, 0);
            }
            if u.1 >= 200 {
                self.m.unauth_audit_dropped.fetch_add(1, SeqCst);
                return;
            }
            u.1 += 1;
        }
        self.engine.audit.lock().unwrap().append(now, &format!("unauth:{}", peer.ip()), "auth", decision, detail);
        self.persist_audit(false);
    }

    fn persist_audit(&self, force_checkpoint: bool) {
        let mut out = self.out.lock().unwrap();
        let mut log = self.engine.audit.lock().unwrap();
        let n = log.len();
        let mut wrote = false;
        for r in log.pending_from(out.persisted) {
            let line = serde_json::to_string(r).unwrap();
            let _ = writeln!(out.audit, "{line}");
            wrote = true;
        }
        out.persisted = n;
        log.forget_through(n); // written (unbuffered File writes): no longer needed in memory
        let due = n - out.last_cp >= self.cfg.checkpoint_every || (force_checkpoint && n > out.last_cp);
        if due {
            let cp = log.checkpoint();
            let _ = writeln!(out.cps, "{}", serde_json::to_string(&cp).unwrap());
            out.own_cps.push(cp.clone());
            if let Some(tx) = self.anchor_tx.lock().unwrap().as_ref() {
                let _ = tx.send(cp.clone());
            }
            out.last_cp = n;
            let _ = out.audit.sync_data();
            let _ = out.cps.sync_data();
        } else if wrote {
            let _ = out.audit.flush();
        }
    }

    fn auth_fail(&self, peer: &SocketAddr, req: &Request, code: &str) -> Resp {
        self.m.auth_fail.fetch_add(1, SeqCst);
        self.audit_unauth(peer, req.target.as_bytes(), &format!("deny:{code}"));
        ev(|e| {
            if e.reason.is_empty() {
                e.reason = code.to_string();
            }
        });
        let v = if self.live().config.verbose_errors { json!({"error":"unauthorized","code":code}) } else { json!({"error":"unauthorized"}) };
        jr(401, v)
    }

    /// A per-second limit for any key (v2: per project, and per agent on one project route).
    fn rate_ok_key(&self, key: &str, lim: u32, now: u64) -> bool {
        let mut r = self.rate.lock().unwrap();
        if r.len() > 200_000 {
            r.retain(|_, v| v.0 == now);
        }
        let e = r.entry(key.to_string()).or_insert((now, 0));
        if e.0 != now {
            *e = (now, 0);
        }
        if e.1 >= lim {
            return false;
        }
        e.1 += 1;
        true
    }

    /// M3: write a record into a project's own log; a project checkpoint is also written into the gateway's log.
    #[allow(clippy::too_many_arguments)]
    fn project_audit(&self, project: &str, actor: &str, action: &str, decision: &str, detail: &[u8], force: bool) {
        let Some(pa) = &self.paudit else { return };
        if let Some(a) = pa.append(project, unix_now(), actor, action, decision, detail, force) {
            self.engine.audit.lock().unwrap().append(unix_now(), "projects", "project.checkpoint", &crate::project_audit::ProjectAudit::anchor_text(&a), b"");
        }
    }

    /// The gateway's own approvers plus every project's ("<project>/<name>").
    fn with_project_approvers(&self, mut a: HashMap<String, VerifyingKey>) -> HashMap<String, VerifyingKey> {
        if let Some(pg) = &self.projects {
            a.extend(pg.approvers());
        }
        a
    }

    fn rate_ok(&self, agent: &str, now: u64) -> bool {
        let lim = self.live().config.limits.per_agent_rps;
        if lim == 0 {
            return true;
        }
        let mut r = self.rate.lock().unwrap();
        let e = r.entry(agent.to_string()).or_insert((now, 0));
        if e.0 != now {
            *e = (now, 0);
        }
        if e.1 >= lim {
            return false;
        }
        e.1 += 1;
        true
    }

    // ---------------------------------------------------------------- the request pipeline
    fn handle(&self, req: &Request, peer: &SocketAddr, bound: &mut Option<Bound>, stream: &TcpStream) -> Resp {
        ev(|e| *e = EvCtx::default());
        let t0 = std::time::Instant::now();
        let mut r = self.handle_inner(req, peer, bound, stream);
        self.persist_audit(false);
        let b_in = crate::traffic::wire_size(req.method.len() + req.target.len() + 10, &req.headers, req.body.len());
        let b_out = crate::traffic::wire_size(17, &r.headers, r.body.len());
        self.publish_request(req, peer, &r, b_in, b_out, t0.elapsed().as_micros() as u64);
        if self.cfg.receipts {
            let decision = match r.status {
                200..=299 => "allow",
                401 => "unauthenticated",
                403 => "deny",
                429 => "rate_limited",
                _ => "error",
            };
            let rc = crate::tlog::Receipt {
                gw: self.cfg.gw_id.clone(),
                ts: unix_now(),
                req: crate::tlog::request_hash(&req.method, &req.target, &req.body),
                decision: decision.into(),
                status: r.status,
                audit_size: self.engine.audit.lock().unwrap().len() as u64,
            };
            r.headers.push(("x-aineb-receipt".into(), crate::tlog::sign_receipt(&self.receipt_sk, &rc)));
        }
        r
    }

    /// Phase 18: one event per request (not for the public documents), and the agent's decision counters.
    fn publish_request(&self, req: &Request, peer: &SocketAddr, r: &Resp, b_in: u64, b_out: u64, micros: u64) {
        let ctx = EV.with(|c| std::mem::take(&mut *c.borrow_mut()));
        if ctx.public {
            return;
        }
        let err = if r.status >= 400 { serde_json::from_slice::<Value>(&r.body).ok().and_then(|v| v["error"].as_str().map(String::from)) } else { None };
        let decision = if !ctx.decision.is_empty() {
            ctx.decision
        } else {
            match (r.status, err.as_deref()) {
                (200..=399, _) => "allow".into(),
                (401, _) => "unauthenticated".into(),
                (403, Some("approval_required")) => "approval_required".into(),
                (429, _) => "rate_limited".into(),
                (500..=599, _) => "error".into(),
                _ => "deny".into(),
            }
        };
        let reason = if !ctx.reason.is_empty() { ctx.reason } else { err.unwrap_or_else(|| "allowed".into()) };
        if !ctx.agent.is_empty() {
            if let Some(s) = self.seen.lock().unwrap().get_mut(&ctx.agent) {
                if s.decisions.len() < 32 || s.decisions.contains_key(&decision) {
                    *s.decisions.entry(decision.clone()).or_insert(0) += 1;
                }
                s.last_decision = decision.clone();
                s.last_route = ctx.route.clone();
            }
        }
        self.guard_count(r.status >= 500 || reason == "no_route");
        self.traffic.record(&ctx.agent, &ctx.human, &ctx.route, &decision, b_in, b_out, micros);
        // the path only: a query string can carry what DLP exists to stop
        let path: String = req.path().chars().take(512).collect();
        // M3: the project's own log gets one record per request (the full target only as a MAC)
        if !ctx.project.is_empty() {
            let what = format!("{decision} {} {} {} route={} human={} reason={}", r.status, req.method, path, ctx.route, ctx.human, reason.chars().take(200).collect::<String>());
            self.project_audit(&ctx.project, &ctx.agent, "request", &what, req.target.as_bytes(), false);
        }
        self.mgmt.events.publish(crate::mgmt::Event {
            ts: unix_now(),
            kind: "request".into(),
            decision,
            reason: reason.chars().take(200).collect(),
            status: r.status,
            agent: ctx.agent,
            human: ctx.human,
            method: req.method.chars().take(16).collect(),
            path,
            route: ctx.route,
            peer: peer.ip().to_string(),
            approval_id: ctx.approval_id,
            project: ctx.project,
            bytes_in: b_in,
            bytes_out: b_out,
            ms: Some((micros / 1000).min(u32::MAX as u64) as u32),
            ..Default::default()
        });
    }

    /// Phase 19 watch-only: record what would have been refused or held, and let the request continue. False when
    /// the gateway enforces (the caller refuses as usual).
    fn watching(&self, live: &Live, now: u64, sess: &[u8; 32], target: &str, kind: &str, reason: &str) -> bool {
        if !live.config.watch_only {
            return false;
        }
        self.m.watch_passed.fetch_add(1, SeqCst);
        self.engine.audit.lock().unwrap().append(now, &hex(&sess[..4]), "watch", &format!("{kind}:{reason}"), target.as_bytes());
        ev(|e| {
            if !e.decision.starts_with("would_") {
                e.decision = kind.into();
                e.reason = reason.into();
            }
        });
        true
    }

    /// Phase 20: count requests while a new configuration is watched; at least 20 requests with half or more failing
    /// (5xx, or refused because no route matches) put the previous release back, once.
    fn guard_count(&self, failed: bool) {
        let fire = {
            let mut g = self.mgmt.guard.lock().unwrap();
            let Some(x) = g.as_mut() else { return };
            if unix_now() > x.until {
                *g = None;
                return;
            }
            x.requests += 1;
            x.failures += failed as u64;
            if x.requests >= 20 && x.failures * 2 >= x.requests {
                g.take()
            } else {
                None
            }
        };
        if let Some(x) = fire {
            let Ok(_one) = self.mgmt.apply.try_lock() else { return };
            if self.live().version == x.version {
                let r = self.rollback_locked(&x.back_to.to_string(), &Value::Null, "auto-rollback", "auto_rollback");
                if r.status != 200 {
                    self.admin_event("auto-rollback", "release.auto_rollback_failed", &x.version, &String::from_utf8_lossy(&r.body));
                }
            }
        }
    }

    fn live(&self) -> Arc<Live> {
        self.live.read().unwrap().clone()
    }
    fn policy(&self, prefix: &str) -> Option<RoutePolicy> {
        self.live().policies.get(prefix).cloned()
    }

    /// 401 with an RFC 9728 pointer when the path belongs to an MCP route.
    fn auth_fail_p14(&self, peer: &SocketAddr, req: &Request, code: &str) -> Resp {
        let mut r = self.auth_fail(peer, req, code);
        let live = self.live();
        if let Some(route) = live.config.routes.iter().find(|r| route_matches(&r.prefix, req.path())) {
            if live.policies.get(&route.prefix).map(|p| p.mcp.is_some()).unwrap_or(false) {
                let base = self.cfg.mcp.as_ref().map(|m| m.public_base.clone()).unwrap_or_default();
                r.headers.push(("www-authenticate".into(), format!("Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource{}\"", route.prefix)));
            }
        }
        r
    }

    /// Unauthenticated, read-only documents: RFC 9728 metadata for MCP routes, and the transaction-token key set.
    fn public_doc(&self, req: &Request) -> Option<Resp> {
        if req.method != "GET" {
            return None;
        }
        let p = req.path();
        if p == "/.well-known/aineb/txn-jwks.json" {
            return Some(match &self.txn {
                Some(t) => jr(200, t.jwks()),
                None => jr(404, json!({"error": "not_found"})),
            });
        }
        let rest = p.strip_prefix("/.well-known/oauth-protected-resource")?;
        let pol = self.policy(rest)?;
        let mc = pol.mcp.as_ref()?;
        let g = self.cfg.mcp.clone().unwrap_or_default();
        let resource = mc.resource.clone().unwrap_or_else(|| format!("{}{}", g.public_base, rest));
        Some(jr(200, crate::mcp::resource_metadata(&resource, &g.authorization_servers)))
    }

    fn rpc_error(id: &Value, status: u16, code: &str, msg: &str) -> Resp {
        // MCP clients understand JSON-RPC errors; keep the AINEB code machine-readable in `data`
        jr(status, json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32001, "message": msg, "data": {"aineb": code}}}))
    }

    /// Step 1-2 for every credential kind. Exactly one kind per request.
    fn authenticate(&self, req: &Request, peer: &SocketAddr, now: u64) -> Result<Ident, Resp> {
        let az = req.header("authorization").map(|a| a.split(' ').next().unwrap_or(""));
        // phase 16: an OAuth access token counts as a credential only when platform agents are configured
        let platform = self.platform.is_some() && matches!(az, Some("Bearer") | Some("DPoP")) && req.header("workload-identity-token").is_none();
        let kinds = [req.header("x-agent-token").is_some(), req.header("x-agent-biscuit").is_some(), req.header("workload-identity-token").is_some(), platform];
        if kinds.iter().filter(|x| **x).count() > 1 {
            return Err(self.auth_fail_p14(peer, req, "MultipleCredentialKinds"));
        }
        let revoked = |agent: &str, human: &str, jti: &[u8; 16]| -> Option<Deny> {
            if self.gw.revoked.credentials.contains(jti) {
                return Some(Deny::RevokedCredential);
            }
            if self.gw.revoked.agents.contains(agent) {
                return Some(Deny::RevokedAgent);
            }
            if self.gw.revoked.humans.contains(human) {
                return Some(Deny::RevokedHuman);
            }
            self.rev.as_ref().and_then(|r| r.check_identity(agent, human, jti))
        };

        // ---- phase 16: platform (SaaS) agent, DPoP or bearer tier
        if kinds[3] {
            let p = self.platform.as_ref().unwrap();
            let (Some(az), true) = (req.single_header("authorization"), req.header("dpop").is_none() || req.single_header("dpop").is_some()) else {
                return Err(self.auth_fail_p14(peer, req, "DuplicateHeader"));
            };
            let (scheme, tok) = az.split_once(' ').unwrap_or((az, ""));
            let pi = p.authenticate(scheme, tok.trim(), req.single_header("dpop"), &req.method, &req.target, peer.ip(), now).map_err(|e| {
                self.m.platform_denied.fetch_add(1, SeqCst);
                self.auth_fail_p14(peer, req, &format!("Platform:{}", e.chars().take(60).collect::<String>()))
            })?;
            if pi.tenant != self.cfg.tenant {
                return Err(self.auth_fail_p14(peer, req, "Tenant"));
            }
            if let Some(d) = revoked(&pi.agent, &pi.human, &pi.cred) {
                return Err(self.auth_fail_p14(peer, req, &format!("{d:?}")));
            }
            if let Some((k, ttl)) = pi.proof_jti {
                match self.gw.store.insert_if_absent(k, now, ttl) {
                    Ok(true) => {}
                    Ok(false) => return Err(self.auth_fail_p14(peer, req, "Platform:DpopReplay")),
                    Err(_) => {
                        self.m.store_unavailable.fetch_add(1, SeqCst);
                        return Err(jr(503, json!({"error":"temporarily_unavailable"})));
                    }
                }
            }
            self.m.platform_requests.fetch_add(1, SeqCst);
            let kind = if pi.tier == "dpop" { "platform-dpop" } else { "platform-bearer" };
            return Ok(Ident { kind, regs: vec![(pi.agent.clone(), pi.cred)], agent: pi.agent, human: pi.human, tenant: pi.tenant, aud: self.cfg.aud.clone(), cnf: pi.sess, jti: pi.cred, chain: None, platform_tools: pi.tools });
        }

        // ---- WIMSE: WIT + WPT (no AINEB PoP headers)
        if kinds[2] {
            let Some(w) = &self.wimse else { return Err(self.auth_fail_p14(peer, req, "WimseNotConfigured")) };
            let (Some(wit), Some(az)) = (req.single_header("workload-identity-token"), req.single_header("authorization")) else {
                return Err(self.auth_fail_p14(peer, req, "WimseHeaders"));
            };
            let wl = w.verify(wit, az, &req.target, now).map_err(|e| {
                let code = format!("Wimse:{}", e.split(':').next().unwrap_or("error"));
                self.auth_fail_p14(peer, req, &code)
            })?;
            if let Some(d) = revoked(&wl.agent, &wl.human, &wl.cred_id) {
                return Err(self.auth_fail_p14(peer, req, &format!("{d:?}")));
            }
            match self.gw.store.insert_if_absent(wl.jti_key, now, wl.wpt_exp.saturating_sub(now) + crate::POP_SKEW_SECS) {
                Ok(true) => {}
                Ok(false) => return Err(self.auth_fail_p14(peer, req, "Replay")),
                Err(_) => {
                    self.m.store_unavailable.fetch_add(1, SeqCst);
                    return Err(jr(503, json!({"error":"temporarily_unavailable"})));
                }
            }
            self.m.wimse_requests.fetch_add(1, SeqCst);
            return Ok(Ident { kind: "wimse", regs: vec![(wl.agent.clone(), wl.cred_id)], agent: wl.agent, human: wl.human, tenant: self.cfg.tenant.clone(), aud: self.cfg.aud.clone(), cnf: wl.key, jti: wl.cred_id, chain: None, platform_tools: None });
        }

        // ---- AINEB proof-of-possession headers (token and Biscuit paths)
        let (Some(pop), Some(nonce), Some(ts)) = (req.single_header("x-aineb-pop"), req.single_header("x-aineb-nonce"), req.single_header("x-aineb-ts")) else {
            if kinds[0] || kinds[1] {
                if !kinds[1] {
                    let hdrs: Vec<(&str, &str)> = req.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                    if let Err(d) = extract_token(&hdrs) {
                        return Err(self.auth_fail_p14(peer, req, &format!("{d:?}")));
                    }
                }
                return Err(self.auth_fail_p14(peer, req, "MissingPopHeaders"));
            }
            return Err(self.auth_fail_p14(peer, req, "MissingToken"));
        };
        let (Some(pop_sig), Some(nonce), Ok(ts)) = (b64_fixed::<64>(pop), b64_fixed::<16>(nonce), ts.parse::<u64>()) else {
            return Err(self.auth_fail_p14(peer, req, "MalformedPopHeaders"));
        };

        // ---- Biscuit delegation chain
        if kinds[1] {
            let Some(root) = &self.biscuit_root else { return Err(self.auth_fail_p14(peer, req, "DelegationNotConfigured")) };
            let Some(tok) = req.single_header("x-agent-biscuit") else { return Err(self.auth_fail_p14(peer, req, "DuplicateHeader")) };
            let max = self.cfg.delegation.as_ref().map(|d| d.max_depth).unwrap_or(0);
            let (b, ch) = crate::delegation::verify_chain(tok, root, max).map_err(|_| self.auth_fail_p14(peer, req, "BadDelegation"))?;
            if ch.tenant != self.cfg.tenant {
                return Err(self.auth_fail_p14(peer, req, "Tenant"));
            }
            if ch.aud != self.cfg.aud && !self.gw.alt_aud.contains(&ch.aud) {
                return Err(self.auth_fail_p14(peer, req, "Audience"));
            }
            for (i, a) in ch.agents.iter().enumerate() {
                if let Some(d) = revoked(a, &ch.human, &ch.cred_ids[i]) {
                    return Err(self.auth_fail_p14(peer, req, &format!("{d:?}")));
                }
            }
            if now.abs_diff(ts) > crate::POP_SKEW_SECS {
                return Err(self.auth_fail_p14(peer, req, "Skew"));
            }
            let Ok(vk) = VerifyingKey::from_bytes(&ch.holder) else { return Err(self.auth_fail_p14(peer, req, "BadPop")) };
            if vk.verify_strict(&crate::pop_input(&req.method, &req.target, &self.cfg.gw_id, &req.body, &nonce, ts), &ed25519_dalek::Signature::from_bytes(&pop_sig)).is_err() {
                return Err(self.auth_fail_p14(peer, req, "BadPop"));
            }
            let mut key = [0u8; 48];
            key[..32].copy_from_slice(&ch.holder);
            key[32..].copy_from_slice(&nonce);
            match self.gw.store.insert_if_absent(key, now, crate::NONCE_TTL_SECS) {
                Ok(true) => {}
                Ok(false) => return Err(self.auth_fail_p14(peer, req, "Replay")),
                Err(_) => {
                    self.m.store_unavailable.fetch_add(1, SeqCst);
                    return Err(jr(503, json!({"error":"temporarily_unavailable"})));
                }
            }
            self.m.delegated_requests.fetch_add(1, SeqCst);
            let regs: Vec<(String, [u8; 16])> = ch.agents.iter().cloned().zip(ch.cred_ids.iter().copied()).collect();
            return Ok(Ident { kind: "biscuit", agent: ch.path_name(), human: ch.human.clone(), tenant: ch.tenant.clone(), aud: ch.aud.clone(), cnf: ch.holder, jti: *ch.cred_ids.last().unwrap(), regs, chain: Some((b, ch)), platform_tools: None });
        }

        // ---- AINEB token (phase 1-13 path, unchanged)
        let hdrs: Vec<(&str, &str)> = req.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let token = extract_token(&hdrs).map_err(|d| self.auth_fail_p14(peer, req, &format!("{d:?}")))?;
        let claims = match self.gw.verify(now, &Presented { token, pop_sig, nonce, ts, method: &req.method, path: &req.target, body: &req.body }) {
            Ok(c) => c,
            Err(Deny::StoreUnavailable) => {
                self.m.store_unavailable.fetch_add(1, SeqCst);
                self.audit_unauth(peer, req.target.as_bytes(), "deny:StoreUnavailable");
                return Err(jr(503, json!({"error":"temporarily_unavailable"})));
            }
            Err(d) => return Err(self.auth_fail_p14(peer, req, &format!("{d:?}"))),
        };
        Ok(Ident { kind: "aineb", regs: vec![(claims.agent.clone(), claims.jti)], agent: claims.agent, human: claims.human, tenant: claims.tenant, aud: claims.aud, cnf: claims.cnf, jti: claims.jti, chain: None, platform_tools: None })
    }

    fn handle_inner(&self, req: &Request, peer: &SocketAddr, bound: &mut Option<Bound>, stream: &TcpStream) -> Resp {
        self.m.requests.fetch_add(1, SeqCst);
        let now = unix_now();

        if let Some(r) = self.public_doc(req) {
            ev(|e| e.public = true);
            return r;
        }

        // 0. fail closed while cut off from the revocation authority
        if let Some(r) = &self.rev {
            if r.is_fenced() {
                self.m.fenced.fetch_add(1, SeqCst);
                let mut resp = jr(503, json!({"error":"fenced"}));
                resp.close = true;
                return resp;
            }
        }

        // 1-2. credentials, proof of possession, replay, revocation
        let id = match self.authenticate(req, peer, now) {
            Ok(i) => i,
            Err(r) => return r,
        };
        if !safe_hdr(&id.agent) || !safe_hdr(&id.human) {
            return self.auth_fail_p14(peer, req, "UnsafeIdentity");
        }
        ev(|e| {
            e.agent = id.agent.clone();
            e.human = id.human.clone();
        });
        // phase 18: an administrator's block, for every agent of a delegation chain, each credential, and the human
        if !self.mgmt.blocks.is_empty() {
            let mut hit: Option<&str> = None;
            for (a, jti) in &id.regs {
                if self.mgmt.blocks.check("agent", a, now).is_some() {
                    hit = Some("BlockedAgent");
                } else if self.mgmt.blocks.check("credential", &hex(jti), now).is_some() {
                    hit = Some("BlockedCredential");
                }
            }
            if hit.is_none() && self.mgmt.blocks.check("human", &id.human, now).is_some() {
                hit = Some("BlockedHuman");
            }
            if let Some(code) = hit {
                ev(|e| e.decision = "blocked".into());
                return self.auth_fail_p14(peer, req, code);
            }
        }
        // v2: the agent's project, from the agent ID the identity service signed (prefixes never overlap). Its
        // agents only ever see its own routes; agents in no project use the gateway's own routes, or are refused.
        let proj = match &self.projects {
            // platform (SaaS) agents have no SPIFFE ID: their configured project
            Some(pg) => match pg.for_agent(&id.agent).or_else(|| id.kind.starts_with("platform-").then(|| self.platform.as_ref().and_then(|p| p.project_of(&id.agent))).flatten().and_then(|pid| pg.get(&pid))) {
                Some(b) => Some(b),
                None if pg.refuse_unassigned => {
                    self.audit_unauth(peer, req.target.as_bytes(), "deny:NoProject");
                    ev(|e| e.reason = "no_project".into());
                    return jr(403, json!({"error":"no_project"}));
                }
                None => None,
            },
            None => None,
        };
        if let Some(p) = &proj {
            ev(|e| e.project = p.project.clone());
            if !p.active {
                self.audit_unauth(peer, req.target.as_bytes(), "deny:ProjectArchived");
                ev(|e| e.reason = "project_archived".into());
                return jr(403, json!({"error":"project_archived"}));
            }
            if !self.mgmt.blocks.is_empty() {
                let pid = &p.project;
                let mut hit = self.mgmt.blocks.check("project", pid, now).map(|_| "BlockedProject");
                for (a, _) in &id.regs {
                    if hit.is_none() && self.mgmt.blocks.check("project_agent", &format!("{pid} {a}"), now).is_some() {
                        hit = Some("BlockedAgentInProject");
                    }
                }
                if hit.is_none() && self.mgmt.blocks.check("project_human", &format!("{pid} {}", id.human), now).is_some() {
                    hit = Some("BlockedHumanInProject");
                }
                if let Some(code) = hit {
                    ev(|e| e.decision = "blocked".into());
                    return self.auth_fail(peer, req, code);
                }
            }
        }
        let sess = id.cnf;
        {
            let mut seen = self.seen.lock().unwrap();
            if seen.len() < 100_000 || seen.contains_key(&id.agent) {
                let e = seen.entry(id.agent.clone()).or_insert_with(|| Seen {
                    human: id.human.clone(),
                    kind: id.kind,
                    first: now,
                    last: now,
                    requests: 0,
                    peers: Default::default(),
                    decisions: Default::default(),
                    last_decision: String::new(),
                    last_route: String::new(),
                    session: sess,
                });
                e.last = now;
                e.requests += 1;
                e.session = sess;
                e.human = id.human.clone();
                if e.peers.len() < 16 {
                    e.peers.insert(peer.ip().to_string());
                }
            }
        }

        // 3. a connection belongs to ONE agent+human for its whole life, and is registered so a revocation can kill it.
        //    A delegated caller is registered once per hop, so revoking any agent above it cuts this connection too.
        match bound {
            None => {
                let mut rids = Vec::new();
                if let Some(r) = &self.rev {
                    for (agent, jti) in &id.regs {
                        match r.register_conn(agent, &id.human, *jti, stream) {
                            Ok(x) => rids.push(x),
                            Err(_) => {
                                for x in &rids {
                                    r.unregister_conn(*x);
                                }
                                return jr(500, json!({"error":"internal"}));
                            }
                        }
                    }
                    // re-check after registering: closes the race with a revocation applied in between
                    for (agent, jti) in &id.regs {
                        if let Some(d) = r.check_identity(agent, &id.human, jti) {
                            for x in &rids {
                                r.unregister_conn(*x);
                            }
                            return self.auth_fail_p14(peer, req, &format!("{d:?}"));
                        }
                    }
                }
                *bound = Some(Bound { agent: id.agent.clone(), human: id.human.clone(), rids });
            }
            Some(b) => {
                if b.agent != id.agent || b.human != id.human {
                    let mut r = self.auth_fail_p14(peer, req, "ConnectionIdentityMismatch");
                    r.close = true;
                    return r;
                }
                if let Some(r) = &self.rev {
                    if b.rids.len() == id.regs.len() {
                        for (x, (_, jti)) in b.rids.iter().zip(id.regs.iter()) {
                            r.set_conn_jti(*x, *jti);
                        }
                    }
                }
            }
        }

        // 4. per-agent rate limit
        if !self.rate_ok(&id.agent, now) {
            self.m.rate_limited.fetch_add(1, SeqCst);
            return jr(429, json!({"error":"rate_limited"}));
        }

        if let Some(p) = &proj {
            if !self.rate_ok_key(&format!("p|{}", p.project), p.rate_per_project, now) {
                self.m.rate_limited.fetch_add(1, SeqCst);
                return jr(429, json!({"error":"rate_limited","scope":"project"}));
            }
        }

        // 5. route (default deny). A project's agent is matched against its project's routes only.
        let live = self.live();
        let fallback;
        let proj_route_cfg;
        let proj_route: Option<&crate::projects::ProjectRoute> = match &proj {
            Some(p) => match p.routes.iter().find(|r| route_matches(&r.prefix, req.path()) && r.methods.iter().any(|m| *m == req.method)) {
                Some(r) => Some(r),
                None => {
                    self.m.no_route.fetch_add(1, SeqCst);
                    self.engine.audit.lock().unwrap().append(now, &hex(&sess[..4]), "route", &format!("deny:no_route:{}", p.project), req.target.as_bytes());
                    return jr(404, json!({"error":"no_route"}));
                }
            },
            None => None,
        };
        let mut proj_force = false;
        if let (Some(p), Some(r)) = (&proj, proj_route) {
            if !self.rate_ok_key(&format!("r|{}|{}|{}", p.project, r.prefix, id.agent), r.rate_per_agent, now) {
                self.m.rate_limited.fetch_add(1, SeqCst);
                return jr(429, json!({"error":"rate_limited","scope":"route"}));
            }
            match r.rule {
                crate::projects::Decision::Deny => {
                    self.m.deny.fetch_add(1, SeqCst);
                    self.engine.audit.lock().unwrap().append(now, &hex(&sess[..4]), "route", &format!("deny:route_rule:{}", p.project), req.target.as_bytes());
                    ev(|e| e.route = r.prefix.clone());
                    return jr(403, json!({"error":"route_denied"}));
                }
                crate::projects::Decision::NeedsApproval => proj_force = true,
                crate::projects::Decision::Allow => {}
            }
        }
        let route = if let Some(r) = proj_route {
            let effect = match r.effect {
                crate::projects::Effect::Read => "read",
                crate::projects::Effect::WriteReversible => "write_reversible",
                crate::projects::Effect::WriteIrreversible => "write_irreversible",
                crate::projects::Effect::Money => "money",
            };
            let waf = match r.waf {
                crate::projects::WafMode::Off => "off",
                crate::projects::WafMode::Monitor => "monitor",
                crate::projects::WafMode::Enforce => "enforce",
            };
            proj_route_cfg = Route { prefix: r.prefix.clone(), methods: r.methods.clone(), effect: effect.into(), response_untrusted: r.response_untrusted, response_sensitive: false, plant_canary: false, waf: Some(waf.into()) };
            &proj_route_cfg
        } else {
            match live.config.routes.iter().find(|r| route_matches(&r.prefix, req.path()) && (r.methods.is_empty() || r.methods.iter().any(|m| *m == req.method))) {
            Some(r) => r,
            None => {
                self.m.no_route.fetch_add(1, SeqCst);
                self.engine.audit.lock().unwrap().append(now, &hex(&sess[..4]), "route", "deny:no_route", req.target.as_bytes());
                if !self.watching(&live, now, &sess, &req.target, "would_deny", "no_route") {
                    return jr(404, json!({"error":"no_route"}));
                }
                // watch-only: an unlisted destination is treated as a plain read, so its traffic can be seen
                fallback = Route { prefix: "/".into(), methods: vec![], effect: "read".into(), response_untrusted: false, response_sensitive: false, plant_canary: false, waf: Some("off".into()) };
                &fallback
            }
            }
        };
        ev(|e| e.route = route.prefix.clone());
        let mut effect = parse_effect(&route.effect).unwrap();
        // a project route has no gateway policy of its own; it admits platform agents only on the tiers it lists
        let pol = match proj_route {
            Some(r) => RoutePolicy { allow_tiers: r.platform_tiers.clone(), ..RoutePolicy::default() },
            None if proj.is_some() => RoutePolicy::default(),
            None => live.policies.get(&route.prefix).cloned().unwrap_or_default(),
        };
        let audit = |action: &str, what: String| {
            self.engine.audit.lock().unwrap().append(now, &hex(&sess[..4]), action, &what, req.target.as_bytes());
        };

        // 5a. per-resource audience (RFC 8707 style): every route accepts exactly one audience — its own resource if it
        //     names one, else the gateway's — so a token minted for one resource does not work at any other route
        if id.kind != "wimse" && !id.kind.starts_with("platform-") {
            let want = pol.audience.clone().or_else(|| pol.mcp.as_ref().and_then(|m| m.resource.clone())).unwrap_or_else(|| self.cfg.aud.clone());
            if id.aud != want {
                return self.auth_fail_p14(peer, req, "AudienceMismatch");
            }
        }

        // 5a'. phase 16: platform agents only on routes that admit their tier; their own rate; the session starts
        //      tainted (the gateway cannot see what the agent read inside the platform)
        if let Some(tier) = id.kind.strip_prefix("platform-") {
            if !pol.allow_tiers.iter().any(|t| t == tier) {
                self.m.platform_denied.fetch_add(1, SeqCst);
                audit("platform", format!("deny:tier_not_allowed:{tier}"));
                return jr(403, json!({"error":"tier_not_allowed","tier":tier}));
            }
            let per_min = self.platform.as_ref().map(|p| p.rate_per_min).unwrap_or(60);
            if !self.tool_rate.allow(&id.agent, "#platform", per_min, now) {
                self.m.rate_limited.fetch_add(1, SeqCst);
                return jr(429, json!({"error":"rate_limited"}));
            }
            if !self.engine.session_snapshot(&sess).untrusted_seen {
                self.engine.on_tool_response(sess, true, false, now);
            }
        }

        // 5b. WAF (Coraza + OWASP CRS) on authenticated requests only. enforce: block, and fail closed if the WAF
        //     cannot answer. monitor: record what it would block, never block.
        let mode = live.waf_mode(route);
        if mode != "off" {
            let verdict = self.waf_check(req, peer);
            match (mode, verdict) {
                ("enforce", Ok(Some((status, rule)))) => {
                    self.m.waf_blocked.fetch_add(1, SeqCst);
                    audit("waf", format!("block:{rule}"));
                    if !self.watching(&live, now, &sess, &req.target, "would_deny", "waf_blocked") {
                        return jr(status, json!({"error":"waf_blocked","rule_id":rule}));
                    }
                }
                ("enforce", Err(why)) => {
                    self.m.waf_errors.fetch_add(1, SeqCst);
                    audit("waf", format!("error:{why}"));
                    if !self.watching(&live, now, &sess, &req.target, "would_deny", "waf_unavailable") {
                        return jr(503, json!({"error":"waf_unavailable"}));
                    }
                }
                (_, Ok(Some((_, rule)))) => {
                    self.m.waf_would_block.fetch_add(1, SeqCst);
                    audit("waf", format!("would_block:{rule}"));
                }
                (_, Err(why)) => {
                    self.m.waf_errors.fetch_add(1, SeqCst);
                    audit("waf", format!("monitor_error:{why}"));
                }
                (_, Ok(None)) => {}
            }
        }

        // 5c. MCP: per-tool rules, pins, session binding, per-tool circuit breaker
        let mut mcp_call: Option<crate::mcp::Call> = None;
        let mut force_approval = false;
        if let (Some(mc), "POST") = (&pol.mcp, req.method.as_str()) {
            if let Some(sid) = req.header("mcp-session-id") {
                if req.single_header("mcp-session-id").is_none() {
                    return Self::rpc_error(&Value::Null, 400, "mcp_session_header", "duplicate Mcp-Session-Id");
                }
                if let Err(crate::mcp::Refusal(code, why)) = self.mcp_sessions.check(sid, &sess) {
                    self.m.mcp_denied.fetch_add(1, SeqCst);
                    audit("mcp", format!("deny:{code}"));
                    return Self::rpc_error(&Value::Null, 403, code, &why);
                }
            }
            match crate::mcp::check_request(&req.body, mc) {
                Err(crate::mcp::Refusal(code, why)) => {
                    self.m.mcp_denied.fetch_add(1, SeqCst);
                    audit("mcp", format!("deny:{code}"));
                    return Self::rpc_error(&Value::Null, 403, code, &why);
                }
                Ok(call) => {
                    if let crate::mcp::Call::Tool { name, effect: te, approval, id: rid, .. } = &call {
                        if let Err(crate::mcp::Refusal(code, why)) = crate::mcp::call_pinned(&route.prefix, name, mc, self.pins.as_ref().unwrap()) {
                            self.m.mcp_denied.fetch_add(1, SeqCst);
                            audit("mcp", format!("deny:{code}:{name}"));
                            return Self::rpc_error(rid, 403, code, &why);
                        }
                        let per_min = mc.tools.iter().find(|t| &t.name == name).map(|t| t.max_per_minute).unwrap_or(0);
                        if !self.tool_rate.allow(&id.agent, name, per_min, now) {
                            self.m.rate_limited.fetch_add(1, SeqCst);
                            audit("mcp", format!("deny:tool_rate:{name}"));
                            return Self::rpc_error(rid, 429, "tool_rate_limited", "per-tool call limit reached");
                        }
                        if let Some(e) = te {
                            effect = parse_effect(e).unwrap();
                        }
                        force_approval = *approval;
                    }
                    mcp_call = Some(call);
                }
            }
        }
        let tool = match &mcp_call {
            Some(crate::mcp::Call::Tool { name, .. }) => Some(name.clone()),
            _ => None,
        };
        let mcp_meta = matches!(&mcp_call, Some(crate::mcp::Call::Other { .. }));
        if let (Some(list), Some(t)) = (&id.platform_tools, &tool) {
            if !list.iter().any(|x| x == t) {
                self.m.platform_denied.fetch_add(1, SeqCst);
                audit("platform", format!("deny:tool:{t}"));
                return Self::rpc_error(&Value::Null, 403, "platform_tool_not_allowed", "this platform agent may not call this tool");
            }
        }

        // 5d. delegated callers: the Biscuit chain must allow this exact operation now
        if let Some((b, _)) = &id.chain {
            let op = match &mcp_call {
                Some(crate::mcp::Call::Tool { .. }) => "tools/call".to_string(),
                Some(crate::mcp::Call::Other { method, .. }) => method.clone(),
                None => req.method.clone(),
            };
            if let Err(e) = crate::delegation::authorize(b, &op, req.path(), tool.as_deref(), mcp_meta, now) {
                audit("delegation", "deny:not_authorized".into());
                let _ = e;
                if !self.watching(&live, now, &sess, &req.target, "would_deny", "delegation_denied") {
                    self.m.deny.fetch_add(1, SeqCst);
                    return jr(403, json!({"error":"delegation_denied"}));
                }
            }
        }

        // 5e. policy decision point (AuthZEN or Cedar). Any error is a denial.
        if let Some(p) = &self.pdp {
            if pol.pdp.unwrap_or(true) {
                let snap = self.engine.session_snapshot(&sess);
                let q = crate::pdp::Query {
                    agent: id.agent.clone(),
                    human: id.human.clone(),
                    tenant: id.tenant.clone(),
                    action: if tool.is_some() { "tools/call".into() } else { req.method.clone() },
                    resource_type: if tool.is_some() { "Tool" } else { "Route" },
                    resource: tool.clone().unwrap_or_else(|| route.prefix.clone()),
                    method: req.method.clone(),
                    path: req.path().to_string(),
                    untrusted: snap.untrusted_seen,
                    sensitive: snap.sensitive_seen,
                    delegation_depth: id.chain.as_ref().map(|(_, c)| c.depth() as u64).unwrap_or(0),
                };
                match p.decide(&q) {
                    Ok(true) => {}
                    Ok(false) => {
                        self.m.pdp_denied.fetch_add(1, SeqCst);
                        audit("pdp", "deny".into());
                        if !self.watching(&live, now, &sess, &req.target, "would_deny", "pdp_denied") {
                            return jr(403, json!({"error":"pdp_denied"}));
                        }
                    }
                    Err(e) => {
                        self.m.pdp_errors.fetch_add(1, SeqCst);
                        audit("pdp", format!("error:{}", e.chars().take(60).collect::<String>()));
                        if !self.watching(&live, now, &sess, &req.target, "would_deny", "pdp_unavailable") {
                            return jr(403, json!({"error":"pdp_unavailable"}));
                        }
                    }
                }
            }
        }

        // 5f. outbound data-loss prevention on the URL and body
        let mut body_out = req.body.clone();
        let mut dlp_mode = pol.dlp.clone().or_else(|| live.config.dlp.as_ref().map(|d| d.default_mode.clone())).unwrap_or_else(|| "off".into());
        if id.kind.starts_with("platform-") && (dlp_mode == "off" || dlp_mode == "monitor") {
            dlp_mode = "block".into(); // platform agents: at least block
        }
        if dlp_mode != "off" {
            let entropy = live.config.dlp.as_ref().map(|d| d.entropy).unwrap_or(false);
            let text = String::from_utf8_lossy(&req.body).into_owned();
            let in_url: Vec<crate::dlp::Hit> = crate::dlp::scan_secrets(&req.target, false).into_iter().filter(|h| h.severity == crate::dlp::Severity::High).collect();
            let in_body = crate::dlp::scan_secrets(&text, entropy);
            let high: Vec<&'static str> = in_url.iter().chain(in_body.iter()).filter(|h| h.severity == crate::dlp::Severity::High).map(|h| h.rule).collect();
            let low: Vec<&'static str> = in_body.iter().filter(|h| h.severity == crate::dlp::Severity::Low).map(|h| h.rule).collect();
            if !low.is_empty() {
                audit("dlp", format!("low:{}", low.join(",")));
            }
            if !high.is_empty() {
                let rules = high.join(",");
                match dlp_mode.as_str() {
                    "monitor" => {
                        self.m.dlp_monitored.fetch_add(1, SeqCst);
                        audit("dlp", format!("would_block:{rules}"));
                    }
                    "redact" if in_url.is_empty() && std::str::from_utf8(&req.body).is_ok() => match crate::dlp::redact(&text, &in_body) {
                        Some(r) => {
                            self.m.dlp_redacted.fetch_add(1, SeqCst);
                            audit("dlp", format!("redact:{rules}"));
                            body_out = r.into_bytes();
                        }
                        None => {
                            self.m.dlp_blocked.fetch_add(1, SeqCst);
                            audit("dlp", format!("block:{rules}"));
                            if !self.watching(&live, now, &sess, &req.target, "would_deny", "dlp_blocked") {
                                return jr(403, json!({"error":"dlp_blocked","rules":high}));
                            }
                        }
                    },
                    _ => {
                        self.m.dlp_blocked.fetch_add(1, SeqCst);
                        audit("dlp", format!("block:{rules}"));
                        if !self.watching(&live, now, &sess, &req.target, "would_deny", "dlp_blocked") {
                            return jr(403, json!({"error":"dlp_blocked","rules":high}));
                        }
                    }
                }
            }
        }

        // 6. approval header (optional)
        let approval = match req.single_header("x-aineb-approval") {
            Some(v) => match parse_approval(v) {
                Some(a) => Some(a),
                None => return jr(400, json!({"error":"bad_approval"})),
            },
            None => {
                if req.header("x-aineb-approval").is_some() {
                    return jr(400, json!({"error":"bad_approval"}));
                }
                None
            }
        };

        // v2: an approval only counts from an approver of the agent's own project ("<project>/<name>"); agents in no
        //     project only take the gateway's own approvers
        if let Some(a) = &approval {
            if !approver_fits(a, proj.as_ref().map(|p| p.project.as_str())) {
                self.m.deny.fetch_add(1, SeqCst);
                audit("stepup", "rejected:approver_not_in_project".into());
                return jr(403, json!({"error":"approval_wrong_project"}));
            }
        }

        // 7. policy engine: canary scan, taint rules, step-up approval, honeypot sink. The action is the request as
        //    the agent signed it (approvals bind to that), not the redacted body.
        let action = Action { method: req.method.clone(), path: req.target.clone(), body: req.body.clone(), effect };
        // phase 18: an approver's decision from the inbox, for exactly this action, session and taint state. A stored
        // approval is the approver's own signature and goes through the same check (and single-use nonce) as one the
        // agent attaches; a denial refuses before the engine runs.
        let ah = action_hash(&action);
        let epoch = self.engine.session_snapshot(&sess).taint_epoch;
        let mut inbox_used: Option<String> = None;
        let approval = match approval {
            Some(a) => Some(a),
            None => {
                if let Some(id) = self.mgmt.inbox.denied_for(&sess, &ah, epoch) {
                    audit("stepup", format!("denied_in_inbox:{id}"));
                    ev(|e| e.approval_id = Some(id.clone()));
                    if !self.watching(&live, now, &sess, &req.target, "would_hold", "approval_denied") {
                        self.m.deny.fetch_add(1, SeqCst);
                        return jr(403, json!({"error":"approval_denied","approval_id":id}));
                    }
                }
                match self.mgmt.inbox.approved_for(&sess, &ah, epoch, now).filter(|(_, a)| approver_fits(a, proj.as_ref().map(|p| p.project.as_str()))) {
                    Some((id, a)) => {
                        inbox_used = Some(id);
                        Some(a)
                    }
                    None => None,
                }
            }
        };
        let out = self.engine.authorize_with(sess, &action, approval.as_ref(), now, force_approval || proj_force);
        if let Some(id) = &inbox_used {
            let ok = out.decision == Decision::Allow && out.forwarded;
            self.mgmt.inbox.finish(id, ok, &out.reason);
            ev(|e| e.approval_id = Some(id.clone()));
        }
        match out.decision {
            Decision::Allow if out.forwarded => {
                ev(|e| {
                    if !e.decision.starts_with("would_") {
                        e.reason = out.reason.clone();
                    }
                });
            }
            Decision::Sink if self.watching(&live, now, &sess, &req.target, "would_deny", "quarantined") => {}
            Decision::StepUp if self.watching(&live, now, &sess, &req.target, "would_hold", "approval_required") => {}
            Decision::Deny if self.watching(&live, now, &sess, &req.target, "would_deny", "denied") => {}
            Decision::Sink => {
                self.m.sink.fetch_add(1, SeqCst);
                ev(|e| {
                    e.decision = "sink".into();
                    e.reason = "quarantined".into();
                });
                return Resp { status: 200, headers: vec![("content-type".into(), "application/json".into())], body: out.response, close: false };
            }
            Decision::StepUp => {
                self.m.stepup.fetch_add(1, SeqCst);
                let snap = self.engine.session_snapshot(&sess);
                let mut v = json!({"error":"approval_required","reason":out.reason,"action_hash":hex(&ah),"session":hex(&sess),"taint_epoch":snap.taint_epoch});
                // what the approver is shown comes from the gateway's own parse of the call, never from agent text
                let (mut tool_name, mut tool_args) = (None, None);
                if let Some(crate::mcp::Call::Tool { name, args, .. }) = &mcp_call {
                    v["tool"] = json!(name);
                    v["arguments"] = args.clone();
                    tool_name = Some(name.clone());
                    tool_args = Some(args.clone());
                }
                // phase 18: put it in the approvals inbox (one entry per action, session and taint state)
                {
                    use sha2::{Digest, Sha256};
                    let p = crate::mgmt::Pending {
                        id: String::new(),
                        created: now,
                        expires: now + self.cfg.management.approval_ttl_secs,
                        status: String::new(),
                        agent: id.agent.clone(),
                        human: id.human.clone(),
                        project: proj.as_ref().map(|p| p.project.clone()),
                        method: req.method.clone(),
                        path: req.target.clone(),
                        route: route.prefix.clone(),
                        effect: route.effect.clone(),
                        tool: tool_name,
                        arguments: tool_args,
                        body_preview: String::from_utf8_lossy(&req.body[..req.body.len().min(2048)]).into_owned(),
                        body_len: req.body.len(),
                        body_sha256: hex(&Sha256::digest(&req.body)),
                        session: hex(&sess),
                        action_hash: hex(&ah),
                        taint_epoch: snap.taint_epoch,
                        decided_by: None,
                        decided_at: None,
                        note: None,
                    };
                    if let Some(aid) = self.mgmt.inbox.record(p, sess, ah, now) {
                        v["approval_id"] = json!(aid);
                        ev(|e| e.approval_id = Some(aid));
                    }
                }
                return jr(403, v);
            }
            _ => {
                self.m.deny.fetch_add(1, SeqCst);
                return jr(403, json!({"error":"denied"}));
            }
        }

        // 8. forward to the real upstream
        self.m.allowed.fetch_add(1, SeqCst);
        let scope = match &tool {
            Some(t) => format!("tools/call:{t}"),
            None => route.effect.clone(),
        };
        let up = match self.forward(req, &body_out, &id, &sess, &pol, &scope, pol.mcp.is_some(), now, proj_route) {
            Ok(u) => u,
            Err(why) => {
                self.m.upstream_err.fetch_add(1, SeqCst);
                audit("upstream", format!("error:{why}"));
                if why == "upstream_refused" {
                    return jr(502, json!({"error":"upstream_refused"}));
                }
                return jr(502, json!({"error":"upstream_error"}));
            }
        };

        // 9. MCP tools/list: show the agent only what it may call, pinned and unpoisoned
        let mut body = up.body;
        let ctype = up.ctype.unwrap_or_else(|| "application/octet-stream".into());
        if let (Some(mc), Some(crate::mcp::Call::Other { method, .. })) = (&pol.mcp, &mcp_call) {
            if method == "tools/list" && (200..300).contains(&up.status) {
                match crate::mcp::filter_tools_list(&body, &ctype, &route.prefix, mc, self.pins.as_ref().unwrap()) {
                    Ok((b, rep)) => {
                        body = b;
                        let hidden = rep.hidden_not_allowed.len() + rep.hidden_changed.len() + rep.hidden_poisoned.len() + rep.hidden_unpinned.len();
                        self.m.mcp_tools_hidden.fetch_add(hidden as u64, SeqCst);
                        self.m.mcp_pin_changes.fetch_add(rep.hidden_changed.len() as u64, SeqCst);
                        for t in &rep.newly_pinned {
                            audit("mcp.pin", format!("new:{t}"));
                        }
                        for (t, _, h) in &rep.hidden_changed {
                            audit("mcp.pin", format!("changed:{t}:{}", &h[..16]));
                        }
                        for (t, why) in &rep.hidden_poisoned {
                            audit("mcp.pin", format!("poisoned:{t}:{}", why.join(",")));
                        }
                    }
                    Err(why) => {
                        self.m.upstream_err.fetch_add(1, SeqCst);
                        audit("mcp", format!("error:tools_list:{why}"));
                        return jr(502, json!({"error":"upstream_error"}));
                    }
                }
            }
        }

        // 10. label the response (taint): route labels, upstream labels, and what the scanners find in the content
        let labels = up.labels.to_ascii_lowercase();
        let mut untrusted = route.response_untrusted || labels.contains("untrusted");
        let mut sensitive = route.response_sensitive || labels.contains("sensitive");
        let inspect = id.kind.starts_with("platform-") || pol.inspect_response.unwrap_or(pol.mcp.is_some() || live.config.dlp.as_ref().map(|d| d.inspect_responses).unwrap_or(false));
        let mut extra_headers: Vec<(String, String)> = Vec::new();
        if inspect && !body.is_empty() {
            let text = crate::mcp::result_text(&body);
            let inj: Vec<&'static str> = crate::dlp::scan_injection(&text).into_iter().filter(|h| h.severity == crate::dlp::Severity::High).map(|h| h.rule).collect();
            let sec: Vec<&'static str> = crate::dlp::scan_secrets(&text, false).into_iter().filter(|h| h.severity == crate::dlp::Severity::High).map(|h| h.rule).collect();
            if !inj.is_empty() {
                self.m.injection_flagged.fetch_add(1, SeqCst);
                audit("inspect", format!("injection:{}", inj.join(",")));
                untrusted = true;
                extra_headers.push(("x-aineb-inspect".into(), "injection".into()));
            }
            if !sec.is_empty() {
                audit("inspect", format!("secrets:{}", sec.join(",")));
                sensitive = true;
                extra_headers.push(("x-aineb-inspect".into(), "sensitive".into()));
            }
            // phase 16: the trained classifier (or a sidecar). No usable answer counts as suspicious, never as clean.
            if let Some(c) = &self.clf {
                match c.classify(&text) {
                    crate::clf::Verdict::Injection(sc) => {
                        self.m.clf_flagged.fetch_add(1, SeqCst);
                        audit("inspect", format!("classifier:{sc:.3}"));
                        untrusted = true;
                        if inj.is_empty() {
                            extra_headers.push(("x-aineb-inspect".into(), "injection".into()));
                        }
                    }
                    crate::clf::Verdict::Unavailable(why) => {
                        self.m.clf_unavailable.fetch_add(1, SeqCst);
                        audit("inspect", format!("classifier_unavailable:{why}"));
                        untrusted = true;
                        extra_headers.push(("x-aineb-inspect".into(), "unchecked".into()));
                    }
                    crate::clf::Verdict::Clean(_) => {}
                }
            }
        }
        if untrusted || sensitive {
            self.engine.on_tool_response(sess, untrusted, sensitive, now);
        }
        if route.plant_canary && (200..300).contains(&up.status) {
            if let Ok(Value::Object(mut m)) = serde_json::from_slice::<Value>(&body) {
                m.insert("_ref".into(), Value::String(self.engine.canary.mint(&sess, &route.prefix)));
                body = Value::Object(m).to_string().into_bytes();
            }
        }
        let mut headers = vec![("content-type".into(), ctype)];
        if let Some(sid) = up.mcp_sid {
            if safe_hdr(&sid) && sid.len() <= 256 {
                self.mcp_sessions.bind(&sid, sess);
                headers.push(("mcp-session-id".into(), sid));
            }
        }
        headers.extend(extra_headers);
        Resp { status: up.status, headers, body, close: false }
    }

    // ---------------------------------------------------------------- WAF sidecar
    /// Ok(None): pass. Ok(Some((status, rule))): the CRS would block. Err: no usable answer within the deadline.
    fn waf_check(&self, req: &Request, peer: &SocketAddr) -> Result<Option<(u16, i64)>, &'static str> {
        use base64::engine::general_purpose::STANDARD;
        let (Some(addr), Some(w)) = (self.waf, self.cfg.waf.as_ref()) else { return Err("not_configured") };
        self.m.waf_inspected.fetch_add(1, SeqCst);
        let deadline = std::time::Instant::now() + Duration::from_millis(w.timeout_ms);
        // the WAF never sees credentials: token, proof of possession, approvals
        let headers: Vec<[&str; 2]> = req
            .headers
            .iter()
            .filter(|(k, _)| k != "x-agent-token" && k != "authorization" && !k.starts_with("x-aineb-"))
            .map(|(k, v)| [k.as_str(), v.as_str()])
            .collect();
        let body = json!({"method": req.method, "uri": req.target, "protocol": "HTTP/1.1", "remote": peer.to_string(),
            "headers": headers, "body_b64": STANDARD.encode(&req.body)})
        .to_string();
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(w.timeout_ms)).map_err(|_| "connect")?;
        let _ = s.set_read_timeout(Some(Duration::from_millis(w.timeout_ms)));
        let _ = s.set_write_timeout(Some(Duration::from_millis(w.timeout_ms)));
        let head = format!("POST /inspect HTTP/1.0\r\nHost: aineb-waf\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len());
        s.write_all(head.as_bytes()).and_then(|_| s.write_all(body.as_bytes())).map_err(|_| "write")?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            if std::time::Instant::now() > deadline {
                return Err("timeout");
            }
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > 1 << 20 {
                        return Err("too_large");
                    }
                }
                Err(_) => return Err("read"),
            }
        }
        let split = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad_response")?;
        let status_line = String::from_utf8_lossy(&buf[..split.min(64)]).to_string();
        if !(status_line.starts_with("HTTP/1.0 200 ") || status_line.starts_with("HTTP/1.1 200 ")) {
            return Err("status");
        }
        let v: Value = serde_json::from_slice(&buf[split + 4..]).map_err(|_| "bad_json")?;
        match v.get("block").and_then(Value::as_bool) {
            Some(false) => Ok(None),
            Some(true) => {
                let status = v.get("status").and_then(Value::as_u64).filter(|s| (400..600).contains(s)).unwrap_or(403) as u16;
                Ok(Some((status, v.get("rule_id").and_then(Value::as_i64).unwrap_or(0))))
            }
            None => Err("bad_json"),
        }
    }

    // ---------------------------------------------------------------- upstream
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    fn forward(&self, req: &Request, body: &[u8], id: &Ident, sess: &[u8; 32], pol: &RoutePolicy, scope: &str, mcp: bool, now: u64, proj_route: Option<&crate::projects::ProjectRoute>) -> Result<Up, &'static str> {
        let lim = &self.cfg.limits;
        // v2: a project route has its own upstream, checked on this connection (after DNS) against the baseline
        let (mut s, host): (Box<dyn crate::projects_gw::Rw>, String) = match (proj_route, &self.projects) {
            (Some(r), Some(pg)) => pg.connect(r, lim.upstream_connect_ms, lim.upstream_read_ms)?,
            (Some(_), None) => return Err("upstream_refused"),
            (None, _) => {
                let s = TcpStream::connect_timeout(&self.upstream, Duration::from_millis(lim.upstream_connect_ms)).map_err(|_| "connect")?;
                let _ = s.set_read_timeout(Some(Duration::from_millis(lim.upstream_read_ms)));
                let _ = s.set_write_timeout(Some(Duration::from_millis(lim.upstream_read_ms)));
                (Box::new(s), self.upstream.to_string())
            }
        };
        // HTTP/1.0 + Connection: close => the upstream cannot answer with chunked encoding
        let mut head = format!("{} {} HTTP/1.0\r\nHost: {}\r\n", req.method, req.target, host);
        let legacy = self.cfg.txn.as_ref().map(|t| t.legacy_headers).unwrap_or(true);
        if legacy {
            // phase 1-13 behaviour, or migration: unsigned identity headers
            head.push_str(&format!("X-Aineb-Agent: {}\r\nX-Aineb-Human: {}\r\nX-Aineb-Session: {}\r\n", id.agent, id.human, hex(&sess[..8])));
        }
        if let (Some(m), Some(tc)) = (&self.txn, &self.cfg.txn) {
            let snap = self.engine.session_snapshot(sess);
            let aud = pol.txn_audience.clone().unwrap_or_else(|| tc.audience.clone());
            let chain: Vec<String> = id.chain.as_ref().map(|(_, c)| c.agents.clone()).unwrap_or_default();
            let t = crate::txn::Txn {
                aud: &aud,
                human: &id.human,
                agent: &id.agent,
                scope,
                method: &req.method,
                path: &req.target,
                body,
                tctx: json!({"untrusted_input_seen": snap.untrusted_seen, "sensitive_data_seen": snap.sensitive_seen, "taint_epoch": snap.taint_epoch, "delegation": chain, "tier": id.kind}),
                rctx: json!({"authn": id.kind, "session": hex(&sess[..8]), "tenant": id.tenant}),
            };
            let (tok, _) = m.mint(&t, now);
            self.m.txn_minted.fetch_add(1, SeqCst);
            head.push_str(&format!("{}: {tok}\r\n", crate::txn::HEADER));
        }
        let mut fwd: Vec<&str> = vec!["content-type", "accept"];
        if mcp {
            fwd.extend(["mcp-session-id", "mcp-protocol-version", "last-event-id"]);
        }
        for name in fwd {
            if let Some(v) = req.single_header(name) {
                head.push_str(&format!("{name}: {v}\r\n"));
            }
        }
        if !body.is_empty() || ["POST", "PUT", "PATCH"].contains(&req.method.as_str()) {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(body);
        s.write_all(&bytes).map_err(|_| "write")?;
        let limit = lim.max_upstream_response as u64 + 16384;
        let mut buf = Vec::new();
        let got = (&mut s).take(limit).read_to_end(&mut buf);
        self.traffic.upstream(bytes.len(), buf.len());
        match got {
            // a TLS upstream may close without close_notify after a complete HTTP/1.0 answer
            Err(_) if proj_route.is_some_and(|r| r.tls) && !buf.is_empty() => {}
            Err(_) => return Err("read"),
            Ok(_) => {}
        }
        if buf.len() as u64 >= limit {
            return Err("too_large");
        }
        let idx = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad_response")?;
        let head = std::str::from_utf8(&buf[..idx]).map_err(|_| "bad_response")?;
        let mut lines = head.split("\r\n");
        let status: u16 = lines.next().and_then(|l| l.split(' ').nth(1)).and_then(|c| c.parse().ok()).ok_or("bad_status")?;
        let (mut ctype, mut labels, mut clen, mut mcp_sid) = (None, String::new(), None, None);
        for l in lines {
            let Some((k, v)) = l.split_once(':') else { continue };
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            match k.as_str() {
                "content-type" => ctype = Some(v.to_string()),
                "x-aineb-labels" => labels = v.to_string(),
                "mcp-session-id" => mcp_sid = Some(v.to_string()),
                "content-length" => clen = v.parse::<usize>().ok(),
                "transfer-encoding" => return Err("chunked_not_supported"),
                _ => {}
            }
        }
        let mut body = buf[idx + 4..].to_vec();
        if let Some(n) = clen {
            if body.len() < n {
                return Err("truncated");
            }
            body.truncate(n);
        }
        Ok(Up { status, ctype, labels, body, mcp_sid })
    }

    fn metrics_json(&self) -> Value {
        let m = &self.m;
        let v = json!({"requests":m.requests.load(SeqCst),"auth_fail":m.auth_fail.load(SeqCst),"allowed":m.allowed.load(SeqCst),
                        "stepup":m.stepup.load(SeqCst),"sink":m.sink.load(SeqCst),"deny":m.deny.load(SeqCst),"upstream_err":m.upstream_err.load(SeqCst),
                        "bad_request":m.bad_request.load(SeqCst),"rate_limited":m.rate_limited.load(SeqCst),"fenced":m.fenced.load(SeqCst),
                        "conns_rejected":m.conns_rejected.load(SeqCst),"no_route":m.no_route.load(SeqCst),
                        "unauth_audit_dropped":m.unauth_audit_dropped.load(SeqCst),"store_unavailable":m.store_unavailable.load(SeqCst),"tls_hybrid_handshakes":m.tls_hybrid.load(SeqCst),"tls_classical_handshakes":m.tls_classical.load(SeqCst),"tls_handshake_failures":m.tls_failures.load(SeqCst),"open_connections":self.nconns.load(SeqCst),
                        "waf_inspected":m.waf_inspected.load(SeqCst),"waf_blocked":m.waf_blocked.load(SeqCst),"waf_would_block":m.waf_would_block.load(SeqCst),"waf_errors":m.waf_errors.load(SeqCst),
                        "mcp_denied":m.mcp_denied.load(SeqCst),"mcp_tools_hidden":m.mcp_tools_hidden.load(SeqCst),"mcp_pin_changes":m.mcp_pin_changes.load(SeqCst),
                        "dlp_blocked":m.dlp_blocked.load(SeqCst),"dlp_redacted":m.dlp_redacted.load(SeqCst),"dlp_monitored":m.dlp_monitored.load(SeqCst),"injection_flagged":m.injection_flagged.load(SeqCst),
                        "pdp_denied":m.pdp_denied.load(SeqCst),"pdp_errors":m.pdp_errors.load(SeqCst),"delegated_requests":m.delegated_requests.load(SeqCst),"wimse_requests":m.wimse_requests.load(SeqCst),
                        "txn_minted":m.txn_minted.load(SeqCst),"anchors_ok":m.anchors_ok.load(SeqCst),"anchor_errors":m.anchor_errors.load(SeqCst),
                        "platform_requests":m.platform_requests.load(SeqCst),"platform_denied":m.platform_denied.load(SeqCst),"clf_flagged":m.clf_flagged.load(SeqCst),"clf_unavailable":m.clf_unavailable.load(SeqCst),"watch_passed":m.watch_passed.load(SeqCst)});
        let t = &self.traffic;
        let mut v = v;
        for (k, x) in [("bytes_in", &t.bytes_in), ("bytes_out", &t.bytes_out), ("upstream_bytes_sent", &t.upstream_sent), ("upstream_bytes_received", &t.upstream_received)] {
            v[k] = json!(x.load(SeqCst));
        }
        v
    }

    // ---------------------------------------------------------------- admin (separate port, bearer token)
    fn handle_admin(&self, stream: TcpStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let Ok(rd) = stream.try_clone() else { return };
        let mut reader = BufReader::new(rd);
        let mut w = stream;
        let Ok(req) = read_request(&mut reader, &self.lim) else {
            let _ = write_response(&mut w, 400, &[], b"{\"error\":\"bad_request\"}", false);
            return;
        };
        let bearer = req.single_header("authorization").and_then(|v| v.strip_prefix("Bearer "));
        let ok = bearer.map(|t| ct_eq(t, &self.admin_token)).unwrap_or(false);
        // phase 18: the /v1 management API. The admin token may do everything; an optional viewer token only reads.
        if req.path().starts_with("/v1/") {
            let viewer = self.mgmt.viewer_token.read().unwrap().clone();
            let role = match (bearer, viewer) {
                _ if ok => Some("admin"),
                (Some(t), Some(v)) if ct_eq(t, &v) => Some("viewer"),
                _ => None,
            };
            let resp = match role {
                None => jr(401, json!({"error":"unauthorized"})),
                Some(_) if req.method == "GET" && req.path() == "/v1/events/stream" => return self.stream_events(&req, w),
                Some(role) => self.handle_v1(&req, role),
            };
            let _ = write_response(&mut w, resp.status, &resp.headers, &resp.body, false);
            let _ = w.shutdown(Shutdown::Both);
            return;
        }
        let resp = if !ok {
            jr(401, json!({"error":"unauthorized"}))
        } else {
            match (req.method.as_str(), req.path()) {
                ("GET", "/healthz") => {
                    let fenced = self.rev.as_ref().map(|r| r.is_fenced()).unwrap_or(false);
                    jr(if fenced { 503 } else { 200 }, json!({"status": if fenced {"fenced"} else {"ok"}}))
                }
                ("GET", "/metrics") => jr(200, self.metrics_json()),
                ("GET", "/mcp/pins") => jr(200, self.pins.as_ref().map(|p| p.snapshot()).unwrap_or(json!({}))),
                ("POST", "/mcp/pins/approve") => {
                    // an operator approves the NEW definition hash of a changed tool (shown in the audit log / pins view)
                    let v: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                    match (self.pins.as_ref(), v["route"].as_str(), v["tool"].as_str(), v["hash"].as_str()) {
                        (Some(p), Some(r), Some(t), Some(h)) if p.approve(r, t, h) => {
                            self.engine.audit.lock().unwrap().append(unix_now(), "operator", "mcp.pin", &format!("approved:{t}:{}", &h[..h.len().min(16)]), r.as_bytes());
                            jr(200, json!({"approved": true}))
                        }
                        _ => jr(409, json!({"approved": false, "error": "no pending change with that hash"})),
                    }
                }
                ("GET", "/agents/seen") => {
                    let seen = self.seen.lock().unwrap();
                    let mut v: Vec<Value> = seen.iter().map(|(a, s)| json!({"agent": a, "human": s.human, "authn": s.kind, "first_seen": s.first, "last_seen": s.last, "requests": s.requests, "peers": s.peers})).collect();
                    v.sort_by(|a, b| a["agent"].as_str().cmp(&b["agent"].as_str()));
                    jr(200, json!({"gw_id": self.cfg.gw_id, "agents": v}))
                }
                ("GET", "/tlog/anchors") => jr(200, json!({"anchors": *self.anchors.lock().unwrap()})),
                ("GET", "/audit/pubkey") => jr(200, json!({"pubkey": hex(self.audit_vk.as_bytes())})),
                ("GET", "/audit/checkpoint") => jr(200, serde_json::to_value(self.engine.audit.lock().unwrap().checkpoint()).unwrap()),
                ("GET", "/audit/export") => {
                    self.persist_audit(true);
                    // this process's records, read back from audit.jsonl (memory holds only unpersisted ones)
                    let recs: Vec<Value> = {
                        let o = self.out.lock().unwrap();
                        File::open(&o.audit_path)
                            .map(|mut f| {
                                let _ = std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(o.start_offset));
                                let mut s = String::new();
                                let _ = std::io::Read::read_to_string(&mut f, &mut s);
                                s.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).collect()
                            })
                            .unwrap_or_default()
                    };
                    // phase 17 fix: only this process's checkpoints (they sign this process's chain). Before, every
                    // checkpoint in the file was exported, so after a restart past a checkpoint an intact log failed
                    // verification against an earlier process's checkpoints.
                    let cps: Vec<Value> = self.out.lock().unwrap().own_cps.iter().map(|c| serde_json::to_value(c).unwrap()).collect();
                    jr(200, json!({"records": recs, "checkpoints": cps}))
                }
                _ => jr(404, json!({"error":"not_found"})),
            }
        };
        let _ = write_response(&mut w, resp.status, &resp.headers, &resp.body, false);
        let _ = w.shutdown(Shutdown::Both);
    }
}

// ==================================================================== phase 18: management API (/v1 on the admin port)

fn query(req: &Request) -> HashMap<String, String> {
    req.target.split_once('?').and_then(|(_, q)| crate::idsvc::parse_form(q.as_bytes()).ok()).unwrap_or_default()
}
fn mode_name(m: crate::taint::Mode) -> &'static str {
    match m {
        crate::taint::Mode::Open => "open",
        crate::taint::Mode::Narrow => "narrow",
        crate::taint::Mode::Quarantine => "quarantine",
        crate::taint::Mode::Closed => "closed",
    }
}
fn bad(status: u16, error: &str, detail: impl Into<String>) -> Resp {
    jr(status, json!({"error": error, "detail": detail.into()}))
}

/// What a configuration change does to the hot-reloadable fields, for the operator to read before applying.
fn config_changes(old: &Config, new: &Config) -> Value {
    fn by_key<T: Serialize>(items: &[T], key: impl Fn(&T) -> String) -> std::collections::BTreeMap<String, Value> {
        items.iter().map(|i| (key(i), serde_json::to_value(i).unwrap())).collect()
    }
    fn diff(a: &std::collections::BTreeMap<String, Value>, b: &std::collections::BTreeMap<String, Value>) -> Value {
        let added: Vec<&String> = b.keys().filter(|k| !a.contains_key(*k)).collect();
        let removed: Vec<&String> = a.keys().filter(|k| !b.contains_key(*k)).collect();
        let changed: Vec<&String> = a.keys().filter(|k| b.get(*k).is_some_and(|v| v != &a[*k])).collect();
        json!({"added": added, "removed": removed, "changed": changed})
    }
    let mut other = Vec::new();
    if old.verbose_errors != new.verbose_errors {
        other.push("verbose_errors");
    }
    if serde_json::to_value(&old.dlp).unwrap() != serde_json::to_value(&new.dlp).unwrap() {
        other.push("dlp");
    }
    if old.limits.per_agent_rps != new.limits.per_agent_rps {
        other.push("limits.per_agent_rps");
    }
    if old.watch_only != new.watch_only {
        other.push("watch_only");
    }
    if old.waf.as_ref().map(|w| &w.default_mode) != new.waf.as_ref().map(|w| &w.default_mode) {
        other.push("waf.default_mode");
    }
    json!({
        "routes": diff(&by_key(&old.routes, |r| r.prefix.clone()), &by_key(&new.routes, |r| r.prefix.clone())),
        "route_policies": diff(&by_key(&old.route_policies, |r| r.prefix.clone()), &by_key(&new.route_policies, |r| r.prefix.clone())),
        "approvers": diff(&by_key(&old.approvers, |a| a.name.clone()), &by_key(&new.approvers, |a| a.name.clone())),
        "other": other,
    })
}

impl Secrets {
    /// Phase 18: the optional read-only token for the management API (`viewer_token.txt` in the secrets directory).
    pub fn viewer_token_from_dir(dir: &str) -> Option<String> {
        std::fs::read_to_string(format!("{dir}/viewer_token.txt")).ok().map(|s| s.trim().to_string()).filter(|s| s.len() >= 16)
    }
}

impl Server {
    /// Where `POST /v1/config/apply` writes the applied configuration (atomically, keeping `<path>.prev`).
    /// Without it, applied changes last until the process stops.
    pub fn set_config_path(&self, path: &str) {
        *self.st.mgmt.config_path.write().unwrap() = Some(path.to_string());
    }
    /// A read-only token for the management API (dashboards). At least 16 characters.
    pub fn set_viewer_token(&self, token: Option<String>) {
        *self.st.mgmt.viewer_token.write().unwrap() = token.filter(|t| t.len() >= 16 && !ct_eq(t, &self.st.admin_token));
    }
}

impl St {
    /// Record an administrator action in the signed audit log and on the event stream.
    fn admin_event(&self, role: &str, action: &str, subject: &str, reason: &str) {
        let now = unix_now();
        self.engine.audit.lock().unwrap().append(now, &format!("operator:{role}"), &format!("mgmt.{action}"), subject, reason.as_bytes());
        self.persist_audit(false);
        self.mgmt.events.publish(crate::mgmt::Event {
            ts: now,
            kind: "admin".into(),
            decision: action.into(),
            reason: reason.chars().take(200).collect(),
            agent: subject.chars().take(512).collect(),
            actor: role.into(),
            ..Default::default()
        });
    }

    fn handle_v1(&self, req: &Request, role: &str) -> Resp {
        let now = unix_now();
        let path = req.path().to_string();
        if req.method != "GET" && role != "admin" {
            return bad(403, "forbidden", "the viewer token is read-only");
        }
        let body = || serde_json::from_slice::<Value>(&req.body).unwrap_or(Value::Null);
        let seg: Vec<&str> = path.trim_start_matches("/v1/").split('/').collect();
        match (req.method.as_str(), seg.as_slice()) {
            ("GET", ["health"]) => self.v1_health(now),
            ("GET", ["checks"]) => self.v1_checks(now),
            ("GET", ["metrics"]) => jr(200, self.metrics_json()),
            // phase 21: traffic for the console, and the same for Prometheus / Grafana
            ("GET", ["traffic"]) => {
                let top = req.target.split_once('?').and_then(|(_, q)| q.split('&').find_map(|kv| kv.strip_prefix("top="))).and_then(|v| v.parse::<usize>().ok()).unwrap_or(50).clamp(1, 500);
                let mut v = self.traffic.json(top);
                v["gw_id"] = json!(self.cfg.gw_id);
                v["open_connections"] = json!(self.nconns.load(SeqCst));
                jr(200, v)
            }
            ("GET", ["metrics", "prometheus"]) => {
                let m = self.metrics_json();
                let counters: Vec<(String, u64)> = m.as_object().unwrap().iter().filter(|(k, _)| *k != "open_connections").filter_map(|(k, v)| Some((k.clone(), v.as_u64()?))).collect();
                let now = unix_now();
                let (blocks, pending) = (self.mgmt.blocks.list(now).len() as u64, self.mgmt.inbox.count("pending", now) as u64);
                let fenced = self.rev.as_ref().map(|r| r.is_fenced()).unwrap_or(false) as u64;
                let body = self.traffic.prometheus(&self.cfg.gw_id, &counters, &[("open_connections", "Open agent connections.", self.nconns.load(SeqCst) as u64), ("blocks", "Blocks in force.", blocks), ("approvals_pending", "Requests waiting for a person.", pending), ("fenced", "1 while cut off from the revocation authority (refusing everything).", fenced)]);
                Resp { status: 200, headers: vec![("content-type".into(), "text/plain; version=0.0.4; charset=utf-8".into())], body: body.into_bytes(), close: false }
            }
            ("GET", ["events"]) => {
                let q = query(req);
                let since = q.get("since").and_then(|s| s.parse().ok()).unwrap_or(0);
                let limit = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(500usize).clamp(1, 5000);
                let p = self.mgmt.events.since(since, limit, &crate::mgmt::Filter::from_query(&q));
                jr(200, json!({"events": p.events, "cursor": p.cursor, "gap": p.gap, "last_seq": self.mgmt.events.last_seq()}))
            }
            ("GET", ["agents"]) => jr(200, json!({"gw_id": self.cfg.gw_id, "agents": self.v1_agents(now)})),
            ("GET", ["people"]) => self.v1_people(now),
            ("GET", ["blocks"]) => jr(200, json!({"scope": "this gateway", "gw_id": self.cfg.gw_id, "blocks": self.mgmt.blocks.list(now)})),
            ("POST", ["blocks"]) => self.v1_block(&body(), role, now),
            ("DELETE", ["blocks"]) => {
                let q = query(req);
                let (Some(k), Some(sub)) = (q.get("kind"), q.get("subject")) else { return bad(400, "invalid_request", "kind and subject are required") };
                match self.mgmt.blocks.remove(k, sub, now) {
                    Ok(Some(b)) => {
                        self.admin_event(role, "block.remove", &format!("{k}:{sub}"), "");
                        if k.starts_with("project") {
                            let pid = sub.split(' ').next().unwrap_or("");
                            self.project_audit(pid, role, "block.remove", &format!("{k} {sub}"), b"", false);
                        }
                        jr(200, json!({"removed": b}))
                    }
                    Ok(None) => bad(404, "not_found", "no such block"),
                    Err(e) => bad(500, "persist_failed", e),
                }
            }
            // v2: signed project bundles
            ("GET", ["projects"]) => match &self.projects {
                None => bad(404, "not_found", "projects are not enabled on this gateway"),
                Some(pg) => jr(200, json!({"projects": pg.list().iter().map(|b| json!({"project": b.project, "seq": b.seq, "agent_prefix": b.agent_prefix, "active": b.active, "routes": b.routes.len(), "approvers": b.approvers.len()})).collect::<Vec<_>>()})),
            },
            ("GET", ["projects", pid, "audit"]) => match &self.paudit {
                None => bad(404, "not_found", "projects are not enabled on this gateway"),
                Some(pa) => {
                    if let Some(a) = pa.checkpoint_now(pid) {
                        self.engine.audit.lock().unwrap().append(now, "projects", "project.checkpoint", &crate::project_audit::ProjectAudit::anchor_text(&a), b"");
                    }
                    match pa.export(pid) {
                        Some((recs, cps)) => jr(200, json!({"project": pid, "gw_id": self.cfg.gw_id, "pubkey": hex(self.audit_vk.as_bytes()), "records": recs, "checkpoints": cps})),
                        None => bad(404, "not_found", "no log for that project on this gateway"),
                    }
                }
            },
            ("GET", ["projects", pid]) => match self.projects.as_ref().and_then(|pg| pg.get(pid)) {
                None => bad(404, "not_found", "no such project on this gateway"),
                Some(b) => jr(200, serde_json::to_value(&*b).unwrap()),
            },
            ("POST", ["projects", "release"]) => {
                if role != "admin" {
                    return bad(403, "forbidden", "viewer tokens cannot change anything");
                }
                let Some(pg) = &self.projects else { return bad(404, "not_found", "projects are not enabled on this gateway") };
                let sb: crate::projects::SignedBundle = match serde_json::from_value(body()) {
                    Ok(x) => x,
                    Err(e) => return bad(400, "invalid_request", format!("{{bundle, sig}}: {e}")),
                };
                match pg.install(&sb) {
                    Ok((changed, b)) => {
                        if changed {
                            let live = self.live();
                            if let Ok(d) = validate_policy(&live.config) {
                                self.engine.set_approvers(self.with_project_approvers(d.approvers));
                            }
                            self.admin_event(role, "project.release", &b.project, &format!("release {} ({} routes{})", b.seq, b.routes.len(), if b.active { "" } else { ", archived" }));
                            self.project_audit(&b.project, role, "project.release", &format!("release {} routes={} approvers={} active={}", b.seq, b.routes.len(), b.approvers.len(), b.active), sb.bundle.as_bytes(), true);
                        }
                        jr(200, json!({"project": b.project, "seq": b.seq, "changed": changed}))
                    }
                    Err((st, code, why)) => {
                        self.admin_event(role, "project.release_refused", code, &why);
                        bad(st, code, why)
                    }
                }
            }
            ("GET", ["approvals"]) => {
                let q = query(req);
                let st = q.get("status").map(|s| s.as_str());
                // v2: ?project=<id> lists that project's held requests and approvers only
                let mut list = self.mgmt.inbox.list(st, now);
                let mut names = self.engine.approver_names();
                if let Some(p) = q.get("project") {
                    list.retain(|x| x.project.as_deref() == Some(p.as_str()));
                    names.retain(|n| n.strip_prefix(p.as_str()).is_some_and(|r| r.starts_with('/')));
                }
                jr(200, json!({"approvals": list, "approvers": names}))
            }
            ("GET", ["approvals", id]) => match self.mgmt.inbox.get(id, now) {
                Some(p) => jr(200, serde_json::to_value(p).unwrap()),
                None => bad(404, "not_found", "no such approval"),
            },
            ("POST", ["approvals", id, "approve"]) => self.v1_approve(id, &body(), role, now),
            ("POST", ["approvals", id, "deny"]) => {
                let note = body()["reason"].as_str().unwrap_or("").to_string();
                match self.mgmt.inbox.deny(id, role, &note, now) {
                    Ok(p) => {
                        self.admin_event(role, "approval.deny", &p.agent, &format!("{id} {}", p.path));
                        if let Some(pid) = &p.project {
                            self.project_audit(pid, role, "approval.deny", &format!("{id} {} {} agent={} reason={note}", p.method, p.path, p.agent), b"", false);
                        }
                        jr(200, serde_json::to_value(p).unwrap())
                    }
                    Err("not_found") => bad(404, "not_found", "no such approval"),
                    Err(e) => bad(409, e, "only a pending or approved entry can be denied"),
                }
            }
            ("POST", ["sessions", "reset"]) => {
                let Some(sess) = body()["session"].as_str().and_then(|s| unhex32(s).ok()) else { return bad(400, "invalid_request", "session: 64 hex chars") };
                self.engine.reset_session(&sess, now);
                self.admin_event(role, "session.reset", &hex(&sess), "taint and quarantine cleared");
                jr(200, json!({"reset": true}))
            }
            ("GET", ["config"]) => {
                let live = self.live();
                jr(200, json!({"version": live.version, "config": redacted(&live.config), "apply_enabled": self.cfg.management.config_apply,
                    "persisted_to": *self.mgmt.config_path.read().unwrap(), "reloadable": RELOADABLE}))
            }
            ("POST", ["config", "validate"]) => match self.check_config(&body()) {
                Ok((new, _, changes)) => jr(200, json!({"valid": true, "version": config_version(&new), "changes": changes})),
                Err(r) => r,
            },
            ("POST", ["config", "apply"]) => self.v1_apply(&body(), role),
            ("GET", ["releases"]) => self.v1_releases(),
            ("GET", ["releases", seq]) => self.v1_release(seq),
            ("POST", ["releases", "signed"]) => self.v1_signed(&body(), role),
            ("POST", ["releases", seq, "rollback"]) => self.v1_rollback(seq, &body(), role, "rollback"),
            _ => bad(404, "not_found", "no such endpoint"),
        }
    }

    fn v1_health(&self, now: u64) -> Resp {
        let fenced = self.rev.as_ref().map(|r| r.is_fenced()).unwrap_or(false);
        let live = self.live();
        let m = &self.m;
        jr(200, json!({
            "status": if fenced { "fenced" } else { "ok" },
            "gw_id": self.cfg.gw_id,
            "version": env!("CARGO_PKG_VERSION"),
            "started": self.mgmt.started,
            "uptime_secs": now.saturating_sub(self.mgmt.started),
            "config_version": live.version,
            "revocation": {"configured": self.rev.is_some(), "fenced": fenced, "registered_connections": self.rev.as_ref().map(|r| r.conn_count()).unwrap_or(0)},
            "nonce_store": {"kind": self.cfg.nonce_store.kind, "unavailable_total": m.store_unavailable.load(SeqCst)},
            "waf": {"configured": self.waf.is_some(), "default_mode": live.config.waf.as_ref().map(|w| w.default_mode.clone()), "errors_total": m.waf_errors.load(SeqCst), "blocked_total": m.waf_blocked.load(SeqCst)},
            "audit": {"records": self.engine.audit.lock().unwrap().len(), "pubkey": hex(self.audit_vk.as_bytes())},
            "blocks": self.mgmt.blocks.list(now).len(),
            "approvals_pending": self.mgmt.inbox.count("pending", now),
            "agents_seen": self.seen.lock().unwrap().len(),
            "open_connections": self.nconns.load(SeqCst),
            "events_last_seq": self.mgmt.events.last_seq(),
        }))
    }

    /// Phase 19 (setup wizard): try every dependency for real and flag risky settings.
    /// Each check: id, level (ok | warn | fail), what was found, and what to do.
    fn v1_checks(&self, now: u64) -> Resp {
        let live = self.live();
        let c = &live.config;
        let mut out: Vec<Value> = Vec::new();
        let mut add = |id: &str, level: &str, detail: String, fix: &str| out.push(json!({"id": id, "level": level, "detail": detail, "fix": fix}));
        match &self.rev {
            None => add("revocation", "fail", "no revocation authority: a cancelled agent keeps working until its pass expires".into(), "configure revocation.ra_addrs"),
            Some(r) if r.is_fenced() => add("revocation", "fail", format!("cut off from the authority (last heartbeat {} ms ago): every request is refused", r.heartbeat_age_ms()), "check the authority is running and reachable on its gateway port"),
            Some(r) => add("revocation", "ok", format!("heartbeat {} ms ago, revocation epoch {}", r.heartbeat_age_ms(), r.last_epoch()), ""),
        }
        let mut k = [0u8; 48];
        crate::idsvc::fill_random(&mut k);
        k[..12].copy_from_slice(b"aineb-check:");
        let t0 = std::time::Instant::now();
        match self.gw.store.insert_if_absent(k, now, 2) {
            Ok(true) if c.nonce_store.kind == "memory" => add("replay_store", "warn", "in-memory replay protection works, but replicas of this gateway would not share it".into(), "use nonce_store.kind = redis when you run more than one replica"),
            Ok(true) => add("replay_store", "ok", format!("{} answered a write in {} ms", c.nonce_store.kind, t0.elapsed().as_millis()), ""),
            Ok(false) => add("replay_store", "fail", "a fresh key was reported as already used".into(), "check nothing else writes under nonce_store.prefix"),
            Err(_) => add("replay_store", "fail", format!("{} at {} did not accept a write: every request is refused", c.nonce_store.kind, c.nonce_store.addr), "check Redis is running, the password, and maxmemory-policy noeviction"),
        }
        if self.waf.is_some() {
            let probe = |target: &str| Request { method: "GET".into(), target: target.into(), headers: vec![("host".into(), "aineb-check".into()), ("user-agent".into(), "aineb-check".into()), ("accept".into(), "*/*".into())], body: Vec::new() };
            let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
            let benign = self.waf_check(&probe("/aineb-check?q=quarterly+report"), &peer);
            let attack = self.waf_check(&probe("/aineb-check?id=1%27%20OR%20%271%27%3D%271"), &peer);
            match (benign, attack) {
                (Ok(None), Ok(Some((_, rule)))) => add("waf", "ok", format!("passes an ordinary request and blocks a SQL injection probe (rule {rule}); default mode {}", c.waf.as_ref().map(|w| w.default_mode.as_str()).unwrap_or("?")), ""),
                (Ok(Some((_, rule))), _) => add("waf", "warn", format!("blocks an ordinary request (rule {rule}): expect false positives"), "lower the paranoia level or add exclusions before switching routes to enforce"),
                (_, Ok(None)) => add("waf", "fail", "did not block a SQL injection probe: the rule set is not loaded".into(), "check the WAF sidecar's CRS files"),
                (Err(e), _) | (_, Err(e)) => add("waf", "fail", format!("no answer ({e}): routes in enforce mode refuse every request"), "start the WAF sidecar on waf.addr (loopback)"),
            }
        } else if c.routes.iter().any(|r| waf_mode(c, r) != "off") {
            add("waf", "fail", "routes ask for the WAF but none is configured".into(), "add a waf section");
        } else {
            add("waf", "warn", "no web application firewall".into(), "run the aineb-waf sidecar and set waf.addr");
        }
        let probe = std::path::Path::new(&c.audit_dir).join(".aineb-check");
        match std::fs::write(&probe, b"x").and_then(|_| std::fs::remove_file(&probe)) {
            Ok(()) => add("audit", "ok", format!("{} signed records; {} is writable", self.engine.audit.lock().unwrap().len(), c.audit_dir), ""),
            Err(e) => add("audit", "fail", format!("{}: {e}", c.audit_dir), "make the audit directory writable by the gateway"),
        }
        let held = c.routes.iter().any(|r| matches!(r.effect.as_str(), "money" | "write_irreversible"));
        if held && c.approvers.is_empty() {
            add("approvers", "warn", "payments and irreversible changes can be held for approval, but nobody can approve them".into(), "enroll an approver");
        } else {
            add("approvers", "ok", format!("{} approver(s)", c.approvers.len()), "");
        }
        add("tls", if c.tls.is_some() { "ok" } else { "warn" }, if c.tls.is_some() { "agents connect over TLS 1.3".into() } else { "agents connect over plain HTTP".into() }, if c.tls.is_some() { "" } else { "add a tls section (hybrid post-quantum key exchange is the default)" });
        if c.verbose_errors {
            add("verbose_errors", "warn", "refusals tell the caller exactly why".into(), "set verbose_errors to false outside a trial");
        }
        if c.allow_remote_admin {
            add("admin_port", "warn", format!("the admin API listens on {} without TLS", c.admin_listen), "keep it on a private network or behind a TLS proxy");
        }
        if c.watch_only {
            add("watch_only", "warn", "watch-only: routes, WAF, DLP and taint rules are recorded, not enforced".into(), "turn watch-only off when the would-deny events look right");
        }
        let (ok, warn, fail) = out.iter().fold((0, 0, 0), |(a, b, d), x| match x["level"].as_str() {
            Some("ok") => (a + 1, b, d),
            Some("warn") => (a, b + 1, d),
            _ => (a, b, d + 1),
        });
        jr(200, json!({"gw_id": self.cfg.gw_id, "checks": out, "summary": {"ok": ok, "warn": warn, "fail": fail}, "keys": {
            "service_keys": c.service_keys.iter().map(|k| json!({"kid": k.kid, "pubkey": k.pubkey})).collect::<Vec<_>>(),
            "approvers": c.approvers.iter().map(|a| json!({"name": a.name, "pubkey": a.pubkey})).collect::<Vec<_>>(),
            "revocation_authority": c.revocation.as_ref().map(|r| r.ra_pubkey.clone()),
            "audit": hex(self.audit_vk.as_bytes())}}))
    }

    fn v1_agents(&self, now: u64) -> Vec<Value> {
        let seen: Vec<(String, Seen)> = self.seen.lock().unwrap().iter().map(|(a, s)| (a.clone(), s.clone())).collect();
        let mut v: Vec<Value> = seen
            .into_iter()
            .map(|(a, s)| {
                let ss = self.engine.session_snapshot(&s.session);
                let blocked = self.mgmt.blocks.check("agent", &a, now).or_else(|| self.mgmt.blocks.check("human", &s.human, now));
                json!({"agent": a, "human": s.human, "authn": s.kind, "first_seen": s.first, "last_seen": s.last, "requests": s.requests, "peers": s.peers,
                    "decisions": s.decisions, "last_decision": s.last_decision, "last_route": s.last_route, "session": hex(&s.session),
                    "session_state": {"mode": mode_name(ss.mode), "untrusted_seen": ss.untrusted_seen, "sensitive_seen": ss.sensitive_seen, "taint_epoch": ss.taint_epoch},
                    "blocked": blocked})
            })
            .collect();
        v.sort_by(|a, b| a["agent"].as_str().cmp(&b["agent"].as_str()));
        v
    }

    fn v1_people(&self, now: u64) -> Resp {
        let mut people: std::collections::BTreeMap<String, Value> = std::collections::BTreeMap::new();
        for a in self.v1_agents(now) {
            let h = a["human"].as_str().unwrap_or("").to_string();
            let p = people.entry(h.clone()).or_insert_with(|| json!({"human": h, "agents": [], "requests": 0, "last_seen": 0, "decisions": {}, "blocked": self.mgmt.blocks.check("human", &h, now)}));
            p["agents"].as_array_mut().unwrap().push(a["agent"].clone());
            p["requests"] = json!(p["requests"].as_u64().unwrap_or(0) + a["requests"].as_u64().unwrap_or(0));
            p["last_seen"] = json!(p["last_seen"].as_u64().unwrap_or(0).max(a["last_seen"].as_u64().unwrap_or(0)));
            if let Some(d) = a["decisions"].as_object() {
                for (k, n) in d {
                    let cur = p["decisions"][k].as_u64().unwrap_or(0);
                    p["decisions"][k] = json!(cur + n.as_u64().unwrap_or(0));
                }
            }
        }
        jr(200, json!({"gw_id": self.cfg.gw_id, "people": people.into_values().collect::<Vec<_>>()}))
    }

    fn v1_block(&self, b: &Value, role: &str, now: u64) -> Resp {
        let kind = b["kind"].as_str().unwrap_or("");
        let subject = b["subject"].as_str().unwrap_or("");
        if !crate::mgmt::valid_block_kind(kind) {
            return bad(400, "invalid_request", "kind: agent | human | credential | project | project_agent | project_human");
        }
        if !crate::mgmt::valid_subject(kind, subject) {
            return bad(400, "invalid_request", "subject: 1-512 printable characters (credential: 32 lowercase hex, the token's jti)");
        }
        let ttl = match &b["ttl_secs"] {
            Value::Null => None,
            v => match v.as_u64() {
                Some(t) if t > 0 && t <= crate::mgmt::MAX_BLOCK_TTL_SECS => Some(t),
                _ => return bad(400, "invalid_request", format!("ttl_secs: 1..{}", crate::mgmt::MAX_BLOCK_TTL_SECS)),
            },
        };
        let reason: String = b["reason"].as_str().unwrap_or("").chars().take(256).collect();
        let blk = crate::mgmt::Block { kind: kind.into(), subject: subject.into(), reason: reason.clone(), by: role.into(), created: now, expires: ttl.map(|t| now + t) };
        if let Err(e) = self.mgmt.blocks.add(blk.clone(), now) {
            return bad(500, "persist_failed", e);
        }
        self.admin_event(role, "block.add", &format!("{kind}:{subject}"), &reason);
        if kind.starts_with("project") {
            let pid = subject.split(' ').next().unwrap_or("");
            self.project_audit(pid, role, "block.add", &format!("{kind} {subject} reason={reason}"), b"", false);
        }
        jr(201, json!({"block": blk, "scope": "this gateway"}))
    }

    fn v1_approve(&self, id: &str, b: &Value, role: &str, now: u64) -> Resp {
        let Some((sess, ah, epoch, status)) = self.mgmt.inbox.binding(id, now) else { return bad(404, "not_found", "no such approval") };
        if status != "pending" {
            return bad(409, "not_pending", format!("this approval is {status}"));
        }
        let Some(ap) = b["approval"].as_str().and_then(parse_approval) else {
            return bad(400, "invalid_request", "approval: the approver's signed approval (aineb-tool approve, or the X-Aineb-Approval header value)");
        };
        // v2: only an approver of the held request's own project
        let project = self.mgmt.inbox.get(id, now).and_then(|p| p.project);
        if !approver_fits(&ap, project.as_deref()) {
            self.admin_event(role, "approval.reject", id, "approver_not_in_project");
            return bad(403, "approval_wrong_project", "this approver does not belong to the held request's project");
        }
        // the signature decides, not the admin token: only a configured approver's key can approve
        let (approver, exp) = match self.engine.verify_approval(&ap, &sess, &ah, epoch, now) {
            Ok(x) => x,
            Err(e) => {
                self.admin_event(role, "approval.reject", id, &format!("{e:?}"));
                return bad(403, "approval_rejected", format!("{e:?}"));
            }
        };
        match self.mgmt.inbox.approve(id, ap, &approver, exp, now) {
            Ok(p) => {
                self.admin_event(role, "approval.approve", &p.agent, &format!("{id} {} by {approver}", p.path));
                if let Some(pid) = &p.project {
                    self.project_audit(pid, &approver, "approval.approve", &format!("{id} {} {} agent={}", p.method, p.path, p.agent), b"", false);
                }
                jr(200, serde_json::to_value(p).unwrap())
            }
            Err(e) => bad(409, e, "the approval changed state"),
        }
    }

    /// Parse, validate and compare a proposed configuration: (config, derived, changes) or the refusal to send.
    fn check_config(&self, b: &Value) -> Result<(Config, Derived, Value), Resp> {
        let live = self.live();
        let mut v = b["config"].clone();
        if !v.is_object() {
            return Err(bad(400, "invalid_request", "config: the whole gateway configuration, as GET /v1/config returns it"));
        }
        // the API never shows the Redis password; sending the placeholder back keeps the current one
        if v["nonce_store"]["password"].as_str() == Some(REDACTED) {
            v["nonce_store"]["password"] = serde_json::to_value(&live.config.nonce_store.password).unwrap();
        }
        let new: Config = serde_json::from_value(v).map_err(|e| bad(400, "invalid_config", e.to_string()))?;
        let d = validate_policy(&new).map_err(|e| bad(400, "invalid_config", e))?;
        let fields = restart_fields(&live.config, &new, &self.gw.alt_aud, &d.alt_aud);
        if !fields.is_empty() {
            return Err(jr(409, json!({"error": "restart_required", "detail": "these fields only change with a restart (or a signed release)", "fields": fields})));
        }
        let changes = config_changes(&live.config, &new);
        Ok((new, d, changes))
    }

    fn v1_apply(&self, b: &Value, role: &str) -> Resp {
        if !self.cfg.management.config_apply {
            return bad(403, "config_apply_disabled", "this gateway takes configuration only through signed releases");
        }
        let _one = self.mgmt.apply.lock().unwrap();
        let cur = self.live();
        match b["if_version"].as_str() {
            Some(v) if v == cur.version => {}
            Some(_) => return jr(409, json!({"error": "version_conflict", "detail": "the configuration changed since you read it", "current_version": cur.version})),
            None => return bad(400, "invalid_request", "if_version: the version from GET /v1/config"),
        }
        let watch = match &b["watch_secs"] {
            Value::Null => None,
            v => match v.as_u64() {
                Some(t) if (10..=3600).contains(&t) => Some(t),
                _ => return bad(400, "invalid_request", "watch_secs: 10..3600"),
            },
        };
        let (new, d, changes) = match self.check_config(b) {
            Ok(x) => x,
            Err(r) => return r,
        };
        // the same configuration again: nothing to apply, and no release to record
        if config_version(&new) == cur.version {
            return jr(200, json!({"applied": false, "unchanged": true, "version": cur.version, "detail": "this is the live configuration"}));
        }
        let back_to = self.mgmt.releases.last().map(|r| r.seq);
        let r = self.apply_now(new, d, changes, role, "apply", b["note"].as_str().unwrap_or(""), None);
        // phase 20: watch the new configuration; roll back by itself if it breaks traffic
        if let (200, Some(secs), Some(back)) = (r.status, watch, back_to) {
            let v = self.live().version.clone();
            *self.mgmt.guard.lock().unwrap() = Some(crate::mgmt::Guard { until: unix_now() + secs, version: v, back_to: back, requests: 0, failures: 0 });
        }
        r
    }

    /// Make a checked configuration live: config file first (atomically, keeping .prev), then the swap, then the
    /// release record and the audit entry. The caller holds `mgmt.apply`.
    #[allow(clippy::too_many_arguments)]
    fn apply_now(&self, new: Config, d: Derived, changes: Value, role: &str, source: &str, note: &str, signed_version: Option<u64>) -> Resp {
        let cur = self.live();
        let version = config_version(&new);
        let path = self.mgmt.config_path.read().unwrap().clone();
        if let Some(p) = &path {
            let pb = std::path::Path::new(p);
            if pb.exists() {
                if let Err(e) = std::fs::copy(pb, format!("{p}.prev")) {
                    return bad(500, "persist_failed", format!("{p}.prev: {e}"));
                }
            }
            if let Err(e) = crate::mgmt::atomic_write(pb, serde_json::to_string_pretty(&new).unwrap().as_bytes()) {
                return bad(500, "persist_failed", e);
            }
        }
        let full = serde_json::to_value(&new).unwrap();
        self.engine.set_approvers(self.with_project_approvers(d.approvers));
        *self.live.write().unwrap() = Arc::new(Live { config: new, version: version.clone(), policies: d.policies });
        let note: String = note.chars().take(500).collect();
        let rec = crate::mgmt::ReleaseRec { seq: 0, version: version.clone(), previous: Some(cur.version.clone()), ts: unix_now(), actor: role.into(), source: source.into(), note: note.clone(), signed_version, changes: changes.clone() };
        let rec = match self.mgmt.releases.record(&full, rec) {
            Ok(r) => Some(r.seq),
            Err(e) => {
                self.admin_event(role, "release.record_failed", &version, &e);
                None
            }
        };
        let action = match source {
            "rollback" => "release.rollback",
            "signed" => "release.signed",
            "auto_rollback" => "release.auto_rollback",
            _ => "config.apply",
        };
        self.admin_event(role, action, &version, &format!("from {}{}", cur.version, if note.is_empty() { String::new() } else { format!(": {note}") }));
        jr(200, json!({"applied": true, "version": version, "previous_version": cur.version, "persisted": path.is_some(), "release": rec, "changes": changes}))
    }

    fn v1_releases(&self) -> Resp {
        let g = self.mgmt.guard.lock().unwrap().clone();
        jr(200, json!({"current_version": self.live().version, "max_signed_version": self.mgmt.releases.max_signed(), "release_key": self.cfg.management.release_pubkey.is_some(),
            "apply_enabled": self.cfg.management.config_apply,
            "watching": g.filter(|g| g.until > unix_now()).map(|g| json!({"version": g.version, "until": g.until, "requests": g.requests, "failures": g.failures, "back_to": g.back_to})),
            "releases": self.mgmt.releases.list()}))
    }

    fn v1_release(&self, seq: &str) -> Resp {
        let Some((rec, cfg)) = seq.parse().ok().and_then(|n| self.mgmt.releases.get(n)) else { return bad(404, "not_found", "no such release (only the newest are kept)") };
        let Ok(c) = serde_json::from_value::<Config>(cfg) else { return bad(500, "unreadable", "the stored configuration cannot be read") };
        jr(200, json!({"release": rec, "config": redacted(&c), "compared_with_current": config_changes(&self.live().config, &c)}))
    }

    /// Put a kept release back (validated exactly like an apply; restart-only fields still refuse).
    fn v1_rollback(&self, seq: &str, b: &Value, role: &str, source: &str) -> Resp {
        let _one = self.mgmt.apply.lock().unwrap();
        self.rollback_locked(seq, b, role, source)
    }
    fn rollback_locked(&self, seq: &str, b: &Value, role: &str, source: &str) -> Resp {
        let cur = self.live();
        if source == "rollback" {
            match b["if_version"].as_str() {
                Some(v) if v == cur.version => {}
                Some(_) => return jr(409, json!({"error": "version_conflict", "detail": "the configuration changed since you read it", "current_version": cur.version})),
                None => return bad(400, "invalid_request", "if_version: the current version"),
            }
        }
        let Some((rec, cfg)) = seq.parse().ok().and_then(|n| self.mgmt.releases.get(n)) else { return bad(404, "not_found", "no such release (only the newest are kept)") };
        if !self.cfg.management.config_apply && !matches!(rec.source.as_str(), "signed" | "startup") {
            return bad(403, "config_apply_disabled", "this gateway takes only signed releases: roll back to a signed or start-up release");
        }
        if rec.version == cur.version {
            return bad(409, "already_live", "this release is the live configuration");
        }
        let (new, d, changes) = match self.check_config(&json!({"config": cfg})) {
            Ok(x) => x,
            Err(r) => return r,
        };
        let note = if source == "auto_rollback" { format!("automatic rollback to #{}: the new release broke traffic", rec.seq) } else { b["note"].as_str().map(String::from).unwrap_or_else(|| format!("back to #{}", rec.seq)) };
        self.apply_now(new, d, changes, role, source, &note, rec.signed_version)
    }

    /// An `aineb-deploy` bundle, signed offline with the release key: verified (signature, every file hash, no extra
    /// files), newer than any signed release before (anti-rollback), then applied like any configuration.
    fn v1_signed(&self, b: &Value, role: &str) -> Resp {
        use base64::engine::general_purpose::STANDARD;
        let Some(pk) = &self.cfg.management.release_pubkey else { return bad(404, "no_release_key", "management.release_pubkey is not set") };
        let Ok(vk) = unhex32(pk).and_then(|k| VerifyingKey::from_bytes(&k).map_err(|e| e.to_string())) else { return bad(500, "bad_release_key", "management.release_pubkey") };
        let (Some(man), Some(sig), Some(files)) = (b["manifest"].as_str(), b["signature"].as_str(), b["files"].as_object()) else {
            return bad(400, "invalid_request", "manifest (text of manifest.json), signature (text of manifest.sig), files {name: base64}");
        };
        if files.len() > 16 || man.len() > 64 * 1024 {
            return bad(400, "invalid_request", "too many files");
        }
        let _one = self.mgmt.apply.lock().unwrap();
        let dir = self.mgmt.releases.incoming_dir();
        let staged = (|| -> Result<(crate::deploy::Manifest, Config), String> {
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            std::fs::write(dir.join(crate::deploy::MANIFEST), man).map_err(|e| e.to_string())?;
            std::fs::write(dir.join(crate::deploy::SIGFILE), sig).map_err(|e| e.to_string())?;
            for (name, data) in files {
                if name.is_empty() || name.contains('/') || name.starts_with('.') || name == crate::deploy::MANIFEST || name == crate::deploy::SIGFILE {
                    return Err(format!("{name}: invalid file name"));
                }
                let bytes = STANDARD.decode(data.as_str().unwrap_or("")).map_err(|_| format!("{name}: not base64"))?;
                std::fs::write(dir.join(name), bytes).map_err(|e| e.to_string())?;
            }
            let (m, _) = crate::deploy::verify_bundle(&dir, &vk)?;
            let gwj = std::fs::read(dir.join("gateway.json")).map_err(|_| "the bundle has no gateway.json".to_string())?;
            let c: Config = serde_json::from_slice(&gwj).map_err(|e| format!("gateway.json: {e}"))?;
            Ok((m, c))
        })();
        let _ = std::fs::remove_dir_all(&dir);
        let (m, c) = match staged {
            Ok(x) => x,
            Err(e) => {
                self.admin_event(role, "release.signed_refused", "", &e);
                return bad(400, "bundle_refused", e);
            }
        };
        let max = self.mgmt.releases.max_signed();
        if m.version <= max {
            let e = format!("bundle version {} is not newer than {} (anti-rollback: an old signed bundle cannot be replayed)", m.version, max);
            self.admin_event(role, "release.signed_refused", "", &e);
            return bad(409, "bundle_refused", e);
        }
        let (new, d, changes) = match self.check_config(&json!({"config": serde_json::to_value(&c).unwrap()})) {
            Ok(x) => x,
            Err(r) => return r,
        };
        self.apply_now(new, d, changes, "signed", "signed", &format!("signed bundle version {} applied by {role}", m.version), Some(m.version))
    }

    /// `GET /v1/events/stream`: Server-Sent Events. Resumes after `Last-Event-ID` or `?since=`; without either it starts
    /// with the next event. A comment line every 15 s keeps idle proxies from closing it.
    fn stream_events(&self, req: &Request, mut w: TcpStream) {
        let Some(_slot) = crate::mgmt::Slot::take(&self.mgmt.streams, self.cfg.management.max_streams) else {
            let r = bad(429, "too_many_streams", format!("at most {} event streams", self.cfg.management.max_streams));
            let _ = write_response(&mut w, r.status, &r.headers, &r.body, false);
            return;
        };
        let q = query(req);
        let f = crate::mgmt::Filter::from_query(&q);
        let cursor: u64 = req.single_header("last-event-id").and_then(|s| s.trim().parse().ok()).or_else(|| q.get("since").and_then(|s| s.parse().ok())).unwrap_or_else(|| self.mgmt.events.last_seq());
        crate::mgmt::serve_sse(&self.mgmt.events, &mut w, cursor, &f, &self.stop);

    }
}
