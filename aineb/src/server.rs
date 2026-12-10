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
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ------------------------------------------------------------------ configuration

#[derive(Deserialize, Clone, Debug)]
pub struct ServiceKey {
    pub kid: u8,
    pub pubkey: String, // hex, 32 bytes
}
#[derive(Deserialize, Clone, Debug)]
pub struct ApproverCfg {
    pub name: String,
    pub pubkey: String,
}
#[derive(Deserialize, Clone, Debug, Default)]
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
#[derive(Deserialize, Clone, Debug)]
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
#[derive(Deserialize, Clone, Debug)]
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
#[derive(Deserialize, Clone, Debug, Default)]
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
#[derive(Deserialize, Clone, Debug)]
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
#[derive(Deserialize, Clone, Debug)]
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
#[derive(Deserialize, Clone, Debug, Default)]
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
#[derive(Deserialize, Clone, Debug)]
pub struct DelegationCfg {
    /// hex Ed25519 public key of the Biscuit root (held by the identity service)
    pub root_pubkey: String,
    #[serde(default = "d_depth")]
    pub max_depth: usize,
}

#[derive(Deserialize, Clone, Debug)]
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
#[derive(Deserialize, Clone, Debug)]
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
#[derive(Deserialize, Clone, Debug)]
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
#[derive(Deserialize, Clone, Debug, Default)]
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
    cfg: Config,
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
    tls: Option<Arc<rustls::ServerConfig>>,
    waf: Option<SocketAddr>,
    // phase 14
    policies: HashMap<String, RoutePolicy>,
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
        for r in &cfg.routes {
            parse_effect(&r.effect).ok_or(format!("route {}: unknown effect {}", r.prefix, r.effect))?;
            let mode = waf_mode(&cfg, r);
            if !matches!(mode, "off" | "monitor" | "enforce") {
                return Err(format!("route {}: unknown waf mode {mode}", r.prefix));
            }
            // a route that asks for a WAF with no WAF configured would silently go uninspected: refuse to start
            if mode != "off" && cfg.waf.is_none() {
                return Err(format!("route {}: waf mode {mode} but no waf section configured", r.prefix));
            }
        }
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
        let mut approvers = HashMap::new();
        for a in &cfg.approvers {
            approvers.insert(a.name.clone(), VerifyingKey::from_bytes(&unhex32(&a.pubkey)?).map_err(|e| format!("approver {}: {e}", a.name))?);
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
        // ---- phase 14 sections: validate everything before binding any port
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
        for p in &cfg.route_policies {
            if let Some(t) = p.allow_tiers.iter().find(|t| *t != "dpop" && *t != "bearer") {
                return Err(format!("route_policies {}: unknown tier {t}", p.prefix));
            }
        }
        let audit_sk = SigningKey::from_bytes(&sec.audit_sk);
        let receipt_sk = audit_sk.clone();
        let audit_vk = audit_sk.verifying_key();
        let engine = Engine::new(approvers, sec.canary_key, Log::new(audit_sk, sec.mac_key), sec.honey_key, Box::new(|_| Vec::new()));
        std::fs::create_dir_all(&cfg.audit_dir).map_err(|e| format!("audit_dir: {e}"))?;
        let open = |n: &str| OpenOptions::new().create(true).append(true).open(format!("{}/{}", cfg.audit_dir, n)).map_err(|e| format!("{n}: {e}"));
        let out = AuditOut { audit: open("audit.jsonl")?, cps: open("checkpoints.jsonl")?, persisted: 0, last_cp: 0, own_cps: Vec::new() };
        let upstream: SocketAddr = cfg.upstream.parse().map_err(|e| format!("upstream: {e}"))?;
        let l = TcpListener::bind(&cfg.listen).map_err(|e| format!("listen: {e}"))?;
        let al = TcpListener::bind(&cfg.admin_listen).map_err(|e| format!("admin_listen: {e}"))?;
        let (addr, admin_addr) = (l.local_addr().unwrap(), al.local_addr().unwrap());
        let lim = Limits { max_request_line: 8192, max_header_bytes: cfg.limits.max_header_bytes, max_headers: 64, max_body: cfg.limits.max_body };
        let st = Arc::new(St {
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
            tls,
            waf,
            policies,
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
        let log = self.engine.audit.lock().unwrap();
        let recs = log.records();
        let mut wrote = false;
        while out.persisted < recs.len() {
            let line = serde_json::to_string(&recs[out.persisted]).unwrap();
            let _ = writeln!(out.audit, "{line}");
            out.persisted += 1;
            wrote = true;
        }
        let due = recs.len() - out.last_cp >= self.cfg.checkpoint_every || (force_checkpoint && recs.len() > out.last_cp);
        if due {
            let cp = log.checkpoint();
            let _ = writeln!(out.cps, "{}", serde_json::to_string(&cp).unwrap());
            out.own_cps.push(cp.clone());
            if let Some(tx) = self.anchor_tx.lock().unwrap().as_ref() {
                let _ = tx.send(cp.clone());
            }
            out.last_cp = recs.len();
            let _ = out.audit.sync_data();
            let _ = out.cps.sync_data();
        } else if wrote {
            let _ = out.audit.flush();
        }
    }

    fn auth_fail(&self, peer: &SocketAddr, req: &Request, code: &str) -> Resp {
        self.m.auth_fail.fetch_add(1, SeqCst);
        self.audit_unauth(peer, req.target.as_bytes(), &format!("deny:{code}"));
        let v = if self.cfg.verbose_errors { json!({"error":"unauthorized","code":code}) } else { json!({"error":"unauthorized"}) };
        jr(401, v)
    }

    fn rate_ok(&self, agent: &str, now: u64) -> bool {
        let lim = self.cfg.limits.per_agent_rps;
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
        let mut r = self.handle_inner(req, peer, bound, stream);
        self.persist_audit(false);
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

    fn policy(&self, prefix: &str) -> Option<&RoutePolicy> {
        self.policies.get(prefix)
    }

    /// 401 with an RFC 9728 pointer when the path belongs to an MCP route.
    fn auth_fail_p14(&self, peer: &SocketAddr, req: &Request, code: &str) -> Resp {
        let mut r = self.auth_fail(peer, req, code);
        if let Some(route) = self.cfg.routes.iter().find(|r| route_matches(&r.prefix, req.path())) {
            if self.policy(&route.prefix).map(|p| p.mcp.is_some()).unwrap_or(false) {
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
        let sess = id.cnf;
        {
            let mut seen = self.seen.lock().unwrap();
            if seen.len() < 100_000 || seen.contains_key(&id.agent) {
                let e = seen.entry(id.agent.clone()).or_insert_with(|| Seen { human: id.human.clone(), kind: id.kind, first: now, last: now, requests: 0, peers: Default::default() });
                e.last = now;
                e.requests += 1;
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

        // 5. route (default deny)
        let Some(route) = self.cfg.routes.iter().find(|r| route_matches(&r.prefix, req.path()) && (r.methods.is_empty() || r.methods.iter().any(|m| *m == req.method))) else {
            self.m.no_route.fetch_add(1, SeqCst);
            self.engine.audit.lock().unwrap().append(now, &hex(&sess[..4]), "route", "deny:no_route", req.target.as_bytes());
            return jr(404, json!({"error":"no_route"}));
        };
        let mut effect = parse_effect(&route.effect).unwrap();
        let pol = self.policy(&route.prefix).cloned().unwrap_or_default();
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
        let mode = waf_mode(&self.cfg, route);
        if mode != "off" {
            let verdict = self.waf_check(req, peer);
            match (mode, verdict) {
                ("enforce", Ok(Some((status, rule)))) => {
                    self.m.waf_blocked.fetch_add(1, SeqCst);
                    audit("waf", format!("block:{rule}"));
                    return jr(status, json!({"error":"waf_blocked","rule_id":rule}));
                }
                ("enforce", Err(why)) => {
                    self.m.waf_errors.fetch_add(1, SeqCst);
                    audit("waf", format!("error:{why}"));
                    return jr(503, json!({"error":"waf_unavailable"}));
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
                self.m.deny.fetch_add(1, SeqCst);
                let _ = e;
                return jr(403, json!({"error":"delegation_denied"}));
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
                        return jr(403, json!({"error":"pdp_denied"}));
                    }
                    Err(e) => {
                        self.m.pdp_errors.fetch_add(1, SeqCst);
                        audit("pdp", format!("error:{}", e.chars().take(60).collect::<String>()));
                        return jr(403, json!({"error":"pdp_unavailable"}));
                    }
                }
            }
        }

        // 5f. outbound data-loss prevention on the URL and body
        let mut body_out = req.body.clone();
        let mut dlp_mode = pol.dlp.clone().or_else(|| self.cfg.dlp.as_ref().map(|d| d.default_mode.clone())).unwrap_or_else(|| "off".into());
        if id.kind.starts_with("platform-") && (dlp_mode == "off" || dlp_mode == "monitor") {
            dlp_mode = "block".into(); // platform agents: at least block
        }
        if dlp_mode != "off" {
            let entropy = self.cfg.dlp.as_ref().map(|d| d.entropy).unwrap_or(false);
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
                            return jr(403, json!({"error":"dlp_blocked","rules":high}));
                        }
                    },
                    _ => {
                        self.m.dlp_blocked.fetch_add(1, SeqCst);
                        audit("dlp", format!("block:{rules}"));
                        return jr(403, json!({"error":"dlp_blocked","rules":high}));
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

        // 7. policy engine: canary scan, taint rules, step-up approval, honeypot sink. The action is the request as
        //    the agent signed it (approvals bind to that), not the redacted body.
        let action = Action { method: req.method.clone(), path: req.target.clone(), body: req.body.clone(), effect };
        let out = self.engine.authorize_with(sess, &action, approval.as_ref(), now, force_approval);
        match out.decision {
            Decision::Allow if out.forwarded => {}
            Decision::Sink => {
                self.m.sink.fetch_add(1, SeqCst);
                return Resp { status: 200, headers: vec![("content-type".into(), "application/json".into())], body: out.response, close: false };
            }
            Decision::StepUp => {
                self.m.stepup.fetch_add(1, SeqCst);
                let snap = self.engine.session_snapshot(&sess);
                let mut v = json!({"error":"approval_required","reason":out.reason,"action_hash":hex(&action_hash(&action)),"session":hex(&sess),"taint_epoch":snap.taint_epoch});
                // what the approver is shown comes from the gateway's own parse of the call, never from agent text
                if let Some(crate::mcp::Call::Tool { name, args, .. }) = &mcp_call {
                    v["tool"] = json!(name);
                    v["arguments"] = args.clone();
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
        let up = match self.forward(req, &body_out, &id, &sess, &pol, &scope, pol.mcp.is_some(), now) {
            Ok(u) => u,
            Err(why) => {
                self.m.upstream_err.fetch_add(1, SeqCst);
                audit("upstream", format!("error:{why}"));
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
        let inspect = id.kind.starts_with("platform-") || pol.inspect_response.unwrap_or(pol.mcp.is_some() || self.cfg.dlp.as_ref().map(|d| d.inspect_responses).unwrap_or(false));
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
    fn forward(&self, req: &Request, body: &[u8], id: &Ident, sess: &[u8; 32], pol: &RoutePolicy, scope: &str, mcp: bool, now: u64) -> Result<Up, &'static str> {
        let lim = &self.cfg.limits;
        let mut s = TcpStream::connect_timeout(&self.upstream, Duration::from_millis(lim.upstream_connect_ms)).map_err(|_| "connect")?;
        let _ = s.set_read_timeout(Some(Duration::from_millis(lim.upstream_read_ms)));
        let _ = s.set_write_timeout(Some(Duration::from_millis(lim.upstream_read_ms)));
        // HTTP/1.0 + Connection: close => the upstream cannot answer with chunked encoding
        let mut head = format!("{} {} HTTP/1.0\r\nHost: {}\r\n", req.method, req.target, self.upstream);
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
        s.take(limit).read_to_end(&mut buf).map_err(|_| "read")?;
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
        let ok = req.single_header("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(|t| ct_eq(t, &self.admin_token)).unwrap_or(false);
        let resp = if !ok {
            jr(401, json!({"error":"unauthorized"}))
        } else {
            match (req.method.as_str(), req.path()) {
                ("GET", "/healthz") => {
                    let fenced = self.rev.as_ref().map(|r| r.is_fenced()).unwrap_or(false);
                    jr(if fenced { 503 } else { 200 }, json!({"status": if fenced {"fenced"} else {"ok"}}))
                }
                ("GET", "/metrics") => {
                    let m = &self.m;
                    jr(200, json!({"requests":m.requests.load(SeqCst),"auth_fail":m.auth_fail.load(SeqCst),"allowed":m.allowed.load(SeqCst),
                        "stepup":m.stepup.load(SeqCst),"sink":m.sink.load(SeqCst),"deny":m.deny.load(SeqCst),"upstream_err":m.upstream_err.load(SeqCst),
                        "bad_request":m.bad_request.load(SeqCst),"rate_limited":m.rate_limited.load(SeqCst),"fenced":m.fenced.load(SeqCst),
                        "conns_rejected":m.conns_rejected.load(SeqCst),"no_route":m.no_route.load(SeqCst),
                        "unauth_audit_dropped":m.unauth_audit_dropped.load(SeqCst),"store_unavailable":m.store_unavailable.load(SeqCst),"tls_hybrid_handshakes":m.tls_hybrid.load(SeqCst),"tls_classical_handshakes":m.tls_classical.load(SeqCst),"tls_handshake_failures":m.tls_failures.load(SeqCst),"open_connections":self.nconns.load(SeqCst),
                        "waf_inspected":m.waf_inspected.load(SeqCst),"waf_blocked":m.waf_blocked.load(SeqCst),"waf_would_block":m.waf_would_block.load(SeqCst),"waf_errors":m.waf_errors.load(SeqCst),
                        "mcp_denied":m.mcp_denied.load(SeqCst),"mcp_tools_hidden":m.mcp_tools_hidden.load(SeqCst),"mcp_pin_changes":m.mcp_pin_changes.load(SeqCst),
                        "dlp_blocked":m.dlp_blocked.load(SeqCst),"dlp_redacted":m.dlp_redacted.load(SeqCst),"dlp_monitored":m.dlp_monitored.load(SeqCst),"injection_flagged":m.injection_flagged.load(SeqCst),
                        "pdp_denied":m.pdp_denied.load(SeqCst),"pdp_errors":m.pdp_errors.load(SeqCst),"delegated_requests":m.delegated_requests.load(SeqCst),"wimse_requests":m.wimse_requests.load(SeqCst),
                        "txn_minted":m.txn_minted.load(SeqCst),"anchors_ok":m.anchors_ok.load(SeqCst),"anchor_errors":m.anchor_errors.load(SeqCst),
                        "platform_requests":m.platform_requests.load(SeqCst),"platform_denied":m.platform_denied.load(SeqCst),"clf_flagged":m.clf_flagged.load(SeqCst),"clf_unavailable":m.clf_unavailable.load(SeqCst)}))
                }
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
                    let recs: Vec<Value> = self.engine.audit.lock().unwrap().records().iter().map(|r| serde_json::to_value(r).unwrap()).collect();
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
