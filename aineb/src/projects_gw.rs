//! v2 projects on the gateway (docs/design/v2-projects.md, M2).
//!
//! The gateway holds one signed bundle per project (`projects::ProjectBundle`): its agent prefix, routes, each with
//! its own upstream, and its approvers. It finds an agent's project from the agent ID the identity service signed,
//! and searches only that project's routes, so one project's agents cannot reach another project's routes.
//! Bundles are signed with the project release key, which this gateway trusts for project bundles only. They are
//! kept in `state_dir` and verified again on every start (one that fails stops the start).
//! Upstream addresses are checked on every connection, after DNS, against the company baseline.

use crate::projects::{self, Baseline, ProjectBundle, ProjectRoute, SignedBundle, Upstream};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProjectsCfg {
    /// hex Ed25519 public key of the project release key (held by aineb-projects). Never the `management.release_pubkey`.
    pub release_pubkey: String,
    /// where the gateway keeps each project's signed bundle
    pub state_dir: String,
    /// the company rules: which internal upstreams are allowed
    #[serde(default)]
    pub baseline: Baseline,
    /// agents that belong to no project: false (default) = they use the gateway's own `routes` and `upstream`, as
    /// before v2; true = they are refused (`NoProject`)
    #[serde(default)]
    pub refuse_unassigned: bool,
    /// PEM file of extra CAs to trust for project upstreams over TLS (besides the public web roots)
    #[serde(default)]
    pub upstream_ca_file: Option<String>,
}

pub trait Rw: Read + Write + Send {}
impl<T: Read + Write + Send> Rw for T {}

pub struct ProjGw {
    vk: VerifyingKey,
    dir: PathBuf,
    pub base: Baseline,
    pub refuse_unassigned: bool,
    table: RwLock<BTreeMap<String, Arc<ProjectBundle>>>,
    write: Mutex<()>,
    tls: Arc<rustls::ClientConfig>,
}

/// Why a bundle was not installed: HTTP status, error code, detail.
pub type Refused = (u16, &'static str, String);

fn overlap(table: &BTreeMap<String, Arc<ProjectBundle>>, b: &ProjectBundle) -> Option<String> {
    table.values().find(|o| o.project != b.project && projects::prefixes_overlap(&o.agent_prefix, &b.agent_prefix)).map(|o| o.project.clone())
}

impl ProjGw {
    pub fn open(cfg: &ProjectsCfg) -> Result<ProjGw, String> {
        let vk = projects::unhex32(&cfg.release_pubkey).and_then(|k| VerifyingKey::from_bytes(&k).ok()).ok_or("projects.release_pubkey: 64 hex characters, an Ed25519 public key")?;
        for c in &cfg.baseline.allow_private_upstreams {
            let ok = c.split_once('/').and_then(|(n, _)| n.parse().ok()).is_some_and(|ip| projects::cidr_contains(c, ip));
            if !ok {
                return Err(format!("projects.baseline: {c} is not a CIDR"));
            }
        }
        let dir = PathBuf::from(&cfg.state_dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("projects.state_dir: {e}"))?;
        let mut table = BTreeMap::new();
        let mut names: Vec<_> = std::fs::read_dir(&dir).map_err(|e| format!("projects.state_dir: {e}"))?.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
        names.sort();
        for p in names {
            let s: SignedBundle = serde_json::from_slice(&std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?).map_err(|e| format!("{}: {e}", p.display()))?;
            let b = projects::open_bundle(&vk, &s).map_err(|e| format!("{}: {e} (refusing to start)", p.display()))?;
            if p.file_stem().and_then(|s| s.to_str()) != Some(b.project.as_str()) {
                return Err(format!("{}: holds project {} (refusing to start)", p.display(), b.project));
            }
            if let Some(o) = overlap(&table, &b) {
                return Err(format!("{}: agent prefix overlaps project {o} (refusing to start)", p.display()));
            }
            table.insert(b.project.clone(), Arc::new(b));
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(f) = &cfg.upstream_ca_file {
            let mut rd = BufReader::new(std::fs::File::open(f).map_err(|e| format!("projects.upstream_ca_file: {e}"))?);
            for c in rustls_pemfile::certs(&mut rd) {
                roots.add(c.map_err(|e| format!("projects.upstream_ca_file: {e}"))?).map_err(|e| format!("projects.upstream_ca_file: {e}"))?;
            }
        }
        let provider = crate::server::tls_provider("hybrid_preferred")?;
        let tls = rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().map_err(|e| e.to_string())?.with_root_certificates(roots).with_no_client_auth();
        Ok(ProjGw { vk, dir, base: cfg.baseline.clone(), refuse_unassigned: cfg.refuse_unassigned, table: RwLock::new(table), write: Mutex::new(()), tls: Arc::new(tls) })
    }

    /// The project an agent belongs to. Prefixes never overlap, so there is at most one.
    pub fn for_agent(&self, agent: &str) -> Option<Arc<ProjectBundle>> {
        self.table.read().unwrap().values().find(|b| agent.starts_with(&b.agent_prefix)).cloned()
    }
    pub fn get(&self, id: &str) -> Option<Arc<ProjectBundle>> {
        self.table.read().unwrap().get(id).cloned()
    }
    pub fn list(&self) -> Vec<Arc<ProjectBundle>> {
        self.table.read().unwrap().values().cloned().collect()
    }

    /// Every project's approvers, named "<project>/<name>" so an approver can only ever approve in their project.
    pub fn approvers(&self) -> Vec<(String, VerifyingKey)> {
        let mut out = vec![];
        for b in self.table.read().unwrap().values() {
            for a in &b.approvers {
                if let Some(k) = projects::unhex32(&a.pubkey).and_then(|k| VerifyingKey::from_bytes(&k).ok()) {
                    out.push((format!("{}/{}", b.project, a.name), k));
                }
            }
        }
        out
    }

    /// Install a signed bundle. Ok(false) when it is the release already installed. A project's agent prefix never
    /// changes, its release number only goes up, and its prefix may not overlap another project's.
    pub fn install(&self, s: &SignedBundle) -> Result<(bool, Arc<ProjectBundle>), Refused> {
        let b = projects::open_bundle(&self.vk, s).map_err(|e| (403, "bad_bundle", e))?;
        let _w = self.write.lock().unwrap();
        let cur = self.get(&b.project);
        if let Some(c) = &cur {
            if b.seq == c.seq && **c == b {
                return Ok((false, c.clone()));
            }
            if b.seq <= c.seq {
                return Err((409, "stale_release", format!("project {} is at release {}; got {}", b.project, c.seq, b.seq)));
            }
            if b.agent_prefix != c.agent_prefix {
                return Err((409, "prefix_change", "a project's agent prefix never changes".into()));
            }
        }
        if let Some(o) = overlap(&self.table.read().unwrap(), &b) {
            return Err((409, "prefix_overlaps", format!("the agent prefix overlaps project {o}'s")));
        }
        let path = self.dir.join(format!("{}.json", b.project));
        let tmp = self.dir.join(format!(".{}.json.tmp", b.project));
        let write = || -> std::io::Result<()> {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(serde_json::to_string(s).unwrap().as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &path)
        };
        write().map_err(|e| (500, "persist_failed", e.to_string()))?;
        let b = Arc::new(b);
        self.table.write().unwrap().insert(b.project.clone(), b.clone());
        Ok((true, b))
    }

    /// Connect to a project route's upstream. The name is resolved now, and every address is checked against the
    /// baseline before connecting; internal names are refused unless the baseline lists them. Returns the stream
    /// (TLS when the route says so) and the Host header value.
    pub fn connect(&self, r: &ProjectRoute, connect_ms: u64, io_ms: u64) -> Result<(Box<dyn Rw>, String), &'static str> {
        let up = projects::parse_upstream(&r.upstream).map_err(|_| "bad_upstream")?;
        let (addrs, host, sni): (Vec<SocketAddr>, String, rustls::pki_types::ServerName<'static>) = match &up {
            Upstream::Ip(ip, port) => {
                let host = SocketAddr::new(*ip, *port).to_string();
                (vec![SocketAddr::new(*ip, *port)], host, rustls::pki_types::ServerName::IpAddress((*ip).into()))
            }
            Upstream::Host(h, port) => {
                if projects::is_internal_host(h) && !self.base.allow_internal_hosts.iter().any(|a| a.eq_ignore_ascii_case(h)) {
                    return Err("upstream_refused");
                }
                let addrs = (h.as_str(), *port).to_socket_addrs().map_err(|_| "upstream_dns")?.collect();
                let sni = rustls::pki_types::ServerName::try_from(h.clone()).map_err(|_| "bad_upstream")?;
                (addrs, format!("{h}:{port}"), sni)
            }
        };
        // every address the name resolves to must be allowed, not just the first: otherwise the answer's order decides
        if addrs.is_empty() || addrs.iter().any(|a| !projects::connect_allowed(a.ip(), &self.base)) {
            return Err("upstream_refused");
        }
        let mut last = "connect";
        for a in &addrs {
            let Ok(tcp) = TcpStream::connect_timeout(a, Duration::from_millis(connect_ms)) else { continue };
            // the peer we actually reached must still be an allowed address
            if !tcp.peer_addr().is_ok_and(|p| projects::connect_allowed(p.ip(), &self.base)) {
                last = "upstream_refused";
                continue;
            }
            let _ = tcp.set_read_timeout(Some(Duration::from_millis(io_ms)));
            let _ = tcp.set_write_timeout(Some(Duration::from_millis(io_ms)));
            if !r.tls {
                return Ok((Box::new(tcp), host));
            }
            let conn = rustls::ClientConnection::new(self.tls.clone(), sni.clone()).map_err(|_| "tls")?;
            return Ok((Box::new(rustls::StreamOwned::new(conn, tcp)), host));
        }
        Err(last)
    }
}
