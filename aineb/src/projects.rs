//! v2 projects (docs/design/v2-projects.md): the rules.
//!
//! Who may do what in a project (the permission matrix, section 3 of the design), how risky a change to a
//! project's routes is (section 4.3), who may apply it, and the checks on agent prefixes and upstream addresses.
//! Everything here is pure: no I/O, no clock. The service (`projects_svc`) and, from M2, the gateway call it.
//!
//! The rules hold whatever the caller claims: the risk of a change is computed from the change itself, an author
//! can never approve their own loosening or high-risk change, and "stricter" always wins when answers combine.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// ------------------------------------------------------------------ roles and the permission matrix

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// company-wide (configured on the service, never granted by a project)
    CompanyAdmin,
    Owner,
    ProjectAdmin,
    Approver,
    Member,
}
pub const ROLES: [Role; 5] = [Role::CompanyAdmin, Role::Owner, Role::ProjectAdmin, Role::Approver, Role::Member];

/// Everything someone can do inside a project. Requesting a project is open to anyone signed in and is not here.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Action {
    ReviewProject,
    RequestArchive,
    ArchiveProject,
    ManagePeople,
    ManageAdmins,
    TransferOwner,
    ProposeChange,
    ApplyTightening,
    ApproveLoosening,
    ApproveHighRisk,
    Enforce,
    Rollback,
    ApproveHeldAction,
    DenyHeldAction,
    BlockInProject,
    RevokeEverywhere,
    CreateKey,
    ViewProject,
    SeeBodies,
    ExportAudit,
    /// M4: which people may get passes for which of the project's agents (identity-service grants)
    ManageGrants,
}
pub const ACTIONS: [Action; 21] = [
    Action::ReviewProject,
    Action::RequestArchive,
    Action::ArchiveProject,
    Action::ManagePeople,
    Action::ManageAdmins,
    Action::TransferOwner,
    Action::ProposeChange,
    Action::ApplyTightening,
    Action::ApproveLoosening,
    Action::ApproveHighRisk,
    Action::Enforce,
    Action::Rollback,
    Action::ApproveHeldAction,
    Action::DenyHeldAction,
    Action::BlockInProject,
    Action::RevokeEverywhere,
    Action::CreateKey,
    Action::ViewProject,
    Action::SeeBodies,
    Action::ExportAudit,
    Action::ManageGrants,
];

/// The permission matrix for one role. `members_see_bodies` is the project's setting (off by default).
/// Rules that depend on who wrote a change (the author never approves their own loosening) live in `can_apply`.
pub fn role_allows(role: Role, action: Action, members_see_bodies: bool) -> bool {
    use Action::*;
    use Role::*;
    match action {
        ReviewProject | ArchiveProject | ApproveHighRisk | RevokeEverywhere => role == CompanyAdmin,
        RequestArchive | ManagePeople | ManageAdmins | TransferOwner => matches!(role, CompanyAdmin | Owner),
        ProposeChange => role == ProjectAdmin,
        ApplyTightening | ApproveLoosening | Enforce | Rollback | ManageGrants => matches!(role, CompanyAdmin | ProjectAdmin),
        ApproveHeldAction => role == Approver,
        DenyHeldAction => matches!(role, CompanyAdmin | Owner | ProjectAdmin | Approver),
        BlockInProject | CreateKey | ExportAudit => matches!(role, CompanyAdmin | Owner | ProjectAdmin),
        ViewProject => true,
        SeeBodies => role != Member || members_see_bodies,
    }
}

/// A person may do `action` if any of their roles allows it.
pub fn allowed(roles: &[Role], action: Action, members_see_bodies: bool) -> bool {
    roles.iter().any(|r| role_allows(*r, action, members_see_bodies))
}

// ------------------------------------------------------------------ routes, decisions and risk

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    NeedsApproval,
    Deny,
} // later = stricter

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Read,
    WriteReversible,
    WriteIrreversible,
    Money,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "snake_case")]
pub enum WafMode {
    Off,
    Monitor,
    Enforce,
} // later = stricter

/// One API a project's agents may call. Routes belong to exactly one project and each has its own upstream.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct ProjectRoute {
    pub prefix: String,
    pub methods: Vec<String>,
    pub effect: Effect,
    /// "host:port" or "ip:port"
    pub upstream: String,
    pub rule: Decision,
    #[serde(default)]
    pub response_untrusted: bool,
    pub waf: WafMode,
    pub rate_per_agent: u32,
    /// connect to the upstream with TLS (default). Plain HTTP is for upstreams on a network you control.
    #[serde(default = "yes")]
    pub tls: bool,
    /// v2 (M4): SaaS-platform agents of the project may use this route on these tiers ("dpop", "bearer"). Empty: only
    /// agents with AINEB passes. Adding a tier loosens; adding "bearer" (a token that can be replayed) is high risk.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub platform_tiers: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    Tightens,
    Loosens,
    High,
}

/// How risky is replacing `old` with `new`? `None` on one side is an added or removed route.
/// `private_upstream` is true when `new`'s upstream is an internal address (allowed only by the baseline).
pub fn route_risk(old: Option<&ProjectRoute>, new: Option<&ProjectRoute>, private_upstream: bool) -> Risk {
    match (old, new) {
        (_, None) => Risk::Tightens, // removing a route closes it
        (_, Some(n)) if private_upstream || matches!(n.effect, Effect::Money | Effect::WriteIrreversible) => Risk::High,
        // a bearer-tier platform token can be replayed by whoever copies it: admitting it is high risk
        (o, Some(n)) if n.platform_tiers.iter().any(|t| t == "bearer") && !o.is_some_and(|o| o.platform_tiers.iter().any(|t| t == "bearer")) => Risk::High,
        (None, Some(_)) => Risk::Loosens, // opening something new
        (Some(o), Some(n)) => {
            if !same_upstream(&o.upstream, &n.upstream) || o.effect != n.effect || (o.tls && !n.tls) {
                Risk::High
            } else if n.platform_tiers.iter().any(|t| !o.platform_tiers.contains(t))
                || n.rule < o.rule
                || n.waf < o.waf
                || n.rate_per_agent > o.rate_per_agent
                || n.methods.iter().any(|m| !o.methods.contains(m))
                || (o.response_untrusted && !n.response_untrusted)
                || n.prefix != o.prefix
            {
                Risk::Loosens
            } else {
                Risk::Tightens
            }
        }
    }
}

/// Turning request bodies on for members is high risk; turning them off tightens.
pub fn bodies_risk(on: bool) -> Risk {
    if on {
        Risk::High
    } else {
        Risk::Tightens
    }
}

/// A change request is as risky as its riskiest part.
pub fn change_risk(parts: impl IntoIterator<Item = Risk>) -> Risk {
    parts.into_iter().max().unwrap_or(Risk::Tightens)
}

/// Can `who` (holding `roles` in the project) apply or approve a change of `risk` written by `author`?
pub fn can_apply(risk: Risk, author: &str, who: &str, roles: &[Role]) -> Result<(), &'static str> {
    let own = who.eq_ignore_ascii_case(author);
    match risk {
        Risk::Tightens if allowed(roles, Action::ApplyTightening, false) => Ok(()),
        Risk::Loosens if own => Err("someone other than the author must approve a change that loosens security"),
        Risk::Loosens if allowed(roles, Action::ApproveLoosening, false) => Ok(()),
        Risk::High if own => Err("someone other than the author must approve a high-risk change"),
        Risk::High if allowed(roles, Action::ApproveHighRisk, false) => Ok(()),
        Risk::High => Err("a company admin must approve a high-risk change"),
        _ => Err("only project admins and company admins change routes"),
    }
}

/// The project's rule, then the company baseline; the stricter one wins. (Used by the gateway from M2.)
pub fn with_baseline(rule: Decision, effect: Effect, read_outside_content: bool, base: &Baseline) -> Decision {
    if base.money_after_outside_content_needs_approval && matches!(effect, Effect::Money | Effect::WriteIrreversible) && read_outside_content {
        rule.max(Decision::NeedsApproval)
    } else {
        rule
    }
}

// ------------------------------------------------------------------ the company baseline

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    #[serde(default = "yes")]
    pub money_after_outside_content_needs_approval: bool,
    #[serde(default = "d_ttl")]
    pub max_pass_ttl_secs: u32,
    /// CIDRs of internal addresses a project may use as an upstream (each use is still a high-risk change)
    #[serde(default)]
    pub allow_private_upstreams: Vec<String>,
    /// internal host names (e.g. "ledger.internal") a project may use as an upstream (high-risk change)
    #[serde(default)]
    pub allow_internal_hosts: Vec<String>,
    #[serde(default = "d_waf")]
    pub default_waf: WafMode,
}
fn yes() -> bool {
    true
}
fn d_ttl() -> u32 {
    300
}
fn d_waf() -> WafMode {
    WafMode::Monitor
}
impl Default for Baseline {
    fn default() -> Self {
        Baseline { money_after_outside_content_needs_approval: true, max_pass_ttl_secs: 300, allow_private_upstreams: vec![], allow_internal_hosts: vec![], default_waf: WafMode::Monitor }
    }
}

// ------------------------------------------------------------------ project ids, agent prefixes, routes

/// Project ids: 3–40 characters of [a-z0-9-], starting with a letter, no "--", not ending in "-".
pub fn valid_project_id(id: &str) -> bool {
    let b = id.as_bytes();
    (3..=40).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && *b.last().unwrap() != b'-'
        && !id.contains("--")
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Agent prefixes are strict so that two prefixes can be compared byte by byte: `spiffe://<trust domain>/<path>/`
/// in lowercase [a-z0-9._-], ending in "/", with no empty, "." or ".." segments and no percent-encoding.
pub fn valid_agent_prefix(p: &str) -> Result<(), &'static str> {
    let rest = p.strip_prefix("spiffe://").ok_or("an agent prefix starts with spiffe://")?;
    if !p.ends_with('/') {
        return Err("an agent prefix ends with /");
    }
    if p.len() > 200 {
        return Err("an agent prefix has at most 200 characters");
    }
    if !rest.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-/".contains(&c)) {
        return Err("an agent prefix uses only lowercase letters, digits, '.', '_', '-' and '/'");
    }
    let segs: Vec<&str> = rest.trim_end_matches('/').split('/').collect();
    if segs.len() < 2 {
        return Err("an agent prefix names a trust domain and at least one path segment");
    }
    if segs.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return Err("an agent prefix has no empty, '.' or '..' segments");
    }
    Ok(())
}

/// Two prefixes overlap if either is a prefix of the other: an agent could then belong to both projects.
pub fn prefixes_overlap(a: &str, b: &str) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

pub const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

pub fn valid_route(r: &ProjectRoute) -> Result<(), String> {
    let p = &r.prefix;
    if !p.starts_with('/') || p.len() > 200 {
        return Err("prefix: starts with / and has at most 200 characters".into());
    }
    if !p.bytes().all(|c| c.is_ascii_alphanumeric() || b"/._-~".contains(&c)) {
        return Err("prefix: letters, digits and / . _ - ~ only".into());
    }
    if p.split('/').any(|s| s == "." || s == "..") || p.contains("//") {
        return Err("prefix: no '.', '..' or empty segments".into());
    }
    if r.platform_tiers.len() > 2 || r.platform_tiers.iter().any(|t| t != "dpop" && t != "bearer") || (r.platform_tiers.len() == 2 && r.platform_tiers[0] == r.platform_tiers[1]) {
        return Err("platform_tiers: dpop and/or bearer".into());
    }
    if r.methods.is_empty() || r.methods.iter().any(|m| !METHODS.contains(&m.as_str())) {
        return Err(format!("methods: one or more of {}", METHODS.join(", ")));
    }
    if r.rate_per_agent == 0 || r.rate_per_agent > 10_000 {
        return Err("rate_per_agent: 1 to 10000 requests a second".into());
    }
    parse_upstream(&r.upstream).map(|_| ())
}

// ------------------------------------------------------------------ upstream addresses

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Upstream {
    Ip(IpAddr, u16),
    Host(String, u16),
}

/// "ip:port", "[v6]:port" or "host:port". A host that is really an IP address in another spelling
/// ("2130706433", "0x7f.1", "127.1", "0177.0.0.1") is read as that address, the way inet_aton would.
pub fn parse_upstream(s: &str) -> Result<Upstream, String> {
    let s = s.trim();
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:").ok_or("upstream: [ipv6]:port")?;
        (h, p)
    } else {
        s.rsplit_once(':').ok_or("upstream: host:port")?
    };
    let port: u16 = port.parse().ok().filter(|p| *p > 0).ok_or("upstream: a port from 1 to 65535")?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(Upstream::Ip(ip, port));
    }
    if let Some(v4) = parse_ipv4_lenient(host) {
        return Ok(Upstream::Ip(IpAddr::V4(v4), port));
    }
    let h = host.to_ascii_lowercase();
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'));
    if !ok {
        return Err(format!("upstream: {host} is not a valid host name"));
    }
    Ok(Upstream::Host(h, port))
}

fn same_upstream(a: &str, b: &str) -> bool {
    match (parse_upstream(a), parse_upstream(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// inet_aton-style IPv4: 1 to 4 parts, each decimal, 0x-hex or 0-octal; the last part fills the remaining bytes.
pub fn parse_ipv4_lenient(s: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut nums = Vec::with_capacity(parts.len());
    for p in &parts {
        let v = if let Some(h) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            if h.is_empty() {
                0
            } else {
                u64::from_str_radix(h, 16).ok()?
            }
        } else if p.len() > 1 && p.starts_with('0') {
            u64::from_str_radix(&p[1..], 8).ok()?
        } else if !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()) {
            p.parse::<u64>().ok()?
        } else {
            return None;
        };
        nums.push(v);
    }
    let n = nums.len();
    for v in &nums[..n - 1] {
        if *v > 255 {
            return None;
        }
    }
    let last_bits = 8 * (5 - n as u32);
    if last_bits < 64 && nums[n - 1] >= (1u64 << last_bits) {
        return None;
    }
    let mut ip: u32 = 0;
    for (i, v) in nums[..n - 1].iter().enumerate() {
        ip |= (*v as u32) << (24 - 8 * i);
    }
    ip |= nums[n - 1] as u32;
    Some(Ipv4Addr::from(ip))
}

/// Addresses a project may not send agent traffic to without the baseline's permission.
pub fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => internal_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = embedded_v4(v6) {
                return internal_v4(v4);
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // link local fe80::/10
                || (s[0] & 0xffc0) == 0xfec0 // site local (deprecated) fec0::/10
        }
    }
}

fn internal_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local() // 169.254.0.0/16, cloud metadata
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10, carrier-grade NAT
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15, benchmarking
}

/// IPv4 carried inside IPv6: mapped (::ffff:a.b.c.d), compatible (::a.b.c.d) and NAT64 (64:ff9b::/96).
fn embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    let tail = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
    let mapped = s[..5].iter().all(|x| *x == 0) && s[5] == 0xffff;
    let compatible = s[..6].iter().all(|x| *x == 0) && !(s[6] == 0 && s[7] <= 1);
    let nat64 = s[0] == 0x64 && s[1] == 0xff9b && s[2..6].iter().all(|x| *x == 0);
    (mapped || compatible || nat64).then_some(tail)
}

/// Host names that only make sense inside a network: refused unless the baseline lists them.
pub fn is_internal_host(h: &str) -> bool {
    let h = h.trim_end_matches('.');
    h == "localhost"
        || !h.contains('.')
        || [".localhost", ".local", ".internal", ".intranet", ".lan", ".home", ".corp", ".private"].iter().any(|s| h.ends_with(s))
}

/// The upstream check when a change is proposed. Ok(true): internal but allowed by the baseline (the change is
/// then high risk). Ok(false): a public address or name. The gateway checks the resolved address again on every
/// connection (M2), so a public name that later points inside the network is still refused.
pub fn check_upstream(up: &str, base: &Baseline) -> Result<bool, String> {
    match parse_upstream(up)? {
        Upstream::Ip(ip, _) => {
            if !is_internal_ip(ip) {
                return Ok(false);
            }
            if base.allow_private_upstreams.iter().any(|c| cidr_contains(c, ip)) {
                Ok(true)
            } else {
                Err(format!("upstream {ip} is an internal address; a company admin must allow its range in the baseline"))
            }
        }
        Upstream::Host(h, _) => {
            if !is_internal_host(&h) {
                return Ok(false);
            }
            if base.allow_internal_hosts.iter().any(|a| a.eq_ignore_ascii_case(&h)) {
                Ok(true)
            } else {
                Err(format!("upstream {h} is an internal name; a company admin must allow it in the baseline"))
            }
        }
    }
}

/// "10.0.0.0/8" or "fd00::/8" contains `ip`? A malformed CIDR contains nothing.
pub fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    let Some((net, bits)) = cidr.split_once('/') else { return false };
    let Ok(bits) = bits.parse::<u32>() else { return false };
    match (net.parse::<IpAddr>(), ip) {
        (Ok(IpAddr::V4(n)), IpAddr::V4(a)) if bits <= 32 => {
            let m = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            (u32::from(n) & m) == (u32::from(a) & m)
        }
        (Ok(IpAddr::V6(n)), IpAddr::V6(a)) if bits <= 128 => {
            let m = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            (u128::from(n) & m) == (u128::from(a) & m)
        }
        _ => false,
    }
}

// ------------------------------------------------------------------ signed project releases (M2)

/// What one project looks like on a gateway: its agent prefix, routes and approvers. Signed with the project release
/// key, which gateways trust for project bundles only: a bundle has no field that can touch company settings, the
/// baseline or another project, and unknown fields are refused.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProjectBundle {
    /// format version, 1
    pub v: u8,
    pub project: String,
    /// the project's release number; a gateway only moves forward
    pub seq: u64,
    pub agent_prefix: String,
    /// false once the project is archived: every agent of it is refused
    pub active: bool,
    pub routes: Vec<ProjectRoute>,
    #[serde(default)]
    pub approvers: Vec<BundleApprover>,
    /// requests a second across all of the project's agents, on each gateway
    pub rate_per_project: u32,
    pub issued_at: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BundleApprover {
    pub name: String,
    /// hex Ed25519 public key
    pub pubkey: String,
}

/// The bundle as JSON text and an Ed25519 signature (hex) over `BUNDLE_DOMAIN || text`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SignedBundle {
    pub bundle: String,
    pub sig: String,
}

pub const BUNDLE_DOMAIN: &[u8] = b"aineb-project-release-v1\0";

pub fn sign_bundle(sk: &ed25519_dalek::SigningKey, b: &ProjectBundle) -> SignedBundle {
    use ed25519_dalek::Signer;
    let text = serde_json::to_string(b).expect("encode");
    let sig = sk.sign(&[BUNDLE_DOMAIN, text.as_bytes()].concat());
    SignedBundle { bundle: text, sig: sig.to_bytes().iter().map(|x| format!("{x:02x}")).collect() }
}

/// Check the signature, then the bundle's shape. Whether it may replace what a gateway holds is the gateway's call.
pub fn open_bundle(vk: &ed25519_dalek::VerifyingKey, s: &SignedBundle) -> Result<ProjectBundle, String> {
    if s.bundle.len() > 1 << 20 {
        return Err("the bundle is larger than 1 MiB".into());
    }
    let sig = unhex64(&s.sig).ok_or("sig: 128 hex characters")?;
    vk.verify_strict(&[BUNDLE_DOMAIN, s.bundle.as_bytes()].concat(), &ed25519_dalek::Signature::from_bytes(&sig)).map_err(|_| "the signature does not verify with the project release key".to_string())?;
    let b: ProjectBundle = serde_json::from_str(&s.bundle).map_err(|e| format!("bundle: {e}"))?;
    if b.v != 1 {
        return Err(format!("bundle version {} is not supported", b.v));
    }
    if !valid_project_id(&b.project) {
        return Err("project: not a valid project id".into());
    }
    valid_agent_prefix(&b.agent_prefix).map_err(|e| format!("agent_prefix: {e}"))?;
    if b.routes.len() > 500 || !(1..=1_000_000).contains(&b.rate_per_project) {
        return Err("at most 500 routes; rate_per_project 1 to 1000000".into());
    }
    for (i, r) in b.routes.iter().enumerate() {
        valid_route(r).map_err(|e| format!("route {}: {e}", r.prefix))?;
        if b.routes[..i].iter().any(|x| x.prefix == r.prefix) {
            return Err(format!("route {} appears twice", r.prefix));
        }
    }
    for (i, a) in b.approvers.iter().enumerate() {
        if a.name.is_empty() || a.name.len() > 64 || !a.name.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)) {
            return Err(format!("approver {}: 1 to 64 letters, digits, '.', '_' or '-'", a.name));
        }
        if b.approvers[..i].iter().any(|x| x.name == a.name) {
            return Err(format!("approver {} appears twice", a.name));
        }
        let k = unhex32(&a.pubkey).ok_or_else(|| format!("approver {}: pubkey is 64 hex characters", a.name))?;
        ed25519_dalek::VerifyingKey::from_bytes(&k).map_err(|_| format!("approver {}: not an Ed25519 public key", a.name))?;
    }
    Ok(b)
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut o = [0u8; N];
    for i in 0..N {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(o)
}
pub fn unhex32(s: &str) -> Option<[u8; 32]> {
    unhex::<32>(s)
}
fn unhex64(s: &str) -> Option<[u8; 64]> {
    unhex::<64>(s)
}

/// What an approver signs with their own key to enroll it in a project: proof they hold the key, bound to the
/// project, the approver name and the signed-in person, so it can't be replayed into another project or name.
pub fn enroll_message(project: &str, name: &str, person: &str) -> Vec<u8> {
    [b"aineb-approver-enroll-v1\0".as_slice(), project.as_bytes(), b"\0", name.as_bytes(), b"\0", person.to_ascii_lowercase().as_bytes()].concat()
}

/// May `addr` (an upstream address the gateway is about to connect to) be used? Internal addresses only when the
/// baseline lists their range. Checked on every connection, after DNS, so a name that changes what it points to
/// cannot reach inside the network.
pub fn connect_allowed(addr: IpAddr, base: &Baseline) -> bool {
    !is_internal_ip(addr) || base.allow_private_upstreams.iter().any(|c| cidr_contains(c, addr))
}

// ------------------------------------------------------------------ M4: the project table for the identity service

/// One project as the identity service needs it: which agents are its own, whether it is active, and who is in it.
/// Members are written as aineb-projects keys them: `person:<verified e-mail>` or `group:<issuer>:<group id>`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TableProject {
    pub id: String,
    pub agent_prefix: String,
    pub active: bool,
    pub members: Vec<String>,
}

/// Every project, signed with the project release key. The identity service issues a pass for a project's agent only
/// to a member of that project, so a stolen identity-service admin token cannot hand one project's agents to an
/// outsider: membership comes only from this signed table.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct ProjectTable {
    pub v: u32,
    /// only ever grows; an older table is refused
    pub seq: u64,
    pub issued_at: u64,
    pub projects: Vec<TableProject>,
}

pub const TABLE_DOMAIN: &[u8] = b"aineb-project-table-v1\0";

pub fn sign_table(sk: &ed25519_dalek::SigningKey, t: &ProjectTable) -> SignedBundle {
    use ed25519_dalek::Signer;
    let text = serde_json::to_string(t).expect("encode");
    let sig = sk.sign(&[TABLE_DOMAIN, text.as_bytes()].concat());
    SignedBundle { bundle: text, sig: sig.to_bytes().iter().map(|x| format!("{x:02x}")).collect() }
}

/// Check the signature (a project bundle's signature does not verify here: another domain), then the table's shape.
pub fn open_table(vk: &ed25519_dalek::VerifyingKey, s: &SignedBundle) -> Result<ProjectTable, String> {
    if s.bundle.len() > 8 << 20 {
        return Err("the table is larger than 8 MiB".into());
    }
    let sig = unhex64(&s.sig).ok_or("sig: 128 hex characters")?;
    vk.verify_strict(&[TABLE_DOMAIN, s.bundle.as_bytes()].concat(), &ed25519_dalek::Signature::from_bytes(&sig)).map_err(|_| "the signature does not verify with the project release key".to_string())?;
    let t: ProjectTable = serde_json::from_str(&s.bundle).map_err(|e| format!("table: {e}"))?;
    if t.v != 1 {
        return Err(format!("table version {} is not supported", t.v));
    }
    if t.projects.len() > 10_000 {
        return Err("at most 10000 projects".into());
    }
    for (i, p) in t.projects.iter().enumerate() {
        if !valid_project_id(&p.id) {
            return Err(format!("project {}: not a valid project id", p.id));
        }
        valid_agent_prefix(&p.agent_prefix).map_err(|e| format!("project {}: agent_prefix: {e}", p.id))?;
        if t.projects[..i].iter().any(|q| q.id == p.id || prefixes_overlap(&q.agent_prefix, &p.agent_prefix)) {
            return Err(format!("project {}: its id or agent prefix clashes with another project", p.id));
        }
        if p.members.len() > 10_000 || p.members.iter().any(|m| !(m.starts_with("person:") || m.starts_with("group:")) || m.len() > 320) {
            return Err(format!("project {}: members are person:<e-mail> or group:<issuer>:<id>", p.id));
        }
    }
    Ok(t)
}

impl ProjectTable {
    /// The project whose agent prefix holds this agent (prefixes never overlap, so at most one).
    pub fn for_agent(&self, agent: &str) -> Option<&TableProject> {
        self.projects.iter().find(|p| agent.len() > p.agent_prefix.len() && agent.starts_with(&p.agent_prefix))
    }
    pub fn get(&self, id: &str) -> Option<&TableProject> {
        self.projects.iter().find(|p| p.id == id)
    }
}

impl TableProject {
    /// Is this person in the project? `email`: their verified address, if the token proves one. `groups`: their
    /// groups from the verified token, each written `<issuer>:<group id>` (the issuer's URL, as the console sends it).
    pub fn has_member(&self, email: Option<&str>, groups: &[String]) -> bool {
        self.members.iter().any(|m| match (m.strip_prefix("person:"), m.strip_prefix("group:")) {
            (Some(p), _) => email.is_some_and(|e| e.eq_ignore_ascii_case(p)),
            (_, Some(g)) => groups.iter().any(|x| x == g),
            _ => false,
        })
    }
}

/// Is an identity-service grant pattern (an agent, or `<path>/*`) inside a project's agent prefix?
pub fn grant_in_prefix(pattern: &str, prefix: &str) -> bool {
    pattern.len() > prefix.len() && pattern.starts_with(prefix) && !pattern[prefix.len()..].starts_with('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(prefix: &str, effect: Effect, rule: Decision) -> ProjectRoute {
        ProjectRoute { platform_tiers: vec![], prefix: prefix.into(), methods: vec!["GET".into()], effect, upstream: "api.example.com:443".into(), rule, response_untrusted: false, waf: WafMode::Monitor, rate_per_agent: 50, tls: true }
    }

    // Test 1: the permission matrix, written out independently from docs/design/v2-projects.md section 3.
    // Columns: company admin, owner, project admin, approver, member.
    #[test]
    fn permission_matrix_matches_the_design() {
        use Action::*;
        let t = [(ReviewProject, "x...."), (RequestArchive, "xx..."), (ArchiveProject, "x...."), (ManagePeople, "xx..."), (ManageAdmins, "xx..."), (TransferOwner, "xx..."), (ProposeChange, "..x.."), (ApplyTightening, "x.x.."), (ApproveLoosening, "x.x.."), (ApproveHighRisk, "x...."), (Enforce, "x.x.."), (Rollback, "x.x.."), (ApproveHeldAction, "...x."), (DenyHeldAction, "xxxx."), (BlockInProject, "xxx.."), (RevokeEverywhere, "x...."), (CreateKey, "xxx.."), (ViewProject, "xxxxx"), (SeeBodies, "xxxx."), (ExportAudit, "xxx.."), (ManageGrants, "x.x..")];
        assert_eq!(t.len(), ACTIONS.len(), "every action is in the table");
        for (a, row) in t {
            for (i, r) in ROLES.iter().enumerate() {
                let want = row.as_bytes()[i] == b'x';
                assert_eq!(role_allows(*r, a, false), want, "{r:?} {a:?}");
            }
        }
        // members see bodies only when the owner allows it, and that is the only thing the setting changes
        assert!(role_allows(Role::Member, Action::SeeBodies, true));
        for a in ACTIONS {
            if a != Action::SeeBodies {
                assert_eq!(role_allows(Role::Member, a, true), role_allows(Role::Member, a, false), "{a:?}");
            }
        }
        // several roles: the union
        assert!(allowed(&[Role::Owner, Role::ProjectAdmin], Action::ProposeChange, false));
        assert!(!allowed(&[], Action::ViewProject, false));
    }

    // Test 2: every less strict field is never "tightens"; upstream and effect changes are high risk
    #[test]
    fn route_risk_classifies_every_field() {
        let o = route("/files", Effect::Read, Decision::NeedsApproval);
        // M4: platform tiers: dpop loosens, bearer is high risk, taking a tier away tightens; only known tiers
        let mut t = o.clone();
        t.platform_tiers = vec!["dpop".into()];
        assert_eq!(route_risk(Some(&o), Some(&t), false), Risk::Loosens);
        assert_eq!(route_risk(Some(&t), Some(&o), false), Risk::Tightens);
        let mut tb = t.clone();
        tb.platform_tiers.push("bearer".into());
        assert_eq!(route_risk(Some(&t), Some(&tb), false), Risk::High);
        assert_eq!(route_risk(None, Some(&tb), false), Risk::High);
        assert_eq!(route_risk(None, Some(&t), false), Risk::Loosens);
        assert!(valid_route(&tb).is_ok());
        tb.platform_tiers = vec!["magic".into()];
        assert!(valid_route(&tb).is_err());
        let mut n = o.clone();
        assert_eq!(route_risk(Some(&o), Some(&n), false), Risk::Tightens);
        n.rule = Decision::Deny;
        assert_eq!(route_risk(Some(&o), Some(&n), false), Risk::Tightens);
        n.rule = Decision::Allow;
        assert_eq!(route_risk(Some(&o), Some(&n), false), Risk::Loosens);
        let mut n = o.clone();
        n.waf = WafMode::Off;
        assert_eq!(route_risk(Some(&o), Some(&n), false), Risk::Loosens);
        n.waf = WafMode::Enforce;
        assert_eq!(route_risk(Some(&o), Some(&n), false), Risk::Tightens);
        let mut n = o.clone();
        n.rate_per_agent = 51;
        assert_eq!(route_risk(Some(&o), Some(&n), false), Risk::Loosens);
        let mut n = o.clone();
        n.methods.push("POST".into());
        assert_eq!(route_risk(Some(&o), Some(&n), false), Risk::Loosens);
        let mut o2 = o.clone();
        o2.response_untrusted = true;
        assert_eq!(route_risk(Some(&o2), Some(&o), false), Risk::Loosens);
        let mut n = o.clone();
        n.upstream = "other.example.com:443".into();
        assert_eq!(route_risk(Some(&o), Some(&n), false), Risk::High);
        let mut n = o.clone();
        n.effect = Effect::WriteReversible;
        assert_eq!(route_risk(Some(&o), Some(&n), false), Risk::High);
        let mut n = o.clone();
        n.tls = false;
        assert_eq!(route_risk(Some(&o), Some(&n), false), Risk::High);
        assert_eq!(route_risk(Some(&n), Some(&o), false), Risk::Tightens);
        // same address spelled differently is the same upstream
        let mut a = o.clone();
        a.upstream = "127.0.0.1:80".into();
        let mut b = o.clone();
        b.upstream = "0x7f.1:80".into();
        assert_eq!(route_risk(Some(&a), Some(&b), false), Risk::Tightens);
        // added, removed, money, internal
        assert_eq!(route_risk(None, Some(&o), false), Risk::Loosens);
        assert_eq!(route_risk(Some(&o), None, false), Risk::Tightens);
        assert_eq!(route_risk(None, Some(&route("/pay", Effect::Money, Decision::Deny)), false), Risk::High);
        assert_eq!(route_risk(None, Some(&o), true), Risk::High);
        assert_eq!(change_risk([Risk::Tightens, Risk::Loosens, Risk::Tightens]), Risk::Loosens);
        assert_eq!(change_risk([]), Risk::Tightens);
        assert_eq!(bodies_risk(true), Risk::High);
    }

    // Test 3: authors never approve their own loosening or high-risk change; project admins never approve high risk
    #[test]
    fn who_can_apply_a_change() {
        let pa = [Role::ProjectAdmin];
        let ca = [Role::CompanyAdmin];
        assert!(can_apply(Risk::Tightens, "a@x", "a@x", &pa).is_ok());
        assert!(can_apply(Risk::Loosens, "a@x", "A@X", &pa).is_err());
        assert!(can_apply(Risk::Loosens, "a@x", "b@x", &pa).is_ok());
        assert!(can_apply(Risk::High, "a@x", "b@x", &pa).is_err());
        assert!(can_apply(Risk::High, "a@x", "c@x", &ca).is_ok());
        assert!(can_apply(Risk::High, "c@x", "c@x", &ca).is_err());
        for r in [Role::Owner, Role::Approver, Role::Member] {
            for k in [Risk::Tightens, Risk::Loosens, Risk::High] {
                assert!(can_apply(k, "a@x", "b@x", &[r]).is_err(), "{r:?} {k:?}");
            }
        }
        // the baseline only ever makes a decision stricter
        let b = Baseline::default();
        assert_eq!(with_baseline(Decision::Allow, Effect::Money, true, &b), Decision::NeedsApproval);
        assert_eq!(with_baseline(Decision::Deny, Effect::Money, true, &b), Decision::Deny);
        assert_eq!(with_baseline(Decision::Allow, Effect::Money, false, &b), Decision::Allow);
        assert_eq!(with_baseline(Decision::Allow, Effect::Read, true, &b), Decision::Allow);
    }

    // Test 4: agent prefixes
    #[test]
    fn agent_prefixes() {
        assert!(valid_agent_prefix("spiffe://acme/agent/finance/").is_ok());
        for bad in [
            "spiffe://acme/agent/finance",     // no trailing /
            "spiffe://acme/",                  // trust domain only
            "spiffe://Acme/agent/finance/",    // uppercase
            "spiffe://acme/agent/fin%61nce/",  // percent-encoding
            "spiffe://acme/agent//finance/",   // empty segment
            "spiffe://acme/agent/../finance/", // dot segment
            "http://acme/agent/finance/",
            "spiffe://acme/agent/finance /",
        ] {
            assert!(valid_agent_prefix(bad).is_err(), "{bad}");
        }
        assert!(prefixes_overlap("spiffe://acme/agent/finance/", "spiffe://acme/agent/finance/ap/"));
        assert!(prefixes_overlap("spiffe://acme/agent/", "spiffe://acme/agent/finance/"));
        assert!(!prefixes_overlap("spiffe://acme/agent/finance/", "spiffe://acme/agent/finance2/"));
        assert!(valid_project_id("finance") && valid_project_id("team-7"));
        for bad in ["fi", "Finance", "7up", "a--b", "end-", "has_underscore"] {
            assert!(!valid_project_id(bad), "{bad}");
        }
    }

    // Test 5: internal upstreams, in every spelling
    #[test]
    fn internal_upstreams_are_refused() {
        let b = Baseline::default();
        for bad in [
            "127.0.0.1:80", "10.1.2.3:443", "172.16.0.1:443", "192.168.1.1:443", "169.254.169.254:80",
            "100.64.0.1:80", "0.0.0.0:80", "[::1]:80", "[fd00::1]:80", "[fe80::1]:80", "[::ffff:127.0.0.1]:80",
            "[::ffff:169.254.169.254]:80", "[64:ff9b::a9fe:a9fe]:80", "2130706433:80", "0x7f000001:80",
            "017700000001:80", "127.1:80", "0177.0.0.1:80", "0xa9.0xfe.0xa9.0xfe:80", "localhost:80",
            "metadata.google.internal:80", "ledger.local:80", "db:5432",
        ] {
            assert!(check_upstream(bad, &b).is_err(), "{bad} must be refused");
        }
        for good in ["api.example.com:443", "93.184.216.34:443", "[2606:4700::1111]:443"] {
            assert_eq!(check_upstream(good, &b), Ok(false), "{good}");
        }
        // allowed by the baseline: accepted, and flagged as internal (so the change is high risk)
        let b = Baseline { allow_private_upstreams: vec!["10.20.0.0/24".into()], allow_internal_hosts: vec!["ledger.internal".into()], ..Baseline::default() };
        assert_eq!(check_upstream("10.20.0.7:8080", &b), Ok(true));
        assert!(check_upstream("10.20.1.7:8080", &b).is_err());
        assert_eq!(check_upstream("ledger.internal:443", &b), Ok(true));
        assert!(parse_upstream("example.com").is_err());
        assert!(parse_upstream("example.com:0").is_err());
        assert!(parse_upstream("exa mple.com:80").is_err());
        assert_eq!(parse_ipv4_lenient("1.2.3.4"), Some(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(parse_ipv4_lenient("1.2.3.256"), None);
        assert_eq!(parse_ipv4_lenient("4294967296"), None);
    }

    #[test]
    fn bundles_are_signed_and_strict() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let other = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let b = ProjectBundle { v: 1, project: "finance".into(), seq: 3, agent_prefix: "spiffe://acme/agent/finance/".into(), active: true, routes: vec![route("/files", Effect::Read, Decision::Allow)], approvers: vec![BundleApprover { name: "priya-phone".into(), pubkey: "11".repeat(32) }], rate_per_project: 100, issued_at: 1 };
        let s = sign_bundle(&sk, &b);
        assert_eq!(open_bundle(&sk.verifying_key(), &s).unwrap(), b);
        assert!(open_bundle(&other.verifying_key(), &s).is_err(), "another key");
        let mut t = s.clone();
        t.bundle = t.bundle.replace("finance/", "support/");
        assert!(open_bundle(&sk.verifying_key(), &t).is_err(), "edited after signing");
        // a field that is not part of a project bundle is refused even when correctly signed
        let mut v: serde_json::Value = serde_json::from_str(&s.bundle).unwrap();
        v["baseline"] = serde_json::json!({"allow_private_upstreams": ["0.0.0.0/0"]});
        let forged = SignedBundle { bundle: v.to_string(), sig: String::new() };
        let resigned = {
            use ed25519_dalek::Signer;
            let sig = sk.sign(&[BUNDLE_DOMAIN, forged.bundle.as_bytes()].concat());
            SignedBundle { bundle: forged.bundle, sig: sig.to_bytes().iter().map(|x| format!("{x:02x}")).collect() }
        };
        assert!(open_bundle(&sk.verifying_key(), &resigned).unwrap_err().contains("unknown field"));
        let base = Baseline { allow_private_upstreams: vec!["127.0.0.0/8".into()], ..Baseline::default() };
        assert!(connect_allowed("127.0.0.1".parse().unwrap(), &base));
        assert!(!connect_allowed("169.254.169.254".parse().unwrap(), &base));
        assert!(connect_allowed("93.184.216.34".parse().unwrap(), &Baseline::default()));
    }
    // M4: the project table: signed for its own purpose, no overlaps, membership by verified e-mail or group
    #[test]
    fn project_table() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let tp = |id: &str, pre: &str, m: &[&str]| TableProject { id: id.into(), agent_prefix: pre.into(), active: true, members: m.iter().map(|x| x.to_string()).collect() };
        let t = ProjectTable { v: 1, seq: 3, issued_at: 1, projects: vec![tp("finance", "spiffe://acme/agent/finance/", &["person:priya@acme.com", "group:https://idp.example:fin-team"]), tp("support", "spiffe://acme/agent/support/", &["person:sam@acme.com"])] };
        let s = sign_table(&sk, &t);
        let o = open_table(&sk.verifying_key(), &s).unwrap();
        assert_eq!(o, t);
        // a project bundle's signature is for another purpose and does not verify as a table
        let as_bundle = { use ed25519_dalek::Signer; sk.sign(&[BUNDLE_DOMAIN, s.bundle.as_bytes()].concat()) };
        assert!(open_table(&sk.verifying_key(), &SignedBundle { bundle: s.bundle.clone(), sig: as_bundle.to_bytes().iter().map(|x| format!("{x:02x}")).collect() }).is_err());
        let other = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]);
        assert!(open_table(&other.verifying_key(), &s).is_err());
        let overlap = ProjectTable { projects: vec![tp("aaa", "spiffe://acme/agent/", &[]), tp("bbb", "spiffe://acme/agent/b/", &[])], ..t.clone() };
        assert!(open_table(&sk.verifying_key(), &sign_table(&sk, &overlap)).unwrap_err().contains("clashes"));
        let f = o.for_agent("spiffe://acme/agent/finance/invoice-bot").unwrap();
        assert_eq!(f.id, "finance");
        assert!(o.for_agent("spiffe://acme/agent/finance").is_none() && o.for_agent("spiffe://acme/agent/financex/a").is_none());
        assert!(f.has_member(Some("Priya@acme.com"), &[]));
        assert!(f.has_member(None, &["https://idp.example:fin-team".into()]));
        assert!(!f.has_member(Some("sam@acme.com"), &["fin-team".into()]), "a bare group id is not the issuer's group");
        assert!(!f.has_member(None, &[]));
        assert!(grant_in_prefix("spiffe://acme/agent/finance/*", "spiffe://acme/agent/finance/"));
        assert!(grant_in_prefix("spiffe://acme/agent/finance/invoice-bot", "spiffe://acme/agent/finance/"));
        assert!(!grant_in_prefix("spiffe://acme/agent/*", "spiffe://acme/agent/finance/"));
        assert!(!grant_in_prefix("spiffe://acme/agent/finance/", "spiffe://acme/agent/finance/"));
        assert!(!grant_in_prefix("spiffe://acme/agent/support/x", "spiffe://acme/agent/finance/"));
    }
}
