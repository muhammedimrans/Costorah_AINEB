//! Attenuable sub-agent delegation with Biscuit (phase 14, feature 4).
//!
//! An orchestrator agent can hand a sub-agent a NARROWER credential without calling the identity service, and the
//! sub-agent still has to prove possession of its own key on every request:
//!
//!   authority block (identity service, signed by the Biscuit root key):
//!       human(h) agent(a) tenant(t) aud(g) holder(<orchestrator key>) right(op, resource)... ; check if now($t), $t < exp
//!   delegation block i (a THIRD-PARTY block signed by the current holder's Ed25519 key):
//!       delegate(<sub-agent key>, <sub-agent name>) ; checks that only narrow: tool set, op set, path prefix, expiry
//!
//! The gateway walks the chain: the key that signed block i must be the holder named by block i-1, each block names
//! exactly one next holder, the depth is bounded, and the request's proof of possession must verify under the LAST
//! holder's key. Stealing a sub-agent token without its key is useless; a sub-agent cannot widen what it received
//! (every block's checks must pass); and it cannot pretend a block came from someone else (third-party signatures).
//!
//! Revocation: every block has a revocation id (its signature). The gateway maps each one to a 16-byte credential id
//! (SHA-256 prefix) and checks it against the live revocation feed as a credential revocation, so revoking the
//! orchestrator's grant cuts every sub-agent below it, including their open connections. Old gateways that do not
//! know Biscuit simply see credential revocations they never match.

use biscuit_auth::{builder::Algorithm, macros::*, Biscuit, KeyPair, PrivateKey, PublicKey};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

pub const MAX_DEPTH_LIMIT: usize = 4;
/// MCP methods that only describe or set up a session; any valid chain may use them on an MCP route (the route's own
/// method allow-list still applies), but every check in every block still runs (expiry, op and path narrowing).
pub const MCP_META: [&str; 5] = ["initialize", "notifications/initialized", "notifications/cancelled", "ping", "tools/list"];

fn hexs(b: &[u8]) -> String {
    crate::canary::hex(b)
}

pub fn root_keypair(seed: &[u8; 32]) -> Result<KeyPair, String> {
    let pk = PrivateKey::from_bytes(seed, Algorithm::Ed25519).map_err(|e| e.to_string())?;
    Ok(KeyPair::from(&pk))
}
pub fn public_key(raw: &[u8; 32]) -> Result<PublicKey, String> {
    PublicKey::from_bytes(raw, Algorithm::Ed25519).map_err(|e| e.to_string())
}

pub struct Grant<'a> {
    pub human: &'a str,
    pub agent: &'a str,
    pub tenant: &'a str,
    pub aud: &'a str,
    pub holder: [u8; 32],
    pub exp: u64,
    /// (op, resource): op = "tools/call" with a tool name, or an HTTP method with a path prefix
    pub rights: &'a [(String, String)],
}

/// Identity service side: mint the authority block.
pub fn mint(root: &KeyPair, g: &Grant) -> Result<String, String> {
    let mut b = Biscuit::builder();
    let (human, agent, tenant, aud, holder, exp) = (g.human, g.agent, g.tenant, g.aud, hexs(&g.holder), g.exp as i64);
    b = b
        .fact(fact!("human({human})"))
        .and_then(|b| b.fact(fact!("agent({agent})")))
        .and_then(|b| b.fact(fact!("tenant({tenant})")))
        .and_then(|b| b.fact(fact!("aud({aud})")))
        .and_then(|b| b.fact(fact!("holder({holder})")))
        .and_then(|b| b.check(check!("check if now($t), $t < {exp}")))
        .map_err(|e| e.to_string())?;
    for (op, res) in g.rights {
        let (op, res) = (op.as_str(), res.as_str());
        b = b.fact(fact!("right({op}, {res})")).map_err(|e| e.to_string())?;
    }
    b.build(root).map_err(|e| e.to_string())?.to_base64().map_err(|e| e.to_string())
}

/// What a delegation may narrow. Empty lists mean "no further restriction at this level".
#[derive(Clone, Debug, Default)]
pub struct Narrowing {
    pub tools: Vec<String>,
    pub ops: Vec<String>,
    pub path_prefix: Option<String>,
    pub exp: Option<u64>,
}

/// Holder side, offline: append a block that names the next holder and narrows what it may do. The block is signed
/// with the CURRENT holder's key, which the gateway checks against the chain.
pub fn delegate(token: &str, root_pk: &PublicKey, holder_sk: &SigningKey, sub_key: [u8; 32], sub_name: &str, n: &Narrowing) -> Result<String, String> {
    let t = Biscuit::from_base64(token, *root_pk).map_err(|e| e.to_string())?;
    let (k, name) = (hexs(&sub_key), sub_name);
    let mut bb = biscuit_auth::builder::BlockBuilder::new().fact(fact!("delegate({k}, {name})")).map_err(|e| e.to_string())?;
    if !n.tools.is_empty() {
        let set: std::collections::BTreeSet<biscuit_auth::builder::Term> = n.tools.iter().map(|s| biscuit_auth::builder::Term::Str(s.clone())).collect();
        // requests that call no tool (MCP list/initialize) carry notool(true); the op check below still narrows them
        bb = bb.check(check!("check if tool($t), {set}.contains($t) or notool(true)")).map_err(|e| e.to_string())?;
    }
    // narrowing to tools without naming ops means "only MCP": otherwise the sub-agent could still use the
    // delegator's plain HTTP rights
    let ops: Vec<String> = if n.ops.is_empty() && !n.tools.is_empty() { std::iter::once("tools/call").chain(MCP_META.iter().copied()).map(String::from).collect() } else { n.ops.clone() };
    if !ops.is_empty() {
        let set: std::collections::BTreeSet<biscuit_auth::builder::Term> = ops.iter().map(|s| biscuit_auth::builder::Term::Str(s.clone())).collect();
        bb = bb.check(check!("check if op($o), {set}.contains($o)")).map_err(|e| e.to_string())?;
    }
    if let Some(p) = &n.path_prefix {
        let p = p.as_str();
        bb = bb.check(check!("check if path($p), $p.starts_with({p})")).map_err(|e| e.to_string())?;
    }
    if let Some(e) = n.exp {
        let e = e as i64;
        bb = bb.check(check!("check if now($t), $t < {e}")).map_err(|e| e.to_string())?;
    }
    let req = t.third_party_request().map_err(|e| e.to_string())?;
    let hk = PrivateKey::from_bytes(&holder_sk.to_bytes(), Algorithm::Ed25519).map_err(|e| e.to_string())?;
    let block = req.create_block(&hk, bb).map_err(|e| e.to_string())?;
    let hpk = PublicKey::from_bytes(holder_sk.verifying_key().as_bytes(), Algorithm::Ed25519).map_err(|e| e.to_string())?;
    t.append_third_party(hpk, block).map_err(|e| e.to_string())?.to_base64().map_err(|e| e.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub human: String,
    pub tenant: String,
    pub aud: String,
    /// agent names from the root agent down to the presenting (leaf) agent
    pub agents: Vec<String>,
    /// the key the request's proof of possession must verify under
    pub holder: [u8; 32],
    /// one credential id per block (authority first), checked against the revocation feed
    pub cred_ids: Vec<[u8; 16]>,
}
impl Chain {
    pub fn leaf(&self) -> &str {
        self.agents.last().unwrap()
    }
    pub fn depth(&self) -> usize {
        self.agents.len() - 1
    }
    /// stable name for audit and connection binding: "root>sub>subsub"
    pub fn path_name(&self) -> String {
        self.agents.join(">")
    }
}

pub fn cred_id(revocation_id: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    o.copy_from_slice(&Sha256::digest(revocation_id)[..16]);
    o
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(o)
}

fn one_str_pair(a: &mut biscuit_auth::Authorizer, rule: &str) -> Result<Vec<(String, String)>, String> {
    a.query(rule).map_err(|e| format!("query: {e}"))
}

/// Gateway side: signatures, chain of holders, depth. Does NOT check rights (see `authorize`).
pub fn verify_chain(token: &str, root_pk: &PublicKey, max_depth: usize) -> Result<(Biscuit, Chain), String> {
    if token.len() > 16 * 1024 {
        return Err("biscuit too large".into());
    }
    let b = Biscuit::from_base64(token, *root_pk).map_err(|e| format!("biscuit: {e}"))?; // root + every block signature
    let n = b.block_count();
    if n == 0 || n - 1 > max_depth.min(MAX_DEPTH_LIMIT) {
        return Err(format!("delegation depth {} exceeds {}", n.saturating_sub(1), max_depth));
    }
    if b.block_external_key(0).map_err(|e| e.to_string())?.is_some() {
        return Err("authority block must be first-party".into());
    }
    // authority facts: default query scope is the authority block (plus the empty authorizer)
    let mut a = b.authorizer().map_err(|e| e.to_string())?;
    let single = |a: &mut biscuit_auth::Authorizer, name: &str| -> Result<String, String> {
        let v: Vec<(String,)> = a.query(format!("x($v) <- {name}($v)").as_str()).map_err(|e| format!("query {name}: {e}"))?;
        match v.as_slice() {
            [(x,)] => Ok(x.clone()),
            _ => Err(format!("authority must state exactly one {name}")),
        }
    };
    let human = single(&mut a, "human")?;
    let tenant = single(&mut a, "tenant")?;
    let aud = single(&mut a, "aud")?;
    let mut agents = vec![single(&mut a, "agent")?];
    let mut holder = unhex32(&single(&mut a, "holder")?).ok_or("holder is not a 32-byte hex key")?;
    // the authority must not contain delegate facts (they would bypass the signed chain)
    let auth_delegates: Vec<(String, String)> = a.query("d($k, $n) <- delegate($k, $n)").map_err(|e| e.to_string())?;
    if !auth_delegates.is_empty() {
        return Err("authority block may not delegate".into());
    }
    let mut seen = std::collections::HashSet::from([holder]);
    for i in 1..n {
        let ext = b.block_external_key(i).map_err(|e| e.to_string())?.ok_or(format!("block {i} is not signed by the holder (first-party attenuation is not a delegation)"))?;
        if ext.to_bytes() != holder {
            return Err(format!("block {i} is signed by a key that is not the current holder"));
        }
        let hk = crate::canary::hex(&holder);
        // facts visible when trusting exactly the holder's key: authority + blocks signed by that key
        let ds = one_str_pair(&mut a, &format!("d($k, $n) <- delegate($k, $n) trusting ed25519/{hk}"))?;
        let [(k, name)] = ds.as_slice() else { return Err(format!("block {i} must name exactly one next holder (key reused in the chain?)")) };
        let next = unhex32(k).ok_or("delegate key is not 32-byte hex")?;
        if !seen.insert(next) {
            return Err("delegation chain revisits a key".into());
        }
        if name.is_empty() || name.contains('>') || name.chars().any(|c| c.is_control()) {
            return Err("bad sub-agent name".into());
        }
        agents.push(name.clone());
        holder = next;
    }
    let cred_ids = b.revocation_identifiers().iter().map(|r| cred_id(r)).collect();
    Ok((b, Chain { human, tenant, aud, agents, holder, cred_ids }))
}

/// Gateway side: does the chain allow `op` on `resource` now? Every block's checks must pass and some authority
/// right must cover the request. `tool` is set for MCP tools/call.
pub fn authorize(b: &Biscuit, op: &str, path: &str, tool: Option<&str>, mcp_meta: bool, now: u64) -> Result<(), String> {
    let now = now as i64;
    let mut ab = biscuit_auth::builder::AuthorizerBuilder::new()
        .fact(fact!("now({now})"))
        .and_then(|x| x.fact(fact!("op({op})")))
        .and_then(|x| x.fact(fact!("path({path})")))
        .map_err(|e| e.to_string())?;
    if let Some(t) = tool {
        ab = ab.fact(fact!("tool({t})")).map_err(|e| e.to_string())?;
        ab = ab.policy(policy!("allow if op($o), tool($t), right($o, $t)")).map_err(|e| e.to_string())?;
    } else {
        ab = ab.fact(fact!("notool(true)")).map_err(|e| e.to_string())?;
        if mcp_meta {
            if !MCP_META.contains(&op) {
                return Err("not an MCP meta method".into());
            }
            ab = ab.policy(policy!("allow if op($o), notool(true)")).map_err(|e| e.to_string())?;
        } else {
            ab = ab.policy(policy!("allow if op($o), path($p), right($o, $r), $p.starts_with($r)")).map_err(|e| e.to_string())?;
        }
    }
    ab = ab.policy(policy!("deny if true")).map_err(|e| e.to_string())?;
    let mut a = ab.build(b).map_err(|e| e.to_string())?;
    a.authorize().map(|_| ()).map_err(|e| format!("not authorized: {e}"))
}
