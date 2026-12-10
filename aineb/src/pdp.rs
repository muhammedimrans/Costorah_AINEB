//! External and embedded policy decision points (phase 14, feature 8).
//!
//! One question per request, after the route and the MCP tool are known and before the taint engine:
//!   subject  = the agent (and the human it acts for)
//!   action   = `tools/call` for MCP, else the HTTP method
//!   resource = the tool, or the route
//!   context  = human, tenant, taint state, delegation depth, method, path
//!
//! * `authzen`: OpenID AuthZEN Authorization API 1.0, `POST <path>` (default `/access/v1/evaluation`) to a PDP
//!   (OPA, Cerbos, Topaz, an OpenFGA/SpiceDB bridge ...). Anything but a well-formed `{"decision": true}` within the
//!   deadline is a denial.
//! * `cedar`: Cedar policies evaluated in-process (no network hop). Default deny, forbid overrides permit. With a
//!   schema file the policies are validated at startup and the gateway refuses to start if they do not type-check.

use cedar_policy::{Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, PolicySet, Request, Schema, ValidationMode, Validator};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::str::FromStr;
use std::time::{Duration, Instant};

fn d_path() -> String {
    "/access/v1/evaluation".into()
}
fn d_timeout() -> u64 {
    200
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PdpCfg {
    /// "authzen" | "cedar"
    pub kind: String,
    /// authzen: host:port of the PDP (plain HTTP; put it on loopback or a sidecar, or behind mTLS in the lab)
    #[serde(default)]
    pub addr: String,
    #[serde(default = "d_path")]
    pub path: String,
    #[serde(default = "d_timeout")]
    pub timeout_ms: u64,
    /// cedar: policy file, and optional schema used to validate it at startup
    #[serde(default)]
    pub policy_file: String,
    #[serde(default)]
    pub schema_file: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Query {
    pub agent: String,
    pub human: String,
    pub tenant: String,
    pub action: String,
    pub resource_type: &'static str, // "Tool" | "Route"
    pub resource: String,
    pub method: String,
    pub path: String,
    pub untrusted: bool,
    pub sensitive: bool,
    pub delegation_depth: u64,
}

pub enum Pdp {
    AuthZen { addr: SocketAddr, path: String, timeout: Duration },
    Cedar { policies: PolicySet },
}

impl Pdp {
    pub fn new(c: &PdpCfg) -> Result<Pdp, String> {
        match c.kind.as_str() {
            "authzen" => Ok(Pdp::AuthZen { addr: c.addr.parse().map_err(|e| format!("pdp.addr: {e}"))?, path: c.path.clone(), timeout: Duration::from_millis(c.timeout_ms) }),
            "cedar" => {
                let src = std::fs::read_to_string(&c.policy_file).map_err(|e| format!("pdp.policy_file: {e}"))?;
                let policies = PolicySet::from_str(&src).map_err(|e| format!("cedar policies: {e}"))?;
                if let Some(sf) = &c.schema_file {
                    let s = std::fs::read_to_string(sf).map_err(|e| format!("pdp.schema_file: {e}"))?;
                    let (schema, _) = Schema::from_cedarschema_str(&s).map_err(|e| format!("cedar schema: {e}"))?;
                    let r = Validator::new(schema).validate(&policies, ValidationMode::Strict);
                    if !r.validation_passed() {
                        let errs: Vec<String> = r.validation_errors().map(|e| e.to_string()).collect();
                        return Err(format!("cedar policies do not validate against the schema: {}", errs.join("; ")));
                    }
                }
                Ok(Pdp::Cedar { policies })
            }
            k => Err(format!("unknown pdp.kind {k}")),
        }
    }

    /// true = allow. Every error is a denial (Err carries the reason for the audit log).
    pub fn decide(&self, q: &Query) -> Result<bool, String> {
        match self {
            Pdp::Cedar { policies } => cedar_decide(policies, q),
            Pdp::AuthZen { addr, path, timeout } => authzen_decide(*addr, path, *timeout, q),
        }
    }
}

pub fn authzen_body(q: &Query) -> Value {
    json!({
        "subject": {"type": "agent", "id": q.agent, "properties": {"human": q.human, "tenant": q.tenant}},
        "action": {"name": q.action},
        "resource": {"type": q.resource_type.to_ascii_lowercase(), "id": q.resource},
        "context": {"method": q.method, "path": q.path, "untrusted_input_seen": q.untrusted, "sensitive_data_seen": q.sensitive, "delegation_depth": q.delegation_depth}
    })
}

fn authzen_decide(addr: SocketAddr, path: &str, timeout: Duration, q: &Query) -> Result<bool, String> {
    let deadline = Instant::now() + timeout;
    let body = authzen_body(q).to_string();
    let mut s = TcpStream::connect_timeout(&addr, timeout).map_err(|_| "connect")?;
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let head = format!("POST {path} HTTP/1.0\r\nHost: pdp\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\n\r\n", body.len());
    s.write_all(head.as_bytes()).and_then(|_| s.write_all(body.as_bytes())).map_err(|_| "write")?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if Instant::now() > deadline {
            return Err("timeout".into());
        }
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 65536 {
                    return Err("too_large".into());
                }
            }
            Err(_) => return Err("read".into()),
        }
    }
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad_response")?;
    let status = String::from_utf8_lossy(&buf[..split.min(32)]).to_string();
    if !(status.starts_with("HTTP/1.0 200") || status.starts_with("HTTP/1.1 200")) {
        return Err(format!("status {}", status.split(' ').nth(1).unwrap_or("?")));
    }
    let v = crate::jose::parse_strict_object(&buf[split + 4..]).map_err(|_| "bad_json")?;
    match v.get("decision") {
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err("no_boolean_decision".into()),
    }
}

fn uid(ty: &str, id: &str) -> Result<EntityUid, String> {
    // built from parts, never by formatting a string, so an id like `x" || true` cannot change the policy input
    Ok(EntityUid::from_type_name_and_id(EntityTypeName::from_str(ty).map_err(|e| e.to_string())?, EntityId::new(id)))
}

fn cedar_decide(ps: &PolicySet, q: &Query) -> Result<bool, String> {
    let principal = uid("Agent", &q.agent)?;
    let action = uid("Action", &q.action)?;
    let resource = uid(q.resource_type, &q.resource)?;
    let ctx = Context::from_json_value(
        json!({"human": q.human, "tenant": q.tenant, "method": q.method, "path": q.path, "untrusted": q.untrusted, "sensitive": q.sensitive, "delegation_depth": q.delegation_depth as i64}),
        None,
    )
    .map_err(|e| e.to_string())?;
    let req = Request::new(principal, action, resource, ctx, None).map_err(|e| e.to_string())?;
    let r = Authorizer::new().is_authorized(&req, ps, &Entities::empty());
    if r.diagnostics().errors().next().is_some() {
        // a policy that errors at evaluation time is skipped by Cedar; say so in the audit, still use the decision
        let e: Vec<String> = r.diagnostics().errors().map(|e| e.to_string()).collect();
        if r.decision() == Decision::Allow {
            return Err(format!("policy evaluation error: {}", e.join("; ")));
        }
    }
    Ok(r.decision() == Decision::Allow)
}
