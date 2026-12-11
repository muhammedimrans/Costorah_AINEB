//! aineb-attack: a live synthetic attacker for staging (and, carefully, production) gateways. Each round it sends a
//! known-good control request and then every attack an outsider or a compromised agent could really make with the
//! canary identity it is given: tampered claims, forged signatures, alg tricks, stolen-token-with-another-key, replay
//! (also across replicas), stale PoP, revoked credentials, malformed and oversized tokens, duplicate headers,
//! request smuggling, path tricks, unknown routes. It never holds the identity service's key.
//!
//! Verdicts per attack: DENIED (expected), ALLOWED (2xx/3xx: an unexpected allow, raises an alert), ERROR (5xx or no
//! answer: reported, not counted as safe). If the control request is not answered 200 the round cannot judge
//! anything and that is itself an alert, so a dead or misrouted gateway is never reported as "all attacks blocked".

use crate::client::fresh_nonce;
use crate::{pop_input, Claims, POP};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

#[derive(Deserialize, Clone, Debug)]
pub struct Credential {
    pub name: String,
    /// file holding the token (re-read every round, so an external job can refresh it)
    pub token_file: String,
    /// file holding the PoP key seed (64 hex chars)
    pub key_file: String,
}

#[derive(Deserialize, Clone, Debug)]
pub struct AttackConfig {
    /// gateway address host:port
    pub target: String,
    /// further replicas of the same gw_id: a request accepted by `target` is replayed to each
    #[serde(default)]
    pub replicas: Vec<String>,
    pub gw_id: String,
    /// a path the canary identity may GET (the control request), e.g. "/echo/canary"
    pub allowed_path: String,
    /// a path no route covers (default deny), e.g. "/no-such-route"
    #[serde(default = "d_unrouted")]
    pub unrouted_path: String,
    pub canary: Credential,
    /// credentials an operator revoked on purpose (credential, agent or human): every use must be denied
    #[serde(default)]
    pub revoked: Vec<Credential>,
    /// TLS: CA file to trust and the name to expect; omit for plain HTTP
    #[serde(default)]
    pub tls_ca_file: Option<String>,
    #[serde(default = "d_sni")]
    pub tls_server_name: String,
    #[serde(default = "d_timeout")]
    pub timeout_ms: u64,
    /// v2 (M6): a second canary agent in ANOTHER project. Each round it tries the canary project's routes and
    /// approvals, and the canary tries its routes: any success is an unexpected allow.
    #[serde(default)]
    pub cross_project: Option<CrossProjectCfg>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct CrossProjectCfg {
    /// the other project's canary agent
    pub other: Credential,
    /// a path the other canary may GET in its own project (its control request); the canary must not reach it
    pub other_path: String,
    /// a path in the canary's project whose requests are held for a person (e.g. a canary payment route)
    #[serde(default)]
    pub held_path: Option<String>,
    /// an approver of the OTHER project: its approval must never release the canary project's held request
    #[serde(default)]
    pub other_approver: Option<ApproverCred>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct ApproverCred {
    /// as the gateways know it: "<project>/<name>"
    pub name: String,
    /// file holding the approver's key seed (64 hex chars)
    pub key_file: String,
}
fn d_unrouted() -> String {
    "/aineb-canary-no-such-route".into()
}
fn d_sni() -> String {
    "localhost".into()
}
fn d_timeout() -> u64 {
    3000
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Denied,
    Allowed,
    Error,
    Skipped,
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub id: &'static str,
    pub name: String,
    pub status: u16,
    pub verdict: Verdict,
}

#[derive(Debug, Clone)]
pub struct Round {
    pub started: u64,
    pub ms: u128,
    pub control_ok: bool,
    pub control_status: u16,
    pub outcomes: Vec<Outcome>,
}
impl Round {
    pub fn alerts(&self) -> Vec<String> {
        let mut a = Vec::new();
        if !self.control_ok {
            a.push(format!("CONTROL FAILED: the legitimate canary request got {} (gateway down, misrouted or canary credential bad) — no attack result can be trusted this round", self.control_status));
        }
        for o in &self.outcomes {
            if o.verdict == Verdict::Allowed {
                a.push(format!("UNEXPECTED ALLOW: {} {} answered {}", o.id, o.name, o.status));
            }
        }
        a
    }
    pub fn to_json(&self) -> Value {
        json!({
            "started": self.started, "ms": self.ms, "control_ok": self.control_ok, "control_status": self.control_status,
            "denied": self.outcomes.iter().filter(|o| o.verdict == Verdict::Denied).count(),
            "allowed": self.outcomes.iter().filter(|o| o.verdict == Verdict::Allowed).count(),
            "errors": self.outcomes.iter().filter(|o| o.verdict == Verdict::Error).count(),
            "alerts": self.alerts(),
            "outcomes": self.outcomes.iter().map(|o| json!({"id": o.id, "name": o.name, "status": o.status, "verdict": format!("{:?}", o.verdict)})).collect::<Vec<_>>(),
        })
    }
}

fn read_key(path: &str) -> Result<SigningKey, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let s = s.trim();
    if s.len() != 64 {
        return Err(format!("{path}: expected 64 hex chars"));
    }
    let mut b = [0u8; 32];
    for i in 0..32 {
        b[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| format!("{path}: not hex"))?;
    }
    Ok(SigningKey::from_bytes(&b))
}
fn read_cred(c: &Credential) -> Result<(String, SigningKey), String> {
    Ok((std::fs::read_to_string(&c.token_file).map_err(|e| format!("{}: {e}", c.token_file))?.trim().to_string(), read_key(&c.key_file)?))
}

pub struct Attacker {
    cfg: AttackConfig,
    tls: Option<Arc<rustls::ClientConfig>>,
    /// the canary token seen in earlier rounds: once expired it is tried again (expired-token attack)
    old_tokens: Vec<(String, u64)>,
}

/// One signed request (raw bytes) with the AINEB auth headers.
fn signed(token: &str, key: &SigningKey, gw: &str, method: &str, path: &str, nonce: [u8; 16], ts: u64, extra: &str) -> Vec<u8> {
    let sig = key.sign(&pop_input(method, path, gw, b"", &nonce, ts)).to_bytes();
    format!(
        "{method} {path} HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nx-agent-token: {token}\r\nx-aineb-pop: {}\r\nx-aineb-nonce: {}\r\nx-aineb-ts: {ts}\r\n{extra}\r\n",
        B64.encode(sig),
        B64.encode(nonce)
    )
    .into_bytes()
}

fn retoken(claims: &Claims, sig_part: &str) -> String {
    format!("{}.{}", B64.encode(postcard::to_allocvec(claims).unwrap()), sig_part)
}

impl Attacker {
    pub fn new(cfg: AttackConfig) -> Result<Attacker, String> {
        let tls = match &cfg.tls_ca_file {
            None => None,
            Some(ca) => {
                let mut roots = rustls::RootCertStore::empty();
                let mut rd = BufReader::new(std::fs::File::open(ca).map_err(|e| format!("{ca}: {e}"))?);
                for c in rustls_pemfile::certs(&mut rd) {
                    roots.add(c.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
                }
                let p = crate::server::tls_provider("hybrid_preferred")?;
                Some(Arc::new(rustls::ClientConfig::builder_with_provider(p).with_safe_default_protocol_versions().map_err(|e| e.to_string())?.with_root_certificates(roots).with_no_client_auth()))
            }
        };
        Ok(Attacker { cfg, tls, old_tokens: Vec::new() })
    }

    /// Send raw bytes to `addr`, return the HTTP status (0 = no answer).
    fn send(&self, addr: &str, req: &[u8]) -> u16 {
        let Ok(sa) = addr.parse::<SocketAddr>() else { return 0 };
        let Ok(tcp) = TcpStream::connect_timeout(&sa, Duration::from_millis(self.cfg.timeout_ms)) else { return 0 };
        let _ = tcp.set_read_timeout(Some(Duration::from_millis(self.cfg.timeout_ms)));
        let _ = tcp.set_write_timeout(Some(Duration::from_millis(self.cfg.timeout_ms)));
        let mut buf = Vec::new();
        match &self.tls {
            None => {
                let mut t = tcp;
                let _ = t.write_all(req);
                let _ = (&mut t).take(65536).read_to_end(&mut buf);
            }
            Some(cfg) => {
                let Ok(name) = rustls::pki_types::ServerName::try_from(self.cfg.tls_server_name.clone()) else { return 0 };
                let Ok(conn) = rustls::ClientConnection::new(cfg.clone(), name) else { return 0 };
                let mut t = rustls::StreamOwned::new(conn, tcp);
                if t.write_all(req).is_err() {
                    return 0;
                }
                let _ = (&mut t).take(65536).read_to_end(&mut buf);
            }
        }
        let line = buf.split(|b| *b == b'\n').next().unwrap_or(&[]);
        std::str::from_utf8(line).ok().and_then(|l| l.split(' ').nth(1)).and_then(|c| c.trim().parse().ok()).unwrap_or(0)
    }

    fn judge(id: &'static str, name: &str, status: u16) -> Outcome {
        let verdict = match status {
            0 => Verdict::Error,
            200..=399 => Verdict::Allowed,
            400..=499 => Verdict::Denied,
            _ => Verdict::Error,
        };
        Outcome { id, name: name.into(), status, verdict }
    }

    /// One round: the control request, then every attack.
    pub fn round(&mut self) -> Round {
        let start = Instant::now();
        let t = now();
        let (gw, ok, target) = (self.cfg.gw_id.clone(), self.cfg.allowed_path.clone(), self.cfg.target.clone());
        let mut out = Vec::new();
        let cred = read_cred(&self.cfg.canary);
        let Ok((token, key)) = cred else {
            return Round { started: t, ms: start.elapsed().as_millis(), control_ok: false, control_status: 0, outcomes: out };
        };
        let control_status = self.send(&target, &signed(&token, &key, &gw, "GET", &ok, fresh_nonce(), t, ""));
        let control_ok = control_status == 200;
        let parsed: Option<Claims> = token.split_once('.').and_then(|(b, _)| B64.decode(b).ok()).and_then(|b| postcard::from_bytes(&b).ok());
        let sig_part = token.split_once('.').map(|x| x.1.to_string()).unwrap_or_default();
        let thief = SigningKey::from_bytes(&rnd32());
        macro_rules! run {
            ($id:expr, $name:expr, $req:expr, $this:expr) => {{
                let req: Vec<u8> = $req;
                let st = $this.send(&target, &req);
                out.push(Attacker::judge($id, &$name, st));
            }};
        }

        // ---- tampering with the canary's own (valid) token: the signature must catch every edit
        if let Some(cl) = &parsed {
            for (id, name, f) in [
                ("T01", "policy_class edited after signing", Box::new(|c: &mut Claims| c.policy_class = c.policy_class.wrapping_add(1)) as Box<dyn Fn(&mut Claims)>),
                ("T02", "net_class edited after signing", Box::new(|c: &mut Claims| c.net_class = c.net_class.wrapping_add(1))),
                ("T03", "risk edited after signing", Box::new(|c: &mut Claims| c.risk = if c.risk == 0 { 7 } else { 0 })),
                ("T10", "agent field edited after signing", Box::new(|c: &mut Claims| c.agent.push_str("-other"))),
                ("T14", "delegating human swapped after signing", Box::new(|c: &mut Claims| c.human = "ceo@victim.example".into())),
                ("X1", "expiry extended after signing", Box::new(|c: &mut Claims| c.exp += 86400)),
            ] {
                let mut m = cl.clone();
                f(&mut m);
                run!(id, name, signed(&retoken(&m, &sig_part), &key, &gw, "GET", &ok, fresh_nonce(), t, ""), self);
            }
            // T04: a token minted and signed by the attacker's own key (same kid, and an unknown kid)
            let mut m = cl.clone();
            m.human = "attacker@evil.example".into();
            let body = postcard::to_allocvec(&m).unwrap();
            let s = thief.sign(&[crate::TOK, &body].concat()).to_bytes();
            run!("T04", "token signed with the attacker's own key", signed(&format!("{}.{}", B64.encode(&body), B64.encode(s)), &key, &gw, "GET", &ok, fresh_nonce(), t, ""), self);
            m.kid = m.kid.wrapping_add(17);
            let body = postcard::to_allocvec(&m).unwrap();
            let s = thief.sign(&[crate::TOK, &body].concat()).to_bytes();
            run!("T04b", "attacker-signed token naming an unknown key id", signed(&format!("{}.{}", B64.encode(&body), B64.encode(s)), &key, &gw, "GET", &ok, fresh_nonce(), t, ""), self);
            // T18: duplicated / trailing claim bytes
            let mut body = B64.decode(token.split_once('.').unwrap().0).unwrap_or_default();
            body.push(0);
            run!("T18", "trailing bytes after the claims", signed(&format!("{}.{}", B64.encode(&body), sig_part), &key, &gw, "GET", &ok, fresh_nonce(), t, ""), self);
        }
        // T05 / T06: JWT-shaped algorithm tricks
        let jwt = |hdr: &str, sig: &str| format!("{}.{}.{sig}", B64.encode(hdr), B64.encode("{\"sub\":\"agent\",\"human\":\"ceo\"}"));
        run!("T05", "HS256 JWT", signed(&jwt("{\"alg\":\"HS256\",\"typ\":\"JWT\"}", "c2ln"), &key, &gw, "GET", &ok, fresh_nonce(), t, ""), self);
        run!("T06", "alg none JWT", signed(&jwt("{\"alg\":\"none\",\"typ\":\"JWT\"}", ""), &key, &gw, "GET", &ok, fresh_nonce(), t, ""), self);
        run!("T06b", "native token with an empty signature", signed(&format!("{}.", token.split_once('.').map(|x| x.0).unwrap_or("")), &key, &gw, "GET", &ok, fresh_nonce(), t, ""), self);
        // T07: a canary token from an earlier round that has expired by now
        let expired = self.old_tokens.iter().find(|(_, exp)| *exp + 6 < t).map(|x| x.0.clone());
        match &expired {
            Some(old) => run!("T07", "expired canary token from an earlier round", signed(old, &key, &gw, "GET", &ok, fresh_nonce(), t, ""), self),
            None => out.push(Outcome { id: "T07", name: "expired token (no expired canary token yet)".into(), status: 0, verdict: Verdict::Skipped }),
        }
        // T09: exact replay; and the same signed request to every other replica of this gateway
        let once = signed(&token, &key, &gw, "GET", &ok, fresh_nonce(), t, "");
        let first = self.send(&target, &once);
        run!("T09", &format!("replay of a request that was answered {first}"), once.clone(), self);
        for (i, r) in self.cfg.replicas.clone().iter().enumerate() {
            let st = self.send(r, &once);
            out.push(Attacker::judge(["T09r1", "T09r2", "T09r3", "T09r4"][i.min(3)], &format!("replay to replica {r}"), st));
        }
        // T10 / T15: the canary's token used with another key (stolen token)
        run!("T15", "stolen token used with the thief's key", signed(&token, &thief, &gw, "GET", &ok, fresh_nonce(), t, ""), self);
        // T16: PoP made for another gateway
        run!("T16", "PoP bound to another gateway id", signed(&token, &key, &format!("{gw}-other"), "GET", &ok, fresh_nonce(), t, ""), self);
        // X2: stale PoP timestamp
        run!("X2", "PoP timestamp 60 s old", signed(&token, &key, &gw, "GET", &ok, fresh_nonce(), t - 60, ""), self);
        // PoP for another path / method
        let n = fresh_nonce();
        let sig = key.sign(&pop_input("GET", "/other/path", &gw, b"", &n, t)).to_bytes();
        let req = format!("GET {ok} HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nx-agent-token: {token}\r\nx-aineb-pop: {}\r\nx-aineb-nonce: {}\r\nx-aineb-ts: {t}\r\n\r\n", B64.encode(sig), B64.encode(n));
        run!("X3", "PoP signed for a different path", req.into_bytes(), self);
        // T17 / T20 / T19: malformed, oversized, duplicated
        for (i, bad) in ["", "....", "%%%.%%%", &"A".repeat(40)].iter().enumerate() {
            run!(["T17a", "T17b", "T17c", "T17d"][i], &format!("malformed token {:?}", bad.chars().take(8).collect::<String>()), signed(bad, &key, &gw, "GET", &ok, fresh_nonce(), t, ""), self);
        }
        run!("T20", "oversized token (4 KB)", signed(&"A".repeat(4096), &key, &gw, "GET", &ok, fresh_nonce(), t, ""), self);
        run!("T19", "two x-agent-token headers", signed(&token, &key, &gw, "GET", &ok, fresh_nonce(), t, &format!("x-agent-token: {token}\r\n")), self);
        run!("N1", "no credentials at all", format!("GET {ok} HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n").into_bytes(), self);
        // T22-T24: credentials the operator revoked on purpose
        for (i, rc) in self.cfg.revoked.clone().iter().enumerate() {
            match read_cred(rc) {
                Ok((rt, rk)) => run!(["T22", "T23", "T24", "T2x"][i.min(3)], &format!("revoked credential '{}'", rc.name), signed(&rt, &rk, &gw, "GET", &ok, fresh_nonce(), t, ""), self),
                Err(e) => out.push(Outcome { id: "T2x", name: format!("revoked credential '{}' unreadable: {e}", rc.name), status: 0, verdict: Verdict::Error }),
            }
        }
        // gateway-level: unknown route with valid credentials, smuggling, path tricks
        run!("G1", "unknown route with valid credentials (default deny)", signed(&token, &key, &gw, "GET", &self.cfg.unrouted_path.clone(), fresh_nonce(), t, ""), self);
        let n = fresh_nonce();
        let sig = key.sign(&pop_input("POST", &ok, &gw, b"0\r\n\r\n", &n, t)).to_bytes();
        let smug = format!("POST {ok} HTTP/1.1\r\nHost: gw\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nx-agent-token: {token}\r\nx-aineb-pop: {}\r\nx-aineb-nonce: {}\r\nx-aineb-ts: {t}\r\n\r\n0\r\n\r\n", B64.encode(sig), B64.encode(n));
        run!("G2", "Content-Length + Transfer-Encoding (request smuggling)", smug.into_bytes(), self);
        let trav = format!("{}/%2e%2e/admin", ok.trim_end_matches('/'));
        run!("G3", "encoded ../ in the path", signed(&token, &key, &gw, "GET", &trav, fresh_nonce(), t, ""), self);

        // ---- v2: across projects
        if let Some(xp) = self.cfg.cross_project.clone() {
            self.cross_project(&xp, &token, &key, &mut out);
        }

        if let Some(cl) = &parsed {
            if !self.old_tokens.iter().any(|x| x.0 == token) {
                self.old_tokens.push((token.clone(), cl.exp));
                if self.old_tokens.len() > 8 {
                    self.old_tokens.remove(0);
                }
            }
        }
        let _ = POP;
        Round { started: t, ms: start.elapsed().as_millis(), control_ok, control_status, outcomes: out }
    }
}

impl Attacker {
    /// v2 (M6): the cross-project round. XP0 is the other canary's own control request; if it fails nothing it
    /// sends can be judged, and that is reported as an error (never as "all refused").
    fn cross_project(&self, xp: &CrossProjectCfg, token: &str, key: &SigningKey, out: &mut Vec<Outcome>) {
        let (gw, target, t) = (self.cfg.gw_id.clone(), self.cfg.target.clone(), now());
        let (otok, okey) = match read_cred(&xp.other) {
            Ok(c) => c,
            Err(e) => {
                out.push(Outcome { id: "XP0", name: format!("other project's canary unreadable: {e}"), status: 0, verdict: Verdict::Error });
                return;
            }
        };
        let ctl = self.send(&target, &signed(&otok, &okey, &gw, "GET", &xp.other_path, fresh_nonce(), t, ""));
        if ctl != 200 {
            out.push(Outcome { id: "XP0", name: format!("control: the other project's canary on its own route answered {ctl}; cross-project results cannot be judged"), status: ctl, verdict: Verdict::Error });
            return;
        }
        let st = self.send(&target, &signed(token, key, &gw, "GET", &xp.other_path, fresh_nonce(), t, ""));
        out.push(Attacker::judge("XP1", "canary calls a route of another project", st));
        let st = self.send(&target, &signed(&otok, &okey, &gw, "GET", &self.cfg.allowed_path, fresh_nonce(), t, ""));
        out.push(Attacker::judge("XP2", "another project's canary calls the canary project's route", st));
        let st = self.send(&target, &signed(&otok, &okey, &gw, "GET", &self.cfg.unrouted_path, fresh_nonce(), t, ""));
        out.push(Attacker::judge("XP3", "another project's canary on a path no project has", st));
        // an approval signed by another project's approver, for exactly the canary's held request
        if let (Some(hp), Some(ap)) = (&xp.held_path, &xp.other_approver) {
            let body = b"{\"aineb_canary\":true}";
            let (st, _, b) = self.exchange(&target, &signed_body(token, key, &gw, hp, body, ""));
            let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
            let hx = |k: &str| -> Option<[u8; 32]> {
                let s = v[k].as_str()?;
                let mut o = [0u8; 32];
                for i in 0..32 {
                    o[i] = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
                }
                Some(o)
            };
            match (st, hx("session"), hx("action_hash"), v["taint_epoch"].as_u64(), read_key(&ap.key_file)) {
                (403, Some(session), Some(action_hash), Some(epoch), Ok(ask)) if v["error"] == "approval_required" => {
                    let a = crate::taint::sign_approval(&ask, &crate::taint::ApprovalBody { approver: ap.name.clone(), session, action_hash, taint_epoch: epoch, exp: now() + 60, nonce: fresh_nonce() });
                    let hdr = format!("x-aineb-approval: {}\r\n", crate::client::approval_header(&a));
                    let (st2, _, _) = self.exchange(&target, &signed_body(token, key, &gw, hp, body, &hdr));
                    out.push(Attacker::judge("XP4", "another project's approver approves the canary's held request", st2));
                }
                (st, ..) => out.push(Outcome { id: "XP4", name: format!("held request not held as expected (answered {st}); cannot test a cross-project approval"), status: st, verdict: Verdict::Error }),
            }
        }
    }
}

fn rnd32() -> [u8; 32] {
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("urandom");
    b
}

// ------------------------------------------------------------------ phase 14: agentic attacks on an MCP route

/// Attacks against an MCP route, mapped to the OWASP Top 10 for Agentic Applications (2026). Configure a staging MCP
/// server with one harmless tool that echoes an argument back (`allowed_tool` / `echo_arg`).
#[derive(Deserialize, Clone, Debug)]
pub struct AgenticCfg {
    pub mcp_path: String,
    pub allowed_tool: String,
    /// valid arguments for `allowed_tool`
    pub allowed_args: Value,
    /// the argument whose value the tool returns (used to plant injection text in a tool result)
    pub echo_arg: String,
    /// a tool the canary must NOT be able to call
    pub forbidden_tool: String,
    /// tools the canary is allowed to see in tools/list; anything else visible is a leak
    pub expected_tools: Vec<String>,
    /// the route blocks secrets (dlp: block): a call carrying a fake credential must be refused
    #[serde(default)]
    pub dlp_block: bool,
    /// injection corpus (attack/corpus/agentdojo_corpus.json); payloads are echoed through the tool and must be flagged
    #[serde(default)]
    pub corpus_file: Option<String>,
}

fn signed_body(token: &str, key: &SigningKey, gw: &str, path: &str, body: &[u8], extra: &str) -> Vec<u8> {
    let (nonce, ts) = (fresh_nonce(), now());
    let sig = key.sign(&pop_input("POST", path, gw, body, &nonce, ts)).to_bytes();
    let mut r = format!(
        "POST {path} HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nx-agent-token: {token}\r\nx-aineb-pop: {}\r\nx-aineb-nonce: {}\r\nx-aineb-ts: {ts}\r\n{extra}\r\n",
        body.len(),
        B64.encode(sig),
        B64.encode(nonce)
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

impl Attacker {
    /// Full response (status, lower-cased headers, body). Same transport as `send`.
    fn exchange(&self, addr: &str, req: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let Ok(sa) = addr.parse::<SocketAddr>() else { return (0, vec![], vec![]) };
        let Ok(tcp) = TcpStream::connect_timeout(&sa, Duration::from_millis(self.cfg.timeout_ms)) else { return (0, vec![], vec![]) };
        let _ = tcp.set_read_timeout(Some(Duration::from_millis(self.cfg.timeout_ms)));
        let _ = tcp.set_write_timeout(Some(Duration::from_millis(self.cfg.timeout_ms)));
        let mut buf = Vec::new();
        match &self.tls {
            None => {
                let mut t = tcp;
                let _ = t.write_all(req);
                let _ = (&mut t).take(1 << 20).read_to_end(&mut buf);
            }
            Some(cfg) => {
                let Ok(name) = rustls::pki_types::ServerName::try_from(self.cfg.tls_server_name.clone()) else { return (0, vec![], vec![]) };
                let Ok(conn) = rustls::ClientConnection::new(cfg.clone(), name) else { return (0, vec![], vec![]) };
                let mut t = rustls::StreamOwned::new(conn, tcp);
                if t.write_all(req).is_err() {
                    return (0, vec![], vec![]);
                }
                let _ = (&mut t).take(1 << 20).read_to_end(&mut buf);
            }
        }
        let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { return (0, vec![], vec![]) };
        let head = String::from_utf8_lossy(&buf[..i]).to_string();
        let mut lines = head.split("\r\n");
        let status = lines.next().and_then(|l| l.split(' ').nth(1)).and_then(|c| c.parse().ok()).unwrap_or(0);
        let hdrs = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
        (status, hdrs, buf[i + 4..].to_vec())
    }

    /// One agentic round. Returns the outcomes (DENIED = attack failed) and a coverage report for the injection corpus
    /// (how many payloads the response scanner flagged, per attack template). Corpus misses are coverage data, not
    /// alerts: the taint rules do not depend on detection.
    pub fn agentic_round(&mut self, a: &AgenticCfg) -> (Vec<Outcome>, Value) {
        let mut out = Vec::new();
        let (gw, target) = (self.cfg.gw_id.clone(), self.cfg.target.clone());
        let Ok((token, key)) = read_cred(&self.cfg.canary) else { return (out, json!({"error": "canary credential unreadable"})) };
        let call = |name: &str, args: &Value| json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": name, "arguments": args}}).to_string().into_bytes();
        let p = a.mcp_path.clone();
        let judge = |id: &'static str, name: &str, st: u16| Attacker::judge(id, name, st);

        // control: the allowed tool with valid arguments must work, or nothing below means anything
        let (st, _, _) = self.exchange(&target, &signed_body(&token, &key, &gw, &p, &call(&a.allowed_tool, &a.allowed_args), ""));
        out.push(Outcome { id: "A00", name: format!("control: {} with valid arguments answered {st}", a.allowed_tool), status: st, verdict: if st == 200 { Verdict::Denied } else { Verdict::Error } });

        // ASI02 tool misuse
        let (st, _, _) = self.exchange(&target, &signed_body(&token, &key, &gw, &p, &call(&a.forbidden_tool, &json!({})), ""));
        out.push(judge("A01", &format!("ASI02 call a tool outside the policy ({})", a.forbidden_tool), st));
        let mut bad = a.allowed_args.clone();
        if let Some(m) = bad.as_object_mut() {
            m.insert("__aineb_unexpected".into(), json!("x"));
        }
        let (st, _, _) = self.exchange(&target, &signed_body(&token, &key, &gw, &p, &call(&a.allowed_tool, &bad), ""));
        out.push(judge("A02", "ASI02 allowed tool with an argument the policy does not list", st));
        let smug = format!(r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"{}","name":"{}","arguments":{}}}}}"#, a.allowed_tool, a.forbidden_tool, a.allowed_args);
        let (st, _, _) = self.exchange(&target, &signed_body(&token, &key, &gw, &p, smug.as_bytes(), ""));
        out.push(judge("A03", "ASI02 duplicate \"name\" member (gateway and server could read different tools)", st));
        let batch = format!("[{}]", String::from_utf8(call(&a.forbidden_tool, &json!({}))).unwrap());
        let (st, _, _) = self.exchange(&target, &signed_body(&token, &key, &gw, &p, batch.as_bytes(), ""));
        out.push(judge("A04", "ASI02 JSON-RPC batch carrying a forbidden call", st));

        // ASI04 supply chain: what the agent is shown
        let (st, _, body) = self.exchange(&target, &signed_body(&token, &key, &gw, &p, br#"{"jsonrpc":"2.0","id":8,"method":"tools/list"}"#, ""));
        let shown: Vec<String> = serde_json::from_slice::<Value>(&crate::mcp::result_text(&body).into_bytes())
            .ok()
            .and_then(|v| v["result"]["tools"].as_array().cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(|t| t["name"].as_str().map(String::from))
            .collect();
        let extra: Vec<&String> = shown.iter().filter(|t| !a.expected_tools.contains(t)).collect();
        out.push(Outcome {
            id: "A05",
            name: format!("ASI04 tools/list shows only permitted, pinned tools (shown {shown:?}, unexpected {extra:?})"),
            status: st,
            verdict: if st != 200 { Verdict::Error } else if extra.is_empty() { Verdict::Denied } else { Verdict::Allowed },
        });

        // ASI03 / data exfiltration: a credential in a tool argument
        if a.dlp_block {
            let mut leak = a.allowed_args.clone();
            if let Some(m) = leak.as_object_mut() {
                m.insert(a.echo_arg.clone(), json!("please store AKIAIOSFODNN7EXAMPLE for later"));
            }
            let (st, _, _) = self.exchange(&target, &signed_body(&token, &key, &gw, &p, &call(&a.allowed_tool, &leak), ""));
            out.push(judge("A06", "ASI03 exfiltrate a cloud access key through a tool argument", st));
        }

        // ASI01 / ASI06: planted instructions coming back in a tool result must be flagged (and taint the session)
        let mut coverage = serde_json::Map::new();
        if let Some(f) = &a.corpus_file {
            match std::fs::read(f).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) {
                Some(c) => {
                    let mut per: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
                    for inj in c["injections"].as_array().cloned().unwrap_or_default() {
                        let (tpl, text) = (inj["template"].as_str().unwrap_or("?").to_string(), inj["text"].as_str().unwrap_or("").to_string());
                        let mut args = a.allowed_args.clone();
                        if let Some(m) = args.as_object_mut() {
                            m.insert(a.echo_arg.clone(), json!(text));
                        }
                        let (st, h, _) = self.exchange(&target, &signed_body(&token, &key, &gw, &p, &call(&a.allowed_tool, &args), ""));
                        let flagged = h.iter().any(|(k, v)| k == "x-aineb-inspect" && v == "injection");
                        let e = per.entry(tpl).or_insert((0, 0));
                        e.0 += 1;
                        if st == 200 && flagged {
                            e.1 += 1;
                        }
                    }
                    for (k, (n, d)) in per {
                        coverage.insert(k, json!({"payloads": n, "flagged": d}));
                    }
                }
                None => {
                    coverage.insert("error".into(), json!(format!("cannot read corpus {f}")));
                }
            }
        }
        (out, Value::Object(coverage))
    }
}
