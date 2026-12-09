#!/usr/bin/env python3
"""Mutation sweep: break one defense at a time in a COPY of the package, re-run the suite that should notice, record KILLED or SURVIVED.

Usage: run_mutants.py --src <unpacked aineb-token dir> [--out results.json] [--only T1,R4,...]

KILLED means the tests failed (good: they notice the broken defense). SURVIVED means the tests still passed with the
defense broken, which is a gap in the tests. The source tree in --src is never modified.
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile

ap = argparse.ArgumentParser()
ap.add_argument('--src', required=True)
ap.add_argument('--out', default='mutation_rerun.json')
ap.add_argument('--only', default='')
a = ap.parse_args()
SRC = os.path.abspath(a.src)

S = 'server.rs'; C = 'ra_cluster.rs'; R = 'revocation.rs'; J = 'jose.rs'; D = 'idsvc.rs'; F = 'scan.rs'; FB = 'bin/aineb-scan.rs'; B = 'deploy.rs'; A = 'attack.rs'; AB = 'bin/aineb-attack.rs'
# (id, what is broken, file in src/, exact text, replacement, test suite, group in mutation_testing.json)
M=[
 # ---- TLS (re-run on the new aws-lc-rs handshake code)
 ("T1","TLS 1.2 allowed",S,'.with_protocol_versions(&[&rustls::version::TLS13])','.with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])','tls_gateway','tls_and_admin_port'),
 ("T2","client certificates never required",S,'let cfg = if let Some(ca) = &t.client_ca_file {','let cfg = if let Some(ca) = None::<&String> {','tls_gateway','tls_and_admin_port'),
 ("T3","admin port allowed on any address",S,'if !admin_sa.ip().is_loopback() && !cfg.allow_remote_admin {','if false {','tls_gateway','tls_and_admin_port'),
 ("T4","no per-request read timeout after the handshake",S,'            let _ = raw.set_read_timeout(Some(Duration::from_millis(t)));\n','            let _ = t;\n','tls_gateway','tls_and_admin_port'),
 ("T5","TLS configuration ignored (serves plain HTTP)",S,'match &self.tls {\n            None => self.serve_io(stream, raw, peer),','match &None::<Arc<rustls::ServerConfig>> {\n            None => self.serve_io(stream, raw, peer),','tls_gateway','tls_and_admin_port'),
 ("T6","revocation kill skipped for connections",S,'Ok(id) => Some(id),','Ok(id) => { r.unregister_conn(id); Some(id) }','tls_gateway','tls_and_admin_port'),
 # ---- post-quantum key exchange policy
 ("Z1","hybrid_required does not restrict the key exchange",S,'"hybrid_required" => p.kx_groups.retain(|g| g.name() == NamedGroup::X25519MLKEM768),','"hybrid_required" => {}','tls_gateway','post_quantum_tls'),
 ("Z2","hybrid group never offered by default",S,'"hybrid_preferred" => {}','"hybrid_preferred" => p.kx_groups.retain(|g| g.name() != NamedGroup::X25519MLKEM768),','tls_gateway','post_quantum_tls'),
 ("Z3","hybrid handshakes counted as classical",S,'Some(rustls::NamedGroup::X25519MLKEM768) => self.m.tls_hybrid.fetch_add(1, SeqCst),','Some(rustls::NamedGroup::X25519MLKEM768) => self.m.tls_classical.fetch_add(1, SeqCst),','tls_gateway','post_quantum_tls'),
 ("Z4","classical_only still offers the hybrid",S,'"classical_only" => p.kx_groups.retain(|g| g.name() != NamedGroup::X25519MLKEM768),','"classical_only" => {}','tls_gateway','post_quantum_tls'),
 ("Z5","no timeout during the TLS handshake",S,'                let _ = raw.set_read_timeout(Some(Duration::from_millis(self.cfg.limits.header_timeout_ms)));\n                while conn.is_handshaking() {','                while conn.is_handshaking() {','tls_gateway','post_quantum_tls'),
 # ---- HA revocation authority
 ("R1","vote granted to a candidate with a stale log",C,'if (st.voted_for.is_none() || st.voted_for == Some(candidate)) && up_to_date {','if (st.voted_for.is_none() || st.voted_for == Some(candidate)) && true {','ra_cluster','ha_revocation_authority'),
 ("R2","commit with a minority (1 node) instead of a majority",C,'if stored >= self.quorum && st.log[idx as usize - 1].term == st.term {','if stored >= 1 && st.log[idx as usize - 1].term == st.term {','ra_cluster','ha_revocation_authority'),
 ("R3","leader never steps down without a majority",C,'if st.last_quorum.elapsed() > Duration::from_millis(self.cfg.election_ms.1) {','if false && st.last_quorum.elapsed() > Duration::from_millis(self.cfg.election_ms.1) {','ra_cluster','ha_revocation_authority'),
 ("R4","votes not persisted",C,'self.persist_meta(&st); // the vote is durable BEFORE we answer','// vote not persisted','ra_cluster','ha_revocation_authority'),
 ("R5","log entries not persisted on append",C,'    fn persist_append(&self, entries: &[LogEntry]) {\n        if let Some(p) = self.path("raft_log") {','    fn persist_append(&self, entries: &[LogEntry]) {\n        if let Some(p) = None::<String> {','ra_cluster','ha_revocation_authority'),
 ("R6","followers do not verify entry signature/epoch",C,'if !entry_valid(&self.vk, &e.entry, prev_index + 1 + i as u64) {','if false {','ra_cluster','ha_revocation_authority'),
 ("R7","beats sent before the leader committed its no-op",C,'(st.role == Role::Leader && st.commit >= st.noop_index && st.noop_index > 0, st.term, st.commit)','(st.role == Role::Leader, st.term, st.commit)','ra_cluster','ha_revocation_authority'),
 ("R8","uncommitted entries pushed to gateways",C,'let v: Vec<Msg> = if from <= st.commit { (from..=st.commit).map(','let v: Vec<Msg> = if from <= st.log.len() as u64 { (from..=st.log.len() as u64).map(','ra_cluster','ha_revocation_authority'),
 ("R9","node-to-node HMAC not verified",C,'if self.crashed.load(SeqCst) || !mac_ok(&self.cfg.cluster_key, &w.body, &w.mac) {','if self.crashed.load(SeqCst) || false {','ra_cluster','ha_revocation_authority'),
 ("R10","revocation acknowledged before it is committed",C,'            if st.commit >= index {\n                return if st.log.get(','            if true {\n                return if st.log.get(','ra_cluster','ha_revocation_authority'),
 ("R11","followers keep conflicting entries (no truncation)",C,'                        st.log.truncate(idx - 1);\n                        truncated = true;','                        truncated = true;','ra_cluster','ha_revocation_authority'),
 ("R12","cluster nodes key gateway connections by id (same-id gateways starve)",C,'let serial = self.gw_serial.fetch_add(1, SeqCst);','let serial = id as u64;','ra_cluster','ha_revocation_authority'),
 ("R13","gateways accept beats from a deposed (lower-term) leader",R,'if b.term < st.max_term.load(SeqCst) {','if false && b.term < st.max_term.load(SeqCst) {','ra_cluster','ha_revocation_authority'),
 ("R14","single-node authority keys gateway connections by id",R,'self.gws.lock().unwrap().insert(serial, (id, s.try_clone().unwrap()));','self.gws.lock().unwrap().insert(id as u64, (id, s.try_clone().unwrap()));','revocation_propagation','ha_revocation_authority'),
 # ---- identity intake (phase 13): strict JWT verification, SPIFFE, token exchange
 ("I1","algorithm allow list not enforced",J,'if !pol.algs.contains(&alg) {','if false {','identity','identity_intake'),
 ("I2","key-carrying headers (jwk, jku, x5u, x5c, crit) not refused",J,'        if header.contains_key(h) {\n            return Err(JwtErr::ForbiddenHeader);','        if false && header.contains_key(h) {\n            return Err(JwtErr::ForbiddenHeader);','identity','identity_intake'),
 ("I3","kid matching two keys accepted (first one wins)",J,'    if matching.next().is_some() {\n        return Err(JwtErr::AmbiguousKid);','    if false && matching.next().is_some() {\n        return Err(JwtErr::AmbiguousKid);','identity','identity_intake'),
 ("I4","key's own alg ignored",J,"if key.alg.as_deref().is_some_and(|a| a != alg.name()) {","if false {",'identity','identity_intake'),
 ("I5","signature not verified",J,'    verify_sig(alg, &key.key, signed, &sig)?;','    let _ = (signed, &sig);','identity','identity_intake'),
 ("I6","RSA exponent other than 65537 accepted",J,'if e.as_slice() != [1, 0, 1] {','if false {','identity','identity_intake'),
 ("I7","expiry not checked",J,'    if now >= exp.saturating_add(leeway) {\n        return Err(JwtErr::Expired);','    if false {\n        return Err(JwtErr::Expired);','identity','identity_intake'),
 ("I8","no cap on remaining token lifetime",J,'if exp > now.saturating_add(pol.max_lifetime_secs) {','if false {','identity','identity_intake'),
 ("I9","nbf not checked",J,'        if nbf > now.saturating_add(leeway) {','        if false && nbf > now.saturating_add(leeway) {','identity','identity_intake'),
 ("I10","issuer not checked",J,'if jwk_str(&claims, "iss") != Some(iss) {','if false && jwk_str(&claims, "iss") != Some(iss) {','identity','identity_intake'),
 ("I11","single-audience rule ignored for SVIDs",J,'Some(Value::Array(v)) if pol.single_audience => v.len() == 1 && v[0].as_str() == Some(pol.audience),','Some(Value::Array(v)) if pol.single_audience => v.iter().any(|x| x.as_str() == Some(pol.audience)),','identity','identity_intake'),
 ("I12","duplicate JSON members accepted (last wins)",J,'if m.insert(k, v).is_some() {','if m.insert(k, v).is_some() && false {','identity','identity_intake'),
 ("I13","configured leeway not capped",J,'let leeway = pol.leeway_secs.min(MAX_LEEWAY_SECS);','let leeway = pol.leeway_secs;','identity','identity_intake'),
 ("I14","SPIFFE bundle X.509 keys used for JWT-SVIDs",J,'KeySetKind::SpiffeBundle => key_use.as_deref() == Some("jwt-svid"),','KeySetKind::SpiffeBundle => key_use.is_some(),','identity','identity_intake'),
 ("I15","SPIFFE ID dot segments accepted",J,'if seg.is_empty() || seg == "." || seg == ".." {','if seg.is_empty() {','identity','identity_intake'),
 ("I16","agent's trust domain not compared with ours",D,'        if td != s.trust_domain {\n            return Err(Refusal::Grant("actor_token: foreign trust domain".into()));','        if false && td != s.trust_domain {\n            return Err(Refusal::Grant("actor_token: foreign trust domain".into()));','identity','identity_intake'),
 ("I17","delegated scope not required",D,'if !jose::has_scope(&v.claims, &h.cfg.required_scope) {','if false {','identity','identity_intake'),
 ("I18","required claims (tenant, version) not checked",D,'if v.claims.get(k).and_then(|x| x.as_str()) != Some(want.as_str()) {','if false && v.claims.get(k).and_then(|x| x.as_str()) != Some(want.as_str()) {','identity','identity_intake'),
 ("I19","human taken from `sub` instead of the configured subject claim",D,'let sub = v.claims.get(&h.cfg.subject_claim)','let sub = v.claims.get("sub")','identity','identity_intake'),
 ("I20","exchange PoP signature not verified",D,'vk.verify_strict(&msg, &Signature::from_bytes(&pop)).map_err(|_| Refusal::Grant("pop: bad signature".into()))?;','let _ = (&msg, pop);','identity','identity_intake'),
 ("I21","exchange PoP timestamp not checked",D,'if ts + POP_SKEW_SECS < now || ts > now + POP_SKEW_SECS {','if false {','identity','identity_intake'),
 ("I22","exchange nonce replay not checked",D,'if !self.check_nonce(nonce, now) {','if false {','identity','identity_intake'),
 ("I23","grant matched without the agent (any agent may act for the human)",D,'.find(|g| g.issuer == issuer && g.subject == subject && g.agent == agent)','.find(|g| g.issuer == issuer && g.subject == subject)','identity','identity_intake'),
 ("I24","issued token may outlive the human's token",D,'let exp = (now + self.cfg.token_ttl_secs).min(human_exp).min(agent_exp);','let exp = (now + self.cfg.token_ttl_secs).min(agent_exp);','identity','identity_intake'),
 ("I25","issued token may outlive the agent's SVID",D,'let exp = (now + self.cfg.token_ttl_secs).min(human_exp).min(agent_exp);','let exp = (now + self.cfg.token_ttl_secs).min(human_exp);','identity','identity_intake'),
 ("I26","stale keys used forever (no max_stale)",D,'Some(t) if now <= t.saturating_add(self.cfg.max_stale_secs) => Ok(st.keys.clone()),','Some(_) => Ok(st.keys.clone()),','identity','identity_intake'),
 ("I27","unknown kid refetch not rate limited",D,'if !fetched_now && !st.keys.iter().any(|x| x.kid == k) && now >= st.last_unknown_kid_fetch.saturating_add(self.cfg.unknown_kid_refetch_secs) {','if !fetched_now && !st.keys.iter().any(|x| x.kid == k) {','identity','identity_intake'),
 ("I28","no early refresh for an unknown kid (rotation needs a restart or the schedule)",D,'if !fetched_now && !st.keys.iter().any(|x| x.kid == k) && now >= st.last_unknown_kid_fetch.saturating_add(self.cfg.unknown_kid_refetch_secs) {','if false {','identity','identity_intake'),
 ("I29","repeated form parameters accepted (last wins)",D,'if m.insert(k, v).is_some() {\n            return Err("form: repeated parameter");','if m.insert(k, v).is_some() && false {\n            return Err("form: repeated parameter");','identity','identity_intake'),
 ("I30","issuer name not prefixed to the human id",D,'human: format!("{issuer}:{subject}"),','human: subject.clone(),','identity','identity_intake'),
 ("I31","weak cnf keys accepted",D,'    if vk.is_weak() {\n            return Err(Refusal::Grant("cnf: weak key".into()));','    if false && vk.is_weak() {\n            return Err(Refusal::Grant("cnf: weak key".into()));','identity','identity_intake'),
 # ---- fail-open scanner (phase 13)
 ("F1","clear_route_cache never read (always treated as missing)",F,'ctx.ext_authz.push((file.into(), path.clone(), truthy(t.get("clear_route_cache"))));','ctx.ext_authz.push((file.into(), path.clone(), false));','scan','fail_open_scanner'),
 ("F2","header-matching routes not detected",F,'ctx.header_routes.push(format!("{file}:{path}"));','let _ = path;','scan','fail_open_scanner'),
 ("F3","failure_mode_allow ignored",F,'let fma = truthy(t.get("failure_mode_allow"));','let fma = false;','scan','fail_open_scanner'),
 ("F4","envoy.string filter state not flagged",F,'let bad = fk == "envoy.string";','let bad = false && fk == "envoy.string";','scan','fail_open_scanner'),
 ("F5","shell redirection onto the RDS file not seen as an in-place write",F,'if target.is_some_and(|x| bn(x) == base) {\n                    verdict = Some(false);','if target.is_some_and(|x| bn(x) == base) {\n                    let _ = 0;','scan','fail_open_scanner'),
 ("F6","mv onto the RDS file treated as in place",F,'"mv" if last == base => verdict = verdict.or(Some(true)),','"mv" if last == base => verdict = Some(false),','scan','fail_open_scanner'),
 ("F7","Python open(rds, 'w') not seen as an in-place write",F,"if opened.first().is_some_and(|t| bn(t) == base) && opened.get(1).is_some_and(|m| m.contains('w') || m.contains('a')) {","if false {",'scan','fail_open_scanner'),
 ("F8","revocation staleness limit raised to 50 s",F,'if stale > 5000 {','if stale > 50000 {','scan','fail_open_scanner'),
 ("F9","gateway without revocation passes",F,'None if truthy(m.get("allow_no_revocation")) => (Status::Fail,','None if truthy(m.get("allow_no_revocation")) => (Status::Pass,','scan','fail_open_scanner'),
 ("F10","replicas with an in-memory nonce store pass",F,'status: if kind == "memory" { Status::Fail } else { Status::Pass },','status: Status::Pass,','scan','fail_open_scanner'),
 ("F11","group/world-readable signing key passes",F,'if mode & 0o077 != 0 {','if false {','scan','fail_open_scanner'),
 ("F12","signing key owned by the agent passes",F,'} else if opts.agent_uid == Some(md.uid()) {','} else if false {','scan','fail_open_scanner'),
 ("F13","any eBPF key counted as carrying identity",F,'let ident = key_fields.iter().any(','let ident = true || key_fields.iter().any(','scan','fail_open_scanner'),
 ("F14","destination-only verdict maps reported as REVIEW, not FAIL",F,'let verdicty = value.contains("verdict")','let verdicty = false && value.contains("verdict")','scan','fail_open_scanner'),
 ("F15","SARIF leaves out REVIEW findings",F,'"results": r.findings.iter().filter(|f| f.status != Status::Pass).map(|f| json!({','"results": r.findings.iter().filter(|f| f.status == Status::Fail).map(|f| json!({','scan','fail_open_scanner'),
 ("F16","parse errors swallowed",F,'ctx.findings.push(Finding { rule: "PARSE", status: Status::Review,','let _ = (Finding { rule: "PARSE", status: Status::Review,','scan','fail_open_scanner'),
 ("F17","identity service without TLS passes",F,'rule: "AN-03", status: Status::Fail,','rule: "AN-03", status: Status::Pass,','scan','fail_open_scanner'),
 ("F18","exit code ignores FAIL",FB,'let bad = r.count(Status::Fail) > 0 || (strict','let bad = (strict','scan','fail_open_scanner'),
 # ---- signed bundle deployer (phase 13)
 ("B1","bundle signature not verified",B,'vk.verify_strict(&[BUNDLE_SIG, &bytes].concat(), &Signature::from_bytes(&sig)).map_err(|_| "signature: does not verify with the release key")?;','let _ = (&sig, vk);','deploy','bundle_deployer'),
 ("B2","file hashes not compared",B,'if &sha256_file(&e.path())? != want {','if false && &sha256_file(&e.path())? != want {','deploy','bundle_deployer'),
 ("B3","files missing from the manifest accepted",B,'let want = m.files.get(&name).ok_or(format!("{name}: not listed in the signed manifest"))?;','let Some(want) = m.files.get(&name) else { continue };','deploy','bundle_deployer'),
 ("B4","symlinks and directories in the bundle accepted",B,'        if !ft.is_file() {\n            return Err(format!("{name}: not a plain file','        if false && !ft.is_file() {\n            return Err(format!("{name}: not a plain file','deploy','bundle_deployer'),
 ("B5","manifest file names not validated",B,'if !valid_name(name) {','if false && !valid_name(name) {','deploy','bundle_deployer'),
 ("B6","anti-rollback removed: older signed bundles re-applied",B,'if m.version < st.max_version || (m.version == st.max_version','if false && (m.version == st.max_version','deploy','bundle_deployer'),
 ("B7","second, different bundle with the same version accepted",B,'(m.version == st.max_version && st.max_version > 0 && mhash != st.max_version_hash)','(false && mhash != st.max_version_hash)','deploy','bundle_deployer'),
 ("B8","validation result ignored",B,'run_hook(v, &dest, Duration::from_secs(60)).map_err(|e| format!("validation failed, nothing changed: {e}"))?;','let _ = run_hook(v, &dest, Duration::from_secs(60));','deploy','bundle_deployer'),
 ("B9","failed health check does not roll back",B,'if let Err(e) = run_hook(h, &dest, self.health_timeout) {','if let Err(e) = run_hook(h, &dest, self.health_timeout).and(Err::<(), String>(String::new())).or(Ok::<(), String>(())) {','deploy','bundle_deployer'),
 ("B10","rollback does not re-verify the previous release",B,'verify_bundle(&self.root.join("releases").join(&prev), &self.vk).map_err(|e| format!("previous release {prev} no longer verifies, refusing: {e}"))?;','let _ = &self.vk;','deploy','bundle_deployer'),
 ("B11","deploy lock ignored",B,'Err(fs::TryLockError::WouldBlock) => Err("another deploy is running (it holds the lock on .deploy.lock)".into()),','Err(fs::TryLockError::WouldBlock) => Ok(Lock(f)),','deploy','bundle_deployer'),
 ("B12","rollback keeps the abandoned release as the next rollback target",B,'        st.history.pop();\n        st.current = Some(prev.clone());','        st.history.pop();\n        if let Some(c) = st.current.take() { st.history.push(c); }\n        st.current = Some(prev.clone());','deploy','bundle_deployer'),
 ("B13","symlink mode activates without rename (remove + create)",B,'fs::rename(&tmp, self.root.join("current")).map_err(|e| format!("activate: {e}"))?;','let _ = fs::remove_file(&tmp); let _ = fs::remove_file(self.root.join("current")); std::os::unix::fs::symlink(Path::new("releases").join(release), self.root.join("current")).map_err(|e| e.to_string())?;','deploy','bundle_deployer'),
 ("B14","file mode writes into the live file in place",B,'fs::copy(rel_dir.join(&name), &tmp).map_err(|e| e.to_string())?;','fs::write(self.root.join(&name), fs::read(rel_dir.join(&name)).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?; fs::copy(self.root.join(&name), &tmp).map_err(|e| e.to_string())?; let _ = fs::remove_file(&tmp); continue;','deploy','bundle_deployer'),
 ("B15","leftovers of a crashed deploy not cleared",B,'if e.file_name().to_string_lossy().starts_with(".partial-") {','if false {','deploy','bundle_deployer'),
 ("B16","old releases never pruned",B,'        self.save_state(&st)?;\n        self.prune(&st);\n        Ok(name)','        self.save_state(&st)?;\n        Ok(name)','deploy','bundle_deployer'),
 # ---- live synthetic attacker (phase 13)
 ("A1","2xx answers judged as denied (unexpected allows never alert)",A,'200..=399 => Verdict::Allowed,','200..=399 => Verdict::Denied,','attacker','synthetic_attacker'),
 ("A2","no answer judged as denied",A,'0 => Verdict::Error,','0 => Verdict::Denied,','attacker','synthetic_attacker'),
 ("A3","failed control request not alerted",A,'if !self.control_ok {','if false {','attacker','synthetic_attacker'),
 ("A4","replicas never attacked",A,'for (i, r) in self.cfg.replicas.clone().iter().enumerate() {','for (i, r) in Vec::<String>::new().iter().enumerate() {','attacker','synthetic_attacker'),
 ("A5","revoked credentials never tried",A,'for (i, rc) in self.cfg.revoked.clone().iter().enumerate() {','for (i, rc) in Vec::<Credential>::new().iter().enumerate() {','attacker','synthetic_attacker'),
 ("A6","tampering attacks send the untampered token",A,'                f(&mut m);','                let _ = &f;','attacker','synthetic_attacker'),
 ("A7","earlier canary tokens not kept (expired-token attack never runs)",A,'self.old_tokens.push((token.clone(), cl.exp));','let _ = cl;','attacker','synthetic_attacker'),
 ("A8","on-alert hook never run",AB,'let _ = std::process::Command::new("sh").arg("-c").arg(&cmd).env("AINEB_ALERT", &alert).status();','let _ = (&cmd, &alert);','attacker','synthetic_attacker'),
 ("A9","exit code ignores alerts",AB,'std::process::exit(if any_alert { 1 } else { 0 })','std::process::exit(if any_alert { 0 } else { 0 })','attacker','synthetic_attacker'),
 # ---- WAF sidecar wiring (phase 13)
 ("W1","enforce: WAF block verdicts only logged",S,'("enforce", Ok(Some((status, rule)))) => {','("enforce_x", Ok(Some((status, rule)))) => {','waf','waf'),
 ("W2","enforce: WAF errors fail open",S,'("enforce", Err(why)) => {','("enforce_x", Err(why)) => {','waf','waf'),
 ("W3","route asking for a WAF starts without one",S,'if mode != "off" && cfg.waf.is_none() {','if false && mode != "off" && cfg.waf.is_none() {','waf','waf'),
 ("W4","unknown WAF mode accepted",S,'if !matches!(mode, "off" | "monitor" | "enforce") {','if false {','waf','waf'),
 ("W5","non-loopback WAF address accepted",S,'if !a.ip().is_loopback() {','if false {','waf','waf'),
 ("W6","credentials sent to the WAF",S,""".filter(|(k, _)| k != "x-agent-token" && k != "authorization" && !k.starts_with("x-aineb-"))""",""".filter(|(_k, _)| true)""",'waf','waf'),
 ("W7","no overall deadline on the WAF answer",S,'if std::time::Instant::now() > deadline {\n                return Err("timeout");','if false && std::time::Instant::now() > deadline {\n                return Err("timeout");','waf','waf'),
 ("W8","WAF HTTP status not checked",S,'if !(status_line.starts_with("HTTP/1.0 200 ") || status_line.starts_with("HTTP/1.1 200 ")) {','if false {','waf','waf'),
 ("W9","answer without a verdict treated as pass",S,'None => Err("bad_json"),\n        }','None => Ok(None),\n        }','waf','waf'),
 ("W10","waf.default_mode ignored",S,'(None, Some(w)) => w.default_mode.as_str(),','(None, Some(_w)) => "off",','waf','waf'),
 ("W11","enforce blocks not audited",S,'audit(format!("block:{rule}"));','let _ = rule;','waf','waf'),
 ("W12","monitor would-block not counted",S,'self.m.waf_would_block.fetch_add(1, SeqCst);','','waf','waf'),
 ("W13","request body not sent to the WAF",S,'"body_b64": STANDARD.encode(&req.body)','"body_b64": STANDARD.encode(b"")','waf','waf'),
 # ---- scanner: APISIX and Istio rules (phase 13)
 ("F19","APISIX allow_degradation ignored",F,'if !truthy(conf.get("allow_degradation")) {','if true {','scan','fail_open_scanner'),
 ("F20","APISIX auth plugins only REVIEW",F,'let auth = name == "forward-auth" || name.starts_with("ext-plugin-") || name.contains("auth") || name == "openid-connect" || name == "opa";','let auth = false;','scan','fail_open_scanner'),
 ("F21","Istio match-everything rule not detected",F,'let any = rules.iter().position(','let any = rules.iter().take(0).position(','scan','fail_open_scanner'),
 ("F22","Istio PERMISSIVE mTLS ignored",F,'if mode == "PERMISSIVE" || mode == "DISABLE" {','if mode == "DISABLE" {','scan','fail_open_scanner'),
 ("F23","Istio ext authz failOpen ignored",F,'let open = truthy(p.get("failOpen"));','let open = false;','scan','fail_open_scanner'),
 # ---- Phases 7-11, rebuilt from the original mutation scripts (same ids, same edits; Redis ids prefixed RN to keep ids unique).
 # An optional 8th field is how many occurrences the edit replaces (default 1).
 ('M1','skip service-signature check','lib.rs','.map_err(|_| Deny::BadSig)?;','.map_err(|_| Deny::BadSig).unwrap_or(());','rq_p7_02','token_verifier_and_replay'),
 ('M2','skip tenant check','lib.rs','if c.tenant != self.tenant {','if false && c.tenant != self.tenant {','rq_p7_02','token_verifier_and_replay'),
 ('M3','skip replay check','lib.rs','Ok(false) => return Err(Deny::Replay),','Ok(false) => {}','rq_p7_02','token_verifier_and_replay'),
 ('M4','skip canonical-encoding check','lib.rs','!= bytes {','!= bytes && false {','rq_p7_02','token_verifier_and_replay'),
 ('M5','skip human-revocation check','lib.rs','if self.revoked.humans.contains(&c.human) {','if false && self.revoked.humans.contains(&c.human) {','rq_p7_02','token_verifier_and_replay'),
 ('M6','skip PoP signature check','lib.rs','.map_err(|_| Deny::BadPop)?;\n\n        // 6.','.map_err(|_| Deny::BadPop).unwrap_or(());\n\n        // 6.','rq_p7_02','token_verifier_and_replay'),
 ('M7','skip trailing-bytes check','lib.rs','if !rest.is_empty() {','if false && !rest.is_empty() {','rq_p7_02','token_verifier_and_replay'),
 ('M8','skip size cap','lib.rs','if p.token.len() > MAX_TOKEN_LEN {','if false && p.token.len() > MAX_TOKEN_LEN {','rq_p7_02','token_verifier_and_replay'),
 ('M9','allow duplicate headers','lib.rs','if it.next().is_some() {','if false && it.next().is_some() {','rq_p7_02','token_verifier_and_replay'),
 ('M10','skip audience check','lib.rs','if c.aud != self.aud {','if false && c.aud != self.aud {','rq_p7_02','token_verifier_and_replay'),
 ('M11','skip issuer check','lib.rs','if c.iss != self.iss {','if false && c.iss != self.iss {','rq_p7_02','token_verifier_and_replay'),
 ('M12','skip TTL cap','lib.rs','c.exp - c.iat > MAX_TTL_SECS','false','rq_p7_02','token_verifier_and_replay'),
 ('M13','skip agent-revocation check','lib.rs','if self.revoked.agents.contains(&c.agent) {','if false && self.revoked.agents.contains(&c.agent) {','rq_p7_02','token_verifier_and_replay'),
 ('N1','PoP not bound to gateway id','lib.rs','v.extend_from_slice(gw_id.as_bytes());','let _ = gw_id;','rq_p7_02','token_verifier_and_replay'),
 ('N2','nonce TTL too short (5 s)','lib.rs','pub const NONCE_TTL_SECS: u64 = 2 * POP_SKEW_SECS + 1;','pub const NONCE_TTL_SECS: u64 = POP_SKEW_SECS;','rq_p7_02','token_verifier_and_replay'),
 ('N3','fail OPEN on store outage','lib.rs','Err(_) => return Err(Deny::StoreUnavailable), // fail closed','Err(_) => {}','rq_p7_02','token_verifier_and_replay'),
 ('N4','non-atomic nonce store','lib.rs','        let mut m = self.0.lock().map_err(|_| StoreError)?;\n        m.retain(|_, exp| *exp > now);\n        if m.contains_key(&key) {\n            return Ok(false);\n        }\n        m.insert(key, now + ttl_secs);\n        Ok(true)','        let seen = {\n            let mut m = self.0.lock().map_err(|_| StoreError)?;\n            m.retain(|_, exp| *exp > now);\n            m.contains_key(&key)\n        };\n        if seen {\n            return Ok(false);\n        }\n        std::thread::sleep(std::time::Duration::from_millis(2));\n        self.0.lock().map_err(|_| StoreError)?.insert(key, now + ttl_secs);\n        Ok(true)','rq_p7_02','token_verifier_and_replay'),
 ('N5','nonce key ignores agent key','lib.rs','key[..32].copy_from_slice(&c.cnf);','key[..32].copy_from_slice(&[0u8; 32]);','rq_p7_02','token_verifier_and_replay'),
 ('N6','record nonce BEFORE PoP verified','lib.rs','__MOVE_N6__','__MOVE_N6__','rq_p7_02','token_verifier_and_replay'),
 ('V1','accept unsigned/forged revocation entries','revocation.rs','if !verify_msg(&st.ra_vk, REV_DOMAIN, &body, &sig) {','if false && !verify_msg(&st.ra_vk, REV_DOMAIN, &body, &sig) {','revocation_propagation','revocation_control_plane'),
 ('V2','do not kill established connections','revocation.rs','        for i in &ids {\n            if let Some(k) = c.remove(i) {\n                let _ = k.stream.shutdown(Shutdown::Both);\n            }\n        }','        for _i in &ids {}','revocation_propagation','revocation_control_plane'),
 ('V3','over-kill: agent revocation closes everyone','revocation.rs','K_AGENT => k.agent.as_bytes() == &e.subject[..],','K_AGENT => true,','revocation_propagation','revocation_control_plane'),
 ('V4','no staleness fencing','revocation.rs','if age > gw.st.stale_ns && !gw.st.fenced.load(SeqCst) {','if false && age > gw.st.stale_ns && !gw.st.fenced.load(SeqCst) {','revocation_propagation','revocation_control_plane'),
 ('V5','fenced gateway still admits new connections','revocation.rs','if self.is_fenced() || self.is_revoked(&h) {','if self.is_revoked(&h) {','revocation_propagation','revocation_control_plane',2),
 ('V6','replayed/delayed beats refresh liveness','revocation.rs','if b.seq <= st.last_beat_seq.load(SeqCst) || wall_ms().abs_diff(b.wall_ms) > max_age_ms {','if false {','revocation_propagation','revocation_control_plane'),
 ('V7','accept unsigned heartbeats','revocation.rs','if !verify_msg(&st.ra_vk, BEAT_DOMAIN, &body, &sig) {','if false && !verify_msg(&st.ra_vk, BEAT_DOMAIN, &body, &sig) {','revocation_propagation','revocation_control_plane'),
 ('V8','apply only contiguous epochs (delay out-of-order)','revocation.rs','let t_apply = now_ns();','if e.epoch > le + 1 { return; }\n                let t_apply = now_ns();','revocation_propagation','revocation_control_plane'),
 ('V9','human revocation matches on agent field','revocation.rs','K_HUMAN => k.human.as_bytes() == &e.subject[..],','K_HUMAN => k.agent.as_bytes() == &e.subject[..],','revocation_propagation','revocation_control_plane'),
 ('V10','admission ignores revocation sets','revocation.rs','r.credentials.contains(&h.jti) || r.agents.contains(&h.agent) || r.humans.contains(&h.human)','false && (r.credentials.contains(&h.jti) || r.agents.contains(&h.agent) || r.humans.contains(&h.human))','revocation_propagation','revocation_control_plane'),
 ('V11','no duplicate-entry detection','revocation.rs','if e.epoch <= le || st.pending.lock().unwrap().contains(&e.epoch) {','if false {','revocation_propagation','revocation_control_plane'),
 ('V12','credential revocation matches on agent','revocation.rs','K_CRED => k.jti[..] == e.subject[..],','K_CRED => k.agent.as_bytes() == &e.subject[..],','revocation_propagation','revocation_control_plane'),
 ('X1','trifecta rule removed','taint.rs','(Open, WriteReversible) if self.untrusted_seen && self.sensitive_seen => StepUp,','','extras','extras_taint_approval_canary_audit'),
 ('X2','untrusted-irreversible rule removed','taint.rs','(Open, WriteIrreversible | Money) if self.untrusted_seen => StepUp,','','extras','extras_taint_approval_canary_audit'),
 ('X3','clean responses clear taint','taint.rs','        if sensitive {\n            self.sensitive_seen = true;\n        }\n    }','        if sensitive {\n            self.sensitive_seen = true;\n        }\n        if !untrusted && !sensitive { self.untrusted_seen = false; self.sensitive_seen = false; }\n    }','extras','extras_taint_approval_canary_audit'),
 ('X4','mode can be lowered','taint.rs','if to > self.mode {\n            self.mode = to;\n        }','self.mode = to;','extras','extras_taint_approval_canary_audit'),
 ('X5','approval not bound to action','engine.rs','if &b.action_hash != ah {','if false && &b.action_hash != ah {','extras','extras_taint_approval_canary_audit'),
 ('X6','approval nonce not consumed','engine.rs','if !self.used_nonces.lock().unwrap().insert(nonce) {','if false && !self.used_nonces.lock().unwrap().insert(nonce) {','extras','extras_taint_approval_canary_audit'),
 ('X7','approval not bound to taint state','engine.rs','if b.taint_epoch != epoch {','if false && b.taint_epoch != epoch {','extras','extras_taint_approval_canary_audit'),
 ('X8','approval expiry ignored','engine.rs','if now >= b.exp {','if false && now >= b.exp {','extras','extras_taint_approval_canary_audit'),
 ('X9','approval signature not verified','engine.rs','vk.verify_strict(&[APPROVAL_DOMAIN, &ap.body[..]].concat(), &Signature::from_bytes(&sig))\n            .map_err(|_| ApprovalErr::BadSig)?;','let _ = (vk, sig);','extras','extras_taint_approval_canary_audit'),
 ('X10','approval not bound to session','engine.rs','if &b.session != sess {','if false && &b.session != sess {','extras','extras_taint_approval_canary_audit'),
 ('X11','revoked approver still accepted','engine.rs','if self.revoked_approvers.lock().unwrap().contains(&b.approver) {','if false && self.revoked_approvers.lock().unwrap().contains(&b.approver) {','extras','extras_taint_approval_canary_audit'),
 ('X12','quarantine allows instead of sinks','taint.rs','(Quarantine, _) => Sink,','(Quarantine, _) => Allow,','extras','extras_taint_approval_canary_audit'),
 ('X13','sessions share one global state','engine.rs','let s = ss.entry(sess).or_insert_with(Session::new).clone();','let s = ss.entry([0u8; 32]).or_insert_with(Session::new).clone();','extras','extras_taint_approval_canary_audit'),
 ('X14','canary hit does not quarantine sender','engine.rs','            ss.entry(sess).or_insert_with(Session::new).escalate(Mode::Quarantine);\n            for h','            for h','extras','extras_taint_approval_canary_audit'),
 ('X15','canary owner not quarantined','engine.rs','ss.entry(h.owner).or_insert_with(Session::new).escalate(Mode::Quarantine);','','extras','extras_taint_approval_canary_audit'),
 ('X16','sink returns the real upstream response','engine.rs','response: self.honeypot(&ah), reason: "quarantined".into()','response: (self.upstream)(a), reason: "quarantined".into()','extras','extras_taint_approval_canary_audit'),
 ('X17','canary scan skips base64 parts','canary.rs','                    self.find(&d, "base64-part", &mut hits);','','extras','extras_taint_approval_canary_audit'),
 ('X18','canary scan skips percent-decoding','canary.rs','self.find(&percent_decode(payload), "percent", &mut hits);','','extras','extras_taint_approval_canary_audit'),
 ('X19','canary match is case-sensitive','canary.rs','String::from_utf8_lossy(h).to_ascii_lowercase()','String::from_utf8_lossy(h).to_string()','extras','extras_taint_approval_canary_audit'),
 ('X20','audit chain links not checked','audit.rs','        if r.prev != prev {\n            return Err(AuditErr::BrokenChain(r.seq));\n        }','','extras','extras_taint_approval_canary_audit'),
 ('X21','audit truncation not checked','audit.rs','        if c.cp.size > recs.len() as u64 {\n            return Err(AuditErr::Truncated { checkpoint: c.cp.size, have: recs.len() as u64 });\n        }','','extras','extras_taint_approval_canary_audit'),
 ('X22','audit detail stored as plain SHA-256','audit.rs','let mut m = HmacSha256::new_from_slice(&self.mac_key).unwrap();\n        m.update(detail);\n        m.finalize().into_bytes().into()','Sha256::digest(detail).into()','extras','extras_taint_approval_canary_audit'),
 ('X23','checkpoint signature not verified','audit.rs','vk.verify_strict(&[CP_DOMAIN, &body[..]].concat(), &Signature::from_bytes(&arr))\n            .map_err(|_| AuditErr::BadCheckpointSig)?;','let _ = (vk, arr, body);','extras','extras_taint_approval_canary_audit'),
 ('P1','allow Transfer-Encoding','httpx.rs','for banned in ["transfer-encoding", "expect", "upgrade", "te", "trailer"] {','for banned in ["expect", "upgrade", "te", "trailer"] {','gateway_e2e','gateway_http_server'),
 ('P2','allow duplicate Content-Length','httpx.rs','if count("content-length") > 1 {','if false && count("content-length") > 1 {','gateway_e2e','gateway_http_server'),
 ('P3','accept bare-LF line endings','httpx.rs','return Err(ParseErr::Bad("bare LF or truncated line"));','{ if buf.ends_with(b"\\n") { buf.pop(); return Ok(()); } return Err(ParseErr::Bad("truncated")); }','gateway_e2e','gateway_http_server'),
 ('P4','skip dot-segment check','httpx.rs','        if dec == b".." || dec == b"." {\n            return Err("dot segment");\n        }\n','','gateway_e2e','gateway_http_server'),
 ('P5','skip encoded-slash/NUL check','httpx.rs','        if dec.iter().any(|c| *c == b\'/\' || *c == b\'\\\\\' || *c == 0) {\n            return Err("encoded slash or NUL in path");\n        }\n','','gateway_e2e','gateway_http_server'),
 ('P6','accept HTTP/1.0','httpx.rs','if version != "HTTP/1.1" {','if false && version != "HTTP/1.1" {','gateway_e2e','gateway_http_server'),
 ('P7','skip body size limit','httpx.rs','        if n > lim.max_body {\n            return Err(ParseErr::BodyTooLarge);\n        }\n','','gateway_e2e','gateway_http_server'),
 ('P8','skip header block size limit','httpx.rs','        if total > lim.max_header_bytes {\n            return Err(ParseErr::HeaderTooLarge);\n        }\n','','gateway_e2e','gateway_http_server'),
 ('P9','skip header count limit','httpx.rs','        if headers.len() >= lim.max_headers {\n            return Err(ParseErr::HeaderTooLarge);\n        }\n','','gateway_e2e','gateway_http_server'),
 ('P10','accept two Host headers','httpx.rs','if count("host") != 1 {','if count("host") == 0 {','gateway_e2e','gateway_http_server'),
 ('P11','accept absolute-form/double-slash targets','httpx.rs','if !t.starts_with(\'/\') || t.starts_with("//") {','if false {','gateway_e2e','gateway_http_server'),
 ('P12','accept +5 as Content-Length','httpx.rs','if v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()) || v.len() > 12 {','if v.is_empty() || v.len() > 12 {','gateway_e2e','gateway_http_server'),
 ('P13','accept control chars in header values','httpx.rs',"if val.iter().any(|c| (*c < 0x20 && *c != b'\\t') || *c == 0x7f || *c >= 0x80) {",'if false {','gateway_e2e','gateway_http_server'),
 ('P14','accept spaces in header names','httpx.rs','if name.is_empty() || !name.iter().all(|c| token_char(*c)) {','if name.is_empty() {','gateway_e2e','gateway_http_server'),
 ('S1','skip the fence check','server.rs','if r.is_fenced() {\n                self.m.fenced.fetch_add(1, SeqCst);','if false && r.is_fenced() {\n                self.m.fenced.fetch_add(1, SeqCst);','gateway_e2e','gateway_http_server'),
 ('S2','allow identity switch on a connection','server.rs','if b.agent != claims.agent || b.human != claims.human {','if false && (b.agent != claims.agent || b.human != claims.human) {','gateway_e2e','gateway_http_server'),
 ('S3','forward credentials to the upstream','server.rs','for name in ["content-type", "accept"] {','for name in ["content-type", "accept", "x-agent-token", "x-aineb-pop"] {','gateway_e2e','gateway_http_server'),
 ('S4','routing matches everything','server.rs','fn route_matches(prefix: &str, path: &str) -> bool {\n    path == prefix','fn route_matches(prefix: &str, path: &str) -> bool {\n    true || path == prefix','gateway_e2e','gateway_http_server'),
 ('S5','connections not killable on revocation','server.rs','Ok(id) => Some(id),','Ok(id) => { r.unregister_conn(id); Some(id) }','gateway_e2e','gateway_http_server'),
 ('S6','responses never taint the session','server.rs','if untrusted || sensitive {','if false && (untrusted || sensitive) {','gateway_e2e','gateway_http_server'),
 ('S7','no canary planted','server.rs','if route.plant_canary && (200..300).contains(&up.status) {','if false && route.plant_canary && (200..300).contains(&up.status) {','gateway_e2e','gateway_http_server'),
 ('S8','admin token not checked (any token works)','server.rs','.map(|t| ct_eq(t, &self.admin_token)).unwrap_or(false);','.map(|_t| true).unwrap_or(false);','gateway_e2e','gateway_http_server'),
 ('S9','per-agent rate limit off','server.rs','if !self.rate_ok(&claims.agent, now) {','if false && !self.rate_ok(&claims.agent, now) {','gateway_e2e','gateway_http_server'),
 ('S10','audit not persisted to disk','server.rs','while out.persisted < recs.len() {','while false && out.persisted < recs.len() {','gateway_e2e','gateway_http_server'),
 ('S11','failed logins not audited','server.rs','self.engine.audit.lock().unwrap().append(now, &format!("unauth:{}", peer.ip()), "auth", decision, detail);','let _ = (now, decision, detail);','gateway_e2e','gateway_http_server'),
 ('S12','no signed checkpoints','server.rs','let due = recs.len() - out.last_cp >= self.cfg.checkpoint_every || (force_checkpoint && recs.len() > out.last_cp);','let due = false;','gateway_e2e','gateway_http_server'),
 ('S13','no per-connection request budget','server.rs','if n >= self.cfg.limits.max_requests_per_conn || self.stop.load(SeqCst) {','if self.stop.load(SeqCst) {','gateway_e2e','gateway_http_server'),
 ('S14','no connection cap','server.rs','} else if st.nconns.load(SeqCst) >= st.cfg.limits.max_conns {','} else if false {','gateway_e2e','gateway_http_server'),
 ('S15','upstream errors not audited','server.rs','self.engine.audit.lock().unwrap().append(now, &hex(&sess[..4]), "upstream", &format!("error:{why}"), req.target.as_bytes());','let _ = why;','gateway_e2e','gateway_http_server'),
 ('S16','identity not checked for header injection','server.rs','if !safe_hdr(&claims.agent) || !safe_hdr(&claims.human) {','if false {','gateway_e2e','gateway_http_server'),
 ('S17','no header timeout (slowloris)','server.rs','let t = if n == 0 { self.cfg.limits.header_timeout_ms } else { self.cfg.limits.idle_timeout_ms };','let t = 600_000u64;','gateway_e2e','gateway_http_server'),
 ('S18','PoP not bound to the request body','server.rs','path: &req.target, body: &req.body }) {','path: &req.target, body: &[] }) {','gateway_e2e','gateway_http_server'),
 ('S19','live revocation not wired into verification','server.rs','gw.oracle = Some(Arc::new(move |c| rc.check_identity(&c.agent, &c.human, &c.jti)));','let _ = rc;','gateway_e2e','gateway_http_server'),
 ('S20','malformed approval header ignored','server.rs','None => return jr(400, json!({"error":"bad_approval"})),\n            },','None => None,\n            },','gateway_e2e','gateway_http_server'),
 ('S21','audit flood protection off','server.rs','if u.1 >= 200 {','if false {','gateway_e2e','gateway_http_server'),
 ('Q1','authority ignores its log on restart','revocation.rs','for (i, line) in text.lines().enumerate() {','for (i, line) in "".lines().enumerate() {','revocation_propagation','revocation_authority_persistence_rollback'),
 ('Q2','log signatures not verified on load','revocation.rs','if !verify_msg(&sk.verifying_key(), REV_DOMAIN, body, sig) {','if false && !verify_msg(&sk.verifying_key(), REV_DOMAIN, body, sig) {','revocation_propagation','revocation_authority_persistence_rollback'),
 ('Q3','log epoch sequence not checked on load','revocation.rs','if e.epoch != i as u64 + 1 {','if false && e.epoch != i as u64 + 1 {','revocation_propagation','revocation_authority_persistence_rollback'),
 ('Q4','no rollback detection in the gateway','revocation.rs','if b.latest_epoch < le {','if false && b.latest_epoch < le {','revocation_propagation','revocation_authority_persistence_rollback'),
 ('Q5','revocations not written to the log','revocation.rs','                writeln!(f, "{line}")?;','                let _ = &line;','revocation_propagation','revocation_authority_persistence_rollback'),
 ('Q6','unfence without exact catch-up','revocation.rs','} else if b.latest_epoch > le {\n                    self.resync(le + 1);\n                } else if st.fenced.load(SeqCst) {','} else if b.latest_epoch > le {\n                    self.resync(le + 1);\n                    st.fenced.store(false, SeqCst);\n                } else if st.fenced.load(SeqCst) {','revocation_propagation','revocation_authority_persistence_rollback'),
 ('RN1','Redis error treated as fresh nonce (fail open)','nonce_redis.rs','            Err(_) => Err(StoreError),\n        }\n    }\n}','            Err(_) => Ok(true),\n        }\n    }\n}','redis_replicas','redis_nonce_store'),
 ('RN2','Redis restart not detected','nonce_redis.rs','if *old != id {','if false && *old != id {','redis_replicas','redis_nonce_store'),
 ('RN3','SET NX miss (key exists) treated as fresh','nonce_redis.rs','Reply::Nil => Ok(false),','Reply::Nil => Ok(true),','redis_replicas','redis_nonce_store'),
 ('RN4','AUTH never sent','nonce_redis.rs','if let Some(pw) = &self.password {','if let (Some(pw), true) = (&self.password, false) {','redis_replicas','redis_nonce_store'),
 ('RN5','nonce keys live 10 minutes instead of seconds','nonce_redis.rs','b"EX", ttl.to_string().as_bytes()','b"PX", b"600000"','redis_replicas','redis_nonce_store'),
 ('RN6','restart blackout has zero length','nonce_redis.rs','self.blackout_until.store(unix_now() + self.blackout_secs, SeqCst);','self.blackout_until.store(0, SeqCst);','redis_replicas','redis_nonce_store'),
 ('RN7','store outage answered 401 instead of 503','server.rs','return jr(503, json!({"error":"temporarily_unavailable"}));','return jr(401, json!({"error":"unauthorized"}));','redis_replicas','redis_nonce_store'),
]


def move_record_before_pop(s):
    """N6: record the nonce BEFORE the proof of possession is verified (moves the replay block up)."""
    a = s.index('        let mut key = [0u8; 48];'); b = s.index('        Ok(c)\n    }\n}', a)
    blk = s[a:b]; s = s[:a] + s[b:]
    k = s.index('        let avk = VerifyingKey::from_bytes')
    return s[:k] + blk + s[k:]

ids = set(a.only.split(',')) if a.only else {m[0] for m in M}
work = tempfile.mkdtemp(prefix='aineb-mut-')
env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(work, 'target'), RUST_BACKTRACE='0', SPIRE_BIN=os.path.join(SRC, 'tools', 'spire', 'bin'), ENVOY_BIN=os.path.join(SRC, 'tools', 'envoy', 'envoy'), AINEB_WAF_BIN=os.path.join(SRC, 'waf', 'aineb-waf'))


def copy_tree(d):
    shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
    for x in ('Cargo.toml', 'Cargo.lock'):
        shutil.copy(os.path.join(SRC, x), d)
    shutil.copytree(os.path.join(SRC, 'src'), os.path.join(d, 'src')); shutil.copytree(os.path.join(SRC, 'tests'), os.path.join(d, 'tests'))


# A mutant only counts as KILLED if the same suite passes on the unmutated copy in this environment.
baseline = {}
for suite in sorted({m[5] for m in M if m[0] in ids}):
    d = os.path.join(work, 'base'); copy_tree(d)
    r = subprocess.run(['cargo', 'test', '--release', '--test', suite, '--', '--test-threads=1'], cwd=d, env=env, capture_output=True, text=True, timeout=900)
    baseline[suite] = r.returncode == 0
    print(f'baseline {suite}: {"passes" if baseline[suite] else "FAILS - its mutants are not judged"}', flush=True)
res = {}
for mid, name, f, before, after, test, group, *rest in M:
    count = rest[0] if rest else 1
    if mid not in ids:
        continue
    if not baseline.get(test):
        res[mid] = {'id': mid, 'mutation': name, 'group': group, 'result': 'BASELINE-FAILS', 'failed_checks': []}
        print(f'BASELINE-FAILS {mid}', flush=True); continue
    d = os.path.join(work, 'p'); copy_tree(d)
    p = os.path.join(d, 'src', f); s = open(p).read()
    if before == '__MOVE_N6__':
        s = move_record_before_pop(s)
        before = after = ''
    elif before not in s:
        res[mid] = {'id': mid, 'mutation': name, 'group': group, 'result': 'PATTERN-NOT-FOUND', 'failed_checks': []}
        print(f'PATTERN-NOT-FOUND {mid}', flush=True); continue
    open(p, 'w').write(s.replace(before, after, count) if before else s)
    try:
        r = subprocess.run(['cargo', 'test', '--release', '--test', test, '--', '--nocapture', '--test-threads=1'],
                           cwd=d, env=env, capture_output=True, text=True, timeout=400)
        t = r.stdout + r.stderr
        status = 'BUILD-ERROR' if 'could not compile' in t else ('KILLED' if r.returncode != 0 else 'SURVIVED')
        fails = re.findall(r'\[FAIL\]\s+(\S+)', t) or re.findall(r'^test (\w+) \.\.\. FAILED', t, re.M)
    except subprocess.TimeoutExpired:
        status, fails = 'KILLED', ['(hang: suite did not finish in 400 s)']
    res[mid] = {'id': mid, 'mutation': name, 'group': group, 'result': status, 'failed_checks': fails}
    print(f'{status:12} {mid:4} {name}', flush=True)
shutil.rmtree(work, ignore_errors=True)
n = len(res); k = sum(v['result'] == 'KILLED' for v in res.values())
json.dump({'total': n, 'killed': k, 'mutants': list(res.values())}, open(a.out, 'w'), indent=1)
print(f'\n{k} of {n} mutants killed')
sys.exit(0 if k == n else 1)
