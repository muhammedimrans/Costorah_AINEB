#!/usr/bin/env python3
"""Phase 14 mutation sweep: break one phase 14 defense at a time in a COPY of the package, re-run the suite that should
notice, record KILLED or SURVIVED. A mutant only counts if its suite passes on the unmutated copy in the same run.

Usage: run_mutants_p14.py --src <aineb-token dir> [--out results.json] [--only P1,G3,...]
Uses the dev profile and one persistent target directory so each mutant is an incremental rebuild.
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile

ap = argparse.ArgumentParser()
ap.add_argument('--src', required=True)
ap.add_argument('--out', default='mutation_p14.json')
ap.add_argument('--only', default='')
ap.add_argument('--work', default='')
ap.add_argument('--legacy', default='', help='path to the phase 13 run_mutants.py: re-run ITS mutants on this (phase 14) source')
ap.add_argument('--legacy-files', default='server.rs,lib.rs,engine.rs,ra_cluster.rs,idsvc.rs,scan.rs,attack.rs', help='only legacy mutants in these files ("all": every phase 13 mutant except the in-kernel ones)')
a = ap.parse_args()
SRC = os.path.abspath(a.src)

MC='mcp.rs'; DL='dlp.rs'; S='server.rs'; TL='tlog.rs'; TX='txn.rs'; DG='delegation.rs'; PD='pdp.rs'; WI='wimse.rs'; RC='ra_cluster.rs'
CF='confine.rs'; ID='idsvc.rs'; SC='scan.rs'; HP='hostpolicy.rs'; PQ='pq.rs'
COMP='p14_components'; GW='p14_gateway'; TH='p14_threshold'; CN='p14_confine'; IDT='p14_identity'
M = [
 # ---- MCP enforcement and pinning
 ("P1","jsonrpc version not checked",MC,'if m.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {','if false {',COMP,'mcp'),
 ("P2","MCP method allow-list not enforced",MC,'if !cfg.methods.iter().any(|x| x == method) {','if false {',COMP,'mcp'),
 ("P3","unknown tool falls through to the first rule",MC,'let rule = cfg.tools.iter().find(|t| t.name == name)','let rule = cfg.tools.iter().find(|t| t.name == name || true)',COMP,'mcp'),
 ("P4","unknown arguments accepted",MC,'    if !rule.allow_unknown_args {','    if false {',COMP,'mcp'),
 ("P5","required arguments not enforced",MC,'None if r.required => return Err','None if false => return Err',COMP,'mcp'),
 ("P6","path traversal not refused",MC,"if s.contains('\\0') || s.split(['/', '\\\\']).any(|seg| seg == \"..\") {","if false {",COMP,'mcp'),
 ("P7","argument prefix not enforced",MC,'if !r.prefix.iter().any(|p| s.starts_with(p.as_str())) {','if false {',COMP,'mcp'),
 ("P8","argument pattern not anchored",MC,'format!("^(?:{p})$")','format!("{p}")',COMP,'mcp'),
 ("P9","numeric range not enforced",MC,'if r.min.map(|m| n < m).unwrap_or(false) || r.max.map(|m| n > m).unwrap_or(false) {','if false {',COMP,'mcp'),
 ("P10","one_of not enforced",MC,'if !r.one_of.is_empty() && !r.one_of.contains(v) {','if false {',COMP,'mcp'),
 ("P11","argument type not enforced",MC,'        if !ok {\n            return Err(bad("wrong type"));','        if false {\n            return Err(bad("wrong type"));',COMP,'mcp'),
 ("P12","tools outside the policy shown in tools/list",MC,'    if !cfg.tools.iter().any(|r| r.name == name) {','    if false {',COMP,'mcp'),
 ("P13","poisoned tool definitions shown",MC,'        if !hits.is_empty() {\n            rep.hidden_poisoned','        if false {\n            rep.hidden_poisoned',COMP,'mcp'),
 ("P14","changed tool definition accepted (rug pull)",MC,'(Some(PinState::Pinned(p)), None, _) if p == h => true,','(Some(PinState::Pinned(_)), None, _) => true,',COMP,'mcp'),
 ("P15","calls to a changed tool allowed",MC,'        Some(PinState::Pinned(_)) => Ok(()),','        Some(_) => Ok(()),',COMP,'mcp'),
 ("P16","any hash can be approved",MC,'        if new != hash {\n            return false;','        if false {\n            return false;',COMP,'mcp'),
 ("P17","unpinned tools callable",MC,'None if cfg.require_pinned => Err','None if false => Err',COMP,'mcp'),
 ("P18","pins not persisted",MC,'        if let Some(p) = &self.path {','        if let Some(p) = None::<&String> {',COMP,'mcp'),
 ("P19","SSE tools/list not filtered",MC,'if v.get("result").map(|r| r.get("tools").is_some()).unwrap_or(false) {','if false {',COMP,'mcp'),
 ("P20","MCP session ids not bound to their agent",MC,'Some(owner) if owner != sess =>','Some(owner) if false && owner != sess =>',COMP,'mcp'),
 # ---- content scanning
 ("D1","card numbers without Luhn check",DL,'h, Some(luhn)),','h, None),',COMP,'dlp'),
 ("D2","base64 layer not scanned",DL,'    for d in base64_layers(s) {','    for d in Vec::<String>::new() {',COMP,'dlp'),
 ("D3","percent-decoded layer not scanned",DL,'    if let Some(p) = percent_decode(s) {','    if let Some(p) = None::<String> {',COMP,'dlp'),
 ("D4","hidden characters not flagged",DL,'    if let Some(h) = hidden_chars(s) {','    if let Some(h) = None::<&\'static str> {',COMP,'dlp'),
 ("D5","redaction attempted when the secret is only visible decoded",DL,'if hits.iter().any(|h| h.severity == Severity::High && h.layer != "raw") || spans.is_empty() {','if spans.is_empty() {',COMP,'dlp'),
 ("D6","task-hijack rule missing",DL,'            mk("task_hijack",','            mk("task_hijack_disabled_XXXX",',COMP,'dlp'),
 # ---- gateway pipeline
 ("G1","DLP block mode does not block",S,'                    _ => {\n                        self.m.dlp_blocked.fetch_add(1, SeqCst);\n                        audit("dlp", format!("block:{rules}"));\n                        return jr(403, json!({"error":"dlp_blocked","rules":high}));\n                    }','                    _ => {}',GW,'gateway'),
 ("G2","URL not scanned for secrets",S,'crate::dlp::scan_secrets(&req.target, false)','crate::dlp::scan_secrets("", false)',GW,'gateway'),
 ("G3","redacted body not the one forwarded",S,'body_out = r.into_bytes();','let _ = r;',GW,'gateway'),
 ("G4","injection in a response does not taint the session",S,'                untrusted = true;\n                extra_headers.push(("x-aineb-inspect".into(), "injection".into()));','                extra_headers.push(("x-aineb-inspect".into(), "injection".into()));',GW,'gateway'),
 ("G5","secrets in a response do not mark the session sensitive",S,'                sensitive = true;\n                extra_headers.push(("x-aineb-inspect".into(), "sensitive".into()));','                extra_headers.push(("x-aineb-inspect".into(), "sensitive".into()));',GW,'gateway'),
 ("G6","approval-required tools run without approval",S,'force_approval = *approval;','let _ = approval;',GW,'gateway'),
 ("G7","per-tool effect ignored (money tool treated as read)",S,'effect = parse_effect(e).unwrap();','let _ = e;',GW,'gateway'),
 ("G8","gateway does not check tool pins on calls",S,'= crate::mcp::call_pinned(&route.prefix, name, mc, self.pins.as_ref().unwrap()) {','= Ok::<(), crate::mcp::Refusal>(()) {',GW,'gateway'),
 ("G9","tools/list responses passed through unfiltered",S,'if method == "tools/list" && (200..300).contains(&up.status) {','if false {',GW,'gateway'),
 ("G10","per-tool rate limit not applied",S,'if !self.tool_rate.allow(&id.agent, name, per_min, now) {','if false {',GW,'gateway'),
 ("G11","per-route audience not enforced",S,'            if id.aud != want {','            if false {',GW,'gateway'),
 ("G12","transaction token covers the original, not the forwarded body",S,'                body,\n                tctx: json!','                body: &req.body,\n                tctx: json!',GW,'gateway'),
 ("G13","unsigned identity headers sent although disabled",S,'let legacy = self.cfg.txn.as_ref().map(|t| t.legacy_headers).unwrap_or(true);','let legacy = true;',GW,'gateway'),
 ("G14","MCP session ids not recorded",S,'self.mcp_sessions.bind(&sid, sess);','let _ = (&sid, sess);',GW,'gateway'),
 ("G15","PDP errors fail open",S,'                        return jr(403, json!({"error":"pdp_unavailable"}));','                        let _ = 0;',GW,'gateway'),
 ("G16","delegation chain not authorized per request",S,'if let Err(e) = crate::delegation::authorize(b, &op, req.path(), tool.as_deref(), mcp_meta, now) {','if let Err(e) = Ok::<(), String>(()).map(|_| (b, &op)) {',GW,'gateway'),
 ("G17","several credential kinds in one request accepted",S,'if kinds.iter().filter(|x| **x).count() > 1 {','if false {',GW,'gateway'),
 ("G18","delegated caller's proof of possession not verified",S,'if vk.verify_strict(&crate::pop_input(&req.method, &req.target, &self.cfg.gw_id, &req.body, &nonce, ts), &ed25519_dalek::Signature::from_bytes(&pop_sig)).is_err() {','if false && vk.as_bytes()[0] == 0 {',GW,'gateway'),
 ("G19","only the leaf of a delegation chain registered for revocation",S,'let regs: Vec<(String, [u8; 16])> = ch.agents.iter().cloned().zip(ch.cred_ids.iter().copied()).collect();','let regs: Vec<(String, [u8; 16])> = ch.agents.iter().cloned().zip(ch.cred_ids.iter().copied()).skip(ch.agents.len() - 1).collect();',GW,'gateway'),
 ("G20","WIMSE proof tokens replayable",S,'                Ok(false) => return Err(self.auth_fail_p14(peer, req, "Replay")),','                Ok(false) => {}',GW,'gateway',1),
 ("G21","delegated requests replayable",S,'            match self.gw.store.insert_if_absent(key, now, crate::NONCE_TTL_SECS) {\n                Ok(true) => {}\n                Ok(false) => return Err(self.auth_fail_p14(peer, req, "Replay")),','            match self.gw.store.insert_if_absent(key, now, crate::NONCE_TTL_SECS) {\n                Ok(true) => {}\n                Ok(false) => {}',GW,'gateway'),
 ("G22","receipts name the wrong request",S,'req: crate::tlog::request_hash(&req.method, &req.target, &req.body),','req: [0u8; 32],',GW,'gateway'),
 ("G23","audit checkpoints never anchored",S,'let _ = tx.send(cp.clone());','let _ = (tx, cp.clone());',GW,'gateway'),
 # ---- transparency log
 ("L1","inclusion proof ignores the root",TL,'    s == 0 && r == *root','    s == 0',COMP,'tlog'),
 ("L2","consistency proof ignores the old root",TL,'    fr == *old_root && sr == *new_root && s == 0','    sr == *new_root && s == 0',COMP,'tlog'),
 ("L3","witness cosigns without checking consistency",TL,'            if !verify_consistency(s.size, cp.size, &s.root, &cp.root, &proof) {','            if false {',GW,'tlog'),
 ("L4","anchors accepted without enough cosignatures",TL,'    if n < min_cosig {','    if false {',GW,'tlog'),
 ("L5","anchor's log signature not checked",TL,'    if !cp.verify_log_sig(key_name, vk) {','    if false {',GW,'tlog'),
 ("L6","audit compared with anchors but differences ignored",TL,'        if hex(&have) != head {','        if false {',GW,'tlog'),
 ("L7","receipt signature not checked",TL,'vk.verify_strict(&[RECEIPT_DOMAIN, &body[..]].concat(), &Signature::from_bytes(&sig)).map_err(|_| "bad signature")?;','let _ = (vk, &sig);',GW,'tlog'),
 ("L8","witness follows any log",TL,'            if cp.origin != log.0 || !cp.verify_log_sig(&log.1, &log.2) {','            if false {',GW,'tlog'),
 # ---- transaction tokens
 ("X1","txn typ/alg not checked",TX,'if h.get("alg").and_then(Value::as_str) != Some("EdDSA") || h.get("typ").and_then(Value::as_str) != Some(TYP) || h.len() != 3 {','if false {',COMP,'txn'),
 ("X2","txn audience not checked",TX,'    if c.get("aud").and_then(Value::as_str) != Some(aud) {','    if false {',COMP,'txn'),
 ("X3","txn body binding not checked",TX,'if r.get("body_sha256").and_then(Value::as_str) != Some(&B64.encode(Sha256::digest(body))) {','if false {',COMP,'txn'),
 ("X4","txn lifetime not capped",TX,'if ttl == 0 || ttl > MAX_TTL {','if ttl == 0 {',COMP,'txn'),
 ("X5","txn expiry not checked",TX,'if exp <= iat || exp - iat > MAX_TTL || now >= exp || iat > now + 5 {','if exp <= iat || exp - iat > MAX_TTL || iat > now + 5 {',COMP,'txn'),
 # ---- delegation
 ("B1","delegation block need not be signed by the holder",DG,'        if ext.to_bytes() != holder {','        if false {',COMP,'delegation'),
 ("B2","delegation depth not limited",DG,'if n == 0 || n - 1 > max_depth.min(MAX_DEPTH_LIMIT) {','if n == 0 {',COMP,'delegation'),
 ("B3","authority block may name delegates",DG,'    if !auth_delegates.is_empty() {','    if false {',COMP,'delegation'),
 ("B4","delegation chain may revisit a key",DG,'        if !seen.insert(next) {','        if false {',COMP,'delegation'),
 ("B5","tool narrowing not written into the block",DG,'        bb = bb.check(check!("check if tool($t), {set}.contains($t) or notool(true)")).map_err(|e| e.to_string())?;','        let _ = set;',COMP,'delegation'),
 ("B6","tool-only delegation keeps the delegator's HTTP rights",DG,'let ops: Vec<String> = if n.ops.is_empty() && !n.tools.is_empty() {','let ops: Vec<String> = if false {',GW,'delegation'),
 ("B7","authority expiry not enforced",DG,'check if now($t), $t < {exp}")))','check if now($t), $t > 0")))',COMP,'delegation'),
 ("B8","path rights are not prefix-bounded",DG,'allow if op($o), path($p), right($o, $r), $p.starts_with($r)','allow if op($o), path($p), right($o, $r)',COMP,'delegation'),
 # ---- policy decision points
 ("C1","AuthZEN non-boolean decision treated as allow",PD,'        Some(Value::Bool(b)) => Ok(*b),\n        _ => Err("no_boolean_decision".into()),','        Some(Value::Bool(b)) => Ok(*b),\n        _ => Ok(true),',GW,'pdp'),
 ("C2","AuthZEN HTTP status not checked",PD,'if !(status.starts_with("HTTP/1.0 200") || status.starts_with("HTTP/1.1 200")) {','if false {',GW,'pdp'),
 ("C3","Cedar policies not validated against the schema",PD,'                    if !r.validation_passed() {','                    if false {',COMP,'pdp'),
 # ---- WIMSE
 ("W1","WPT audience not checked",WI,'if p.claims.get("aud").and_then(Value::as_str) != Some(want_aud.as_str()) {','if false {',GW,'wimse'),
 ("W2","WPT not bound to the WIT (wth)",WI,'        if wth != B64.encode(Sha256::digest(wit.as_bytes())) {','        if false {',GW,'wimse'),
 ("W3","WPT lifetime not capped",WI,'if now >= exp || exp > now + self.cfg.max_wpt_secs {','if now >= exp {',GW,'wimse'),
 ("W4","WPT signature not checked",WI,'wvk.verify_strict(p.signing_input.as_bytes(), &Signature::from_bytes(&p.sig)).map_err(|_| "wpt: bad signature")?;','let _ = &p.sig;',GW,'wimse'),
 ("W5","WIT signature not checked",WI,'ivk.verify_strict(w.signing_input.as_bytes(), &Signature::from_bytes(&w.sig)).map_err(|_| "wit: bad signature")?;','let _ = ivk;',GW,'wimse'),
 # ---- threshold revocation authority
 ("F1","follower cosigns for a node that is not its leader",RC,'            if st.leader != Some(leader) || st.role == Role::Leader {','            if st.role == Role::Leader {',TH,'threshold'),
 ("F2","follower accepts a new term through a cosign request",RC,'            if term != st.term {\n                return Err("term differs','            if false {\n                return Err("term differs',TH,'threshold'),
 ("F3","follower cosigns heartbeats that hide committed revocations",RC,'                if b.latest_epoch < st.commit {','                if false {',TH,'threshold'),
 ("F4","follower cosigns heartbeats with a wrong clock",RC,'                if wall_ms().abs_diff(b.wall_ms) > 1000 {','                if false {',TH,'threshold'),
 ("F5","follower cosigns entries that rewrite committed epochs",RC,'                if e.epoch <= st.commit {','                if false {',TH,'threshold'),
 ("F6","follower cosigns heartbeat sequences going backwards",RC,'                if b.seq <= *last {','                if false {',TH,'threshold'),
 # ---- confinement
 ("K1","seccomp lets every socket family through",CF,'SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, libc::AF_INET as u64)','SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, 0xfff_u64)',CN,'confine'),
 ("K2","Landlock does not handle filesystem writes",CF,'        .handle_access(AccessFs::from_all(abi))','        .handle_access(AccessFs::from_read(abi))',CN,'confine'),
 ("K3","unshare not denied by seccomp",CF,'    libc::SYS_unshare, libc::SYS_setns,','    libc::SYS_setns,',CN,'confine'),
 ("K4","Landlock TCP connect not restricted (network namespace alone)",CF,'        .handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)','        .handle_access(AccessNet::BindTcp)',CN,'confine'),
 # ---- identity service
 ("J1","any resource indicator accepted",ID,'Some(r) if self.ext.resources.iter().any(|x| x == r) => r.to_string(),','Some(r) => r.to_string(),',IDT,'identity'),
 ("J2","ID-JAG for any authorization server",ID,'                if !j.audiences.iter().any(|a| a == audience) {','                if false {',IDT,'identity'),
 ("J3","Biscuit not bound to the caller's key",ID,'holder: claims.cnf, exp: claims.exp,','holder: [7u8; 32], exp: claims.exp,',IDT,'identity'),
 ("J4","Biscuit minted without configured rights",ID,'                if rights.is_empty() {','                if false {',IDT,'identity'),
 ("J5","ID-JAG lifetime not capped",ID,'let exp = (now + j.ttl_secs).min(claims.exp + j.ttl_secs).min(human_exp);','let exp = now + 3600;',IDT,'identity'),
 # ---- scanner, host policy, post-quantum
 ("S1","unpinned package runners not detected",SC,"let pinned = if pkg.starts_with('@') { pkg[1..].contains('@') } else { pkg.contains('@') || pkg.contains(\"==\") };",'let pinned = true;',COMP,'scanner'),
 ("S2","docker images without digest not detected",SC,'            if !img.contains("@sha256:") {','            if false {',COMP,'scanner'),
 ("S3","plain-text secrets in MCP configs not detected",SC,'if !hits.is_empty() && !t.contains("${") {','if false {',COMP,'scanner'),
 ("S4","remote MCP over plain HTTP not detected",SC,'if !(h == "localhost" || h.starts_with("127.") || h == "[::1]") {','if false {',COMP,'scanner'),
 ("S5","tool shadowing across servers not detected",SC,'        if servers.len() > 1 {','        if false {',COMP,'scanner'),
 ("S6","in-memory MCP pins not reported",SC,'status: if pin_file { Status::Pass } else { Status::Fail },','status: Status::Pass,',COMP,'scanner'),
 ("H1","lint misses Sigkill without Override",HP,'if acts.iter().any(|a| a == "Sigkill") && !acts.iter().any(|a| a == "Override") {','if false {',COMP,'host_policy'),
 ("H2","relative paths accepted in host policy",HP,"        if !x.starts_with('/') {","        if false {",COMP,'host_policy'),
 ("Q1","ML-DSA verify ignores the domain",PQ,'vk.verify_with_context(msg, domain.as_bytes(), &s)','vk.verify_with_context(msg, domain.as_bytes(), &s) || vk.verify_with_context(msg, b"", &s) || !domain.is_empty()',COMP,'post_quantum'),
]

# Phase 13 mutants whose code moved in phase 14: same defense broken, at its new place
LEGACY_PATCH = {
 'T6': ('Ok(x) => rids.push(x),', 'Ok(x) => { r.unregister_conn(x); rids.push(x) }'),
 'S5': ('Ok(x) => rids.push(x),', 'Ok(x) => { r.unregister_conn(x); rids.push(x) }'),
 'W11': ('audit("waf", format!("block:{rule}"));', 'let _ = rule;'),
 'M10': ('if c.aud != self.aud && !self.alt_aud.contains(&c.aud) {', 'if false && c.aud != self.aud && !self.alt_aud.contains(&c.aud) {'),
 'S2': ('if b.agent != id.agent || b.human != id.human {', 'if false && (b.agent != id.agent || b.human != id.human) {'),
 'S3': ('let mut fwd: Vec<&str> = vec!["content-type", "accept"];', 'let mut fwd: Vec<&str> = vec!["content-type", "accept", "x-agent-token", "x-aineb-pop"];'),
 'S9': ('if !self.rate_ok(&id.agent, now) {', 'if false && !self.rate_ok(&id.agent, now) {'),
 'S15': ('audit("upstream", format!("error:{why}"));', 'let _ = why;'),
 'S16': ('if !safe_hdr(&id.agent) || !safe_hdr(&id.human) {', 'if false {'),
 'RN7': ('self.audit_unauth(peer, req.target.as_bytes(), "deny:StoreUnavailable");\n                return Err(jr(503, json!({"error":"temporarily_unavailable"})));', 'self.audit_unauth(peer, req.target.as_bytes(), "deny:StoreUnavailable");\n                return Err(jr(401, json!({"error":"unauthorized"})));'),
}
move_n6 = None
if a.legacy:
    L = open(a.legacy).read()
    ns = {}
    exec(L[L.index("S = 'server.rs'"):L.index("\n]\n") + 3], ns)
    exec(L[L.index('def move_record_before_pop'):L.index('ids = set(')], ns)
    move_n6 = ns['move_record_before_pop']
    keep = set(a.legacy_files.split(','))
    M = []
    for m in ns['M']:
        if 'all' not in keep and m[2] not in keep:
            continue
        m = list(m)
        if m[0] in LEGACY_PATCH:
            m[3], m[4] = LEGACY_PATCH[m[0]]
        m[6] = 'p13:' + m[6]
        M.append(tuple(m))
ids = set(a.only.split(',')) if a.only else {m[0] for m in M}
work = a.work or tempfile.mkdtemp(prefix='aineb-mut14-')
os.makedirs(work, exist_ok=True)
env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(work, 'target'), RUST_BACKTRACE='0', SPIRE_BIN=os.path.join(SRC, 'tools', 'spire', 'bin'), ENVOY_BIN=os.path.join(SRC, 'tools', 'envoy', 'envoy'), AINEB_WAF_BIN=os.path.join(SRC, 'waf', 'aineb-waf'))
d = os.path.join(work, 'pkg')


def sync():
    """Fresh copy of the sources (same path every time, so cargo rebuilds incrementally)."""
    os.makedirs(d, exist_ok=True)
    for x in ('Cargo.toml', 'Cargo.lock', 'gateway.example.json', 'demo'):
        if os.path.isdir(os.path.join(SRC, x)):
            shutil.rmtree(os.path.join(d, x), ignore_errors=True); shutil.copytree(os.path.join(SRC, x), os.path.join(d, x)); continue
        shutil.copy(os.path.join(SRC, x), d)
    for x in ('src', 'tests', 'attack'):
        shutil.rmtree(os.path.join(d, x), ignore_errors=True)
        # copy WITHOUT the original mtimes: a restored file that looks older than the last (mutated) build would
        # let cargo reuse the mutated binary for the next baseline
        shutil.copytree(os.path.join(SRC, x), os.path.join(d, x), copy_function=shutil.copy)


def run(suite, timeout):
    return subprocess.run(['cargo', 'test', '--test', suite, '--', '--nocapture', '--test-threads=1'], cwd=d, env=env, capture_output=True, text=True, timeout=timeout)


baseline = {}
for suite in sorted({m[5] for m in M if m[0] in ids}):
    sync()
    r = run(suite, 1800)
    baseline[suite] = r.returncode == 0
    print(f'baseline {suite}: {"passes" if baseline[suite] else "FAILS - its mutants are not judged"}', flush=True)
    if not baseline[suite]:
        print('  failing:', re.findall(r'\[FAIL\]\s+(\S+)', r.stdout + r.stderr)[:10], flush=True)
res = {}
for mid, name, f, before, after, test, group, *rest in M:
    if mid not in ids:
        continue
    count = rest[0] if rest else 1
    if not baseline.get(test):
        res[mid] = {'id': mid, 'mutation': name, 'group': group, 'suite': test, 'result': 'BASELINE-FAILS', 'failed_checks': []}
        print(f'BASELINE-FAILS {mid}', flush=True); continue
    sync()
    p = os.path.join(d, 'src', f); s = open(p).read()
    if before == '__MOVE_N6__':
        s = move_n6(s); before = after = ''
        open(p, 'w').write(s)
    elif before not in s:
        res[mid] = {'id': mid, 'mutation': name, 'group': group, 'suite': test, 'result': 'PATTERN-NOT-FOUND', 'failed_checks': []}
        print(f'PATTERN-NOT-FOUND {mid}', flush=True); continue
    if before:
        open(p, 'w').write(s.replace(before, after, count))
    try:
        r = run(test, 900)
        t = r.stdout + r.stderr
        status = 'BUILD-ERROR' if 'could not compile' in t else ('KILLED' if r.returncode != 0 else 'SURVIVED')
        fails = re.findall(r'\[FAIL\]\s+(\S+)', t) or re.findall(r'^test (\w+) \.\.\. FAILED', t, re.M)
        if status == 'BUILD-ERROR':
            fails = [l for l in t.splitlines() if l.startswith('error')][:3]
    except subprocess.TimeoutExpired:
        status, fails = 'KILLED', ['(hang: suite did not finish in 900 s)']
    res[mid] = {'id': mid, 'mutation': name, 'group': group, 'suite': test, 'result': status, 'failed_checks': fails}
    print(f'{status:12} {mid:4} {name} {fails[:4]}', flush=True)
n = len(res); k = sum(v['result'] == 'KILLED' for v in res.values())
json.dump({'total': n, 'killed': k, 'mutants': list(res.values())}, open(a.out, 'w'), indent=1)
print(f'\n{k} of {n} mutants killed')
sys.exit(0 if k == n else 1)
