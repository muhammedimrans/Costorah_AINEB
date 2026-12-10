#!/usr/bin/env python3
"""Phases 15-17 mutation sweep: break one new defense at a time in a COPY of the package, re-run the suite that should
notice, record KILLED or SURVIVED. A mutant only counts if its suite passes on the unmutated copy in the same run.

Usage: run_mutants_p17.py --src <aineb-token dir> [--out results.json] [--only E1,A3,...]
p15_discovery needs root (live network namespaces); the others run anywhere.
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile

ap = argparse.ArgumentParser()
ap.add_argument('--src', required=True)
ap.add_argument('--out', default='mutation_p17.json')
ap.add_argument('--only', default='')
ap.add_argument('--work', default='')
a = ap.parse_args()
SRC = os.path.abspath(a.src)

JO='jose.rs'; SS='ssf.rs'; ID='idsvc.rs'; DI='discover.rs'; PL='platform.rs'; S='server.rs'; CL='clf.rs'; HX='httpx.rs'
LC='p15_lifecycle'; DS='p15_discovery'; PF='p16_platform'; IN='p16_inspection'; FZ='p17_fuzz'
M = [
 # ---- phase 15: identity lifecycle (Shared Signals)
 ("E1","SET typ not checked (an ID token passes as an event)",JO,'if !matches!(typ.as_deref(), Some("secevent+jwt") | Some("application/secevent+jwt")) {','if false {',LC,'lifecycle'),
 ("E2","SET issuer not checked",JO,'if jwk_str(&claims, "iss") != Some(issuer) {','if false {',LC,'lifecycle'),
 ("E3","SET audience not checked",JO,'if !aud_ok {\n        return Err(JwtErr::Audience);\n    }\n    let iat = num(&claims, "iat")?.ok_or(JwtErr::Claim("iat"))?;','if false {\n        return Err(JwtErr::Audience);\n    }\n    let iat = num(&claims, "iat")?.ok_or(JwtErr::Claim("iat"))?;',LC,'lifecycle'),
 ("E4","SET maximum age not enforced",JO,'if now.saturating_sub(iat) > max_age_secs {','if false {',LC,'lifecycle'),
 ("E5","SET events shape not checked",JO,'Some(Value::Object(e)) if !e.is_empty() && e.values().all(|v| v.is_object()) => {}','Some(Value::Object(_)) => {}',LC,'lifecycle'),
 ("E6","duplicate SET applied again",SS,'if b.seen.contains_key(&jti) {','if false {',LC,'lifecycle'),
 ("E7","an older state change undoes a newer one",SS,'if when < last {','if false {',LC,'lifecycle'),
 ("E8","suspension does not revoke live credentials",SS,'b.suspended.insert(human.clone());\n                        revoke_live(&mut b, &mut work);','b.suspended.insert(human.clone());',LC,'lifecycle'),
 ("E9","account purge does not revoke the human",SS,'if act == Act::Purge {','if false {',LC,'lifecycle'),
 ("E10","credential handed out although the human was suspended meanwhile",SS,'if b.suspended.contains(&r.human) {\n            self.stats.refused_suspended','if false {\n            self.stats.refused_suspended',LC,'lifecycle'),
 ("E11","issued credentials not recorded",ID,'if !s.record(rec) {','if { let _ = rec; false } {',LC,'lifecycle'),
 ("E12","push bearer not checked",SS,'        if !ok {\n            return (401, json!({"err": "authentication_failed"','        if false {\n            return (401, json!({"err": "authentication_failed"',LC,'lifecycle'),
 ("E13","push content type not checked",SS,'if ct.as_deref() != Some(SET_CONTENT_TYPE) {','if false {',LC,'lifecycle'),
 ("E14","revocation queue not persisted",SS,'            self.save_queue(&q);\n            self.cv.notify_all();','            self.cv.notify_all();',LC,'lifecycle'),
 ("E15","CAEP session-revoked ignored",SS,'"session-revoked" => Act::RevokeLive,','"session-revoked" => Act::Ignore,',LC,'lifecycle'),
 ("E16","device not compliant ignored",SS,'Some("not-compliant") => Act::RevokeLive,','Some("not-compliant") => Act::Ignore,',LC,'lifecycle'),
 ("E17","poll: refused SETs acknowledged instead of reported",SS,'                                Some(Err(e)) => {\n                                    errs.insert(jti.clone(), json!({"err": e.code, "description": e.desc}));','                                Some(Err(e)) => {\n                                    let _ = e; acks.push(jti.clone());',LC,'lifecycle'),
 # ---- phase 15: discovery
 ("V1","wildcard matches look-alike domains",DI,'return h.len() > suf.len() + 1 && h.ends_with(&format!(".{suf}"));','return h.ends_with(suf);',DS,'discovery'),
 ("V2","regional endpoint pattern matched outside amazonaws.com",DI,'return h.starts_with(&format!("{pre}.")) && h.ends_with(".amazonaws.com");','return h.starts_with(&format!("{pre}."));',DS,'discovery'),
 ("V3","refused connections counted as bypass",DI,'Some("REJ") | Some("S0") => FlowAction::Reject,','Some("S0") => FlowAction::Reject,',DS,'discovery'),
 ("V4","traffic to the gateway counted as bypass",DI,'        if cx.gateways.contains(&f.dst) {\n            *rep.routed_sources','        if false {\n            *rep.routed_sources',DS,'discovery'),
 ("V5","TLS SNI ignored",DI,'if let Some(s) = f.uid.as_ref().and_then(|u| cx.sni.get(u)) {','if let Some(s) = None::<&String> {',DS,'discovery'),
 ("V6","half-open (SYN sent) connections dropped by the host sensor",DI,'                "02" => "syn_sent",\n','',DS,'discovery'),
 ("V7","plaintext http to remote MCP servers not flagged",DI,'if !tls && !local {','if false {',DS,'discovery'),
 ("V8","remote MCP servers outside the gateway not flagged",DI,'if !gw && !local {','if false {',DS,'discovery'),
 ("V9","environment references reported as credentials",DI,'if v.starts_with("${") || v.starts_with("$env:") || v.is_empty() {','if v.is_empty() {',DS,'discovery'),
 ("V10","agents seen at the gateway but not registered not listed",DI,'filter(|(a, _)| !mapped.contains(a))','filter(|(a, _)| false && !mapped.contains(a))',DS,'discovery'),
 ("V11","gateway does not record the agents it sees",S,'e.requests += 1;','e.requests += 0;',DS,'discovery'),
 # ---- phase 16: SaaS platform agents
 ("A1","DPoP method not checked",PL,'if c.get("htm").and_then(Value::as_str) != Some(method) {','if false {',PF,'platform'),
 ("A2","DPoP URL not checked",PL,'if c.get("htu").and_then(Value::as_str).map(|u| u.split([\'?\', \'#\']).next().unwrap_or("")) != Some(want) {','if false {',PF,'platform'),
 ("A3","DPoP proof not bound to the access token",PL,'if c.get("ath").and_then(Value::as_str) != Some(ath.as_str()) {','if false {',PF,'platform'),
 ("A4","stale DPoP proofs accepted",PL,'if iat > now + 5 || now.saturating_sub(iat) > 60 {','if iat > now + 5 {',PF,'platform'),
 ("A5","DPoP key not matched to the token's cnf.jkt",PL,'if jkt_bound.as_deref() != Some(jkt.as_str()) {','if false {',PF,'platform'),
 ("A6","DPoP-bound token accepted as a bearer token",PL,'if jkt_bound.is_some() {','if false {',PF,'platform'),
 ("A7","DPoP required not enforced",PL,'if i.cfg.dpop == "required" {','if false {',PF,'platform'),
 ("A8","bearer tokens from outside the platform egress accepted",PL,'if !i.cidrs.is_empty() && !i.cidrs.iter().any(|c| in_cidr(peer, *c)) {','if false {',PF,'platform'),
 ("A9","app-only token without an accountable human accepted",PL,'(None, None) => return Err("NoAccountableHuman".into()),','(None, None) => "nobody".to_string(),',PF,'platform'),
 ("A10","DPoP proofs replayable",S,'Ok(false) => return Err(self.auth_fail_p14(peer, req, "Platform:DpopReplay")),','Ok(false) => {}',PF,'platform'),
 ("A11","route tiers not enforced",S,'if !pol.allow_tiers.iter().any(|t| t == tier) {','if false {',PF,'platform'),
 ("A12","platform agent rate not applied",S,'if !self.tool_rate.allow(&id.agent, "#platform", per_min, now) {','if false {',PF,'platform'),
 ("A13","platform sessions do not start tainted",S,'if !self.engine.session_snapshot(&sess).untrusted_seen {','if false {',PF,'platform'),
 ("A14","per-agent tool allow-list not enforced",S,'if !list.iter().any(|x| x == t) {','if false {',PF,'platform'),
 ("A15","data-loss prevention not forced to block",S,'if id.kind.starts_with("platform-") && (dlp_mode == "off" || dlp_mode == "monitor") {','if false {',PF,'platform'),
 ("A16","platform agent tenant not checked",S,'if pi.tenant != self.cfg.tenant {','if false {',PF,'platform'),
 ("A17","platform agent revocation not checked",S,'if let Some(d) = revoked(&pi.agent, &pi.human, &pi.cred) {','if let Some(d) = revoked(&pi.agent, &pi.human, &pi.cred).filter(|_| false) {',PF,'platform'),
 # ---- phase 16: trained classifier
 ("A17b","BOTH revocation checks for platform agents removed: the early one (A17) and the re-check after the connection is registered",S,[('if let Some(d) = revoked(&pi.agent, &pi.human, &pi.cred) {','if let Some(d) = revoked(&pi.agent, &pi.human, &pi.cred).filter(|_| false) {'),('                    for (agent, jti) in &id.regs {\n                        if let Some(d) = r.check_identity(agent, &id.human, jti) {','                    for (agent, jti) in id.regs.iter().filter(|_| !id.kind.starts_with("platform-")) {\n                        if let Some(d) = r.check_identity(agent, &id.human, jti) {')],None,PF,'platform'),
 ("I1","model hash not checked",CL,'if !got.eq_ignore_ascii_case(sha256_hex.trim()) {','if false {',IN,'classifier'),
 ("I2","non-finite weights accepted",CL,'if !f(16).is_finite() || !f(20).is_finite() || w.iter().any(|x| !x.is_finite()) {','if false {',IN,'classifier'),
 ("I3","classifier unavailable treated as clean",S,'audit("inspect", format!("classifier_unavailable:{why}"));\n                        untrusted = true;','audit("inspect", format!("classifier_unavailable:{why}"));',IN,'classifier'),
 ("I4","classifier verdict does not taint the session",S,'audit("inspect", format!("classifier:{sc:.3}"));\n                        untrusted = true;','audit("inspect", format!("classifier:{sc:.3}"));',IN,'classifier'),
 ("I5","sidecar deadline applied per read, not to the whole answer (a trickling sidecar holds the request)",CL,'        s.set_read_timeout(Some(left()?)).map_err(|e| e.to_string())?;','        s.set_read_timeout(Some(dl)).map_err(|e| e.to_string())?;',IN,'classifier'),
 ("I6","out-of-range sidecar scores accepted",CL,'Some(s) if (0.0..=1.0).contains(&s) => {','Some(s) => {',IN,'classifier'),
 ("I7","features summed in hash-map order (non-deterministic model)",CL,'    v.sort_unstable_by_key(|(i, _)| *i);\n','',IN,'classifier'),
 ("I8","only the first window of a long text scored",CL,'windows(&normalize(text)).iter().map(','windows(&normalize(text)).iter().take(1).map(',IN,'classifier'),
 # ---- phase 17: fuzzing finds what the size guards protect
 ("Z1","model size not checked against its header",CL,'if !(10..=24).contains(&d) || b.len() != 24 + (4usize << d) {','if !(10..=24).contains(&d) {',FZ,'fuzz'),
 ("Z2","request body limit not enforced",HX,'if n > lim.max_body {','if false {',FZ,'fuzz'),
 ("Z3","audit export mixes in checkpoints of earlier gateway processes (the bug the soak found)",S,'let cps: Vec<Value> = self.out.lock().unwrap().own_cps.iter().map(|c| serde_json::to_value(c).unwrap()).collect();','let cps: Vec<Value> = std::fs::read_to_string(format!("{}/checkpoints.jsonl", self.cfg.audit_dir)).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect();','p17_audit_restart','audit'),
]
ids = set(a.only.split(',')) if a.only else {m[0] for m in M}
work = a.work or tempfile.mkdtemp(prefix='aineb-mut17-')
os.makedirs(work, exist_ok=True)
env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(work, 'target'), RUST_BACKTRACE='0', SPIRE_BIN=os.path.join(SRC, 'tools', 'spire', 'bin'), ENVOY_BIN=os.path.join(SRC, 'tools', 'envoy', 'envoy'), AINEB_WAF_BIN=os.path.join(SRC, 'waf', 'aineb-waf'))
d = os.path.join(work, 'pkg')


def sync():
    """Fresh copy of the sources (same path every time, so cargo rebuilds incrementally)."""
    os.makedirs(d, exist_ok=True)
    for x in ('Cargo.toml', 'Cargo.lock', 'gateway.example.json', 'demo', 'models'):  # models: the pinned classifier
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
    if isinstance(before, list):  # several edits in one mutant
        if any(b not in s for b, _ in before):
            res[mid] = {'id': mid, 'mutation': name, 'group': group, 'suite': test, 'result': 'PATTERN-NOT-FOUND', 'failed_checks': []}
            print(f'PATTERN-NOT-FOUND {mid}', flush=True); continue
        for b, a2 in before:
            s = s.replace(b, a2, 1)
        open(p, 'w').write(s)
        before = ''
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
