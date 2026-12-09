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

S = 'server.rs'; C = 'ra_cluster.rs'; R = 'revocation.rs'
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
]

ids = set(a.only.split(',')) if a.only else {m[0] for m in M}
work = tempfile.mkdtemp(prefix='aineb-mut-')
env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(work, 'target'), RUST_BACKTRACE='0')
res = {}
for mid, name, f, before, after, test, group in M:
    if mid not in ids:
        continue
    d = os.path.join(work, 'p'); shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
    for x in ('Cargo.toml', 'Cargo.lock'):
        shutil.copy(os.path.join(SRC, x), d)
    shutil.copytree(os.path.join(SRC, 'src'), os.path.join(d, 'src')); shutil.copytree(os.path.join(SRC, 'tests'), os.path.join(d, 'tests'))
    p = os.path.join(d, 'src', f); s = open(p).read()
    if before not in s:
        res[mid] = {'id': mid, 'mutation': name, 'group': group, 'result': 'PATTERN-NOT-FOUND', 'failed_checks': []}
        print(f'PATTERN-NOT-FOUND {mid}', flush=True); continue
    open(p, 'w').write(s.replace(before, after, 1))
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
