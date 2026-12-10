#!/usr/bin/env python3
"""HA smoke test with REAL processes: 3 x aineb-ra (cluster) + aineb-gateway + aineb-tool + a plain upstream.
The leader is killed with SIGKILL; two nodes are killed to prove fail-closed behaviour. Needs `cargo build --release`."""
import json, os, signal, socket, subprocess, sys, tempfile, threading, time, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
HERE = os.path.dirname(os.path.abspath(__file__)); BIN = os.path.join(HERE, '..', 'target', 'release')
T, RA, GW = (os.path.join(BIN, x) for x in ('aineb-tool', 'aineb-ra', 'aineb-gateway'))
tmp = tempfile.mkdtemp(prefix='aineb-ha-'); os.chdir(tmp)
def free():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p
def run(*a): return subprocess.run(a, capture_output=True, text=True, check=True).stdout.strip()
results = []
def check(label, ok, obs=''):
    results.append({'check': label, 'ok': bool(ok), 'observed': str(obs)[:200]}); print(('ok   ' if ok else 'FAIL ') + label + (f'   [{obs}]' if obs else ''), flush=True)

class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    def log_message(self, *a): pass
    def do_GET(self):
        b = b'{"ok":true}'; self.send_response(200); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
up_port = free(); srv = HTTPServer(('127.0.0.1', up_port), H); threading.Thread(target=srv.serve_forever, daemon=True).start()

run(T, 'init-secrets', 'secrets'); svc_pub = run(T, 'keygen', 'svc.sk'); agent_pub = run(T, 'keygen', 'agent.sk'); ra_pub = run(T, 'keygen', 'ra.sk'); run(T, 'keygen', 'cluster.key')
open('ra_admin.txt', 'w').write('ra-admin'); admin_tok = open('secrets/admin_token.txt').read().strip()
N = 3; rpc = [free() for _ in range(N)]; gwp = [free() for _ in range(N)]; adm = [free() for _ in range(N)]; procs = [None] * N
def start_node(i):
    peers = ','.join(f'{j+1}=127.0.0.1:{rpc[j]}' for j in range(N) if j != i)
    p = subprocess.Popen([RA, '--key', 'ra.sk', '--node-id', str(i + 1), '--peers', peers, '--rpc-listen', f'127.0.0.1:{rpc[i]}', '--listen', f'127.0.0.1:{gwp[i]}',
                          '--admin-listen', f'127.0.0.1:{adm[i]}', '--admin-token-file', 'ra_admin.txt', '--cluster-key-file', 'cluster.key', '--dir', f'n{i+1}'], stdout=subprocess.PIPE, text=True)
    p.stdout.readline(); procs[i] = p
def api(port, path, method='GET', body=None, tok='ra-admin'):
    r = urllib.request.Request(f'http://127.0.0.1:{port}{path}', method=method, data=body, headers={'Authorization': f'Bearer {tok}'})
    try:
        with urllib.request.urlopen(r, timeout=4) as x: return x.status, json.loads(x.read() or b'{}')
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b'{}')
    except Exception as e: return 0, {'err': str(e)}
def status(i):
    return api(adm[i], '/status')[1] if procs[i] and procs[i].poll() is None else {}
def ready_leader():
    l = [i for i in range(N) if status(i).get('role') == 'leader' and status(i).get('ready')]
    return l[0] if len(l) == 1 else None
def wait(pred, secs):
    t0 = time.time()
    while time.time() - t0 < secs:
        r = pred()
        if r: return r
        time.sleep(0.2)
    return None
def revoke_anywhere(kind, subject, secs=12):
    t0 = time.time()
    while time.time() - t0 < secs:
        for i in range(N):
            if procs[i] and procs[i].poll() is None:
                code, j = api(adm[i], '/revoke', 'POST', json.dumps({'kind': kind, 'subject': subject}).encode())
                if code == 200: return j.get('epoch')
        time.sleep(0.3)
    return None

for i in range(N): start_node(i)
check('3 authority processes elect a ready leader', wait(lambda: ready_leader() is not None, 20) is not None)
cfg = {'gw_id': 'gw-ha', 'iss': 'idp', 'aud': 'gw', 'tenant': 'acme', 'listen': f'127.0.0.1:{free()}', 'admin_listen': f'127.0.0.1:{free()}', 'upstream': f'127.0.0.1:{up_port}',
       'service_keys': [{'kid': 1, 'pubkey': svc_pub}], 'approvers': [], 'revocation': {'ra_addrs': [f'127.0.0.1:{p}' for p in gwp], 'ra_pubkey': ra_pub, 'stale_ms': 4000},
       'routes': [{'prefix': '/api', 'effect': 'read'}], 'audit_dir': 'audit', 'secrets_dir': 'secrets', 'checkpoint_every': 5}
json.dump(cfg, open('gateway.json', 'w')); gw_port = int(cfg['listen'].split(':')[1]); gw_admin = int(cfg['admin_listen'].split(':')[1])
gw = subprocess.Popen([GW, 'gateway.json'], stdout=subprocess.PIPE, text=True); gw.stdout.readline()
health = lambda: api(gw_admin, '/healthz', tok=admin_tok)[0]
check('gateway (pointed at all 3 nodes) becomes ready', wait(lambda: health() == 200, 15) is not None)
def token(agent): return run(T, 'mint', '--sk', 'svc.sk', '--kid', '1', '--iss', 'idp', '--aud', 'gw', '--tenant', 'acme', '--agent', agent, '--human', 'h@acme', '--cnf', agent_pub)
def call(tok, path='/api/x'):
    out = run(T, 'request', '--sk', 'agent.sk', '--token', tok, '--gw-id', 'gw-ha', '--url', f'http://127.0.0.1:{gw_port}{path}')
    return int(out.split()[1]) if out.startswith('HTTP') else 0
ta, tb, tc, td = token('agent-a'), token('agent-b'), token('agent-c'), token('agent-d')
check('agents are served before any revocation', call(ta) == 200 and call(tb) == 200)
e = revoke_anywhere('agent', 'agent-a'); time.sleep(0.5)
check('revoking agent-a through the leader is acknowledged and enforced (401)', e is not None and call(ta, '/api/y') == 401, f'epoch {e}')

# ---- SIGKILL the leader
leader = ready_leader(); t0 = time.time(); bad_health = []
procs[leader].send_signal(signal.SIGKILL); procs[leader].wait()
stop = threading.Event()
def watch():
    while not stop.is_set():
        c = health()
        if c != 200: bad_health.append(c)
        time.sleep(0.15)
th = threading.Thread(target=watch, daemon=True); th.start()
e2 = revoke_anywhere('agent', 'agent-b', 20); failover = time.time() - t0
stop.set(); th.join()
check('leader killed with SIGKILL: a new leader acknowledges a revocation', e2 is not None, f'{failover:.1f} s from kill to acknowledged revocation')
time.sleep(0.5)
check('the NEW revocation is enforced and earlier ones still are; bystanders unaffected', call(tb, '/api/z') == 401 and call(ta, '/api/z') == 401 and call(tc) == 200)
check('the gateway never became unhealthy during the failover', not bad_health, f'{len(bad_health)} unhealthy samples')
start_node(leader)
def caught_up():
    s = [status(i) for i in range(N)]
    return all(x for x in s) and len({x['commit'] for x in s}) == 1 and len({x['log_len'] for x in s}) == 1
check('the killed node restarts from its disk and catches up', wait(caught_up, 20) is not None, [status(i).get('commit') for i in range(N)])

# ---- no quorum -> fail closed
l = ready_leader() if ready_leader() is not None else 0
victims = [i for i in range(N) if i != l][:2]
for i in victims: procs[i].send_signal(signal.SIGKILL); procs[i].wait()
code, j = api(adm[l], '/revoke', 'POST', json.dumps({'kind': 'agent', 'subject': 'agent-z'}).encode())
check('with 1 of 3 nodes alive a revocation is NOT acknowledged', code != 200, (code, j))
check('without a quorum the gateway stops trusting its state (health 503) within seconds', wait(lambda: health() == 503, 15) is not None)
check('and refuses requests while fenced (503)', call(tc, '/api/f') == 503)
for i in victims: start_node(i)
check('quorum restored: the gateway reopens by itself', wait(lambda: health() == 200, 30) is not None)
check('all earlier revocations are still enforced, new agents are served', call(ta, '/api/r') == 401 and call(tb, '/api/r') == 401 and call(td, '/api/r') == 200)

for p in procs + [gw]:
    if p and p.poll() is None: p.kill()
bad = [r for r in results if not r['ok']]
print(f"\n{len(results)} checks, {len(bad)} failed")
json.dump({'suite': 'HA smoke test: real processes (3 x aineb-ra cluster + aineb-gateway), SIGKILL failover and no-quorum fail-closed', 'failover_seconds_kill_to_acknowledged_revocation': round(failover, 2), 'checks': results},
          open(os.path.join(HERE, '..', 'results', 'phase12_ha_binaries_smoke.json'), 'w'), indent=2)
sys.exit(1 if bad else 0)
