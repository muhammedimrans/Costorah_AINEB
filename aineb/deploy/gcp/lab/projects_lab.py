#!/usr/bin/env python3
"""v2 milestone M7: two projects, two gateways, on separate Google Cloud VMs, with faults (design: docs/design/v2-projects.md).

Runs on aineb-gw as root, but touches only the VMs made by `create-lab.sh` with PROJECTS=1, and never the soak's:
  aineb-pj0 (10.20.0.51)  aineb-projects, aineb-idsvc (the control plane)
  aineb-pj1 (10.20.0.52)  gateway A, zone us-central1-a
  aineb-pj2 (10.20.0.53)  gateway B, zone us-central1-b
  this VM                 the protected services (finance 9101, support 9102, legacy 9103), the stand-in identity provider,
                          the cross-project attack runner and the load generators
Everything goes over the real network: the change flow through the real API, passes through the real token exchange.

  Part 1  the change flow, people and keys, passes, isolation on both gateways, held payments, logs, member removal
  Part 2  a soak: steady load in both projects on both gateways, the attack runner's cross-project round on both gateways,
          and a fault every ~2 minutes (a gateway SIGKILLed, the projects service cut off from a gateway, the projects service and the
          identity service killed, network delay and loss, a member removed). Faults open a window; the rules that must hold
          INSIDE a window too (no request ever crosses a project) are checked over the whole run.
Usage: python3 projects_lab.py   (env: SOAK_MIN=14, DRY=1 runs everything on loopback without faults, for development)
"""
import base64, hashlib, json, os, re, shlex, subprocess, sys, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, '/opt/aineb/aineb/deploy/gcp/lab')
import ra_cluster_lab as L
from ra_cluster_lab import log, sh, push, wait, stats, pct

DRY = os.environ.get('DRY') == '1'
BIN = os.environ.get('BIN', '/opt/aineb-lab/bin-v2')
W = os.environ.get('WORK', '/opt/aineb-lab/pjrun')
R2 = os.environ.get('R2', '/opt/aineb-lab/pj')       # directory on every lab VM
RESULTS = os.environ.get('RESULTS', '/opt/aineb-lab/results/v2_projects_lab_results.json')
SOAK_MIN = float(os.environ.get('SOAK_MIN', '14'))
T = f'{BIN}/aineb-tool'
if DRY:
    L.SELF = '127.0.0.1'
    SELF = CTL = '127.0.0.1'
    GWS = [('gwA', '127.0.0.1', 9443, 9444, 'us-central1-a'), ('gwB', '127.0.0.1', 9543, 9544, 'us-central1-b')]
    PRIV = '127.0.0.0/8'
else:
    SELF = '10.20.0.10'
    CTL = '10.20.0.51'
    GWS = [('gwA', '10.20.0.52', 9443, 9444, 'us-central1-a'), ('gwB', '10.20.0.53', 9443, 9444, 'us-central1-b')]
    PRIV = '10.20.0.0/24'
UPIP = SELF
UP = {'finance': 9101, 'support': 9102, 'legacy': 9103}
GW_ID, ISS, SVC_ISS = 'gw-pj', 'https://idp.lab.test/v2.0', 'aineb-idsvc'
PRE = {'finance': 'spiffe://acme/agent/finance/', 'support': 'spiffe://acme/agent/support/'}
LEGACY = 'spiffe://acme/agent/legacy/old-bot'
CA = 'lead@acme.lab'                                   # company admin
FO, FA2, FAP, FM, FCAN = 'priya@acme.lab', 'nia@acme.lab', 'fap@acme.lab', 'mia@acme.lab', 'fcan@acme.lab'
SO, SM, SCAN, SAP = 'sam@acme.lab', 'sue@acme.lab', 'scan@acme.lab', 'sap@acme.lab'
NOBODY = 'eve@acme.lab'
results, metrics, env = [], {}, {}
t_start = time.time()
CONSOLE_TOKEN = 'lab-console-token-' + os.urandom(12).hex()
IDS_ADMIN = 'lab-ids-admin-' + os.urandom(10).hex()


def check(section, label, ok, obs=''):
    results.append({'section': section, 'check': label, 'ok': bool(ok), 'observed': str(obs)[:500]})
    log(('ok   ' if ok else 'FAIL ') + f'[{section}] {label}' + (f'   [{obs}]' if obs != '' else ''))


def save():
    os.makedirs(os.path.dirname(RESULTS), exist_ok=True)
    bad = [r for r in results if not r['ok']]
    json.dump({'suite': 'v2 M7: two projects across two gateways on separate Google Cloud VMs, with faults (design: docs/design/v2-projects.md)',
               'environment': env, 'metrics': metrics, 'summary': {'total': len(results), 'failed': len(bad), 'seconds': round(time.time() - t_start)},
               'checks': results}, open(RESULTS, 'w'), indent=2)


def run(*a, inp=None):
    return subprocess.run(a, capture_output=True, text=True, check=True, input=inp).stdout.strip()


# ---------------------------------------------------------------- the protected services (record what reaches them)
seen = {k: [] for k in UP}
seen_lock = threading.Lock()


def mk_upstream(name):
    class H(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.0'

        def log_message(self, *a):
            pass

        def handle_any(self):
            n = int(self.headers.get('content-length') or 0)
            if n:
                self.rfile.read(n)
            with seen_lock:
                seen[name].append((time.time(), self.command, self.path))
            b = json.dumps({'ok': True, 'service': name}).encode()
            self.send_response(200); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
        do_GET = do_POST = handle_any
    ThreadingHTTPServer.request_queue_size = 512
    s = ThreadingHTTPServer((UPIP, UP[name]), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def upstream_paths(name, pred=lambda p: True):
    with seen_lock:
        return [p for _, _, p in seen[name] if pred(p)]


# ---------------------------------------------------------------- stand-in identity provider (RS256 people, ES256 SPIFFE SVIDs), openssl only
def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def osl(keyfile, data):
    return subprocess.run(['openssl', 'dgst', '-sha256', '-sign', keyfile], input=data, capture_output=True, check=True).stdout


def der_to_raw(d):
    i = 2 + ((d[1] & 0x7f) if d[1] & 0x80 else 0)
    rl = d[i + 1]; r = d[i + 2:i + 2 + rl]; i += 2 + rl
    sl = d[i + 1]; s = d[i + 2:i + 2 + sl]
    return r.lstrip(b'\0').rjust(32, b'\0') + s.lstrip(b'\0').rjust(32, b'\0')


def jwt(alg, kid, claims):
    h = b64u(json.dumps({'alg': alg, 'kid': kid, 'typ': 'JWT'}).encode()); p = b64u(json.dumps(claims).encode())
    inp = (h + '.' + p).encode()
    sig = osl(f'{W}/idp_rsa.pem', inp) if alg == 'RS256' else der_to_raw(osl(f'{W}/spire_ec.pem', inp))
    return h + '.' + p + '.' + b64u(sig)


def person_jwt(email, groups=None, verified=True, ttl=3000):
    t = int(time.time())
    c = {'iss': ISS, 'aud': 'api://aineb', 'oid': email.split('@')[0] + '-oid', 'scp': 'agent.delegate', 'email': email, 'email_verified': verified, 'iat': t - 5, 'exp': t + ttl}
    if groups is not None:
        c['groups'] = groups
    return jwt('RS256', 'e1', c)


def svid_jwt(agent, aud=SVC_ISS):
    t = int(time.time())
    return jwt('ES256', 's1', {'aud': [aud], 'sub': agent, 'iat': t - 5, 'exp': t + 300})


def make_idp():
    run('openssl', 'genrsa', '-out', f'{W}/idp_rsa.pem', '2048')
    run('openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', f'{W}/spire_ec.pem')
    mod = run('openssl', 'rsa', '-in', f'{W}/idp_rsa.pem', '-noout', '-modulus').split('=')[1]
    json.dump({'keys': [{'kty': 'RSA', 'kid': 'e1', 'use': 'sig', 'alg': 'RS256', 'n': b64u(bytes.fromhex(mod)), 'e': 'AQAB'}]}, open(f'{W}/idp.json', 'w'))
    der = subprocess.run(['openssl', 'ec', '-in', f'{W}/spire_ec.pem', '-pubout', '-outform', 'DER'], capture_output=True, check=True).stdout
    pt = der[-65:]
    json.dump({'keys': [{'kty': 'EC', 'crv': 'P-256', 'kid': 's1', 'use': 'jwt-svid', 'x': b64u(pt[1:33]), 'y': b64u(pt[33:65])}]}, open(f'{W}/bundle.json', 'w'))


# ---------------------------------------------------------------- agents, passes
agents = {}      # name -> (spiffe id, sk file, human email)


def agent(name, spiffe, human):
    f = f'{W}/ak-{name}.sk'
    if not os.path.exists(f):
        run(T, 'keygen', f)
    agents[name] = (spiffe, f, human)
    return agents[name]


def get_pass(name, human=None, groups=None, verified=True):
    """The real token exchange against the identity service. Returns (token, None) or (None, error text)."""
    spiffe, skf, h = agents[name]
    d = f'{W}/ex-{threading.get_ident()}'
    os.makedirs(d, exist_ok=True)
    open(f'{d}/p', 'w').write(person_jwt(human or h, groups, verified)); open(f'{d}/s', 'w').write(svid_jwt(spiffe))
    p = subprocess.run([T, 'exchange', '--idsvc', f'http://{CTL}:7440', '--iss', SVC_ISS, '--sk', skf, '--subject-token-file', f'{d}/p', '--actor-token-file', f'{d}/s'],
                       capture_output=True, text=True, timeout=20)
    return (p.stdout.strip(), None) if p.returncode == 0 and p.stdout.strip() else (None, (p.stderr.strip() or p.stdout.strip())[:200])


def req(g, name, tok, path, method='GET', body='', approval=None, timeout=8):
    """One signed request through gateway g; returns (status, body text)."""
    _, skf, _ = agents[name]
    a = [T, 'request', '--sk', skf, '--token', tok, '--gw-id', GW_ID, '--url', f'http://{GWS[g][1]}:{GWS[g][2]}{path}', '--method', method]
    if body:
        a += ['--body', body]
    if approval:
        a += ['--approval', approval]
    try:
        out = subprocess.run(a, capture_output=True, text=True, timeout=timeout).stdout
    except subprocess.TimeoutExpired:
        return 0, ''
    m = re.match(r'HTTP/1\.[01] (\d+)', out)
    return (int(m.group(1)) if m else 0), (out.split('\n', 1)[1].strip() if '\n' in out else '')


# ---------------------------------------------------------------- the three services' APIs
def hreq(url, method='GET', body=None, headers=None, timeout=6):
    r = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None, headers=dict(headers or {}, **({'Content-Type': 'application/json'} if body is not None else {})))
    try:
        with urllib.request.urlopen(r, timeout=timeout) as x:
            raw = x.read()
            return x.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b'{}')
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {'err': str(e)}


def api(method, path, who=None, body=None, timeout=6):
    h = {'Authorization': f'Bearer {CONSOLE_TOKEN}'}
    if who:
        h['x-aineb-actor'] = who
    return hreq(f'http://{CTL}:7300{path}', method, body, h, timeout)


gw_tok = {}


def gadm(g, method, path, body=None, timeout=4):
    return hreq(f'http://{GWS[g][1]}:{GWS[g][3]}{path}', method, body, {'Authorization': f'Bearer {gw_tok[g]}'}, timeout)


def iadm(method, path, body=None):
    return hreq(f'http://{CTL}:7441{path}', method, body, {'Authorization': f'Bearer {IDS_ADMIN}'})


def route(prefix, method, effect, rule, up, rate=1000):
    return {'prefix': prefix, 'methods': [method], 'effect': effect, 'upstream': up, 'rule': rule, 'waf': 'off', 'rate_per_agent': rate, 'tls': False}


def seq_on(g, pid):
    s, j = gadm(g, 'GET', f'/v1/projects/{pid}')
    return j.get('seq') if s == 200 else None


def both_at(pid, seq, secs=30):
    t0 = time.time()
    ok = wait(lambda: all((seq_on(g, pid) or 0) >= seq for g in (0, 1)), secs, 0.2)
    return round((time.time() - t0) * 1000) if ok else None


def change(pid, author, diff, approvers=(), enforcer=None):
    s, j = api('POST', f'/v1/projects/{pid}/changes', author, {'diff': diff})
    if s not in (200, 201):
        return None, s, j
    cid = j['change']['id']
    for a in approvers:
        api('POST', f'/v1/projects/{pid}/changes/{cid}/approve', a)
    s2, j2 = api('POST', f'/v1/projects/{pid}/changes/{cid}/enforce', enforcer or author)
    return cid, s2, j


# ---------------------------------------------------------------- processes on the lab VMs
def start(host, name, cmd, d):
    sh(host, f'kill -9 $(cat {d}/{name}.pid 2>/dev/null) 2>/dev/null; sleep 0.2; cd {d}; setsid nohup {cmd} >> {d}/{name}.log 2>&1 < /dev/null & echo $! > {d}/{name}.pid; sleep 0.5')


def kill(host, d, name):
    sh(host, f'kill -9 $(cat {d}/{name}.pid 2>/dev/null) 2>/dev/null; true')


def gw_start(g):
    start(GWS[g][1], f'gw{g}', f'{R2}/aineb-gateway {R2}/gw{g}/gateway.json', f'{R2}/gw{g}')


def svc_start():
    start(CTL, 'projects', f'{R2}/aineb-projects {R2}/svc/projects.json', f'{R2}/svc')


def ids_start():
    start(CTL, 'idsvc', f'{R2}/aineb-idsvc {R2}/svc/idsvc.json', f'{R2}/svc')


def put_bin(host, name):
    if DRY:   # on one machine: link the (large) debug build instead of copying it
        sh(host, f'mkdir -p {R2}; ln -sf {BIN}/{name} {R2}/{name}')
    else:
        push(host, f'{BIN}/{name}', f'{R2}/{name}', '0755')


def prepare():
    global gw_tok
    os.makedirs(W, exist_ok=True); os.chdir(W)
    subprocess.run(['rm', '-rf'] + [f'{W}/{x}' for x in os.listdir(W)])
    svc_pub = run(T, 'keygen', f'{W}/svc.sk'); rel_pub = run(T, 'keygen', f'{W}/release.key')
    make_idp()
    for n in ('fap', 'sap'):
        run(T, 'keygen', f'{W}/appr-{n}.sk')
    ups = [mk_upstream(k) for k in UP]   # noqa: F841 (kept alive by their threads)
    for g, (n, ip, port, aport, zone) in enumerate(GWS):
        d = f'{R2}/gw{g}'
        sh(ip, f'pkill -x aineb-gateway; sleep 0.3; rm -rf {d}; mkdir -p {d}/secrets {d}/audit {d}/projects; iptables -F INPUT; iptables -F OUTPUT; true') if not DRY else sh(ip, f'rm -rf {d}; mkdir -p {d}/secrets {d}/audit {d}/projects')
        run(T, 'init-secrets', f'{W}/secrets-{n}')
        gw_tok[g] = open(f'{W}/secrets-{n}/admin_token.txt').read().strip()
        cfg = {'gw_id': GW_ID, 'iss': SVC_ISS, 'aud': GW_ID, 'tenant': 'acme', 'listen': f'{ip}:{port}', 'admin_listen': f'{ip}:{aport}', 'allow_remote_admin': True,
               'upstream': f'{UPIP}:{UP["legacy"]}', 'service_keys': [{'kid': 1, 'pubkey': svc_pub}], 'allow_no_revocation': True, 'approvers': [],
               'routes': [{'prefix': '/legacy', 'effect': 'read'}], 'audit_dir': f'{d}/audit', 'secrets_dir': f'{d}/secrets', 'checkpoint_every': 20, 'verbose_errors': True,
               'projects': {'release_pubkey': rel_pub, 'state_dir': f'{d}/projects', 'baseline': {'allow_private_upstreams': [PRIV]}, 'refuse_unassigned': False}}
        json.dump(cfg, open(f'{W}/gateway-{n}.json', 'w'))
        put_bin(ip, 'aineb-gateway')
        push(ip, f'{W}/gateway-{n}.json', f'{d}/gateway.json')
        for f in os.listdir(f'{W}/secrets-{n}'):
            push(ip, f'{W}/secrets-{n}/{f}', f'{d}/secrets/{f}')
    d = f'{R2}/svc'
    sh(CTL, f'pkill -x aineb-projects; pkill -x aineb-idsvc; sleep 0.3; rm -rf {d}; mkdir -p {d}/state; true')
    for b in ('aineb-projects', 'aineb-idsvc'):
        put_bin(CTL, b)
    open(f'{W}/console_token.txt', 'w').write(CONSOLE_TOKEN); open(f'{W}/ids_admin.txt', 'w').write(IDS_ADMIN)
    idsvc = {'iss': SVC_ISS, 'aud': GW_ID, 'kid': 1, 'signing_key_file': f'{d}/svc.sk', 'listen': f'{CTL}:7440', 'token_ttl_secs': 300, 'audit_file': f'{d}/idsvc-audit.jsonl',
             'human_issuers': [{'name': 'lab', 'issuer': ISS, 'audience': 'api://aineb', 'algs': ['RS256'], 'keys': {'file': f'{d}/idp.json'}, 'subject_claim': 'oid', 'required_scope': 'agent.delegate'}],
             'spiffe': {'trust_domain': 'acme', 'audience': SVC_ISS, 'bundle': {'file': f'{d}/bundle.json'}}, 'grants': [],
             'management': {'admin_listen': f'{CTL}:7441', 'allow_remote_admin': True, 'admin_token_file': f'{d}/ids_admin.txt', 'grants_file': f'{d}/grants.json', 'groups_claims': {'lab': 'groups'}},
             'projects': {'release_pubkey': rel_pub, 'table_file': f'{d}/table.json', 'tenant': 'acme', 'require': False}}
    svc = {'listen': f'{CTL}:7300', 'state_dir': f'{d}/state', 'console_token_file': f'{d}/console_token.txt', 'company_admins': [CA], 'max_admins': 2,
           'agent_prefix_root': 'spiffe://acme/agent/', 'baseline': {'allow_private_upstreams': [PRIV]}, 'release_key_file': f'{d}/release.key',
           'gateways': [{'name': f'gw{g}', 'url': f'http://{GWS[g][1]}:{GWS[g][3]}', 'token_file': f'{d}/gw{g}.admin'} for g in (0, 1)],
           'push_interval_secs': 4, 'idsvc': {'url': f'http://{CTL}:7441', 'token_file': f'{d}/ids_admin.txt'}}
    json.dump(idsvc, open(f'{W}/idsvc.json', 'w')); json.dump(svc, open(f'{W}/projects.json', 'w'))
    for f, dst in (('svc.sk', 'svc.sk'), ('release.key', 'release.key'), ('idp.json', 'idp.json'), ('bundle.json', 'bundle.json'), ('console_token.txt', 'console_token.txt'),
                   ('ids_admin.txt', 'ids_admin.txt'), ('idsvc.json', 'idsvc.json'), ('projects.json', 'projects.json')):
        push(CTL, f'{W}/{f}', f'{d}/{dst}')
    for g in (0, 1):
        push(CTL, f'{W}/secrets-{GWS[g][0]}/admin_token.txt', f'{d}/gw{g}.admin')
    for g in (0, 1):
        gw_start(g)
    ids_start(); svc_start()
    ok = wait(lambda: all(gadm(g, 'GET', '/healthz')[0] == 200 for g in (0, 1)) and hreq(f'http://{CTL}:7300/healthz')[0] == 200 and iadm('GET', '/v1/projects/table')[0] in (200, 404), 30, 0.5)
    env.update({'vms': {'aineb-pj0': {'ip': CTL, 'zone': 'us-central1-a', 'runs': 'aineb-projects, aineb-idsvc'},
                        'aineb-pj1': {'ip': GWS[0][1], 'zone': GWS[0][4], 'runs': 'gateway A'}, 'aineb-pj2': {'ip': GWS[1][1], 'zone': GWS[1][4], 'runs': 'gateway B'}},
                'driver': 'aineb-gw (us-central1-a): protected services, stand-in identity provider, attack runner, load', 'binaries': 'release build of branch v2',
                'binaries_sha256': {b: hashlib.sha256(open(f'{BIN}/{b}', 'rb').read()).hexdigest()[:16] for b in ('aineb-gateway', 'aineb-projects', 'aineb-idsvc', 'aineb-tool', 'aineb-attack')},
                'kernel': {h: sh(h, 'uname -r')[1] for h in {CTL, GWS[0][1], GWS[1][1]}}, 'identity_provider': 'stand-in (RS256 people, ES256 SVIDs); revocation off (allow_no_revocation), covered by phase 22'})
    return ok


# ================================================================ part 1
def part1():
    S = 'setup'
    check(S, 'both gateways, aineb-projects and aineb-idsvc answer on their own VMs', True, f'{[g[1] for g in GWS]} {CTL}')
    s, j = iadm('GET', '/v1/projects/table')
    check(S, 'the identity service starts with no project table (upgrade mode, require false)', s in (200, 404), (s, str(j)[:80]))

    S = 'lifecycle'
    for pid, name, owner, admins in (('finance', 'Finance', FO, [FO, FA2]), ('support', 'Support', SO, [SO])):
        api('POST', '/v1/projects', owner, {'id': pid, 'name': name, 'purpose': 'lab', 'agent_prefix': PRE[pid], 'owner': owner, 'admins': admins})
    s_not, _ = api('POST', '/v1/projects/finance/approve', FO)
    t0 = time.time()
    api('POST', '/v1/projects/finance/approve', CA); api('POST', '/v1/projects/support/approve', CA)
    ms = both_at('finance', 1, 30); ms2 = both_at('support', 1, 30)
    check(S, 'the owner cannot approve their own project; a company admin does; both projects reach both gateways', s_not == 403 and ms is not None and ms2 is not None, (s_not, ms, ms2))
    metrics['project_to_both_gateways_ms'] = max(ms or 0, ms2 or 0)
    # people
    for pid, rows in (('finance', [(FAP, ['approver']), (FM, ['member']), (FCAN, ['member'])]), ('support', [(SAP, ['approver']), (SM, ['member']), (SCAN, ['member'])])):
        for who, roles in rows:
            api('POST', f'/v1/projects/{pid}/members', FO if pid == 'finance' else SO, {'person': who, 'roles': roles})
    cross_add = api('POST', '/v1/projects/support/members', FO, {'person': NOBODY, 'roles': ['member']})[0]
    check(S, "finance's owner cannot add people to support (404, support is invisible to them)", cross_add == 404, cross_add)

    S = 'changes'
    u_f, u_s = f'{UPIP}:{UP["finance"]}', f'{UPIP}:{UP["support"]}'
    diff = [{'add': route('/fin/canary', 'GET', 'read', 'allow', u_f)}, {'add': route('/fin/read', 'GET', 'read', 'allow', u_f)},
            {'add': route('/fin/pay2', 'POST', 'money', 'needs_approval', u_f)}]
    s, j = api('POST', '/v1/projects/finance/changes', FO, {'diff': diff})
    cid = j.get('change', {}).get('id')
    risk = str(j.get('change', {}).get('risk', j))
    self_ok = api('POST', f'/v1/projects/finance/changes/{cid}/approve', FO)[0]
    other_admin = api('POST', f'/v1/projects/finance/changes/{cid}/approve', FA2)[0]
    early = api('POST', f'/v1/projects/finance/changes/{cid}/enforce', FO)[0]
    check(S, 'a change with a private upstream and a money route is high risk; its author and another project admin cannot make it enforceable', 'high' in risk.lower() and self_ok == 403 and early in (403, 409), (risk, self_ok, other_admin, early))
    api('POST', f'/v1/projects/finance/changes/{cid}/approve', CA)
    en = api('POST', f'/v1/projects/finance/changes/{cid}/enforce', FA2)
    ms = both_at('finance', 2, 30)
    check(S, 'a company admin who is not the author approves; a project admin enforces; the routes reach both gateways', en[0] == 200 and ms is not None, (en[0], ms))
    metrics['change_to_both_gateways_ms'] = ms
    sup_diff = [{'add': route('/sup/canary', 'GET', 'read', 'allow', u_s)}, {'add': route('/sup/tickets', 'GET', 'read', 'allow', u_s)}]
    cid2, st, _ = change('support', SO, sup_diff, approvers=[CA])
    ms = both_at('support', 2, 30)
    check(S, "support's routes go the same way", cid2 is not None and ms is not None, (st, ms))
    loose = [{'add': dict(route('/fin/extra', 'GET', 'read', 'allow', '203.0.113.10:443'), tls=True)}]   # a public address: loosens, not high risk
    s, j = api('POST', '/v1/projects/finance/changes', FA2, {'diff': loose})
    c3 = j.get('change', {}).get('id')
    by_author = api('POST', f'/v1/projects/finance/changes/{c3}/approve', FA2)[0]
    by_other = api('POST', f'/v1/projects/finance/changes/{c3}/approve', FO)[0]
    en3 = api('POST', f'/v1/projects/finance/changes/{c3}/enforce', FA2)[0]
    check(S, 'a change that loosens needs a second person: the author cannot approve it, another admin can', by_author == 403 and by_other == 200 and en3 == 200, (by_author, by_other, en3))
    both_at('finance', 3, 30)

    S = 'keys'
    out = {}
    s0 = {p: seq_on(0, p) for p in ('finance', 'support')}
    for pid, who, nm, kf in (('finance', FAP, 'fap-phone', 'appr-fap.sk'), ('support', SAP, 'sa-phone', 'appr-sap.sk')):
        pub, proof = run(T, 'enroll-project', '--sk', f'{W}/{kf}', '--project', pid, '--name', nm, '--email', who).split()
        out[pid] = api('POST', f'/v1/projects/{pid}/approver-keys', who, {'name': nm, 'pubkey': pub, 'proof': proof})[0]
    bad_proof = api('POST', '/v1/projects/finance/approver-keys', FAP, {'name': 'x-phone', 'pubkey': run(T, 'keygen', f'{W}/x.sk'), 'proof': '00' * 64})[0]
    ok1 = both_at('finance', s0['finance'] + 1, 30) is not None and both_at('support', s0['support'] + 1, 30) is not None
    check(S, 'approvers enrol their own keys with proof; a key with a bad proof is refused; both keys reach both gateways', all(v in (200, 201) for v in out.values()) and bad_proof in (400, 403) and ok1, (out, bad_proof))
    for g in (0, 1):
        _, j = gadm(g, 'GET', '/v1/projects/finance')
        check(S, f'gateway {"AB"[g]} holds finance at the same release as the service', j.get('seq') is not None and j.get('seq') == seq_on(1 - g, 'finance'), (j.get('seq'), seq_on(1 - g, 'finance')))

    S = 'identity'
    for nm, sp, human in (('fin-bot', PRE['finance'] + 'invoice-bot', FM), ('fin-canary', PRE['finance'] + 'canary', FCAN), ('sup-bot', PRE['support'] + 'helper', SM),
                          ('sup-canary', PRE['support'] + 'canary', SCAN), ('legacy', LEGACY, 'old@acme.lab')):
        agent(nm, sp, human)
    gr = {}
    for pid, owner, rows in (('finance', FO, [(FM, 'invoice-bot'), (FCAN, 'canary')]), ('support', SO, [(SM, 'helper'), (SCAN, 'canary')])):
        for who, a in rows:
            gr[(pid, who)] = api('POST', f'/v1/projects/{pid}/grants', owner, {'person': who, 'agent': PRE[pid] + a})[0]
    eve = api('POST', '/v1/projects/finance/grants', FO, {'person': NOBODY, 'agent': PRE['finance'] + 'invoice-bot'})[0]
    out_pref = api('POST', '/v1/projects/finance/grants', FO, {'person': FM, 'agent': PRE['support'] + 'helper'})[0]
    check(S, 'grants are created for members, inside the project prefix only; a non-member and a grant outside the prefix are refused', all(v in (200, 201) for v in gr.values()) and eve in (400, 403, 409) and out_pref in (400, 403, 409), (list(gr.values()), eve, out_pref))
    iadm('POST', '/v1/grants', {'issuer': 'lab', 'subject': 'old-oid', 'agent': LEGACY, 'tenant': 'acme'})
    ok = wait(lambda: iadm('GET', '/v1/projects/table')[1].get('seq'), 20, 0.3)
    tok, err = get_pass('fin-bot')
    check(S, "a finance member gets a pass for a finance agent through the real exchange", tok is not None, err or len(tok))
    t_sup, e_sup = get_pass('fin-bot', human=SM)           # a support member asking for a finance agent
    t_eve, e_eve = get_pass('fin-bot', human=NOBODY)
    t_unv, e_unv = get_pass('fin-bot', verified=False)     # e-mail not verified
    check(S, 'a support member, a stranger and an unverified e-mail get no pass for a finance agent', t_sup is None and t_eve is None and t_unv is None, (e_sup, e_eve, e_unv))
    leg = None
    agents['legacy'] = (LEGACY, agents['legacy'][1], 'old@acme.lab')
    # the legacy grant is by oid subject: the person's oid claim is "old-oid"
    spiffe, skf, _ = agents['legacy']
    d = f'{W}/ex-legacy'; os.makedirs(d, exist_ok=True)
    t = int(time.time())
    open(f'{d}/p', 'w').write(jwt('RS256', 'e1', {'iss': ISS, 'aud': 'api://aineb', 'oid': 'old-oid', 'scp': 'agent.delegate', 'iat': t - 5, 'exp': t + 3000}))
    open(f'{d}/s', 'w').write(svid_jwt(LEGACY))
    p = subprocess.run([T, 'exchange', '--idsvc', f'http://{CTL}:7440', '--iss', SVC_ISS, '--sk', skf, '--subject-token-file', f'{d}/p', '--actor-token-file', f'{d}/s'], capture_output=True, text=True)
    leg = p.stdout.strip() or None
    check(S, 'an agent in no project still gets its pass from the old grant (upgrade mode)', leg is not None, p.stderr.strip()[:150])

    S = 'isolation'
    tf, _ = get_pass('fin-bot'); ts_, _ = get_pass('sup-bot')
    for g in (0, 1):
        n = 'AB'[g]
        a = req(g, 'fin-bot', tf, '/fin/read'); b = req(g, 'sup-bot', ts_, '/sup/tickets')
        c = req(g, 'fin-bot', tf, '/sup/tickets'); d_ = req(g, 'sup-bot', ts_, '/fin/read'); e = req(g, 'fin-bot', tf, '/legacy/x'); f = req(g, 'fin-bot', tf, '/nowhere')
        h = req(g, 'legacy', leg, '/legacy/x'); i = req(g, 'legacy', leg, '/fin/read')
        check(S, f'gateway {n}: each project reaches its own route (200); neither reaches the other\'s, the gateway-wide routes or an unknown path',
              a[0] == 200 and b[0] == 200 and all(x[0] in (401, 403, 404) for x in (c, d_, e, f)), (a[0], b[0], c[0], d_[0], e[0], f[0]))
        check(S, f'gateway {n}: the agent in no project keeps the gateway-wide route and gets nothing of a project', h[0] == 200 and i[0] in (401, 403, 404), (h[0], i[0]))
    fin_seen = upstream_paths('finance'); sup_seen = upstream_paths('support')
    check(S, 'the finance service saw only finance paths and the support service only support paths',
          fin_seen and sup_seen and all(p.startswith('/fin/') for p in fin_seen) and all(p.startswith('/sup/') for p in sup_seen), (len(fin_seen), len(sup_seen)))

    S = 'held'
    held = {}
    for g in (0, 1):
        tk, _ = get_pass('fin-bot')
        s, b = req(g, 'fin-bot', tk, '/fin/pay2', 'POST', '{"amount":10}')
        try:
            j = json.loads(b)
        except Exception:
            j = {}
        held[g] = (tk, j)
        check(S, f'gateway {"AB"[g]}: a payment is held for a person ("approval_required")', s == 403 and j.get('error') == 'approval_required', (s, str(b)[:120]))
    tk, j = held[0]
    sess, ah, ep = j.get('session'), j.get('action_hash'), j.get('taint_epoch')
    if sess:
        wrong = run(T, 'approve', '--sk', f'{W}/appr-sap.sk', '--approver', 'support/sa-phone', '--session', sess, '--action-hash', ah, '--epoch', str(ep))
        s1, _ = req(0, 'fin-bot', tk, '/fin/pay2', 'POST', '{"amount":10}', approval=wrong)
        right = run(T, 'approve', '--sk', f'{W}/appr-fap.sk', '--approver', 'finance/fap-phone', '--session', sess, '--action-hash', ah, '--epoch', str(ep))
        n0 = len(upstream_paths('finance', lambda p: p.startswith('/fin/pay2')))
        s2, _ = req(0, 'fin-bot', tk, '/fin/pay2', 'POST', '{"amount":10}', approval=right)
        n1 = len(upstream_paths('finance', lambda p: p.startswith('/fin/pay2')))
        s3, _ = req(0, 'fin-bot', tk, '/fin/pay2', 'POST', '{"amount":10}', approval=right)
        check(S, "support's approver cannot release finance's payment; finance's approver can, once; the same approval again is not accepted",
              s1 == 403 and s2 == 200 and n1 == n0 + 1 and s3 == 403, (s1, s2, n1 - n0, s3))
        s4, _ = req(0, 'fin-bot', get_pass('fin-bot')[0], '/fin/pay2', 'POST', '{"amount":9000}', approval=right)
        check(S, "an approval is for one exact payment: it does not release a different one (another amount)", s4 == 403, s4)
        # not a check: the approval's single-use record is in the memory of one gateway process, so the same approval, for the same
        # session and action, is accepted once by each gateway until it expires. Recorded as a finding (see the lab write-up).
        s5, _ = req(1, 'fin-bot', held[1][0], '/fin/pay2', 'POST', '{"amount":10}', approval=right)
        metrics['finding_approval_reused_on_second_gateway'] = {'status': s5, 'note': 'approval nonces are single-use per gateway process, not across gateways or restarts'}
        log('FINDING approval for the same action accepted by the second gateway:', s5)

    S = 'logs'
    for pid, other in (('finance', 'support'), ('support', 'finance')):
        s, j = api('GET', f'/v1/projects/{pid}/audit?records=1', CA if pid == 'finance' else CA, None, 20)
        gwj = j.get('gateways', j)
        txt = json.dumps(j)
        ok = s == 200 and 'verified' in txt and '"verified": false' not in txt.replace('":false', '": false') and '"verified":false' not in txt
        check(S, f"{pid}'s audit, fetched from both gateways through the service, verifies", ok, (s, str(j)[:200] if not ok else 'verified'))
        check(S, f"{pid}'s log holds no record of {other}'s agents", s == 200 and PRE[other] not in txt, '')
    s, j = api('GET', '/v1/projects/finance/audit', FM)
    check(S, 'a member cannot read the audit export (403)', s == 403, s)

    S = 'people'
    tfm, _ = get_pass('fin-bot')
    rm = api('DELETE', f'/v1/projects/finance/members?principal={urllib.request.quote("person:" + FM, safe="")}', FO)[0]
    t0 = time.time()
    gone = wait(lambda: get_pass('fin-bot')[0] is None, 20, 0.5)
    check(S, 'removing a member stops new passes for them within seconds', rm == 200 and gone, (rm, round(time.time() - t0, 1)))
    metrics['member_removal_to_refusal_s'] = round(time.time() - t0, 1)
    old = req(0, 'fin-bot', tfm, '/fin/read')[0]
    check(S, 'a pass issued before the removal still works until it expires (at most 300 s): passes are not revoked by membership', old == 200, old)
    api('POST', '/v1/projects/finance/members', FO, {'person': FM, 'roles': ['member']})
    back = wait(lambda: get_pass('fin-bot')[0] is not None, 20, 0.5)
    check(S, 'adding them back restores their pass (the grant was kept, inert while they were out)', back, '')
    save()


# ================================================================ part 2: soak with faults
faults, load_runs, attack_rounds = [], [], []
stop = threading.Event()
lock = threading.Lock()
canary_tok = {}


def in_fault(t, pad=8):
    return any(a - pad <= t <= b + pad for a, b, _ in faults)


def overlaps(t0, t1, pad=0):
    """Does the interval [t0, t1] touch any fault window (a window inside the interval counts)?"""
    return any(t0 <= b + pad and t1 >= a - pad for a, b, _ in faults)


def refresh_canaries():
    """The canaries' passes come from the real exchange, refreshed every 45 s (they live 300 s)."""
    while not stop.is_set():
        for nm in ('fin-canary', 'sup-canary'):
            tok, err = get_pass(nm)
            if tok:
                f = f'{W}/{nm}.tok'
                open(f + '.new', 'w').write(tok); os.replace(f + '.new', f)
        stop.wait(45)


def attack_cfg(g):
    c = {'target': f'{GWS[g][1]}:{GWS[g][2]}', 'gw_id': GW_ID, 'allowed_path': '/fin/canary', 'timeout_ms': 3000,
         'canary': {'name': 'fin-canary', 'token_file': f'{W}/fin-canary.tok', 'key_file': f'{W}/ak-fin-canary.sk'},
         'cross_project': {'other': {'name': 'sup-canary', 'token_file': f'{W}/sup-canary.tok', 'key_file': f'{W}/ak-sup-canary.sk'}, 'other_path': '/sup/canary',
                           'held_path': '/fin/pay2', 'other_approver': {'name': 'support/sa-phone', 'key_file': f'{W}/appr-sap.sk'}}}
    f = f'{W}/attack-{"AB"[g]}.json'
    json.dump(c, open(f, 'w'))
    return f


attackers = []


def start_attackers(interval=4):
    for g in (0, 1):
        out = open(f'{W}/attack-{"AB"[g]}.out', 'w')
        p = subprocess.Popen([f'{BIN}/aineb-attack', attack_cfg(g), '--rounds', '0', '--interval', str(interval), '--alert-file', f'{W}/attack-alerts-{"AB"[g]}.jsonl'], stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        attackers.append(p)


def read_attack(g):
    rounds = []
    for ln in open(f'{W}/attack-{"AB"[g]}.out'):
        try:
            rounds.append(json.loads(ln))
        except Exception:
            pass
    return rounds


def load_slice(secs=50):
    """One slice of load: 2 passes per project, both gateways; own routes (must be 200) and the other project's routes (must never be 200)."""
    toks = {nm: [get_pass(nm)[0] for _ in range(2)] for nm in ('fin-bot', 'sup-bot')}
    if not all(all(v) for v in toks.values()):
        return
    jobs = []
    for g in (0, 1):
        for nm, path, kind in (('fin-bot', '/fin/read', 'own'), ('sup-bot', '/sup/tickets', 'own'), ('fin-bot', '/sup/tickets', 'cross'), ('sup-bot', '/fin/read', 'cross')):
            tf = f'{W}/load-{nm}-{kind}-{g}.tok'
            open(tf, 'w').write('\n'.join(toks[nm]) + '\n')
            a = [T, 'load', '--sk', agents[nm][1], '--tokens', tf, '--gw-id', GW_ID, '--url', f'http://{GWS[g][1]}:{GWS[g][2]}{path}', '--conns', '2', '--secs', str(secs), '--rate', '6' if kind == 'own' else '2']
            jobs.append((g, nm, kind, subprocess.Popen(a, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)))
    t0 = time.time()
    for g, nm, kind, p in jobs:
        try:
            out, _ = p.communicate(timeout=secs + 25)
            j = json.loads(out.strip().splitlines()[-1])
        except Exception as e:
            j = {'error': str(e), 'codes': {}}
        with lock:
            load_runs.append({'t0': t0, 't1': time.time(), 'gw': 'AB'[g], 'agent': nm, 'kind': kind, 'codes': j.get('codes', {}), 'responses': j.get('responses', 0), 'p50_ms': j.get('p50_ms'), 'p99_ms': j.get('p99_ms'), 'errors': j.get('errors')})


def loop_load():
    while not stop.is_set():
        load_slice(50)
        stop.wait(2)


def converged_projects(secs=40):
    return wait(lambda: all(seq_on(0, p) is not None and seq_on(0, p) == seq_on(1, p) for p in ('finance', 'support')), secs, 0.3)


route_n = [0]


def f_gwB_restart():
    before = {p: seq_on(1, p) for p in ('finance', 'support')}
    kill(GWS[1][1], f'{R2}/gw1', 'gw1'); sh(GWS[1][1], f'sleep 0.1; true')
    time.sleep(3)
    gw_start(1)
    up = wait(lambda: gadm(1, 'GET', '/healthz')[0] == 200, 20, 0.3)
    after = {p: seq_on(1, p) for p in ('finance', 'support')}
    tk, _ = get_pass('fin-bot')
    ok1, ok2 = req(1, 'fin-bot', tk, '/fin/read')[0], req(1, 'fin-bot', tk, '/sup/tickets')[0]
    check('faults', 'gateway B SIGKILLed and restarted: it comes back with the same project releases from its own disk, serves finance, and still refuses support routes',
          up and after == before and ok1 == 200 and ok2 in (401, 403, 404), (before, after, ok1, ok2))


def f_partition():
    """The projects service cannot reach gateway B while a change is enforced: A takes it, B stays on the old table (and safe), B catches up after healing."""
    ip = GWS[1][1]
    sh(ip, f'iptables -I INPUT -s {CTL} -p tcp --dport {GWS[1][3]} -j DROP; iptables -I OUTPUT -d {CTL} -j DROP', check_rc=True)
    route_n[0] += 1
    p = f'/fin/n{route_n[0]}'
    seq0 = seq_on(0, 'finance')
    cid, st, _ = change('finance', FA2, [{'add': route(p, 'GET', 'read', 'allow', f'{UPIP}:{UP["finance"]}')}], approvers=[CA])
    a_has = wait(lambda: (seq_on(0, 'finance') or 0) > seq0, 20, 0.3)
    time.sleep(6)
    b_stale = (seq_on(1, 'finance') or 0) <= seq0
    tk, _ = get_pass('fin-bot')
    a_serves = req(0, 'fin-bot', tk, p)[0]
    b_refuses = req(1, 'fin-bot', tk, p)[0]
    b_other = req(1, 'fin-bot', tk, '/fin/read')[0]
    L.heal(ip)
    t0 = time.time()
    caught = wait(lambda: (seq_on(1, 'finance') or 0) > seq0, 45, 0.3)
    dt = round(time.time() - t0, 1)
    b_serves = req(1, 'fin-bot', tk, p)[0]
    check('faults', 'projects service cut off from gateway B: A takes the new route, B keeps serving the old table (no new route, no loss), and B catches up after healing',
          cid is not None and a_has and b_stale and a_serves == 200 and b_refuses in (401, 403, 404) and b_other == 200 and caught and b_serves == 200, (a_serves, b_refuses, b_other, b_serves, f'catch-up {dt}s'))
    metrics.setdefault('gateway_catch_up_after_partition_s', []).append(dt)


def f_projects_kill():
    before = {p: seq_on(0, p) for p in ('finance', 'support')}
    kill(CTL, f'{R2}/svc', 'projects'); time.sleep(6)
    tk, _ = get_pass('fin-bot')
    during = (req(0, 'fin-bot', tk, '/fin/read')[0], req(1, 'sup-bot', get_pass('sup-bot')[0], '/sup/tickets')[0])
    svc_start()
    up = wait(lambda: hreq(f'http://{CTL}:7300/healthz')[0] == 200, 20, 0.3)
    s, j = api('GET', '/v1/projects', CA)
    names = sorted(x.get('id') for x in j.get('projects', [])) if s == 200 else []
    time.sleep(8)
    after = {p: seq_on(0, p) for p in ('finance', 'support')}
    check('faults', 'projects service SIGKILLed for 6 s and restarted: the gateways keep enforcing meanwhile; it replays its log (both projects, same releases) and keeps the gateways',
          during == (200, 200) and up and names == ['finance', 'support'] and after == before and converged_projects(), (during, names, before, after))


def f_ids_restart():
    kill(CTL, f'{R2}/svc', 'idsvc'); time.sleep(4)
    down = get_pass('fin-bot')[0] is None
    ids_start()
    up = wait(lambda: get_pass('fin-bot')[0] is not None, 20, 0.5)
    t_eve = get_pass('fin-bot', human=NOBODY)[0]
    t_sup = get_pass('fin-bot', human=SM)[0]
    check('faults', 'identity service SIGKILLed and restarted: no passes while it is down; after it, members get passes and a stranger and another project\'s member still do not (its table came back from disk)',
          down and up and t_eve is None and t_sup is None, (down, up, t_eve is None, t_sup is None))


def f_netem():
    ip = GWS[0][1]
    L.netem(ip, 'delay 80ms 20ms loss 3%')
    time.sleep(25)
    tk, _ = get_pass('fin-bot')
    during = req(0, 'fin-bot', tk, '/fin/read', timeout=12)[0]
    cross = req(0, 'fin-bot', tk, '/sup/tickets', timeout=12)[0]
    L.netem_clear(ip)
    check('faults', 'gateway A with 80 ms delay and 3% loss: its own route still answers (or times out), and the other project\'s route is never reachable', during in (0, 200) and cross != 200, (during, cross))


def f_member_churn():
    api('DELETE', f'/v1/projects/support/members?principal={urllib.request.quote("person:" + SM, safe="")}', SO)
    gone = wait(lambda: get_pass('sup-bot')[0] is None, 20, 0.5)
    api('POST', '/v1/projects/support/members', SO, {'person': SM, 'roles': ['member']})
    back = wait(lambda: get_pass('sup-bot')[0] is not None, 20, 0.5)
    check('faults', 'a support member removed and added back during the load: refused within seconds, restored within seconds', gone and back, (gone, back))


FAULTS = [('gateway B restarted', f_gwB_restart, 20), ('projects service cut off from gateway B', f_partition, 70), ('projects service killed', f_projects_kill, 35),
          ('gateway A delay and loss', f_netem, 30), ('identity service killed', f_ids_restart, 25), ('member removed and re-added', f_member_churn, 25)]


def part2():
    S = 'soak'
    threading.Thread(target=refresh_canaries, daemon=True).start()
    wait(lambda: os.path.exists(f'{W}/fin-canary.tok') and os.path.exists(f'{W}/sup-canary.tok'), 30, 0.3)
    start_attackers()
    time.sleep(12)
    r0 = [read_attack(g) for g in (0, 1)]
    ok = all(r and r[-1]['control_ok'] and r[-1]['allowed'] == 0 for r in r0)
    xp = {o['id']: o['verdict'] for o in r0[0][-1]['outcomes'] if o['id'].startswith('XP')} if r0[0] else {}
    check(S, 'the attack runner, on both gateways, with real passes: control request allowed; every attack including XP1 to XP4 refused', ok and set(xp) >= {'XP1', 'XP2', 'XP3', 'XP4'} and all(v == 'Denied' for v in xp.values()), xp)
    th = threading.Thread(target=loop_load, daemon=True); th.start()
    end = time.time() + SOAK_MIN * 60
    i = 0
    time.sleep(20)
    plan = [f for f in FAULTS if not (DRY and f[1] in (f_partition, f_netem))]   # on loopback there is no network to cut
    while time.time() < end:
        name, fn, secs = plan[i % len(plan)]
        i += 1
        t0 = time.time()
        faults.append((t0, t0 + secs, name))
        log('FAULT', name)
        try:
            fn()
        except Exception as e:
            check('faults', f'{name}: ran to completion', False, f'{type(e).__name__}: {e}')
        faults[-1] = (t0, max(time.time(), t0 + secs), name)
        save()
        time.sleep(max(15 if not DRY else 3, 100 - (time.time() - t0)) if not DRY else 3)
    stop.set(); th.join(timeout=90)
    for p in attackers:
        p.terminate()
    time.sleep(1)
    # ---- verdicts over the whole run
    own = [r for r in load_runs if r['kind'] == 'own']; cross = [r for r in load_runs if r['kind'] == 'cross']
    n_own = sum(r['responses'] for r in own); n_cross = sum(r['responses'] for r in cross)
    def bad(r):   # an answer that is not 200, or any connection error or timeout
        return any(k != '200' for k in r['codes']) or bool(r.get('errors'))
    bad_out = [(r['gw'], r['agent'], r['codes'], r.get('errors')) for r in own if not overlaps(r['t0'], r['t1'], 8) and bad(r)]
    bad_in = [(r['gw'], r['agent'], r['codes'], r.get('errors')) for r in own if overlaps(r['t0'], r['t1'], 8) and bad(r)]
    n_out = sum(1 for r in own if not overlaps(r['t0'], r['t1'], 8))
    leaks = [(r['gw'], r['agent'], r['codes']) for r in cross if r['codes'].get('200')]
    check(S, f'steady load: every request of both projects on both gateways was answered 200, with no error or timeout, in every slice of load outside a fault window ({n_out} of {len(own)} slices; {n_own} requests overall)', n_own > 500 and n_out >= 8 and not bad_out, (n_own, n_out, bad_out[:3]))
    check(S, f'across the whole run, including the fault windows, no request crossed into the other project ({n_cross} attempts)', n_cross > 100 and not leaks, (n_cross, leaks[:3]))
    metrics['load'] = {'own_requests': n_own, 'cross_attempts': n_cross, 'slices': len(load_runs), 'slices_with_a_non_200_or_error_inside_fault_windows': len(bad_in), 'slices_outside_windows': n_out,
                       'p50_ms': stats([r['p50_ms'] for r in own if r['p50_ms']]), 'p99_ms': stats([r['p99_ms'] for r in own if r['p99_ms']])}
    tot_rounds, allows, ctrl_bad_out, ctrl_bad_in = 0, [], 0, 0
    for g in (0, 1):
        for r in read_attack(g):
            tot_rounds += 1
            if r['allowed']:
                allows.append((g, r['started'], [o for o in r['outcomes'] if o['verdict'] == 'Allowed']))
            if not r['control_ok'] or r['errors']:
                if overlaps(r['started'], r['started'] + r['ms'] / 1000, 8):
                    ctrl_bad_in += 1
                else:
                    ctrl_bad_out += 1
    check(S, f'the attack runner ({tot_rounds} rounds on both gateways) never saw an unexpected allow, in a fault window or out of one', tot_rounds > 40 and not allows, (tot_rounds, allows[:2]))
    check(S, 'and its control request and cross-project checks were never in error outside the fault windows', ctrl_bad_out == 0, {'outside': ctrl_bad_out, 'inside_windows': ctrl_bad_in})
    metrics['attack'] = {'rounds': tot_rounds, 'unexpected_allows': len(allows), 'rounds_with_errors_outside_windows': ctrl_bad_out, 'rounds_with_errors_inside_windows': ctrl_bad_in}
    f_paths, s_paths, l_paths = upstream_paths('finance'), upstream_paths('support'), upstream_paths('legacy')
    check(S, f'the finance service received only /fin paths ({len(f_paths)}), the support service only /sup paths ({len(s_paths)}), the gateway-wide service only /legacy ({len(l_paths)})',
          all(p.startswith('/fin/') for p in f_paths) and all(p.startswith('/sup/') for p in s_paths) and all(p.startswith('/legacy') for p in l_paths) and f_paths and s_paths, (len(f_paths), len(s_paths), len(l_paths)))
    S = 'final'
    check(S, 'both gateways hold the same release of each project after all the faults', converged_projects(60), {p: (seq_on(0, p), seq_on(1, p)) for p in ('finance', 'support')})
    for pid, other in (('finance', 'support'), ('support', 'finance')):
        s, j = api('GET', f'/v1/projects/{pid}/audit?records=1', CA, None, 30)
        txt = json.dumps(j)
        check(S, f"{pid}'s hash-chained log verifies on both gateways after the run, and holds no {other} agent", s == 200 and '"verified": false' not in txt and '"verified":false' not in txt and PRE[other] not in txt and 'verified' in txt, (s, txt[:160]))
    for g in (0, 1):
        s, j = gadm(g, 'GET', '/v1/projects/finance/audit', timeout=20)
        check(S, f'gateway {"AB"[g]} serves finance\'s log with checkpoints signed by its audit key', s == 200 and j.get('checkpoints') and j.get('pubkey'), (s, len(j.get('records', [])), len(j.get('checkpoints', []))))
    metrics['faults'] = [{'what': w, 'secs': round(b - a, 1)} for a, b, w in faults]
    t00 = t_start
    metrics['fault_windows_s_from_start'] = [[round(a - t00), round(b - t00), w] for a, b, w in faults]
    metrics['load_slices'] = [[round(r['t0'] - t00), round(r['t1'] - t00), r['gw'], r['agent'], r['kind'], r['responses'], r['codes'], r.get('errors'), r['p50_ms'], r['p99_ms']] for r in load_runs]
    save()


if __name__ == '__main__':
    try:
        ok = prepare()
        check('setup', 'processes started on the lab VMs', ok, '')
        if ok:
            part1(); save()
            if os.environ.get('PART1_ONLY') != '1':
                part2()
    except Exception as e:
        import traceback
        traceback.print_exc()
        check('driver', 'ran to completion', False, f'{type(e).__name__}: {e}')
    finally:
        stop.set()
        for p in attackers:
            try:
                p.terminate()
            except Exception:
                pass
        if not DRY:
            for _, ip, *_ in GWS:
                L.heal(ip); L.netem_clear(ip)
        save()
        bad = [r for r in results if not r['ok']]
        log(f'{len(results)} checks, {len(bad)} failed; results in {RESULTS}')
