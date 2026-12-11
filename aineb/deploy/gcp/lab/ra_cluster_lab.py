#!/usr/bin/env python3
"""Phase 22, test 1: the revocation authority cluster on REAL separate machines (GCP, three zones).

Runs on aineb-gw as root. Three aineb-ra nodes (aineb-ra1..3 in us-central1-a/b/c) and two aineb-gateway processes
(aineb-gw in zone a, aineb-gw2 in zone b) talk over the VPC. The driver reaches the other VMs over SSH (user "lab")
and injects real faults: SIGKILL, a kernel-level machine crash (sysrq), iptables partitions, tc netem delay/loss/
reordering and wall-clock skew. It repeats the core checks in threshold (FROST 2-of-3) mode.

Before: binaries in BIN (aineb-ra, aineb-gateway, aineb-tool), SSH key KEY whose public half is in the lab VMs'
metadata for user "lab". Writes RESULTS (JSON) and prints one line per check.
Usage: python3 ra_cluster_lab.py [--only NAMES] [--frost-only]
"""
import json, os, shlex, socket, statistics, subprocess, sys, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIN = os.environ.get('BIN', '/opt/aineb-lab/bin')
WORK = os.environ.get('WORK', '/opt/aineb-lab/run')
KEY = os.environ.get('KEY', '/root/.ssh/aineb_lab')
RESULTS = os.environ.get('RESULTS', '/opt/aineb-lab/results/phase22_multivm_ra_results.json')
SELF = '10.20.0.10'
RA = [('aineb-ra1', '10.20.0.31', 'us-central1-a'), ('aineb-ra2', '10.20.0.32', 'us-central1-b'), ('aineb-ra3', '10.20.0.33', 'us-central1-c')]
GWS = [('gwA', SELF, 'us-central1-a'), ('gwB', '10.20.0.11', 'us-central1-b')]
STALE_MS = 3000
T = os.path.join(BIN, 'aineb-tool')
R = '/opt/aineb-lab'  # remote directory on every lab VM
results, metrics, revoked = [], {}, []
t_start = time.time()


def log(*a):
    print(time.strftime('%H:%M:%S'), *a, flush=True)


def check(section, label, ok, obs=''):
    results.append({'section': section, 'check': label, 'ok': bool(ok), 'observed': str(obs)[:400]})
    log(('ok   ' if ok else 'FAIL ') + f'[{section}] {label}' + (f'   [{obs}]' if obs != '' else ''))


def save():
    os.makedirs(os.path.dirname(RESULTS), exist_ok=True)
    bad = [r for r in results if not r['ok']]
    json.dump({'suite': 'Phase 22 test 1: revocation authority cluster on separate GCP VMs in three zones (real network, real faults)',
               'environment': env, 'metrics': metrics, 'summary': {'total': len(results), 'failed': len(bad), 'seconds': round(time.time() - t_start)},
               'checks': results}, open(RESULTS, 'w'), indent=2)


def sh(host, cmd, timeout=30, check_rc=False):
    """Run cmd as root on host (local or over SSH). Returns (rc, stdout).
    Background commands must redirect ALL of their output and must not be part of an && list: a background
    subshell keeps the SSH channel open until it ends."""
    if host == SELF:
        a = ['bash', '-c', cmd]
    else:
        a = ['ssh', '-i', KEY, '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=accept-new', '-o', 'ConnectTimeout=5',
             '-o', 'ServerAliveInterval=2', '-o', 'ServerAliveCountMax=2', f'lab@{host}', 'sudo bash -c ' + shlex.quote(cmd)]
    try:
        p = subprocess.run(a, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, ''
    if check_rc and p.returncode:
        raise RuntimeError(f'{host}: {cmd[:80]}: rc {p.returncode}: {p.stderr[-300:]}')
    return p.returncode, p.stdout.strip()


def push(host, local, remote, mode='0600'):
    if host == SELF:
        subprocess.run(['install', '-D', '-m', mode, local, remote], check=True)
        return
    tmp = f'/tmp/up-{os.getpid()}-{os.path.basename(local)}'
    subprocess.run(['scp', '-q', '-i', KEY, '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=accept-new', local, f'lab@{host}:{tmp}'], check=True, timeout=60)
    sh(host, f'install -D -m {mode} {tmp} {remote} && rm -f {tmp}', check_rc=True)


def run(*a):
    return subprocess.run(a, capture_output=True, text=True, check=True).stdout.strip()


def http(url, method='GET', body=None, tok=None, timeout=4):
    r = urllib.request.Request(url, method=method, data=body, headers={'Authorization': f'Bearer {tok}'} if tok else {})
    try:
        with urllib.request.urlopen(r, timeout=timeout) as x:
            return x.status, json.loads(x.read() or b'{}')
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b'{}')
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {'err': str(e)}


def wait(pred, secs, step=0.1):
    t0 = time.time()
    while time.time() - t0 < secs:
        r = pred()
        if r:
            return r
        time.sleep(step)
    return None


def pct(xs, p):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(round((len(xs) - 1) * p)))], 1) if xs else None


def stats(xs):
    return {'n': len(xs), 'p50': pct(xs, .5), 'p95': pct(xs, .95), 'max': round(max(xs), 1) if xs else None, 'min': round(min(xs), 1) if xs else None}


# ---------------------------------------------------------------- upstream (the protected service)
class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'

    def log_message(self, *a):
        pass

    def do_GET(self):
        b = b'{"ok":true}'
        self.send_response(200); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)


# ---------------------------------------------------------------- the cluster
ADMIN = 'lab-ra-admin-' + os.urandom(8).hex()
mode = {'frost': False}


RA_ARGS = ''             # extra aineb-ra flags (test 3: --peer-rtt-ms)
NEW_BIN = os.environ.get('NEW_BIN')  # a newer aineb-ra for the rolling-upgrade scenario
node_bin = {}            # node index -> binary name in R (default aineb-ra)
RA_PROCS = "'aineb-ra|aineb-ra-new'"


def ra_start(i):
    name, ip, _ = RA[i]
    peers = ','.join(f'{j + 1}={RA[j][1]}:7100' for j in range(3) if j != i)
    keyarg = f'--frost-share {R}/share-{i + 1}.json' if mode['frost'] else f'--key {R}/ra.sk'
    b = node_bin.get(i, 'aineb-ra')
    cmd = (f'pkill -KILL -x {RA_PROCS}; sleep 0.2; cd {R}; setsid nohup {R}/{b} {keyarg} --node-id {i + 1} --peers {peers} --rpc-listen {ip}:7100 '
           f'--listen {ip}:7000 --admin-listen {ip}:7001 --admin-token-file {R}/ra_admin.txt --cluster-key-file {R}/cluster.key '
           f'--dir {R}/state{RA_ARGS} >> {R}/ra.log 2>&1 < /dev/null & sleep 0.3; pgrep -x {RA_PROCS} >/dev/null')
    return sh(ip, cmd)[0] == 0


def ra_kill(i):
    return sh(RA[i][1], f'pkill -KILL -x {RA_PROCS}; true')[0] == 0


def ra_status(i, timeout=2):
    c, j = http(f'http://{RA[i][1]}:7001/status', tok=ADMIN, timeout=timeout)
    return j if c == 200 else {}


def leaders():
    st = [ra_status(i) for i in range(3)]
    return [i for i, s in enumerate(st) if s.get('role') == 'leader' and s.get('ready')], st


def ready_leader():
    l, _ = leaders()
    return l[0] if len(l) == 1 else None


def wait_leader(secs):
    # not wait(ready_leader): node index 0 is falsy
    r = wait(lambda: (ready_leader(),) if ready_leader() is not None else None, secs, 0.2)
    return r[0] if r else None


def revoke_at(i, subject, timeout=4):
    return http(f'http://{RA[i][1]}:7001/revoke', 'POST', json.dumps({'kind': 'agent', 'subject': subject}).encode(), tok=ADMIN, timeout=timeout)


def revoke_anywhere(subject, secs=20, avoid=()):
    """POST to whichever node is leader; returns (epoch, ms of the POST that was acknowledged). Only the POST is timed:
    finding the leader polls every node's status, which across a WAN would add a round trip per node."""
    t0 = time.time()
    while time.time() - t0 < secs:
        l = ready_leader()
        order = ([l] if l is not None else []) + [i for i in range(3) if i != l]
        for i in order:
            if i in avoid:
                continue
            tp = time.time(); c, j = revoke_at(i, subject)
            if c == 200:
                revoked.append(subject)
                return j.get('epoch'), (time.time() - tp) * 1000
            if c == 503 and j.get('leader'):
                k = j['leader'] - 1
                if k not in avoid:
                    tp = time.time(); c, j = revoke_at(k, subject)
                    if c == 200:
                        revoked.append(subject)
                        return j.get('epoch'), (time.time() - tp) * 1000
        time.sleep(0.1)
    return None, None


def converged():
    s = [ra_status(i) for i in range(3)]
    return all(s) and len({x['commit'] for x in s}) == 1 and len({x['log_len'] for x in s}) == 1 and s


# ---------------------------------------------------------------- gateways
gw_admin_tok = {}


def gw_start(g):
    name, ip, _ = GWS[g]
    d = f'{R}/{name}'
    # killed by pid file: "pkill -f" would also match this very shell, whose command line holds the same text
    cmd = (f'kill -9 $(cat {d}/gw.pid 2>/dev/null) 2>/dev/null; sleep 0.2; cd {d}; setsid nohup {R}/aineb-gateway {d}/gateway.json >> {d}/gw.log 2>&1 < /dev/null & '
           f'echo $! > {d}/gw.pid; sleep 0.5')
    sh(ip, cmd)


def gw_kill(g):
    sh(GWS[g][1], f'kill -9 $(cat {R}/{GWS[g][0]}/gw.pid 2>/dev/null) 2>/dev/null; true')


def health(g):
    return http(f'http://{GWS[g][1]}:9444/healthz', tok=gw_admin_tok[g], timeout=2)[0]


tokens = {}


def token(agent):
    t = tokens.get(agent)
    if not t or time.time() - t[1] > 200:
        t = (run(T, 'mint', '--sk', f'{WORK}/svc.sk', '--kid', '1', '--iss', 'idp', '--aud', 'gw-lab', '--tenant', 'acme', '--agent', agent,
                 '--human', 'h@acme', '--cnf', agent_pub, '--ttl', '280'), time.time())
        tokens[agent] = t
    return t[0]


def call(g, agent, path='/api/x', timeout=5):
    try:
        out = subprocess.run([T, 'request', '--sk', f'{WORK}/agent.sk', '--token', token(agent), '--gw-id', 'gw-lab', '--url', f'http://{GWS[g][1]}:9443{path}'],
                             capture_output=True, text=True, timeout=timeout).stdout
    except subprocess.TimeoutExpired:
        return 0
    return int(out.split()[1]) if out.startswith('HTTP') else 0


class Watch:
    """Samples both gateways' health every 100 ms; records non-200 answers."""

    def __init__(self):
        self.bad = {0: [], 1: []}; self.stop = threading.Event(); self.n = 0
        self.th = threading.Thread(target=self.loop, daemon=True); self.th.start()

    def loop(self):
        while not self.stop.is_set():
            for g in (0, 1):
                c = health(g)
                if c != 200:
                    self.bad[g].append((round(time.time() - t_start, 2), c))
            self.n += 1
            time.sleep(0.1)

    def end(self):
        self.stop.set(); self.th.join(); return self.bad


def enforced_ms(victim, t_ack, secs=10):
    """Per gateway: ms from the authority's acknowledgement until the victim's request is refused (401)."""
    out = [None, None]

    def poll(g):
        t0 = time.time()
        while time.time() - t0 < secs:
            if call(g, victim, f'/api/p{int(time.time() * 1000) % 100000}') == 401:
                out[g] = (time.time() - t_ack) * 1000
                return
    th = [threading.Thread(target=poll, args=(g,)) for g in (0, 1)]
    [t.start() for t in th]; [t.join() for t in th]
    return out


# ---------------------------------------------------------------- fault helpers
def iface(ip):
    return sh(ip, "ip -o route get 10.20.0.1 | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p'")[1] or 'ens4'


def partition(ip, peers):
    rules = ''.join(f'iptables -I INPUT -s {p} -j DROP; iptables -I OUTPUT -d {p} -j DROP; ' for p in peers)
    sh(ip, rules, check_rc=True)


def heal(ip):
    sh(ip, 'iptables -F INPUT; iptables -F OUTPUT; true')


def netem(ip, spec):
    sh(ip, f'tc qdisc replace dev {iface(ip)} root netem {spec}', check_rc=True)


def netem_clear(ip):
    sh(ip, f'tc qdisc del dev {iface(ip)} root 2>/dev/null; true')


def skew(ip, secs):
    sh(ip, f'systemctl stop chrony 2>/dev/null; date -s "@$(python3 -c "import time;print(time.time()+{secs})")" >/dev/null', check_rc=True)


def unskew(ip):
    # Google's metadata server is the time source (169.254.169.254): Debian's chrony defaults are public pools, which
    # a VM without an external address cannot reach (it then never synchronises)
    sh(ip, 'mkdir -p /etc/chrony/sources.d; echo "server metadata.google.internal iburst prefer" > /etc/chrony/sources.d/gce.sources; '
           'systemctl start chrony; chronyc reload sources >/dev/null 2>&1; chronyc -a "burst 4/4" >/dev/null 2>&1; sleep 4; '
           'chronyc -a makestep >/dev/null 2>&1; true', timeout=40)


# ================================================================ scenarios
def s_setup():
    S = 'setup'
    for i in range(3):
        ra_start(i)
    t0 = time.time()
    l = wait_leader(45)
    log('cluster after', round(time.time() - t0, 1), 's:', [(s.get('role'), s.get('term'), s.get('ready')) for s in (ra_status(i) for i in range(3))])
    check(S, '3 authority nodes in 3 zones elect one ready leader', l is not None, f'leader node {None if l is None else l + 1}')
    for g in (0, 1):
        gw_start(g)
    ok = wait(lambda: health(0) == 200 and health(1) == 200, 30, 0.3)
    check(S, 'both gateways (zones a and b), each pointed at all 3 nodes, become healthy', ok, [health(0), health(1)])
    check(S, 'an agent is served by both gateways', call(0, 'base-a') == 200 and call(1, 'base-a') == 200)


def s_propagation(S='propagation', n=20):
    acks, enf = [], {0: [], 1: []}
    missed = 0
    for k in range(n):
        v = f'{S}-victim-{k}-{os.urandom(3).hex()}'
        token(v)
        assert call(0, v) == 200
        e, ms = revoke_anywhere(v)
        t_ack = time.time()
        if e is None:
            missed += 1; continue
        acks.append(ms)
        a, b = enforced_ms(v, t_ack)
        for g, x in ((0, a), (1, b)):
            if x is None:
                missed += 1
            else:
                enf[g].append(x)
    kA, kB = f'ack_to_enforced_ms_{GWS[0][0]}', f'ack_to_enforced_ms_{GWS[1][0]}'
    metrics[S] = {'revoke_ack_ms': stats(acks), kA: stats(enf[0]), kB: stats(enf[1])}
    check(S, f'{n} revocations acknowledged by a majority across zones and enforced on BOTH gateways', missed == 0 and len(acks) == n,
          f"ack p50 {metrics[S]['revoke_ack_ms']['p50']} ms p95 {metrics[S]['revoke_ack_ms']['p95']}; enforced after ack p50 {GWS[0][0]} {metrics[S][kA]['p50']} / {GWS[1][0]} {metrics[S][kB]['p50']} ms, max {max(enf[0] + enf[1] or [0]):.0f} ms")
    check(S, 'bystander agents are still served on both gateways', call(0, 'bystander-1') == 200 and call(1, 'bystander-1') == 200)


def s_sigkill(S='leader_sigkill', rounds=3):
    times, unhealthy = [], 0
    for r in range(rounds):
        l = wait_leader(20)
        if l is None:
            check(S, f'round {r + 1}: a ready leader exists', False); return
        w = Watch()
        t0 = time.time(); ra_kill(l)
        v = f'{S}-{r}-{os.urandom(3).hex()}'; token(v)
        e, _ = revoke_anywhere(v, 30, avoid=(l,))
        fo = (time.time() - t0) * 1000
        a, b = enforced_ms(v, time.time())
        bad = w.end(); unhealthy += len(bad[0]) + len(bad[1])
        times.append(fo)
        check(S, f'round {r + 1}: leader node {l + 1} SIGKILLed; new leader acknowledges a revocation, both gateways enforce it', e is not None and a is not None and b is not None,
              f'kill->ack {fo:.0f} ms, enforced A {a and round(a)} / B {b and round(b)} ms after ack')
        ra_start(l)
        check(S, f'round {r + 1}: node {l + 1} restarts from its disk and catches up', wait(converged, 30, 0.3) is not None, [ra_status(i).get('commit') for i in range(3)])
    metrics[S] = {'kill_to_ack_ms': stats(times)}
    check(S, 'neither gateway was ever unhealthy during the failovers', unhealthy == 0, f'{unhealthy} unhealthy samples')


def s_crash(S='machine_crash'):
    l = wait_leader(20)
    before = ra_status(l).get('commit')
    name, ip, zone = RA[l]
    w = Watch(); t0 = time.time()
    sh(ip, 'echo 1 > /proc/sys/kernel/sysrq; echo b > /proc/sysrq-trigger', timeout=4)  # immediate reboot, no sync, no shutdown
    v = f'{S}-{os.urandom(3).hex()}'; token(v)
    e, _ = revoke_anywhere(v, 30, avoid=(l,)); fo = (time.time() - t0) * 1000
    a, b = enforced_ms(v, time.time())
    bad = w.end()
    check(S, f'leader VM {name} crashes (kernel reboot without sync); the others take over and a revocation is enforced on both gateways', e is not None and a is not None and b is not None,
          f'crash->ack {fo:.0f} ms, enforced A {a and round(a)} / B {b and round(b)} ms after ack')
    check(S, 'neither gateway became unhealthy', not bad[0] and not bad[1], bad)
    up = wait(lambda: sh(ip, 'true', timeout=6)[0] == 0, 180, 3)
    metrics[S] = {'crash_to_ack_ms': round(fo), 'vm_back_after_s': up and round(time.time() - t0)}
    check(S, f'{name} boots again', up is not None, f'{round(time.time() - t0)} s')
    ra_start(l)
    c = wait(converged, 60, 0.5)
    after = ra_status(l).get('commit')
    check(S, 'the crashed node restarts from what it had fsynced and catches up; no acknowledged revocation was lost',
          c is not None and after is not None and before is not None and after >= before + 1, f'commit before crash {before}, after rejoin {after}')
    check(S, 'every revocation from before the crash is still enforced', call(0, v) == 401 and call(1, v) == 401)


def s_partition_leader(S='partition_leader'):
    l = wait_leader(20)
    peers = [RA[j][1] for j in range(3) if j != l]
    w = Watch(); t0 = time.time()
    partition(RA[l][1], peers)
    c, j = revoke_at(l, f'{S}-isolated-{os.urandom(3).hex()}', timeout=6)
    check(S, f'leader node {l + 1} cut off from both peers (iptables): a revocation sent to it is NOT acknowledged', c != 200, (c, j))
    nl = wait(lambda: next(((i,) for i in leaders()[0] if i != l), None), 20, 0.2)
    nl = nl[0] if nl else None
    el = (time.time() - t0) * 1000
    check(S, 'the majority side elects a new ready leader', nl is not None, f'node {nl is not None and nl + 1} after {el:.0f} ms')
    v = f'{S}-{os.urandom(3).hex()}'; token(v)
    e, _ = revoke_anywhere(v, 20, avoid=(l,))
    a, b = enforced_ms(v, time.time())
    check(S, "the new leader's revocation is enforced on both gateways (which can still reach the deposed leader)", e is not None and a is not None and b is not None,
          f'enforced A {a and round(a)} / B {b and round(b)} ms after ack')
    bad = w.end()
    check(S, 'gateways stayed healthy: they follow the higher term and ignore the deposed leader', not bad[0] and not bad[1], bad)
    heal(RA[l][1])
    cv = wait(converged, 30, 0.3)
    check(S, 'partition healed: the old leader steps down, keeps none of its unacknowledged entry and converges', cv is not None and ra_status(l).get('role') != 'leader',
          [(s.get('role'), s.get('commit')) for s in (cv or [])])
    metrics[S] = {'partition_to_new_leader_ms': round(el)}


def s_partition_gateway(S='partition_gateway'):
    ip = GWS[1][1]
    v = f'{S}-{os.urandom(3).hex()}'; token(v)
    check(S, 'before: the victim is served on gateway B', call(1, v) == 200)
    t0 = time.time()
    partition(ip, [x[1] for x in RA])
    f = wait(lambda: health(1) == 503, 15, 0.05)
    fence_ms = (time.time() - t0) * 1000
    check(S, f'gateway B cut off from every authority node fences itself (fail closed) within stale_ms ({STALE_MS} ms) plus a margin', f is not None and fence_ms < STALE_MS + 1500,
          f'{fence_ms:.0f} ms')
    check(S, 'while fenced it refuses requests (503); gateway A keeps serving', call(1, 'bystander-2') == 503 and call(0, 'bystander-2') == 200)
    e, _ = revoke_anywhere(v)
    # a few ms after the acknowledgement (since acknowledgements take ~10 ms, an immediate check can beat the push)
    check(S, 'a revocation made during the partition is enforced on gateway A', e is not None and wait(lambda: call(0, v) == 401, 2, 0.02) is not None)
    t1 = time.time(); heal(ip)
    r = wait(lambda: health(1) == 200, 20, 0.05)
    check(S, 'partition healed: gateway B reopens by itself', r is not None, f'{(time.time() - t1) * 1000:.0f} ms')
    check(S, 'and immediately enforces the revocation it missed (catch-up before serving)', call(1, v) == 401)
    metrics[S] = {'partition_to_fenced_ms': round(fence_ms), 'heal_to_open_ms': round((time.time() - t1) * 1000)}


def s_no_quorum(S='no_quorum'):
    l = wait_leader(20)
    victims = [i for i in range(3) if i != l]
    t0 = time.time()
    for i in victims:
        ra_kill(i)
    c, j = revoke_at(l, f'{S}-{os.urandom(3).hex()}', timeout=6)
    check(S, '2 of 3 authority nodes down: a revocation is NOT acknowledged', c != 200, (c, j))
    f = wait(lambda: health(0) == 503 and health(1) == 503, 20, 0.05)
    check(S, 'both gateways fence (fail closed)', f is not None, f'{(time.time() - t0) * 1000:.0f} ms after the kills')
    check(S, 'and refuse requests while fenced', call(0, 'bystander-3') == 503 and call(1, 'bystander-3') == 503)
    for i in victims:
        ra_start(i)
    r = wait(lambda: health(0) == 200 and health(1) == 200, 40, 0.1)
    check(S, 'quorum back: both gateways reopen by themselves', r is not None)
    sample = revoked[:1] + revoked[-1:]
    check(S, 'earlier revocations still enforced on both gateways, other agents served', call(0, 'base-a') == 200 and call(1, 'base-a') == 200 and all(call(g, k) == 401 for g in (0, 1) for k in sample), sample)


def s_clock(S='clock_skew'):
    ip = GWS[1][1]
    for secs, expect_fence in ((1, False), (-1, False), (5, True)):
        skew(ip, secs)
        f = wait(lambda: health(1) == 503, 8, 0.1)
        fenced = f is not None
        check(S, f'gateway B clock {secs:+d} s from the authority: {"fences (heartbeats look stale; NTP is a requirement)" if expect_fence else "stays healthy"}',
              fenced == expect_fence, f'fenced={fenced}')
        unskew(ip)
        wait(lambda: health(1) == 200, 20, 0.2)
    check(S, 'clock restored by chrony: gateway B healthy again', health(1) == 200)
    # the leader's clock: observed and reported, not asserted (the design compares wall clocks)
    l = wait_leader(20); obs = {}
    for secs in (-2, 2):
        skew(RA[l][1], secs)
        f = wait(lambda: health(0) == 503 or health(1) == 503, 6, 0.1)
        obs[f'leader {secs:+d} s'] = 'a gateway fenced' if f else 'gateways stayed healthy'
        unskew(RA[l][1]); wait(lambda: health(0) == 200 and health(1) == 200, 20, 0.2)
    metrics[S] = {'leader_clock_observations': obs}
    check(S, 'leader clock skew of 2 s (either way): observed', True, obs)


def s_netem(S='netem'):
    for spec, label in (('delay 50ms 10ms loss 5%', '50 ms +/- 10 ms delay and 5% loss'), ('delay 20ms reorder 25% 50%', '20 ms delay with 25% of packets reordered')):
        for _, ip, _ in RA:
            netem(ip, spec)
        try:
            acks = []
            for k in range(10):
                v = f'{S}-{k}-{os.urandom(3).hex()}'; token(v)
                e, ms = revoke_anywhere(v, 20)
                if e is not None:
                    acks.append(ms)
            v = f'{S}-last-{os.urandom(3).hex()}'; token(v)
            e, _ = revoke_anywhere(v, 20); a, b = enforced_ms(v, time.time())
            metrics[f'{S} {label}'] = {'revoke_ack_ms': stats(acks), 'enforced_after_ack_ms': [a and round(a), b and round(b)]}
            check(S, f'kernel netem on all 3 authority VMs ({label}): every revocation acknowledged and enforced on both gateways',
                  len(acks) == 10 and a is not None and b is not None, f'ack p50 {pct(acks, .5)} ms p95 {pct(acks, .95)} ms; enforced A {a and round(a)} / B {b and round(b)} ms')
            check(S, f'({label}) gateways stayed healthy', health(0) == 200 and health(1) == 200)
        finally:
            for _, ip, _ in RA:
                netem_clear(ip)


def s_restart_all(S='restart_all'):
    before = max(ra_status(i).get('commit') or 0 for i in range(3))
    for i in range(3):
        ra_kill(i)
    for i in range(3):
        ra_start(i)
    l = wait_leader(30)
    after = max(ra_status(i).get('commit') or 0 for i in range(3))
    check(S, 'all 3 nodes killed and restarted: a leader is elected, the log and epoch continue', l is not None and after >= before, f'commit {before} -> {after}')
    r = wait(lambda: health(0) == 200 and health(1) == 200, 30, 0.2)
    sample = revoked[:1] + revoked[len(revoked) // 2:len(revoked) // 2 + 1] + revoked[-1:]
    check(S, 'gateways reopen and earlier revocations are still enforced on both', r is not None and call(0, 'base-a') == 200 and all(call(g, k) == 401 for g in (0, 1) for k in sample), sample)


def s_rolling(S='rolling_upgrade', upgrade=True):
    """Every node restarted in turn (followers first, the leader last) under continuous traffic on both gateways;
    with upgrade=True each comes back on NEW_BIN."""
    if upgrade and not NEW_BIN:
        return
    stop = threading.Event(); bad, n = [], [0]

    def traffic():
        while not stop.is_set():
            for g in (0, 1):
                c = call(g, f'roll-{g}', f'/api/r{n[0]}')
                n[0] += 1
                if c != 200:
                    bad.append((round(time.time() - t_start, 1), g, c))
            time.sleep(0.05)
    before = [revoke_anywhere(f'{S}-pre-{k}-{os.urandom(2).hex()}')[1] for k in range(5)]
    th = threading.Thread(target=traffic, daemon=True); th.start()
    l = wait_leader(20)
    victims = []
    for i in [i for i in range(3) if i != l] + [l]:
        ra_kill(i); time.sleep(2)
        if upgrade:
            node_bin[i] = 'aineb-ra-new'
        ra_start(i)
        ok = wait(converged, 60, 0.3) is not None
        v = f'{S}-{i}-{os.urandom(3).hex()}'; token(v); e, _ = revoke_anywhere(v, 30); victims.append(v)
        check(S, f"node {i + 1} ({RA[i][2]}) {'upgraded' if upgrade else 'restarted'} and caught up; a revocation right after is acknowledged", ok and e is not None)
    stop.set(); th.join(); time.sleep(1)
    after = [revoke_anywhere(f'{S}-post-{k}-{os.urandom(2).hex()}')[1] for k in range(5)]
    check(S, 'continuous traffic on both gateways during the whole roll: no request refused', not bad, f'{n[0]} requests, refused {bad[:6]}')
    enf = wait(lambda: all(call(g, v) == 401 for g in (0, 1) for v in victims), 15, 0.5)
    check(S, 'every revocation made during the roll is enforced on both gateways', enf is not None,
          [(v, call(0, v), call(1, v)) for v in victims] if enf is None else f'{len(victims)} revocations')
    metrics[S] = {'ack_ms_before': stats([x for x in before if x]), 'ack_ms_after': stats([x for x in after if x])}
    check(S, 'acknowledgement latency before -> after', True, f"p50 {metrics[S]['ack_ms_before']['p50']} -> {metrics[S]['ack_ms_after']['p50']} ms")


def s_frost():
    S = 'threshold_frost'
    for g in (0, 1):
        gw_kill(g)
    for i in range(3):
        ra_kill(i)
        sh(RA[i][1], f'rm -rf {R}/state {R}/ra.log')
    mode['frost'] = True
    for i in range(3):
        ra_start(i)
    l = wait_leader(30)
    check(S, 'threshold mode: 3 nodes holding FROST shares (no node has the key) elect a ready leader', l is not None)
    for g in (0, 1):
        sh(GWS[g][1], f'rm -rf {R}/{GWS[g][0]}/audit')
        gw_start(g)
    r = wait(lambda: health(0) == 200 and health(1) == 200, 30, 0.3)
    check(S, "gateways keep the same ra_pubkey and accept the group's 2-of-3 heartbeats", r is not None, [health(0), health(1)])
    s_propagation(f'{S}_propagation', 15)
    s_sigkill(f'{S}_leader_sigkill', 2)
    st = ra_status(wait_leader(20) or 0)
    metrics[S] = {k: st.get(k) for k in ('signatures', 'sign_p50_us', 'sign_p99_us', 'sign_max_us', 'cosign_ok', 'cosign_refused', 'sign_fail')}
    check(S, 'cross-zone threshold signing latency (leader + one cosigner per signature)', bool(st.get('signatures')), metrics[S])
    l = wait_leader(20)
    for i in [i for i in range(3) if i != l]:
        ra_kill(i)
    f = wait(lambda: health(0) == 503 and health(1) == 503, 20, 0.05)
    check(S, 'with 1 of 3 shares alive no heartbeat can be signed: both gateways fence', f is not None)
    for i in range(3):
        ra_start(i)
    check(S, 'shares back: gateways reopen', wait(lambda: health(0) == 200 and health(1) == 200, 40, 0.2) is not None)


# ================================================================ main
def ping(a, b):
    out = sh(a, f'ping -c 5 -i 0.2 -q {b} | tail -1')[1]
    try:
        return float(out.split('=')[1].split('/')[1])
    except Exception:
        return out


def gw_config(g, extra=None):
    """Writes and installs gateway g's config; extra keys are merged in (e.g. a nonce_store)."""
    n, ip, _ = GWS[g]
    d = f'{R}/{n}'
    cfg = {'gw_id': 'gw-lab', 'iss': 'idp', 'aud': 'gw-lab', 'tenant': 'acme', 'listen': f'{ip}:9443', 'admin_listen': f'{ip}:9444', 'allow_remote_admin': True,
           'upstream': f'{SELF}:9080', 'service_keys': [{'kid': 1, 'pubkey': svc_pub}], 'approvers': [],
           'revocation': {'ra_addrs': [f'{x[1]}:7000' for x in RA], 'ra_pubkey': ra_pub, 'stale_ms': STALE_MS},
           'routes': [{'prefix': '/api', 'effect': 'read'}], 'audit_dir': f'{d}/audit', 'secrets_dir': f'{d}/secrets', 'checkpoint_every': 50}
    cfg.update(extra or {})
    json.dump(cfg, open(f'gateway-{n}.json', 'w'))
    if ip != SELF:
        push(ip, os.path.join(BIN, 'aineb-gateway'), f'{R}/aineb-gateway', '0755')
    else:
        subprocess.run(['install', '-m', '0755', os.path.join(BIN, 'aineb-gateway'), f'{R}/aineb-gateway'], check=True)
    push(ip, f'gateway-{n}.json', f'{d}/gateway.json')


def prepare(extra=None):
    """Fresh keys; installs the authority nodes and both gateways (configs from gw_config)."""
    global svc_pub, agent_pub, ra_pub, env
    os.makedirs(WORK, exist_ok=True); os.chdir(WORK)
    for f in ('svc.sk', 'agent.sk', 'ra.sk', 'cluster.key'):
        if os.path.exists(f):
            os.remove(f)
    svc_pub = run(T, 'keygen', 'svc.sk'); agent_pub = run(T, 'keygen', 'agent.sk'); ra_pub = run(T, 'keygen', 'ra.sk'); run(T, 'keygen', 'cluster.key')
    subprocess.run(['rm', '-rf', 'shares'])  # aineb-tool never overwrites a secret file
    run(T, 'frost-split', '--key', 'ra.sk', '--out', 'shares', '--n', '3', '--t', '2')
    open('ra_admin.txt', 'w').write(ADMIN)
    # listen backlog 5 (the socketserver default) drops SYNs under steady load: the gateway then waits its 1 s
    # upstream connect timeout and answers 502 (seen in the soak: one 502 a minute at 25 req/s)
    ThreadingHTTPServer.request_queue_size = 512
    up = ThreadingHTTPServer((SELF, 9080), H); threading.Thread(target=up.serve_forever, daemon=True).start()

    env = {'vms': {n: {'ip': ip, 'zone': z, 'machine': 'e2-small'} for n, ip, z in RA}, 'gateways': {n: {'ip': ip, 'zone': z} for n, ip, z in GWS},
           'driver': 'aineb-gw (us-central1-a, e2-standard-2)', 'stale_ms': STALE_MS, 'binaries': 'release build, from the aineb image built on aineb-gw',
           'kernel': {n: sh(ip, 'uname -r')[1] for n, ip, _ in RA}, 'rtt_ms_from_driver': {n: ping(SELF, ip) for n, ip, _ in RA},
           'rtt_ms_between_nodes': {'ra1-ra2': ping(RA[0][1], RA[1][1]), 'ra1-ra3': ping(RA[0][1], RA[2][1]), 'ra2-ra3': ping(RA[1][1], RA[2][1])}}
    log('environment', json.dumps(env))

    # install binaries, keys and gateway configs on every host
    for i, (n, ip, _) in enumerate(RA):
        sh(ip, f'pkill -KILL -x {RA_PROCS}; iptables -F INPUT; iptables -F OUTPUT; tc qdisc del dev $(ip -o route get 10.20.0.1 | sed -n "s/.* dev \\([^ ]*\\).*/\\1/p") root 2>/dev/null; rm -rf {R}/state {R}/ra.log; mkdir -p {R}')
        push(ip, os.path.join(BIN, 'aineb-ra'), f'{R}/aineb-ra', '0755')
        if NEW_BIN:
            push(ip, NEW_BIN, f'{R}/aineb-ra-new', '0755')
        for f in ('ra.sk', 'cluster.key', 'ra_admin.txt'):
            push(ip, f, f'{R}/{f}')
        push(ip, f'shares/share-{i + 1}.json', f'{R}/share-{i + 1}.json')
    # every host on NTP time: an earlier run stopped mid clock-skew test leaves chrony stopped and the clock off
    for _, ip, _ in RA + GWS:
        unskew(ip)
    for g, (n, ip, _) in enumerate(GWS):
        d = f'{R}/{n}'
        sh(ip, f'kill -9 $(cat {d}/gw.pid 2>/dev/null) 2>/dev/null; rm -rf {d}; mkdir -p {d}')
        if os.path.exists(f'secrets-{n}'):
            subprocess.run(['rm', '-rf', f'secrets-{n}'])
        run(T, 'init-secrets', f'secrets-{n}')
        gw_admin_tok[g] = open(f'secrets-{n}/admin_token.txt').read().strip()
        gw_config(g, extra)
        for f in os.listdir(f'secrets-{n}'):
            push(ip, f'secrets-{n}/{f}', f'{d}/secrets/{f}')



if __name__ == '__main__':
    prepare()

    only = sys.argv[sys.argv.index('--only') + 1].split(',') if '--only' in sys.argv else None
    plan = [('setup', s_setup), ('propagation', s_propagation), ('sigkill', s_sigkill), ('crash', s_crash), ('partition_leader', s_partition_leader),
            ('partition_gateway', s_partition_gateway), ('no_quorum', s_no_quorum), ('clock', s_clock), ('netem', s_netem), ('restart_all', s_restart_all), ('rolling_upgrade', s_rolling), ('frost', s_frost)]
    try:
        for name, fn in plan:
            if only and name not in only and name != 'setup':
                continue
            log(f'---- {name}')
            try:
                fn()
            except Exception as e:
                check(name, f'scenario ran to completion', False, f'{type(e).__name__}: {e}')
            save()
    finally:
        for _, ip, _ in RA:
            heal(ip); netem_clear(ip)
        heal(GWS[1][1]); unskew(GWS[1][1])
        save()
        bad = [r for r in results if not r['ok']]
        log(f'{len(results)} checks, {len(bad)} failed; results in {RESULTS}')
