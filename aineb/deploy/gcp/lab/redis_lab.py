#!/usr/bin/env python3
"""Phase 22, test 2: the shared Redis nonce (replay) store across separate machines.

Redis 7 primary on aineb-ra3 (zone c) and a replica on aineb-ra2 (zone b), with a password and no persistence, like
the trial. Both gateways (zones a and b) share the store. The authority cluster from test 1 runs underneath. Faults are
real: Redis stopped and restarted, a gateway partitioned from Redis (iptables), netem delay on the Redis VM, and a
failover to the replica behind a moved address (DNAT on the gateway hosts, as a VIP or load balancer would do).

A replay is a byte-for-byte copy of a signed request: a small recording proxy captures what aineb-tool sends and the
driver resends it to either gateway.
Usage: python3 redis_lab.py      (needs what ra_cluster_lab.py needs; reuses its helpers)
"""
import os, socket, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ra_cluster_lab as L
from ra_cluster_lab import RA, GWS, SELF, R, check, log, sh, wait, stats, pct, http, call, health

L.RESULTS = os.environ.get('RESULTS', '/opt/aineb-lab/results/phase22_multivm_redis_results.json')
PRIMARY, REPLICA = RA[2][1], RA[1][1]
REDIS_PW = 'lab-redis-' + os.urandom(8).hex()
BLACKOUT, TIMEOUT_MS = 11, 300
VIP = PRIMARY  # the address the gateways are configured with; failover moves it (DNAT) to the replica


def redis_cfg():
    return {'nonce_store': {'kind': 'redis', 'addr': f'{VIP}:6379', 'password': REDIS_PW, 'prefix': 'aineb:lab:', 'blackout_secs': BLACKOUT, 'timeout_ms': TIMEOUT_MS}}


def redis_install():
    for ip, role in ((PRIMARY, 'primary'), (REPLICA, 'replica')):
        extra = f'replicaof {PRIMARY} 6379\nmasterauth {REDIS_PW}\n' if role == 'replica' else ''
        conf = (f'bind {ip}\nport 6379\nprotected-mode yes\nrequirepass {REDIS_PW}\nsave ""\nappendonly no\n'
                f'daemonize no\nsupervised systemd\ndir /var/lib/redis\n{extra}')
        sh(ip, 'command -v redis-server >/dev/null || (apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq redis-server) >/dev/null 2>&1; '
               f'printf %s {L.shlex.quote(conf)} > /etc/redis/redis.conf && chown redis:redis /etc/redis/redis.conf && chmod 640 /etc/redis/redis.conf && '
               'systemctl restart redis-server && systemctl is-active redis-server', timeout=240, check_rc=True)


DNAT = f'-d {PRIMARY} -p tcp --dport 6379 -j DNAT --to-destination {REPLICA}:6379'


def undnat():
    # delete only our rule: aineb-gw's nat table also holds Docker's rules
    for _, ip, _ in GWS:
        sh(ip, f'while iptables -t nat -D OUTPUT {DNAT} 2>/dev/null; do :; done; true')


def rcli(ip, *cmd):
    return sh(ip, 'REDISCLI_AUTH=' + REDIS_PW + f' redis-cli -h {ip} ' + ' '.join(cmd))[1]


# ---------------------------------------------------------------- capture and replay
class Recorder:
    """Listens on 127.0.0.1:port, forwards to target, keeps the bytes of the last request it saw."""

    def __init__(self, target, port=9555):
        self.target, self.port, self.last = target, port, None
        self.srv = socket.socket(); self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(('127.0.0.1', port)); self.srv.listen(16)
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            c, _ = self.srv.accept()
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        req = read_http(c)
        self.last = req
        try:
            u = socket.create_connection(self.target, timeout=5); u.sendall(req)
            resp = b''
            while True:
                b = u.recv(65536)
                if not b:
                    break
                resp += b
            c.sendall(resp); u.close()
        except OSError:
            pass  # capture only: nothing behind us
        finally:
            c.close()


def read_http(s):
    data = b''
    while b'\r\n\r\n' not in data:
        b = s.recv(65536)
        if not b:
            break
        data += b
    head, _, body = data.partition(b'\r\n\r\n')
    n = 0
    for line in head.split(b'\r\n'):
        if line.lower().startswith(b'content-length:'):
            n = int(line.split(b':')[1])
    while len(body) < n:
        body += s.recv(65536)
    return head + b'\r\n\r\n' + body


def send_raw(g, raw):
    """Resend recorded bytes to gateway g (Host header kept; the gateway checks the signature, not the Host)."""
    try:
        s = socket.create_connection((GWS[g][1], 9443), timeout=5); s.sendall(raw)
        out = b''
        while True:
            b = s.recv(65536)
            if not b:
                break
            out += b
        s.close()
        return int(out.split()[1]), out.split(b'\r\n\r\n', 1)[-1][:120].decode(errors='replace')
    except Exception as e:
        return 0, str(e)


rec = None


def capture(agent, path='/api/cap'):
    """Signed request through the recorder (to gateway A); returns (status, raw bytes)."""
    out = L.subprocess.run([L.T, 'request', '--sk', f'{L.WORK}/agent.sk', '--token', L.token(agent), '--gw-id', 'gw-lab', '--url', f'http://127.0.0.1:9555{path}'],
                           capture_output=True, text=True, timeout=10).stdout
    return (int(out.split()[1]) if out.startswith('HTTP') else 0), rec.last


def timed_calls(g, n, agent='lat'):
    xs, codes = [], {}
    for k in range(n):
        t0 = time.time(); c = call(g, agent, f'/api/l{k}'); xs.append((time.time() - t0) * 1000)
        codes[c] = codes.get(c, 0) + 1
        time.sleep(0.03)  # stay under the gateway's per-agent rate limit (50/s), or some answers are 429
    return xs, codes


# ================================================================ scenarios
def s_memory_contrast(S='contrast_memory_store'):
    st, raw = capture('contrast')
    a = send_raw(1, raw)
    check(S, 'control: with per-gateway memory stores, a request accepted by gateway A replays on gateway B', st == 200 and a[0] == 200, f'A {st}, replay on B {a}')
    xs, _ = timed_calls(0, 100)
    L.metrics['request_ms_memory_store_gwA'] = stats(xs)


def s_shared(S='shared_store'):
    st, raw = capture('shared')
    b = send_raw(1, raw); a = send_raw(0, raw)
    check(S, 'shared Redis store: a request accepted by gateway A is refused as a replay on gateway B (other machine)', st == 200 and b[0] == 401, f'A {st}, replay on B {b}')
    check(S, 'and refused on gateway A itself', a[0] == 401, a)
    xs, codes = timed_calls(0, 100)
    L.metrics['request_ms_redis_store_gwA_zone_a_redis_zone_c'] = stats(xs)
    ys, _ = timed_calls(1, 100)
    L.metrics['request_ms_redis_store_gwB_zone_b_redis_zone_c'] = stats(ys)
    check(S, 'cost of the shared store across zones (100 requests per gateway, client-side time)', codes.get(200) == 100,
          f"memory p50 {L.metrics['request_ms_memory_store_gwA']['p50']} ms; redis A p50 {pct(xs, .5)} p95 {pct(xs, .95)}; B p50 {pct(ys, .5)} p95 {pct(ys, .95)}")


def s_redis_down(S='redis_down_restart'):
    st, raw = capture('restart-victim')
    t0 = time.time(); sh(PRIMARY, 'systemctl stop redis-server')
    c0, c1 = call(0, 'down-a'), call(1, 'down-b')
    check(S, 'Redis stopped: both gateways refuse (503, fail closed), never allow', c0 == 503 and c1 == 503, [c0, c1])
    sh(PRIMARY, 'systemctl start redis-server'); t_up = time.time()
    seen = {}

    def both():
        for g in (0, 1):
            if g not in seen and call(g, f'up-{g}') == 200:
                seen[g] = time.time() - t_up
        return len(seen) == 2
    first = wait(both, BLACKOUT + 20, 0.25)
    gap = min(seen.values()) if seen else 0
    check(S, f'Redis back with a NEW run_id (all nonces lost): requests refused for the blackout ({BLACKOUT} s) on both gateways, then served',
          first is not None and gap >= BLACKOUT - 1, f'first 200 after Redis came back: A {seen.get(0, 0):.1f} s, B {seen.get(1, 0):.1f} s')
    r = send_raw(1, raw)
    check(S, 'a request captured before the restart cannot be replayed after the blackout (its proof has expired)', r[0] == 401, r)
    L.metrics[S] = {'redis_up_to_first_200_s': round(gap, 1)}


def s_partition(S='partition_gateway_redis'):
    ip = GWS[1][1]
    L.partition(ip, [PRIMARY])
    t0 = time.time(); c = call(1, 'part-b'); dt = (time.time() - t0) * 1000
    check(S, 'gateway B cut off from Redis: refuses (503) after about timeout_ms; gateway A unaffected', c == 503 and call(0, 'part-a') == 200, f'B {c} in {dt:.0f} ms')
    L.heal(ip)
    ok = wait(lambda: call(1, 'part-b2') == 200, 10, 0.2)
    check(S, 'healed: gateway B serves again at once (same Redis run_id, no blackout)', ok is not None)
    L.metrics[S] = {'refusal_ms_when_unreachable': round(dt)}


def s_netem(S='netem_redis'):
    for spec, expect, label in (('delay 100ms', 200, '100 ms (under timeout_ms 300)'), ('delay 400ms', 503, '400 ms (over timeout_ms 300)')):
        L.netem(PRIMARY, spec)
        try:
            xs, codes = timed_calls(0, 10, f'netem-{expect}')
        finally:
            L.netem_clear(PRIMARY)
        check(S, f'Redis VM delayed by {label}: gateway answers {expect}', codes.get(expect) == 10, f'{codes}, p50 {pct(xs, .5)} ms')
        L.metrics[f'{S} {label}'] = {'codes': codes, 'ms': stats(xs)}
    wait(lambda: call(0, 'netem-after') == 200, 10, 0.2)


def s_failover(S='failover_to_replica'):
    info = rcli(REPLICA, 'INFO', 'replication')
    check(S, 'the replica in zone b is in sync with the primary', 'master_link_status:up' in info, info.replace('\n', ' ')[:160])
    st, raw = capture('failover-victim')
    time.sleep(0.2)  # let the nonce replicate (asynchronously)
    t0 = time.time()
    sh(PRIMARY, 'systemctl kill -s KILL redis-server')                     # the primary dies
    rcli(REPLICA, 'REPLICAOF', 'NO', 'ONE')                                  # promoted (what Sentinel would do)
    for _, ip, _ in GWS:                                                     # the service address moves to the replica
        sh(ip, f'iptables -t nat -I OUTPUT {DNAT}', check_rc=True)
    c = call(0, 'fo-a')
    check(S, 'right after the failover the gateways refuse: new run_id, so the blackout starts (a nonce may not have replicated)', c == 503, c)
    first = wait(lambda: call(0, 'fo-a2') == 200 and call(1, 'fo-b2') == 200, BLACKOUT + 20, 0.25)
    check(S, 'after the blackout both gateways serve from the promoted replica', first is not None, f'{time.time() - t0:.1f} s after the primary died')
    r = send_raw(1, raw)
    check(S, 'a request accepted just before the failover cannot be replayed afterwards', r[0] == 401, r)
    L.metrics[S] = {'primary_death_to_service_s': round(time.time() - t0, 1)}
    undnat()
    sh(PRIMARY, 'systemctl start redis-server')


if __name__ == '__main__':
    L.prepare()
    L.env['redis'] = {'primary': f'aineb-ra3 {PRIMARY} us-central1-c', 'replica': f'aineb-ra2 {REPLICA} us-central1-b', 'blackout_secs': BLACKOUT, 'timeout_ms': TIMEOUT_MS,
                      'persistence': 'off (like the trial)'}
    redis_install()
    L.env['redis']['version'] = sh(PRIMARY, 'redis-server --version | cut -d" " -f3')[1]
    L.s_setup()
    rec = Recorder((GWS[0][1], 9443))
    try:
        log('---- contrast'); s_memory_contrast(); L.save()
        for g in (0, 1):
            L.gw_config(g, redis_cfg()); L.gw_kill(g); L.gw_start(g)
        check('setup', 'both gateways restarted on the shared Redis store', wait(lambda: health(0) == 200 and health(1) == 200, 30, 0.3) is not None)
        for name, fn in (('shared', s_shared), ('down', s_redis_down), ('partition', s_partition), ('netem', s_netem), ('failover', s_failover)):
            log(f'---- {name}')
            try:
                fn()
            except Exception as e:
                check(name, 'scenario ran to completion', False, f'{type(e).__name__}: {e}')
            L.save()
    finally:
        undnat(); L.heal(GWS[1][1])
        L.netem_clear(PRIMARY)
        L.save()
        bad = [r for r in L.results if not r['ok']]
        log(f'{len(L.results)} checks, {len(bad)} failed; results in {L.RESULTS}')
