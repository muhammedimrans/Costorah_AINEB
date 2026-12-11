#!/usr/bin/env python3
"""Phase 22, test 7: soak. Steady traffic, revocations and periodic faults for hours, on the final build.

Runs on aineb-gw (systemd unit, survives the operator going away). It uses the core lab:
  - the authority cluster on aineb-ra1..3
  - gateway A (aineb-gw) and gateway B (aineb-gw2), on the shared Redis replay store (aineb-ra3)
  - aineb-hostd on aineb-laptop, which is only observed

Every minute:
  - each gateway gets a minute of signed traffic at RATE requests/s (`aineb-tool load --rate`, fresh passes)
  - every process's memory, file descriptors and threads are sampled; so are disk use, Redis memory, gateway
    counters and the cluster's state
Every 30 s: a new agent is revoked. The acknowledgement and the enforcement on both gateways are measured.
Every 10 min: earlier revocations are re-checked; a revoked agent must never be served again.
Gateway health is sampled every 5 s.
Faults: the leader is SIGKILLed every hour, a gateway is restarted every 4 h, and Redis is restarted every 6 h.
Each fault opens a window of 30 s (90 s for Redis); errors inside a window are reported but not counted as failures.

Output: /opt/aineb-lab/soak/series.jsonl (every sample) and RESULTS (checks and summary). The checks are rewritten
every 10 minutes, so a partial run still has results. Stop early with: touch /opt/aineb-lab/soak/stop
Usage: HOURS=24 RATE=25 python3 soak_lab.py
"""
import json, os, random, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ra_cluster_lab as L
import redis_lab as RL
from ra_cluster_lab import check, log, sh, wait, stats, pct, call, health, ra_status, ra_kill, ra_start, wait_leader, converged, revoke_anywhere, token

L.RESULTS = os.environ.get('RESULTS', '/opt/aineb-lab/results/phase22_soak_results.json')
HOURS = float(os.environ.get('HOURS', '24'))
RATE = float(os.environ.get('RATE', '25'))
D = '/opt/aineb-lab/soak'
os.makedirs(D, exist_ok=True)
SERIES = open(f'{D}/series.jsonl', 'a', buffering=1)
END = time.time() + HOURS * 3600
stop = threading.Event()
lock = threading.Lock()
faults = []          # (start, end, what)
revs = []            # dicts: subject, t, ack_ms, enf_a, enf_b, in_fault
loads = []           # per-minute load summaries
health_bad = []      # (t, gateway, code, in_fault)
recheck = []         # (t, subject, codes)
LAPTOP = '10.20.0.20'


def now():
    return time.time()


def in_fault(t, pad=0):
    return any(a - pad <= t <= b + pad for a, b, _ in faults)


def emit(kind, **kw):
    SERIES.write(json.dumps({'t': round(now(), 1), 'kind': kind, **kw}) + '\n')


def fault(what, secs, fn):
    t0 = now()
    with lock:
        faults.append((t0, t0 + secs, what))
    log('FAULT', what)
    try:
        fn()
    except Exception as e:
        log('fault error', what, e)
    emit('fault', what=what, secs=secs)


# ---------------------------------------------------------------- loops
def loop_traffic():
    n = 0
    while not stop.is_set() and now() < END:
        n += 1
        t0 = now()
        out = {}

        def one(g):
            name = L.GWS[g][0]
            f = f'{D}/tokens-{name}.txt'
            open(f, 'w').write('\n'.join(L.token(f'soak-{name}-{n}-{i}') for i in range(4)) + '\n')
            try:
                r = subprocess.run([f'{L.BIN}/aineb-tool', 'load', '--sk', f'{L.WORK}/agent.sk', '--tokens', f, '--gw-id', 'gw-lab',
                                    '--url', f'http://{L.GWS[g][1]}:9443/api/soak', '--conns', '4', '--secs', '55', '--rate', str(RATE)],
                                   capture_output=True, text=True, timeout=90)
                out[name] = json.loads(r.stdout.strip().splitlines()[-1])
            except Exception as e:
                out[name] = {'error': str(e)}
        th = [threading.Thread(target=one, args=(g,)) for g in (0, 1)]
        [t.start() for t in th]; [t.join() for t in th]
        rec = {'t0': t0, 't1': now(), 'fault': in_fault(t0, 0) or in_fault(now(), 0) or any(t0 <= a <= now() for a, _, _ in faults), 'gw': out}
        with lock:
            loads.append(rec)
        emit('load', **rec)
        stop.wait(max(0, 60 - (now() - t0)))


def loop_revoke():
    k = 0
    while not stop.is_set() and now() < END:
        k += 1
        t0 = now()
        v = f'soak-victim-{k}-{os.urandom(2).hex()}'
        token(v)
        served = call(0, v) == 200 and call(1, v) == 200
        e, ms = revoke_anywhere(v, 20)
        t_ack = now()
        a, b = L.enforced_ms(v, t_ack, 5) if e is not None else (None, None)
        rec = {'subject': v, 't': t0, 'served_before': served, 'acked': e is not None, 'ack_ms': ms and round(ms, 1),
               'enf_a': a and round(a, 1), 'enf_b': b and round(b, 1), 'fault': in_fault(t0, 5)}
        with lock:
            revs.append(rec)
        emit('revoke', **rec)
        stop.wait(max(0, 30 - (now() - t0)))


def loop_recheck():
    while not stop.wait(600) and now() < END:
        with lock:
            pool = [r['subject'] for r in revs if r['acked']]
        for v in random.sample(pool, min(10, len(pool))):
            codes = (call(0, v), call(1, v))
            with lock:
                recheck.append((now(), v, codes))
            emit('recheck', subject=v, codes=codes)


def loop_health():
    while not stop.wait(5) and now() < END:
        for g in (0, 1):
            c = health(g)
            if c != 200:
                t = now()
                with lock:
                    health_bad.append((t, g, c, in_fault(t, 10)))
                emit('health', gw=L.GWS[g][0], code=c, fault=in_fault(t, 10))


# lab gateways by command line: on aineb-gw the trial's own gateway container is also an "aineb-gateway" process
PROCS = "for n in aineb-ra aineb-gateway redis-server aineb-hostd; do if [ $n = aineb-gateway ]; then ps=$(pgrep -f '^/opt/aineb-lab/aineb-gateway'); " \
        "else ps=$(pgrep -x $n); fi; for p in $ps; do " \
        "echo \"$n $p $(awk '/VmRSS/{print $2}' /proc/$p/status) $(ls /proc/$p/fd | wc -l) $(awk '/Threads/{print $2}' /proc/$p/status)\"; done; done; " \
        "echo disk $(df --output=used -k /opt | tail -1); du -sk /opt/aineb-lab 2>/dev/null | awk '{print \"lab \" $1}'"


def proc_sample(ip):
    rc, out = sh(ip, PROCS, timeout=20)
    r = {}
    for line in out.splitlines():
        f = line.split()
        if f and f[0] in ('aineb-ra', 'aineb-gateway', 'redis-server', 'aineb-hostd') and len(f) == 5:
            r.setdefault(f[0], []).append({'pid': int(f[1]), 'rss_kb': int(f[2]), 'fds': int(f[3]), 'threads': int(f[4])})
        elif f and f[0] in ('disk', 'lab') and len(f) == 2:
            r[f[0] + '_kb'] = int(f[1])
    return r


def loop_resources():
    hosts = {'aineb-gw': L.SELF, 'aineb-gw2': L.GWS[1][1], 'aineb-ra1': L.RA[0][1], 'aineb-ra2': L.RA[1][1], 'aineb-ra3': L.RA[2][1], 'aineb-laptop': LAPTOP}
    while now() < END and not stop.is_set():
        t0 = now()
        s = {h: proc_sample(ip) for h, ip in hosts.items()}
        s['redis'] = {k: v for k, v in (l.split(':', 1) for l in RL.rcli(RL.PRIMARY, 'INFO', 'memory').splitlines() + RL.rcli(RL.PRIMARY, 'INFO', 'keyspace').splitlines() if ':' in l)
                      if k in ('used_memory', 'used_memory_peak', 'db0')}
        s['gw_metrics'] = {L.GWS[g][0]: {k: v for k, v in L.http(f'http://{L.GWS[g][1]}:9444/metrics', tok=L.gw_admin_tok[g])[1].items()
                                         if k in ('requests', 'allowed', 'auth_fail', 'fenced', 'store_unavailable', 'open_connections', 'rate_limited', 'upstream_err')} for g in (0, 1)}
        s['ra'] = [{k: ra_status(i).get(k) for k in ('role', 'term', 'commit')} for i in range(3)]
        emit('resources', **s)
        stop.wait(max(0, 60 - (now() - t0)))


def loop_faults():
    start = now()
    done = set()
    while not stop.wait(20) and now() < END:
        h = (now() - start) / 3600
        hour = int(h)
        if hour >= 1 and ('leader', hour) not in done:
            done.add(('leader', hour))
            def kill_leader():
                l = wait_leader(20)
                ra_kill(l); time.sleep(3); ra_start(l)
            fault(f'leader SIGKILL (hour {hour})', 30, kill_leader)
        if hour >= 2 and hour % 4 == 2 and ('gw', hour) not in done:
            done.add(('gw', hour))
            g = (hour // 4) % 2
            fault(f'gateway {L.GWS[g][0]} restart (hour {hour})', 30, lambda: (L.gw_kill(g), time.sleep(2), L.gw_start(g)))
        if hour >= 3 and hour % 6 == 3 and ('redis', hour) not in done:
            done.add(('redis', hour))
            fault(f'Redis restart (hour {hour})', 90, lambda: sh(RL.PRIMARY, 'systemctl restart redis-server'))


# ---------------------------------------------------------------- evaluation
def rss_series(host_proc):
    """[(t, rss_kb)] of the first process of that name on that host, from the series file."""
    out = []
    for line in open(f'{D}/series.jsonl'):
        r = json.loads(line)
        if r['kind'] == 'resources':
            h, p = host_proc
            ps = r.get(h, {}).get(p) or []
            if ps:
                out.append((r['t'], sum(x['rss_kb'] for x in ps), sum(x['fds'] for x in ps)))
    return out


def evaluate(final=False):
    L.results.clear()
    S = 'soak'
    with lock:
        R, LO, HB, RC, F = list(revs), list(loads), list(health_bad), list(recheck), list(faults)
    el = (min(now(), END) - T0) / 3600
    L.metrics['soak'] = {'hours_planned': HOURS, 'hours_run': round(el, 2), 'rate_per_gateway': RATE, 'faults': [(round((a - T0) / 3600, 2), w) for a, _, w in F]}
    clean = [r for r in R if not r['fault']]
    acked = [r for r in clean if r['acked']]
    miss = [r for r in acked if r['enf_a'] is None or r['enf_b'] is None or r['enf_a'] > 2000 or r['enf_b'] > 2000]
    L.metrics['revocations'] = {'total': len(R), 'outside_faults': len(clean), 'acked': len(acked), 'ack_ms': stats([r['ack_ms'] for r in acked if r['ack_ms']]),
                                'enforced_ms_A': stats([r['enf_a'] for r in acked if r['enf_a']]), 'enforced_ms_B': stats([r['enf_b'] for r in acked if r['enf_b']])}
    check(S, f'{len(clean)} revocations outside fault windows (one every 30 s): every one acknowledged and enforced on both gateways within 2 s',
          len(clean) > 0 and len(acked) == len(clean) and not miss, f"{len(acked)}/{len(clean)} acknowledged, {len(miss)} late or missing; ack p50 {L.metrics['revocations']['ack_ms']['p50']} ms")
    served = [x for x in RC if 200 in x[2]]
    check(S, f'{len(RC)} re-checks of earlier revocations: a revoked agent was never served again', not served, served[:5])
    tot = bad = bad_f = 0
    p99s = []
    for l in LO:
        for g, r in l['gw'].items():
            n = r.get('responses', 0) + sum((r.get('errors') or {}).values())
            b = n - (r.get('codes') or {}).get('200', 0)
            if l['fault']:
                bad_f += b
            else:
                tot += n; bad += b
                if r.get('p99_ms'):
                    p99s.append((l['t0'], r['p99_ms']))
    L.metrics['traffic'] = {'requests_outside_faults': tot, 'failed_outside_faults': bad, 'failed_inside_fault_windows': bad_f, 'minutes': len(LO)}
    check(S, f'steady traffic on both gateways ({2 * RATE:.0f} req/s in all): failures outside fault windows under 0.01%',
          tot > 0 and bad <= max(0, tot * 0.0001), f'{bad} of {tot} ({bad / max(1, tot):.4%}); {bad_f} inside fault windows')
    hb = [x for x in HB if not x[3]]
    check(S, 'gateways never unhealthy outside fault windows (sampled every 5 s)', not hb, hb[:5])
    if len(p99s) > 120:
        first = [x[1] for x in p99s if x[0] < T0 + 3600]; last = [x[1] for x in p99s if x[0] > min(now(), END) - 3600]
        a, b = statistics_median(first), statistics_median(last)
        L.metrics['latency_p99_ms_median_first_vs_last_hour'] = [a, b]
        check(S, 'p99 latency stable: median of the last hour within 2x of the first hour', b <= 2 * a + 2, f'{a} -> {b} ms')
    grow = {}
    for hp in (('aineb-gw', 'aineb-gateway'), ('aineb-gw2', 'aineb-gateway'), ('aineb-ra1', 'aineb-ra'), ('aineb-ra2', 'aineb-ra'), ('aineb-ra3', 'aineb-ra'),
               ('aineb-ra3', 'redis-server'), ('aineb-laptop', 'aineb-hostd')):
        s = [x for x in rss_series(hp) if x[0] > T0 + 3600]  # after one hour of warm-up
        if len(s) > 30:
            # least-squares slope of RSS over time, MB per hour
            n = len(s); mt = sum(x[0] for x in s) / n; mr = sum(x[1] for x in s) / n
            den = sum((x[0] - mt) ** 2 for x in s) or 1
            slope = sum((x[0] - mt) * (x[1] - mr) for x in s) / den * 3600 / 1024
            grow[f'{hp[0]}/{hp[1]}'] = {'rss_mb_first': round(s[0][1] / 1024, 1), 'rss_mb_last': round(s[-1][1] / 1024, 1), 'slope_mb_per_h': round(slope, 2),
                                        'fds_first': s[0][2], 'fds_last': s[-1][2], 'fds_max': max(x[2] for x in s)}
    L.metrics['memory_after_warmup'] = grow
    if grow:
        # restarts (faults) reset a process's memory, so judge the trend, and the level against the first post-warm-up sample
        leak = {k: v for k, v in grow.items() if v['slope_mb_per_h'] > 2.0 and v['rss_mb_last'] > 1.5 * v['rss_mb_first'] + 5}
        check(S, 'no memory growth trend after warm-up (slope under 2 MB/h, or the last sample within 1.5x of the first)', not leak, leak or 'all flat')
        fd = {k: v for k, v in grow.items() if v['fds_max'] > 2 * max(v['fds_first'], 16)}
        check(S, 'file descriptors stable (never more than twice the first post-warm-up count)', not fd, fd or 'stable')
    if final:
        check(S, 'the soak ran for the planned time', el >= HOURS * 0.98, f'{el:.2f} of {HOURS} h')
    L.save()


def statistics_median(xs):
    xs = sorted(xs)
    return xs[len(xs) // 2] if xs else 0


if __name__ == '__main__':
    L.prepare()
    L.s_setup()
    RL.redis_install()
    for g in (0, 1):
        L.gw_kill(g); L.gw_config(g, RL.redis_cfg()); L.gw_start(g)
    wait(lambda: health(0) == 200 and health(1) == 200, 30, 0.3)
    L.results.clear()
    T0 = now(); END = T0 + HOURS * 3600
    L.env['soak'] = {'hours': HOURS, 'rate_per_gateway_req_s': RATE, 'started': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(T0))}
    log('soak started for', HOURS, 'h')
    th = [threading.Thread(target=f, daemon=True) for f in (loop_traffic, loop_revoke, loop_recheck, loop_health, loop_resources, loop_faults)]
    [t.start() for t in th]
    try:
        while now() < END:
            if os.path.exists(f'{D}/stop'):
                log('stop file: ending early'); break
            time.sleep(min(600, max(1, END - now())))
            evaluate()
            log('checkpoint', json.dumps({k: L.metrics.get(k) for k in ('traffic', 'revocations')})[:400])
    finally:
        stop.set()
        time.sleep(5)
        evaluate(final=True)
        bad = [r for r in L.results if not r['ok']]
        log(f'{len(L.results)} checks, {len(bad)} failed; results in {L.RESULTS}')
