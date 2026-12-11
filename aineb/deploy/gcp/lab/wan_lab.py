#!/usr/bin/env python3
"""Phase 22, test 3: the authority cluster and a gateway across a real WAN (us-central1 <-> asia-south1 Mumbai).

The cluster is aineb-ra1 (us-central1-a), aineb-ra2 (us-central1-b) and aineb-ra4 (asia-south1-a, Mumbai). Gateway A
is in us-central1-a and gateway M in Mumbai; both point at all three nodes. Every packet between the regions crosses
Google's backbone (about 220 ms round trip). Faults: real WAN latency, a leader in the other region, losing the
local majority, a regional partition, heartbeats delayed past stale_ms (tc filters on the nodes' egress to gateway M
only), and a rolling restart of every node under continuous traffic.
Usage: python3 wan_lab.py      (needs what ra_cluster_lab.py needs; reuses its helpers)
"""
import os, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ra_cluster_lab as L
from ra_cluster_lab import check, log, sh, wait, stats, pct, call, health, ra_status, ra_kill, ra_start, wait_leader, converged, revoke_anywhere, enforced_ms, token

L.RESULTS = os.environ.get('RESULTS', '/opt/aineb-lab/results/phase22_multivm_wan_results.json')
L.RA = [('aineb-ra1', '10.20.0.31', 'us-central1-a'), ('aineb-ra2', '10.20.0.32', 'us-central1-b'), ('aineb-ra4', '10.21.0.31', 'asia-south1-a (Mumbai)')]
L.GWS = [('gwA', L.SELF, 'us-central1-a'), ('gwM', '10.21.0.11', 'asia-south1-a (Mumbai)')]
MUM = 2          # index of the Mumbai node
RTT = int(os.environ.get('PEER_RTT_MS', '300'))  # 0 = the LAN timings (how test 3 first ran, and failed)
if RTT:
    L.RA_ARGS = f' --peer-rtt-ms {RTT}'
    # a WAN election can take up to 12 x RTT: gateways must not fence during a normal failover
    L.STALE_MS = max(L.STALE_MS, 12 * RTT + 2500)
GWM = L.GWS[1][1]


def delay_to(ip, dst, spec):
    """netem only on ip's packets to dst (a prio qdisc whose third band is netem, selected by a u32 filter)."""
    d = L.iface(ip)
    sh(ip, f'tc qdisc del dev {d} root 2>/dev/null; tc qdisc add dev {d} root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 && tc qdisc add dev {d} parent 1:3 handle 30: netem {spec} && '
           f'tc filter add dev {d} protocol ip parent 1:0 prio 3 u32 match ip dst {dst}/32 flowid 1:3', check_rc=True)


def acks(n, tag):
    xs = []
    for k in range(n):
        v = f'{tag}-{k}-{os.urandom(3).hex()}'; token(v)
        e, ms = revoke_anywhere(v, 30)
        if e is not None:
            xs.append(ms)
    return xs


def s_wan_propagation():
    L.s_propagation('wan_propagation', 15)
    m = L.metrics['wan_propagation']
    check('wan_propagation', 'the Mumbai gateway enforces within one WAN round trip of the acknowledgement (measured from us-central1: includes a request round trip)',
          (m['ack_to_enforced_ms_gwM']['p95'] or 1e9) < 1000, m)


def s_local_majority_lost(S='us_node_down'):
    l = wait_leader(20)
    if l == MUM:
        check(S, 'precondition: leader in us-central1', False, 'leader is the Mumbai node'); return
    base = acks(10, f'{S}-base')
    other = 1 - l  # the other US node
    ra_kill(other)
    slow = acks(10, f'{S}-wan')
    v = f'{S}-v-{os.urandom(3).hex()}'; token(v); revoke_anywhere(v, 30); a, b = enforced_ms(v, time.time(), 15)
    L.metrics[S] = {'ack_ms_us_majority': stats(base), 'ack_ms_needing_mumbai': stats(slow)}
    check(S, 'one us-central1 node down: every revocation now needs the Mumbai node to commit, and still commits and is enforced on both gateways',
          len(slow) == 10 and a is not None and b is not None, f'ack p50 {pct(base, .5)} ms with the US majority -> {pct(slow, .5)} ms (p95 {pct(slow, .95)}) across the WAN')
    check(S, 'gateways stayed healthy', health(0) == 200 and health(1) == 200)
    ra_start(other)
    check(S, 'the US node restarts and catches up', wait(converged, 40, 0.3) is not None)


def s_leader_in_mumbai(S='leader_in_mumbai'):
    for attempt in range(10):
        l = wait_leader(30)
        if l == MUM:
            break
        ra_kill(l); wait(lambda: L.ready_leader() not in (None, l), 20, 0.2); ra_start(l); wait(converged, 40, 0.3)
    l = wait_leader(30)
    check(S, 'leadership moved to the Mumbai node (by killing US leaders)', l == MUM, f'leader node {l is not None and l + 1} after {attempt + 1} attempt(s)')
    if l != MUM:
        return
    xs = acks(10, S)
    v = f'{S}-v-{os.urandom(3).hex()}'; token(v); revoke_anywhere(v, 30); a, b = enforced_ms(v, time.time(), 15)
    L.metrics[S] = {'ack_ms_from_us_driver': stats(xs), 'enforced_after_ack_ms': [a and round(a), b and round(b)]}
    check(S, 'with the leader in Mumbai, US clients still get revocations acknowledged and enforced on both gateways',
          len(xs) == 10 and a is not None and b is not None, f'ack p50 {pct(xs, .5)} ms p95 {pct(xs, .95)} ms; enforced A {a and round(a)} / M {b and round(b)} ms after ack')
    check(S, 'heartbeats signed in Mumbai keep the us-central1 gateway healthy', health(0) == 200)
    # hand leadership back to us-central1 for the remaining scenarios
    ra_kill(MUM); wait(lambda: L.ready_leader() not in (None, MUM), 30, 0.2); ra_start(MUM); wait(converged, 40, 0.3)


def us_leader():
    for _ in range(6):
        l = wait_leader(30)
        if l is not None and l != MUM:
            return l
        ra_kill(MUM); wait(lambda: L.ready_leader() not in (None, MUM), 30, 0.2); ra_start(MUM); wait(converged, 40, 0.3)
    return wait_leader(30)


def s_region_partition(S='region_partition'):
    l = us_leader()
    check(S, 'precondition: the leader is in us-central1', l is not None and l != MUM, f'leader node {l is not None and l + 1}')
    us_nodes = [L.RA[0][1], L.RA[1][1]]
    v = f'{S}-{os.urandom(3).hex()}'; token(v)
    check(S, 'before: the victim is served in Mumbai', call(1, v) == 200)
    ts = time.time()
    for ip in (L.RA[MUM][1], GWM):
        L.partition(ip, us_nodes)  # Mumbai loses the us-central1 nodes (the driver path stays up)
    t0 = time.time()  # both cuts in place (each SSH command to Mumbai takes about a second)
    samples = []

    def fenced():
        c, j = L.http(f'http://{GWM}:9444/v1/checks', tok=L.gw_admin_tok[1], timeout=3)
        rev = next((x for x in (j.get('checks') or []) if x.get('id') == 'revocation' or x.get('name') == 'revocation'), j)
        samples.append((round(time.time() - t0, 1), str(rev)[:160]))
        return health(1) == 503
    f = wait(fenced, 25, 0.5)
    fence = (time.time() - t0) * 1000
    L.metrics['region_partition_samples'] = samples[::2][:30]
    L.metrics['region_partition_cut_ms'] = round((t0 - ts) * 1000)
    check(S, 'Mumbai cut off from the us-central1 majority: the Mumbai gateway fences (its local node is a minority and signs nothing)',
          f is not None and fence < L.STALE_MS + 2000, f'{fence:.0f} ms')
    xs = acks(5, f'{S}-us')
    e, _ = revoke_anywhere(v, 20)
    check(S, 'the us-central1 majority keeps acknowledging; the US gateway enforces at once', len(xs) == 5 and e is not None and wait(lambda: call(0, v) == 401, 2, 0.02) is not None,
          f'ack p50 {pct(xs, .5)} ms')
    t1 = time.time()
    for ip in (L.RA[MUM][1], GWM):
        L.heal(ip)
    r = wait(lambda: health(1) == 200, 30, 0.1)
    check(S, 'healed: the Mumbai gateway reopens and enforces what it missed before serving', r is not None and call(1, v) == 401, f'{(time.time() - t1) * 1000:.0f} ms')
    check(S, 'the Mumbai node catches up', wait(converged, 40, 0.3) is not None)
    L.metrics[S] = {'partition_to_fenced_ms': round(fence), 'heal_to_open_ms': round((time.time() - t1) * 1000)}


def s_slow_heartbeats(S='heartbeats_delayed'):
    for ms, expect in ((1000, 200), (L.STALE_MS + 1500, 503)):
        for _, ip, _ in L.RA:
            delay_to(ip, GWM, f'delay {ms}ms')
        try:
            f = wait(lambda: health(1) == 503, L.STALE_MS / 1000 + 8, 0.1)
            got = 503 if f else health(1)
            extra = ''
            if expect == 200:
                v = f'{S}-{os.urandom(3).hex()}'; token(v); revoke_anywhere(v, 20); a, b = enforced_ms(v, time.time(), 15)
                extra = f'; revocation enforced in Mumbai {b and round(b)} ms after ack'
                L.metrics[f'{S} {ms} ms'] = {'enforced_after_ack_ms_mumbai': b and round(b)}
            check(S, f"authority traffic to the Mumbai gateway delayed {ms} ms (stale_ms {L.STALE_MS}): {'stays open' if expect == 200 else 'fences (fail closed)'}",
                  got == expect and call(0, 'hb-a') == 200, f'Mumbai health {got}{extra}')
        finally:
            for _, ip, _ in L.RA:
                L.netem_clear(ip)
        wait(lambda: health(1) == 200, 30, 0.2)


if __name__ == '__main__':
    L.prepare()
    L.env['regions'] = 'us-central1 (ra1 zone a, ra2 zone b, gateway A, driver) and asia-south1-a Mumbai (ra4, gateway M); upstream service in us-central1'
    L.env['rtt_ms_us_to_mumbai'] = L.ping(L.SELF, L.RA[MUM][1])
    log('rtt us->mumbai', L.env['rtt_ms_us_to_mumbai'])
    try:
        for name, fn in (('setup', L.s_setup), ('wan_propagation', s_wan_propagation), ('us_node_down', s_local_majority_lost), ('leader_in_mumbai', s_leader_in_mumbai),
                         ('region_partition', s_region_partition), ('heartbeats_delayed', s_slow_heartbeats), ('rolling_restart', lambda: L.s_rolling('rolling_restart', upgrade=False))):
            log(f'---- {name}')
            try:
                fn()
            except Exception as e:
                check(name, 'scenario ran to completion', False, f'{type(e).__name__}: {e}')
            L.save()
    finally:
        for _, ip, _ in L.RA:
            L.heal(ip); L.netem_clear(ip)
        L.heal(GWM)
        L.save()
        bad = [r for r in L.results if not r['ok']]
        log(f'{len(L.results)} checks, {len(bad)} failed; results in {L.RESULTS}')
