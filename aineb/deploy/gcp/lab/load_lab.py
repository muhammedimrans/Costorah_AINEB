#!/usr/bin/env python3
"""Phase 22, test 4: capacity with a release build, two gateways behind a Google Cloud internal load balancer.

Gateways aineb-gwl1 (us-central1-a) and aineb-gwl2 (us-central1-b), e2-standard-2, each with a local nginx as the
protected service, sharing the Redis replay store (aineb-ra3) and the authority cluster (aineb-ra1..3). The load
balancer (internal passthrough, 10.20.0.70:9443, TCP health check every 2 s) spreads connections. The load generator
is aineb-load (e2-standard-4, zone a) running `aineb-tool load`: closed loop, one pass per connection, a fresh
signature and a new TCP connection per request (the most expensive pattern for the gateway).
Every request is fully checked: pass signature, proof of possession, replay check in Redis, revocation state, route,
audit append. per_agent_rps is off for the capacity runs (each connection is its own agent anyway).
Usage: python3 load_lab.py
"""
import json, os, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ra_cluster_lab as L
import redis_lab as RL
from ra_cluster_lab import check, log, sh, push, wait, health

L.RESULTS = os.environ.get('RESULTS', '/opt/aineb-lab/results/phase22_load_results.json')
L.GWS = [('gwL1', '10.20.0.61', 'us-central1-a'), ('gwL2', '10.20.0.62', 'us-central1-b')]
LOADER = '10.20.0.60'
VIP = '10.20.0.70'
TOOL = os.environ.get('NEW_TOOL', '/opt/aineb-lab/target/release/aineb-tool')
SECS = int(os.environ.get('LOAD_SECS', '20'))
NGINX = ("server { listen 127.0.0.1:8081; access_log off; location / { default_type application/json; return 200 '{\"ok\":true}'; } }")


def setup_upstreams():
    for _, ip, _ in L.GWS:
        open('/tmp/aineb-up.conf', 'w').write(NGINX + '\n')
        rc, out = sh(ip, 'command -v nginx >/dev/null || (apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq nginx-light) >/dev/null 2>&1; '
                         'rm -f /etc/nginx/sites-enabled/default; echo ok', timeout=300)
        push(ip, '/tmp/aineb-up.conf', '/etc/nginx/conf.d/aineb-up.conf', '0644')
        sh(ip, 'systemctl restart nginx && curl -s http://127.0.0.1:8081/', check_rc=True)
        sh(ip, 'sysctl -qw net.ipv4.ip_local_port_range="10000 65000" net.ipv4.tcp_tw_reuse=1 net.core.somaxconn=4096; true')
    sh(LOADER, 'sysctl -qw net.ipv4.ip_local_port_range="10000 65000" net.ipv4.tcp_tw_reuse=1; true')


def tokens(n, tag):
    f = f'/tmp/tokens-{tag}.txt'
    open(f, 'w').write('\n'.join(L.token(f'load-{tag}-{i}') for i in range(n)) + '\n')
    push(LOADER, f, '/opt/aineb-lab/tokens.txt', '0600')


def load(target, conns, secs=SECS, tag='x'):
    tokens(conns, f'{tag}{conns}')
    rc, out = sh(LOADER, f'/opt/aineb-lab/aineb-tool load --sk /opt/aineb-lab/agent.sk --tokens /opt/aineb-lab/tokens.txt --gw-id gw-lab '
                         f'--url http://{target}:9443/api/load --conns {conns} --secs {secs}', timeout=secs + 60)
    try:
        return json.loads(out.strip().splitlines()[-1])
    except Exception:
        return {'error': out[-300:]}


def gw_requests(g):
    c, j = L.http(f'http://{L.GWS[g][1]}:9444/metrics', tok=L.gw_admin_tok[g])
    return j.get('requests', 0)


def loadavg(ip):
    return sh(ip, 'cut -d" " -f1-3 /proc/loadavg')[1]


def run():
    S = 'setup'
    setup_upstreams()
    push(LOADER, TOOL, '/opt/aineb-lab/aineb-tool', '0755')
    push(LOADER, f'{L.WORK}/agent.sk', '/opt/aineb-lab/agent.sk', '0600')
    for g in (0, 1):
        L.gw_kill(g)
        # an internal passthrough load balancer delivers packets still addressed to the VIP: listen on every address
        L.gw_config(g, {**RL.redis_cfg(), 'upstream': '127.0.0.1:8081', 'listen': '0.0.0.0:9443', 'limits': {'per_agent_rps': 0, 'max_conns': 4096}})
        L.gw_start(g)
    check(S, 'both load-test gateways healthy on the shared Redis store, local nginx upstream', wait(lambda: health(0) == 200 and health(1) == 200, 30, 0.3) is not None)
    wait(lambda: sh(LOADER, f'curl -s -o /dev/null -w "%{{http_code}}" http://{VIP}:9443/api/x')[1].strip() == '401', 90, 3)  # health checks pass first
    rc, out = sh(LOADER, f'curl -s -o /dev/null -w "%{{http_code}}" http://{VIP}:9443/api/x')
    check(S, 'the load balancer address answers (an unsigned request is refused by a gateway behind it: 401)', out.strip() == '401', out)

    S = 'single_gateway'
    for conns in (8, 32, 64):
        r = load(L.GWS[0][1], conns, tag='direct'); L.metrics[f'direct_gwL1_{conns}_conns'] = r
        check(S, f'one gateway (e2-standard-2), {conns} connections: every response 200', r.get('codes', {}).get('200', 0) == r.get('responses', -1) and r.get('responses', 0) > 0,
              f"{r.get('rps')} req/s, p50 {r.get('p50_ms')} ms, p99 {r.get('p99_ms')} ms, errors {r.get('errors')}; gateway load {loadavg(L.GWS[0][1])}")

    S = 'load_balanced'
    for conns in (32, 64, 128):
        a0, b0 = gw_requests(0), gw_requests(1)
        r = load(VIP, conns, tag='lb'); L.metrics[f'lb_{conns}_conns'] = r
        a1, b1 = gw_requests(0), gw_requests(1)
        share = (a1 - a0) / max(1, (a1 - a0) + (b1 - b0))
        r['share_gwL1'] = round(share, 2)
        check(S, f'two gateways behind the load balancer, {conns} connections: every response 200, both gateways used',
              r.get('codes', {}).get('200', 0) == r.get('responses', -1) and 0.2 < share < 0.8,
              f"{r.get('rps')} req/s, p50 {r.get('p50_ms')} ms, p99 {r.get('p99_ms')} ms; gwL1 share {share:.0%}; errors {r.get('errors')}")

    S = 'failover_under_load'
    conns, secs = 32, 40
    tokens(conns, 'fo')
    out = {}

    def bg():
        rc, o = sh(LOADER, f'/opt/aineb-lab/aineb-tool load --sk /opt/aineb-lab/agent.sk --tokens /opt/aineb-lab/tokens.txt --gw-id gw-lab '
                           f'--url http://{VIP}:9443/api/fo --conns {conns} --secs {secs}', timeout=secs + 60)
        out['r'] = o
    th = threading.Thread(target=bg); th.start()
    time.sleep(10); t_kill = time.time(); L.gw_kill(1)
    time.sleep(15); L.gw_start(1)
    th.join()
    try:
        r = json.loads(out['r'].strip().splitlines()[-1])
    except Exception:
        r = {'error': out.get('r', '')[-300:]}
    L.metrics['failover_under_load'] = r
    bad = sum(r.get('errors', {}).values()) + sum(v for k, v in r.get('codes', {}).items() if k != '200')
    total = r.get('responses', 0) + sum(r.get('errors', {}).values())
    check(S, f'gateway gwL2 killed 10 s into a {secs} s run ({conns} connections) and restarted 15 s later: service continued through gwL1',
          r.get('responses', 0) > 0 and bad < 0.05 * max(1, total), f"{r.get('rps')} req/s; failed {bad} of {total} ({bad / max(1, total):.2%}): {r.get('errors')} codes {r.get('codes')}")
    check(S, 'gwL2 back in rotation after the restart', wait(lambda: health(1) == 200, 20, 0.5) is not None)


if __name__ == '__main__':
    L.prepare()
    L.s_setup()
    RL.redis_install()
    L.env['loader'] = 'aineb-load (us-central1-a, e2-standard-4)'
    L.env['gateways_vm'] = 'e2-standard-2 (2 vCPU, 8 GB), Debian 12, release build'
    L.env['load_balancer'] = f'internal passthrough NLB {VIP}:9443, TCP health check every 2 s, 2 failures = unhealthy'
    L.env['request'] = 'GET /api/load, signed, new TCP connection each (Connection: close), no TLS; replay check in Redis on aineb-ra3 (zone c)'
    try:
        log('---- load')
        try:
            run()
        except Exception as e:
            check('load', 'scenario ran to completion', False, f'{type(e).__name__}: {e}')
    finally:
        L.save()
        bad = [r for r in L.results if not r['ok']]
        log(f'{len(L.results)} checks, {len(bad)} failed; results in {L.RESULTS}')
