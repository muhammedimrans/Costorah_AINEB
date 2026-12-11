#!/usr/bin/env python3
"""Phase 22, test 4 rerun: gateway failover behind the Google Cloud internal load balancer.

Test 4 failed one criterion: with a gateway killed under load, 7.1% of requests failed (target under 5%), nearly
all "connection refused" while the load balancer still sent new connections to the dead VM (TCP health check every
2 s, 2 failures = unhealthy). This reruns the failover with the levers an operator has:

  --setup             install the two gateways (aineb-gwl1, aineb-gwl2; local nginx as the service) and the loader
  --variant NAME      one 40 s run at 32 connections; gwL2 is stopped 10 s in and started again 15 s later
      --mode crash    kill -9 (a crash): nothing warns the load balancer
      --mode drain    planned: gwL2 first stops answering the load balancer's health checks (iptables), the driver waits
                      until the load balancer has stopped sending it new connections, then stops it
      --retry N       the client retries a refused TCP connect up to N times (aineb-tool load --retry-connect): safe for
                      every request, because nothing was sent
The health check itself is changed between runs with gcloud (interval, unhealthy threshold); --hc records it.

Own keys and directory (/opt/aineb-lab/fo); revocation off and an in-memory replay store per gateway (failover is about
the load balancer and the client, not about shared state, which tests 1-2 cover). Nothing touches the soak.
"""
import argparse, json, os, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ra_cluster_lab as L
from ra_cluster_lab import log, sh, push, wait

D = '/opt/aineb-lab/fo'
GWS = [('gwL1', '10.20.0.61'), ('gwL2', '10.20.0.62')]
LOADER, VIP = '10.20.0.60', '10.20.0.70'
TOOL = os.environ.get('TOOL', '/opt/aineb-lab/bin-int/aineb-tool')
GWBIN = os.environ.get('GWBIN', '/opt/aineb-lab/bin-new/aineb-gateway')
RESULTS = '/opt/aineb-lab/results/phase22_failover_results.json'
NGINX = "server { listen 127.0.0.1:8081; access_log off; location / { default_type application/json; return 200 '{\"ok\":true}'; } }"
CONNS, SECS, KILL_AT, DOWN_FOR = 32, 40, 10, 15
LB_RANGES = '35.191.0.0/16,130.211.0.0/22'


def run(*a, timeout=60):
    return subprocess.run(a, capture_output=True, text=True, timeout=timeout, check=True).stdout.strip()


def admin_tok(g):
    return open(f'{D}/secrets-{GWS[g][0]}/admin_token.txt').read().strip()


def requests(g):
    return L.http(f'http://{GWS[g][1]}:9444/v1/metrics', tok=admin_tok(g), timeout=2)[1].get('requests', 0)


def gw_start(g):
    n, ip = GWS[g]
    sh(ip, f'kill -9 $(cat /opt/aineb-lab/fo/gw.pid 2>/dev/null) 2>/dev/null; sleep 0.2; cd /opt/aineb-lab/fo; '
           f'setsid nohup /opt/aineb-lab/fo/aineb-gateway /opt/aineb-lab/fo/gateway.json >> /opt/aineb-lab/fo/gw.log 2>&1 < /dev/null & echo $! > /opt/aineb-lab/fo/gw.pid; sleep 0.5')


def gw_kill(g):
    sh(GWS[g][1], 'kill -9 $(cat /opt/aineb-lab/fo/gw.pid 2>/dev/null) 2>/dev/null; true')


def healthy(g):
    return L.http(f'http://{GWS[g][1]}:9444/healthz', tok=admin_tok(g), timeout=2)[0] == 200


def fresh_tokens():
    # passes live at most 300 s: mint new ones for every run
    agent_pub = open(f'{D}/agent.pub').read().strip()
    toks = [run(TOOL, 'mint', '--sk', f'{D}/svc.sk', '--kid', '1', '--iss', 'idp', '--aud', 'gw-fo', '--tenant', 'acme', '--agent', f'fo-{i}',
                '--human', 'h@acme', '--cnf', agent_pub, '--ttl', '280') for i in range(CONNS)]
    open(f'{D}/tokens.txt', 'w').write('\n'.join(toks) + '\n'); push(LOADER, f'{D}/tokens.txt', '/opt/aineb-lab/tokens.txt')


def setup():
    os.makedirs(D, exist_ok=True); os.chdir(D)
    for f in ('svc.sk', 'agent.sk'):
        if os.path.exists(f):
            os.remove(f)
    svc_pub = run(TOOL, 'keygen', 'svc.sk'); agent_pub = run(TOOL, 'keygen', 'agent.sk')
    open('agent.pub', 'w').write(agent_pub)
    open('/tmp/aineb-up.conf', 'w').write(NGINX + '\n')
    for n, ip in GWS:
        sh(ip, 'command -v nginx >/dev/null || (apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq nginx-light) >/dev/null 2>&1; '
               'rm -f /etc/nginx/sites-enabled/default; mkdir -p /opt/aineb-lab/fo; echo ok', timeout=300)
        push(ip, '/tmp/aineb-up.conf', '/etc/nginx/conf.d/aineb-up.conf', '0644')
        sh(ip, 'systemctl restart nginx; sysctl -qw net.ipv4.ip_local_port_range="10000 65000" net.ipv4.tcp_tw_reuse=1 net.core.somaxconn=4096; '
               'iptables -F INPUT; true')
        subprocess.run(['rm', '-rf', f'secrets-{n}']); run(TOOL, 'init-secrets', f'secrets-{n}')
        cfg = {'gw_id': 'gw-fo', 'iss': 'idp', 'aud': 'gw-fo', 'tenant': 'acme', 'listen': '0.0.0.0:9443', 'admin_listen': f'{ip}:9444', 'allow_remote_admin': True,
               'upstream': '127.0.0.1:8081', 'service_keys': [{'kid': 1, 'pubkey': svc_pub}], 'approvers': [], 'allow_no_revocation': True,
               'routes': [{'prefix': '/api', 'effect': 'read'}], 'audit_dir': '/opt/aineb-lab/fo/audit', 'secrets_dir': '/opt/aineb-lab/fo/secrets',
               'checkpoint_every': 1000, 'limits': {'per_agent_rps': 0, 'max_conns': 4096}}
        json.dump(cfg, open(f'gateway-{n}.json', 'w'))
        push(ip, f'gateway-{n}.json', '/opt/aineb-lab/fo/gateway.json')
        push(ip, GWBIN, '/opt/aineb-lab/fo/aineb-gateway', '0755')
        for f in os.listdir(f'secrets-{n}'):
            push(ip, f'secrets-{n}/{f}', f'/opt/aineb-lab/fo/secrets/{f}')
    for g in (0, 1):
        gw_start(g)
    push(LOADER, TOOL, '/opt/aineb-lab/aineb-tool', '0755'); push(LOADER, 'agent.sk', '/opt/aineb-lab/agent.sk')
    sh(LOADER, 'sysctl -qw net.ipv4.ip_local_port_range="10000 65000" net.ipv4.tcp_tw_reuse=1; true')
    fresh_tokens()
    ok = wait(lambda: healthy(0) and healthy(1), 30, 0.5)
    vip = wait(lambda: sh(LOADER, f'curl -s -o /dev/null -w "%{{http_code}}" http://{VIP}:9443/api/x')[1].strip() == '401', 120, 3)
    log('setup: gateways healthy', bool(ok), '; load balancer answers', bool(vip))
    return bool(ok and vip)


def variant(name, mode, retry, hc):
    os.chdir(D)
    for g in (0, 1):
        if not healthy(g):
            gw_start(g)
    sh(GWS[1][1], 'iptables -F INPUT; true')
    wait(lambda: healthy(0) and healthy(1), 30, 0.5)
    fresh_tokens()
    time.sleep(8)  # both back in the load balancer's rotation (healthy threshold)
    out, ev = {}, {}

    def bg():
        rc, o = sh(LOADER, f'/opt/aineb-lab/aineb-tool load --sk /opt/aineb-lab/agent.sk --tokens /opt/aineb-lab/tokens.txt --gw-id gw-fo '
                           f'--url http://{VIP}:9443/api/fo --conns {CONNS} --secs {SECS} --retry-connect {retry}', timeout=SECS + 90)
        out['r'] = o
    th = threading.Thread(target=bg); th.start()
    t0 = time.time()
    if mode == 'drain':
        time.sleep(KILL_AT - 6)
        sh(GWS[1][1], f'iptables -I INPUT -p tcp --dport 9443 -s {LB_RANGES.split(",")[0]} -j DROP; iptables -I INPUT -p tcp --dport 9443 -s {LB_RANGES.split(",")[1]} -j DROP')
        ev['health_checks_blocked_at_s'] = round(time.time() - t0, 1)
        # wait until the load balancer has stopped sending new connections: the request counter stops moving
        last, still = requests(1), 0
        while time.time() - t0 < KILL_AT + 10 and still < 3:
            time.sleep(0.5); cur = requests(1)
            still = still + 1 if cur == last else 0
            last = cur
        ev['drained_at_s'] = round(time.time() - t0, 1)
    else:
        time.sleep(KILL_AT)
    gw_kill(1); ev['stopped_at_s'] = round(time.time() - t0, 1)
    time.sleep(DOWN_FOR)
    gw_start(1); ev['started_at_s'] = round(time.time() - t0, 1)
    if mode == 'drain':
        wait(lambda: healthy(1), 10, 0.3)
        sh(GWS[1][1], 'iptables -F INPUT; true'); ev['health_checks_restored_at_s'] = round(time.time() - t0, 1)
    th.join()
    try:
        r = json.loads(out['r'].strip().splitlines()[-1])
    except Exception:
        r = {'error': out.get('r', '')[-300:]}
    bad = sum(r.get('errors', {}).values()) + sum(v for k, v in r.get('codes', {}).items() if k != '200')
    total = r.get('responses', 0) + sum(r.get('errors', {}).values())
    res = {'variant': name, 'mode': mode, 'client_connect_retries': retry, 'health_check': hc, 'events': ev, 'load': r,
           'failed': bad, 'total': total, 'failed_pct': round(100 * bad / max(1, total), 3), 'ok': r.get('responses', 0) > 0 and bad < 0.05 * max(1, total)}
    try:
        allr = json.load(open(RESULTS))
    except Exception:
        allr = {'suite': 'Phase 22 test 4 rerun: gateway failover behind the GCP internal load balancer (health check, client retry, planned drain)',
                'setup': {'gateways': 'aineb-gwl1 (zone a), aineb-gwl2 (zone b), e2-standard-2, release build, local nginx',
                          'loader': 'aineb-load (zone a, e2-standard-4): aineb-tool load, closed loop, 32 connections, new TCP connection per request',
                          'load_balancer': f'internal passthrough NLB {VIP}:9443', 'run': f'{SECS} s; gwL2 stopped at {KILL_AT} s, started {DOWN_FOR} s later',
                          'criterion': 'under 5% of requests fail'}, 'runs': []}
    allr['runs'] = [x for x in allr['runs'] if x['variant'] != name] + [res]
    os.makedirs(os.path.dirname(RESULTS), exist_ok=True)
    json.dump(allr, open(RESULTS, 'w'), indent=2)
    log(f"{name}: failed {bad} of {total} ({res['failed_pct']}%) {'ok' if res['ok'] else 'FAIL'}; errors {r.get('errors')}; retried {r.get('retried')}; events {ev}")
    return res


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--setup', action='store_true'); ap.add_argument('--variant'); ap.add_argument('--mode', default='crash', choices=('crash', 'drain'))
    ap.add_argument('--retry', type=int, default=0); ap.add_argument('--hc', default='')
    a = ap.parse_args()
    if a.setup:
        print('SETUP_OK' if setup() else 'SETUP_FAILED', flush=True)
    if a.variant:
        variant(a.variant, a.mode, a.retry, a.hc)
