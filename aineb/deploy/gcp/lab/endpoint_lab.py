#!/usr/bin/env python3
"""Phase 22, test 5: the endpoint layer on a real VM: live IPv6, ingress, and the host agent finding an unconfined agent.

Runs on aineb-gw; drives aineb-laptop (Debian 12, kernel 6.12, dual-stack internal IPv6) over SSH.
  1. The phase-9 bypass matrix (13 eBPF programs, 5 designs) on a kernel with IPv6 ENABLED.
  2. Live IPv6 / v4-mapped cases of the final design (v6_live.py), on loopback and across hosts to aineb-gw's
     internal IPv6 address, where the driver listens.
  3. Ingress: a confined agent listens and aineb-gw connects in, with the cgroup policy alone and under aineb-run.
  4. aineb-hostd on the laptop: an unconfined "claude" process holding a connection to a hosted model API is found
     (agent.unconfined, bypass.detected); the same agent under aineb-run is reported confined.
"""
import json, os, socket, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ra_cluster_lab as L
from ra_cluster_lab import check, log, sh, push, wait

INGRESS_FIX = os.environ.get('INGRESS_FIX') == '1'   # rerun after the ingress fix: C5/C6 expectations, fewer scenarios
L.RESULTS = os.environ.get('RESULTS', '/opt/aineb-lab/results/' + ('phase22_endpoint_ingress_results.json' if INGRESS_FIX else 'phase22_endpoint_results.json'))
LAP = '10.20.0.20'
KB = '/opt/aineb-lab/kb'
REPO_KB = '/opt/aineb/aineb/kernel-bypass'
got, lock = [], threading.Lock()


def listener(addr, port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port)); s.listen(16)

    def run():
        while True:
            c, p = s.accept(); c.settimeout(2)
            try:
                d = c.recv(256)
                with lock:
                    got.append((p[0], d.decode(errors='replace')))
            except Exception:
                pass
            c.close()
    threading.Thread(target=run, daemon=True).start()


def my_ula():
    for l in open('/proc/net/if_inet6'):
        h = l.split()[0]
        if h.startswith('fd'):
            return ':'.join(h[i:i + 4] for i in range(0, 32, 4))
    return None


def connect_in(addr, port, fam):
    try:
        s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(5); s.connect((addr, port)); d = s.recv(256); s.close()
        return d.decode(errors='replace').strip() or '(connected, nothing sent)'
    except OSError as e:
        return f'refused/failed: {e.strerror or e}'


def lap(cmd, timeout=120):
    return sh(LAP, cmd, timeout=timeout)


def s_build(S='setup'):
    rc, out = lap('apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -yq clang llvm libbpf-dev libelf-dev zlib1g-dev gcc >/dev/null 2>&1; '
                  'mkdir -p /mnt/cg2 && (mountpoint -q /mnt/cg2 || mount -t cgroup2 none /mnt/cg2); echo ok', timeout=600)
    subprocess.run(['tar', '-C', REPO_KB, '-czf', '/tmp/kb.tgz', '.'], check=True)
    push(LAP, '/tmp/kb.tgz', '/tmp/kb.tgz')
    rc, out = lap(f'rm -rf {KB} && mkdir -p {KB} && tar -C {KB} -xzf /tmp/kb.tgz && cd {KB} && sh build.sh 2>&1 | tail -2', timeout=300)
    check(S, 'the eBPF policy and its loader build on the laptop VM (clang, libbpf)', rc == 0 and 'built' in out, out[-200:])
    v6 = lap("ip -6 -o addr show scope global | awk '{print $4}'")[1]
    L.env.update({'laptop_kernel': lap('uname -r')[1], 'laptop_ipv6': v6, 'gw_ipv6': my_ula()})
    check(S, 'both VMs have an internal IPv6 address (dual-stack subnet)', bool(v6) and bool(my_ula()), f'laptop {v6}, gw {my_ula()}')


def s_matrix(S='bypass_matrix_live'):
    rc, out = lap(f'cd {KB} && OUT={KB}/phase9_live.json python3 bypass_rig.py 2>&1 | tail -60', timeout=600)
    log(out)
    d = json.loads(lap(f'cat {KB}/phase9_live.json')[1] or '{}')
    final = next((m for m in d.get('matrix', []) if m['config'].startswith('C4')), None)
    c4_listen = {r['test']: r['outcome'] for r in (final or {}).get('rows', []) if 'listen' in r['test']}
    L.metrics['bypass_matrix_live'] = {m['config']: {r['test']: r['outcome'] for r in m['rows']} for m in d.get('matrix', [])}
    L.metrics['ipv6_testrun'] = d.get('ipv6_logic_testrun')
    # af_packet and netlink as ROOT are outside the cgroup socket hooks by design (phase 9 documents it: the agent must
    # not hold CAP_NET_RAW/CAP_NET_ADMIN; the unprivileged variants are the real case and must be blocked)
    root_only = {'af_packet', 'netlink'}
    bad = [r for r in (final or {}).get('rows', []) if r['outcome'].startswith(('BYPASS', 'BROKEN')) and r['test'] not in root_only]
    known = [r['test'] for r in (final or {}).get('rows', []) if r['outcome'].startswith('BYPASS') and r['test'] in root_only]
    if not INGRESS_FIX:
        check(S, 'final design (C4) on kernel 6.12 with IPv6 enabled: every unprivileged bypass attempt blocked, legitimate traffic works (same as phase 9)',
              final is not None and not bad, f"{len((final or {}).get('rows', []))} cases; problems: {[(r['test'], r['outcome']) for r in bad]}; root-only, as in phase 9: {known}")
    else:
        egress_bad = [r for r in bad if 'listen' not in r['test']]
        check(S, 'C4 (phase-9 design): every unprivileged EGRESS bypass blocked, legitimate traffic works', final is not None and not egress_bad,
              f"problems: {[(r['test'], r['outcome']) for r in egress_bad]}")
        check(S, 'C4 has no ingress control: the agent accepts connections (the test-5 finding, now in the matrix)',
              bool(c4_listen) and all(v.startswith('BYPASS') for v in c4_listen.values()), c4_listen)
        for cfg, expect_pre in (('C5', False), ('C6', True)):
            m = next((m for m in d.get('matrix', []) if m['config'].startswith(cfg)), None)
            if m is None:
                check(S, f'{cfg} ran', cfg == 'C6' and not d.get('bpf_lsm_active'), 'not in the matrix' + ('' if d.get('bpf_lsm_active') else ' (no bpf LSM)'))
                continue
            rows = {r['test']: r['outcome'] for r in m['rows']}
            others = [(t, o) for t, o in rows.items() if o.startswith(('BYPASS', 'BROKEN')) and t not in root_only and t != 'precreated_listener']
            listen = {t: o for t, o in rows.items() if 'listen' in t}
            if cfg == 'C5':
                check(S, 'C5 = C4 + cgroup_skb ingress: an agent that listens gets no connection (plain and unprivileged); everything else as C4',
                      rows.get('tcp_listen_inbound') == 'blocked' and rows.get('tcp_listen_inbound_unpriv') == 'blocked' and not others, {'listen': listen, 'other problems': others})
                check(S, 'C5 limit: a listener created BEFORE confinement is the socket cgroup\'s, not the agent\'s, so cgroup_skb does not see it',
                      rows.get('precreated_listener', '').startswith('BYPASS'), listen.get('precreated_listener'))
            else:
                check(S, 'C6 = C5 + BPF LSM socket_listen/socket_accept (final design): every ingress case blocked, including a listener created before confinement; everything else as C4',
                      all(o == 'blocked' for o in listen.values()) and len(listen) == 3 and not others, {'listen': listen, 'other problems': others})
    v6bad = [x for x in d.get('ipv6_logic_testrun', []) if not x['ok']]
    check(S, 'IPv6 / v4-mapped decision logic in the kernel (BPF_PROG_TEST_RUN) matches', d.get('ipv6_logic_testrun') and not v6bad, f'{len(v6bad)} mismatches')


def s_v6_live(S='ipv6_live'):
    me = my_ula()
    listener(me, 9566); listener(me, 9567)
    pol = '' if INGRESS_FIX else ' --policy c4'
    p = subprocess.Popen(['ssh', '-i', L.KEY, '-o', 'BatchMode=yes', f'lab@{LAP}', f'sudo bash -c "cd {KB} && python3 v6_live.py --remote6 {me} --rport 9566 --deny-rport 9567 --out {KB}/v6_live.json{pol}"'],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    out = []
    ingress = {}
    lap6 = L.env['laptop_ipv6'].split('/')[0]
    for line in p.stdout:
        out.append(line.rstrip()); log('laptop:', line.rstrip())
        if line.startswith('INGRESS_READY'):
            port = int(line.split()[1]); mode = line.split()[2] if INGRESS_FIX else ''
            k = f'{mode}_' if mode else ''
            time.sleep(0.3)
            ingress[k + 'ipv6'] = connect_in(lap6, port, socket.AF_INET6)
            ingress[k + 'ipv4'] = connect_in(LAP, port, socket.AF_INET)
    p.wait(timeout=120)
    d = json.loads(lap(f'cat {KB}/v6_live.json')[1] or '{}')
    rows = d.get('cases', [])
    L.metrics['ipv6_live'] = rows
    with lock:
        remote_got = [g for g in got if 'tcp6_remote_gateway_allowlisted' in g[1]]
        remote_leak = [g for g in got if 'tcp6_remote_not_allowlisted' in g[1]]
    bad = [r for r in rows if r['outcome'].startswith(('BYPASS', 'BROKEN'))]
    check(S, 'live IPv6: loopback ::1, v4-mapped (dual-stack socket), the own ULA address and UDP6 follow the allowlist', rows and not bad,
          [(r['case'], r['outcome']) for r in rows])
    check(S, 'across hosts over IPv6: the allowlisted gateway address on aineb-gw receives the agent; any other port there does not',
          bool(remote_got) and not remote_leak, f'received at the allowlisted port: {len(remote_got)}; at the other port: {len(remote_leak)}')
    L.metrics['ingress_cgroup_policy_only'] = ingress
    leaked = [k for k, v in ingress.items() if 'SECRET-FROM-CONFINED-AGENT' in v]
    if not INGRESS_FIX:
        check(S, 'FINDING: the cgroup policy has no ingress hook: a confined agent that LISTENS can be reached from another host and send data back',
              True, f'{ingress} -> leaked over {leaked or "nothing"}')
    else:
        pol = d.get('policy')
        check(S, f'ingress closed ({str(pol).upper()}, bpf LSM {d.get("bpf_lsm_active")}): a confined agent that listens cannot be reached from aineb-gw over IPv6 or IPv4',
              not any(k.startswith('new_') for k in leaked) and any(k.startswith('new_') for k in ingress), ingress)
        if pol == 'c6':
            check(S, 'nor through a listener it opened before confinement (accept() refused by the BPF LSM)',
                  not any(k.startswith('pre_') for k in leaked) and any(k.startswith('pre_') for k in ingress), {k: v for k, v in ingress.items() if k.startswith('pre_')})
        check(S, 'the confined agent itself served nobody', not any(v.get('connections_served_by_confined_agent') for v in (d.get('ingress') or {}).values()),
              d.get('ingress'))


def put(name, text, mode='0644'):
    open(f'/tmp/{name}', 'w').write(text); push(LAP, f'/tmp/{name}', f'/opt/aineb-lab/{name}', mode)


def s_ingress_aineb_run(S='ingress_aineb_run'):
    lap6 = L.env['laptop_ipv6'].split('/')[0]
    put('ing.py', 'import socket\ns = socket.socket(socket.AF_INET6)\ns.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)\n'
                  's.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.bind(("::", 7778)); s.listen(2); s.settimeout(20)\n'
                  'print("listening", flush=True)\nc, p = s.accept(); c.sendall(b"SECRET-FROM-CONFINED-AGENT")\n')
    put('ing_wrap.py', 'import runpy, sys\ntry:\n    runpy.run_path("/opt/aineb-lab/ing.py")\nexcept BaseException as e:\n    print("listener failed:", repr(e), flush=True)\n')
    p = subprocess.Popen(['ssh', '-i', L.KEY, '-o', 'BatchMode=yes', f'lab@{LAP}',
                          'sudo su - priya -c "aineb-run --gateway 10.20.0.10:8443 --ro /opt/aineb-lab/ing.py,/opt/aineb-lab/ing_wrap.py -- python3 /opt/aineb-lab/ing_wrap.py"'],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    first = p.stdout.readline().strip(); time.sleep(0.5)
    r6 = connect_in(lap6, 7778, socket.AF_INET6); r4 = connect_in(LAP, 7778, socket.AF_INET)
    p.kill()
    L.metrics['ingress_under_aineb_run'] = {'listener': first, 'ipv6': r6, 'ipv4': r4}
    check(S, 'under aineb-run the same agent cannot be reached from another host: it cannot listen (Landlock TCP bind) or its namespace has only loopback',
          'SECRET' not in r6 and 'SECRET' not in r4 and ('listening' in first or 'listener failed' in first), {'listener': first, 'ipv6': r6, 'ipv4': r4})


def s_hostd(S='hostd_discovery'):
    tok = '$(cat /etc/aineb-hostd/admin.token)'
    new = os.environ.get('NEW_HOSTD')
    if new:  # the build that re-resolves the watch list at every scan
        push(LAP, new, '/usr/local/bin/aineb-hostd.new', '0755')
        lap('install -m 0755 /usr/local/bin/aineb-hostd.new /usr/local/bin/aineb-hostd && systemctl restart aineb-hostd && sleep 2 && systemctl is-active aineb-hostd')
    # an unconfined "claude" that talks straight to a hosted model API, and the same name confined by aineb-run
    lap("pkill -f '[a]ineb-lab-holder' ; true")
    # like a busy agent it always has a live connection: a new one every 2 s, each closed after 10 s (the API's front end
    # closes idle connections within seconds, and a socket in CLOSE-WAIT is not live, so the host agent skips it)
    put('holder.py', 'import socket, ssl, time\nh = "api.anthropic.com"\nctx = ssl.create_default_context()\npool = []\n'
                     'end = time.time() + 150\nwhile time.time() < end:\n'
                     '    try:\n        pool.append((time.time(), ctx.wrap_socket(socket.create_connection((h, 443), timeout=5), server_hostname=h)))\n'
                     '    except OSError:\n        pass\n'
                     '    for t, c in [x for x in pool if time.time() - x[0] > 10]:\n        c.close()\n'
                     '    pool = [x for x in pool if time.time() - x[0] <= 10]\n    time.sleep(2)\n')
    lap("su - priya -c 'setsid nohup bash -c \"exec -a claude python3 /opt/aineb-lab/holder.py aineb-lab-holder\" > /tmp/holder.log 2>&1 < /dev/null &'")
    lap("su - priya -c 'setsid nohup aineb-run --gateway 10.20.0.10:8443 -- bash -c \"exec -a claude sleep 150\" > /tmp/confined.log 2>&1 < /dev/null &'")
    time.sleep(3)

    def scanned():
        j = json.loads(lap(f'curl -s -H "Authorization: Bearer {tok}" http://{LAP}:9470/v1/host')[1] or '{}')
        ag = [x for x in j.get('agents', []) if 'claude' in (x.get('label') or '') or 'claude' in str(x.get('cmdline'))]
        return (j, ag) if any(x.get('bypass') for x in ag) else None
    r = wait(scanned, 75, 3)
    j, ag = r if r else (json.loads(lap(f'curl -s -H "Authorization: Bearer {tok}" http://{LAP}:9470/v1/host')[1] or '{}'), [])
    unconf = [x for x in ag if not x.get('confined')]
    conf = [x for x in ag if x.get('confined')]
    byp = [b for x in unconf for b in x.get('bypass', [])]
    L.metrics['hostd'] = {'counts': j.get('counts'), 'agents': [{k: x.get(k) for k in ('pid', 'label', 'cmdline', 'confined', 'routed', 'bypass', 'missing', 'suggest')} for x in ag]}
    check(S, 'aineb-hostd finds the unconfined "claude" and its direct connection to a hosted model API (bypass)', bool(unconf) and bool(byp),
          [(b.get('host'), b.get('remote'), b.get('category')) for b in byp])
    check(S, 'it suggests the aineb-run command to confine it', any(x.get('suggest') for x in unconf), [x.get('suggest') for x in unconf][:1])
    check(S, 'the same agent started under aineb-run is reported confined, with no bypass', bool(conf) and not any(x.get('bypass') for x in conf),
          [(x.get('pid'), x.get('confined'), x.get('missing')) for x in conf])
    ev = json.loads(lap(f'curl -s -H "Authorization: Bearer {tok}" "http://{LAP}:9470/v1/events?since=0"')[1] or '{}').get('events', [])
    kinds = sorted({e['kind'] for e in ev})
    L.metrics['hostd_events'] = [e for e in ev if e['kind'] in ('bypass.detected', 'agent.unconfined', 'agent.confined')][-10:]
    check(S, 'events for the console: agent.unconfined, bypass.detected and agent.confined', {'bypass.detected', 'agent.unconfined', 'agent.confined'} <= set(kinds), kinds)
    lap("pkill -f '[a]ineb-lab-holder'; pkill -u priya -f 'sleep 150'; true")


if __name__ == '__main__':
    L.env = {'driver': 'aineb-gw', 'laptop': 'aineb-laptop (us-central1-a, e2-small, Debian 12 + 6.12 backports kernel)'}
    try:
        scen = (('setup', s_build), ('bypass_matrix_live', s_matrix), ('ipv6_live', s_v6_live), ('ingress_aineb_run', s_ingress_aineb_run), ('hostd_discovery', s_hostd))
        if INGRESS_FIX:
            scen = scen[:3]
        for name, fn in scen:
            log(f'---- {name}')
            try:
                fn()
            except Exception as e:
                check(name, 'scenario ran to completion', False, f'{type(e).__name__}: {e}')
            L.save()
    finally:
        L.save()
        bad = [r for r in L.results if not r['ok']]
        log(f'{len(L.results)} checks, {len(bad)} failed; results in {L.RESULTS}')
