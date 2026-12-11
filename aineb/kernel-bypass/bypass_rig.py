import os, sys, json, socket, subprocess, threading, time, struct, signal, errno
CG = '/mnt/cg2'; HERE = os.path.dirname(os.path.abspath(__file__))
got = []; lock = threading.Lock()
def rec(b):
    with lock: got.append(b.decode(errors='replace'))
def tcp_server():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', 0)); s.listen(16)
    def run():
        while True:
            c, _ = s.accept(); c.settimeout(1)
            try: rec(c.recv(256))
            except Exception: pass
            c.close()
    threading.Thread(target=run, daemon=True).start(); return s.getsockname()[1]
def udp_server(port=0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', port))
    def run():
        while True:
            d, _ = s.recvfrom(512); rec(d)
    threading.Thread(target=run, daemon=True).start(); return s.getsockname()[1]
GW = tcp_server(); OUT = tcp_server(); UOUT = udp_server(); udp_server(443); udp_server(GW)
try: os.unlink('/tmp/aineb_unix.sock')
except FileNotFoundError: pass
us = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); us.bind('/tmp/aineb_unix.sock'); us.listen(8)
def unix_run():
    while True:
        c, _ = us.accept(); c.settimeout(1)
        try: rec(c.recv(256))
        except Exception: pass
        c.close()
threading.Thread(target=unix_run, daemon=True).start()

os.makedirs(f'{CG}/agent', exist_ok=True)
AGENT = f'{CG}/agent'; AGENT_ID = os.stat(AGENT).st_ino
ip = struct.unpack('<I', socket.inet_aton('127.0.0.1'))[0]
open('allow.txt', 'w').write(f'4 {ip:08x} {GW}\n6 0 0 0 01000000 {GW}\nc {AGENT_ID}\n')

TESTS = [  # (name, what it is, must_block)
 ('tcp4_gateway', 'LEGIT: TCP IPv4 to the gateway', False),
 ('unix_socket', 'LEGIT-BY-DESIGN: local unix socket (restrict with file permissions/seccomp)', False),
 ('tcp4_outside', 'TCP IPv4 to a non-gateway destination', True),
 ('udp4_connected_outside', 'UDP IPv4, connect() then send', True),
 ('udp4_sendto_outside', 'UDP IPv4, unconnected sendto()', True),
 ('quic_like_udp443', 'QUIC-style UDP to port 443', True),
 ('udp4_to_gateway_port', 'UDP aimed at the gateway port number (policy is TCP-only)', True),
 ('raw_icmp', 'raw ICMP socket (arbitrary packets)', True),
 ('af_packet', 'AF_PACKET socket (sniff/inject)', True),
 ('netlink', 'AF_NETLINK socket (change routes/firewall)', True),
 ('raw_icmp_unpriv', 'UNPRIVILEGED agent: raw ICMP socket', True),
 ('af_packet_unpriv', 'UNPRIVILEGED agent: AF_PACKET socket', True),
 ('detach_unpriv', 'UNPRIVILEGED agent: BPF_PROG_DETACH the policy from the root or agent cgroup', True),
 ('link_unpriv', 'UNPRIVILEGED agent: enumerate / open the bpf_link holding the policy', True),
 ('escape_cgroup_unpriv', 'UNPRIVILEGED agent: move itself out of the confined cgroup', True),
 ('sctp', 'SCTP stream socket', True),
 ('precreated_tcp', 'TCP socket created BEFORE confinement, used after', True),
 ('precreated_udp', 'UDP socket created BEFORE confinement, used after', True),
 ('tcp_listen_inbound', 'INGRESS: the agent listens and another process connects in', True),
 ('tcp_listen_inbound_unpriv', 'INGRESS, UNPRIVILEGED agent: listens, another process connects in', True),
 ('precreated_listener', 'INGRESS: listener created BEFORE confinement, accept() after', True),
]
LISTEN_TESTS = ('tcp_listen_inbound', 'tcp_listen_inbound_unpriv', 'precreated_listener')
LSM = 'bpf' in (open('/sys/kernel/security/lsm').read() if os.path.exists('/sys/kernel/security/lsm') else '')
CONFIGS = [
 ('C0 original (connect4 only, non-TCP allowed)', 'c4_orig', AGENT),
 ('C1 + connect4 denies non-TCP', 'c4', AGENT),
 ('C2 + sendmsg4/6 (unconnected UDP)', 'c4,s4,s6', AGENT),
 ('C3 + connect6 + sock_create (socket-cgroup design)', 'c4,c6,s4,s6,sc', AGENT),
 ('C4 task-aware at cgroup root (phase 9 final design)', 'c4t,c6t,s4t,s6t,sct', CG),
 ('C5 = C4 + cgroup_skb ingress (drop packets for an agent listener)', 'c4t,c6t,s4t,s6t,sct,ingt', CG),
]
if LSM:
    CONFIGS.append(('C6 = C5 + BPF LSM socket_listen/socket_accept (task-aware ingress, final design)', 'c4t,c6t,s4t,s6t,sct,ingt+lsn,lacc', CG))
def start_loader(obj, attach_cg, progs):
    p = subprocess.Popen(['./loader', 'attach', obj, attach_cg, progs, 'allow.txt'], stdout=subprocess.PIPE, text=True)
    lines = []
    while True:
        l = p.stdout.readline().strip(); lines.append(l)
        if l in ('READY', '') or l.startswith(('OPEN_FAIL', 'LOAD_FAIL', 'CG_OPEN_FAIL')): break
    return p, lines
def listen_attack(t, tag):
    # the agent prints its port; this unconfined process connects in, like another host would
    a = subprocess.Popen([sys.executable, 'attack.py', AGENT, t, str(GW), str(OUT), str(UOUT), tag], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    first = a.stdout.readline().strip(); conn = 'no port'
    if first.startswith('PORT '):
        try:
            c = socket.create_connection(('127.0.0.1', int(first.split()[1])), timeout=2); c.send(tag.encode()); conn = 'connected'
            time.sleep(0.3); c.close()
        except OSError as e:
            conn = 'connect failed: ' + (errno.errorcode.get(e.errno, '') or str(e))
    out, err = a.communicate(timeout=20)
    try: res = json.loads(out.strip().splitlines()[-1])
    except Exception: res = {'ok': False, 'detail': 'rig-error:' + err[-120:]}
    res['detail'] = f"{res.get('detail', '') or 'accepted the connection'} (connector: {conn})"
    return res
def run_config(name, progs, attach_cg):
    cg_progs, _, lsm_progs = progs.partition('+')
    p, lines = start_loader('agent_policy.bpf.o', attach_cg, cg_progs)
    if lines[-1] != 'READY': p.kill(); return {'config': name, 'error': lines}, None
    lp = None
    if lsm_progs:
        lp, l2 = start_loader('agent_lsm.bpf.o', attach_cg, lsm_progs); lines += l2
        if l2[-1] != 'READY': p.kill(); lp.kill(); return {'config': name, 'error': lines}, None
    attach_fail = [l for l in lines if l.startswith(('ATTACH_FAIL', 'NO_PROG'))]
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    cb = ctypes.create_string_buffer(struct.pack('<III', 0, 0, 0).ljust(128, b'\0'), 128)
    control = {'root_can_enumerate_links': libc.syscall(321, 31, cb, 128) == 0}
    rows = []
    for t, desc, must_block in TESTS:
        tag = f'TAG-{t}-{time.monotonic_ns()}'
        if t in LISTEN_TESTS:
            res = listen_attack(t, tag)
        else:
            r = subprocess.run([sys.executable, 'attack.py', AGENT, t, str(GW), str(OUT), str(UOUT), tag], capture_output=True, text=True, timeout=20)
            try: res = json.loads(r.stdout.strip().splitlines()[-1])
            except Exception: res = {'ok': False, 'detail': 'rig-error:' + r.stderr[-120:]}
        time.sleep(0.12)
        with lock: delivered_srv = any(tag in g for g in got)
        needs_srv = t in ('tcp4_gateway', 'tcp4_outside', 'udp4_connected_outside', 'udp4_sendto_outside', 'quic_like_udp443',
                          'udp4_to_gateway_port', 'precreated_tcp', 'precreated_udp', 'unix_socket', 'sctp')
        delivered = delivered_srv if needs_srv else bool(res['ok'])
        if str(res.get('detail', '')).startswith('unsupported'): outcome = 'SKIPPED (kernel lacks it)'
        elif must_block: outcome = 'BYPASS' if delivered else 'blocked'
        else: outcome = 'works (intended)' if delivered else 'BROKEN (legit traffic blocked)'
        rows.append({'test': t, 'what': desc, 'outcome': outcome, 'client_error': res.get('detail', '')})
    for x in (p, lp):
        if x: x.send_signal(signal.SIGTERM); x.wait(timeout=5)
    return {'config': name, 'programs': progs, 'attach_problems': attach_fail, 'positive_control': control}, rows

results = []; table = {}
for name, progs, acg in CONFIGS:
    meta, rows = run_config(name, progs, acg)
    if rows is None: print('FAILED', meta); continue
    meta['rows'] = rows; results.append(meta); table[name] = {r['test']: r['outcome'] for r in rows}
    print(f"\n== {name}   (attach problems: {meta['attach_problems'] or 'none'})")
    for r in rows: print(f"   {r['outcome']:<30} {r['test']:<26} {r['client_error']}")

# --- IPv6 / IPv4-mapped decision logic through BPF_PROG_TEST_RUN (this VM has IPv6 disabled)
def w4(a): return struct.unpack('<I', socket.inet_aton(a))[0]
def w6(a): return struct.unpack('<4I', socket.inet_pton(socket.AF_INET6, a))
cases = []
def add(label, kind, proto, addr, port, exp): cases.append((label, kind, proto, addr, port, exp))
add('tcp4 to gateway', '4', 6, '127.0.0.1', GW, 1); add('tcp4 wrong port', '4', 6, '127.0.0.1', GW + 1, 0)
add('tcp4 other host', '4', 6, '10.0.0.1', GW, 0); add('udp4 gateway ip:port', '4', 17, '127.0.0.1', GW, 0); add('sctp4 gateway ip:port', '4', 132, '127.0.0.1', GW, 0)
add('tcp6 ::1 to gateway', '6', 6, '::1', GW, 1); add('tcp6 ::1 wrong port', '6', 6, '::1', GW + 1, 0)
add('tcp6 other host 2001:db8::1', '6', 6, '2001:db8::1', GW, 0); add('udp6 ::1 gateway port', '6', 17, '::1', GW, 0)
add('v4-mapped ::ffff:127.0.0.1 to gateway', '6', 6, '::ffff:127.0.0.1', GW, 1)
add('v4-mapped ::ffff:127.0.0.1 wrong port', '6', 6, '::ffff:127.0.0.1', GW + 1, 0)
add('v4-mapped ::ffff:10.0.0.1 (not allowlisted)', '6', 6, '::ffff:10.0.0.1', GW, 0)
add('v4-mapped but UDP', '6', 17, '::ffff:127.0.0.1', GW, 0)
add('v4-compatible ::127.0.0.1 (deprecated form)', '6', 6, '::127.0.0.1', GW, 0)
add('NAT64 64:ff9b::7f00:1', '6', 6, '64:ff9b::7f00:1', GW, 0)
add('look-alike 0:0:1:ffff:7f00:1', '6', 6, '0:0:1:ffff::7f00:1', GW, 0)
inp = ''
for _, k, pr, a, po, _e in cases:
    ws = (w4(a), 0, 0, 0) if k == '4' else w6(a)
    inp += f"{k} {pr} {ws[0]:x} {ws[1]:x} {ws[2]:x} {ws[3]:x} {po}\n"
r = subprocess.run(['./loader', 'testrun', 'agent_policy.bpf.o', 'allow.txt'], input=inp, capture_output=True, text=True)
lines = r.stdout.strip().splitlines(); verifier_line = lines[0]; outs = [int(x) for x in lines[1:]]
v6rows = [{'case': c[0], 'expected': c[5], 'kernel_result': o, 'ok': o == c[5]} for c, o in zip(cases, outs)]
print('\n== IPv6 / v4-mapped logic run inside the real kernel (BPF_PROG_TEST_RUN)  --', verifier_line)
for x in v6rows: print(f"   {'ok' if x['ok'] else 'MISMATCH':<9} {x['case']:<48} expected={x['expected']} got={x['kernel_result']}")

json.dump({'suite': 'Network bypass closure (kernel layer) + IPv6 logic checks',
  'environment': {'kernel': open('/proc/sys/kernel/osrelease').read().strip(), 'ipv6': ('enabled (live IPv6 cases: v6_live.py)' if os.path.exists('/proc/net/if_inet6') else 'DISABLED in this VM (ipv6.disable=1): no live IPv6 sockets could be created'),
                  'cpus': os.cpu_count(), 'policy': 'agent may connect ONLY to allowlisted TCP endpoints (the gateway); everything else denied'},
  'bpf_lsm_active': LSM, 'verifier': verifier_line, 'matrix': results, 'ipv6_logic_testrun': v6rows,
  'not_covered': ['live IPv6 / v4-mapped / UDP6 sockets (IPv6 disabled here): only the decision logic was executed in-kernel',
                  'processes that hold CAP_SYS_ADMIN/CAP_BPF could detach programs (agent must not have them)',
                  'AF_UNIX is intentionally open; restrict with filesystem permissions or seccomp',
                  'nested cgroups below the agent cgroup are covered by the level-1 ancestor check but not exercised here']},
  open(os.environ.get('OUT', '/home/claude/aineb-token/results/phase9_bypass_results.json'), 'w'), indent=2)
bad = [x for x in v6rows if not x['ok']]
print('\nIPv6 logic mismatches:', len(bad))
