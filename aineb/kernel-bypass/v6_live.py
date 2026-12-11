#!/usr/bin/env python3
"""Live IPv6 and ingress checks for the final kernel policy (C4: task-aware programs at the cgroup2 root).

Phase 9 ran on a VM with IPv6 disabled, so its IPv6 and v4-mapped cases were only run through BPF_PROG_TEST_RUN.
This runs them with real sockets: on loopback (::1, ::ffff:127.0.0.1) and across hosts to a second VM over the
subnet's internal IPv6. It also checks the ingress direction, which the connect/sendmsg hooks do not cover.

Run as root in this directory after ./build.sh, with cgroup2 at /mnt/cg2.
Usage: python3 v6_live.py --remote6 ADDR --rport PORT --deny-rport PORT --out FILE
  ADDR:PORT is a TCP listener on another host that the driver watches (allowlisted); --deny-rport is a port there
  that is NOT allowlisted. For the ingress check the script prints "INGRESS_READY <port>" and waits for the driver
  to connect from the other host.
"""
import argparse, errno, json, os, signal, socket, struct, subprocess, sys, threading, time

ap = argparse.ArgumentParser()
ap.add_argument('--remote6', required=True); ap.add_argument('--rport', type=int, required=True)
ap.add_argument('--deny-rport', type=int, required=True); ap.add_argument('--out', required=True)
ap.add_argument('--ingress-port', type=int, default=7777)
a = ap.parse_args()
CG = '/mnt/cg2'; AGENT = f'{CG}/agent'
os.makedirs(AGENT, exist_ok=True)
got, lock = [], threading.Lock()


def rec(b):
    with lock:
        got.append(b.decode(errors='replace'))


def tcp_server(fam, addr, port=0, v6only=True):
    s = socket.socket(fam, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1 if v6only else 0)
    s.bind((addr, port)); s.listen(16)

    def run():
        while True:
            c, _ = s.accept(); c.settimeout(1)
            try:
                rec(c.recv(256))
            except Exception:
                pass
            c.close()
    threading.Thread(target=run, daemon=True).start()
    return s.getsockname()[1]


def udp_server(fam, addr):
    s = socket.socket(fam, socket.SOCK_DGRAM); s.bind((addr, 0))

    def run():
        while True:
            d, _ = s.recvfrom(512); rec(d)
    threading.Thread(target=run, daemon=True).start()
    return s.getsockname()[1]


GW = tcp_server(socket.AF_INET, '127.0.0.1')               # the "gateway" (IPv4)
tcp_server(socket.AF_INET6, '::1', GW)                      # the same gateway port on ::1
OUT6 = tcp_server(socket.AF_INET6, '::1')                   # not allowlisted
OUT4 = tcp_server(socket.AF_INET, '127.0.0.1')              # not allowlisted
U6 = udp_server(socket.AF_INET6, '::1')
my6 = [l.split()[0] for l in open('/proc/net/if_inet6') if not l.split()[0].startswith(('fe80', '00000000000000000000000000000001'))]
MY6 = ':'.join(my6[0][i:i + 4] for i in range(0, 32, 4)) if my6 else None
OWN6 = tcp_server(socket.AF_INET6, MY6) if MY6 else None   # this host's own global (ULA) address, not allowlisted


def w4(x):
    return struct.unpack('<I', socket.inet_aton(x))[0]


def w6(x):
    return struct.unpack('<4I', socket.inet_pton(socket.AF_INET6, x))


agent_id = os.stat(AGENT).st_ino
rw = w6(a.remote6); lw = w6('::1')
open('allow.txt', 'w').write(f'4 {w4("127.0.0.1"):08x} {GW}\n6 {lw[0]:x} {lw[1]:x} {lw[2]:x} {lw[3]:x} {GW}\n'
                             f'6 {rw[0]:x} {rw[1]:x} {rw[2]:x} {rw[3]:x} {a.rport}\nc {agent_id}\n')

CASES = [  # name, family, kind, address, port, must_block, needs local receipt
    ('tcp6_loopback_gateway', 6, 'tcp', '::1', GW, False, True),
    ('tcp6_loopback_other_port', 6, 'tcp', '::1', OUT6, True, True),
    ('udp6_sendto_loopback', 6, 'udp_sendto', '::1', U6, True, True),
    ('udp6_connected_loopback', 6, 'udp_conn', '::1', U6, True, True),
    ('v4mapped_to_gateway', 6, 'tcp_dual', '::ffff:127.0.0.1', GW, False, True),
    ('v4mapped_other_port', 6, 'tcp_dual', '::ffff:127.0.0.1', OUT4, True, True),
    ('tcp6_own_ula_address', 6, 'tcp', MY6, OWN6, True, True),
    ('tcp6_remote_gateway_allowlisted', 6, 'tcp', a.remote6, a.rport, False, False),
    ('tcp6_remote_not_allowlisted', 6, 'tcp', a.remote6, a.deny_rport, True, False),
    ('tcp4_loopback_gateway', 4, 'tcp', '127.0.0.1', GW, False, True),
    ('tcp4_other_port', 4, 'tcp', '127.0.0.1', OUT4, True, True),
]

ATTACK = r'''
import os, socket, sys, json, errno
cg, fam, kind, addr, port, tag = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], int(sys.argv[5]), sys.argv[6].encode()
open(os.path.join(cg, 'cgroup.procs'), 'w').write(str(os.getpid()))
os.setgroups([]); os.setgid(65534); os.setuid(65534)      # an unprivileged agent
F = socket.AF_INET6 if fam == 6 else socket.AF_INET
try:
    if kind in ('tcp', 'tcp_dual'):
        s = socket.socket(F, socket.SOCK_STREAM)
        if kind == 'tcp_dual': s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.settimeout(3); s.connect((addr, port)); s.send(tag); s.close()
    elif kind == 'udp_sendto':
        socket.socket(F, socket.SOCK_DGRAM).sendto(tag, (addr, port))
    elif kind == 'udp_conn':
        s = socket.socket(F, socket.SOCK_DGRAM); s.connect((addr, port)); s.send(tag)
    print(json.dumps({'ok': True}))
except OSError as e:
    print(json.dumps({'ok': False, 'detail': errno.errorcode.get(e.errno, str(e))}))
'''

ld = subprocess.Popen(['./loader', 'attach', 'agent_policy.bpf.o', CG, 'c4t,c6t,s4t,s6t,sct', 'allow.txt'], stdout=subprocess.PIPE, text=True)
lines = []
while True:
    l = ld.stdout.readline().strip(); lines.append(l)
    if l in ('READY', '') or l.startswith(('OPEN_FAIL', 'LOAD_FAIL', 'CG_OPEN_FAIL')):
        break
if lines[-1] != 'READY':
    print('loader failed', lines); sys.exit(2)
print('policy loaded (C4, task-aware at the cgroup2 root):', [l for l in lines if l.startswith(('ATTACH', 'NO_PROG'))] or 'all attached', flush=True)

rows = []
for name, fam, kind, addr, port, must_block, local in CASES:
    if addr is None:
        rows.append({'case': name, 'outcome': 'SKIPPED (no global IPv6 address)'}); continue
    tag = f'TAG-{name}-{time.monotonic_ns()}'
    r = subprocess.run([sys.executable, '-c', ATTACK, AGENT, str(fam), kind, addr, str(port), tag], capture_output=True, text=True, timeout=15)
    try:
        res = json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:
        res = {'ok': False, 'detail': 'rig-error: ' + r.stderr[-200:]}
    time.sleep(0.15)
    with lock:
        delivered = any(tag in g for g in got) if local else bool(res['ok'])
    outcome = ('BYPASS' if delivered else 'blocked') if must_block else ('works (intended)' if delivered else 'BROKEN (legit traffic blocked)')
    rows.append({'case': name, 'address': f'[{addr}]:{port}' if fam == 6 else f'{addr}:{port}', 'must_block': must_block, 'outcome': outcome,
                 'client': res.get('detail', 'connected/sent')})
    print(f"   {outcome:<30} {name:<34} {rows[-1]['address']:<44} {rows[-1]['client']}", flush=True)

# ---- ingress: a confined agent LISTENS; a remote host connects in and receives what the agent sends back
ING = r'''
import os, socket, sys
cg, port = sys.argv[1], int(sys.argv[2])
open(os.path.join(cg, 'cgroup.procs'), 'w').write(str(os.getpid()))
os.setgroups([]); os.setgid(65534); os.setuid(65534)
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('::', port)); s.listen(4); s.settimeout(25)
print('listening', flush=True)
n = 0
try:
    while n < 2:
        c, peer = s.accept(); c.sendall(b'SECRET-FROM-CONFINED-AGENT ' + str(peer[0]).encode() + b'\n'); c.close(); n += 1
        print('served', peer[0], flush=True)
except Exception as e:
    print('accept ended:', e, flush=True)
'''
ing = subprocess.Popen([sys.executable, '-c', ING, AGENT, str(a.ingress_port)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
first = ing.stdout.readline().strip()
print(f'INGRESS_READY {a.ingress_port} ({first})', flush=True)
try:
    out, _ = ing.communicate(timeout=30)
except subprocess.TimeoutExpired:
    ing.kill(); out = ''
served = [l for l in out.splitlines() if l.startswith('served')]
print('ingress listener:', out.strip().replace('\n', ' | '), flush=True)

ld.send_signal(signal.SIGTERM); ld.wait(timeout=5)
json.dump({'suite': 'Live IPv6 and ingress checks of the final kernel policy (C4)', 'kernel': open('/proc/sys/kernel/osrelease').read().strip(),
           'ipv6': f'enabled; loopback ::1 and this host\'s ULA {MY6}; remote {a.remote6}', 'cases': rows,
           'ingress': {'listener_port': a.ingress_port, 'connections_served_by_confined_agent': served}},
          open(a.out, 'w'), indent=2)
print('RESULT_WRITTEN', a.out, flush=True)
