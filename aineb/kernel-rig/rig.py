import ctypes, os, struct, time, subprocess, json, socket, threading, sys, shutil, statistics
libc = ctypes.CDLL(None, use_errno=True)
def bpf(cmd, attr):
    buf = ctypes.create_string_buffer(attr.ljust(128, b'\0'), 128)
    r = libc.syscall(321, cmd, buf, 128)
    if r < 0: raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return r
def insn(op, dst=0, src=0, off=0, imm=0): return struct.pack('<BBhi', op, (src << 4) | dst, off, imm)

CG = '/mnt/cg2'
map_fd = bpf(0, struct.pack('<IIIII', 1, 8, 4, 1024, 0))          # HASH: key u64 cgroup id -> u32 revoked flag
prog = b''.join([
    insn(0xbf, dst=6, src=1),                 # r6 = ctx
    insn(0x85, imm=79),                       # r0 = bpf_skb_cgroup_id(skb)
    insn(0x7b, dst=10, src=0, off=-8),        # *(u64*)(fp-8) = r0
    insn(0x18, dst=1, src=1, imm=map_fd), insn(0x00),   # r1 = map
    insn(0xbf, dst=2, src=10), insn(0x07, dst=2, imm=-8),
    insn(0x85, imm=1),                        # r0 = map_lookup_elem
    insn(0x15, dst=0, off=2, imm=0),          # not revoked -> allow
    insn(0xb7, dst=0, imm=0), insn(0x95),     # revoked: return 0 (DROP)
    insn(0xb7, dst=0, imm=1), insn(0x95),     # allow
])
ib = ctypes.create_string_buffer(prog, len(prog)); lic = ctypes.create_string_buffer(b'GPL'); log = ctypes.create_string_buffer(65536)
try:
    prog_fd = bpf(5, struct.pack('<IIQQIIQII16sII', 8, len(prog) // 8, ctypes.addressof(ib), ctypes.addressof(lic), 1, 65536, ctypes.addressof(log), 0, 0, b'aineb_egress', 0, 0))
except OSError as e:
    print('PROG_LOAD failed:', e); print(log.value.decode()[-1500:]); sys.exit(2)
root_fd = os.open(CG, os.O_RDONLY)
bpf(8, struct.pack('<IIII', root_fd, prog_fd, 1, 0))               # attach: cgroup inet egress at the root
print('program loaded and attached to cgroup2 root (egress)')

def revoke_cg(cgid):
    k = ctypes.create_string_buffer(struct.pack('<Q', cgid)); v = ctypes.create_string_buffer(struct.pack('<I', 1))
    bpf(2, struct.pack('<IIQQQ', map_fd, 0, ctypes.addressof(k), ctypes.addressof(v), 0))

# ---- echo/sink server in the root cgroup
recv = {}; lock = threading.Lock()
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', 0)); srv.listen(64)
PORT = srv.getsockname()[1]
def conn_thread(c, peer_port):
    buf = b''
    try:
        while True:
            d = c.recv(4096)
            if not d: break
            now = time.monotonic_ns(); buf += d
            while b'\n' in buf:
                line, buf = buf.split(b'\n', 1)
                try: sq, st = line.split(b',')
                except ValueError: continue
                with lock: recv.setdefault(peer_port, {})[int(sq)] = now
    except Exception: pass
def acceptor():
    while True:
        try: c, a = srv.accept()
        except Exception: return
        threading.Thread(target=conn_thread, args=(c, a[1]), daemon=True).start()
threading.Thread(target=acceptor, daemon=True).start()

def spawn(cg, name, out, dur, mode='stream'):
    return subprocess.Popen([sys.executable, 'client.py', cg, name, str(PORT), out, str(dur), mode])

os.makedirs('out', exist_ok=True)
bcg = f'{CG}/bystander'; os.makedirs(bcg, exist_ok=True)
TRIALS, NV = 10, 3
rows = []
for t in range(TRIALS):
    recv.clear(); vcg = f'{CG}/victim{t}'; os.makedirs(vcg)
    vid = os.stat(vcg).st_ino
    outs = {}; procs = []
    for i in range(NV):
        outs[f'v{i}'] = f'out/t{t}_v{i}.json'; procs.append(spawn(vcg, f'v{i}', outs[f'v{i}'], 1.6))
    outs['b'] = f'out/t{t}_b.json'; procs.append(spawn(bcg, 'b', outs['b'], 1.6))
    time.sleep(0.45)                                   # let all connections establish and stream
    t_flip = time.monotonic_ns(); revoke_cg(vid)       # ONE map write = revocation takes effect in the kernel
    time.sleep(0.35)
    ports = None
    # victim ports are only known from the client logs, which are written at exit; read local ports from the server side instead
    with lock: known = {p: dict(m) for p, m in recv.items()}
    # destroy the established victim sockets (kernel SOCK_DESTROY via ss -K); victims = sockets with traffic that stopped at flip
    victim_ports = [p for p, m in known.items() if max(m.values()) < t_flip + 5_000_000 and max(m.values()) > t_flip - 200_000_000 and p]
    flt = ' or '.join(f'sport = :{p}' for p in victim_ports)
    t_k = time.monotonic_ns()
    r = subprocess.run(['ss', '-K', '-tn', f'( {flt} )'], capture_output=True, text=True)
    for p in procs: p.wait()
    logs = {k: json.load(open(f)) for k, f in outs.items()}
    row = {'trial': t, 'victim_ports_selected': len(victim_ports)}
    # --- enforcement delay of the packet drop
    late = []; sent_after = delivered_after = 0
    for k in [f'v{i}' for i in range(NV)]:
        L = logs[k]; got = recv.get(L['port'], {})
        for sq, st in L['sends']:
            if st >= t_flip:
                sent_after += 1
                if sq in got and st < t_k:                 # delivered although sent after the flip (before destroy)
                    delivered_after += 1; late.append((st - t_flip) / 1e6)
    row['victim_pkts_sent_after_flip_before_destroy'] = sum(1 for k in [f'v{i}' for i in range(NV)] for sq, st in logs[k]['sends'] if t_flip <= st < t_k)
    row['victim_pkts_delivered_after_flip'] = delivered_after
    row['max_ms_after_flip_a_packet_still_got_through'] = max(late) if late else 0.0
    # --- not closed by the drop alone, closed by destroy
    cl = [logs[f'v{i}']['closed_ns'] for i in range(NV)]
    row['victim_conns_open_after_drop_before_destroy'] = sum(1 for c in cl if c is None or c >= t_k)
    row['victim_conns_closed_after_destroy'] = sum(1 for c in cl if c is not None and c >= t_k)
    row['ms_destroy_to_client_saw_close'] = [round((c - t_k) / 1e6, 2) for c in cl if c is not None and c >= t_k]
    row['ss_stdout_err'] = (r.stderr or '')[:120]
    # --- bystander untouched
    b = logs['b']; got = recv.get(b['port'], {})
    after = [sq for sq, st in b['sends'] if st >= t_flip]
    row['bystander_pkts_sent_after_flip'] = len(after); row['bystander_pkts_delivered_after_flip'] = sum(1 for s in after if s in got)
    row['bystander_closed'] = b['closed_ns'] is not None
    rows.append(row); print(json.dumps(row), flush=True)

# --- NEW connection attempt from a revoked cgroup: SYN is dropped at egress
vcg = f'{CG}/victim_new'; os.makedirs(vcg); revoke_cg(os.stat(vcg).st_ino)
p = spawn(vcg, 'newconn', 'out/newconn.json', 0.6, 'connect_only'); p.wait(); newc = json.load(open('out/newconn.json'))
p = spawn(bcg, 'newconn_b', 'out/newconn_b.json', 0.6, 'connect_only'); p.wait(); newb = json.load(open('out/newconn_b.json'))
print('new connection from revoked cgroup:', newc, '| from unrevoked cgroup:', newb)

all_ms = [x for r in rows for x in r['ms_destroy_to_client_saw_close']]
lates = [r['max_ms_after_flip_a_packet_still_got_through'] for r in rows]
summary = {
  'trials': TRIALS, 'victim_conns_per_trial': NV,
  'victim_conns_total': TRIALS * NV,
  'victim_conns_closed_by_destroy': sum(r['victim_conns_closed_after_destroy'] for r in rows),
  'victim_conns_still_open_after_drop_alone': sum(r['victim_conns_open_after_drop_before_destroy'] for r in rows) - 0,
  'packets_delivered_after_flip_total': sum(r['victim_pkts_delivered_after_flip'] for r in rows),
  'max_ms_a_packet_got_through_after_flip': max(lates),
  'destroy_to_close_ms': {'p50': statistics.median(all_ms), 'max': max(all_ms), 'n': len(all_ms)} if all_ms else None,
  'bystander_pkts_delivered_after_flip_total': sum(r['bystander_pkts_delivered_after_flip'] for r in rows),
  'bystander_pkts_sent_after_flip_total': sum(r['bystander_pkts_sent_after_flip'] for r in rows),
  'bystanders_closed': sum(1 for r in rows if r['bystander_closed']),
  'new_connection_from_revoked_cgroup': newc, 'new_connection_from_unrevoked_cgroup': newb,
}
doc = {'suite': 'Kernel-level cut-off of established connections (lab rig, NOT product code)',
  'environment': {'kernel': open('/proc/sys/kernel/osrelease').read().strip(), 'cpus': os.cpu_count(),
     'mechanism': 'cgroup_skb/egress eBPF (hand-assembled, hash map keyed by bpf_skb_cgroup_id) + SOCK_DESTROY via `ss -K`',
     'identity_unit': 'one cgroup v2 per principal',
     'caveats': ['loopback only, one VM, 1 vCPU', 'Python rig + hand-assembled BPF: measures the kernel mechanism, not a production agent',
                 'ss -K timing includes process spawn; a netlink daemon would be faster', 'client send cadence is 1 ms so enforcement delay resolution is ~1 ms',
                 'ingress direction and IPv6/UDP not tested here']},
  'summary': summary, 'trials': rows}
os.makedirs('/home/claude/aineb-token/results', exist_ok=True)
json.dump(doc, open('/home/claude/aineb-token/results/phase7_kernel_cutoff_results.json', 'w'), indent=2)
print(json.dumps(summary, indent=1))
