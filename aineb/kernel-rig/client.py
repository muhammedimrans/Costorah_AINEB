import os, sys, socket, time, json, threading
cg, name, port, out, dur, mode = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], float(sys.argv[5]), sys.argv[6]
open(os.path.join(cg, 'cgroup.procs'), 'w').write(str(os.getpid()))
if mode == 'connect_only':           # try a NEW connection from a (revoked) cgroup
    t = time.monotonic_ns()
    try:
        s = socket.create_connection(('127.0.0.1', port), timeout=dur); res = 'connected'
    except Exception as e:
        res = 'failed:' + type(e).__name__
    json.dump({'name': name, 'result': res, 'ms': (time.monotonic_ns() - t) / 1e6}, open(out, 'w')); sys.exit()
s = socket.create_connection(('127.0.0.1', port)); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
local = s.getsockname()[1]
sends = []; closed = [None]
def reader():
    try:
        while True:
            if not s.recv(1): break
    except Exception: pass
    closed[0] = time.monotonic_ns()
threading.Thread(target=reader, daemon=True).start()
seq = 0; end = time.monotonic() + dur
while time.monotonic() < end and closed[0] is None:
    t = time.monotonic_ns()
    try: s.send(f"{seq},{t}\n".encode())
    except Exception: break
    sends.append((seq, t)); seq += 1
    time.sleep(0.001)
time.sleep(0.05)
json.dump({'name': name, 'port': local, 'closed_ns': closed[0], 'sends': sends}, open(out, 'w'))
