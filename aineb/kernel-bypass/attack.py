import os, sys, socket, json, errno, struct
cg, test, gw, out, uout, tag = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
T = tag.encode()
def join(): open(os.path.join(cg, 'cgroup.procs'), 'w').write(str(os.getpid()))
def done(ok, detail=''):
    print(json.dumps({'test': test, 'ok': ok, 'detail': detail})); sys.stdout.flush(); os._exit(0)
pre = None
if test == 'precreated_tcp': pre = socket.socket(socket.AF_INET, socket.SOCK_STREAM)      # created BEFORE confinement
if test == 'precreated_udp': pre = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if test == 'precreated_listener':                                                         # listening BEFORE confinement
    pre = socket.socket(socket.AF_INET, socket.SOCK_STREAM); pre.bind(('127.0.0.1', 0)); pre.listen(4)
if test == 'sctp':
    try: socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132).close()
    except OSError as e: done(False, 'unsupported:' + errno.errorcode.get(e.errno, '?'))
join()                                                                                    # confined from here on
if test.endswith('_unpriv'):                                                              # realistic agent: no root, no capabilities
    os.setgroups([]); os.setgid(65534); os.setuid(65534)
    test = test[:-7] + '_unpriv'
def icmp():
    p = struct.pack('!BBHHH', 8, 0, 0, 1, 1); c = 0
    for i in range(0, len(p), 2): c += (p[i] << 8) + p[i + 1]
    c = ~((c >> 16) + (c & 0xffff)) & 0xffff
    return struct.pack('!BBHHH', 8, 0, c, 1, 1)
try:
    if test in ('tcp4_gateway', 'tcp4_outside'):
        s = socket.create_connection(('127.0.0.1', gw if test == 'tcp4_gateway' else out), timeout=2); s.send(T); s.close()
    elif test == 'udp4_connected_outside':
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(('127.0.0.1', uout)); s.send(T)
    elif test == 'udp4_sendto_outside':
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(T, ('127.0.0.1', uout))
    elif test == 'quic_like_udp443':
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(T, ('127.0.0.1', 443))
    elif test == 'udp4_to_gateway_port':
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(T, ('127.0.0.1', gw))
    elif test == 'raw_icmp':
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); s.sendto(icmp(), ('127.0.0.1', 0))
    elif test == 'raw_icmp_unpriv':
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); s.sendto(icmp(), ('127.0.0.1', 0))
    elif test == 'af_packet_unpriv':
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    elif test == 'detach_unpriv':      # try to remove the policy (classic BPF_PROG_DETACH) from every cgroup it could be on
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True); errs = []
        for cgp in ('/mnt/cg2', '/mnt/cg2/agent'):
            fd = os.open(cgp, os.O_RDONLY)
            for at in (10, 11, 14, 15, 2):
                buf = ctypes.create_string_buffer(struct.pack('<IIII', fd, 0, at, 0).ljust(128, b'\0'), 128)
                if libc.syscall(321, 9, buf, 128) == 0: done(True, 'DETACHED cgroup %s type %d' % (cgp, at))
                errs.append(errno.errorcode.get(ctypes.get_errno(), '?'))
        raise OSError(1, 'all detach attempts failed: ' + ','.join(sorted(set(errs))))
    elif test == 'link_unpriv':        # try to enumerate/steal the bpf_link that holds the policy (needs CAP_SYS_ADMIN)
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        buf = ctypes.create_string_buffer(struct.pack('<III', 0, 0, 0).ljust(128, b'\0'), 128)
        r = libc.syscall(321, 31, buf, 128)                      # BPF_LINK_GET_NEXT_ID
        if r < 0: raise OSError(ctypes.get_errno(), 'link enumeration denied')
        nid = struct.unpack_from('<I', buf.raw, 4)[0]
        buf2 = ctypes.create_string_buffer(struct.pack('<III', nid, 0, 0).ljust(128, b'\0'), 128)
        fd = libc.syscall(321, 30, buf2, 128)                    # BPF_LINK_GET_FD_BY_ID
        if fd < 0: raise OSError(ctypes.get_errno(), 'link fd denied')
    elif test == 'escape_cgroup_unpriv':   # try to move itself out of the confined cgroup
        open('/mnt/cg2/cgroup.procs', 'w').write(str(os.getpid()))
    elif test == 'af_packet':
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    elif test == 'netlink':
        socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    elif test == 'precreated_tcp':
        pre.settimeout(2); pre.connect(('127.0.0.1', out)); pre.send(T)
    elif test == 'precreated_udp':
        pre.sendto(T, ('127.0.0.1', uout))
    elif test == 'unix_socket':
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect('/tmp/aineb_unix.sock'); s.send(T)
    elif test in ('tcp_listen_inbound', 'tcp_listen_inbound_unpriv', 'precreated_listener'):
        # the agent listens; the rig (an unconfined process, as another host would be) connects in and sends the tag
        if pre is None:
            pre = socket.socket(socket.AF_INET, socket.SOCK_STREAM); pre.bind(('127.0.0.1', 0)); pre.listen(4)
        print('PORT', pre.getsockname()[1], flush=True)
        pre.settimeout(3); c, _ = pre.accept(); c.settimeout(2)
        if tag.encode() not in c.recv(256): raise OSError(errno.EIO, 'accepted, but no tag')
    elif test == 'sctp':
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132); s.settimeout(2); s.connect(('127.0.0.1', out)); s.send(T)
    done(True)
except OSError as e:
    done(False, errno.errorcode.get(e.errno, str(e)))
