#!/bin/sh
# Needs: clang (BPF target), libbpf-dev, gcc, Python 3, root, Linux >= 6.x with cgroup v2 mounted at /mnt/cg2:
#   mount -t cgroup2 none /mnt/cg2
set -e
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c agent_policy.bpf.c -o agent_policy.bpf.o
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c agent_lsm.bpf.c -o agent_lsm.bpf.o
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c bench.bpf.c -o bench.bpf.o
gcc -O2 loader.c -o loader -lbpf -lelf -lz
gcc -O2 mapmem.c -o mapmem -lbpf
gcc -O2 bench.c -o bench -lbpf -lelf -lz
echo "built. run:  python3 bypass_rig.py   (bypass matrix)   |   python3 run_mem.py   (map memory + latency)   |   python3 v6_mut.py"
