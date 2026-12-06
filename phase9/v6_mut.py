import subprocess, struct, socket, re, shutil, json
GW = 9000
def w4(a): return struct.unpack('<I', socket.inet_aton(a))[0]
def w6(a): return struct.unpack('<4I', socket.inet_pton(socket.AF_INET6, a))
cases = [('4',6,'127.0.0.1',GW,1),('4',6,'127.0.0.1',GW+1,0),('4',6,'10.0.0.1',GW,0),('4',17,'127.0.0.1',GW,0),('4',132,'127.0.0.1',GW,0),
 ('6',6,'::1',GW,1),('6',6,'::1',GW+1,0),('6',6,'2001:db8::1',GW,0),('6',17,'::1',GW,0),
 ('6',6,'::ffff:127.0.0.1',GW,1),('6',6,'::ffff:127.0.0.1',GW+1,0),('6',6,'::ffff:10.0.0.1',GW,0),('6',17,'::ffff:127.0.0.1',GW,0),
 ('6',6,'::127.0.0.1',GW,0),('6',6,'64:ff9b::7f00:1',GW,0),('6',6,'0:0:1:ffff::7f00:1',GW,0)]
open('allow_t.txt','w').write(f"4 {w4('127.0.0.1'):08x} {GW}\n6 0 0 0 01000000 {GW}\n")
inp=''.join(f"{k} {p} "+' '.join(f"{x:x}" for x in ((w4(a),0,0,0) if k=='4' else w6(a)))+f" {po}\n" for k,p,a,po,_ in cases)
src=open('agent_policy.bpf.c').read()
muts={'original':(None,None),
 'M1 drop the v4-mapped branch':("if (a == 0 && b == 0 && c == bpf_htonl(0x0000ffff)) return decide4(proto, d, port);","/* removed */"),
 'M2 decide4 allows non-TCP':("static __always_inline int decide4(__u32 proto, __u32 ip, __u16 port)\n{\n\tif (proto != IPPROTO_TCP) return 0;","static __always_inline int decide4(__u32 proto, __u32 ip, __u16 port)\n{"),
 'M3 decide6 ignores protocol':("static __always_inline int decide6(__u32 proto, __u32 a, __u32 b, __u32 c, __u32 d, __u16 port)\n{\n\tif (proto != IPPROTO_TCP) return 0;","static __always_inline int decide6(__u32 proto, __u32 a, __u32 b, __u32 c, __u32 d, __u16 port)\n{"),
 'M4 v4-mapped check ignores the embedded address (always allow)':("return decide4(proto, d, port);\n","return 1;\n")}
res=[]
for name,(a,b) in muts.items():
    s=src if a is None else src.replace(a,b,1)
    assert a is None or a in src, name
    open('mut.bpf.c','w').write(s)
    r=subprocess.run('clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c mut.bpf.c -o mut.bpf.o',shell=True,capture_output=True,text=True)
    if r.returncode: print(name,'COMPILE ERROR',r.stderr[:200]); continue
    o=subprocess.run(['./loader','testrun','mut.bpf.o','allow_t.txt'],input=inp,capture_output=True,text=True).stdout.strip().splitlines()[1:]
    bad=[i for i,(c,x) in enumerate(zip(cases,o)) if int(x)!=c[4]]
    res.append({'mutation':name,'mismatching_cases':len(bad),'result':'KILLED' if bad else ('baseline passes' if a is None else 'SURVIVED')})
    print(f"{res[-1]['result']:<16} {name:<62} mismatching cases: {len(bad)}")
d=json.load(open('/home/claude/aineb-token/results/phase9_bypass_results.json')); d['ipv6_logic_mutation_check']=res
json.dump(d,open('/home/claude/aineb-token/results/phase9_bypass_results.json','w'),indent=2)
