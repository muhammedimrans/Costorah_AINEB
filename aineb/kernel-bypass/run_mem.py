import subprocess, json, os, time
def run(cmd, timeout=120):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    try: return json.loads(r.stdout.strip().splitlines()[-1])
    except Exception: return {'error': (r.stdout + r.stderr)[-200:], 'rc': r.returncode}
avail = int([l for l in open('/proc/meminfo') if l.startswith('MemAvailable')][0].split()[1]) / 1024
M = 1048576; S = 65536; G = 16777216
mem_cases = [('A', 'prealloc', M, 0), ('B', 'noprealloc', M, 0), ('C', 'prealloc', S, 0), ('D', 'noprealloc', S, 0),
             ('E', 'prealloc', M, S), ('F', 'noprealloc', M, S), ('G', 'prealloc', M, M), ('H', 'noprealloc', M, M),
             ('I', 'noprealloc', G, 0), ('J', 'noprealloc', G, S)]
if avail > 3000: mem_cases.append(('K', 'prealloc', G, 0))
mem = {}
for cid, mode, mx, fill in mem_cases:
    mem[cid] = run(['./mapmem', mode, str(mx), str(fill)]); mem[cid]['case'] = cid
    d = mem[cid]
    print(f"{cid} {mode:<10} max={mx:>9,} fill={fill:>9,}  memlock {d.get('memlock_after_fill_mb')} MB | MemAvailable drop {d.get('memavailable_drop_after_fill_mb')} MB | create {d.get('create_ms')} ms fill {d.get('fill_ms')} ms {d.get('error','')}", flush=True)
lat_cases = [('L1', 'prealloc', S, S), ('L2', 'noprealloc', S, S), ('L3', 'prealloc', M, S), ('L4', 'noprealloc', M, S), ('L5', 'prealloc', M, M), ('L6', 'noprealloc', M, M)]
lat = {}
for cid, mode, mx, fill in lat_cases:
    lat[cid] = run(['./bench', mode, str(mx), str(fill), '300000'], timeout=200); lat[cid]['case'] = cid
    d = lat[cid]; print(f"{cid} {mode:<10} max={mx:>9,} fill={fill:>9,}  in-kernel lookup: {d.get('net_ns_per_lookup')} ns (run {d.get('ns_per_run_with_lookup')} - baseline {d.get('ns_per_run_baseline')}) {d.get('error','')}", flush=True)
def mb(c): return mem[c]['memlock_after_fill_mb'] if c in mem and 'memlock_after_fill_mb' in mem[c] else None
claims = {}
a, b, f_ = mb('A'), mb('B'), mb('F')
claims['plan_claim_1M_87.2MB_to_14.5MB_83pct'] = {
  'measured_prealloc_1M_empty_mb': a, 'measured_noprealloc_1M_empty_mb': b, 'measured_noprealloc_1M_with_65536_entries_mb': f_,
  'reduction_empty_pct': round(100 * (1 - b / a), 1) if a and b else None,
  'reduction_with_65536_entries_pct': round(100 * (1 - f_ / a), 1) if a and f_ else None,
  'if_map_is_actually_filled_to_1M_prealloc_mb': mb('G'), 'noprealloc_filled_to_1M_mb': mb('H'),
  'right_sized_65536_prealloc_mb': mb('C')}
k, i_ = mb('K'), mb('I')
claims['plan_claim_16.7M_startup_OOM_eliminated'] = {
  'prealloc_16.7M_mb': k, 'noprealloc_16.7M_empty_mb': i_, 'noprealloc_16.7M_with_65536_entries_mb': mb('J'),
  'reduction_pct': round(100 * (1 - i_ / k), 1) if k and i_ else None,
  'create_ms_prealloc': mem.get('K', {}).get('create_ms'), 'create_ms_noprealloc': mem.get('I', {}).get('create_ms'),
  'vm_total_ram_mb': 3991}
claims['plan_claim_1.73us_p50_lookup_latency'] = {
  'in_kernel_net_ns_per_lookup': {c: lat[c].get('net_ns_per_lookup') for c in lat},
  'note': 'measured with BPF_PROG_TEST_RUN (no syscall overhead), average over 300k runs, best of 5; the plan quoted 1.73 us p50 as a result of the fix, but it is a baseline figure from the old prealloc map'}
json.dump({'suite': 'BPF hash map memory + lookup latency: checking the FO-06 / IMP-06 claims on a real kernel',
  'environment': {'kernel': open('/proc/sys/kernel/osrelease').read().strip(), 'cpus': os.cpu_count(), 'key_bytes': 16, 'value_bytes': 16,
                  'method': 'memlock from /proc/self/fdinfo (kernel map_mem_usage) cross-checked with MemAvailable drop; latency via BPF_PROG_TEST_RUN'},
  'memory': mem, 'latency': lat, 'claims_checked': claims},
  open('/home/claude/aineb-token/results/phase9_map_memory_results.json', 'w'), indent=2)
print(json.dumps(claims, indent=1))
