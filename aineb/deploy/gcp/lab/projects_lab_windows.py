#!/usr/bin/env python3
"""Per-fault breakdown of a projects_lab.py run, from the raw load slices it saves in its results file.
Usage: python3 projects_lab_windows.py results/v2_projects_lab_results.json
A slice of load belongs to a fault if it overlaps the fault's window (8 s either side). The own-route slices of each fault are
counted: requests, answers other than 200, and connection errors. Cross-project slices are counted across the whole run."""
import json, sys
from collections import Counter
r = json.load(open(sys.argv[1])); m = r['metrics']
W, S = m['fault_windows_s_from_start'], m['load_slices']   # slice: [t0, t1, gateway, agent, kind, responses, codes, errors, p50_ms, p99_ms]
own = [s for s in S if s[4] == 'own']
print(f'{"fault":44s} {"window s":>9s} {"slices":>6s} {"requests":>8s} {"non-200":>8s} {"conn errors":>11s}')
for a, b, w in W:
    ov = [s for s in own if s[0] <= b + 8 and s[1] >= a - 8]
    non200 = sum(v for s in ov for k, v in s[6].items() if k != '200'); errs = sum(sum((s[7] or {}).values()) for s in ov)
    print(f'{w:44s} {a:4d}-{b:<4d} {len(ov):6d} {sum(s[5] for s in ov):8d} {non200:8d} {errs:11d}')
out = [s for s in own if not any(s[0] <= b + 8 and s[1] >= a - 8 for a, b, _ in W)]
print(f'{"outside every window":44s} {"":>9s} {len(out):6d} {sum(s[5] for s in out):8d} {sum(v for s in out for k, v in s[6].items() if k != "200"):8d} {sum(sum((s[7] or {}).values()) for s in out):11d}')
cr = [s for s in S if s[4] == 'cross']
print(f'cross-project: {sum(s[5] for s in cr)} attempts in {len(cr)} slices, answers {dict(Counter(k for s in cr for k, v in s[6].items() for _ in range(v)))}')
