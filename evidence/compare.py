#!/usr/bin/env python3
"""Compare freshly generated result files with the committed evidence.

Usage: compare.py <committed results dir> <fresh results dir> <unix time the run started> [--kernel]

A result counts as reproduced when the fresh file was written by this run, has the same set of check IDs,
and none of them failed. Timings (latency, failover) differ from run to run and are shown, not compared.
"""
import json, os, sys

committed_dir, fresh_dir, started = sys.argv[1], sys.argv[2], float(sys.argv[3])
kernel_rerun = '--kernel' in sys.argv[4:]
multihost_rerun = '--multihost' in sys.argv[4:]

# Files that need a root kernel lab are only regenerated with --kernel. The mutation summary is never rewritten:
# --mutants writes results/mutation_rerun.json and prints its own verdict (see evidence/mutation/README.md).
KERNEL_FILES = {
    'phase7_kernel_cutoff_results.json': 'needs root and cgroup v2 (reproduce.sh --kernel)',
    'phase9_bypass_results.json': 'needs root and cgroup v2 (reproduce.sh --kernel)',
    'phase9_map_memory_results.json': 'needs root (reproduce.sh --kernel)',
}
NOT_RERUN = {} if kernel_rerun else dict(KERNEL_FILES)
NOT_RERUN['mutation_testing.json'] = 'summary of every mutant; reproduce.sh --mutants re-runs them'
NOT_RERUN['mutation_testing_phase14.json'] = 'phase 14 mutant summary; reproduce.sh --mutants re-runs them'
NOT_RERUN['mutation_phase13_on_phase14.json'] = 'phase 13 mutants on phase 14 code; reproduce.sh --mutants re-runs them'
NOT_RERUN['mutation_testing_phase15_17.json'] = 'phase 15-17 mutant summary; reproduce.sh --mutants re-runs them'
if not multihost_rerun:
    NOT_RERUN['phase17_multihost_results.json'] = 'needs root, iproute2 and nftables (reproduce.sh --multihost)'


def checks(doc):
    """Return {check_id: passed} for every result-file layout used in the package."""
    out = {}
    if isinstance(doc.get('checks'), list):                       # phase8, 10, 11, 12, smoke tests
        for i, c in enumerate(doc['checks']):
            key = c.get('id') or c.get('check') or f'#{i}'
            # phase 14 files say "pass"; a check marked skipped never counts as reproduced
            out[key] = bool(c.get('ok', c.get('pass'))) and not c.get('skipped')
    if isinstance(doc.get('results'), list):
        for r in doc['results']:
            if 'subcases' in r:                                     # phase7 security matrix and replay
                for s in r['subcases']:
                    out[f"{r['id']}/{s['label']}"] = not s.get('mismatch') and not s.get('unexpected_allow')
            elif 'test' in r:                                       # phase7 revocation: one record per test
                data = r.get('data', {})
                ok = data.get('all_ok', True)
                if r['test'] == 'propagation_and_kill_latency':
                    ok = data.get('victims_closed_by_reset_or_eof') == data.get('victim_connections') \
                        and data.get('bystanders_still_working') == data.get('bystander_connections')
                out[r['test']] = bool(ok)
    s = doc.get('summary', {})
    if 'victim_conns_closed_by_destroy' in s:                           # phase7 kernel cut-off
        out['all victim connections closed'] = s['victim_conns_closed_by_destroy'] == s['victim_conns_total']
        out['no bystander closed'] = s['bystanders_closed'] == 0
        out['revoked cgroup cannot connect'] = s['new_connection_from_revoked_cgroup']['result'] != 'connected'
        out['other cgroup still connects'] = s['new_connection_from_unrevoked_cgroup']['result'] == 'connected'
    if isinstance(doc.get('matrix'), list):                              # phase9 bypass: outcome per design and attack
        for cfg in doc['matrix']:
            for r in cfg.get('rows', []):
                out[f"{cfg['config'].split()[0]}/{r['test']}"] = r['outcome']
        for c in doc.get('ipv6_logic_testrun', []):
            out[f"ipv6/{c['case']}"] = bool(c['ok'])
        for m in doc.get('ipv6_logic_mutation_check', []):
            out[f"ipv6-mutant/{m['mutation']}"] = m['result'] in ('KILLED', 'baseline passes')
    if isinstance(doc.get('claims_checked'), dict):                      # phase9 map memory: measurements, no pass/fail
        for k in doc['claims_checked']:
            out[f'measured/{k}'] = True
    return out


def same(old, new):
    """Outcome strings (bypass matrix) must match exactly; booleans must be True."""
    return {k: (new[k] == old[k] if isinstance(old.get(k), str) else bool(new[k])) for k in new}


rows, bad = [], 0
for name in sorted(os.listdir(committed_dir)):
    if not name.endswith('.json'):
        continue
    if name in NOT_RERUN:
        rows.append((name, 'not re-run', NOT_RERUN[name]))
        continue
    fresh = os.path.join(fresh_dir, name)
    if not os.path.exists(fresh) or os.path.getmtime(fresh) < started:
        rows.append((name, 'MISSING', 'this run did not write the file'))
        bad += 1
        continue
    old, new = checks(json.load(open(os.path.join(committed_dir, name)))), checks(json.load(open(fresh)))
    failed = [k for k, v in same(old, new).items() if not v]
    missing = sorted(set(old) - set(new))
    if failed or missing or not new:
        rows.append((name, 'DIFFERS', f'{len(failed)} failed, {len(missing)} checks missing: {(failed + missing)[:3]}'))
        bad += 1
    else:
        rows.append((name, 'reproduced', f'{len(new)} of {len(new)} checks pass'))

width = max(len(r[0]) for r in rows)
for name, state, detail in rows:
    print(f'{name:<{width}}  {state:<11} {detail}')
print()
print('ALL REPRODUCED' if bad == 0 else f'{bad} FILE(S) DID NOT REPRODUCE')
sys.exit(1 if bad else 0)
