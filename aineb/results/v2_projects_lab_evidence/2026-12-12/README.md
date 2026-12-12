# Evidence: v2 projects lab on Google Cloud (M7, 2026-12-12)

Collected from `aineb-gw` straight after the run (03:33 to 03:51 UTC). Write-up: `aineb/docs/UPDATE_v2_projects_lab.md`. Results: `../../v2_projects_lab_results.json` (54/54).

| File | What it is |
|---|---|
| `driver.log` | The driver's own output: one line per check, the fault start times, the finding |
| `per-fault.txt` | `projects_lab_windows.py` over the results file: requests, non-200 answers and connection errors per fault window |
| `attack-gatewayA-rounds.jsonl.gz`, `attack-gatewayB-rounds.jsonl.gz` | One JSON line per round of the attack runner (249 and 257 rounds): every attack (G, N, T, X and XP1 to XP4) with its answer and verdict |
| `attack-alerts-A.jsonl`, `attack-alerts-B.jsonl` | The runner's alerts: 3, all "control failed" (a gateway restart twice, a 502 under packet loss once), none an unexpected allow |

An earlier version of the same run was stopped after 3 minutes and replaced (its soak verdict ignored connection errors); it is not kept. No tokens or keys are in these files (searched).
