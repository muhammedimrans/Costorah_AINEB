# Phase 15: identity lifecycle sync and agent discovery

The code for phases 15, 16 and 17 is one package: `../phase17/aineb-token.zip` (sha256 in `evidence/SHA256SUMS`).
This folder holds the phase 15 write-up and its result files, which are byte-identical copies of the package's
`results/` files.

| File | What it shows |
|---|---|
| `UPDATE_phase15_lifecycle_and_discovery.md` | what was built, how it works, the numbers, the limits |
| `phase15_lifecycle_results.json` | OpenID Shared Signals (CAEP / RISC): 26 of 26 checks |
| `phase15_discovery_results.json` | agent discovery (flow logs, host sensor, MCP configs, inventory): 23 of 23 checks |

Re-run: `evidence/reproduce.sh` (the live namespace checks DH3-DH5 need root).
