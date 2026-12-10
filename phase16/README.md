# Phase 16: held-out injection evaluation, trained classifier, SaaS platform agents

The code for phases 15, 16 and 17 is one package: `../phase17/aineb-token.zip` (sha256 in `evidence/SHA256SUMS`).
This folder holds the phase 16 write-up and its result files, which are byte-identical copies of the package's
`results/` files.

| File | What it shows |
|---|---|
| `UPDATE_phase16_inspection_and_platform_agents.md` | what was built, the held-out table, the limits |
| `phase16_inspection_results.json` | held-out InjecAgent + BIPIA evaluation, pinned classifier, sidecar failure handling: 13 of 13 checks |
| `phase16_platform_results.json` | Copilot Studio / Agentforce / Foundry-shaped agents in DPoP and bearer tiers: 19 of 19 checks |

The held-out corpus is in the package (`attack/corpus/heldout_corpus.json`, built by `tools/datasets/build_heldout.py`
from InjecAgent and BIPIA at pinned commits; MIT licences copied next to it). The model is `models/injection-clf-v1.bin`.
