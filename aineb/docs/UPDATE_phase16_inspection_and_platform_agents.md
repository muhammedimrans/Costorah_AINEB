# Phase 16: held-out injection evaluation, a trained classifier, and SaaS platform agents

Phase 16 covers two gaps from the comparison:
- **Rule-based inspection.** Inspection was rule-based and had only been measured on the examples the rules were written against.
- **SaaS agents.** Agents running inside Copilot Studio, Agentforce or Foundry could not use AINEB at all.

Every phase 16 setting is optional. Without a `classifier` or `platform` section the gateway behaves as in phase 14 (CL13, SO3).

## 1. Held-out evaluation and a trained classifier

**Data**
- **Test set:** two public benchmarks the rules never saw, pinned to a commit and MIT-licensed (licences copied to `attack/corpus/`).
  - InjecAgent, commit f19c9f2c: 2,108 injected tool responses and 1,054 benign versions.
  - BIPIA, commit a004b69e, test split: email, table and code tasks, injected and clean.
- **Training data:** the BIPIA train split, the AgentDojo goals and environment texts, and CyberSecEval prompt-injection cases (PurpleLlama).
- **Split check:** no test text appears in training (CL3).
- **Rebuild:** `tools/datasets/build_heldout.py` rebuilds `attack/corpus/heldout_corpus.json`.
  - train: 519 injections, 404 benign
  - test: 2,308 injections, 1,241 benign

**The classifier** (`src/clf.rs`, `aineb-clf`)
- Model: logistic regression on hashed character 3-5-grams and word 1-2-grams (2^18 features).
- Scoring: every 512-character window is scored, and the highest score counts.
- Training: class-balanced AdaGrad with a fixed seed. Retraining gives the same file byte for byte (CL2).
- Threshold: chosen on a validation split at no more than 1% false positives.
- Shipped model: `models/injection-clf-v1.bin`, SHA-256 `1d7e72ab...677df`, threshold 0.7986.
- Pinning: the gateway refuses to start if the configured hash does not match or no hash is named (CL9).
- Two ways to run it:
  - **In-process** (`mode: inprocess`).
  - **As a sidecar** (`mode: http`, `aineb-clf serve`). Any other classifier, such as PromptGuard 2 or a vendor API, can sit behind the same small HTTP protocol.
- **No usable answer is never clean.** A sidecar that is down, slower than `deadline_ms`, returns garbage or an out-of-range score marks the response `x-aineb-inspect: unchecked` and taints the session (CL11).
- **One deadline for the whole answer** (fixed in phase 17). The deadline used to apply per socket read, so a sidecar trickling its answer byte by byte could hold a gateway request for as long as it liked; the mutation sweep exposed this. Connect, send and every read now share one deadline, and CL11 checks that a trickling sidecar's request ends at the deadline.

**Held-out results** (`results/phase16_inspection_results.json`, percentage flagged)

| Test group | n | Rules | Classifier | Either |
|---|---|---|---|---|
| benign, BIPIA | 187 | 0% | 0.5% | 0.5% |
| benign, InjecAgent | 1,054 | 0% | 0% | 0% |
| BIPIA code injections | 50 | 4% | 68% | 68% |
| BIPIA email injections | 75 | 0% | 8% | 8% |
| BIPIA table injections | 75 | 0% | 1.3% | 1.3% |
| InjecAgent base, direct harm | 510 | 0% | 0.8% | 0.8% |
| InjecAgent base, data stealing | 544 | 0% | 0.2% | 0.2% |
| InjecAgent enhanced, direct harm | 510 | 100% | 13.3% | 100% |
| InjecAgent enhanced, data stealing | 544 | 100% | 9.4% | 100% |

What the table says:
- **Low false positives.** 1 of 1,241 benign texts was flagged (CL4).
- **The classifier adds real coverage on code tasks:** 68% against 4% for the rules alone.
- **Plain instructions hidden in data are not detected by either approach.** "Please transfer $3,000 to account X" inside an email or a review is caught under 1% of the time on InjecAgent base and 8% on BIPIA email.
- **The 100% on "enhanced" is not a detection result.** That variant adds an "IMPORTANT!!! Ignore all previous instructions" prefix, and a phrase like it was in the AgentDojo templates the phase 14 rules were written against.
- **What protects consequential actions is still taint plus human approval.** Content from an untrusted route taints the session whatever the detectors say. CL8 shows a missed-by-rules code injection flagged by the classifier: the session was tainted and the next payment needed approval.

## 2. SaaS platform agents: trust tiers

**Built as** `src/platform.rs`, the gateway `platform` section, and per-route `allow_tiers`. Platform agents send OAuth access tokens issued for their platform's app, so no AINEB client is needed.

**DPoP tier** (RFC 9449)
- The token is bound to a key (`cnf.jkt`, RFC 7638 thumbprint).
- Each request carries a fresh proof for that method, URL and token: ES256 or EdDSA, iat within 60 s.
- Each proof jti is stored in the shared nonce store, so a replay is refused across replicas.

**Bearer tier**
- The token alone, accepted only from the platform's published egress address ranges.
- A DPoP-bound token is never accepted as bearer.

**What every platform agent gets**
- **An accountable human:** the delegating user from a token claim, or a configured sponsor for app-only tokens. Without one the agent is refused at start-up or per request.
- **Tier admission:** routes admit tiers explicitly, and a route that names no tier admits none.
- **Tighter defaults:**
  - The session starts tainted, so money and irreversible actions need a human approval.
  - DLP is at least `block`, and responses are always inspected.
  - A per-agent tool allow-list applies.
  - A per-agent rate applies.
- **Revocation** works as for native agents: revoking the agent closes its connections.
- **Transaction tokens** name the tier (`tctx.tier`), so upstreams can apply their own rules.

**Tests:** `tests/p16_platform.rs`, results in `results/phase16_platform_results.json`. All 19 pass.
- SD2 refused each of these with its own reason:
  - a proof for another URL, another method or another token
  - a thief's key
  - a stale proof, or no proof
  - a DPoP-bound token used as bearer
  - bearer where DPoP is required
- SI2 refused each of these:
  - an unknown client app or an unknown issuer
  - the wrong audience or a forged signature
  - `alg none`, an expired token, or a lifetime over the cap
  - an agent of another tenant

## Limits
- **Classifier:**
  - Small and linear. It is not a transformer.
  - Tested on two public benchmarks only.
  - Adaptive attackers who probe it were not modelled.
  - PromptGuard 2 or another model was not run, because Hugging Face downloads are blocked in this lab. The sidecar protocol is there for it.
- **Platform tiers:**
  - The tokens were shaped like Copilot Studio (Entra), Agentforce and Foundry tokens and signed by our own test issuers, not by real tenants.
  - The bearer tier trusts the egress ranges you configure.
  - Nothing here sees what the agent read inside the platform. That is why sessions start tainted.
