# Phase 13: the six planned items, built and tested

Before this phase the Costorah AINEB app listed six capabilities as Planned. Each now has code, a test suite that
writes a result file, and deliberate code breakages (mutants) that prove the tests notice when it is broken.

| Planned item | Built as | Result file | Mutants |
|---|---|---|---|
| Identity intake from Entra ID, Okta or SPIFFE/SPIRE | `aineb-idsvc`: RFC 8693 token exchange (human OIDC token + agent JWT-SVID + proof of key) under an explicit grant; strict JOSE verifier (`src/jose.rs`) | `phase13_identity_results.json` | I1-I31 |
| OWASP Coraza WAF with Monitor -> Enforce rollout | `waf/aineb-waf` (Coraza v3.3.3 + CRS v4) sidecar; per-route `off` / `monitor` / `enforce` in the gateway, fail closed | `phase13_waf_results.json` | W1-W13 (gateway side) |
| Automated pre-deployment checks for Envoy, APISIX, Istio and eBPF configs | `aineb-scan check` (FO-01..06, AN-01..04, IS-01..02; text / JSON / SARIF) | `phase13_scan_results.json` | F1-F23 |
| Live synthetic attacker running the attacks against staging | `aineb-attack` (control request + every attack each round, alert file, hook, exit code) | `phase13_attacker_results.json` | A1-A9 |
| Atomic bundle deployer with signature check and rollback | `aineb-deploy` (Ed25519 manifest, anti-rollback, one rename, validate + health + automatic rollback) | `phase13_deploy_results.json` | B1-B16 |
| "Scan for the 6 silent fail-opens in 60 seconds" | `aineb-scan quick DIR` (deadline, symlink-loop safe, exit 1 on FAIL) | `phase13_scan_results.json` (SC17) | covered by F* |

## What was run for real (not simulated)
- **SPIRE 1.11.0** server and agent (join token, unix workload attestor): real JWT-SVIDs from the Workload API, a real
  JWT key rotation and revocation of the old authority.
- **Envoy 1.31.0** release binary: FO-01 (route cache), FO-02 (in-place RDS write), FO-04 (failure_mode_allow) and
  FO-06 (envoy.string pools) reproduced live and matched by the scanner's verdict; signed bundles deployed to a live
  Envoy, a bad release rolled back by the health check, `envoy --mode validate` as the validation step.
- **Coraza + OWASP CRS v4**: SQL injection, XSS in JSON, command injection, path traversal and Log4Shell blocked;
  9 ordinary agent requests passed; a real false positive (a "run SQL" tool) found in monitor mode, fixed with a
  route-scoped exclusion, then enforced.

## Not proven
- No real Entra ID or Okta tenant: tokens came from a local OIDC provider shaped like theirs. Entra Agent ID not tested.
- APISIX and Istio rules were checked against written configs, not live APISIX or Istio.
- WAF: paranoia level 1, small hand-picked samples, one sidecar per gateway, Go sidecar not mutation-tested.
- Everything on one host over loopback; keys in files.
