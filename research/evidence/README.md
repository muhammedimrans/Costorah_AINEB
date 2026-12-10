# Evidence pack: every published number, where it comes from, and how to re-run it

All numbers below come from the Rust reference implementation in `phase17/aineb-token.zip`
(its sha256 is in `SHA256SUMS`).
Paths in this file are relative to the `research/` folder of the repository, for example `research/phase17/aineb-token.zip`.
The same source, with Dockerfiles and a Compose trial, is in `aineb/` at the top of the repository.
The result files in `results/` are byte-identical copies of the `results/` folder inside that package.
`SHA256SUMS` lists every package and result file so a reader can check nothing was swapped:
run `sha256sum -c evidence/SHA256SUMS` from the repository root.

## One command

```
evidence/reproduce.sh              # about 10 minutes: fetch Envoy + SPIRE, build the WAF, every Rust suite, both smoke tests, compare
evidence/reproduce.sh --mutants    # also break the code on purpose and check the tests notice (about 1 minute per mutant)
sudo evidence/reproduce.sh --kernel   # also the eBPF suites (root, Linux 6.x, cgroup v2, clang, libbpf)
sudo evidence/reproduce.sh --multihost   # also the phase 17 emulated multi-host lab (root, iproute2, nftables; builds the phase 14 package for the rolling upgrade)
```

It checks the package hash, unpacks it into a scratch folder, runs everything, then prints one line per result file:
`reproduced` (same checks present, none failing), `DIFFERS`, `MISSING` or `not re-run`. Exit code 0 means every re-run file reproduced.
Timings (latency, failover) change from run to run; they are reported, not compared.

Needs: Rust (`cargo`, tested with 1.97), a C compiler, `cmake` (for the aws-lc-rs crypto backend), Python 3,
`redis-server` + `redis-cli`, the `openssl` CLI, Go 1.24 (the WAF sidecar) and access to GitHub (Envoy, SPIRE and the
Go modules are fetched from there, pinned by SHA-256 / go.sum). Without Redis or openssl those suites report SKIPPED, and the comparison
then fails on purpose, because a skipped suite is not a passed suite.

## What each number rests on

Status: **Built and tested** = code and tests in the package, re-run by `reproduce.sh`. **Lab only** = needs root on a lab VM,
re-run only with `--kernel`. Everything was measured on one VM: the phase 17 lab emulates 7 hosts there with network namespaces, link delay and partitions; the other suites run over loopback.

| Claim | Result file | Checks | Re-run by | Status |
|---|---|---|---|---|
| 24 token forgery / delegation attacks blocked, 0 unexpected allow | `phase7_security_matrix.json` | 61 of 61 | default | Built and tested |
| Replay hardening (nonce, timestamp, body hash, method, path, gateway id) | `phase7_replay_results.json` | 22 of 22 | default | Built and tested |
| Revocation reaches gateways and closes open connections: 6,000 of 6,000 victims closed, p50 4.2 ms in this run (3.9 ms in the phase 14 run), 200 of 200 bystanders untouched; partitioned gateway fences itself | `phase7_revocation_results.json` | 6 of 6 tests | default | Built and tested |
| Kernel cut-off of a revoked cgroup's open connections (eBPF drop + SOCK_DESTROY): 30 of 30 closed | `phase7_kernel_cutoff_results.json` | 4 of 4 | `--kernel` | Lab only |
| Taint tracking, action-bound approvals, canaries, honeypot, signed audit log | `phase8_extras_results.json` | 69 of 69 | default | Built and tested |
| Kernel bypass closure: final design blocks 13 of 15 bypasses; AF_PACKET and AF_NETLINK need capabilities an unprivileged agent lacks (tested) | `phase9_bypass_results.json` | 111 outcomes | `--kernel` | Lab only |
| BPF map memory: 83% smaller empty 1M map; 72-445 ns per lookup | `phase9_map_memory_results.json` | measurements | `--kernel` | Lab only |
| Gateway end to end: strict HTTP, auth, revocation, stories, limits | `phase10_gateway_results.json` | 101 of 101 | default | Built and tested |
| Real binaries together (authority + gateway + tool + upstream, authority restart) | `phase10_binaries_smoke.json` | 16 of 16 | default | Built and tested |
| Gateway replicas share a Redis nonce store; Redis errors and restarts fail closed | `phase11_redis_results.json` | 19 of 19 | default | Built and tested |
| TLS 1.3, mutual TLS, hybrid post-quantum key exchange X25519MLKEM768 | `phase11_tls_results.json` | 27 of 27 | default | Built and tested |
| 3-node Raft revocation authority: majority commit, fail closed without one; failover p50 423 ms in this run (445 ms in phase 14, 339 ms in phase 13; it varies with load) | `phase12_ra_cluster_results.json` | 39 of 39 | default | Built and tested |
| Real processes: SIGKILL the leader, revocation still acknowledged in about 1.0 s in this run (1.3 s in phase 14); no quorum fails closed | `phase12_ha_binaries_smoke.json` | 13 of 13 | default | Built and tested |
| Identity intake: strict JWT checks, SPIFFE JWT-SVIDs, RFC 8693 exchange, key rotation and outage, real SPIRE 1.11 | `phase13_identity_results.json` | 103 of 103 | default | Built and tested |
| Coraza + OWASP CRS v4 WAF: 5 attack kinds blocked, 9 ordinary requests pass, off / monitor / enforce, fails closed, staged rollout | `phase13_waf_results.json` | 30 of 30 | default | Built and tested |
| Fail-open scanner: FO-01..06, AINEB, APISIX, Istio rules; 4 fail-opens confirmed live with Envoy 1.31; 10,001 files in 0.17 s (0.07 s in the phase 13 run) | `phase13_scan_results.json` | 31 of 31 | default | Built and tested |
| Signed release tool: tampering, unsigned files, symlinks, replayed old versions refused; health-checked rollback; live Envoy | `phase13_deploy_results.json` | 23 of 23 | default | Built and tested |
| Live synthetic attacker: clean on correct gateways, exact alerts on bypassed / unrevoked / unshared-nonce / down gateways, also over TLS | `phase13_attacker_results.json` | 10 of 10 | default | Built and tested |
| Phase 14 components: MCP policy and pinning, Biscuit delegation, DLP and injection rules (AgentDojo corpus 48 of 60, 0 of 127 benign), transaction tokens, Cedar, Merkle proofs, ML-DSA-65, Tetragon generator, MCP scanner rules | `phase14_components_results.json` | 111 of 111 | default | Built and tested |
| Gateway with the phase 14 features on: MCP rug pull refused, sub-agent chains, AuthZEN fail-closed, DLP block/redact, injection raises taint, WIMSE, audit anchoring catches a re-signed rewrite | `phase14_gateway_results.json` | 54 of 54 | default | Built and tested |
| FROST 2-of-3 threshold revocation: one share cannot sign, followers refuse stale "all clear" heartbeats, gateways fence when 2 nodes are down; p50 3.2 ms, p99 4.7 ms per signature | `phase14_threshold_results.json` | 20 of 20 | default | Built and tested |
| aineb-run without root: 14 escape attempts fail confined, 9 succeed unconfined; nothing left running after the agent exits | `phase14_confine_results.json` | 12 of 12 | default (Linux 6.7+, unprivileged user namespaces) | Built and tested |
| Identity service additions: RFC 8707 resource indicators, Biscuit issuance, ID-JAG (ES256) | `phase14_identity_results.json` | 13 of 13 | default | Built and tested |
| Compatibility with phase 13 binaries (commit 5c1772a): mixed Raft cluster, phase 13 gateway on the threshold authority, shared Redis, phase 13 attacker 27 of 27 denied, same config same answers | `phase14_compat_results.json` | 17 of 17 | default | Built and tested |
| The tests can fail: 223 deliberate breakages of the code, 222 caught, 1 harmless duplicate check | `mutation_testing.json` | 222 of 223 | `--mutants` (+ `--kernel` for 4) | Built and tested |
| The phase 14 tests can fail: 102 deliberate breakages of the phase 14 defenses, 102 caught (5 survived the first pass; each led to a stronger test) | `mutation_testing_phase14.json` | 102 of 102 | `--mutants` | Built and tested |
| Every scripted phase 13 mutant re-applied to the phase 14 code and judged by the unchanged phase 7-13 suites | `mutation_phase13_on_phase14.json` | 218 of 219 | `--mutants` | Built and tested |
| Phase 15 identity lifecycle (OpenID Shared Signals, CAEP / RISC, push and poll): session revoked closes connections; account disabled suspends and revokes token, Biscuit and sub-agent; purge revokes the human; racing exchanges leave no live token; the queue survives an authority outage and a restart | `phase15_lifecycle_results.json` | 26 of 26 | default | Built and tested |
| Phase 15 agent discovery: Zeek, VPC flow logs and JSON flows find agents bypassing the gateway; a live /proc sensor names the process in another network namespace; MCP configs of 10 clients; inventory join with IdP registries and `/agents/seen` | `phase15_discovery_results.json` | 23 of 23 | default (root for 3 live checks) | Built and tested |
| Phase 16 held-out injection evaluation (InjecAgent, BIPIA) and a trained classifier: 1 false positive in 1,241 benign; BIPIA code 68% (rules 4%); plain hidden instructions under 1% (InjecAgent base) to 8% (BIPIA email); pinned, reproducible model; sidecar failures taint | `phase16_inspection_results.json` | 13 of 13 | default | Built and tested |
| Phase 16 SaaS platform agents: DPoP and bearer tiers, explicit route admission, accountable human, tainted start, forced DLP, per-agent tools and rate; every DPoP and token forgery case refused | `phase16_platform_results.json` | 19 of 19 | default | Built and tested |
| Phase 17 emulated multi-host lab: 7 hosts (network namespaces), 10 / 50 ms link delay, nftables partitions; revocation p50 103 / 399 ms; new leader in 1.4 s; rolling upgrade from phase 14 with 0 failed requests and 0 attacker alerts; 300 s soak, 25,182 requests, 0 failed | `phase17_multihost_results.json` | 14 of 14 | `--multihost` (root) | Built and tested |
| Phase 17 fuzzing: 12 parsers and verifiers, 200,000 mutated inputs each; no panic, no slow input, no forged credential accepted (Biscuit accepts a re-encoded copy of the same token: recorded) | `phase17_fuzz_results.json` | 12 of 12 | default | Built and tested |
| Phase 17 audit export after a restart: a bug the soak found, fixed and pinned by a test | `phase17_audit_restart_results.json` | 4 of 4 | default | Built and tested |
| The phase 15-17 tests can fail: 57 deliberate breakages of the new defenses, 56 caught; the survivor A17 is an equivalent duplicate check (A17b removes both copies and is caught). The first pass led to LS24, LS25 and a real fix to the classifier sidecar deadline | `mutation_testing_phase15_17.json` | 56 of 57 | `--mutants` | Built and tested |

## Mutation testing

`mutation/run_mutants.py` now holds every mutant except the 4 kernel-logic ones (those run with `--kernel` via
`kernel-bypass/v6_mut.py`): the 102 Phase 7-11 mutants rebuilt from the original scripts (same ids and edits; the
Redis ones renamed RN1-RN7 so ids stay unique), the 25 Phase 11-12 TLS / post-quantum / HA ones, and 92 new Phase 13
ones (identity I1-I31, WAF W1-W13, scanner F1-F23, deployer B1-B16, attacker A1-A9). A mutant only counts as caught if
the same suite passes on the unbroken code in the same run. `reproduce.sh --mutants` now runs the phase 14 mutants, every phase 13 mutant and the 57 phase 15-17 mutants against the phase 17 package (378 in all, about 4 to 5 hours on 2 cores).

Result of the Phase 13 sweep: **223 mutants, 222 caught.** The one survivor, M7, removes a trailing-bytes check that a
second check (canonical re-encoding) also enforces; removing both is caught (survivor analysis in the file).
Five mutants survived at first (I31, F14, B4, B5, B15). Each exposed a real gap in a test, which was fixed with a
stronger check (E28b, SC26, D6b, D7b, and D14's refused-deploy cleanup), and each was then caught. That is the point
of the exercise: a mutant that survives is a test that would not have noticed the bug.

Phase 14: `aineb-token/tools/mutation/run_mutants_p14.py` (inside the package) holds 102 new mutants, one per phase 14
defense (MCP P1-P20, DLP D1-D6, gateway wiring G1-G23, transparency log L1-L8, transaction tokens X1-X5, delegation
B1-B8, AuthZEN/Cedar C1-C3, WIMSE W1-W5, FROST cosigning F1-F6, confinement K1-K4, identity service J1-J5, MCP scanner
S1-S6, Tetragon lint H1-H2, ML-DSA Q1). First pass: 97 of 102 caught. The five survivors (P18, D5, D6, B1, F5) were
gaps in the tests and each got a stronger check (PN9, DL8, IN6, DG20, TH13 + TH20); the final run caught **102 of
102**. With `--legacy` the same runner re-applies every scripted phase 13 mutant to the phase 14 code and judges them
with the unchanged phase 7-13 suites: **219 mutants, 218 caught**, the survivor again being M7.

Phases 15-17: `aineb-token/tools/mutation/run_mutants_p17.py` holds 57 mutants (lifecycle E1-E17, discovery V1-V11,
platform A1-A17b, classifier I1-I8, size guards and audit export Z1-Z3). Final run: **56 of 57 caught**; A17 is an
equivalent duplicate (the connection re-check refuses the same request) and A17b, which removes both copies, is caught.
First pass: 43 of 56 caught, 10 not judged (the runner did not copy the model file), 3 survivors that led to LS24, LS25
and, through I5, to a real fix: the classifier sidecar deadline applied per read, so a trickling sidecar could hold a request.

## Earlier packages

| Folder | Package sha256 (first 16) | What it added |
|---|---|---|
| `phase 7/`, `phase7 b/`, `phase8/` | `197346de442c39cb` | token verifier, replay, revocation, extras (the same package is stored three times) |
| `phase10/` | `2c85df15b6569a26` | real gateway binaries |
| `phase11/` | `0aa38f67fb02a818` | TLS 1.3, Redis nonce store |
| `phase12/` | `84cd63ec23d10f7e` | post-quantum TLS, HA authority |
| `phase13/` | see `SHA256SUMS` | identity service, WAF, scanner, release tool, attacker; its binaries are rebuilt by `reproduce.sh` for the compatibility suite |
| `phase14/` | see `SHA256SUMS` | MCP enforcement, threshold revocation, delegation, DLP, transparency log, PDPs, WIMSE, aineb-run; its binaries are rebuilt by `reproduce.sh --multihost` for the rolling upgrade |
| `phase15/`, `phase16/` | see `SHA256SUMS` | phase docs and result files only; the code is in the phase 17 package |
| `phase17/` | see `SHA256SUMS` | identity lifecycle, discovery, classifier, platform agents, multi-host lab, fuzzing; current, used by `reproduce.sh` |

Numbers quoted in older folders (TLS 17 of 17, mutation 54, 99 or 112) were correct for that package and are superseded by the table above.

## Not proven (read before trusting any number)

- One VM. Phase 17 emulates 7 hosts on it (network namespaces, user-space link delay, nftables partitions, 300 s soak); there are no separate machines, no WAN, no days-long soak and no outside penetration test.
- Gateway replicas and Raft nodes in the main suites run in one process; the smoke tests use real processes on one host.
- Post-quantum key exchange tested rustls to rustls only; certificates and signatures are still classical.
- Raft nodes authenticate each other with an HMAC, not TLS. With `--frost-share` no node holds the whole signing key (2-of-3), but threshold signing was tested on one host only, and Raft tolerates crashes, not lying nodes.
- Identity: `aineb-idsvc` was tested with Entra- and Okta-shaped tokens from a local OIDC provider and a real SPIRE 1.11 on one host; no real Entra or Okta tenant yet. Shared Signals events (phase 15) and Copilot Studio / Agentforce / Foundry-shaped platform tokens (phase 16) also came from our own test issuers.
- WAF: CRS paranoia level 1, small hand-picked samples, one sidecar per gateway; APISIX and Istio scanner rules checked on written configs only.
- Keys and FROST shares are read from files. No HSM or KMS.
- Canaries and DLP miss split, reversed, spaced or encrypted exfiltration. Audit records after the newest anchored checkpoint are unprotected until the next anchor (seconds).
- Transparency log and both witnesses are our own code on the same host; no Rekor v2, no outside witness. ML-DSA-65 uses the `ml-dsa` 0.1 crate, not yet independently reviewed.
- Injection detection on held-out InjecAgent and BIPIA (phase 16): plain instructions hidden in data are caught under 1% to 8% by rules and the small linear classifier together; taint plus approval is what guards consequential actions. PromptGuard 2 was not run (model downloads blocked in the lab). AuthZEN was tested against a mock PDP; Tetragon policies were generated and linted, not run.
- Kernel IPv6 was checked by running the decision logic in-kernel only; the lab VM had IPv6 off.
- The app's Token Lab and Fail-Open Auditor tabs are TypeScript simulations; they are not the evidence.
- What is still lab-only, and the plan to close it, is in `LAB_STEP.md`.
