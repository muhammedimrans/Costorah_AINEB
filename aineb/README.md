# aineb-token: Costorah AINEB reference implementation

A Rust gateway that is the ONLY thing a confined AI agent may talk to, plus the control plane and the tests that prove each piece.
Last built and tested with Rust 1.97 on Linux 6.18 (earlier phases ran on Rust 1.75; `Cargo.lock` still pins some crates from then, which newer compilers accept).

## What is in here
| Piece | Where |
|---|---|
| **Gateway** (`aineb-gateway`): TLS 1.3 with hybrid post-quantum key exchange (X25519MLKEM768), optional client certificates, strict HTTP, token + proof-of-possession, revocation, taint/approval/canary engine, upstream forwarding, signed audit log, admin API | `src/server.rs`, `src/httpx.rs`, `src/bin/aineb-gateway.rs` |
| **Shared replay protection** (Redis) so gateway replicas cannot be replayed against each other | `src/nonce_redis.rs` |
| **Revocation authority** (`aineb-ra`): single node (signed durable log) OR a highly available 3/5-node cluster (Raft: majority-acknowledged revocations, automatic leader failover) | `src/revocation.rs`, `src/ra_cluster.rs`, `src/bin/aineb-ra.rs` |
| **Operator tool** (`aineb-tool`): `init-secrets`, `keygen`, `mint` (identity-service stand-in), `approve`, `request` (signed test client) | `src/bin/aineb-tool.rs` |
| Token verifier, replay protection | `src/lib.rs`, `src/client.rs` |
| Taint rules, approvals, canaries, honeypot sink, audit log | `src/taint.rs`, `src/canary.rs`, `src/engine.rs`, `src/audit.rs` |
| **Identity service** (`aineb-idsvc`): RFC 8693 token exchange. A human's delegated OIDC access token (Entra ID / Okta shaped) + the agent's SPIFFE JWT-SVID + proof the agent holds a key -> an AINEB token, only if an explicit grant allows that human to delegate to that agent | `src/idsvc.rs`, `src/jose.rs`, `src/bin/aineb-idsvc.rs` |
| **WAF** (`waf/aineb-waf`, Go): OWASP Coraza v3.3.3 + OWASP CRS v4 sidecar; the gateway asks it per authenticated request, per route `off` / `monitor` / `enforce` | `waf/`, `src/server.rs` (`waf_check`) |
| **Fail-open scanner** (`aineb-scan`): the six silent fail-opens (FO-01..06) plus AINEB, APISIX and Istio misconfigurations in configs, scripts and eBPF C; `quick` mode for a 60-second scan; text / JSON / SARIF | `src/scan.rs`, `src/bin/aineb-scan.rs` |
| **Release tool** (`aineb-deploy`): Ed25519-signed config bundles, anti-rollback, one-rename activation, validation + health-checked automatic rollback | `src/deploy.rs`, `src/bin/aineb-deploy.rs` |
| **Live synthetic attacker** (`aineb-attack`): runs the token, replay, revocation and HTTP attacks against a running gateway with a canary identity, every round, and alerts on any allow | `src/attack.rs`, `src/bin/aineb-attack.rs` |
| Kernel layer: eBPF default-deny egress policy (C), loader, attack rig | `kernel-bypass/`, `kernel-rig/` |
| **Phase 14: MCP enforcement** per tool and argument, tool pinning against rug pulls, poisoned-tool hiding, MCP session binding, RFC 9728 metadata, per-route audiences | `src/mcp.rs`, `route_policies[].mcp` |
| **Phase 14: transaction tokens** (`Txn-Token`, Ed25519) to upstreams instead of unsigned identity headers | `src/txn.rs`, `txn` section |
| **Phase 14: threshold revocation authority** (FROST 2-of-3; gateways unchanged) | `src/ra_cluster.rs`, `aineb-ra --frost-share`, `aineb-tool frost-split/frost-dkg` |
| **Phase 14: sub-agent delegation** with Biscuit (holder-signed third-party blocks, PoP under the last holder) | `src/delegation.rs`, `x-agent-biscuit`, `delegation` section |
| **Phase 14: DLP and response injection scanning** that raises taint | `src/dlp.rs`, `dlp` section, `route_policies[].dlp` |
| **Phase 14: `aineb-run`** unprivileged confinement (netns + Landlock + seccomp) | `src/confine.rs`, `src/bin/aineb-run.rs` |
| **Phase 14: transparency log, witnesses, receipts, ML-DSA-65 co-signatures** | `src/tlog.rs`, `src/pq.rs`, `tlog` section, `receipts: true` |
| **Phase 14: AuthZEN / Cedar decision points, WIMSE WIT+WPT, ID-JAG, RFC 8707 resources** | `src/pdp.rs`, `src/wimse.rs`, `src/idsvc.rs` (`phase14` section) |
| **Phase 14: Tetragon policy generator, MCP supply-chain scan rules, agentic attacker with AgentDojo corpus** | `src/hostpolicy.rs`, `src/scan.rs` (MC-01..06), `src/attack.rs`, `attack/corpus/` |
| **Phase 15: identity lifecycle sync** (OpenID Shared Signals: CAEP / RISC events, push and poll) that revokes live credentials and suspends humans | `src/ssf.rs`, `jose::verify_set`, idsvc `lifecycle` section |
| **Phase 15: agent discovery** (`aineb-discover`): Zeek / VPC flow logs, a /proc host sensor across network namespaces, MCP client configs of 10 clients, inventory join with IdP registries and the gateway's `/agents/seen` | `src/discover.rs`, `src/bin/aineb-discover.rs` |
| **Phase 16: trained injection classifier** (in-process or sidecar, SHA-256-pinned, fail-to-taint) and a held-out evaluation on InjecAgent and BIPIA | `src/clf.rs`, `src/bin/aineb-clf.rs`, `models/`, `tools/datasets/build_heldout.py` |
| **Phase 16: SaaS platform agents** (Copilot Studio / Agentforce / Foundry-shaped OAuth tokens): DPoP and bearer trust tiers, accountable human, tainted start, per-agent tools and rate | `src/platform.rs`, `platform` section, `route_policies[].allow_tiers` |
| **Phase 18: management API**: gateway `/v1` (live events and SSE stream, reversible blocks, approvals inbox that only an approver's signature can approve, agents and people, health, configuration validate and hot apply); identity service group grants (Entra ID / Okta groups claim, overage fails closed), agent-prefix grants, grants file and admin API. See [docs/management-api.md](docs/management-api.md) | `src/mgmt.rs`, `src/idmgmt.rs`, `src/server.rs` (`handle_v1`), `src/idsvc.rs` (`admin_route`) |
| **Phase 17: emulated multi-host lab** (7 network namespaces, real binaries, delay relay `aineb-netem`, nftables partitions, rolling upgrade from phase 14, soak) and deterministic fuzzing | `tests/p17_multihost.rs`, `src/bin/aineb-netem.rs`, `tests/p17_fuzz.rs` |

## Try it with Docker
Two commands, no Rust toolchain: `cd deploy/compose && ./trial.sh up && ./trial.sh try`. A guided tour sends real signed requests through the gateway and shows which are allowed and which are refused. See [deploy/compose/README.md](deploy/compose/README.md).
Images: `ghcr.io/muhammedimrans/aineb` (all binaries) and `ghcr.io/muhammedimrans/aineb-waf`, built by `.github/workflows/aineb-image.yml` at the repository root.

## Quick start (from source)
```
cargo build --release
python3 demo/smoke.py                  # real binaries: single authority + gateway + upstream + authority restart
python3 demo/ha_smoke.py               # real binaries: 3-node authority cluster, SIGKILL the leader, lose quorum, recover
cp gateway.example.json gateway.json   # edit keys/addresses; create secrets with: aineb-tool init-secrets /etc/aineb/secrets
waf/build.sh && waf/aineb-waf -listen 127.0.0.1:8099 &   # Coraza + CRS sidecar (needs Go 1.24)
aineb-scan quick /etc/envoy /etc/aineb  # 60-second fail-open scan; exit 1 on any FAIL
```
Request path: TLS -> strict HTTP parse -> token + per-request proof of possession -> shared nonce store -> revocation ->
one identity per connection -> per-agent rate limit -> route (default deny) -> taint / approval / canary engine ->
upstream or honeypot -> response labels -> signed audit.

### Running the authority as a cluster
Run 3 (or 5) `aineb-ra` processes with the SAME `--key` and `--cluster-key-file`, each with its own `--node-id`, `--dir`,
`--rpc-listen` (node-to-node) and `--listen` (gateways), and `--peers "2=host:port,3=host:port"` naming the OTHER nodes' rpc addresses.
Put all nodes' `--listen` addresses in the gateway's `revocation.ra_addrs`. Send revocations to any node's admin API: the leader answers
200 with the epoch once a majority stored it; other nodes answer 503 `not_leader` with the leader's id.

## Configuration notes
- `tls.kx`: `hybrid_preferred` (default: X25519MLKEM768 when the client offers it, classical otherwise), `hybrid_required`
  (clients that cannot do the hybrid are refused) or `classical_only`. `/metrics` counts hybrid vs classical handshakes so you can
  see when it is safe to switch to `hybrid_required`.
- `revocation.ra_addrs`: list every authority node (cluster). `ra_addr` (single string) still works for one authority.
- `nonce_store.kind`: `memory` (one process only) or `redis`. Replicas of one `gw_id` MUST use redis and different `replica_id`s.
  Any Redis error answers 503 (never an allow). If Redis restarts (its `run_id` changes) every request is refused for `blackout_secs`
  (keep it at least 6, default 11) so a wiped nonce set cannot be used to replay.
- `tls`: TLS 1.3 only. Add `client_ca_file` for mutual TLS (admission control: only clients holding a certificate from that CA can connect).
- `admin_listen` must be loopback unless `allow_remote_admin=true`. The admin API speaks plain HTTP with a bearer token.
- `waf`: `{addr, timeout_ms, default_mode}` and per-route `waf: off | monitor | enforce`. The WAF only sees requests that already
  passed token + proof of possession, and never the credential headers. `enforce` blocks with 403 and answers 503 if the WAF is down,
  slow (past `timeout_ms`) or answers without a verdict; `monitor` never blocks and records `would_block:<rule>` in the audit log.
  A route that asks for a WAF with no `waf` section, an unknown mode, or a non-loopback WAF address stops the gateway from starting.
  Rollout: start a route in `monitor`, read the would-block records, add exclusions (`aineb-waf -rules exclusions.conf`), then switch
  it to `enforce` with a signed release (`aineb-deploy`).

## Phase 14 configuration (all optional; a phase 13 config runs unchanged)
See `docs/UPDATE_phase14_recommended_features.md`. Gateway sections: `route_policies` (per route prefix: `mcp`, `dlp`,
`inspect_response`, `pdp`, `audience`, `txn_audience`), `mcp`, `txn`, `dlp`, `pdp`, `delegation`, `wimse`, `tlog`,
`receipts`. Identity service: a `phase14` section (`resources`, `biscuit_root_key_file`, `biscuit_rights`, `idjag`).
Attacker: an `agentic` section. Confinement: `aineb-run --gateway HOST:PORT --rw /work -- <agent command>`.

## Phases 15-17 configuration (all optional; a phase 14 config runs unchanged)
See `docs/UPDATE_phase15_lifecycle_and_discovery.md`, `docs/UPDATE_phase16_inspection_and_platform_agents.md`,
`docs/UPDATE_phase17_multihost_lab_and_fuzzing.md`.
- Identity service `lifecycle.ssf`: `transmitters` (issuer, audience, algs, keys, `human_issuer`), `push_token_file`,
  `ra_admin` (authority admin addresses), `ra_token_file`, `state_dir`, optional `poll`, `subject_map`, `max_age_secs`.
- Gateway `classifier`: `{mode: inprocess|http, model_file, model_sha256 (required), url, deadline_ms, threshold}`.
  Train / evaluate / serve with `aineb-clf train|eval|serve`.
- Gateway `platform`: `issuers[]` (issuer, audience, algs, keys, `client_claims`, `human_claim`, `human_prefix`,
  `dpop: required|optional|off`, `source_cidrs`, `max_lifetime_secs`, `agents: {client_id: {agent, sponsor, tenant, tools}}`),
  `public_base`, `rate_per_min`; each route that admits platform agents lists `allow_tiers: ["dpop"]` or `["dpop","bearer"]`.
- `aineb-discover flows|host|configs|inventory` (exit 0 clean, 3 findings, 2 error); gateway admin `GET /agents/seen`.

## Tests (all regenerate the files in `results/`)
`cargo test --release -- --test-threads=1` runs everything (Redis tests need `redis-server` + `redis-cli`, TLS tests need the `openssl` CLI; they report SKIPPED if missing).
Phase 13 live checks need real tools: `tools/fetch-envoy.sh` (Envoy 1.31.0, sha256-pinned), `tools/fetch-spire.sh` (SPIRE 1.11.0) and `waf/build.sh`;
without them those checks FAIL as "SKIPPED (not passed)" rather than pass.
Kernel pieces: `kernel-bypass/build.sh`, then `python3 bypass_rig.py` and `python3 run_mem.py` (root, Linux 6.x, cgroup v2 at /mnt/cg2).
Phase 14 suites (`tests/p14_*.rs`): components 111, gateway 54, threshold 20, confine 12 (needs Linux 6.7+ with unprivileged user namespaces), identity 13, compat 17 (set `AINEB_P13_BIN_DIR` to phase 13 binaries built from commit 5c1772a; without it those checks FAIL as skipped).
Phase 14 mutation sweep: `python3 tools/mutation/run_mutants_p14.py --src .` (102 mutants, 102 caught; 5 survived the first pass and each led to a stronger test: `results/mutation_testing_phase14.json`); `--legacy <evidence>/mutation/run_mutants.py` re-runs the phase 13 mutants on this code (all 219 scripted phase 13 mutants with `--legacy-files all`: 218 caught; the survivor is the known harmless M7: `results/mutation_phase13_on_phase14.json`).
Phase 15-17 suites: `p15_lifecycle` 26, `p15_discovery` 23 (DH3-DH5 need root + iproute2), `p16_platform` 19,
`p16_inspection` 13, `p17_audit_restart` 4, `p17_fuzz` 12 (`AINEB_P17_FUZZ_ITERS`, default 200 000 per target), `p17_multihost` 14 (root,
iproute2, nftables, redis-server; `AINEB_P14_BIN_DIR` = phase 14 binaries from commit 04416ee for the rolling upgrade;
`AINEB_P17_SOAK_SECS`, default 300). Mutation sweep: `python3 tools/mutation/run_mutants_p17.py --src .`
(57 mutants, 56 caught; the survivor A17 is an equivalent duplicate check, A17b removes both copies and is caught: `results/mutation_testing_phase15_17.json`).
`results/mutation_testing.json`: 223 deliberate breakages of the code, 222 caught; the 1 survivor (M7) is a harmless duplicate check (two checks that both reject the same malformed token). All but the 4 in-kernel ones are scripted in the evidence pack's `run_mutants.py`.

## NOT proven / not production-ready (read before trusting any number)
- Everything ran on one VM. Phase 17 runs the real binaries as 7 hosts in separate network namespaces with added link delay (a user-space relay, 10 and 50 ms), real packet-drop partitions, a rolling upgrade and a 300 s soak; that is still one kernel and one clock, not separate machines, a WAN, or a days-long soak. Throughput figures come from a debug build on 2 CPUs.
- Post-quantum: only the key EXCHANGE is hybrid (protects recorded traffic from a future quantum computer). Certificates and signatures are still classical (ECDSA / Ed25519), so authentication is not quantum-safe. The hybrid group was only tested rustls-to-rustls: the lab's OpenSSL 3.0 has no ML-KEM, so the independent-stack interop check negotiated classical X25519.
- TLS: no certificate hot-reload (restart to rotate). Mutual TLS is admission control only: the client certificate is not bound to the agent identity in the token.
- Authority cluster: without `--frost-share` every node holds the revocation signing key, so ONE compromised node could forge heartbeats or sign bogus revocations. With `--frost-share` (phase 14) any 2 of 3 nodes must sign together and followers refuse to cosign stale heartbeats or rewritten entries; this was tested on one host only, and Raft still tolerates crashes, not lying nodes (two colluding nodes can sign anything). Node-to-node messages are HMAC-authenticated but not encrypted (revocations are not secret, but use a private network). Fixed membership (no adding/removing nodes at runtime), no log compaction (the log grows by one line per revocation), heartbeats compare wall clocks so nodes and gateways need NTP.
- Redis: single instance, password only, no TLS to Redis (use a private network or tunnel), failover/cluster untested. A Redis restart refuses all traffic for `blackout_secs` by design.
- HTTP/1.1 only; upstream is called over HTTP/1.0 (no chunked responses). No SIGTERM handler; thread-per-connection (capped).
- Keys are read from files; use a KMS/HSM and keep agent keys in a TPM.
- Identity: `aineb-idsvc` was tested against a local OIDC provider issuing Entra- and Okta-shaped RS256 tokens, not a real Entra or Okta tenant, and against a real SPIRE 1.11 server + agent on one host. Entra Agent ID tokens specifically were not tested. `aineb-tool mint` is still there for tests.
- WAF: CRS paranoia level 1 with the default anomaly threshold; the attack and benign samples are small and hand-picked, not a false-positive study on real agent traffic. Coraza 3.3.3 (not the newest: 3.4+ needs Go 1.25). One WAF sidecar per gateway, no HA. The Go sidecar itself has no mutation tests (only the gateway wiring does).
- Scanner: rules for APISIX and Istio are checked on written configs only; Envoy findings FO-01, FO-02, FO-04 and FO-06 were also confirmed live with Envoy 1.31.0. A PASS means "this rule found nothing", not "this config is safe".
- Attacker: run it against staging; against production it sends real (denied) attack traffic with a canary identity.
- Each gateway process starts a new audit chain in the same files; `/audit/export` returns the current process's chain and its own checkpoints (fixed in phase 17: earlier checkpoints made an intact log fail after a restart). There is no offline splitter for the earlier chains in the file.
- Audit records after the newest signed checkpoint are not protected until the next checkpoint (`checkpoint_every`); fsync happens at checkpoints.
- Canary and DLP detection miss split, reversed, spaced or encrypted exfiltration. Injection detection, measured on held-out InjecAgent and BIPIA (phase 16): 1 false positive in 1,241 benign texts, but plain instructions hidden in data are caught under 1% (InjecAgent base) to 8% (BIPIA email) by rules and classifier together. The classifier is a small linear model; PromptGuard 2 or a vendor classifier can run behind the sidecar protocol but was not tested (model downloads blocked in the lab). Taint plus approval, not detection, is what guards consequential actions.
- Identity lifecycle (phase 15) and platform tiers (phase 16) were tested with our own transmitter and issuers producing Entra-, Okta-, Copilot-Studio- and Agentforce-shaped tokens and events, not live tenants. Discovery only sees the logs, hosts and config files it is given.
- `biscuit-auth` accepts non-canonical protobuf encodings of the same token (found by fuzzing, phase 17): do not hash raw Biscuit strings for cache or deny-list keys.
- MCP: a server can answer differently between `tools/list` and `tools/call` within the pinned definition; long-lived SSE GET streams are passed through without inspection. Pins are per gateway (not shared between replicas).
- Transparency log and both witnesses are this package's own code on the same host (no Rekor v2, no outside witness); anchoring is asynchronous. ML-DSA-65 comes from the `ml-dsa` 0.1 crate, which has no independent audit yet.
- AuthZEN was tested against a mock PDP only; WIMSE against our own WIT issuer; ID-JAG not against a real Entra or Okta. Tetragon policies are generated and linted, not run.
- `aineb-run` needs Linux 6.7+ (Landlock ABI 6 for TCP and signal scoping); agents that need Unix sockets or extra ports need policy exceptions.
- Kernel layer: the lab VM had IPv6 off, so IPv6 was checked by running the decision logic in-kernel, not with live sockets. AF_PACKET / AF_NETLINK are not covered by the socket-create hook: run agents without CAP_NET_RAW / CAP_NET_ADMIN.
- Envoy: only the configurations in `tests/scan.rs` and `tests/deploy.rs` were run with a real Envoy 1.31.0; risk-tiered pooling on Envoy/APISIX in production is untested.
