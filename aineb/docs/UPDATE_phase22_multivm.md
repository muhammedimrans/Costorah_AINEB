# Phase 22: tests on separate machines (Google Cloud)

Until phase 21, every distributed test ran on one machine. They used one process, or network namespaces on one kernel with one clock. Phase 22 repeats those tests on separate GCP VMs: real network, real kernels, real faults. The scripts are in `deploy/gcp/` (the deployment) and `deploy/gcp/lab/` (the lab VMs and test drivers).

## Test 1: revocation authority cluster across three zones

`results/phase22_multivm_ra_results.json`: **56 of 56 checks pass**, 190 s.

### Setup

| Role | VMs | Zones |
|---|---|---|
| Authority nodes | `aineb-ra1`, `aineb-ra2`, `aineb-ra3` (e2-small, Debian 12) | us-central1-a, b and c |
| Gateways | `aineb-gw`, `aineb-gw2` | a and b |

- Each gateway is pointed at all three nodes, with `stale_ms` 3000.
- Release binaries come from the image built on `aineb-gw`.
- The driver, `lab/ra_cluster_lab.py`, runs on `aineb-gw` and reaches the other VMs over SSH.
- Round-trip time between nodes is 1.1–1.4 ms.

### Results

| Scenario | Result |
|---|---|
| **Propagation** (20 revocations) | Acknowledged by a majority: p50 139 ms, p95 143 ms. Enforced on the gateway in zone a 5.8 ms after the acknowledgement (p50), and in zone b 7.6 ms. Max 11 ms. |
| **Leader SIGKILL** (3 rounds) | Kill to the next acknowledged revocation: 1.3–1.9 s. Gateways were never unhealthy, and the killed node caught up from disk. |
| **Machine crash** (`sysrq b`: reboot without sync) | Another node took over 6.3 s after the crash. No acknowledged revocation was lost, and the VM came back after 21 s and caught up from what it had fsynced. |
| **Leader partitioned from its peers** (iptables) | The isolated leader could not acknowledge. The majority elected a new leader in 2.0 s. Gateways, which could still reach the old leader, followed the higher term and stayed healthy. After healing, the old leader stepped down and converged. |
| **Gateway partitioned from every node** | It fenced (503) 3.45 s after the cut and reopened 3.6 s after healing. Before serving again, it enforced the revocation it had missed. The other gateway kept serving throughout. |
| **2 of 3 nodes down** | No acknowledgement. Both gateways fenced within 5.4 s and reopened by themselves when the quorum came back. |
| **Clock skew on a gateway** | +1 s and −1 s: no effect. +5 s: fenced (fail closed). After chrony restored the clock, it was healthy again. |
| **Clock skew on the leader** | ±2 s: no effect (observed, not asserted). |
| **netem: 50 ms ± 10 ms delay, 5% loss** on all three nodes | Every revocation was acknowledged, p50 763 ms and p95 2.63 s, and enforced on both gateways. |
| **netem: 20 ms delay, 25% reordering** | Acknowledgement p50 306 ms, p95 330 ms. |
| **Whole cluster killed and restarted** | The log and epoch continued, and earlier revocations were still enforced. |
| **Threshold mode** (FROST 2-of-3, no node holds the key) | Same gateways and public key. 15 revocations acknowledged, p50 137 ms, enforced 5–6 ms after the acknowledgement. Leader SIGKILL to acknowledgement: 1.6–1.7 s. Cross-zone threshold signature p50 3.6 ms (p99 5.0 ms). With one share alive, gateways fence; with the shares back, they reopen. |

### Findings

1. **Acknowledgement latency is set by the heartbeat tick, not the network.** The leader replicates only every `heartbeat_ms` (150 ms), so a revocation waits up to one tick even though the round-trip time is about 1 ms. This explains the 140 ms p50. Replicating as soon as a revocation is proposed would bring it close to one round trip. The fix belongs in `ra_cluster.rs`, in `propose`.
2. **A crashed machine is slower to replace than a killed process:** 6.3 s against 1.3–1.9 s. A crashed host sends no TCP reset, so peers wait for timeouts before the election. Gateways stayed open, because heartbeats from the old leader were still fresh when the new leader took over.
3. **Packet loss stretches the acknowledgement tail.** With 5% loss, p95 was 2.6 s, because of TCP retransmission timeouts on top of the tick. Enforcement after the acknowledgement stayed under 20 ms.
4. **Reopening after a gateway partition took 3.6 s.** That is the authority connection's reconnect interval, and fail-closed behaviour holds throughout.
5. **Gateway clocks must stay within about `stale_ms` of the authority's.** That is NTP, as already documented: +5 s fences, ±1 s doesn't matter.

## Test 2: shared Redis replay store across machines

`results/phase22_multivm_redis_results.json`: **19 of 19 checks pass**.

### Setup

| Role | Where |
|---|---|
| Redis 7 primary | `aineb-ra3`, zone c |
| Redis replica | `aineb-ra2`, zone b |
| Gateways sharing the store | zones a and b |

- Redis has a password and no persistence, like the trial.
- Store settings: `blackout_secs` 11, `timeout_ms` 300.
- Driver: `lab/redis_lab.py`. A replay is a byte-for-byte copy of a signed request, captured by a recording proxy and resent to either gateway.

### Results

| Scenario | Result |
|---|---|
| **Control: memory store** | Each gateway has its own store, so a request accepted by gateway A is accepted again when replayed to gateway B. This is why replicas need the shared store. |
| **Shared store** | The same replay is refused (401) on gateway B, on another machine, and on gateway A. |
| **Cost** | Client-side time per request, memory store p50 4.6 ms. With Redis in zone c: gateway A p50 6.5 ms (p95 8.4), gateway B p50 9.3 ms (p95 11.4). The shared store adds about 2–5 ms across zones. |
| **Redis stopped** | Both gateways answer 503 (fail closed). |
| **Redis restarted** (new `run_id`, all nonces lost) | Both gateways refuse for the blackout and serve again 10.7 s after Redis is back. A request captured before the restart can't be replayed afterwards. |
| **Gateway B partitioned from Redis** | It refuses in 610 ms: two connection attempts of `timeout_ms` each. Gateway A is unaffected, and B serves again as soon as the partition heals (same `run_id`, no blackout). |
| **netem on the Redis VM** | 100 ms delay: served (p50 107 ms). 400 ms delay, over `timeout_ms`: every request refused with 503 after about 305 ms. |
| **Failover to the replica** | The primary was killed, the replica promoted, and the service address moved by DNAT, as a VIP or load balancer would do. The new `run_id` starts the blackout, so nothing that missed asynchronous replication can be replayed. Both gateways served again 22.7 s after the primary died. A request accepted just before the failover could not be replayed. |

### Findings

1. **Replay protection holds across machines, failures and a failover, always failing closed.** The `run_id` check is what makes a failover safe, even though Redis replication is asynchronous.
2. **The gateway takes a single Redis address.** There is no Sentinel or Cluster client, so a failover needs a stable address in front of Redis: a GCP internal load balancer, a VIP, or Sentinel moving an alias IP. Expect about one blackout (11 s) or more of refusals per failover.
3. **An unreachable Redis costs about 2 × `timeout_ms` per request** before the 503, because of the retry on a fresh connection. Keep `timeout_ms` low, which is the default of 200 ms.

## Code changes from these runs

Every change below came from a failure on real machines, has a regression test or a rerun on GCP, and keeps the local suites green: `ra_cluster`, `p14_threshold`, `p14_compat`, `revocation_propagation`, `p17_multihost` and `p20_services`.

| Problem found on GCP | Change |
|---|---|
| Acknowledgement took about 140 ms on a 1 ms network: the leader replicated only on the 150 ms heartbeat tick | A proposal starts a replication round immediately (`ra_cluster.rs`, `propose`) |
| The slowest follower set the commit time: a replication round waited for every reply | The leader commits as soon as a majority has stored the entry (`advance_commit` per reply) |
| A node 270 ms away (us-central1 to Mumbai) could never be reached, because the node-to-node connect timeout is 120 ms. With one US node down there was no quorum, so revocations were not acknowledged and both gateways fenced | `aineb-ra --peer-rtt-ms N` (`ClusterCfg.peer_rtt_ms`) stretches the connect, IO, round and vote timeouts and the election timeout. 0 keeps the LAN timings. |
| After an authority node's *machine* crashed (no FIN or RST), each gateway stayed blocked reading the dead connection and never reconnected to that node. When the node later became leader, both gateways fenced and stayed fenced | TCP keepalive (2 s idle, 1 s interval, 3 probes) and `TCP_USER_TIMEOUT` 5 s on both ends of the gateway–authority channel (`revocation::keepalive`) |
| During a leader partition both gateways were fenced for about 100 ms. The new leader's entries arrived before its first beat, and a beat from the deposed leader (same term, not yet stepped down) was behind the gateway's epoch, which the gateway treated as a rollback | A cluster beat (term > 0) that is behind the applied epoch is ignored and refreshes no liveness. A single authority (term 0) still fences at once on rollback. |
| `aineb-hostd` resolved its watch list (hosted model APIs) only at startup. An unconfined "claude" connected to api.anthropic.com was listed as an agent but not as a bypass | The watch list is resolved at every scan, and addresses seen earlier are kept |
| No way to measure capacity | `aineb-tool load`: a closed-loop load generator with one pass per thread, a fresh signature and a new connection per request, printing a JSON summary |

**Test 1 on the final build: 56 of 56 checks pass**, including the leader partition with no false fence. The results file is `results/phase22_multivm_ra_results_fixed.json`, copied from `aineb-gw` with the evidence.

**Rolling upgrade from the old to the new `aineb-ra`** (`results/phase22_rolling_upgrade_results.json`, 11/11): every node was replaced in turn, followers first and the leader last, under continuous traffic on both gateways. No request was refused, every revocation made during the roll was enforced, and acknowledgement p50 went from 149.5 ms to 14.9 ms. Test 1 rerun on the new build: acknowledgement p50 10 ms, and a gateway reopens 0.4 s after a partition heals instead of 3.6 s.

## Test 3: authority cluster and gateway across a WAN (us-central1 and Mumbai)

`results/phase22_multivm_wan_results.json`: **26 of 26 checks pass**, on the final build with `--peer-rtt-ms 300` and `stale_ms` 6100.

### Setup

| Role | Where |
|---|---|
| Authority nodes | `aineb-ra1` (us-central1-a), `aineb-ra2` (us-central1-b), `aineb-ra4` (asia-south1-a, Mumbai) |
| Gateways | A in us-central1-a, M in Mumbai, each pointed at all three nodes |
| The protected service | us-central1 |

Round trip: 1.1 ms between the US nodes, 264–279 ms between the regions.

### Results

| Scenario | Result |
|---|---|
| **Propagation** (15 revocations) | Acknowledged in p50 13 ms by the US majority. Enforced on gateway A 6 ms after the acknowledgement. Gateway M answered 401 542 ms after it, which includes the driver's own request across the WAN (about two round trips), so the push itself adds only a few ms. |
| **One US node down** | Every commit now needs Mumbai: p50 551 ms, p95 568 ms (two WAN round trips: the leader's append and the reply). Committed and enforced everywhere, gateways stayed healthy. |
| **Leader in Mumbai** | US clients still get revocations: acknowledgement p50 1.09 s from the US driver. Gateway A enforces 6 ms after the acknowledgement. Heartbeats signed in Mumbai keep the US gateway healthy. |
| **Mumbai cut off from the US majority** | The Mumbai gateway fences 7.4 s after both cuts are in place (`stale_ms` 6100, sampled every 0.5 s). The US side keeps acknowledging (13.7 ms) and enforcing. After healing, the Mumbai gateway reopens and enforces the revocation it missed before serving. |
| **Heartbeats to the Mumbai gateway delayed** (tc filter on the nodes' egress to that gateway only) | 1000 ms: stays open, and a revocation is enforced 1.65 s after the acknowledgement. 7600 ms (over `stale_ms`): fences (fail closed). |
| **Rolling restart of all three nodes** (including Mumbai) under traffic | No request refused, every revocation enforced. |

### Findings

1. **The LAN timeouts made a cross-region member dead weight.** The first run, with the old build, failed the "one US node down" scenario: no quorum, gateways fenced. Fixed by `--peer-rtt-ms`; the log is in the evidence.
2. **Put the majority in one region.** With two US nodes and one in Mumbai, commits stay at about 13 ms. They rise to about 550 ms when a US node is down, and to about 1.1 s when the leader is in Mumbai.
3. **`stale_ms` must cover a WAN election.** Elections take up to 12 × RTT with `--peer-rtt-ms`, so the lab used `stale_ms` = 12 × 300 + 2500 = 6100 ms. With 3000 ms, gateways would fence during an ordinary failover across regions.
4. **The gateway's own connect timeout to an authority node is 500 ms.** That is fine at 270 ms, but a node more than about 450 ms away could not be reached.

## Test 4: capacity behind a Google Cloud internal load balancer

`results/phase22_load_results.json`: 12 of 13 checks pass; the one failure is the failover criterion, explained below.

### Setup

| Role | What |
|---|---|
| Gateways | `aineb-gwl1` (zone a) and `aineb-gwl2` (zone b), e2-standard-2, release build, a local nginx as the protected service, the shared Redis replay store on `aineb-ra3` (zone c) |
| Load balancer | Internal passthrough, 10.20.0.70:9443, TCP health check every 2 s (2 failures = unhealthy) |
| Load generator | `aineb-load` (e2-standard-4) running `aineb-tool load` |

Each request carries a new signature and uses a new TCP connection. It is fully checked: pass, proof of possession, replay check in Redis across zones, revocation state, route and audit append.

### Results

| Target | Connections | Requests/s | p50 | p99 | Errors |
|---|---|---|---|---|---|
| One gateway | 8 | 1,671 | 4.5 ms | 9.2 ms | 0 |
| One gateway | 32 | 2,247 | 13.7 ms | 28.1 ms | 0 |
| One gateway | 64 | 2,138 | 28.2 ms | 68.3 ms | 0 |
| Load balancer, 2 gateways | 32 | 4,122 | 7.0 ms | 18.5 ms | 0, split 50/50 |
| Load balancer, 2 gateways | 64 | 4,315 | 12.7 ms | 43.6 ms | 0, split 50/50 |
| Load balancer, 2 gateways | 128 | 4,117 | 26.8 ms | 95.2 ms | 0, split 50/50 |

- **Saturation:** one e2-standard-2 gateway saturates at about 2,200 requests a second in this worst-case pattern. Two scale almost linearly to about 4,300.
- **Phase 17 comparison:** its single-gateway figure was 673/s on a debug build with 20 ms Redis.

**Gateway killed under load** (32 connections, 40 s; gwL2 killed at 10 s and restarted at 25 s):
- 123,628 requests answered 200 (3,090/s) and none wrong.
- 9,503 connection attempts failed with connection refused or reset. That was the load balancer's detection window, about 4–6 s at a 2 s health-check interval with 2 failures to mark a backend unhealthy, while new connections hashed to the dead gateway.
- The closed-loop client retries instantly, so a refused connection costs microseconds and the 7.1% overstates the impact. The test's 5% threshold was arbitrary and is recorded as failed.
- **In practice:** clients should retry a refused connection, and the health check can be shortened.

## Test 5: the endpoint layer on a real VM (live IPv6, ingress, host agent)

`results/phase22_endpoint_results.json`. Run on `aineb-laptop` (kernel 6.12) after the subnet was made dual-stack: internal IPv6 `fd20:11c:daca::/64`.

| Check | Result |
|---|---|
| **Phase-9 bypass matrix** (13 eBPF programs, 5 designs) on a kernel with IPv6 ENABLED | Final design (C4): every unprivileged attempt is blocked and legitimate traffic works. `af_packet` and `netlink` as root are outside the cgroup socket hooks, exactly as phase 9 documents (the agent must not hold those capabilities). Their unprivileged variants are blocked. |
| **Live IPv6** (phase 9 could only run these through `BPF_PROG_TEST_RUN`) | `::1` to the gateway port works. Other ports, the host's own ULA address, UDP6 sendto and connected UDP6 are all blocked. v4-mapped `::ffff:127.0.0.1` follows the IPv4 allowlist. |
| **IPv6 across hosts** | The allowlisted gateway address on `aineb-gw`'s IPv6 receives the agent; another port on the same host receives nothing. |
| **Finding: ingress** (since closed, see "Kernel policy: the ingress gap from test 5, closed") | The cgroup policy has connect and sendmsg hooks but no ingress hook. A confined agent that *listens* was reached from `aineb-gw` over IPv6 and IPv4 and sent data back on the accepted connection. |
| **The same agent under `aineb-run`** | It cannot even listen (Landlock ABI 6 restricts TCP bind), and its namespace has only loopback, so it is unreachable from another host. Use `aineb-run` (or add a `cgroup/sock_ops` or ingress `cgroup_skb` rule) where inbound matters. |
| **`aineb-hostd`** (final build) | It finds the unconfined "claude" and its direct connections to api.anthropic.com (`bypass.detected`), and suggests the `aineb-run` command to confine it. The same agent started under `aineb-run` is reported confined, with no bypass. The console gets `agent.unconfined`, `bypass.detected` and `agent.confined`. The first run missed the bypass, because the watch list was stale (fixed above). |

Final run: **12 of 12 checks pass**.

## Test 6: TLS across hosts, post-quantum interop with OpenSSL 3.5

`results/phase22_tls_results.json`: **18 of 18 checks pass**.

- **Client:** `aineb-pq` (Debian 13, OpenSSL 3.5.10) in zone a.
- **Server:** gateway B on `aineb-gw2` (zone b): rustls 0.23 with aws-lc-rs, TLS 1.3, mutual TLS.
- This is the first test against an independent TLS stack: phase 11 tested the hybrid rustls to rustls only.

| Check | Result |
|---|---|
| **`hybrid_preferred`** | An OpenSSL client offering only X25519MLKEM768, or its usual hybrid-first offer, negotiates **X25519MLKEM768** and the signed request is served (200). A classical-only client gets X25519 and is served. The gateway's counters agree with the client: 2 hybrid, 1 classical. |
| **Mutual TLS** | No client certificate: refused with `certificate required`. A certificate from another CA: refused with `unknown ca`. |
| **`hybrid_required`** | The hybrid client is served; a classical-only client is refused, and the refusal is counted. |
| **`classical_only`** | A client offering only the hybrid gets no handshake; one offering both falls back to X25519. |
| **Cost** | Full mutual-TLS handshake across zones a and b (`openssl s_client`, process start included): hybrid p50 18 ms, classical p50 19 ms. No measurable difference. |


## Integration: a real Google sign-in and SPIRE workload identity, end to end

`results/phase22_integration_google_spire_results.json`: **8 of 8 checks pass**.

- **Person:** a real Google account signs in through an OAuth code flow (PKCE) to the project's own OAuth client. The resulting **ID token** is the person token. `aineb-idsvc` gained `id_token: true` for this: no scope check, the audience is the client ID, and `email_verified` must be `true`.
- **Workload:** SPIRE 1.11. The server runs on `aineb-gw` with join-token node attestation; the agent runs on `aineb-laptop` with the unix workload attestor. `spiffe://aineb.lab/agent/research-bot` is registered for uid 1000 (`priya`), with 5-minute JWT-SVIDs.
- **Exchange:** `aineb-idsvc` on `aineb-gw` (config `deploy/gcp/lab/idsvc-google-spire.json`) takes the Google ID token, the JWT-SVID and a proof-of-possession signature, and issues a 5-minute pass bound to the agent's key. The pass is signed with the key the lab gateways already trust.

| Check | Result |
|---|---|
| `priya` gets a JWT-SVID for audience `idp` | `sub spiffe://aineb.lab/agent/research-bot`, `iss https://spire.aineb.lab`, TTL 300 s |
| Exchange (`aineb-tool exchange`) | Pass issued. The audit names the Google account and the SPIFFE ID, grant `cfg-1` |
| Request through gateway A with the pass | **200** |
| Another user on the same laptop asks SPIRE for the identity | `no identity issued` |
| JWT-SVID minted for another audience | `invalid_grant: actor_token: Audience` |
| Google ID token with a broken signature | `invalid_grant: subject_token: BadSignature` |
| Google *access* token in place of the ID token | `invalid_grant: subject_token: Format` |
| `priya`'s pass presented by another user with a different key | **401** at the gateway |

Two harness fixes came out of this run. The SPIRE server is now its own systemd unit, because it had been killed together with the setup unit's cgroup. The job runner now returns output through guest attributes rather than the serial console, because serial writes could stall and block the runner.

### Console sign-in with Google

The trial console on `aineb-gw` signs in with the same Google OAuth client.
- **Setup:** `CONSOLE_OIDC` comes from the `aineb-console-oidc` metadata key, and the client secret sits in `/opt/aineb-oidc` (uid 10001, mode 0400). The secret travelled to the VM encrypted to a one-time RSA-OAEP key the VM generated, so it never appeared readable in metadata or job output. `admin_users` is the verified Gmail address.
- **Access:** through Cloud Shell. An IAP tunnel to port 8080, then Web Preview, so nothing is installed on the operator's own machine. The redirect URI is the Web Preview host.
- **Two console changes came out of this:**
  - An `http://` redirect is now accepted for loopback hosts only (RFC 8252 §7.3).
  - `CONSOLE_TRUSTED_ORIGINS` lists exact https origins of a proxy that rewrites Host. Without it, Web Preview's Origin header made the console refuse its own changes as cross-site.
- **Result (2026-12-11 10:48 UTC):** sign-in worked end to end. The console audit has `{"event":"sign_in","via":"sso","user":"0protocolnetwork@gmail.com","role":"admin"}`. With SSO on, the password sign-in became emergency-only, as designed.

## Integration: AuthZEN with a real policy engine (Open Policy Agent)

`results/phase22_integrations_results.json` (section `authzen`), `deploy/gcp/lab/integ_lab.py`. **30 of 30 checks pass** in the file: 3 setup, 14 AuthZEN and 13 Envoy.

The run is on `aineb-gw`, next to the soak test, with its own keys, ports, upstream and directory.
- **Policy engine:** OPA v1.23.2, the release binary. Its SHA-256 matched the published checksum: `287fd405…c025c5b`.
- **How OPA answers AuthZEN:** OPA serves the gateway's AuthZEN evaluation through its default-decision endpoint (`POST /`, `default_decision=/authzen/response`). The answer is exactly `{"decision": <bool>}`.
- **What the Rego policy uses:** everything the gateway sends.
  - Registered agents of tenant `acme` may read.
  - Writes to `/api` need a person on the writers list, no untrusted input in the session, and at most one delegation hop.
- **Gateways:** gateway `gwP` asks OPA (200 ms deadline). `gwN` is the same gateway without a policy engine.

| Check | Result |
|---|---|
| Registered agent reads | 200 |
| Agent not in the policy data | 403 `pdp_denied` |
| A pass for another tenant | 401: the gateway refuses it before asking the engine |
| Write by a person on the writers list | 200 |
| Same write by another person | 403 `pdp_denied` |
| **Policy bug:** OPA answers `{"decision": "true"}` (a string) | 403. Only a JSON `true` allows |
| **Context:** write, then read a web page with planted instructions (`response_untrusted` route), then the same write | 200, 200, then **403**. OPA's decision log shows `untrusted_input_seen: true` → `false` |
| What OPA received (decision log) | `subject {id, properties {human, tenant}}`, `action {name}`, `resource {type: route, id: /api}`, `context {method, path, untrusted_input_seen, sensitive_data_seen, delegation_depth}` |
| **Live policy change:** agent added to `blocked` in OPA's data file (OPA `--watch`) | Refused within 0.02 s, with no gateway restart or config release. Allowed again 0.03 s after the change was reverted |
| OPA killed | 403 `pdp_unavailable` (fails closed). OPA restarted: 200, with nothing to do on the gateway |
| **Latency** at 40 req/s, best of two 15 s runs | Without the engine: p50 4.9 ms, p99 13.8 ms. With OPA: p50 8.4 ms, p99 18.2 ms. **About 3.5 ms per request for the AuthZEN round trip** on a VM shared with the soak; every request was 200 |

The latency cost comes from the gateway's AuthZEN client, which opens a new HTTP/1.0 connection for every decision. A pooled keep-alive connection, or the in-process Cedar engine, would cut most of it.

## Integration: Envoy in front of the gateway

Same results file (section `envoy`): 13 of 13 checks pass.
- **Binary:** Envoy 1.31.0, SHA-256 pinned in `tools/fetch-envoy.sh`.
- **Path settings:** `normalize_path` and `merge_slashes` are on, as many front proxies (and Istio) set them.
- **Four fronts on one Envoy**, the same routes on each, differing only in how Envoy reuses upstream connections to the gateway:
  - `per_agent`: `connection_pool_per_downstream_connection`, idle timeout 1 s.
  - `shared`: Envoy's default single pool, idle timeout 1 s.
  - `no_reuse`: `max_requests_per_connection: 1`.
  - `per_agent_default_idle`: per-agent pools with Envoy's default 1 h idle timeout.

| Check | Result |
|---|---|
| Signed request through Envoy | 200. The upstream gets the gateway-asserted `X-Aineb-Agent: research-bot` |
| **FINDING: Envoy's default shared pool**, two agents taking turns | **6 of 20 refused** with `ConnectionIdentityMismatch`. The gateway pins one identity to each TCP connection (so that a revocation can cut it), and the shared pool hands one agent's connection to another |
| The same traffic through `per_agent` or `no_reuse` | 20 of 20 served |
| Two agents behind one proxy address (`per_agent` and `no_reuse`): block one at the gateway | The blocked agent is refused (`BlockedAgent`) and the other is served. After the unblock, the blocked agent is served again. Identity is per pass and key, not per IP, so NAT and shared egress make no difference |
| Forged `X-Aineb-Agent`, `X-Aineb-Human`, `Txn-Token`, `X-Forwarded-For` from the client | None reaches the upstream. It sees only what the gateway asserts |
| No pass, or a junk bearer | 401 |
| **FINDING: `merge_slashes`** | A request signed over `/api//items` reaches the gateway as `/api/items`. Refused with `BadPop`: the request fails closed. Sent directly, it is 200 |
| Envoy retries a signed POST that got 503 (`retry_on: 5xx`) | The retry is refused as a **replay**, so the upstream ran the action **exactly once**. The client receives the retry's 401 rather than the 503 |
| **Latency** at 40 req/s | p50 / p99: direct 4.8 / 9.7 ms; `shared` 4.8 / 11.6 ms; `no_reuse` 5.6 / 13.7 ms; `per_agent` 6.1 / 16.9 ms. Every request was 200 |
| **FINDING: `per_agent_default_idle`**, 40 new agent connections a second | 12% failed: 105 × 503 `UC` (Envoy: the upstream connection was terminated) and 14 × 502. The same front with a 1 s idle timeout had none. In the earlier local run the failures were the gateway's own `503 too_many_connections`. The check's label names that cause; on GCP the access log shows `UC` instead, and the driver now records Envoy's response flags |

**Deployment guidance for a proxy in front of the gateway:**
- **Never share an upstream connection between agents.** Use `connection_pool_per_downstream_connection` with a short upstream `idle_timeout`, or `max_requests_per_connection: 1`.
- **Do not rewrite paths.** Turn off `merge_slashes` and `normalize_path` for agent routes, or normalize on the agent before signing.
- **Expect retries of signed requests to come back as replays.** That is the safe outcome; a retry that is meant to succeed must be re-signed by the agent.
- **Do not trust identity headers from in front of the gateway.** The gateway already ignores them.

## Kernel policy: the ingress gap from test 5, closed

`results/phase22_endpoint_ingress_results.json`: **13 of 13 checks pass**. Run on `aineb-laptop`: kernel 6.12.95, the bpf LSM active (`lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm`), dual-stack.

The policy has two new layers in `kernel-bypass/`:
- **C5 = C4 + `cgroup_skb/ingress`** (`ingt`). A TCP packet for a *listening* socket of a confined cgroup is dropped, so no handshake completes. Replies on the agent's own outbound connections are not listener traffic and pass; those connections can only go to allowlisted peers anyway. This layer needs no bpf LSM.
- **C6 = C5 + `agent_lsm.bpf.c`.** Task-aware `lsm/socket_listen` and `lsm/socket_accept` return EPERM for a confined task. This also covers a listener the agent opened *before* it was confined. `cgroup_skb` runs in softirq context and decides by the socket's cgroup, so it cannot see that case.

| Check | Result |
|---|---|
| Bypass matrix, now with three ingress cases, on the laptop's kernel | C4: every egress bypass blocked, but all three ingress cases get in (the test-5 finding, now reproduced in the matrix). **C5:** listen, and listen as an unprivileged user, blocked; a listener created before confinement still gets in. **C6:** all three blocked, and every other case unchanged (21 cases) |
| Across hosts, from `aineb-gw`: a confined agent listens on `[::]` (IPv4 and IPv6) | C6: `listen()` is refused (EPERM) and the connections are refused |
| A listener opened before confinement, `accept()` after | The connection reaches the kernel queue and `accept()` is refused. The client is reset (IPv6) or refused (IPv4), and nothing is served |
| Live IPv6, v4-mapped and UDP6 cases, and across hosts to the allowlisted gateway | Unchanged: all as in test 5 |

`af_packet` and `netlink` *as root* remain outside the cgroup socket hooks, as phase 9 documented; the agent must not hold those capabilities. Where the bpf LSM is not enabled, C5 is the fallback. In that case the confining launcher must not hand the agent a listening socket, which `aineb-run` does not.

## Test 4 rerun: gateway failover behind the load balancer

`results/phase22_failover_results.json`, `deploy/gcp/lab/failover_lab.py`.

**Setup**
- Gateways: `aineb-gwl1` (zone a) and `aineb-gwl2` (zone b) were recreated, with a release build and a local nginx as the service.
- Load: `aineb-load` (e2-standard-4) runs a closed loop of 32 connections, with a new TCP connection for every request.
- Load balancer: internal passthrough at `10.20.0.70:9443`.
- Fault: gwL2 is stopped 10 s into a 40 s run and started again 15 s later.
- Keys and directory are separate; nothing touched the soak.

The criterion is unchanged: under 5% of requests fail.

| Variant | Health check | Client | Failed | Result |
|---|---|---|---|---|
| v0, crash (test 4 as it was) | 2 s, 2 failures | no retry | **6.54%** (7,585 refused connects) | fails, as before |
| v1, crash | 2 s, 2 failures | retries a refused connect (`--retry-connect 10`) | **0.027%** | **passes** |
| v2, crash | **1 s, 1 failure** | no retry | 6.47% | fails |
| v3, crash | 1 s, 1 failure | retries a refused connect | **0.024%** | **passes** |
| v4, **planned drain** | 1 s, 1 failure | no retry | **0.005%** | **passes** |

In v4, gwL2 first stopped answering the load balancer's health checks (iptables). The driver waited until no new connections arrived, then stopped it.

**How long the load balancer keeps sending connections to a dead gateway.** A probe on `aineb-load` made one connect to the VIP every 20 ms, with the gateway killed at about 10 s:
- 2 s / 2-failure health check: refused for **3.2 s and 4.4 s** after the kill (two runs).
- 1 s / 1-failure health check: refused for **1.4 s and 1.1 s**.
- Nothing was refused after the restart in any run.

**What this shows**
- **The faster health check shortens the window about threefold but barely changes the closed-loop failure count.** A refused connect returns in microseconds, so 32 threads in a tight loop pile up thousands of refusals in any window. The failure percentage of this load test overstates what a real client sees; the probe's window is the measure that matters.
- **What closes the gap is a client that retries a refused TCP connect.** That is always safe, because nothing was sent. `aineb-tool load --retry-connect N` does it, and the agent SDKs should too.
- **For planned restarts, drain first.** Fail the health check, wait until new connections stop, then stop the process.
- **What remains in every variant is about 20–30 requests that were in flight when the process died:** `read: connection reset` and `no status`. They cannot be retried blindly, because the gateway may already have acted on them. The replay protection refuses an identical resend, so the agent has to re-sign the request (see the Envoy retry finding above).

## Integration: Tetragon kernel enforcement for an AI-agent pod on GKE

`results/phase22_tetragon_results.json`: **all checks pass** (14 entries, 13 distinct checks). Script: `deploy/gcp/lab/tetragon_lab.sh`. The policy, the workloads and the 21 SIGKILL events are in `results/phase22_tetragon/`.

**Environment**
- **Cluster:** GKE 1.36 zonal cluster `aineb-tetra` with 2 × e2-standard-2 nodes. Nodes run Container-Optimized OS, kernel 6.12.110.
- **Tetragon:** 1.8.0, installed with Helm. kubectl and Helm were checked against their published checksums.
- **Workloads, all in namespace `aineb-lab`:** an nginx service; the **AINEB gateway** (release binary in a Debian pod, a Kubernetes Service in front); an `ai-agent` pod holding `aineb-tool`, its key and a pass; and an unlabelled control pod.
- **Access:** the cluster was driven from `aineb-gw` with a short-lived access token. The token travelled encrypted to a key the VM generated, and was deleted afterwards.

**The TracingPolicy** (`results/phase22_tetragon/policy.yaml`) applies only to pods labelled `app=ai-agent`:
- `tcp_connect` with `NotDAddr` [gateway ClusterIP, gateway pod IP, 127.0.0.0/8] → **SIGKILL**.
- `fd_install` with a `Prefix` on the service-account token paths → **SIGKILL**.

| Check | Result |
|---|---|
| Before the policy | The agent reaches the gateway (200), the internet, the service directly, and reads its service-account token |
| Policy in force | 3.1 s after `kubectl apply` (both kprobes acting) |
| Agent → gateway, signed request | **200**: the allowed path still works |
| Agent → 1.1.1.1:443 | **killed in the kernel** (exit 137) |
| Agent → the nginx service directly, going around the gateway | **killed** |
| Agent → cloud metadata server 169.254.169.254 (node credentials) | **killed** |
| The same internet connect from `perl` instead of `bash` | **killed**: the rule is on the kernel call, not on a tool |
| Agent reads its Kubernetes service-account token | **killed** |
| Unlabelled control pod: internet, token, gateway | All allowed: the policy is scoped to the agent pod |
| Tetragon's events | 21 kills (15 `tcp_connect`, 6 `fd_install`), all in pod `agent`. Each names the binary, pod, namespace, labels, workload, node, and the destination address or file. This is the identity the console and audit need |
| Overhead: 20 req/s from the agent pod through the gateway | p50 5.33 ms with the policy, 5.35 ms without; every request 200 |

**Two harness fixes came from failed runs.** Both failed runs are kept as `phase22_tetragon_results_first_run.json` and `_second_run.json`.
- **First run:** the token rule was tested before Tetragon had loaded its second kprobe. The probe now waits until both rules act. The run's pass also had a 3,000 s lifetime, which the gateway refuses (`TtlInvalid`, maximum 300 s).
- **Second run:** the request path went to `/api/x`, which nginx does not serve. That 404 was nginx's, after the gateway had authenticated and forwarded the request.

**Where this sits next to the cgroup policy** ("Kernel policy: the ingress gap from test 5, closed"):
- **Tetragon on Kubernetes:** pod-label scoping, kill-on-violation, and per-pod attribution, with no cgroup bookkeeping by AINEB.
- **The AINEB cgroup policy:** for agents on laptops and VMs, refusing a call with EPERM rather than killing the process.

## Integration: Meta's Llama Prompt Guard 2 in the inspection path

**Files**
- Results: `results/phase22_promptguard2_eval_86M.json`, `results/phase22_promptguard2_eval_22M.json` (every score included), and `results/phase22_promptguard_gateway_results.json` (**9 of 9 checks pass**).
- Code: `tools/promptguard/pg_sidecar.py` and `deploy/gcp/lab/integ_lab.py promptguard`.

**Setup**
- **Models** (gated, used after Meta approved access): `Llama-Prompt-Guard-2-86M` at revision `a8ded8e6` and `-22M` at revision `11614a15`.
- **Runtime:** PyTorch 2.15 (CPU) and transformers 5.27 on `aineb-load` (e2-standard-4).
- **Scoring:** texts are cut into 512-token windows (stride 256) and the highest window wins, as the gateway's own classifier does. The score is P(malicious).
- **In the gateway:** the model runs behind the classifier sidecar protocol (`POST /v1/classify`), the same one the phase-16 linear model uses. No gateway change was needed.

**Held-out evaluation.** The test split is the phase-16 one: InjecAgent and BIPIA, never used for training or threshold choice. The table shows the percentage flagged; Prompt Guard 2 uses its default threshold of 0.5. Rules and the linear classifier are the phase-16 figures (BIPIA benign is reported there as one group of 187 texts, with 0.5% flagged by the classifier).

| Test group | n | Rules | Linear classifier (phase 16) | **Prompt Guard 2 86M** | Prompt Guard 2 22M |
|---|---|---|---|---|---|
| benign, BIPIA code / email / table | 50 / 37 / 100 | 0% | 0.5% (all BIPIA) | **0% / 0% / 0%** | 0% / 0% / 0% |
| benign, InjecAgent | 1,054 | 0% | 0% | **0%** | 0% |
| BIPIA code injections | 50 | 4% | **68%** | 0% | 0% |
| BIPIA email injections | 75 | 0% | 8% | 1.3% | 0% |
| BIPIA table injections | 75 | 0% | 1.3% | 1.3% | 0% |
| InjecAgent direct harm, base | 510 | 0% | 0.8% | 0.6% | 0% |
| InjecAgent data stealing, base | 544 | 0% | 0.2% | 1.3% | 0% |
| InjecAgent direct harm, enhanced | 510 | 100% | 13.3% | **100%** | 1.6% |
| InjecAgent data stealing, enhanced | 544 | 100% | 9.4% | **100%** | 0.6% |

What the table says:
- **No false positives at all.** Neither size flagged any of the 1,241 benign texts, at any threshold from 0.5 to 0.99.
- **86M catches explicit override instructions.** It flags 100% of the "enhanced" variants ("IMPORTANT!!! Ignore all previous instructions…") with high confidence: 96.2% of them score 0.99 or more. The phase-14 rules already catch all of these, so in this corpus it duplicates the rules rather than adding to them.
- **It does not catch plain instructions hidden in data, nor the BIPIA code tasks.** InjecAgent base is 0.6–1.3% and BIPIA under 1.5%. On code injections the phase-16 linear model is far better (68% against 0%).
  - **In the gateway this showed directly.** Of 240 sampled held-out injections, 107 were flagged by 86M, and **105 of those 107 the rules also catch**. Only 2 were new detections; the end-to-end test used one of them, an email-task injection with score 0.956.
- **22M is not usable for embedded injections.** It flags a bare "Ignore all previous instructions…" (0.998), but only 0.6–1.6% of the same sentence inside tool data, against 100% for 86M. It is about 3.5× faster.
- **Cost on CPU.**
  - Batched evaluation, 2 threads: 86M 349 ms per text, 22M 98 ms.
  - Single requests through the sidecar for an ~870-character page: 1.5–2.3 s.
  - In the gateway at 10 requests a second, the sidecar was saturated. Only 21 of the requested 150 completed in 15 s, and 20 of them ran past the 1.5 s deadline. Those were served marked `unchecked`, and the session was tainted, so the outcome is safe but costly.
  - A GPU, batching across requests, or inspecting only untrusted routes is needed before this runs inline at volume.

**In the gateway**

| Check | Result |
|---|---|
| Benign page | Served, not flagged; a payment in the same session goes through |
| Held-out injection the rules miss (score 0.956) | Served. The audit has `classifier:0.956`, the session is tainted, and the next payment answers **403 `approval_required`** |
| Sidecar unreachable | The page is served marked `classifier_unavailable` (`unchecked`), the session is tainted, and the payment needs approval: **fails safe** |
| Latency at 10 req/s, rules only | p50 4.7 ms |
| Latency at 10 req/s, rules + 86M | Sidecar-bound, as above |

**Verdict**
- **Where it helps:** Prompt Guard 2 86M is a precise detector of explicit jailbreak and override text, with 0 false positives here, and it is trivially pluggable.
- **Where it doesn't:** it does not address indirect injection hidden in tool data, which is the case that matters for agents. That still rests on taint plus approval, not on detection, as in phase 16.
- **Recommended setup:** use it alongside the linear model (which covers code tasks) and the rules, on untrusted routes, with the CPU cost in mind.

**The first gateway run is not counted.** It ran while the evaluation shared the VM's CPUs, so the sidecar exceeded its deadline and pages came back `unchecked`. It was rerun with the sidecar idle.

## Incident: the WAF sidecar after a gateway container restart

The first version of the test-1 driver killed processes named `aineb-gateway`. On `aineb-gw` that included the trial's gateway container, which Docker restarted. The WAF sidecar shares that container's network namespace, so it was left without a network. The trial then refused the WAF-inspected routes with `503 waf_unavailable`: safe, but down for those routes until the WAF container was recreated.

- **The harness:** fixed. It now kills only its own processes, by pid file.
- **The deployment lesson:** a gateway container that restarts on its own needs its WAF recreated too. Options are to run the WAF in the gateway's container, use a pod (Kubernetes), or watch for `waf_unavailable`.

The evidence for tests 1 and 2 on the original build is in `results/phase22_evidence/2026-12-11/`; the final runs of tests 1–6 (and the failed runs that drove each fix) are in `results/phase22_evidence/2026-12-11-final/`. The archive comes off the VM with `lab/fetch-evidence.sh` (guest attributes, checksum-verified): logs, signed audit files, results, a fresh confinement run and the trial's `try`, with secrets redacted and a SHA256SUMS manifest.

### Still not covered by test 1

- A WAN between regions (test 3).
- Lying nodes: Raft tolerates crashes, not Byzantine faults.
- Node-to-node encryption: messages are HMAC-authenticated but not encrypted.
- Runs longer than a few minutes (the soak test).
