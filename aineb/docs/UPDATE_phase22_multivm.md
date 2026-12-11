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

## Incident: the WAF sidecar after a gateway container restart

The first version of the test-1 driver killed processes named `aineb-gateway`. On `aineb-gw` that included the trial's gateway container, which Docker restarted. The WAF sidecar shares that container's network namespace, so it was left without a network. The trial then refused the WAF-inspected routes with `503 waf_unavailable`: safe, but down for those routes until the WAF container was recreated.

- **The harness:** fixed. It now kills only its own processes, by pid file.
- **The deployment lesson:** a gateway container that restarts on its own needs its WAF recreated too. Options are to run the WAF in the gateway's container, use a pod (Kubernetes), or watch for `waf_unavailable`.

The evidence for both tests is in `results/phase22_evidence/2026-12-11/`: logs, signed audit files, results, a fresh confinement run and the trial's `try`, with secrets redacted and a SHA256SUMS manifest.

### Still not covered by test 1

- A WAN between regions (test 3).
- Lying nodes: Raft tolerates crashes, not Byzantine faults.
- Node-to-node encryption: messages are HMAC-authenticated but not encrypted.
- Runs longer than a few minutes (the soak test).
