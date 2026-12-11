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

### Still not covered by test 1

- A WAN between regions (test 3).
- Lying nodes: Raft tolerates crashes, not Byzantine faults.
- Node-to-node encryption: messages are HMAC-authenticated but not encrypted.
- Runs longer than a few minutes (the soak test).
