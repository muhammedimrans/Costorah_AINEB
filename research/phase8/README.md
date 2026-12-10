# aineb-token: tested building blocks for Costorah AINEB

Run everything: `cargo test --release` (plain `cargo test` also works; dependencies are optimized in dev builds).
Built and tested with Rust 1.75; `Cargo.lock` pins crates that need that toolchain.

| Area | Code | Tests | Result file |
|---|---|---|---|
| Identity-service-signed tokens + agent PoP, replay hardening | `src/lib.rs` | `tests/rq_p7_02.rs` | `phase7_security_matrix.json`, `phase7_replay_results.json` |
| Revocation: push, kill open connections, partition fencing | `src/revocation.rs` | `tests/revocation_propagation.rs` | `phase7_revocation_results.json` |
| Kernel cut-off (eBPF cgroup egress drop + SOCK_DESTROY) | `kernel-rig/` (Python lab rig, needs root, Linux 6.x, cgroup v2) | run `rig.py` | `phase7_kernel_cutoff_results.json` |
| Kernel network-bypass closure + IPv6 logic (eBPF cgroup policy, 5 designs compared) | `kernel-bypass/` (C + Python, root, Linux 6.x, cgroup v2) | `bypass_rig.py`, `v6_mut.py` | `phase9_bypass_results.json` |
| BPF map memory/latency claim check (IMP-06) | `kernel-bypass/mapmem.c bench.c run_mem.py` | `run_mem.py` | `phase9_map_memory_results.json` |
| Taint tracking, step-up approvals, canaries, honeypot sink, signed audit log | `src/taint.rs engine.rs canary.rs audit.rs` | `tests/extras.rs` | `phase8_extras_results.json` |
| Proof the tests can fail (54 deliberate breakages) | n/a | scripts not shipped; results only | `mutation_testing.json` |

## Not proven (read before trusting any number)
- Revocation latency is loopback, single process, single host. No real network, no multi-host clocks.
- Kernel rig is hand-assembled BPF driven from Python on one VM (1 vCPU). It shows the mechanism works, not a production agent. `ss -K` timing includes process spawn.
- Nonce store is in-memory; a networked store (e.g. Redis) is untested.
- Canary detection does NOT catch split, reversed, spaced or encrypted exfiltration (checks CA11-CA13 document this).
- Audit log: records written after the newest signed checkpoint are not protected until the next checkpoint (check AU9).
- Kernel layer: this VM has IPv6 disabled, so IPv6 / v4-mapped / UDP6 were checked only by running the decision logic inside the real kernel (BPF_PROG_TEST_RUN), not with live sockets. Re-run `bypass_rig.py` on a host with IPv6 enabled before trusting it.
- AF_PACKET and AF_NETLINK are NOT covered by the socket-create hook; run the agent without CAP_NET_RAW/CAP_NET_ADMIN (tested) or add seccomp.
- Map memory numbers are for one 4 GB VM, key/value 16 B each.
