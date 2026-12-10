# Phase 17: emulated multi-host lab, partitions, delay, rolling upgrade, soak, fuzzing

The comparison's fourth gap was "not production-proven: everything ran on one host". Phase 17 does not make AINEB
production-proven. That still needs real machines, real tenants and real traffic. It removes the single-process
and loopback shortcuts from the evidence:
- every component runs as its real binary on its own network stack and its own IP address
- links carry real delay
- partitions are real packet drops
- the upgrade is from the previous release's binaries

## The lab (`tests/p17_multihost.rs`, needs root, iproute2, nftables, redis-server)

```
             fabric namespace: bridge br0 (10.77.0.0/24)            root side 10.77.0.1: test driver + tool server
  ra1 .11   ra2 .12   ra3 .13      gw1 .21   gw2 .22      rds .31 (Redis)      ids .41 (identity service + SSF)
  FROST share 1/2/3 (2-of-3)       gateway replicas, same gw_id, shared Redis nonce store
```
- **Hosts.** Seven network namespaces, each with its own veth link to the bridge.
  - The revocation key is split into 3 FROST shares, and the whole key file is deleted before any node starts (MH14).
- **Delay.** Every inter-host link the protocol depends on runs through `aineb-netem`, a small TCP relay that adds one-way delay with jitter: authority to authority, gateway to each authority node, and gateway to Redis.
  - This kernel has no `netem` qdisc, so the delay is added in user space.
  - A control file changes the delay live (10 ms, then 50 ms).
- **Partitions.** These are nftables drops inside the host's namespace:
  - every packet on a host's interface, or
  - all traffic to chosen peers.

## Results (`results/phase17_multihost_results.json`, 14 of 14 pass)

| Check | What happened | Number |
|---|---|---|
| MH2 signing under delay | 2-of-3 signatures need a cosign round trip to a follower; at 10 ms one-way the gateways never fenced in 20 s | p50 24.0 ms, p99 31.2 ms (133 signatures) |
| MH3 revocation across hosts | Admin call to BOTH gateways' open connections closed, 12 agents per setting | 10 ms links: p50 103 ms, p99 139 ms; 50 ms links: p50 399 ms, p99 409 ms |
| MH4 leader isolated | New leader ready; a revocation committed during the partition reached both gateways; the old leader stepped down and refused to commit (503); after healing it rejoined as follower at the same commit index | 1.37 s to a new leader |
| MH5 gateway cut off from the authority | Fenced (503) within the stale window while the other replica served; after healing it caught up before serving: an agent revoked meanwhile was refused on its first request | 2.55 s to fenced |
| MH6 gateway cut off from Redis | Fails closed (503); recovers after the blackout window; a request accepted by gw1 replayed to gw2 is refused (Replay) | |
| MH7 two authority nodes down | Both gateways fence; nodes restarted from state + shares; all earlier revocations still hold | |
| MH8 IdP account-disabled across hosts | SSF event to the identity host; live token revoked through the cluster; open connections on both gateway hosts closed; new exchange 403 | 215 ms |
| MH9 rolling upgrade 14 to 17 | 3 authority nodes then 2 gateways replaced one at a time from the phase 14 binaries (commit 04416ee), continuous load, live attacker round after each step, a revocation made mid-upgrade | 337 requests ok, 14 succeeded on retry at the other replica, 0 failed, 0 attacker alerts |
| MH10 soak | 300 s: load on both replicas, an attacker round and a new revocation every 10 s | 25,182 requests, 0 failed; 30 rounds, 0 alerts; 30 of 30 revocations enforced on both gateways; memory growth gw 3.6-4.4 MiB, authority under 0.1 MiB |
| MH11 audit | Both gateways' audit logs verify after everything above (hash chain + signed checkpoints) | 13,639 and 12,662 records |
| MH12 throughput | 16 clients, one gateway host, debug build, 2 CPUs; each request makes a 20 ms round trip to Redis | 673 requests/s, p50 24 ms, p99 27 ms |

Reading the numbers:
- **Latency comes from the network.** At 50 ms per link a revocation takes about 0.4 s end to end. The cost is round trips: Raft commit, cosign, then the push to gateways.
- **Throughput is bound by the Redis round trip** at 16 clients, not by the CPU. It is a lab number from a debug build, not a capacity figure.
- **"Succeeded on retry"** means a request that hit a replica as it restarted. A client without retry would have seen those 14 errors.

## Fuzzing (`tests/p17_fuzz.rs`, results in `results/phase17_fuzz_results.json`, 12 of 12 pass)

**Method**
- A deterministic mutation fuzzer with a fixed seed. Mutations: bit flips, byte changes, inserts, deletes, truncation, chunk duplication, and splices of interesting tokens.
- 200,000 inputs per target (fewer for the costlier ones).
- A target fails on any panic, on any input slower than 250 ms, or, for every signature verifier, on any accepted mutant.

**Targets**
- the HTTP parser
- the AINEB token with proof of possession
- the JWT and SET verifiers
- the DPoP proof
- the Biscuit chain
- the MCP checker
- the DLP and injection scanners
- the discovery parsers
- the MCP config finder
- the classifier model loader and sidecar

**Results**
- No panics and no slow inputs. The slowest input was 8.9 ms, in the config finder, which does disk I/O.
- No mutated AINEB token, JWT, SET or DPoP proof was ever accepted.
- **One finding:** `biscuit-auth` accepts a non-canonical protobuf envelope. Two of 50,000 Biscuit mutants were accepted: they rewrite the tag of the next-key `algorithm` field (default Ed25519) as an unknown field.
  - The signed content and the revocation ids are unchanged, and the mutant re-serialises to the original bytes.
  - AINEB keys nothing on the raw token string, so this is harmless here. The test now requires exactly that equivalence and records the count.
  - Anyone hashing Biscuit strings, for example as a cache key or a deny-list, should hash the re-serialised bytes instead.

## A bug the soak found (fixed): audit export after a restart
- **What happened.** The second full regression run failed MH11. Both gateways' exported audit logs did not verify.
- **Cause.** It predates phase 17.
  - Each gateway process starts a new hash chain at seq 1 and appends it to the same `audit.jsonl`.
  - `/audit/export` returned this process's records but every checkpoint in `checkpoints.jsonl`, including those an earlier process signed over its own chain.
  - Any restart after a checkpoint boundary therefore made an intact log look tampered.
  - The first run passed only because the gateways' earlier segments happened to stay under 200 records.
- **Fix.** The export now carries only the checkpoints this process signed. The files on disk are unchanged and still hold every chain and checkpoint.
- **New test.** `tests/p17_audit_restart.rs` (AR1-AR4, no root needed) reproduces it deterministically:
  - restart past a checkpoint, then the export verifies
  - the old behaviour fails on the same data
- **Mutation coverage.** Mutant Z3 puts the old behaviour back.
- **Still open.** No offline tool splits a multi-process audit file into its chains. An operator who wants to check an earlier process's chain has to cut the file at each `seq 1`.

## Mutation testing (`tools/mutation/run_mutants_p17.py`, `results/mutation_testing_phase15_17.json`)
57 mutants, each breaking one phase 15-17 defense:
- lifecycle E1-E17
- discovery V1-V11
- platform A1-A17b
- classifier I1-I8
- size guards and the audit export Z1-Z3

**Final run: 56 of 57 caught.** The one survivor, A17, is an equivalent mutant, like the phase 13 M7. It removes the early revocation check for platform agents, but the re-check every new connection makes after registering still refuses the request. A17b removes both copies and is caught.

**First pass: 43 of 56 caught.**
- 10 were not judged, because the runner did not copy the model file into its workspace (fixed).
- 3 survived, and each led to a stronger test:
  - **E2:** the SET issuer check duplicated the push path's issuer lookup. LS24 now checks `verify_set` on its own.
  - **E10:** the end-to-end race rarely hit the window where the guard matters. LS25 now records a credential inside the window directly.
- Re-judging I5 found a real weakness. The classifier sidecar's deadline applied per read, so a trickling sidecar could hold a gateway request. It now uses one deadline for the whole exchange, and CL11 checks it.

## Compatibility
- The phase 14 authority and gateway binaries run in the same cluster as phase 17 binaries throughout the rolling upgrade (MH9).
- Every phase 13 and 14 suite passes unchanged against the phase 17 library. See the regression results.

## Still lab-only
- Real separate machines, real WAN, clock skew between hosts, and kernel-level packet loss and reordering. Delay here is a user-space relay on one kernel.
- A cloud load balancer in front of the replicas.
- Days-long soak.
- Production traffic mixes.
- A third-party penetration test.
- Release-build capacity planning.
