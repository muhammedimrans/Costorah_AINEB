# Update: post-quantum TLS and a highly available revocation authority

Both items are built and tested. Everything was measured on one VM over loopback; see "Still open" for what that leaves unproven.

## Post-quantum TLS: hybrid key exchange (X25519MLKEM768)
The TLS backend moved from `ring` to `aws-lc-rs`, which provides the hybrid X25519 + ML-KEM-768 key exchange.
A recorded session can only be decrypted later by breaking BOTH X25519 and ML-KEM, which protects today's traffic against a future quantum computer.

New setting `tls.kx`:

| Value | Behaviour |
|---|---|
| `hybrid_preferred` (default) | hybrid when the client offers it, classical otherwise |
| `hybrid_required` | clients that cannot do the hybrid are refused |
| `classical_only` | never offers the hybrid |

`/metrics` now counts `tls_hybrid_handshakes`, `tls_classical_handshakes` and `tls_handshake_failures`, so you can see when it is safe to require the hybrid.

Results (results/phase11_tls_results.json, 27 checks, all pass: the 17 TLS checks from before, 2 new timeout checks and 8 post-quantum checks):
- hybrid-capable client: X25519MLKEM768 negotiated; the server's own counter agrees with the client
- classical-only client: falls back to a classical group and works; under `hybrid_required` it is refused and counted as a failure
- `classical_only` really does not offer the hybrid, even to a client that wants it; an unknown `kx` value stops startup
- an independent TLS stack (OpenSSL 3.0 `s_client`) still completes TLS 1.3; it negotiated classical X25519 because OpenSSL 3.0 has no ML-KEM
- the handshake now runs under the request timeout, and a connection that finishes the handshake then stays silent is cut off (about 0.7 s)
- cost on this VM, new connection + one request: hybrid p50 2.18 ms, classical p50 2.24 ms (no measurable difference on loopback)

Limit: only the key exchange is post-quantum. Certificates and signatures are still classical, so authentication is not quantum-safe.

## Highly available revocation authority (Raft, 3 or 5 nodes)
`aineb-ra` can now run as a cluster (`--node-id`, `--peers`, `--rpc-listen`, `--cluster-key-file`, `--dir`). Gateways list every node in `revocation.ra_addrs`.

How it stays safe:
- a revocation is acknowledged only after a MAJORITY stored it on disk, so any minority of nodes can crash without losing it
- the log index is the revocation epoch, so gateways keep their existing catch-up and rollback checks
- only the elected leader talks to gateways, and only about committed entries; a new leader commits a no-op first so it never reports an epoch below what gateways applied
- heartbeats carry the leader's term; gateways ignore a deposed leader
- a leader that cannot reach a majority steps down, so gateways fence (fail closed) instead of trusting a stale authority
- votes and terms are written to disk before answering; a node with a stale log cannot win an election; node-to-node messages carry an HMAC; followers re-check every entry's signature and epoch

Results:
- 39 in-process checks with injected crashes and partitions (results/phase12_ra_cluster_results.json), all pass:
  5 leader crashes in a row with failover (crash to next acknowledged revocation) of 323 to 453 ms, p50 339 ms in the shipped run (earlier runs: up to 516 ms);
  no acknowledged revocation lost; gateways never fenced during failover; an isolated leader's write never reached a gateway;
  stale candidates refused; votes survive restarts; whole-cluster restart keeps every entry and continues the epoch sequence;
  a tampered log file stops a node from starting; no quorum makes gateways fence, quorum back reopens them;
  forged entries and forged node messages are rejected; the real gateway on top refused a victim 10 ms after a revocation made through a new leader
- 13 checks with REAL processes (demo/ha_smoke.py, results/phase12_ha_binaries_smoke.json), all pass:
  SIGKILL of the leader process, new leader acknowledged a revocation about 1.3 s later, the gateway's health never dropped;
  with 2 of 3 processes killed the gateway fenced (503) and reopened by itself when they came back

Two bugs were found and fixed while building it:
- two gateways that used the same id starved each other (both authority versions tracked one connection per id); now one entry per connection, with regression tests for both versions
- a leader that had won an election but could not yet replicate still sent gateways heartbeats; now it stays silent until it has committed its first entry (test K18)

## Deliberate-break checks
25 new deliberate breakages, all caught (results/mutation_testing.json, groups `tls_and_admin_port`, `post_quantum_tls`, `ha_revocation_authority`):
- 6 TLS/admin breakages, re-run on the new handshake code (TLS 1.2 allowed, client certificates ignored, admin port on any address, no timeout after the handshake, TLS config ignored, revocation not cutting TLS connections)
- 5 post-quantum breakages (`hybrid_required` not enforced, hybrid never offered, hybrid counted as classical, `classical_only` still offering the hybrid, no handshake timeout)
- 14 cluster breakages (stale candidate gets a vote, minority commit, leader never steps down, votes or log not written to disk, followers skip signature checks, heartbeats before the leader is ready, uncommitted entries pushed, node HMAC skipped, acknowledging before commit, no truncation of conflicting entries, both same-id bugs, deposed leader's heartbeats accepted)

One of them (heartbeats before the new leader is ready) survived the first time; test K18 was added for it and now catches it.
Running total across the project: 131 deliberate breakages, 130 caught; the survivor is a harmless duplicate check from the first phase.

## Still open
- every authority node holds the revocation signing key: one compromised node could forge heartbeats (keep gateways open through an outage) or sign bogus revocations (deny service); fixing that needs threshold signatures or per-node keys checked by a quorum at the gateway
- node-to-node traffic is authenticated (HMAC) but not encrypted; fixed membership; no log compaction; heartbeats compare wall clocks (NTP required)
- certificates and signatures are classical; hybrid interop was only tested rustls-to-rustls
- certificate hot-reload, binding the client certificate to the agent identity, keys in an HSM or TPM, Redis failover and TLS to Redis
- a live IPv6 run of the kernel policy, an Envoy integration test, and multi-host load testing
