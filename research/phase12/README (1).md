# aineb-token: Costorah AINEB reference implementation

A Rust gateway that is the ONLY thing a confined AI agent may talk to, plus the control plane and the tests that prove each piece.
Last built and tested with Rust 1.97 on Linux 6.18 (earlier phases ran on Rust 1.75; `Cargo.lock` still pins some crates from then, which newer compilers accept).

## What is in here
| Piece | Where |
|---|---|
| **Gateway** (`aineb-gateway`): TLS 1.3 with hybrid post-quantum key exchange (X25519MLKEM768), optional client certificates, strict HTTP, token + proof-of-possession, revocation, taint/approval/canary engine, upstream forwarding, signed audit log, admin API | `src/server.rs`, `src/httpx.rs`, `src/bin/aineb-gateway.rs` |
| **Shared replay protection** (Redis) so gateway replicas cannot be replayed against each other | `src/nonce_redis.rs` |
| **Revocation authority** (`aineb-ra`): single node (signed durable log) OR a highly available 3/5-node cluster (Raft: majority-acknowledged revocations, automatic leader failover) | `src/revocation.rs`, `src/ra_cluster.rs`, `src/bin/aineb-ra.rs` |
| **Operator tool** (`aineb-tool`): `init-secrets`, `keygen`, `mint` (identity-service stand-in), `approve`, `request` | `src/bin/aineb-tool.rs` |
| Token verifier, replay protection | `src/lib.rs`, `src/client.rs` |
| Taint rules, approvals, canaries, honeypot sink, audit log | `src/taint.rs`, `src/canary.rs`, `src/engine.rs`, `src/audit.rs` |
| Kernel layer: eBPF default-deny egress policy (C), loader, attack rig | `kernel-bypass/`, `kernel-rig/` |

## Quick start
```
cargo build --release
python3 demo/smoke.py                  # real binaries: single authority + gateway + upstream + authority restart
python3 demo/ha_smoke.py               # real binaries: 3-node authority cluster, SIGKILL the leader, lose quorum, recover
cp gateway.example.json gateway.json   # edit keys/addresses; create secrets with: aineb-tool init-secrets /etc/aineb/secrets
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

## Tests (all regenerate the files in `results/`)
`cargo test --release -- --test-threads=1` runs everything (Redis tests need `redis-server` + `redis-cli`, TLS tests need the `openssl` CLI; they report SKIPPED if missing).
Kernel pieces: `kernel-bypass/build.sh`, then `python3 bypass_rig.py` and `python3 run_mem.py` (root, Linux 6.x, cgroup v2 at /mnt/cg2).
`results/mutation_testing.json`: 131 deliberate breakages of the code, 130 caught; the 1 survivor is a harmless duplicate check (two checks that both reject the same malformed token).

## NOT proven / not production-ready (read before trusting any number)
- Everything measured on one VM over loopback. No multi-host test, no real network delay, no long soak. Gateway "replicas" are two instances in one process; the authority cluster tests run either in one process (fault injection) or as 3 real processes on ONE host.
- Post-quantum: only the key EXCHANGE is hybrid (protects recorded traffic from a future quantum computer). Certificates and signatures are still classical (ECDSA / Ed25519), so authentication is not quantum-safe. The hybrid group was only tested rustls-to-rustls: the lab's OpenSSL 3.0 has no ML-KEM, so the independent-stack interop check negotiated classical X25519.
- TLS: no certificate hot-reload (restart to rotate). Mutual TLS is admission control only: the client certificate is not bound to the agent identity in the token.
- Authority cluster: every node holds the revocation signing key, so ONE compromised node could forge heartbeats (keeping gateways open through an outage that should fence them) or sign bogus revocations (deny service). Fixing that needs threshold signatures or per-node keys with a quorum check at the gateway; not done. Node-to-node messages are HMAC-authenticated but not encrypted (revocations are not secret, but use a private network). Fixed membership (no adding/removing nodes at runtime), no log compaction (the log grows by one line per revocation), heartbeats compare wall clocks so nodes and gateways need NTP.
- Redis: single instance, password only, no TLS to Redis (use a private network or tunnel), failover/cluster untested. A Redis restart refuses all traffic for `blackout_secs` by design.
- HTTP/1.1 only; upstream is called over HTTP/1.0 (no chunked responses). No SIGTERM handler; thread-per-connection (capped).
- Keys are read from files; use a KMS/HSM and keep agent keys in a TPM.
- `aineb-tool mint` is a stand-in for a real identity service.
- Audit records after the newest signed checkpoint are not protected until the next checkpoint (`checkpoint_every`); fsync happens at checkpoints.
- Canary detection misses split, reversed, spaced or encrypted exfiltration.
- Kernel layer: the lab VM had IPv6 off, so IPv6 was checked by running the decision logic in-kernel, not with live sockets. AF_PACKET / AF_NETLINK are not covered by the socket-create hook: run agents without CAP_NET_RAW / CAP_NET_ADMIN.
- Envoy was not available in the lab; any Envoy configuration is untested.
