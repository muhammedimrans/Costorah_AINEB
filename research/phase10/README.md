# aineb-token: Costorah AINEB reference implementation

A Rust gateway that is the ONLY thing a confined AI agent may talk to, plus the control plane and the tests that prove each piece.
Built and tested with Rust 1.75 (`Cargo.lock` pins crates for that toolchain) on Linux 6.18.

## What is in here
| Piece | Where |
|---|---|
| **Gateway** (`aineb-gateway`): strict HTTP, token + proof-of-possession, revocation, taint/approval/canary engine, upstream forwarding, signed audit log, admin API | `src/server.rs`, `src/httpx.rs`, `src/bin/aineb-gateway.rs` |
| **Revocation authority** (`aineb-ra`): signed durable log, push to gateways, heartbeats, admin API | `src/revocation.rs`, `src/bin/aineb-ra.rs` |
| **Operator tool** (`aineb-tool`): `init-secrets`, `keygen`, `mint` (identity-service stand-in), `approve`, `request` | `src/bin/aineb-tool.rs` |
| Token verifier, replay protection | `src/lib.rs`, `src/client.rs` |
| Taint rules, approvals, canaries, honeypot sink, audit log | `src/taint.rs`, `src/canary.rs`, `src/engine.rs`, `src/audit.rs` |
| Kernel layer: eBPF default-deny egress policy (C), loader, attack rig | `kernel-bypass/`, `kernel-rig/` |

## Quick start
```
cargo build --release
python3 demo/smoke.py          # runs the real binaries together: authority + gateway + upstream + restart
cp gateway.example.json gateway.json   # edit keys/addresses; create secrets with: aineb-tool init-secrets /etc/aineb/secrets
```
Request path: strict HTTP parse -> token + per-request proof of possession -> revocation -> one identity per connection ->
per-agent rate limit -> route (default deny) -> taint / approval / canary engine -> upstream or honeypot -> labels -> signed audit.

## Tests (all regenerate the files in `results/`)
`cargo test --release -- --test-threads=1` runs everything. Kernel pieces: `kernel-bypass/build.sh`, then `python3 bypass_rig.py` and `python3 run_mem.py` (root, Linux 6.x, cgroup v2 at /mnt/cg2).
`results/mutation_testing.json`: 99 deliberate breakages of the code, 98 caught, 1 harmless duplicate check.

## NOT proven / not production-ready (read before trusting any number)
- Everything measured on one 1-vCPU VM over loopback. No multi-host test, no real network delay, no long soak.
- No TLS: terminate TLS in front of the gateway or add rustls. HTTP/1.1 only; upstream is called over HTTP/1.0 (no chunked responses).
- Nonce store is in memory per process. The shared-store design is tested at library level but not wired into the server config yet.
- One revocation authority, no high availability. Keys are read from files; use a KMS/HSM and keep agent keys in a TPM.
- `aineb-tool mint` is a stand-in for a real identity service.
- Audit records after the newest signed checkpoint are not protected until the next checkpoint (`checkpoint_every`); fsync happens at checkpoints.
- No SIGTERM handler; thread-per-connection (capped).
- Canary detection misses split, reversed, spaced or encrypted exfiltration.
- Kernel layer: this VM had IPv6 off, so IPv6 was checked by running the decision logic in-kernel, not with live sockets. AF_PACKET / AF_NETLINK are not covered by the socket-create hook: run agents without CAP_NET_RAW / CAP_NET_ADMIN.
- Envoy was not available in the lab; any Envoy configuration is untested.
