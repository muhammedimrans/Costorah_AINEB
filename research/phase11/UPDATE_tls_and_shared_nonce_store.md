# Update to the evidence-based plan: TLS and the shared nonce store

This closes two items from the "Still open" list of the plan document.

## Shared nonce store (Redis): DONE, tested against a real Redis 7
19 checks, all passing (results/phase11_redis_results.json):
- a request accepted by replica A is refused when replayed to replica B; with per-process memory stores the same replay SUCCEEDS (control check), which is why the shared store is needed
- 16 threads x 2 replicas firing one signed request: exactly one is served
- nonce keys expire by themselves (TTL <= 11 s)
- Redis down: 503 on every replica, upstream untouched; Redis reachable but read-only: 503 (this test was added after a deliberate-break check showed the gap)
- Redis restart (it forgets every nonce): detected through its run_id, all requests refused for the blackout; replays afterwards are refused by the timestamp window
- password-protected Redis works; wrong or missing password or unreachable Redis: the gateway refuses to start
- latency cost on this VM: p50 2.06 ms with Redis vs 2.06 ms in memory (loopback)

## TLS 1.3: DONE, tested with a throw-away CA
17 checks, all passing (results/phase11_tls_results.json):
- TLS 1.3 negotiated; keep-alive works; plain HTTP, garbage and TLS 1.2-only clients refused
- a client that starts a handshake and goes silent is cut off by the timeout (about 1.4 s for a 0.7 s limit)
- revoking an agent cuts its established TLS connection
- mutual TLS: no certificate or a certificate from a different CA is refused; the right CA works
- bad certificate files or a certificate/key mismatch: the gateway refuses to start; the admin port refuses non-loopback addresses unless explicitly allowed
- cost: a new TLS connection plus one request took p50 4.2 ms vs 2.1 ms plain (loopback)

## Mutation checks
13 more deliberate breakages (7 Redis, 6 TLS/admin): all caught. Total now 112, 111 caught, 1 harmless duplicate check.

## Still open
Post-quantum key exchange (needs the aws-lc-rs backend), certificate hot-reload, binding the client certificate to the agent identity, a highly available revocation authority, Redis failover and TLS to Redis, keys in an HSM or TPM, a live IPv6 run of the kernel policy, an Envoy integration test, multi-host and load testing.
