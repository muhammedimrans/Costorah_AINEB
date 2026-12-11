# Evidence: phase 22 tests on Google Cloud, 2026-12-11

`aineb/deploy/gcp/lab/collect-evidence.sh` collected these files on `aineb-gw` straight after the runs.

- **Integrity:** `SHA256SUMS` lists every file, and `sha256sum -c SHA256SUMS` checks them. The archive as collected on the VM had SHA-256 `eb4ea4c73349e73af8ac0dae9c7eedf75753eab081105224405473c5cd143c40`.
- **Redaction:** known secrets were replaced by `<redacted>`: tokens, passwords, the Redis password and the host-agent token. Twelve were checked; none had leaked into a collected file. Key and secret files were never copied.
- **Added afterwards:** `trial/trial-try-before-waf-fix.txt` was added separately; see "Incident" below.

Project `project-53ac2aea-6cc0-4a40-b7f`, region us-central1. All VMs run Debian 12 and have no service account.

| VM | Zone | Type | Role |
|---|---|---|---|
| `aineb-gw` | a | e2-standard-2 | Compose trial built from source; lab gateway A; test driver |
| `aineb-gw2` | b | e2-small | Lab gateway B |
| `aineb-laptop` | a | e2-small, kernel 6.12 | "Employee machine": `aineb-hostd`, `aineb-run` |
| `aineb-ra1`, `aineb-ra2`, `aineb-ra3` | a, b, c | e2-small | Authority cluster. `aineb-ra2` holds the Redis replica and `aineb-ra3` the Redis primary. |

## Contents

| Path | What it shows |
|---|---|
| `meta/environment.txt` | Git commit, kernels, vCPUs and NTP offset of every VM |
| `meta/images.txt`, `meta/lab-binaries.sha256` | Image digests and hashes of the binaries the lab ran |
| `trial/trial-try.txt` | `./trial.sh try` on the cloud trial: **7 passed, 0 failed** |
| `trial/gateway-metrics.*`, `gateway-traffic.json`, `prometheus-queries.txt` | The trial gateway's counters, the per-agent traffic and the Prometheus totals, all under demo traffic |
| `trial/audit-checkpoint.json`, `audit-pubkey.json` | The trial gateway's latest signed audit checkpoint and its public key |
| `laptop/confinement-run.txt` | An agent on `aineb-laptop` under `aineb-run`. The sandbox report shows netns, Landlock fully enforced (ABI 6) and seccomp. The signed request through the gateway gets 200 and an unlisted route 404. The internet, the gateway's address directly and the metadata server are blocked, and `~/.ssh` and the host agent's token are unreadable. Also the host agent's health and scan. |
| `lab/phase22_multivm_ra_results.json`, `lab/test1-ra-cluster-driver.log` | Test 1, the authority cluster: **56/56** |
| `lab/phase22_multivm_redis_results.json`, `lab/test2-redis-driver.log` | Test 2, the shared Redis replay store: **19/19** |
| `lab/test2-redis-driver-first-run.log` | Test 2's first run: 18/19. The latency check sent 100 requests faster than the per-agent rate limit (50/s), so some were answered 429. The check was fixed by pacing the requests, and the re-run above passed. |
| `lab/aineb-ra*.log`, `lab/aineb-ra*-raft-state.txt` | Every authority node's log, and its Raft state on disk (term, vote, signed log entries) |
| `lab/gw*-gateway.log`, `lab/gw*-audit-files/`, `lab/gwB-audit-export.json` | Both lab gateways' logs and their signed audit logs as written to disk. The audit public key is in the gateway log's first line. |
| `lab/redis-*.journal` | The Redis journals: stops, restarts and the promotion of the replica |

## Incident during the runs (caused by the test harness, now fixed)

Test 1's first driver version cleaned up old lab gateways with `pkill -x aineb-gateway`. On `aineb-gw` that also matched the trial's own gateway container, which Docker restarted twice. The WAF sidecar shares the gateway container's network namespace (`network_mode: service:gateway`), so it lost its network when the gateway restarted. From then on the trial refused the WAF-inspected routes with `503 waf_unavailable`: closed, not open. `trial/trial-try-before-waf-fix.txt` records that state (5 of 7). Recreating the WAF container fixed it, and `trial/trial-try.txt` passes 7 of 7.

- **The harness fix:** the driver now kills only its own processes, using pid files.
- **The product lesson:** in the Compose trial, a gateway container that restarts on its own leaves its WAF sidecar without a network. It fails safe, but it needs a manual `docker compose up -d --force-recreate waf`. See docs/UPDATE_phase22_multivm.md.
