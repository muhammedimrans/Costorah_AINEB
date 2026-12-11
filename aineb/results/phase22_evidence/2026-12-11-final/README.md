# Evidence: phase 22 tests 1–6 on Google Cloud, final build (2026-12-11)

`aineb/deploy/gcp/lab/collect-evidence.sh` collected these files on `aineb-gw` at 07:56 UTC, straight after the last run.

- **Source:** git `f4d5d86` on `gcp-trial`.
- **Integrity:** `SHA256SUMS` lists every file (`sha256sum -c SHA256SUMS`). The archive as collected had SHA-256 `ca1f92b99eea35e8739174e3942080e8be9ccd760bbd96f1caa6c8b778e6a293`. It was copied out through the VM's guest attributes, and the checksum was checked after the copy.
- **Redaction:** known secrets were replaced by `<redacted>`, and key and secret files were never copied. After download, every file was searched again for tokens, private keys and lab passwords; none were found.

The earlier folder, `2026-12-11/`, holds the morning's evidence for tests 1 and 2 on the original build.

## Final results

| Test | File | Result |
|---|---|---|
| 1. Authority cluster, 3 zones (final build) | `lab/phase22_multivm_ra_results_fixed.json` | **56/56** |
| Rolling upgrade, old to new `aineb-ra`, under traffic | `lab/phase22_rolling_upgrade_results.json` | **11/11** |
| 2. Shared Redis replay store (morning, original build) | `lab/phase22_multivm_redis_results.json` | **19/19** |
| 3. WAN: us-central1 and Mumbai | `lab/phase22_multivm_wan_results.json` | **26/26** |
| 4. Capacity behind a GCP internal load balancer | `lab/phase22_load_results.json` | 12/13. The failure is the failover threshold; see docs/UPDATE_phase22_multivm.md. |
| 5. Endpoint: live IPv6, ingress, host agent | `lab/phase22_endpoint_results.json` | **12/12** |
| 6. TLS across hosts, post-quantum interop with OpenSSL 3.5 | `lab/phase22_tls_results.json` | **18/18** |

## The failed runs are kept on purpose

Each one led to a code fix or a test fix:

| File | What it shows |
|---|---|
| `lab/logs/lab3-before-fix.log` | Test 3 on the old build: a node in Mumbai could never be reached (120 ms node-to-node timeout), so with one US node down there was no quorum. Fixed with `--peer-rtt-ms`. |
| `lab/logs/labB-before-keepalive.log` | Test 1 after a real machine crash: the gateways never reconnected to the crashed node, and fenced for good when it became leader. Fixed with TCP keepalive. |
| `lab/logs/labB-before-beat-fix.log`, `lab/phase22_multivm_ra_results_before_beat_fix.json` | A ~100 ms false fence on both gateways during a leader partition. Fixed: a cluster beat that is behind the applied epoch is ignored. |
| `lab/phase22_endpoint_results_first_run.json`, `..._idle_connection.json` | The host agent missed an unconfined agent's connection to api.anthropic.com, because the watch list was resolved only at startup. Fixed. The second file is the test's own mistake: an idle connection the API had closed. |
| `lab/*_first_run.json` (wan, tls, load) | Harness problems, all fixed in the lab drivers:<br>• TLS proof window: request captured too early<br>• tc priomap delayed SSH too<br>• the gateway listened on its own IP behind a passthrough load balancer |
| `lab/logs/labB-gw2-clock-off.log`, `labB-check-race.log` | Harness problems: chrony left stopped by an interrupted clock-skew test, and an enforcement check made 0 ms after a 10 ms acknowledgement. |

## Other folders

| Folder | Contents |
|---|---|
| `lab/logs/` | Every driver run and build log of the session |
| `lab/aineb-ra*.log`, `-raft-state.txt` | Every authority node's log and Raft state, including `aineb-ra4` in Mumbai |
| `lab/gw*-audit-files/` | Both lab gateways' signed audit logs |
| `trial/` | The cloud trial: `./trial.sh try` 7/7, metrics, Prometheus totals |
| `laptop/` | A fresh `aineb-run` confinement run |
| `meta/` | VMs, kernels, NTP offsets, image digests, binary hashes |
