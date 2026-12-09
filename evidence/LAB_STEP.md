# Final step: the lab-only items

Everything marked **Lab only** in the app was measured once in a research script or needs something this build
environment cannot give (root on a real kernel, real identity tenants, several hosts). This is the plan to turn each
into a re-runnable result, in the order to do them.

| # | Item | What to run | What it needs | Done when |
|---|---|---|---|---|
| 1 | Kernel cut-off, bypass closure, BPF map memory | `sudo evidence/reproduce.sh --kernel` | a Linux 6.x VM with root, cgroup v2, clang + libbpf, **IPv6 enabled** | the three kernel result files reproduce, and the IPv6 / v4-mapped / UDP6 rows run with live sockets instead of in-kernel logic only |
| 2 | Real Entra ID (incl. Entra Agent ID) and Okta | `aineb-idsvc` with the tenants' issuer URLs and JWKS; the exchange checks from `tests/identity.rs` against real tokens | an Entra test tenant with an app registration and an Agent ID; an Okta developer org | issued tokens name `entra:<oid>` / `okta:<uid>` from real tokens; wrong tenant, app-only and expired tokens refused |
| 3 | Live APISIX and Istio | APISIX and a kind cluster with Istio; apply the scanner's fixture configs; send traffic | Docker or a VM with internet access | every `aineb-scan` FAIL for APISIX / Istio is reproduced as a real allow, and every PASS as a real deny |
| 4 | Risk-tiered pooling on Envoy / APISIX at scale | the Phase 5 / 6B pooling configs with many policy classes, `aineb-scan` on each | the VM from 1, Envoy 1.31 | pool partitioning confirmed per class; FO-06 never fires on the shipped configs |
| 5 | Policy dimensions (P_network) | the Phase 6B counting script on a real policy export | an anonymised enterprise policy corpus | measured P_network replaces the assumed 40 - 1,761 |
| 6 | Multi-host | 3 `aineb-ra` nodes, 2 gateways, Redis and the WAF on separate hosts; `tc netem` delay and partitions; `aineb-attack` every minute; 24 h soak | 4-6 small VMs on one network | revocation, failover and replay numbers re-measured with real network delay; zero attacker alerts over the soak |
| 7 | WAF false-positive study | CRS in `monitor` on recorded agent traffic | a week of real (or realistic) agent requests | would-block rate per route, exclusions written, routes promoted to `enforce` |

Items 1 and 3-4 can share one VM. Items 2 and 5 need data or accounts only the organisation can provide.
