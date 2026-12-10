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
| 8 | Rekor v2 and public witnesses (phase 14) | point the gateway's `tlog` section at a private rekor-tiles instance, or keep the AINEB log and add witnesses from an independent party | rekor-tiles with its storage backend; a witness operator outside the organisation | anchored audit heads found in Rekor; a witness outside the organisation refuses a forked log |
| 9 | Tetragon enforcement (phase 14) | `aineb-tool tetragon-policy` output applied to agent pods; attempt the writes, reads and execs it denies | Kubernetes with Tetragon, kernel built with `CONFIG_BPF_KPROBE_OVERRIDE` | each denied operation returns EPERM synchronously; nothing outside the selectors is affected |
| 10 | Threshold authority over a network (phase 14) | 3 `aineb-ra --frost-share` nodes on separate hosts (item 6), `tc netem` delay 5-50 ms | the VMs from item 6 | heartbeat signing stays well below the 50 ms beat with real delay; gateways never fence while 2 nodes are up |
| 11 | Real counterparts for the standard interfaces (phase 14) | AuthZEN against OPA / Topaz / Cerbos; ID-JAG through a real Cross App Access flow (e.g. Okta); WITs issued by a real SPIRE | the tenants from item 2, a PDP | the gateway and identity service interoperate without code changes; every refusal case in `p14_gateway` / `p14_identity` reproduces |
| 12 | Injection detection on held-out data (phase 14) | the response scanner, optionally with PromptGuard 2 as a sidecar classifier, on a corpus the rules were not written against | a labelled corpus (e.g. AgentDojo / InjecAgent splits not used so far) | detection and false-positive rates reported per attack family |
| 13 | ML-DSA implementation review (phase 14) | replace RustCrypto `ml-dsa` 0.1.3 with a FIPS 140-3 validated module (e.g. aws-lc-rs once it exposes ML-DSA) or review it | a validated module | anchored statements verify with the validated implementation |
| 14 | `aineb-run` on the agent hosts (phase 14) | run real agents (Claude Code, an MCP client) under `aineb-run` for a day | the VMs from item 6 | agents work through the gateway; the escape probes in `p14_confine` all fail on those hosts |

Items 1 and 3-4 can share one VM. Items 2 and 5 need data or accounts only the organisation can provide.
