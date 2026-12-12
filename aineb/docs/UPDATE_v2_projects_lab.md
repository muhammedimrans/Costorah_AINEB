# v2 projects on Google Cloud (milestone M7)

Two projects, two gateways in two zones, the control plane on its own machine, real faults.
Results: `results/v2_projects_lab_results.json`, **54 of 54 checks pass** (1097 s). Evidence: `results/v2_projects_lab_evidence/2026-12-12/`.

## Setup

| VM | Zone | Runs |
|---|---|---|
| `aineb-pj0` (10.20.0.51) | us-central1-a | `aineb-projects` and `aineb-idsvc` |
| `aineb-pj1` (10.20.0.52) | us-central1-a | gateway A |
| `aineb-pj2` (10.20.0.53) | us-central1-b | gateway B |
| `aineb-gw` (10.20.0.10) | us-central1-a | the driver, the three protected services (finance, support, and the gateway-wide one), the stand-in identity provider, the attack runner and the load |

- The three VMs are new (`create-lab.sh` with `PROJECTS=1`). The other lab VMs were running the 24-hour soak, so no fault was injected on them.
- Binaries are a release build of `v2` at 78fcd73 (`binaries_sha256` in the results). They were built on `aineb-gw` at low priority, so the soak was not disturbed.
- Everything goes over the VPC. People and agents act through the real APIs: the change flow through `aineb-projects`, passes through the identity service's token exchange (`aineb-tool exchange`), requests through the gateways.
- The identity provider is a stand-in (RS256 tokens for people, ES256 SVIDs for agents, signed with `openssl`). The real Google and SPIRE path was tested in phase 22. Revocation is off (`allow_no_revocation`); it has its own tests.
- Run it: `PROJECT=… PROJECTS=1 LAB_SSH_KEYS=lab-key.txt deploy/gcp/lab/create-lab.sh`, build the binaries, then `python3 projects_lab.py` on `aineb-gw` (`SOAK_MIN=16`). `projects_lab_windows.py` prints the per-fault table below from the results file. `DRY=1` runs everything on loopback without the network faults.

## Part 1: the product flow, 33 checks

| Area | What was shown |
|---|---|
| Projects | The owner cannot approve their own project. A company admin does. Both projects reach both gateways in 208 ms. Finance's owner gets 404 for support. |
| Changes | A route to a private upstream and a money route is high risk. Its author and another project admin cannot enforce it; a company admin who is not the author approves, a project admin enforces, and it reaches both gateways in 210 ms. A change that only loosens needs a second person: the author cannot approve it, another admin can. |
| Approver keys | Approvers enrol their own keys with proof; a bad proof is refused. Both gateways hold the same release as the service. |
| Identity | Passes come from the real exchange. A finance member gets a pass for a finance agent. A support member, a stranger and an unverified e-mail get none. Grants outside the project's prefix, or for a non-member, are refused. An agent in no project still gets its pass from the old grant. |
| Isolation | On both gateways: each project reaches its own route (200) and nothing of the other's, the gateway-wide route, or an unknown path (404). The agent in no project keeps the gateway-wide route and gets nothing of a project. The finance service received only `/fin` paths and the support service only `/sup` paths. |
| Held payments | A payment is held on both gateways. Support's approver cannot release finance's payment; finance's approver can, once; the same approval again is refused; an approval for one amount does not release another. |
| Logs | Each project's hash-chained log verifies on both gateways, through the service, and holds no record of the other project's agents. A member gets 403 for the export. |
| People | Removing a member stops new passes at once (refused on the first try after the call returned). A pass issued earlier still works until it expires (at most 300 s): membership does not revoke passes. Adding them back restores their pass. |

## Part 2: soak with faults, 21 checks

16 minutes. Per minute and per gateway: 6 requests a second in each project on its own route, and 2 a second of each project on the other's route. The cross-project attack round ran on both gateways every 4 seconds with passes from the real exchange, refreshed every 45 s. Every 100 s, one fault:

| Fault | Window s | Slices | Requests | Not 200 | Connection errors |
|---|---|---|---|---|---|
| Gateway B killed (SIGKILL) and restarted | 66–86 | 4 | 1148 | 0 | 52 |
| Projects service cut off from gateway B (iptables), a change enforced meanwhile | 166–236 | 8 | 2400 | 0 | 0 |
| Projects service killed for 6 s and restarted | 266–301 | 8 | 2400 | 0 | 0 |
| Gateway A: 80 ms ± 20 ms delay and 3% loss | 366–396 | 4 | 1200 | 5 | 0 |
| Identity service killed and restarted | 466–491 | 8 | 2400 | 0 | 0 |
| A member removed and added back | 566–591 | 8 | 2400 | 0 | 0 |
| Gateway B killed and restarted (again) | 666–686 | 8 | 2364 | 0 | 36 |
| Projects service cut off from gateway B (again) | 766–836 | 12 | 3600 | 0 | 0 |
| Projects service killed (again) | 866–901 | 8 | 2400 | 0 | 0 |
| Gateway A delay and loss (again) | 966–996 | 8 | 2374 | 6 | 0 |
| Outside every window | | 8 | 2400 | 0 | 0 |

(The count is own-route load only. A slice counts for a fault when it overlaps the window, plus 8 s each side. The windows cover most of the run, so only 8 slices, 2400 requests, fall outside all of them.)

What the run shows:

1. **No request crossed a project, at any moment.** 7,972 cross-project attempts, all answered 404, in and out of fault windows. The attack runner's 506 rounds on both gateways (32 attacks each, including XP1–XP4) had no unexpected allow. The finance service received 12,958 requests, all `/fin`; the support service 12,449, all `/sup`.
2. **Faults of the control plane cost the data plane nothing.** With the projects service cut off from a gateway, killed, or the identity service killed, or a member removed and added back, there were 0 errors in 15,600 requests. The gateways keep enforcing the bundles on their own disks.
3. **Gateway restarts lose only the requests in flight to a dead process** (88 connection refused). The gateway came back with the same releases from its own disk and still refused the other project's routes.
4. **A gateway cut off from the projects service stays safe and catches up.** While gateway B was cut off, gateway A served a newly enforced route (200), and gateway B refused it (404) but kept serving everything it already had. After the cut healed, B held the new release in 0.3 s (both rounds).
5. **Delay and loss.** With 80 ms delay and 3% loss on gateway A, 11 requests got 502 (all on gateway A, of the 3,574 in those windows): it could not always reach its upstream over the lossy link. The other project's route was never reachable.
6. **After the projects service restarted** it replayed its log with both projects at the same releases, and pushed nothing new. After the identity service restarted, its table came back from disk: members got passes, a stranger and another project's member still did not.
7. **Logs after the run.** Finance's log (9,500 records, 481 checkpoints on A; 9,494 and 479 on B) and support's verify on both gateways, and hold no agent of the other project. The attack runner's own control request failed in 3 rounds, all inside fault windows (two gateway restarts, one 502 under packet loss); none outside.

Latency, own route through one gateway (80 slices): p50 6.4 ms (4.6–13.4 per slice), p99 median 13.6 ms. The worst slice p99, under packet loss, was 1.3 s.

## Finding

**An approval is single-use per gateway process, not across gateways.** The approval's nonce is kept in the memory of one gateway (`Engine.used_nonces`). The same approval, for the same session and the same exact action, is accepted once by each gateway before it expires (60 s in the lab), and again after a gateway restarts. Its reach is still one action in one session of one project: another amount, another agent or another project's approver is refused (checks above). This is a v1 limit, not specific to projects, and it is the same kind of limit phase 22 found for request replays. A fix would keep approval nonces in the shared store that already protects request replays (`nonce_store`). It is recorded in the results as `finding_approval_reused_on_second_gateway`; the lab does not count it as a pass.

## Not covered

- Revocation (`allow_no_revocation` is on); see phase 22.
- A real identity provider: the stand-in has the same checks as the real ones (signature, audience, scope, verified e-mail), but Google ID tokens and SPIRE were last exercised in phase 22.
- The console: tested separately in a browser (`console/e2e/e2e-projects.cjs`).
- The run is 16 minutes. The 24-hour soak of the core lab (`phase22_soak`) is separate and runs on other VMs.

## How the lab was found wrong, and fixed, on the way

- The first start failed because the identity service's admin address was not loopback (`allow_remote_admin` is now set in the driver's config).
- A first version of the soak verdict ignored connection errors and missed a fault window that lay inside a slice of load. After 3 minutes it was stopped and replaced by the version that produced these results (it counts any non-200 and any error, and tests overlap).
- Two things the dry run on loopback caught in the driver: a route to a private upstream is always high risk, so a plain loosening needs a public address; approver keys make a new release, so the driver waits for it by number.
