# aineb-projects (v2, milestone M1)

The projects service from [the v2 design](../../docs/design/v2-projects.md). It holds:
- projects and their people;
- route change requests and their approvals;
- each project's releases and project keys.

It serves `/v1/projects`. M1 is the control side only. From M2, an enforced change becomes a signed project release on the gateways; until then, releases live here.

## Run it

```sh
cargo build --release --bin aineb-projects
aineb-projects /etc/aineb/projects.json
```

```json
{
  "listen": "127.0.0.1:7300",
  "state_dir": "/var/lib/aineb-projects",
  "console_token_file": "/etc/aineb/secrets/projects_console_token.txt",
  "company_admins": ["security-lead@acme.com"],
  "max_admins": 2,
  "agent_prefix_root": "spiffe://acme/agent/",
  "baseline": {
    "allow_private_upstreams": ["10.20.0.0/24"],
    "allow_internal_hosts": ["ledger.internal"]
  }
}
```

| Setting | Meaning |
|---|---|
| `console_token_file` | The console's service token, 32 or more characters (`head -c 32 /dev/urandom \| od -An -tx1 \| tr -d ' \n'`). Only a caller holding it can name a person. |
| `company_admins` | Verified e-mail addresses. Company admins are set here, never by a project. |
| `max_admins` | Project admins per project, 1 to 5 (default 2). |
| `agent_prefix_root` | Optional. Every project's agent prefix must sit under it. |
| `baseline` | The company rules. `allow_private_upstreams` (CIDRs) and `allow_internal_hosts` are the only internal upstreams a project may use, and using one is always a high-risk change. |

The API has no TLS of its own, so keep it on loopback or a private network, behind the console.

## Who is calling

- **People, through the console.** The console sends:
  - `Authorization: Bearer <console token>`;
  - `x-aineb-actor: <verified e-mail>`, the person it signed in;
  - optionally `x-aineb-groups: issuer:group-id,…`, their groups from the identity provider.

  Without the console token, a named person is refused (`401`).
- **Automation, with a project key.** `Authorization: Bearer aineb_pk_<id>_<secret>`. A key:
  - is limited to its own project;
  - has the scopes `read` and/or `propose`;
  - lasts at most 90 days;
  - is shown once and stored only as a SHA-256 hash;
  - can never approve, enforce, change people or create keys (`403`).
- **Projects you are not part of answer `404`**, for reads and writes, so the API never shows which projects exist.

## What it keeps

`<state_dir>/projects.log` is an append-only log. Each line is one event, chained to the previous one by SHA-256. On start the service replays the log and verifies the chain. A log that was edited, cut or reordered stops it from starting.

## Endpoints

See section 8 of the design. M1 serves:
- projects: request, approve, reject, archive;
- people: members and owner;
- routes and change requests: propose, approve, enforce, reject;
- releases and rollback;
- keys;
- `GET /v1/baseline` and `GET /healthz`.

The gateway-backed endpoints (events, agents, people, approvals, blocks, audit export) arrive with M2 and M5.

## Tests

`cargo test --lib projects::` (design tests 1–5) and `cargo test --test v2_projects` (tests 16 and 18–21, plus the change flow, upstreams, keys and the log). Results: `results/v2_projects_results.json`.

## On the gateway (M2)

A gateway takes projects as **signed bundles**. A bundle holds one project's:
- agent prefix and active flag;
- routes, each with its own upstream;
- approvers;
- requests-per-second limit.

The bundle format is `projects::ProjectBundle`. It is signed with the **project release key**, which the gateway trusts for project bundles only. A bundle has no field for anything outside its project, and unknown fields are refused.

Turn it on in `gateway.json`:

```json
"projects": {
  "release_pubkey": "<hex Ed25519 public key of the project release key>",
  "state_dir": "/var/lib/aineb/projects",
  "baseline": { "allow_private_upstreams": ["10.20.0.0/24"] },
  "refuse_unassigned": false,
  "upstream_ca_file": null
}
```

- `POST /v1/projects/release` (admin token) with `{"bundle": "<json text>", "sig": "<hex>"}` installs a bundle. The gateway refuses:
  - an older release number;
  - a changed agent prefix;
  - a prefix that overlaps another project's.

  Installing the same release again changes nothing. Bundles are kept in `state_dir` and verified again on every start; one that fails stops the start.
- `GET /v1/projects` and `GET /v1/projects/{id}` show what the gateway holds.
- **Requests:**
  - The agent's project comes from its signed agent ID. Only that project's routes are searched; the gateway's own routes and route policies never apply to a project's agents.
  - A route's `rule` is applied: `deny` refuses, `needs_approval` holds the request.
  - The baseline can only add to a rule. For example, money after outside content still needs a person.
  - Rate limits apply per project and per agent on each route.
- **Upstreams** are checked on every connection after DNS. Every address a name resolves to must be allowed, internal names are refused unless the baseline lists them, and TLS is on unless the route turns it off.
- **Approvers** are named `<project>/<name>`. An approval counts only for the agent's own project, in the header and in the inbox. Agents in no project take only the gateway's own approvers (names without `/`).
- **Blocks** gain three kinds:
  - `project`, with the subject `finance`: every agent of the project;
  - `project_agent`, with the subject `finance <agent id>`;
  - `project_human`, with the subject `finance <human id>`.
- Events carry `project` and filter with `?project=`. `GET /v1/approvals?project=` lists one project's held requests and approvers.
- Agents in no project use the gateway's own routes as before, or are refused (`no_project`) with `refuse_unassigned: true`.

Test: `cargo test --test v2_gateway_projects` covers design tests 6–13 and 15, plus restart and tampering. Results: `results/v2_gateway_projects_results.json`.

## Pushing to the gateways (M2b)

Add the project release key and the gateways to the service's configuration:

```json
"release_key_file": "/etc/aineb/secrets/project_release.key",
"gateways": [
  {"name": "gw-us-a", "url": "http://10.20.0.10:8444", "token_file": "/etc/aineb/secrets/gw-us-a.admin"}
],
"rate_per_project": 1000,
"push_interval_secs": 10
```

**Project release key:**
- `release_key_file` holds the key's seed as 64 hex characters; `aineb-tool keygen` writes one.
- Its public half goes into each gateway's `projects.release_pubkey`.
- Keep it only on this service. The gateways accept it for project bundles and nothing else.

**What triggers a new bundle.** The service issues one when anything a gateway holds for a project changes:
- the project is approved or archived;
- a change is enforced;
- an approver key is added, or loses its approver role.

It records the new bundle number in its log, signs the bundle and pushes it to every gateway. Bundles that didn't reach a gateway are pushed again every `push_interval_secs`, and `POST /v1/projects/{id}/push` pushes now. `GET /v1/projects/{id}/gateways` shows, per gateway, which bundle it holds and the last error.

**Approver keys.** An approver enrolls their own key:
- `POST /v1/projects/{id}/approver-keys` with `{"name", "pubkey", "proof"}`. The proof is the key's Ed25519 signature over `projects::enroll_message(project, name, their e-mail)`.
- Gateways see the key as `<project>/<name>`.
- When the person loses the approver role, their key leaves the next bundle.
- They or the owner can remove the key with `DELETE /v1/projects/{id}/approver-keys/{name}`.

**Project views,** from every gateway that answers. Each answer lists the gateways that didn't answer under `unreachable`.

| Method and path | Who | What |
|---|---|---|
| `GET /v1/projects/{id}/events?limit=` | project roles | This project's decisions, newest first, with `gateway` |
| `GET /v1/projects/{id}/approvals?status=` | project roles | Held requests. Bodies and tool arguments say `hidden` for anyone without the right to see them (members, unless the owner turned bodies on, which is a high-risk change) |
| `POST /v1/projects/{id}/approvals/{gateway}/{id}/approve` | approvers | `{"approval": "<signed approval>"}`, passed on to the gateway, which checks the signature and the project |
| `POST /v1/projects/{id}/approvals/{gateway}/{id}/deny` | owner, project admins, approvers, company admins | `{"reason"}` |
| `GET /v1/projects/{id}/agents` | project roles | Agents under the project's prefix, per gateway |
| `POST` / `DELETE /v1/projects/{id}/blocks` | owner, project admins, company admins | `{"kind": "agent", "subject": "<agent of this project>"}`, or `human` or `project`. The service sends the block to every gateway as a project-scoped block |

The service checks that a held request belongs to the project before passing on an approval or denial. The gateway checks the approver's project again.

The service holds each gateway's admin token, so keep it on the same private network as the gateways' admin APIs.

Test: `cargo test --test v2_projects_push` covers design test 17, plus pushing, approver keys, approvals, blocks, archive, restart, and a gateway that is down (19/19). Results: `results/v2_projects_push_results.json`.

## One log per project (M3)

On a gateway with `projects` turned on, each project has its own log in its own folder:

```
<audit_dir>/projects/finance/audit.jsonl        one hash-chained record per line
<audit_dir>/projects/finance/checkpoints.jsonl  checkpoints signed with the gateway's audit key
<audit_dir>/projects/support/...
```

**What goes in:**
- every request of the project's agents: allowed, held or refused, with the agent, person, method, path, route, status and reason. The query string goes in only as a MAC;
- every administrator action on the project: bundles installed, project blocks added and removed, approvals and denials.

Nothing of one project goes into another's file.

**Checkpoints.** A checkpoint is written every `checkpoint_every` records and before every export. Each one is also recorded in the gateway's own log as `project.checkpoint <project> <size> <head>`, so the company log vouches for every project's file.

**Restarts.** The chain continues across restarts in the same file, so the whole file verifies with `audit::verify_log` and the gateway's audit public key. A project file whose chain is broken stops the gateway from starting.

**Getting a project's log:**
- gateway admin API: `GET /v1/projects/{id}/audit` returns `{records, checkpoints, pubkey}`;
- projects service: `GET /v1/projects/{id}/audit`, for owners, project admins and company admins. It fetches the log from every gateway, verifies each one and reports `verified`. Add `?records=1` for the records themselves. Members get `403`; other projects get `404`.

Test: `cargo test --test v2_project_logs` (13/13). Results: `results/v2_project_logs_results.json`.

## The console (M5)

The console's Projects screen talks to this service as the signed-in person (`CONSOLE_PROJECTS` in `console/README.md`). It only passes `GET`, `POST` and `DELETE` on `/v1/baseline` and `/v1/projects/...`, and it sets `x-aineb-actor` and `x-aineb-groups` itself; a browser can't.

Approvers enroll their own key from the People tab. On their device:

```sh
aineb-tool keygen my-approver.key
aineb-tool enroll-project --sk my-approver.key --project finance --name priya-phone --email priya@acme.com
```

It prints the public key and the proof to paste. The key never leaves the device.

Test: `console/e2e/e2e-projects.cjs` (design test 22; 24/24). Results: `console/e2e/last-run-projects.json`.

## The identity service (M4)

Passes for a project's agents go only to the project's members. `aineb-projects` signs a **project table** (every active and archived project, its agent prefix and its members) with the project release key. It pushes the table to the identity service's admin API whenever a project or its people change, and checks every push interval that the identity service still holds it.

In `aineb-projects`:

```json
"idsvc": {"url": "http://10.20.0.20:7441", "token_file": "/etc/aineb/secrets/idsvc_admin.txt"}
```

In the identity service's config file, a `projects` section (it needs `management.admin_listen`):

```json
"projects": {
  "release_pubkey": "<hex public key of the project release key>",
  "table_file": "/var/lib/aineb-idsvc/projects-table.json",
  "tenant": "acme",
  "require": true
}
```

At a token exchange, the identity service:
1. finds the agent's project by its prefix (from the signed table);
2. refuses if the project is archived, or if the person is not a member: their verified e-mail address (`email` with `email_verified: true`, or the issuer's `email_claim`) or one of their groups, written `<issuer URL>:<group id>`;
3. picks a grant as before, where a grant of another project never matches.

An agent in no project is refused with `require: true`. With `require: false` (while upgrading), it uses today's grants as before. With `require: true` and no table yet, every exchange answers 503; with `require: false`, exchanges work as before until the table arrives.

The table is refused if another key signed it, or if it is older than the one held. A table file that does not verify stops the start. Even with the identity service's admin token, a project grant must name an e-mail address or a group that is a member, and an agent inside the project's prefix.

**Project grants**, through this service (project admins and company admins; members read):
- `GET /v1/projects/{id}/grants`
- `POST /v1/projects/{id}/grants` with `{"person": "<e-mail>" | "group": "<issuer URL>:<group id>", "agent": "<one agent, or <prefix>…/*>", "note": "…"}`; the person or group must already be in the project
- `DELETE /v1/projects/{id}/grants/{grant id}`

Removing someone from the project stops their passes at once (their grant stays, inert). Archiving stops every pass for the project's agents.

**Platform agents** (Copilot Studio, Agentforce) have no SPIFFE ID. In the gateway's `platform` section, an agent can name its `project`. It then sees only that project's routes, and only routes whose `platform_tiers` list its tier (`dpop`, `bearer`). Admitting `dpop` loosens; admitting `bearer` is a high-risk change.

Tests: `cargo test --test v2_project_grants` (18/18) and `cargo test --test v2_platform_projects` (8/8).

## Upgrading a v1 deployment (M6)

Nothing changes for existing agents until a second project exists:
1. Upgrade the binaries. Add a `projects` section to each gateway (`refuse_unassigned: false`, the default), and to the identity service with `require: false`.
2. Start `aineb-projects` with today's console administrators as `company_admins`, the project release key, the gateways and the identity service.
3. The gateway-wide configuration keeps serving every agent that belongs to no project; manage it with signed releases as before. Project agents only see their project's routes.
4. Once every agent belongs to a project, set `refuse_unassigned: true` on the gateways and `require: true` on the identity service.

`cargo test --test v2_upgrade` runs the same requests against a v1 configuration with and without projects. The answers are the same (allowed, held and approved by a v1 approver, unknown route, no credentials, block and unblock), and so is the audit log. A second project then changes nothing for existing agents.

**Cross-project attack round.** In the attack runner's config:

```json
"cross_project": {
  "other": {"name": "support-canary", "token_file": "...", "key_file": "..."},
  "other_path": "/tickets/canary",
  "held_path": "/pay2",
  "other_approver": {"name": "support/sa-phone", "key_file": "..."}
}
```

Every round, the canary and the other project's canary each try the other's routes (XP1, XP2) and a path no project has (XP3). Then an approval signed by the other project's approver is tried on the canary's held request (XP4). If the other canary's own request fails (XP0), the round reports an error, not "refused".

## On Google Cloud (M7)

Two projects on two gateways in two zones, with the control plane on its own VM, a soak and ten faults: `docs/UPDATE_v2_projects_lab.md`. Results: `results/v2_projects_lab_results.json` (54/54). The driver is `deploy/gcp/lab/projects_lab.py`; the VMs come from `create-lab.sh` with `PROJECTS=1`.
