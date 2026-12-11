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
