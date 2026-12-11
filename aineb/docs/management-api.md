# Management API (phase 18)

The gateway and the identity service each have a management API on their **admin port**. The planned console is built only on these APIs; so can anything else (scripts, a SIEM, a chat bot).

- **Gateway**: live events, blocks, the approvals inbox, agents and people, health, configuration apply.
- **Identity service**: grants by person or group, explain a grant decision, people, exchange events.

Both use `/v1/...`. Requests and responses are JSON, except the event stream, which uses Server-Sent Events.

## Who may call it

| Token | Where it comes from | May |
|---|---|---|
| Admin | Gateway: `admin_token.txt` in the secrets directory (`aineb-tool init-secrets`). Identity service: `management.admin_token_file` | everything |
| Viewer (optional) | Gateway: `viewer_token.txt` in the secrets directory. Identity service: `management.viewer_token_file` | `GET` only |

Send the token as `Authorization: Bearer <token>`. A missing or wrong token gets `401`. A viewer that tries a change gets `403 forbidden`.

A viewer token must be at least 16 characters and different from the admin token.

The routes from before phase 18 (`/healthz`, `/metrics`, `/agents/seen`, `/audit/*`, `/mcp/pins*`) are unchanged and admin-only.

The admin port listens on loopback unless `allow_remote_admin` is set. Its API has no TLS of its own, so keep it on a private network.

## Rules this API keeps

1. **The admin token cannot approve anything.** An approval is the approver's own Ed25519 signature over one action, in one session, at one taint state. The gateway checks it when it is submitted, and again (spending its single-use nonce) when the agent retries.
2. **Blocks only take access away.** A block is checked after authentication, for every agent in a delegation chain, every credential and the person. No credential kind skips it.
3. **Blocks are written to disk before they take effect.** A blocks file that cannot be read stops the gateway from starting. The same applies to the identity service's grants file. Losing either silently would hand access back.
4. **Configuration changes are checked like a start-up config.** They need the version they were based on (no lost updates between two consoles), are written to the config file before they take effect, and never change fields that need a restart.
5. **Taint survives a configuration change.** Each request takes one configuration snapshot at its start.
6. **Group membership comes only from the verified token.** If Entra ID leaves the groups out ("groups overage"), no group grant matches: unknown membership is never treated as membership.
7. **Ambiguous grants refuse.** When equally specific grants would give different rights, the exchange is refused rather than guessed.
8. **Everything is bounded:** the event buffer, event streams (default 8), pending approvals (default 1,000), blocks (10,000) and grants (50,000).
9. **Every change is recorded** in the signed audit log (gateway) or the audit file (identity service), and published as an `admin` event.

## Gateway

### Health and metrics

`GET /v1/health` returns:
- `status`: `ok` or `fenced` (cut off from the revocation authority, so refusing everything)
- `config_version`, `uptime_secs`
- revocation (configured, fenced, connections registered)
- nonce store (kind, how often it was unavailable)
- WAF (configured, default mode, errors, blocks)
- audit (records, public key)
- counts of blocks, pending approvals, agents seen and open connections
- `events_last_seq`

`GET /v1/metrics` returns the same counters as `/metrics`, readable with the viewer token.

### Events

Every request is one event. So is every administrator action.

```json
{"seq": 41, "ts": 1796925881, "kind": "request", "decision": "approval_required", "reason": "approval_required",
 "status": 403, "agent": "spiffe://acme/agent/ledger", "human": "entra:3f2a…", "method": "POST", "path": "/pay/invoice-77",
 "route": "/pay", "peer": "10.0.4.17", "approval_id": "137894c359727ba216024b90"}
```

`decision` takes one of these values:

| Value | Meaning |
|---|---|
| `allow` | let through |
| `deny` | refused (no route, WAF, DLP, policy or the taint rules) |
| `approval_required` | held for a person's approval |
| `sink` | answered by the decoy (a quarantined session) |
| `unauthenticated` | no valid credential |
| `blocked` | an administrator's block |
| `rate_limited` | over the agent's rate limit |
| `error` | the gateway or a dependency failed (fails closed) |

`path` never includes the query string, because a URL can carry what DLP exists to stop. Administrator events have `kind: "admin"`, the action in `decision` (for example `block.add` or `config.apply`) and the role in `actor`.

- `GET /v1/events?since=SEQ&limit=500&kind=&agent=&human=&decision=a,b` returns `{"events": [...], "cursor": N, "gap": bool, "last_seq": N}`. Pass `cursor` back as `since` to continue. `gap: true` means events after `since` were already dropped from the buffer (`management.event_buffer`, default 4,096).
- `GET /v1/events/stream` takes the same filters and streams Server-Sent Events. Each event arrives as `id: <seq>`, `event: request|admin`, `data: <json>`.
  - It resumes after `Last-Event-ID` or `?since=`. Without either, it starts with the next event.
  - If events were dropped in between, it sends a `gap` event.
  - While idle, it sends a comment every 15 seconds.
  - At most `management.max_streams` streams run at once; past that, the answer is `429`.

### Agents and people

`GET /v1/agents` returns one entry per agent seen, with:
- the person, how it authenticated, first and last seen, the request count and the addresses
- counts per decision, the last decision and route
- its current session and that session's state (`mode`, `untrusted_seen`, `sensitive_seen`, `taint_epoch`)
- any block on it or on its person

`GET /v1/people` returns the same data grouped by person.

### Blocks

A block is the reversible "stop this now" for one gateway. Fleet-wide, permanent cancellation is a revocation, sent to the revocation authority (`POST /revoke` on `aineb-ra`), and cannot be undone.

| | Block (`/v1/blocks`) | Revocation (`aineb-ra /revoke`) |
|---|---|---|
| Scope | this gateway (`blocks.json` in `management.state_dir`) | every gateway, signed by the authority |
| Undo | `DELETE` | never |
| Time limit | optional `ttl_secs` | none |
| Open connections | the next request is refused (every request proves its key) | closed at once |

- `POST /v1/blocks` with `{"kind": "agent"|"human"|"credential", "subject": "...", "reason": "...", "ttl_secs": 3600}` returns `201 {"block": {...}}`.
  - `subject` is the agent's SPIFFE ID, the person (`issuer:subject`), or a credential's `jti` (32 lowercase hex characters).
  - The response says `"scope": "this gateway"`. A console blocks on every gateway.
- `DELETE /v1/blocks?kind=agent&subject=<url-encoded>` returns `200 {"removed": {...}}`, or `404`.
- `GET /v1/blocks` lists the blocks in force.

A blocked request gets `401` with code `BlockedAgent`, `BlockedHuman` or `BlockedCredential`. Its event has `decision: blocked`.

### Approvals inbox

When the taint rules hold a request (for example a payment after the agent read an outside web page), the gateway answers `403 approval_required` with an `approval_id` and records it in the inbox.

- Retries of the same action, in the same session, at the same taint state, are one entry.
- Entries expire after `management.approval_ttl_secs` (default 900).

| Endpoint | Does |
|---|---|
| `GET /v1/approvals?status=pending` | Lists entries: agent, person, method, path, route, effect, the MCP tool and arguments if any, the first 2 KB of the body, its length and SHA-256, and the `session`, `action_hash` and `taint_epoch` an approver signs. Also returns the configured approver names. |
| `GET /v1/approvals/{id}` | One entry. |
| `POST /v1/approvals/{id}/approve` with `{"approval": "<signed approval>"}` | The value is what `aineb-tool approve` prints, the same format as the `X-Aineb-Approval` header. The gateway verifies the signature against the configured approvers and this exact entry. On `200`, the agent's next identical request goes through without carrying anything. |
| `POST /v1/approvals/{id}/deny` with `{"reason": "..."}` | The agent's retries get `403 approval_denied` until the action, session or taint state changes. |

Refusals of `approve`:
- `400`: no approval value
- `403 approval_rejected`, with a detail such as `BadSig`, `UnknownApprover`, `WrongAction`, `WrongSession`, `StaleTaint`, `Expired` or `Replayed`
- `409 not_pending`

An entry's `status` is one of:
- `pending`: waiting for a decision
- `approved`: signed, the agent has not retried yet
- `used`: the agent retried and the request went through
- `rejected`: the stored approval failed when it was used (for example the taint changed)
- `denied`
- `expired`

From a terminal, as the approver:

```sh
aineb-tool approve-pending --admin http://127.0.0.1:8444 --admin-token-file admin_token.txt \
  --id 137894c359727ba216024b90 --sk priya-phone.key --approver priya-phone      # or --deny "not our supplier"
```

### Sessions

`POST /v1/sessions/reset` with `{"session": "<64 hex chars, from /v1/agents or an approval>"}` clears a session's taint and quarantine. It is the only way taint is ever dropped. It is admin-only and audited.

### Configuration

`GET /v1/config` returns:
- the running configuration, with the Redis password shown as `<redacted>`
- its `version`
- `apply_enabled`
- `persisted_to` (the config file)
- `reloadable`: the fields that change without a restart

The reloadable fields are `routes`, `route_policies`, `approvers`, `verbose_errors`, `dlp`, `limits.per_agent_rps` and `waf.default_mode`.

`POST /v1/config/validate` with `{"config": {...}}`:
- `200 {"valid": true, "version": "...", "changes": {...}}`. `changes` lists the routes, route policies and approvers added, removed or changed, plus other reloadable fields that differ.
- `400 invalid_config`, with the same message the gateway gives at start-up.
- `409 restart_required` with `fields`. This covers anything outside the reloadable list, a new token audience in a route policy (audiences are checked before any route), and the first MCP route on a gateway that had none.

`POST /v1/config/apply` with `{"config": {...}, "if_version": "<version from GET>"}` runs the same checks, then:
- `400` without `if_version`, `409 version_conflict` (with `current_version`) if the configuration changed in between
- writes the config file atomically, keeping `<file>.prev`, before the change takes effect
- swaps the configuration for new requests, keeping sessions, taint, approvals, blocks and the audit chain
- returns `200 {"applied": true, "version", "previous_version", "persisted", "release", "changes"}` (`release` is the new release's number)
- the live configuration sent again answers `200 {"applied": false, "unchanged": true}` and records nothing
- optional `note` (kept with the release) and `watch_secs` (10..3600, see "Releases and rollback" below)

Send `<redacted>` back as the Redis password to keep the current one.

Set `management.config_apply: false` where configuration changes only through signed releases (`aineb-deploy`). Apply then answers `403 config_apply_disabled`.

### Gateway settings (`management` section, all optional)

```json
"management": { "state_dir": "", "config_apply": true, "approval_ttl_secs": 900, "max_pending": 1000,
                "event_buffer": 4096, "max_streams": 8, "release_pubkey": null, "keep_releases": 30 }
```

An empty `state_dir` means the audit directory, which is where `blocks.json` is kept.

## Identity service

Turned on by a `management` section in the identity service's config file:

```json
"management": {
  "admin_listen": "127.0.0.1:7443",
  "admin_token_file": "/secrets/idsvc_admin.txt",
  "viewer_token_file": "/secrets/idsvc_viewer.txt",
  "grants_file": "/var/lib/aineb/grants.json",
  "groups_claims": { "entra": "groups" }
}
```

The service refuses to start in these cases:
- `groups_claims` names an unknown issuer
- `admin_listen` is set without a token file, or the token is under 16 characters
- `admin_listen` is not loopback and `allow_remote_admin` is not set
- the viewer token equals the admin token
- `grants_file` cannot be read, or holds an invalid grant

### Grants by person or group

A grant names exactly one of `subject` (one person) or `group` (an id from the issuer's groups claim), plus:
- `agent`: an exact SPIFFE ID, or `spiffe://<trust domain>/<path>/*` for every agent under that path. A whole trust domain is refused as too broad.
- the rights it gives: `tenant`, `policy_class`, `net_class` and `risk`

For one exchange, the identity service picks a grant this way:
1. Candidates: the same issuer, the person or one of their groups, and an agent that matches.
2. The most specific candidates win, in this order:
   1. person and exact agent
   2. person and agent prefix
   3. group and exact agent
   4. group and agent prefix
3. If the winners give different rights, the exchange is refused (`403 ambiguous grants`).

Entra ID sends group object IDs. Ask for them in the app registration ("groups claim: security groups"). For people in more than 200 groups, Entra leaves them out and marks the token (`_claim_names` / `hasgroups`). Then no group grant matches, and the refusal says `groups overage`. Give such people their own grant, or limit the groups the app registration sends ("groups assigned to the application").

The config file's `grants` keep working unchanged. They are listed with `source: config` and ids `cfg-N`, and cannot be deleted through the API.

### Endpoints

| Endpoint | Does |
|---|---|
| `GET /v1/health` | key sources, issued and refused counts, grants (total, version, persisted), people seen, suspended people (with lifecycle sync) |
| `GET /v1/grants` | all grants, their version, and the groups claims |
| `POST /v1/grants` | add a grant, e.g. `{"issuer": "entra", "group": "<group object id>", "agent": "spiffe://acme/agent/finance/*", "tenant": "acme", "policy_class": 2, "note": "finance team"}`. Returns `201 {"grant": {...id: "g-..."}}`, `400 invalid_grant_spec` or `409 duplicate`. Takes effect for the next exchange. |
| `DELETE /v1/grants/{id}` | remove a managed grant (`409 read_only` for config grants) |
| `POST /v1/grants/explain` | `{"issuer", "subject", "groups": [...], "agent"}`: which grant an exchange would use, `ambiguous` with the candidates, or `none`. Nothing is issued. |
| `GET /v1/people` | who exchanged tokens: agents, groups from their last token, overage, issued and refused counts, last result and grant, plus suspended people |
| `GET /v1/events`, `GET /v1/events/stream` | `kind: exchange` events (`issued` or `refused`, with reason and `grant`) and `kind: admin` events (`grant.add`, `grant.remove`) |

## Phase 21: traffic

Every answered request is counted: bytes in from the agent (request line, headers, body), bytes out to it, bytes the gateway sends to and receives from the protected service, the decision, the route, the agent and the person it acts for, and how long the answer took. Per-agent figures are kept for at most 500 agents (the rest are summed as "other") and per-route figures for at most 256 routes, so new identities cannot grow memory or the number of Prometheus series without bound. Counters start at zero when the gateway starts.

| Call | Who | What |
|---|---|---|
| `GET /v1/traffic?top=50` | viewer | `requests`, `bytes_in`, `bytes_out`, `upstream_sent`, `upstream_received`, `open_connections`, `decisions` (count per decision), `routes` and the `top` busiest `agents` (each `requests`, `bytes_in`, `bytes_out`, `refused`; agents with their `human`), `agents_tracked`, `other_agents`, `latency_ms` (`p50`, `p95`, `p99` as bucket upper bounds, `mean`, `count`, cumulative `buckets`) |
| `GET /v1/metrics/prometheus` | viewer | the same in the Prometheus text format (0.0.4), every series labelled `gw`: `aineb_traffic_requests_total`, `aineb_traffic_bytes_total{direction="in"\|"out"}`, `aineb_upstream_bytes_total{direction="sent"\|"received"}`, `aineb_decisions_total{decision}`, `aineb_route_requests_total{route}`, `aineb_route_refused_total{route}`, `aineb_route_bytes_total{route,direction}`, `aineb_agent_requests_total{agent,human}`, `aineb_agent_refused_total{agent,human}`, `aineb_agent_bytes_total{agent,human,direction}`, the histogram `aineb_request_duration_seconds`, every counter of `GET /v1/metrics` as `aineb_<name>_total`, and the gauges `aineb_open_connections`, `aineb_blocks`, `aineb_approvals_pending`, `aineb_fenced` |

`GET /v1/metrics` also returns `bytes_in`, `bytes_out`, `upstream_bytes_sent` and `upstream_bytes_received`, and each request event carries `bytes_in`, `bytes_out` and `ms`.

Scrape with the viewer token (Prometheus `authorization.credentials_file`). The Compose trial runs Prometheus and Grafana with a provisioned "AINEB traffic" dashboard (`deploy/compose/observability/`).

## Phase 20: releases and rollback

Every configuration a gateway runs is a **release**: the one it started with, each apply, each rollback, each signed bundle. Releases are kept in `<state_dir>/releases/` (the newest `keep_releases`, default 30, each with its full configuration, mode 0600). An unreadable release index stops the gateway from starting, because it holds the anti-rollback version for signed bundles.

| Call | Who | What |
|---|---|---|
| `GET /v1/releases` | viewer | `current_version`, `max_signed_version`, `release_key` (whether signed bundles are accepted), `apply_enabled`, `watching` (see below) and `releases`, newest first: `seq`, `version`, `previous`, `ts`, `actor`, `source` (`startup`, `apply`, `rollback`, `signed`, `auto_rollback`), `note`, `signed_version`, `changes` |
| `GET /v1/releases/{seq}` | viewer | one release, its configuration (Redis password redacted), and `compared_with_current` (routes, route policies, approvers and settings that differ from what runs now) |
| `POST /v1/releases/{seq}/rollback` | admin | `{"if_version": "<current version>", "note": "..."}`. Checked like an apply; `409 already_live` for the live release. With `config_apply: false`, only signed and start-up releases can be put back. |
| `POST /v1/releases/signed` | admin | `{"manifest": "<manifest.json text>", "signature": "<manifest.sig text>", "files": {"gateway.json": "<base64>"}}`, a bundle made by `aineb-deploy sign`. The signature is checked against `management.release_pubkey`, every file against its hash, no other files are accepted, and the bundle's version must be newer than any signed bundle before (`409` otherwise: an old bundle cannot be replayed). Accepted even when `config_apply` is off. |

**Release key.** `aineb-deploy keygen --sk release.key` writes a new signing seed and prints the public key for `management.release_pubkey`; `aineb-deploy pubkey --sk release.key` prints it again. Keep the seed offline; the gateway holds only the public half.

**Automatic rollback.** An apply with `watch_secs` is watched for that long. If at least 20 requests arrive and half or more fail (a 5xx answer, or refused because no route covers them), the gateway puts the previous release back by itself, records a release with source `auto_rollback`, and emits the admin event `release.auto_rollback`. `GET /v1/releases` shows the watch while it runs: `{"version", "until", "requests", "failures", "back_to"}`.

Admin events: `config.apply`, `release.rollback`, `release.signed`, `release.auto_rollback`.

## Phase 20: the attack runner as a service

`aineb-attack attack.json --serve ADDR --token-file F [--viewer-token-file F] [--interval SECS] [--history FILE] [--allow-remote]` runs the synthetic attacker behind an admin API. It holds only its canary pass (re-read every round) and the canary's key, never a signing key. `--interval 0` runs rounds only on demand.

| Call | Who | What |
|---|---|---|
| `GET /v1/health` | viewer | target, gateway id, schedule, whether a round is running, the last round's summary |
| `GET /v1/runs` | viewer | round summaries, newest first (the last 200; kept in the `--history` file across restarts) |
| `GET /v1/runs/{id}` | viewer | one round: every attack with the gateway's answer and verdict, the alerts |
| `POST /v1/run` | admin | run a round now; `409 busy` while one runs |

## Phase 20: the host agent (`aineb-hostd`)

`aineb-hostd hostd.json --token-file F [--viewer-token-file F]` runs on each machine where people run agents (a systemd unit and an example config are in `deploy/host/`). `aineb-hostd hostd.json --once` prints one scan.

A scan reads `/proc`: every agent-like process (Claude Code, Cursor, Codex, Aider, Gemini CLI, MCP servers, agent frameworks), whether it is **confined** (its own network namespace, seccomp filter mode, `no_new_privs`, and an `aineb-run` launcher among its ancestors; whatever is missing is listed), its connections to a gateway, and its connections straight to a watched AI service (the default list of hosted model APIs plus `watch` and `watch_ips`). Each unconfined agent comes with the `aineb-run` command that would confine it.

| Call | Who | What |
|---|---|---|
| `GET /v1/health` | viewer | host, last scan time and counts, schedule, `allow_stop` |
| `GET /v1/host` | viewer | the last scan |
| `GET /v1/events?since=N` | viewer | changes between scans: `agent.unconfined`, `agent.confined`, `agent.gone`, `bypass.detected`, `process.stopped` |
| `POST /v1/scan` | admin | scan now |
| `POST /v1/policy` | viewer | `{"pod_labels": {...}, "write_allowed": [...], "read_denied": [...], "exec_denied": [...], "kill": false}` → a Tetragon TracingPolicy for agent pods, and lint results |
| `POST /v1/processes/{pid}/stop` | admin | `{"reason": "...", "force": false}` (SIGTERM, or SIGKILL with `force`). Off unless `allow_stop` is true. Refused for pid 1, the host agent itself, anything that is not an agent from the last scan, a confined agent, and a process that exited or whose pid was reused since the scan (its start time must match). Every stop and every refusal goes to `audit_file`. |

## Phase 19: what the setup wizard uses

### Gateway

`GET /v1/checks` (viewer allowed) tries each dependency for real. It returns `{checks: [{id, level: ok|warn|fail, detail, fix}], summary, keys}`.

| Check | What it does |
|---|---|
| `revocation` | Heartbeat age, or fenced. No authority configured is a failure. |
| `replay_store` | Writes a fresh key to Redis. A memory store passes but warns that replicas would not share it. |
| `waf` | Sends an ordinary request (it must pass) and a SQL-injection probe (it must be blocked). |
| `audit` | Writes to the audit directory. |
| `approvers` | Warns when payments or irreversible changes can be held but nobody can approve them. |
| `tls`, `verbose_errors`, `admin_port`, `watch_only` | Flag risky settings. |

`keys` lists the fingerprints to record: service keys, approvers, the revocation authority's key and the audit key.

**Watch-only** is a top-level configuration field, `watch_only`, and changes live with `POST /v1/config/apply`.
- **Recorded and let through:** decisions that would refuse or hold a request become events with decision `would_deny` or `would_hold`, and the request goes through. This covers:
  - destinations not on the list
  - WAF blocks
  - DLP blocks
  - policy-point (PDP) denials
  - delegation limits
  - taint holds, denials and the decoy
- **Still enforced:** credentials, proof of possession, replay, revocation, blocks, rate limits, audiences, MCP rules and platform tiers.
- **Recorded:** every request let through is written to the signed audit log (`watch`) and counted (`watch_passed`). `/v1/checks` warns while watch-only is on.

### Identity service

Add `"issuers_file"` to the `management` section to keep identity providers added through the API.

| Endpoint | Does |
|---|---|
| `GET /v1/issuers` | Lists config-file and managed providers, with their groups claim and key status. |
| `POST /v1/issuers/check` with `{"issuer": <issuer settings>, "groups_claim": "groups", "token": "<optional real access token>"}` | Loads the provider's signing keys and verifies the token exactly as an exchange would. It returns who the token belongs to, the scope, tenant, roles and groups, and whether the groups were left out (overage). On failure it says which check failed (audience, scope, signature, expiry, no person, other issuer). Nothing is stored. |
| `PUT /v1/issuers/{name}` | Adds or replaces a managed provider. It is written to `issuers_file` first and used for the next exchange. |
| `DELETE /v1/issuers/{name}` | Removes a managed provider. |
| `POST /v1/grants/preview` with `{"grant": {...}}` | For the people seen so far, lists every person and agent whose result would change: `none`, a grant id, `new` or `ambiguous`. Nothing is stored. |

`PUT /v1/issuers/{name}` is refused for:
- a config-file provider's name
- a second provider for the same issuer URL
- a name containing `:`
- a name that differs from the URL

`DELETE /v1/issuers/{name}` is refused while any grant names the provider.

`GET /v1/health` now also returns the service's signing key (`signing_key.kid`, `signing_key.pubkey`), so the wizard can check that every gateway trusts it.

## Not done yet

- Blocks are per gateway. A console sends them to every gateway, or uses revocation for fleet-wide, permanent cancellation.
- The approvals inbox is per gateway and in memory. Pending approvals are lost on restart; the agent's retry simply creates a new one.
- The identity service has no "suspend this person" endpoint of its own. Use a gateway block on the person, a revocation, or the identity provider (lifecycle sync).
- Neither admin API has TLS yet. Run it on loopback, or behind a TLS proxy on a private network.
