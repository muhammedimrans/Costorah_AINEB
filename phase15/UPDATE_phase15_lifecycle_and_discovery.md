# Phase 15: identity lifecycle sync and agent discovery

The product comparison ("Costorah AINEB vs AI agent security products") listed five gaps. Phase 15 closes the first
two as far as code and tests can: AINEB now reacts when the identity provider disables a person or ends their
sessions, and it can find agents that are NOT routed through it.

Every phase 15 setting is optional. A phase 14 configuration runs unchanged.

## 1. Identity lifecycle: OpenID Shared Signals (SSF 1.0, CAEP, RISC)

**Built as** `src/ssf.rs`, `jose::verify_set`, the identity service's `lifecycle.ssf` section, and the routes
`POST /ssf/events` (push, RFC 8935) and `GET /ssf/status`. A poller (RFC 8936) is used when the transmitter only
offers poll delivery.

How it works:
- **Records.** The identity service records every credential it issues: the AINEB token id, or the Biscuit's root
  credential id. Each record holds the human, the agent and the expiry.
- **Verification.** Each Security Event Token (RFC 8417) is checked before anything is applied:
  - `typ secevent+jwt`
  - a key from that transmitter's JWKS
  - the exact issuer, and our audience
  - `iat` not older than `max_age_secs`
  - a jti not seen before
  - an `events` object that is not empty
- **Subject mapping.** The subject is mapped to an AINEB human. Accepted forms: `iss_sub` directly, or `email`,
  `opaque`, `complex` and `aliases` through `subject_map`. Every alias must map to the same human.
- **Actions** for each event type:

  | Event | Action |
  |---|---|
  | `session-revoked`, `credential-change`, `device-compliance-change` (not-compliant), RISC `credential-compromise`, `sessions-revoked`, `account-credential-change-required` | Revoke every live credential of that human at the authority. |
  | `account-disabled` | Suspend the human: no new exchanges, and live credentials are revoked. |
  | `account-enabled` | Lift the suspension. Credentials revoked earlier stay revoked. |
  | `account-purged` | Suspend the human and revoke the human (`K_HUMAN`) at every gateway, including tokens this service never recorded. |

- **Ordering and races.**
  - A state change that is older than the last one applied for that human is ignored, so out-of-order delivery is safe.
  - Suspension and credential recording share one lock. A token being issued while the account is disabled is either recorded (and then revoked) or withheld.
- **Durability.** Revocations go into a queue on disk and are retried with backoff until an authority node accepts them. The 202 is returned once the event is safely queued, even if the authority is down.

**Tests:** `tests/p15_lifecycle.rs`, LS0 to LS25, results in `results/phase15_lifecycle_results.json`. All 26 pass.

Results that matter:
- **LS1, LS3, LS6:**
  - A session-revoked event closes the open connection.
  - A disabled account loses its AINEB token, its Biscuit and a sub-agent delegated from that Biscuit.
  - A purge revokes even a token minted outside the service.
- **LS19:** 233 exchanges raced an account-disabled event. 7 were refused after it, and every token that was issued ends up refused.
- **LS21:** the authority was down when the event arrived. The revocation survived an identity-service restart and was applied when the authority came back.
- **LS7 to LS12:** forged, wrong-issuer, wrong-audience, stale, untyped and duplicate-member events are all refused with RFC 8935 error codes.
- **LS23:** poll delivery acknowledges the good SETs and returns the forged one in `setErrs`.
- **LS24, LS25** were added after the mutation sweep (phase 17):
  - LS24 checks `verify_set` on its own (wrong issuer, wrong audience).
  - LS25 records a credential inside the race window after a suspension: it must be refused.
  - The end-to-end race in LS19 rarely lands in that window, so the guard had not really been exercised.

Configuration (identity service):
```json
"lifecycle": {"ssf": {
  "transmitters": [{"name": "entra-ssf", "issuer": "https://...", "audience": "https://aineb.example/ssf",
                    "algs": ["RS256"], "keys": {"url": "https://.../jwks"}, "human_issuer": "entra"}],
  "push_token_file": "/etc/aineb/ssf_push.token",
  "ra_admin": ["10.0.0.11:7001", "10.0.0.12:7001", "10.0.0.13:7001"], "ra_token_file": "/etc/aineb/ra_admin.token",
  "state_dir": "/var/lib/aineb/ssf", "max_age_secs": 86400,
  "poll": {"url": "https://.../poll", "bearer_file": "...", "interval_ms": 1000}
}}
```

## 2. Agent discovery: agents that bypass the gateway

**Built as** `src/discover.rs`, the `aineb-discover` command (`flows`, `host`, `configs`, `inventory`), and the gateway
admin route `GET /agents/seen`.

| Source | What it finds |
|---|---|
| Zeek `conn.log` + `dns.log` + `ssl.log` (TSV or JSON), AWS VPC flow logs v2, JSON lines | Hosts talking straight to LLM and agent APIs (OpenAI, Anthropic, Azure OpenAI, Bedrock, Vertex, Gemini, Mistral, Cohere, ...). A host is named by SNI first, then the flow's own host, then DNS answers, then a static map. Refused or unanswered attempts are listed as blocked, not as bypass. Traffic to the gateway is counted as routed. |
| `/proc` on a host (all network namespaces) | The process (pid, exe, user, namespace) holding a connection to a watched endpoint, and whether it looks like an agent. |
| MCP client configuration files: Claude Desktop, Claude Code (user and project), `.mcp.json`, Cursor, VS Code, Windsurf, Gemini CLI, Zed, Continue, Codex (TOML) | Remote servers not reached through the gateway, plaintext http, unpinned `npx` / `uvx` / `docker` packages, and credentials written into `env` or `headers` (names only). |
| An identity-provider registry export (Microsoft Graph agent identities, Okta, or a neutral list) joined with `/agents/seen` and the two reports above | Registered and routed; registered but never seen; registered but not mapped to an AINEB agent; seen but not registered; active bypass. |

**Tests:** `tests/p15_discovery.rs`, results in `results/phase15_discovery_results.json`. All 23 pass.
- DH3 to DH5 ran live as root. A process in its own network namespace connected to a stand-in LLM endpoint. The sensor in the root namespace named the right pid, user and namespace, and listed the gateway-routed process as routed.
- Look-alike domains (`evilopenai.com`) and suffix tricks are not matched.

## Limits
- **Lifecycle:** tested against our own SSF transmitter, signing Entra- and Okta-shaped events with test keys. It was not tested against a live Entra, Okta or Google transmitter.
  - No stream-management API: streams are configured on the transmitter side.
  - `email` and `opaque` subjects need an explicit `subject_map`.
- **Discovery:**
  - It sees only what the logs and hosts it is given can see. Encrypted traffic to an unlisted endpoint, an agent on a device without the sensor, and a SaaS agent that never leaves the vendor's cloud are all invisible to it.
  - The watch list is a default list of public endpoints, not threat intelligence.
