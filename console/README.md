# Costorah AINEB console

The web console for running AINEB. You can see every agent's requests as the gateways decide them, block or cancel an agent or a person, deal with held payments, manage who may delegate to which agents, and check that every part is healthy.

It is built only on the engine's management API ([aineb/docs/management-api.md](../aineb/docs/management-api.md)). It does not read files inside the engine's containers.

## Screens

| Screen | What it is for |
|---|---|
| Live | Every decision on every gateway as it happens: allowed, held, refused, blocked, sent to the decoy. Shows the last 15 minutes in one bar and what is waiting for a person. Filter, pause, open a decision, block its agent. |
| Agents | Every agent seen: who it works for, its last request, what was decided, and its session state (clean, read outside content, quarantined). Block or unblock it, cancel it everywhere, clear its session. |
| People | The people agents work for. Blocking or cancelling a person stops every agent acting for them. |
| Approvals | Held requests with the body being approved. Deny here. Approve with the approver's own signature (see below). |
| Grants | Who may delegate to which agents, by person or by Entra ID / Okta group, and why a person would be allowed. Needs the identity service. |
| Health | Each gateway (revocation link, replay protection, WAF, audit, blocks, approvals, config version), the identity service and the revocation authority. |

## Security

- **The browser never holds a service token.** The console's small server keeps the gateway, identity-service and revocation-authority tokens. It passes through only an allowlist of calls: no audit export, no configuration apply, no deleting config-file grants.
- **Sign-in** uses the console password (administrator) or the viewer password (read-only):
  - the session cookie is `HttpOnly` and `SameSite=Strict`, and expires after 30 minutes idle or 12 hours
  - five wrong passwords a minute from one address lock that address out for the rest of the minute
  - every change needs the console's own header and a same-origin `Origin`
  - pages are served with a strict Content-Security-Policy and refuse to be framed
- **The console cannot approve a payment.** An approval is the approver's own Ed25519 signature over exactly one request, so a stolen console password cannot approve one. The Approvals screen shows a one-line `aineb-tool approve ...` command for the approver to run where their key is; they paste the printed approval back. A phone app or a security key can replace this step later.
- **Blocks go to every configured gateway.** The answer names any gateway where a block did not apply. Cancelling (revocation) goes to the revocation authority and cannot be undone.

## Run it

In the Compose trial it is already there: `./trial.sh up`, then `./trial.sh console` for the address and passwords.

On its own, configuration comes from the environment. Secrets are always read from files:

| Variable | Meaning |
|---|---|
| `CONSOLE_PASSWORD_FILE` | administrator password, 12+ characters (required) |
| `CONSOLE_VIEWER_PASSWORD_FILE` | read-only password (optional, different from the above) |
| `CONSOLE_GATEWAYS` | `[{"name":"gw-1","url":"http://10.0.0.13:8444","token_file":"/secrets/gw1_admin.txt"}, ...]`: each gateway's admin API and admin token |
| `CONSOLE_IDSVC` | `{"url":"http://10.0.0.20:7441","token_file":"/secrets/idsvc_admin.txt"}` (optional; enables Grants) |
| `CONSOLE_RA` | `[{"name":"ra-1","url":"http://10.0.0.11:7001","token_file":"/secrets/ra_admin.txt"}, ...]` (optional; enables cancelling) |
| `CONSOLE_LISTEN` | default `0.0.0.0:8080` |
| `CONSOLE_SECURE_COOKIE` | `1` when the console is served over HTTPS (put a TLS proxy in front) |

```sh
npm ci && npm run build
CONSOLE_PASSWORD_FILE=pw.txt CONSOLE_GATEWAYS='[...]' npm start
```

For development, `npm run dev` serves the pages on :5173 and sends `/api` to a console server on :8080.

Checks: `npm run lint` (types), `npm test` (the server's security rules against fake services), `npm run build`.

## Image

`ghcr.io/muhammedimrans/aineb-console` is built by `.github/workflows/console-image.yml` when `console/` changes on `main`. Before publishing, that workflow:
- runs the checks above
- builds the image and runs it against the Compose trial: sign in, health, events, and a signed-out request refused

It runs as uid 10001, like the engine images.

## Not done yet

- **Single sign-on** (Entra ID / Okta) instead of the console passwords. This belongs with the setup wizard (item 4).
- **Approving from a phone or security key** instead of pasting a signed approval.
- **Editing configuration** (routes, WAF modes) in the console. The API supports validate and apply; the console only reads configuration so far.
- **Fleet views:** pending approvals are per gateway, in memory.
