# Costorah AINEB console

The web console for running AINEB. You can see every agent's requests as the gateways decide them, block or cancel an agent or a person, deal with held payments, manage who may delegate to which agents, and check that every part is healthy.

It is built only on the engine's management API ([aineb/docs/management-api.md](../aineb/docs/management-api.md)). It does not read files inside the engine's containers.

## Screens

| Screen | What it is for |
|---|---|
| Overview | The start page: decisions over the last hour, 6 hours or day; gateways and the signed audit log; requests waiting for a person; request load; the busiest agents; the attack runner's last rounds; how many agents on people's machines are confined. |
| Traffic | Bytes in from agents and out to them, bytes with the protected services, requests and their rate, time to answer (p50 / p95 / p99), and the same per agent, person and route, sortable and exportable. A link to the Grafana dashboard when `CONSOLE_GRAFANA_URL` is set. |
| Map | People → agents → destinations, drawn from the decisions the console holds; line thickness is traffic, red lines include refusals. Point at a name to follow its links. |
| Audit log | Who changed what: the console's own trail (signed-in person, action, result; never passwords, tokens or signatures), the gateways' administrator events and the identity service's, with filters, search and export. |
| Live | Every decision on every gateway as it happens: allowed, held, refused, blocked, sent to the decoy. Shows the last 15 minutes in one bar and what is waiting for a person. Filter, pause, open a decision, block its agent. |
| Agents | Every agent seen: who it works for, its last request, what was decided, and its session state (clean, read outside content, quarantined). Block or unblock it, cancel it everywhere, clear its session. |
| People | The people agents work for. Blocking or cancelling a person stops every agent acting for them. |
| Approvals | Held requests with the body being approved. Deny here. Approve with the approver's own signature (see below). |
| Grants | Who may delegate to which agents, by person or by Entra ID / Okta group, and why a person would be allowed. Needs the identity service. |
| Hosts | Per machine (needs `aineb-hostd` there): which agents are confined by `aineb-run` and which are not, what each is missing, the command that would confine it, agents talking to a model API without the gateway, what changed between scans, and stopping an unconfined agent (with a reason, audited). Also makes a Tetragon policy for agent pods. |
| Attacks | The attack runner's rounds: every forged, replayed, stolen, cancelled or malformed pass it tried and how the gateway answered. Run a round now. |
| Releases | Every configuration each gateway has run: what changed, who did it, how it differs from what runs now. Roll back to any of them, apply a signed `aineb-deploy` bundle, and see an automatic-rollback watch while it runs. |
| Health | Each gateway (revocation link, replay protection, WAF, audit, blocks, approvals, config version), the identity service, the revocation authority, the attack runner and each host agent. |
| Projects (v2) | Shown when `CONSOLE_PROJECTS` is set. Each team's slice of the gateway: request a project (a company admin approves it); per project, an overview with your roles and whether every gateway holds the latest signed bundle; routes and releases; changes with their risk worked out from the diff (tightening applies at once, loosening needs a second project admin, high risk a company admin; approved changes run watch-only until enforced), and going back to an earlier release; held requests (deny, or paste a signed approval); activity; people and approver keys; access (who may get passes for the project's agents, when `aineb-projects` is connected to the identity service); project keys for automation; and the project's own log, verified on each gateway and downloadable. A project switcher sits in the top bar. You only ever see projects you belong to. |
| Setup | The setup wizard, in order: (1) connect Entra ID, Okta or another OpenID Connect provider and test it with a real token; (2) map groups to agents, with a preview of who gains access; (3) key fingerprints, a check that every gateway trusts the identity service's key, and approver enrollment with proof of possession; (4) live dependency checks with fixes; (5) route templates; (6) watch-only rollout; (7) console sign-in with your organisation accounts. |

## Working with every page

- **Search** on every list; **filters** with counts; **sort** where order matters; Agents as cards or a table (remembered).
- **Export** any list as CSV (safe for spreadsheets: values starting with = + - @ are quoted) or JSON. Health downloads a support bundle.
- **Details** open in a side panel: Live shows the raw event (copy it), the request size and time, and jumps to the agent, the person, or every request by the agent. Agents shows each agent's recent requests. Releases downloads a release's configuration.
- **Links that keep their filter**: `#/live?filter=refused`, `#/live?q=<agent>`, `#/agents?q=<agent>` open straight on what was asked for; Overview's chips and tiles use them.
- **Recommendations** on Overview: what to fix first, from what every service reports (gateway not answering or cut off, no revocation authority, replay protection in memory with several gateways, no WAF, no identity service, shared password sign-in, no attack runner or host agent, failed attack rounds, unconfined agents).
- **Notifications** (the bell): held requests, gateways down or cut off, failed attack rounds, unconfined or bypassing agents, administrator actions; mark as read.
- **Changes that cannot be taken back ask once more** in place (removing a grant, a provider, an approver, a route).
- **Keyboard**: ⌘K / Ctrl+K search, `?` for the list, `g` then a letter to go to a page.
- **Updated n s ago** and a refresh button on every page that polls.
- **Setup** shows how many steps are done, with a link to each, copy buttons for keys and commands, and checks paths and names before they are sent.

## Look and feel

A light theme by default (warm page, white panels, lime for what is selected or fine, near-black for the main action, orange for what needs a person) and a dark theme from the sun / moon button; the choice is kept in the browser. The menu groups pages into Monitor, Control and System and can be collapsed. ⌘K (Ctrl+K) searches pages, agents and people. Pages arrive with one short motion: the old page fades, the menu highlight glides to the new item, the title rises and the cards follow one after another. All of it is off when the system asks for reduced motion.

## Security

- **The browser never holds a service token.** The console's small server keeps the gateway, identity-service and revocation-authority tokens. It passes through only an allowlist of calls: no audit export, no configuration apply, no deleting config-file grants. A rollback's note and a process stop's reason carry the signed-in person's name, so the gateway's release record and the host's audit file say who did it.
- **Sign-in** uses the console password (administrator) or the viewer password (read-only):
  - the session cookie is `HttpOnly` and `SameSite=Strict`, and expires after 30 minutes idle or 12 hours
  - five wrong passwords a minute from one address lock that address out for the rest of the minute
  - every change needs the console's own header and a same-origin `Origin`
  - pages are served with a strict Content-Security-Policy and refuse to be framed
- **The console cannot approve a payment.** An approval is the approver's own Ed25519 signature over exactly one request, so a stolen console password cannot approve one. The Approvals screen shows a one-line `aineb-tool approve ...` command for the approver to run where their key is; they paste the printed approval back. A phone app or a security key can replace this step later.
- **Blocks go to every configured gateway.** The answer names any gateway where a block did not apply. Cancelling (revocation) goes to the revocation authority and cannot be undone.

## Sign-in with Entra ID (or another OpenID Connect provider)

Set `CONSOLE_OIDC` and people sign in with their organisation account:
- **Flow:** authorization code with PKCE (S256), with a client secret read from a file.
- **The ID token is checked for:** its signature against the provider's published keys, the exact issuer (one tenant), the audience (this console's client id), the nonce, the expiry, and the tenant (`tid`).
- **Roles:** the app roles `AINEB.Admin` and `AINEB.Viewer` decide the role, as Microsoft recommends, because app roles avoid groups overage. Group ids can be used instead (`admin_groups`, `viewer_groups`), but groups left out of a token never count. A person with no matching role is refused. Providers that put no roles or groups in the ID token, such as Google, use verified e-mail addresses (`admin_users`, `viewer_users`) or Google Workspace domains from the `hd` claim (`admin_domains`, `viewer_domains`). An address counts only if the provider marks it verified, and a domain is never taken from the address itself, because a consumer account can use any address.
- **Separate registration:** register the console as its own web application in Entra ID, apart from the AINEB API registration, so a console sign-in can never be used as an agent's delegation.

```json
CONSOLE_OIDC={"issuer": "https://login.microsoftonline.com/<tenant id>/v2.0", "client_id": "<console app id>",
  "client_secret_file": "/secrets/console_oidc_secret.txt", "redirect_uri": "https://console.example/api/sso/callback",
  "tenant": "<tenant id>", "admin_roles": ["AINEB.Admin"], "viewer_roles": ["AINEB.Viewer"]}
```

**Emergency access.** With `CONSOLE_OIDC` set, the console password becomes emergency access (`CONSOLE_PASSWORD_MODE=emergency`):
- The sign-in page hides it behind a link.
- Every use is logged as `emergency_sign_in`.
- The console shows a banner while it is in use.

Keep the password somewhere safe: it is how you get in when the provider is down or misconfigured. `CONSOLE_PASSWORD_MODE=off` removes it entirely.

**Private CA.** For a provider on a private PKI, give the console `NODE_EXTRA_CA_CERTS`, and the identity service the provider's `ca_file`.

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
| `CONSOLE_ATTACK` | `{"url":"http://10.0.0.31:9480","token_file":"/secrets/attack_admin.txt"}` (optional; enables Attacks) |
| `CONSOLE_HOSTS` | `[{"name":"laptop-7","url":"http://10.0.0.7:9470","token_file":"/secrets/host_laptop-7.txt"}, ...]` (optional; enables Hosts) |
| `CONSOLE_GRAFANA_URL` | address of the Grafana traffic dashboard (optional; shown as "Open in Grafana" on Traffic) |
| `CONSOLE_PROJECTS` | v2, optional: `{"url":"http://127.0.0.1:7300","token_file":"/secrets/projects_console_token.txt","password_actors":{"admin":"lead@acme.com"},"request_domains":["acme.com"]}`. Turns on Projects. The console names the signed-in person to `aineb-projects` (their verified e-mail address and groups), and the service decides what they may do. `password_actors` names the person behind each console password (without it, password sign-ins can't use projects). With sign-in through your provider, someone with no console role may still sign in **for projects only** if they belong to a project, or if their verified address is in `request_domains` (so they can request one); they see nothing else. |
| `CONSOLE_LISTEN` | default `0.0.0.0:8080` |
| `CONSOLE_SECURE_COOKIE` | `1` when the console is served over HTTPS (put a TLS proxy in front) |
| `CONSOLE_OIDC` | sign-in with Entra ID / Okta / OpenID Connect (above) |
| `CONSOLE_PASSWORD_MODE` | `always` (default without OIDC), `emergency` (default with OIDC) or `off` |

```sh
npm ci && npm run build
CONSOLE_PASSWORD_FILE=pw.txt CONSOLE_GATEWAYS='[...]' npm start
```

For development, `npm run dev` serves the pages on :5173 and sends `/api` to a console server on :8080.

Checks:
- `npm run lint`: types
- `npm test`: the server's security rules, sign-in against a fake identity provider, and the wizard against fake gateways
- `npm run build`

`e2e/` holds the end-to-end browser tests against the real engine binaries: the wizard and sign-in with a stand-in Entra ID (`e2e.cjs`), releases, attacks and hosts (`e2e-p20.cjs`), and `audit.cjs`, which signs in as administrator and as read-only and works every tab, filter, sort, layout switch, search, export, side panel, menu and shortcut on every page, recording script errors and failed API calls (`last-run-audit.json`).

## Image

`ghcr.io/muhammedimrans/aineb-console` is built by `.github/workflows/console-image.yml` when `console/` changes on `main`. Before publishing, that workflow:
- runs the checks above
- builds the image and runs it against the Compose trial: sign in, health, events, and a signed-out request refused

It runs as uid 10001, like the engine images.

## Not done yet

- **Approving from a phone or security key** instead of pasting a signed approval.
- **Editing configuration** (routes, WAF modes) in the console. The API supports validate and apply; the console only reads configuration so far.
- **Fleet views:** pending approvals are per gateway, in memory.
