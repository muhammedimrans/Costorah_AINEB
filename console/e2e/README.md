# End-to-end test: setup wizard and console sign-in

This runs the setup wizard and console sign-in in a real browser (Playwright). Everything runs on one machine against the real engine binaries:
- the native trial stack: Redis, the revocation authority, the WAF and the gateway
- the identity service
- `fakeidp.mjs`, a stand-in for Microsoft Entra ID served over HTTPS with its own CA

The browser walks through:

1. **Console sign-in with the identity provider.** A person with no app role is refused. A person whose groups were left out of the token (overage) is refused. AINEB.Viewer gets read-only access; AINEB.Admin gets administrator access.
2. **Connecting the provider.** A token for the wrong audience fails the test. Saving is blocked until a test passes. An overage is reported. A real token shows who it belongs to and their groups.
3. **A group grant.** Preview first, then add. A real token exchange (`exchange.mjs`) is issued for a finance person and refused for a non-member and for an overage token. A second preview names who would gain access.
4. **Keys.** The gateway trusts the identity service's key. Approver enrollment with a forged signature is refused; the real one works.
5. **Checks.** Redis takes a real write, the WAF blocks a SQL-injection probe, and the revocation heartbeat is fresh.
6. **Route templates.** The new routes go live on the gateway.
7. **Watch-only.** Requests that would be refused or held go through. Live shows them as "would be refused". Enforcing again refuses and holds them.
8. **Approval.** The newly enrolled approver approves a held payment, and the retry goes through.
9. **Emergency password.** It works, and it is logged.

## Run it

Start, in this order:

| Order | Component | How to start it |
|---|---|---|
| 1 | Native trial | `deploy/compose/init.sh` with `AINEB_NET=127.30.77`, then Redis, `aineb-ra`, `aineb-waf` and `aineb-gateway` on loopback |
| 2 | Identity service | `iss` `aineb-trial`, `aud` `gw-trial`, signing with the trial's `svc.key`. Its `spiffe.bundle` is the `bundle.json` that `node exchange.mjs` writes on first run. Give it a `management` section (admin API on 127.0.0.1:7441, `issuers_file`, `grants_file`). |
| 3 | Stand-in provider | `node fakeidp.mjs 9443 $E2E_DIR`. `$E2E_DIR` needs `idp.key` and `idp.pem` (a server certificate for IP 127.0.0.1 from your test CA `ca.pem`) and `console_oidc_secret.txt`. |
| 4 | Console | `CONSOLE_OIDC` set to the issuer in `$E2E_DIR/idp.json`, `client_id` `console-e2e`, redirect `http://127.0.0.1:8080/api/sso/callback`; plus `CONSOLE_OIDC_ALLOW_HTTP=1` and `NODE_EXTRA_CA_CERTS=$E2E_DIR/ca.pem` |

Then run the browser test:

```sh
E2E_DIR=... TRIAL_DIR=... AINEB_BIN=.../target/release node e2e.cjs
```

It writes `e2e-results.json` and screenshots to `$E2E_DIR`.

`CONSOLE_OIDC_ALLOW_HTTP=1` and the stand-in provider exist for this test only. In production the provider and the console's redirect address are HTTPS.

## Releases, attacks and hosts (phase 20)

`e2e-p20.cjs` drives the Releases, Attacks and Hosts screens in a real browser against:
- the native trial, with the gateway trusting a release key (`init.sh` now creates one)
- the canary service (`deploy/compose/canary.sh`)
- `aineb-attack --serve`
- `aineb-hostd`, with real agent processes on the machine: one unconfined, one started under `aineb-run`, and one talking to a stand-in model API on 127.0.0.2 that the host agent watches as `api.openai.com`
- the console with `CONSOLE_ATTACK` and `CONSOLE_HOSTS`

What it checks:
- **Releases.** A configuration change is recorded. Rolling back from the console records who did it and why, and the gateway runs the old configuration again. A signed bundle (`aineb-deploy sign`) is applied. The same bundle again is refused (anti-rollback), and so is a bundle changed after signing.
- **Attacks.** A round on demand: every attack refused, each one listed with the gateway's answer.
- **Hosts.** Unconfined, bypassing and confined agents are told apart. Stopping one needs a reason, ends exactly that process, and is in the host's audit file. A Tetragon policy can be generated.
- **Health and Live.** The new services appear on Health, and rollbacks and signed releases appear in Live.
- **Read-only.** The viewer sign-in can read everything and change nothing.

```sh
E2E_DIR=... TRIAL_DIR=... AINEB_BIN=.../target/release node e2e-p20.cjs
```

The last run is in `last-run-p20.json` (25 of 25).

## v2 projects (design test 22)

`projects.sh` starts a gateway with projects turned on, the identity service (with a `projects` section), `aineb-projects` and two consoles on loopback, all under `$E2E_DIR`. Each console password is named as a person: `lead@acme.test` (company admin), `priya@acme.test` and `sam@acme.test` (the two project admins).

```sh
cd console && npm run build
E2E_DIR=/tmp/p AINEB_BIN=../aineb/target/debug e2e/projects.sh
E2E_DIR=/tmp/p node e2e/e2e-projects.cjs
E2E_DIR=/tmp/p AINEB_BIN=x e2e/projects.sh stop
```

The browser test, as three people: request a project; the company admin approves it; add a route (loosens: its author can't approve it); the second project admin approves it into watch-only, then enforces it; a money route is high risk, so only the company admin can approve it; going back to release 1 only tightens, so it applies at once; the owner adds an approver; access for a member becomes a project grant in the identity service, access wider than the project is refused, and the identity service holds the signed list of projects and people; the other project admin removes the access; a project key is shown once; the gateway holds the latest signed bundle; the project's log verifies; the switcher; each person sees only their own projects (and asking for another one directly is a 404); every project tab fits a 390 px phone; no script errors. It writes `last-run-projects.json` and screenshots to `$E2E_DIR/shots`.
