# Costorah AINEB console (planned)

This folder will hold the web console for running AINEB: the screens an administrator uses instead of editing JSON files and running `aineb-tool`. It is empty for now on purpose. The console is built only on the engine's management API ([aineb/docs/management-api.md](../aineb/docs/management-api.md)), which is now in place.

## Planned order

1. **Docker image and Compose trial** (done): `aineb/Dockerfile`, `aineb/deploy/compose`.
2. **Management API in the engine** (done, phase 18):
   - gateway: live events (with a stream), blocks, the approvals inbox, agents and people, health, configuration validate and apply
   - identity service: grants by person or group, explain, people, events
   - admin and read-only viewer roles
3. **Console** (this folder): built only on that API, never on files inside the containers.
   - Overview: every agent, whose it is, what it reached, what was refused and why.
   - Agents and grants: admit, restrict or cancel an agent; grant by group from Entra ID or Okta.
   - Routes: what each destination allows, its WAF mode and taint rules.
   - Approvals: pending payments and other held actions, approved from a phone.
   - Audit: search and export the signed log.
   - Health: gateways, the revocation authority, Redis and the WAF.
4. **Setup wizard**: first-run configuration that writes a validated, signed config bundle (`aineb-deploy`).

## How it will be built and shipped

- A small server inside the console holds the admin tokens and calls the management APIs. The browser never sees a token.
- Approving stays with the approver: the console shows the held request, and the approver's own key signs it (their phone, or a security key in the browser). The admin token cannot approve.

- Its own image, `ghcr.io/muhammedimrans/aineb-console`, from a workflow `.github/workflows/console-image.yml` that runs only when `console/**` changes.
- It joins the Compose trial as one more service, reachable on `127.0.0.1` only.
- The website's deploy workflow ignores this folder, so console changes do not redeploy the site.
