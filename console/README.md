# Costorah AINEB console (planned)

This folder will hold the web console for running AINEB: the screens an administrator uses instead of editing JSON files and running `aineb-tool`. It is empty for now on purpose. The console needs a management API in the engine first, because today the gateway's admin API has only nine routes (health, metrics, status, revocation, release) and no way to manage people, agents or grants.

## Planned order

1. **Docker image and Compose trial** (done): `aineb/Dockerfile`, `aineb/deploy/compose`.
2. **Management API in the engine** (`aineb/`): agents, people and group-based grants (today a grant is an exact match of one issuer, one person and one agent), routes and their rules, approvals, revocation, and the signed audit log, all behind one authenticated API.
3. **Console** (this folder): built only on that API, never on files inside the containers.
   - Overview: every agent, whose it is, what it reached, what was refused and why.
   - Agents and grants: admit, restrict or cancel an agent; grant by group from Entra ID or Okta.
   - Routes: what each destination allows, its WAF mode and taint rules.
   - Approvals: pending payments and other held actions, approved from a phone.
   - Audit: search and export the signed log.
   - Health: gateways, the revocation authority, Redis and the WAF.
4. **Setup wizard**: first-run configuration that writes a validated, signed config bundle (`aineb-deploy`).

## How it will be built and shipped

- Its own image, `ghcr.io/muhammedimrans/aineb-console`, from a workflow `.github/workflows/console-image.yml` that runs only when `console/**` changes.
- It joins the Compose trial as one more service, reachable on `127.0.0.1` only.
- The website's deploy workflow ignores this folder, so console changes do not redeploy the site.
