# Costorah AINEB

AINEB binds every AI agent to the person it works for, the permissions that person granted and the network traffic it sends, so an organisation can admit, watch, restrict or cancel an agent at a single checkpoint.

Website: https://agent.costorah.com/

## What is in this repository

| Folder | What it holds |
|---|---|
| `aineb/` | The engine, in Rust: gateway, revocation authority, identity service, WAF sidecar (Go), tools and tests. Dockerfiles for the images, and `deploy/compose` to try the whole thing on one machine. |
| `console/` | The web console: live decisions, agents and people, blocks and cancellation, approvals, grants, health. A React app plus a small server that holds the service tokens. |
| `research/` | Research phases 1–17, their reports and result files, and the evidence pack (`research/evidence/reproduce.sh` re-runs every result). |
| `src/`, `public/`, `index.html`, `server.ts` | The website (Vite + React), deployed to GitHub Pages. Its research browser reads `research/`. |

## Try the engine

```sh
cd aineb/deploy/compose
./trial.sh up
./trial.sh try
```

Needs Docker with Compose v2. Details in [aineb/deploy/compose/README.md](aineb/deploy/compose/README.md).

## Workflows

| Workflow | Runs when | Does |
|---|---|---|
| `deploy.yml` | Push to `main`, except changes only under `aineb/` or `console/` | Builds and publishes the website |
| `aineb-image.yml` | Push to `main` touching `aineb/`, a tag `aineb-vX.Y.Z`, or by hand | Runs the Rust tests, builds both images, runs the Compose trial against them, then publishes to ghcr.io signed with Sigstore and with build provenance |
| `console-image.yml` | Push to `main` touching `console/`, a tag `console-vX.Y.Z`, or by hand | Type check, the console server's security tests, build; runs the image against the Compose trial; publishes it to ghcr.io, signed |
