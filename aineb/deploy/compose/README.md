# Try Costorah AINEB on one machine

This trial runs the whole checkpoint on your laptop with Docker: the gateway, the revocation authority, Redis for replay protection, the OWASP web application firewall and a demo system to protect. A guided tour then sends real signed requests through it. Some are allowed, some are refused, and an agent is cancelled while it runs.

You need Docker with Compose v2 (`docker compose version`) and about 1 GB of free memory.

```sh
cd aineb/deploy/compose
./trial.sh up      # first run pulls the images and creates keys, secrets and the gateway config
./trial.sh try     # the guided tour
```

The tour should end with `7 passed, 0 failed`:

| # | What the demo agent does | Expected answer |
|---|---|---|
| 1 | Reads a file with its own pass, signed with its own key | 200 |
| 2 | Uses a copy of that pass, signed with someone else's key | 401 `BadPop` |
| 3 | Asks for a destination that is not on the list | 404 `no_route` |
| 4 | Reads an outside web page (this marks the session as having seen untrusted content) | 200 |
| 5 | Then tries to pay | 403 `approval_required`: the payment waits in the approvals inbox |
| 6 | Priya approves on her phone (her key signs exactly this payment); the agent tries again | 200 |
| 7 | An administrator cancels the agent; it tries again | 401 `RevokedAgent` |

Every decision is written to the gateway's signed audit log (the `aineb-data` volume).

## Commands

| Command | What it does |
|---|---|
| `./trial.sh up` | Starts everything. The first time, it writes `.env` with a random Redis password. |
| `./trial.sh try` | Runs the guided tour. Each run uses a fresh agent, so you can repeat it. |
| `./trial.sh status` | Shows the containers and the gateway's health. |
| `./trial.sh logs` | Follows the gateway's log. |
| `./trial.sh down` | Stops everything. Keys, secrets and the audit log are kept. |
| `./trial.sh reset` | Stops everything and deletes keys, secrets, the audit log and `.env`. |

The gateway listens on `127.0.0.1:8443` (agents) and `127.0.0.1:8444` (admin), and the authority's admin API on `127.0.0.1:7001`. Nothing is exposed beyond your own machine. The admin tokens are in the `aineb-secrets` volume:

```sh
docker compose exec gateway cat /secrets/gateway/admin_token.txt
docker compose exec gateway cat /secrets/ra_admin.txt
```

## The console

`./trial.sh up` also starts the web console on http://127.0.0.1:8080. Run `./trial.sh console` for the administrator and read-only passwords. Run the tour (`./trial.sh try`) with the console open on Live, and watch each decision arrive. See [console/README.md](../../../console/README.md). `AINEB_NO_CONSOLE=1 ./trial.sh up` leaves it out.

## Manage it while it runs

The gateway's management API is on `127.0.0.1:8444` under `/v1` ([docs/management-api.md](../../docs/management-api.md)). It covers live events, blocks, the approvals inbox, agents and people, health, and configuration changes without a restart. Use the admin token for changes and the viewer token for reading:

```sh
VIEWER=$(docker compose exec gateway cat /secrets/gateway/viewer_token.txt)
ADMIN=$(docker compose exec gateway cat /secrets/gateway/admin_token.txt)
curl -s -H "Authorization: Bearer $VIEWER" http://127.0.0.1:8444/v1/health
curl -N -H "Authorization: Bearer $VIEWER" http://127.0.0.1:8444/v1/events/stream     # live, while ./trial.sh try runs
curl -s -H "Authorization: Bearer $VIEWER" 'http://127.0.0.1:8444/v1/approvals?status=pending'
curl -s -X POST -H "Authorization: Bearer $ADMIN" -d '{"kind":"human","subject":"trial:priya","reason":"test","ttl_secs":60}' \
     http://127.0.0.1:8444/v1/blocks                                                    # every agent of Priya's refused for a minute
```

Every configuration the gateway runs is a release, listed on the console's Releases screen with what changed; roll back from there. The gateway also takes bundles signed with the trial's release key (`/secrets/release.key`): put a `gateway.json` in a folder, run `aineb-deploy sign --sk release.key --dir FOLDER --version 1`, and upload the folder's three files on the Releases screen. In a real deployment the release key stays offline and the gateway holds only its public half.

Configuration applied through `POST /v1/config/apply` is written back to the gateway's config file and survives `./trial.sh down` and `up`. `./trial.sh reset` starts from scratch.

## Build the images yourself

By default the trial pulls `ghcr.io/muhammedimrans/aineb` and `ghcr.io/muhammedimrans/aineb-waf`, which the `aineb-image` workflow publishes from `main`. To build from this checkout instead:

```sh
AINEB_IMAGE=aineb:local AINEB_WAF_IMAGE=aineb-waf:local docker compose build
AINEB_IMAGE=aineb:local AINEB_WAF_IMAGE=aineb-waf:local ./trial.sh up
```

or put both lines in `.env` (see `.env.example`). The engine image takes several minutes to compile the first time.

## What runs

| Service | Address | Role |
|---|---|---|
| `init` | | One-off: creates keys, secrets and `/config/gateway.json` the first time, then exits. Later runs keep both (the config may hold changes applied through the management API) and only follow a new Redis password. `AINEB_REWRITE_CONFIG=1` writes a fresh config. |
| `redis` | 172.30.77.10 | Remembers every request already used, so none can be replayed. Set to refuse writes rather than forget under memory pressure. |
| `ra` | 172.30.77.11 | Revocation authority: signs cancellations and a heartbeat every 500 ms. |
| `gateway` | 172.30.77.13 | The checkpoint. Checks the pass, the key signature, replay, revocation, the route list, taint and approvals, and asks the WAF. |
| `waf` | inside the gateway's network | OWASP Coraza with the Core Rule Set. It shares the gateway's loopback because its API has no login. |
| `upstream` | 172.30.77.20 | A demo system that echoes what it receives. |
| `canary` | | Renews the attack runner's canary pass every few minutes. It holds the identity service's key so the attack runner does not. |
| `attack` | 172.30.77.31 | The attack runner: a round of forged, replayed, stolen, cancelled and malformed passes against the gateway every 5 minutes, and on demand from the console's Attacks screen. It holds only the canary pass and the canary's key. |
| `prometheus` | 172.30.77.40 | Scrapes the gateway's traffic metrics (`/v1/metrics/prometheus`) every 15 s with the read-only viewer token, which `init` copies into a volume of its own. Keeps 30 days. `127.0.0.1:9090`. |
| `grafana` | 172.30.77.41 | The "AINEB traffic" dashboard, provisioned: inbound and outbound bytes, traffic with the protected services, by person and by agent, requests by decision and route, refusals by reason, time to answer, and tables of agents and routes over any time range. `127.0.0.1:3000`, user `admin`, password from `./trial.sh grafana`. |
| `tools` | | Runs the tour on demand. |

The host agent (`aineb-hostd`, the console's Hosts screen) is not in the trial: it belongs on the machines where people run agents. See `aineb/deploy/host/` for its systemd unit, and `CONSOLE_HOSTS` in the console's README.

The addresses are fixed because the gateway config takes IP addresses today. If 172.30.77.0/24 clashes with a network you use, change the subnet and the addresses in `docker-compose.yml` and set `AINEB_NET` for `init` and `tools`.

## This is a trial, not a production setup

Each of these is deliberate, to keep the trial to two commands:

- **One authority node holding the whole signing key.** Production uses a 3- or 5-node cluster, or the 2-of-3 threshold mode where no single node holds the key (`aineb-ra --frost-share`).
- **Plain HTTP between agent and gateway.** The gateway supports TLS 1.3 with post-quantum key exchange and client certificates (`tls` section); the trial leaves it off so the tour needs no certificates.
- **Passes are minted directly** with `aineb-tool mint`, standing in for the identity service. In production, `aineb-idsvc` exchanges a person's sign-in token (Entra ID, Okta) and the agent's SPIFFE identity for a pass, and only if a grant allows it.
- **The Redis password is visible** in the container's arguments to anyone who can run `docker inspect` on this machine.
- **The WAF watches but does not block** on reading routes (`monitor`), and blocks on `/notes` and `/pay` (`enforce`).
- **Verbose errors are on**, so you can see why each request was refused. Turn `verbose_errors` off for anything real.
- **The admin port is plain HTTP** on the Docker network and on `127.0.0.1` of your machine. Keep it on a private network or behind a TLS proxy.
- **Nothing confines the agent.** In production the agent runs under `aineb-run` or the eBPF egress policy, so the gateway is the only thing it can reach.
