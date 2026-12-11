# AINEB trial on Google Cloud

Two VMs in their own VPC:

| VM | Type | Runs |
|---|---|---|
| `aineb-gw` (10.20.0.10, static public IP) | e2-standard-2, Debian 12, 30 GB | The Compose trial built from source: gateway, RA, WAF, console, Prometheus and Grafana |
| `aineb-laptop` (10.20.0.20) | e2-small, Debian 12, 10 GB | An "employee machine" with `aineb-hostd` (shown in the console as `aineb-laptop`), `aineb-run` and `aineb-tool` |

The cost is about $61 a month while both VMs run (about $2 a day). Stopping the VMs leaves only the disks and the static IP, a few dollars a month. `./teardown.sh` removes everything.

## Create

```sh
PROJECT=my-project BRANCH=main ./create.sh
PROJECT=my-project ./status.sh          # setup lines from each VM's serial port
```

`aineb-gw` installs Docker, clones `BRANCH`, builds the images and runs `./trial.sh up` with `docker-compose.gcp.yml`. This takes about 20–30 minutes. When it finishes it serves the host-agent bundle on its internal address for one hour. `aineb-laptop` waits for that bundle, installs it and starts `aineb-hostd`.

## Firewall

| Rule | Allows |
|---|---|
| `aineb-allow-internal` | Everything between the two VMs (10.20.0.0/24) |
| `aineb-allow-iap` | SSH (22), the console (8080) and Grafana (3000), only from Google's IAP range 35.235.240.0/20 |
| `aineb-allow-gw-public` | The agent port 8443 from anywhere. **Created disabled.** The trial gateway speaks plain HTTP; enable this only to test agents from outside GCP: `gcloud compute firewall-rules update aineb-allow-gw-public --no-disabled` |

The gateway's admin API (8444), the RA and Prometheus stay on the VM's loopback interface.

## Open the console and Grafana

From Cloud Shell, or any machine with gcloud signed in as a project owner:

```sh
gcloud compute start-iap-tunnel aineb-gw 8080 --local-host-port=localhost:8080 --zone us-central1-a &
gcloud compute start-iap-tunnel aineb-gw 3000 --local-host-port=localhost:3000 --zone us-central1-a &
```

On your own machine, open http://localhost:8080 and http://localhost:3000. In Cloud Shell, use **Web Preview → Change port → 8080** (and 3000).

Passwords (over IAP SSH, so they never reach the serial log):

```sh
gcloud compute ssh aineb-gw --tunnel-through-iap --zone us-central1-a -- \
  "sudo bash -lc 'cd /opt/aineb/aineb/deploy/compose && ./trial.sh console && ./trial.sh grafana'"
```

### Sign in to the console with Google

1. Create an OAuth client (type *Web application*) with the redirect URI `http://localhost:8080/api/sso/callback`. Google accepts http only for localhost, which is what the IAP tunnel gives you.
2. Put the console's sign-in settings in the instance metadata. `admin_users` and `viewer_users` are verified Google addresses, because Google ID tokens carry no roles:

   ```sh
   gcloud compute instances add-metadata aineb-gw --zone us-central1-a --metadata ^~^aineb-console-oidc='{"issuer":"https://accounts.google.com","client_id":"CLIENT_ID","client_secret_file":"/oidc/client_secret","redirect_uri":"http://localhost:8080/api/sso/callback","admin_users":["you@example.com"],"scopes":"openid email"}'
   ```

3. Write the client secret to `/opt/aineb-oidc/client_secret` on `aineb-gw`, owned by uid 10001 with mode 0400, then reboot or recreate the console. Use IAP SSH for this, not a job, so the secret never appears in metadata.
4. Tunnel port 8080 **from the machine whose browser you sign in with**, because the redirect goes to that machine's localhost.

   **Without gcloud on your own machine (Cloud Shell only):** run the tunnel in Cloud Shell and open **Web Preview → Change port → 8080**. Register `https://8080-cs-….cloudshell.dev/api/sso/callback` (the Web Preview host) as a redirect URI on the OAuth client, and use it as `redirect_uri`. Put the same origin, `https://8080-cs-….cloudshell.dev`, in the metadata key `aineb-console-origins`: Web Preview rewrites Host, so the console must be told that origin is its own.

The password sign-in stays available next to Google.

## Run commands without SSH

Each VM runs `aineb-jobd`, which runs the script in the instance metadata key `aineb-job` whenever that key changes. Output comes back as guest attributes (namespace `aineb-jobs`), which `job.sh` reads.

```sh
PROJECT=my-project ./job.sh aineb-gw my-script.sh
```

This needs only Compute Engine API access, so it also works where IAP SSH is unavailable. Anyone who can set instance metadata can already run code as root through startup scripts. Jobs must not print secrets, because guest attributes are readable with compute viewer access.

## Trial-only shortcuts

- Plain HTTP between agents and the gateway, and passes minted by the demo tool.
- The host-agent admin token reaches `aineb-laptop` over the internal network.
- The VMs have no service account.

See `../compose/README.md` for what to change for production.
