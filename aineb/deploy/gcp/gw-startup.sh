# Startup script for aineb-gw (create.sh prepends common.sh). Runs on every boot; each step is skipped once done.
# Installs Docker, clones the repository, builds the images from source, starts the Compose trial with the GCP
# override, and serves the host-agent bundle for aineb-laptop on the internal network.
set -uo pipefail
install_jobd
BRANCH=$(md aineb-branch || echo main)
REPO=https://github.com/muhammedimrans/Costorah_AINEB.git
LAPTOP_IP=$(md aineb-laptop-ip || echo 10.20.0.20)
SELF_IP=$(curl -fsS -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/network-interfaces/0/ip)
DIST=/opt/aineb-dist
STATE=/var/lib/aineb-setup; mkdir -p "$STATE"

if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
  log "installing Docker"
  apt-get update -q && apt-get install -yq ca-certificates curl git gnupg
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc && chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -q && apt-get install -yq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
log "$(docker --version); $(docker compose version)"

if [ ! -d /opt/aineb/.git ]; then
  log "cloning $REPO ($BRANCH)"
  git clone -q --branch "$BRANCH" "$REPO" /opt/aineb || { log "clone failed"; exit 1; }
else
  git -C /opt/aineb pull -q --ff-only || log "git pull failed; keeping $(git -C /opt/aineb rev-parse --short HEAD)"
fi
log "source: $BRANCH at $(git -C /opt/aineb rev-parse --short HEAD)"
COMPOSE_DIR=/opt/aineb/aineb/deploy/compose
cat > /etc/profile.d/aineb.sh <<PROFILE
# AINEB trial on GCP: run ./trial.sh from $COMPOSE_DIR; the GCP override is picked up from here
export COMPOSE_FILE=docker-compose.yml:../gcp/docker-compose.gcp.yml
export AINEB_LAPTOP_IP=$LAPTOP_IP
PROFILE
# console sign-in with Google (optional): the CONSOLE_OIDC JSON from instance metadata, quoted for the shell
OIDC=$(md aineb-console-oidc || true)
[ -n "$OIDC" ] && printf 'export CONSOLE_OIDC=%q\n' "$OIDC" >> /etc/profile.d/aineb.sh
ORIGINS=$(md aineb-console-origins || true)
[ -n "$ORIGINS" ] && printf 'export CONSOLE_TRUSTED_ORIGINS=%q\n' "$ORIGINS" >> /etc/profile.d/aineb.sh
PWMODE=$(md aineb-console-password-mode || true)
[ -n "$PWMODE" ] && printf 'export CONSOLE_PASSWORD_MODE=%q\n' "$PWMODE" >> /etc/profile.d/aineb.sh
SECURE=$(md aineb-console-secure-cookie || true)
[ -n "$SECURE" ] && printf 'export CONSOLE_SECURE_COOKIE=%q\n' "$SECURE" >> /etc/profile.d/aineb.sh
mkdir -p /opt/aineb-oidc
. /etc/profile.d/aineb.sh
cd "$COMPOSE_DIR"

if [ ! -f "$STATE/built" ]; then
  log "building images from source (takes several minutes on e2-standard-2)"
  # the passwords are only needed to read the Compose file here; ./trial.sh up creates the real ones in .env
  REDIS_PASSWORD=build GRAFANA_PASSWORD=build docker compose build init waf console && touch "$STATE/built" || { log "build failed"; exit 1; }
fi
log "starting the trial"
./trial.sh up || { log "trial.sh up failed"; docker compose ps; exit 1; }

# the host agent's admin token: the console reads it from the secrets volume, aineb-laptop gets it once (below)
IMG=$(docker compose config --images | grep '/aineb:' | head -1)
if [ ! -f "$STATE/host-token" ]; then
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$STATE/host-token"; chmod 600 "$STATE/host-token"
fi
docker run --rm -u 0 -v aineb-trial_aineb-secrets:/s -v "$STATE/host-token:/t:ro" --entrypoint sh "$IMG" \
  -c 'cp /t /s/host_aineb-laptop.txt && chown 10001:10001 /s/host_aineb-laptop.txt && chmod 0400 /s/host_aineb-laptop.txt'
docker compose up -d --force-recreate --no-deps console

if [ ! -f "$STATE/dist-served" ]; then
  log "preparing the host-agent bundle for aineb-laptop"
  rm -rf "$DIST" && mkdir -p "$DIST"
  cid=$(docker create "$IMG")
  for b in aineb-hostd aineb-run aineb-tool aineb-discover; do docker cp "$cid:/usr/local/bin/$b" "$DIST/$b"; done
  docker rm "$cid" > /dev/null
  cp /opt/aineb/aineb/deploy/host/aineb-hostd.service "$DIST/"
  cp "$STATE/host-token" "$DIST/admin.token"
  cat > "$DIST/hostd.json" <<JSON
{
  "listen": "$LAPTOP_IP:9470",
  "allow_remote": true,
  "gateways": ["$SELF_IP:8443"],
  "run_gateway": "$SELF_IP:8443",
  "watch": [],
  "watch_ips": [],
  "dns": true,
  "interval_secs": 30,
  "allow_stop": false,
  "audit_file": "/var/lib/aineb-hostd/stop-audit.jsonl",
  "host_name": "aineb-laptop"
}
JSON
  (cd "$DIST" && sha256sum aineb-* hostd.json admin.token > SHA256SUMS && touch ready)
  chmod -R a+rX "$DIST"
  # one listener on the internal address only, stopped after an hour (aineb-laptop fetches the bundle at boot)
  systemd-run --unit aineb-dist --property=RuntimeMaxSec=3600 \
    python3 -m http.server 8090 --bind "$SELF_IP" --directory "$DIST"
  touch "$STATE/dist-served"
fi
log "done: gateway http://$SELF_IP:8443 (agents), console :8080, Grafana :3000 (through IAP)"
