#!/bin/sh
# One-off setup for the AINEB trial, run by the "init" service before anything else starts.
# Creates keys, secrets and the gateway config ONCE (kept in volumes across restarts). The config is not rewritten
# later, because the management API may have changed it (POST /v1/config/apply writes it back); only the Redis
# password is kept in step with .env. AINEB_REWRITE_CONFIG=1 writes a fresh config (and drops applied changes).
#
# Trial only: one revocation authority node with a whole key, plain HTTP inside the Docker network, passes minted by
# a demo tool instead of the identity service. See README.md for what to change for production.
set -eu

NET=${AINEB_NET:-172.30.77}          # the trial network, fixed addresses (the gateway config takes IP addresses)
S=${AINEB_SECRETS:-/secrets}
C=${AINEB_CONFIG:-/config}
D=${AINEB_DATA:-/data}
A=${AINEB_ATTACK:-/attack}          # the attack runner's own files: never the identity service's key
M=${AINEB_METRICS:-/metrics-secrets} # what Prometheus may read: the gateway's read-only viewer token, nothing else
: "${REDIS_PASSWORD:?REDIS_PASSWORD is not set (./trial.sh up creates .env with a random one)}"
case "$REDIS_PASSWORD" in
  *[!A-Za-z0-9._-]*) echo "REDIS_PASSWORD: use letters, digits, '.', '_' and '-' only" >&2; exit 1 ;;
esac

mkdir -p "$S" "$C" "$D/audit" "$A" "$M"
hex32() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

if [ ! -f "$S/svc.key" ]; then
  echo "creating keys and secrets (first start)"
  aineb-tool keygen "$S/svc.key"   > "$S/svc.pub"     # signs agent passes (the identity service's key)
  aineb-tool keygen "$S/ra.key"    > "$S/ra.pub"      # signs revocations and heartbeats
  aineb-tool keygen "$S/agent.key" > "$S/agent.pub"   # the demo agent's own key (never leaves its container)
  aineb-tool keygen "$S/approver.key" > "$S/approver.pub"  # the demo person's approval key ("Priya's phone")
  aineb-tool init-secrets "$S/gateway" > /dev/null    # audit signing key, MAC, canary and decoy keys, admin token
  hex32 > "$S/ra_admin.txt"
fi
# phase 18: a read-only token for dashboards (GET /v1/... on the admin port)
[ -f "$S/gateway/viewer_token.txt" ] || hex32 > "$S/gateway/viewer_token.txt"
# phase 21: Prometheus scrapes /v1/metrics/prometheus with the viewer token (read-only), from its own volume
cp "$S/gateway/viewer_token.txt" "$M/viewer_token.txt" && chmod 0444 "$M/viewer_token.txt"
# the console's sign-in passwords (administrator, and read-only)
pw() { head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
[ -f "$S/console_password.txt" ] || pw > "$S/console_password.txt"
[ -f "$S/console_viewer_password.txt" ] || pw > "$S/console_viewer_password.txt"
# phase 20: the release key (signs aineb-deploy bundles; the gateway holds only the public half)
[ -f "$S/release.key" ] || aineb-deploy keygen --sk "$S/release.key" > "$S/release.pub"
# phase 20: the attack runner. It holds a canary pass (refreshed by the canary service) and its own key, nothing else.
if [ ! -f "$A/canary.key" ]; then
  aineb-tool keygen "$A/canary.key" > "$A/canary.pub"
  hex32 > "$S/attack_admin.txt"
  cp "$S/attack_admin.txt" "$A/attack_admin.txt"
fi
cat > "$A/attack.json" <<JSON
{
  "target": "$NET.13:8443",
  "gw_id": "gw-trial",
  "allowed_path": "/files/canary",
  "canary": { "name": "canary", "token_file": "$A/pass.txt", "key_file": "$A/canary.key" },
  "revoked": []
}
JSON
# the first canary pass (the canary service renews it every few minutes)
aineb-tool mint --sk "$S/svc.key" --kid 1 --iss aineb-trial --aud gw-trial --tenant trial \
  --agent canary-attacker --human trial:canary --cnf "$(cat "$A/canary.pub")" --ttl 290 > "$A/pass.txt"

if [ -f "$C/gateway.json" ] && [ "${AINEB_REWRITE_CONFIG:-0}" != 1 ]; then
  # keep the config (it may hold changes applied through the management API); follow a new Redis password
  sed -i "s/\"password\": *\"[^\"]*\"/\"password\": \"$REDIS_PASSWORD\"/" "$C/gateway.json"
  chown -R 10001:10001 "$S" "$C" "$D" "$A" 2>/dev/null || true
  chmod 700 "$S" "$A"
  echo "config kept: $C/gateway.json"
  exit 0
fi

cat > "$C/gateway.json" <<JSON
{
  "gw_id": "gw-trial",
  "iss": "aineb-trial",
  "aud": "gw-trial",
  "tenant": "trial",
  "listen": "0.0.0.0:8443",
  "admin_listen": "0.0.0.0:8444",
  "allow_remote_admin": true,
  "upstream": "$NET.20:80",
  "service_keys": [{ "kid": 1, "pubkey": "$(cat "$S/svc.pub")" }],
  "approvers": [{ "name": "priya-phone", "pubkey": "$(cat "$S/approver.pub")" }],
  "revocation": { "ra_addrs": ["$NET.11:7000"], "ra_pubkey": "$(cat "$S/ra.pub")", "stale_ms": 3000 },
  "nonce_store": {
    "kind": "redis", "addr": "$NET.10:6379", "password": "$REDIS_PASSWORD",
    "prefix": "aineb:trial:", "blackout_secs": 11, "timeout_ms": 300
  },
  "waf": { "addr": "127.0.0.1:8099", "timeout_ms": 250, "default_mode": "monitor" },
  "routes": [
    { "prefix": "/files", "methods": ["GET"], "effect": "read", "response_sensitive": true },
    { "prefix": "/web",   "methods": ["GET"], "effect": "read", "response_untrusted": true },
    { "prefix": "/notes", "methods": ["POST"], "effect": "write_reversible", "waf": "enforce" },
    { "prefix": "/pay",   "methods": ["POST"], "effect": "money", "waf": "enforce" }
  ],
  "limits": { "max_body": 1048576, "max_conns": 512, "per_agent_rps": 50 },
  "audit_dir": "$D/audit",
  "secrets_dir": "$S/gateway",
  "checkpoint_every": 50,
  "management": { "release_pubkey": "$(cat "$S/release.pub")" },
  "verbose_errors": true
}
JSON

# every AINEB container runs as the unprivileged user 10001
chown -R 10001:10001 "$S" "$C" "$D" "$A" 2>/dev/null || true
chmod 700 "$S" "$A"
echo "config written: $C/gateway.json"
