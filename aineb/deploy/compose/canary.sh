#!/bin/sh
# The canary service (phase 20): renews the attack runner's canary pass before it expires. It holds the identity
# service's key so that the attack runner never has to. Trial only: in production the identity service issues the
# canary pass like any other agent's.
set -eu
S=${AINEB_SECRETS:-/secrets}
A=${AINEB_ATTACK:-/attack}
while true; do
  aineb-tool mint --sk "$S/svc.key" --kid 1 --iss aineb-trial --aud gw-trial --tenant trial \
    --agent canary-attacker --human trial:canary --cnf "$(cat "$A/canary.pub")" --ttl 290 > "$A/pass.tmp"
  mv "$A/pass.tmp" "$A/pass.txt"
  sleep 200
done
