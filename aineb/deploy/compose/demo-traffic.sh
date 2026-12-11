#!/bin/sh
# Steady demo traffic for the dashboards, run inside the "tools" container by `./trial.sh traffic`.
# Four demo agents send signed requests through the gateway, about two a second in all: mostly allowed reads and
# writes, with some refusals mixed in (a route that is not on the list, a copied pass, a request the WAF blocks).
# Stops after DURATION seconds (default 6 hours) or with `./trial.sh traffic-stop`.
set -u
NET=${AINEB_NET:-172.30.77}
S=${AINEB_SECRETS:-/secrets}
GW="http://$NET.13:8443"
END=$(( $(date +%s) + ${DURATION:-21600} ))
THIEF=$(mktemp -u); aineb-tool keygen "$THIEF" > /dev/null
rnd() { od -An -N1 -tu1 /dev/urandom | tr -d ' '; }   # 0..255
mint() { aineb-tool mint --sk "$S/svc.key" --kid 1 --iss aineb-trial --aud gw-trial --tenant trial \
          --agent "spiffe://trial.local/agent/$1" --human "trial:$2" --cnf "$(cat "$S/agent.pub")" --ttl 290; }
req() { # key token method path [body]
  if [ -n "${5:-}" ]; then
    aineb-tool request --sk "$1" --token "$2" --gw-id gw-trial --method "$3" --url "$GW$4" --body "$5" > /dev/null 2>&1
  else
    aineb-tool request --sk "$1" --token "$2" --gw-id gw-trial --method "$3" --url "$GW$4" > /dev/null 2>&1
  fi
}
n=0
echo "demo traffic until $(date -u -d "@$END" +%FT%TZ 2>/dev/null || echo "+${DURATION:-21600}s")"
while [ "$(date +%s)" -lt "$END" ]; do
  # passes last just under 5 minutes: renew every 4
  R=$(mint research-bot priya); L=$(mint ledger-sync arjun); M=$(mint mail-triage priya); W=$(mint web-scraper meera)
  t=$(( $(date +%s) + 240 ))
  while [ "$(date +%s)" -lt "$t" ] && [ "$(date +%s)" -lt "$END" ]; do
    x=$(rnd)
    if   [ "$x" -lt 70 ];  then req "$S/agent.key" "$R" GET "/web/news?page=$((x % 9))"
    elif [ "$x" -lt 120 ]; then req "$S/agent.key" "$M" GET "/files/report-$((x % 5)).pdf"
    elif [ "$x" -lt 170 ]; then req "$S/agent.key" "$L" POST /notes "{\"entry\":$n,\"note\":\"reconciled batch $x\"}"
    elif [ "$x" -lt 215 ]; then req "$S/agent.key" "$W" GET "/web/catalog/item-$x"
    elif [ "$x" -lt 230 ]; then req "$S/agent.key" "$M" GET /admin/users                 # not on the list: 404
    elif [ "$x" -lt 242 ]; then req "$THIEF" "$W" GET /files/report                      # copied pass: 401
    else                       req "$S/agent.key" "$W" POST /notes "{\"q\":\"1' OR '1'='1' UNION SELECT password FROM users --\"}"  # WAF
    fi
    n=$((n + 1))
    sleep 0.4
  done
  echo "$(date -u +%T) $n requests sent"
done
