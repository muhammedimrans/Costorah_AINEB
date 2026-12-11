#!/bin/sh
# Costorah AINEB trial helper.
#   ./trial.sh up       start everything (creates .env with a random Redis password the first time)
#   ./trial.sh try      run the guided tour: real signed requests, allowed and refused, and a live cancellation
#   ./trial.sh console  where the web console is, and its passwords
#   ./trial.sh grafana  where the traffic dashboard is, and its password
#   ./trial.sh traffic  steady demo traffic for the dashboards (6 hours; traffic-stop ends it)
#   ./trial.sh status   what is running, and the gateway's health
#   ./trial.sh logs     follow the gateway's log
#   ./trial.sh down     stop (keys, secrets and the audit log are kept)
#   ./trial.sh reset    stop and delete everything, including keys and the audit log
set -eu
cd "$(dirname "$0")"
dc() { docker compose "$@"; }

case "${1:-}" in
  up)
    if [ ! -f .env ]; then
      printf 'REDIS_PASSWORD=%s\n' "$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')" > .env
      chmod 600 .env
      echo "created .env with a random Redis password"
    fi
    if ! grep -q '^GRAFANA_PASSWORD=' .env; then
      printf 'GRAFANA_PASSWORD=%s\n' "$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')" >> .env
      echo "added a random Grafana password to .env"
    fi
    if [ "${AINEB_NO_CONSOLE:-0}" = 1 ]; then
      dc up -d --wait gateway waf upstream
    else
      dc up -d --wait gateway waf upstream console canary attack prometheus grafana
    fi
    echo "ready: agents use http://127.0.0.1:8443, admin http://127.0.0.1:8444. Next: ./trial.sh try"
    [ "${AINEB_NO_CONSOLE:-0}" = 1 ] || echo "console: http://127.0.0.1:8080 (password: ./trial.sh console)"
    ;;
  console)
    echo "console:        http://127.0.0.1:8080"
    echo "administrator:  $(dc exec -T gateway cat /secrets/console_password.txt)"
    echo "read-only:      $(dc exec -T gateway cat /secrets/console_viewer_password.txt)"
    ;;
  grafana)
    echo "traffic dashboard: http://127.0.0.1:3000/d/aineb-traffic/aineb-traffic"
    echo "user:             admin"
    echo "password:         $(sed -n 's/^GRAFANA_PASSWORD=//p' .env)"
    ;;
  try)    dc run --rm tools ;;
  traffic)
    dc run -d --rm --name aineb-trial-traffic --entrypoint sh \
      -v "$(pwd)/demo-traffic.sh:/opt/aineb-trial/demo-traffic.sh:ro" -e DURATION="${DURATION:-21600}" \
      tools /opt/aineb-trial/demo-traffic.sh > /dev/null
    echo "demo traffic started (about 2 requests a second for ${DURATION:-21600}s). Stop: ./trial.sh traffic-stop" ;;
  traffic-stop) docker stop aineb-trial-traffic > /dev/null && echo "demo traffic stopped" ;;
  status) dc ps; dc exec gateway sh -c 'curl -fsS -H "Authorization: Bearer $(cat /secrets/gateway/admin_token.txt)" http://127.0.0.1:8444/healthz'; echo ;;
  logs)   dc logs -f gateway ;;
  down)   dc down ;;
  reset)  dc down -v; rm -f .env; echo "everything removed" ;;
  *)      sed -n '2,12p' "$0"; exit 2 ;;
esac
