#!/bin/sh
# Costorah AINEB trial helper.
#   ./trial.sh up       start everything (creates .env with a random Redis password the first time)
#   ./trial.sh try      run the guided tour: real signed requests, allowed and refused, and a live cancellation
#   ./trial.sh console  where the web console is, and its passwords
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
    if [ "${AINEB_NO_CONSOLE:-0}" = 1 ]; then
      dc up -d --wait gateway waf upstream
    else
      dc up -d --wait gateway waf upstream console canary attack
    fi
    echo "ready: agents use http://127.0.0.1:8443, admin http://127.0.0.1:8444. Next: ./trial.sh try"
    [ "${AINEB_NO_CONSOLE:-0}" = 1 ] || echo "console: http://127.0.0.1:8080 (password: ./trial.sh console)"
    ;;
  console)
    echo "console:        http://127.0.0.1:8080"
    echo "administrator:  $(dc exec -T gateway cat /secrets/console_password.txt)"
    echo "read-only:      $(dc exec -T gateway cat /secrets/console_viewer_password.txt)"
    ;;
  try)    dc run --rm tools ;;
  status) dc ps; dc exec gateway sh -c 'curl -fsS -H "Authorization: Bearer $(cat /secrets/gateway/admin_token.txt)" http://127.0.0.1:8444/healthz'; echo ;;
  logs)   dc logs -f gateway ;;
  down)   dc down ;;
  reset)  dc down -v; rm -f .env; echo "everything removed" ;;
  *)      sed -n '2,10p' "$0"; exit 2 ;;
esac
