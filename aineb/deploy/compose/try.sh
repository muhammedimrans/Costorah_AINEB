#!/bin/sh
# The trial's guided tour, run inside the "tools" container by `./trial.sh try`.
# A demo agent sends real signed requests through the gateway; each line says what should happen and what did.
set -u
NET=${AINEB_NET:-172.30.77}
S=${AINEB_SECRETS:-/secrets}
GW="http://$NET.13:8443"
RA="http://$NET.11:7001"
ADMIN="http://$NET.13:8444"
AGENT="spiffe://trial.local/agent/ledger-$(date +%s)"   # a fresh agent each run, so an earlier cancellation does not linger
pass=0; fail=0

THIEF=$(mktemp -u)                                       # someone else's key, for the copied-pass case
aineb-tool keygen "$THIEF" > /dev/null

mint() { aineb-tool mint --sk "$S/svc.key" --kid 1 --iss aineb-trial --aud gw-trial --tenant trial \
          --agent "$AGENT" --human trial:priya --cnf "$(cat "$S/agent.pub")" --ttl 290; }
send() { # key, method, path, body
  if [ -n "${4:-}" ]; then
    aineb-tool request --sk "$1" --token "$TOKEN" --gw-id gw-trial --method "$2" --url "$GW$3" --body "$4"
  else
    aineb-tool request --sk "$1" --token "$TOKEN" --gw-id gw-trial --method "$2" --url "$GW$3"
  fi
}
check() { # description, expected status, expected reason (text in the answer), answer
  got=$(printf '%s\n' "$4" | head -1 | awk '{print $2}')
  body=$(printf '%s\n' "$4" | sed -n '2,$p')
  if [ "$got" = "$2" ] && printf '%s' "$body" | grep -q -- "$3"; then pass=$((pass+1)); mark="ok  "; else fail=$((fail+1)); mark="FAIL"; fi
  printf '%s %-52s %s %s\n' "$mark" "$1" "${got:-no answer}" "$(printf '%s\n' "$body" | head -1 | cut -c1-80)"
}

echo "Agent $AGENT works for trial:priya. Its pass lasts just under 5 minutes."
TOKEN=$(mint)
echo

check "1. An ordinary request, properly signed"            200 "GET /files/report" "$(send "$S/agent.key" GET /files/report)"
check "2. A copied pass, signed with someone else's key"   401 "BadPop"           "$(send "$THIEF" GET /files/report)"
check "3. A destination that is not on the list"           404 "no_route"         "$(send "$S/agent.key" GET /admin/users)"
check "4. Reading a web page (outside content)"            200 "GET /web/news"   "$(send "$S/agent.key" GET /web/news)"
PAY='{"to":"4471-XX","amount":980000}'
HELD=$(send "$S/agent.key" POST /pay/invoice "$PAY")
check "5. ...then trying to pay: must wait for Priya"      403 "approval_required" "$HELD"
ID=$(printf '%s' "$HELD" | sed -n 's/.*"approval_id":"\([0-9a-f]*\)".*/\1/p')
aineb-tool approve-pending --admin "$ADMIN" --admin-token-file "$S/gateway/admin_token.txt" --id "${ID:-none}" \
  --sk "$S/approver.key" --approver priya-phone > /dev/null 2>&1 \
  && echo "   (Priya approves on her phone: her key signs exactly this payment)"
check "6. ...after Priya approves, the same payment goes"   200 "POST /pay/invoice" "$(send "$S/agent.key" POST /pay/invoice "$PAY")"

curl -fsS -X POST "$RA/revoke" -H "Authorization: Bearer $(cat "$S/ra_admin.txt")" \
     -H 'Content-Type: application/json' -d "{\"kind\":\"agent\",\"subject\":\"$AGENT\"}" > /dev/null \
  && echo "   (an administrator cancels the agent)"
sleep 1
check "7. The cancelled agent tries again"                 401 "RevokedAgent"     "$(send "$S/agent.key" GET /files/report)"

echo
echo "$pass passed, $fail failed. Every decision above is in the gateway's signed audit log."
[ "$fail" -eq 0 ]
