#!/bin/bash
# Runs a script on a trial VM through aineb-jobd (no SSH needed) and prints its output (from guest attributes).
# Usage: PROJECT=my-project ./job.sh VM SCRIPT_FILE [WAIT_SECONDS]
# The script runs as root. Do not print secrets: guest attributes are readable by anyone with compute viewer access.
set -euo pipefail
: "${PROJECT:?set PROJECT}"; ZONE=${ZONE:-${REGION:-us-central1}-a}
VM=$1; FILE=$2; WAIT=${3:-600}
g() { gcloud --project "$PROJECT" --quiet "$@"; }
ID="j$(date +%s)"
T=$(mktemp); trap 'rm -f "$T"' EXIT
{ echo "# job: $ID"; cat "$FILE"; } > "$T"
g compute instances add-metadata "$VM" --zone "$ZONE" --metadata-from-file=aineb-job="$T" > /dev/null
echo "sent $ID to $VM"
start=$SECONDS
while [ $((SECONDS - start)) -lt "$WAIT" ]; do
  done_=$(g compute instances get-guest-attributes "$VM" --zone "$ZONE" --query-path="aineb-jobs/$ID-done" --format='value(value)' 2>/dev/null || true)
  if [ -n "$done_" ]; then
    n=$(printf '%s' "$done_" | sed -n 's/.*parts=\([0-9]*\).*/\1/p')
    g compute instances get-guest-attributes "$VM" --zone "$ZONE" --query-path=aineb-jobs/ --format=json | python3 -c "
import json, sys, base64
v = {x['key']: x['value'] for x in json.load(sys.stdin)}
sys.stdout.write(base64.b64decode(''.join(v.get('$ID-%d' % i, '') for i in range($n))).decode(errors='replace'))"
    printf '%s\n' "$done_" | grep -q "rc=0 " ; exit $?
  fi
  sleep 5
done
echo "no result after ${WAIT}s"; exit 124
