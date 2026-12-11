#!/bin/bash
# Runs a script on a trial VM through aineb-jobd (no SSH needed) and prints its output from the serial port.
# Usage: PROJECT=my-project ./job.sh VM SCRIPT_FILE [WAIT_SECONDS]
# The script runs as root. Do not print secrets: serial output is readable by anyone with compute viewer access.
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
  out=$(g compute instances get-serial-port-output "$VM" --zone "$ZONE" 2>/dev/null | grep "AINEB-JOB $ID " || true)
  if printf '%s\n' "$out" | grep -q "AINEB-JOB $ID END"; then
    printf '%s\n' "$out" | sed "s/^AINEB-JOB $ID | //"
    printf '%s\n' "$out" | grep -q "END rc=0 " ; exit $?
  fi
  sleep 5
done
echo "no END line after ${WAIT}s; output so far:"; printf '%s\n' "$out"; exit 124
