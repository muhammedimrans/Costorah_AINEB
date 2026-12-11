#!/bin/bash
# Shows the trial VMs and the setup lines from their serial output.
# Usage: PROJECT=my-project ./status.sh [all]       (all: every serial line, not just setup and job lines)
set -euo pipefail
: "${PROJECT:?set PROJECT}"; ZONE=${ZONE:-${REGION:-us-central1}-a}
g() { gcloud --project "$PROJECT" --quiet "$@"; }
g compute instances list --filter='name~^aineb-' --format='table(name,status,networkInterfaces[0].networkIP,networkInterfaces[0].accessConfigs[0].natIP)'
for vm in aineb-gw aineb-laptop; do
  echo "== $vm"
  out=$(g compute instances get-serial-port-output "$vm" --zone "$ZONE" 2>/dev/null || true)
  if [ "${1:-}" = all ]; then printf '%s\n' "$out"; else printf '%s\n' "$out" | grep -E 'aineb-setup:|startup-script exit status|AINEB-JOB .* (START|END)' | tail -15; fi
done
