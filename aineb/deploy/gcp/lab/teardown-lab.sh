#!/bin/bash
# Removes the lab VMs made by create-lab.sh (the trial itself stays).
set -uo pipefail
: "${PROJECT:?set PROJECT}"; REGION=${REGION:-us-central1}
g() { gcloud --project "$PROJECT" --quiet "$@"; }
g compute instances delete aineb-ra1 --zone "$REGION-a" & g compute instances delete aineb-ra2 aineb-gw2 --zone "$REGION-b" &
g compute instances delete aineb-ra3 --zone "$REGION-c" & wait
