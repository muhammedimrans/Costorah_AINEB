#!/bin/bash
# Removes the lab VMs made by create-lab.sh (the trial itself stays).
set -uo pipefail
: "${PROJECT:?set PROJECT}"; REGION=${REGION:-us-central1}
g() { gcloud --project "$PROJECT" --quiet "$@"; }
g compute forwarding-rules delete aineb-gwl-fr --region "$REGION" 2>/dev/null; g compute backend-services delete aineb-gwl-bs --region "$REGION" 2>/dev/null
g compute health-checks delete aineb-gwl-hc --region "$REGION" 2>/dev/null
g compute instance-groups unmanaged delete aineb-gwl-a --zone "$REGION-a" 2>/dev/null; g compute instance-groups unmanaged delete aineb-gwl-b --zone "$REGION-b" 2>/dev/null
g compute firewall-rules delete aineb-allow-lb-health 2>/dev/null
g compute instances delete aineb-gwl1 aineb-load --zone "$REGION-a" 2>/dev/null & g compute instances delete aineb-gwl2 --zone "$REGION-b" 2>/dev/null &
g compute instances delete aineb-ra1 --zone "$REGION-a" & g compute instances delete aineb-pq --zone "$REGION-a" 2>/dev/null & g compute instances delete aineb-ra2 aineb-gw2 --zone "$REGION-b" &
g compute instances delete aineb-pj0 aineb-pj1 --zone "$REGION-a" 2>/dev/null & g compute instances delete aineb-pj2 --zone "$REGION-b" 2>/dev/null &
g compute instances delete aineb-ra3 --zone "$REGION-c" &
g compute instances delete aineb-ra4 aineb-gw3 --zone asia-south1-a 2>/dev/null & wait
g compute networks subnets delete aineb-subnet-mumbai --region asia-south1 2>/dev/null; true
