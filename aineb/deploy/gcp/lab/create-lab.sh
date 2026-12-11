#!/bin/bash
# Adds the multi-VM lab to the trial created by ../create.sh: three authority VMs in three zones and a second gateway.
#   aineb-ra1 us-central1-a 10.20.0.31   aineb-ra2 us-central1-b 10.20.0.32   aineb-ra3 us-central1-c 10.20.0.33
#   aineb-gw2 us-central1-b 10.20.0.11
# e2-small, Debian 12, no service account. About $0.08/hour for all four; ./teardown-lab.sh removes them.
# Usage: PROJECT=my-project ./create-lab.sh
set -euo pipefail
cd "$(dirname "$0")"
: "${PROJECT:?set PROJECT}"; REGION=${REGION:-us-central1}
g() { gcloud --project "$PROJECT" --quiet "$@"; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cat ../common.sh lab-startup.sh > "$T/s.sh"
mk() { # name zone ip
  g compute instances describe "$1" --zone "$REGION-$2" --format='value(name)' >/dev/null 2>&1 && return 0
  g compute instances create "$1" --zone="$REGION-$2" --machine-type=e2-small --image-family=debian-12 --image-project=debian-cloud \
    --boot-disk-size=10GB --boot-disk-type=pd-balanced --subnet=aineb-subnet --private-network-ip="$3" --tags=aineb-lab \
    --no-service-account --no-scopes --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
    --metadata-from-file=startup-script="$T/s.sh",aineb-jobd=../jobd.sh --format='value(name,zone.basename(),networkInterfaces[0].networkIP)'
}
mk aineb-ra1 a 10.20.0.31 & mk aineb-ra2 b 10.20.0.32 & mk aineb-ra3 c 10.20.0.33 & mk aineb-gw2 b 10.20.0.11 & wait
