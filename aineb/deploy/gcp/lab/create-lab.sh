#!/bin/bash
# Adds the multi-VM lab to the trial created by ../create.sh: three authority VMs in three zones and a second gateway.
#   aineb-ra1 us-central1-a 10.20.0.31   aineb-ra2 us-central1-b 10.20.0.32   aineb-ra3 us-central1-c 10.20.0.33
#   aineb-gw2 us-central1-b 10.20.0.11
# With WAN=1, also the cross-region pair for test 3 (subnet aineb-subnet-mumbai 10.21.0.0/24 in asia-south1):
#   aineb-ra4 asia-south1-a 10.21.0.31   aineb-gw3 asia-south1-a 10.21.0.11
# With PQ=1, also aineb-pq us-central1-a 10.20.0.40: Debian 13 (OpenSSL 3.5, which has ML-KEM) for test 6.
# e2-small, Debian 12, no service account. About $0.02/hour each; ./teardown-lab.sh removes them.
# Usage: PROJECT=my-project [WAN=1] ./create-lab.sh
set -euo pipefail
cd "$(dirname "$0")"
: "${PROJECT:?set PROJECT}"; REGION=${REGION:-us-central1}
g() { gcloud --project "$PROJECT" --quiet "$@"; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cat ../common.sh lab-startup.sh > "$T/s.sh"
mk() { # name zone-suffix ip [region subnet image-family]
  local region=${4:-$REGION} subnet=${5:-aineb-subnet} family=${6:-debian-12}
  g compute instances describe "$1" --zone "$region-$2" --format='value(name)' >/dev/null 2>&1 && return 0
  g compute instances create "$1" --zone="$region-$2" --machine-type=e2-small --image-family="$family" --image-project=debian-cloud \
    --boot-disk-size=10GB --boot-disk-type=pd-balanced --subnet="$subnet" --private-network-ip="$3" --tags=aineb-lab \
    --no-service-account --no-scopes --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
    --metadata-from-file=startup-script="$T/s.sh",aineb-jobd=../jobd.sh --format='value(name,zone.basename(),networkInterfaces[0].networkIP)'
}
mk aineb-ra1 a 10.20.0.31 & mk aineb-ra2 b 10.20.0.32 & mk aineb-ra3 c 10.20.0.33 & mk aineb-gw2 b 10.20.0.11 &
if [ "${WAN:-0}" = 1 ]; then
  g compute networks subnets describe aineb-subnet-mumbai --region asia-south1 >/dev/null 2>&1 || \
    g compute networks subnets create aineb-subnet-mumbai --network=aineb-vpc --region=asia-south1 --range=10.21.0.0/24
  g compute firewall-rules update aineb-allow-internal --source-ranges=10.20.0.0/24,10.21.0.0/24
  mk aineb-ra4 a 10.21.0.31 asia-south1 aineb-subnet-mumbai & mk aineb-gw3 a 10.21.0.11 asia-south1 aineb-subnet-mumbai &
fi
[ "${PQ:-0}" = 1 ] && mk aineb-pq a 10.20.0.40 "$REGION" aineb-subnet debian-13 &
wait
