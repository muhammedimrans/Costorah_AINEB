#!/bin/bash
# Creates the AINEB trial on Google Cloud: a VPC, firewall rules, a static IP and two VMs.
#   aineb-gw      e2-standard-2, Debian 12: the Compose trial (gateway, RA, WAF, console, Prometheus, Grafana)
#   aineb-laptop  e2-small, Debian 12: an "employee machine" with aineb-hostd, aineb-run and aineb-tool
# Usage: PROJECT=my-project ./create.sh            (BRANCH, REGION, ZONE optional)
# About $61/month while both VMs run (about $2/day); ./teardown.sh removes everything.
# Access: console and Grafana through IAP only (see README.md); the agent port is internal unless you run
#   gcloud compute firewall-rules update aineb-allow-gw-public --no-disabled
set -euo pipefail
cd "$(dirname "$0")"
: "${PROJECT:?set PROJECT}"
REGION=${REGION:-us-central1}; ZONE=${ZONE:-$REGION-a}; BRANCH=${BRANCH:-main}
GW_IP=10.20.0.10; LAPTOP_IP=10.20.0.20
g() { gcloud --project "$PROJECT" --quiet "$@"; }
exists() { g "$@" --format='value(name)' >/dev/null 2>&1; }

exists compute networks describe aineb-vpc || g compute networks create aineb-vpc --subnet-mode=custom
exists compute networks subnets describe aineb-subnet --region "$REGION" || \
  g compute networks subnets create aineb-subnet --network=aineb-vpc --region="$REGION" --range=10.20.0.0/24
exists compute firewall-rules describe aineb-allow-internal || g compute firewall-rules create aineb-allow-internal \
  --network=aineb-vpc --allow=tcp,udp,icmp --source-ranges=10.20.0.0/24
exists compute firewall-rules describe aineb-allow-iap || g compute firewall-rules create aineb-allow-iap \
  --network=aineb-vpc --allow=tcp:22,tcp:8080,tcp:3000 --source-ranges=35.235.240.0/20
exists compute firewall-rules describe aineb-allow-gw-public || g compute firewall-rules create aineb-allow-gw-public \
  --network=aineb-vpc --allow=tcp:8443 --source-ranges=0.0.0.0/0 --target-tags=aineb-gw --disabled
exists compute addresses describe aineb-gw-ip --region "$REGION" || g compute addresses create aineb-gw-ip --region="$REGION"
PUBLIC=$(g compute addresses describe aineb-gw-ip --region "$REGION" --format='value(address)')

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cat common.sh gw-startup.sh > "$T/gw.sh"; cat common.sh laptop-startup.sh > "$T/laptop.sh"
IMAGE=(--image-family=debian-12 --image-project=debian-cloud)
# no service account: the VMs need no Google API access (output goes to the serial port)
exists compute instances describe aineb-gw --zone "$ZONE" || g compute instances create aineb-gw --zone="$ZONE" \
  --machine-type=e2-standard-2 "${IMAGE[@]}" --boot-disk-size=30GB --boot-disk-type=pd-balanced \
  --subnet=aineb-subnet --private-network-ip=$GW_IP --address="$PUBLIC" --tags=aineb-gw \
  --no-service-account --no-scopes --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
  --metadata=aineb-branch="$BRANCH",aineb-laptop-ip=$LAPTOP_IP \
  --metadata-from-file=startup-script="$T/gw.sh",aineb-jobd=jobd.sh
exists compute instances describe aineb-laptop --zone "$ZONE" || g compute instances create aineb-laptop --zone="$ZONE" \
  --machine-type=e2-small "${IMAGE[@]}" --boot-disk-size=10GB --boot-disk-type=pd-balanced \
  --subnet=aineb-subnet --private-network-ip=$LAPTOP_IP --tags=aineb-laptop \
  --no-service-account --no-scopes --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
  --metadata=aineb-gw-ip=$GW_IP \
  --metadata-from-file=startup-script="$T/laptop.sh",aineb-jobd=jobd.sh
echo "created. Watch progress: ./status.sh   (gateway public IP $PUBLIC; agent port closed to the internet)"
