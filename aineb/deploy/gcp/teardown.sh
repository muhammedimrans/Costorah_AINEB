#!/bin/bash
# Removes everything create.sh made: both VMs (and their disks), the static IP, the firewall rules and the VPC.
# Usage: PROJECT=my-project ./teardown.sh
set -uo pipefail
: "${PROJECT:?set PROJECT}"; REGION=${REGION:-us-central1}; ZONE=${ZONE:-$REGION-a}
g() { gcloud --project "$PROJECT" --quiet "$@"; }
g compute instances delete aineb-gw aineb-laptop --zone "$ZONE" --delete-disks=all
g compute addresses delete aineb-gw-ip --region "$REGION"
g compute firewall-rules delete aineb-allow-internal aineb-allow-iap aineb-allow-gw-public
g compute networks subnets delete aineb-subnet --region "$REGION"
g compute networks delete aineb-vpc
g compute instances list --filter='name~^aineb-' --format='value(name)' | grep -q . && echo "some VMs remain" || echo "all removed"
