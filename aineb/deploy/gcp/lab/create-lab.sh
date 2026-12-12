#!/bin/bash
# Adds the multi-VM lab to the trial created by ../create.sh: three authority VMs in three zones and a second gateway.
#   aineb-ra1 us-central1-a 10.20.0.31   aineb-ra2 us-central1-b 10.20.0.32   aineb-ra3 us-central1-c 10.20.0.33
#   aineb-gw2 us-central1-b 10.20.0.11
# With WAN=1, also the cross-region pair for test 3 (subnet aineb-subnet-mumbai 10.21.0.0/24 in asia-south1):
#   aineb-ra4 asia-south1-a 10.21.0.31   aineb-gw3 asia-south1-a 10.21.0.11
# With PQ=1, also aineb-pq us-central1-a 10.20.0.40: Debian 13 (OpenSSL 3.5, which has ML-KEM) for test 6.
# With LOAD=1, the capacity lab for test 4: aineb-gwl1 (zone a, 10.20.0.61) and aineb-gwl2 (zone b, 10.20.0.62),
#   e2-standard-2 gateways, behind an internal passthrough load balancer at 10.20.0.70:9443 (TCP health check), and a
#   load generator aineb-load (zone a, 10.20.0.60, e2-standard-4).
# With PROJECTS=1, the v2 projects lab (milestone M7) on three VMs of its own, apart from the core lab, so its faults never touch
#   anything else running there: aineb-pj0 (zone a, 10.20.0.51: aineb-projects, the identity service, the two protected services, the
#   attack runner), aineb-pj1 (zone a, 10.20.0.52) and aineb-pj2 (zone b, 10.20.0.53): one gateway each.
# The regional quota for in-use external addresses is 8 on a trial account: once the lab VMs have installed their
# packages, drop the external addresses they no longer need (gcloud compute instances delete-access-config).
# e2-small, Debian 12, no service account. About $0.02/hour each; ./teardown-lab.sh removes them.
# The lab drivers reach the VMs over SSH as user "lab": LAB_SSH_KEYS=file puts that file ("lab:ssh-ed25519 AAAA… lab") in their metadata.
# Usage: PROJECT=my-project [WAN=1] [PROJECTS=1] [LAB_SSH_KEYS=file] ./create-lab.sh
set -euo pipefail
cd "$(dirname "$0")"
: "${PROJECT:?set PROJECT}"; REGION=${REGION:-us-central1}
g() { gcloud --project "$PROJECT" --quiet "$@"; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cat ../common.sh lab-startup.sh > "$T/s.sh"
mk() { # name zone-suffix ip [region subnet image-family machine-type]
  local region=${4:-$REGION} subnet=${5:-aineb-subnet} family=${6:-debian-12} mt=${7:-e2-small}
  g compute instances describe "$1" --zone "$region-$2" --format='value(name)' >/dev/null 2>&1 && return 0
  g compute instances create "$1" --zone="$region-$2" --machine-type="$mt" --image-family="$family" --image-project=debian-cloud \
    --boot-disk-size=10GB --boot-disk-type=pd-balanced --subnet="$subnet" --private-network-ip="$3" --tags=aineb-lab \
    --no-service-account --no-scopes --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
    --metadata-from-file=startup-script="$T/s.sh",aineb-jobd=../jobd.sh${LAB_SSH_KEYS:+,ssh-keys=$LAB_SSH_KEYS} --format='value(name,zone.basename(),networkInterfaces[0].networkIP)'
}
if [ "${PROJECTS:-0}" = 1 ]; then
  mk aineb-pj0 a 10.20.0.51 & mk aineb-pj1 a 10.20.0.52 & mk aineb-pj2 b 10.20.0.53 &
else
  mk aineb-ra1 a 10.20.0.31 & mk aineb-ra2 b 10.20.0.32 & mk aineb-ra3 c 10.20.0.33 & mk aineb-gw2 b 10.20.0.11 &
fi
if [ "${WAN:-0}" = 1 ]; then
  g compute networks subnets describe aineb-subnet-mumbai --region asia-south1 >/dev/null 2>&1 || \
    g compute networks subnets create aineb-subnet-mumbai --network=aineb-vpc --region=asia-south1 --range=10.21.0.0/24
  g compute firewall-rules update aineb-allow-internal --source-ranges=10.20.0.0/24,10.21.0.0/24
  mk aineb-ra4 a 10.21.0.31 asia-south1 aineb-subnet-mumbai & mk aineb-gw3 a 10.21.0.11 asia-south1 aineb-subnet-mumbai &
fi
[ "${PQ:-0}" = 1 ] && mk aineb-pq a 10.20.0.40 "$REGION" aineb-subnet debian-13 &
if [ "${LOAD:-0}" = 1 ]; then
  mk aineb-gwl1 a 10.20.0.61 "$REGION" aineb-subnet debian-12 e2-standard-2 & mk aineb-gwl2 b 10.20.0.62 "$REGION" aineb-subnet debian-12 e2-standard-2 &
  mk aineb-load a 10.20.0.60 "$REGION" aineb-subnet debian-12 e2-standard-4 &
fi
wait
if [ "${LOAD:-0}" = 1 ]; then
  ex() { g "$@" --format='value(name)' >/dev/null 2>&1; }
  ex compute firewall-rules describe aineb-allow-lb-health || g compute firewall-rules create aineb-allow-lb-health --network=aineb-vpc \
    --allow=tcp:9443 --source-ranges=35.191.0.0/16,130.211.0.0/22 --target-tags=aineb-lab --description="load balancer health checks"
  for z in a b; do
    n=aineb-gwl-$z; vm=aineb-gwl$([ $z = a ] && echo 1 || echo 2)
    ex compute instance-groups unmanaged describe $n --zone $REGION-$z || g compute instance-groups unmanaged create $n --zone $REGION-$z
    g compute instance-groups unmanaged add-instances $n --zone $REGION-$z --instances $vm 2>/dev/null || true   # already a member
  done
  ex compute health-checks describe aineb-gwl-hc --region $REGION || g compute health-checks create tcp aineb-gwl-hc --region $REGION --port 9443 \
    --check-interval 2s --timeout 2s --unhealthy-threshold 2 --healthy-threshold 2
  ex compute backend-services describe aineb-gwl-bs --region $REGION || g compute backend-services create aineb-gwl-bs --region $REGION \
      --load-balancing-scheme INTERNAL --protocol TCP --health-checks aineb-gwl-hc --health-checks-region $REGION
  for z in a b; do g compute backend-services add-backend aineb-gwl-bs --region $REGION --instance-group aineb-gwl-$z --instance-group-zone $REGION-$z 2>/dev/null || true; done
  ex compute forwarding-rules describe aineb-gwl-fr --region $REGION || g compute forwarding-rules create aineb-gwl-fr --region $REGION \
    --load-balancing-scheme INTERNAL --network aineb-vpc --subnet aineb-subnet --address 10.20.0.70 --ip-protocol TCP --ports 9443 \
    --backend-service aineb-gwl-bs --backend-service-region $REGION
fi
