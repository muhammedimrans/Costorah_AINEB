#!/bin/bash
# Copies /opt/aineb-lab/evidence.tar.gz off aineb-gw without SSH, through guest attributes (the serial port stalls on
# large outputs and mixes in console lines). Usage: PROJECT=my-project ./fetch-evidence.sh OUT.tar.gz
set -euo pipefail
: "${PROJECT:?set PROJECT}"; OUT=${1:?output file}; ZONE=${ZONE:-us-central1-a}
cd "$(dirname "$0")/.."
g() { gcloud --project "$PROJECT" --quiet "$@"; }
g compute instances add-metadata aineb-gw --zone "$ZONE" --metadata=enable-guest-attributes=TRUE > /dev/null
T=$(mktemp); trap 'rm -f "$T"' EXIT
cat > "$T" <<'J'
cd /tmp && rm -f evb.* && base64 -w0 /opt/aineb-lab/evidence.tar.gz > evb && split -b 60000 -d evb evb.
for f in evb.*; do curl -s -X PUT --data-binary @$f -H 'Metadata-Flavor: Google' "http://metadata.google.internal/computeMetadata/v1/instance/guest-attributes/aineb/${f#evb.}"; done
echo "SUM $(sha256sum /opt/aineb-lab/evidence.tar.gz | cut -c1-64)"
J
SUM=$(PROJECT=$PROJECT ./job.sh aineb-gw "$T" 120 | sed -n 's/.*SUM //p')
g compute instances get-guest-attributes aineb-gw --zone "$ZONE" --query-path=aineb/ --format=json | python3 -c "
import json, sys, base64
parts = sorted((x['key'], x['value']) for x in json.load(sys.stdin))
sys.stdout.buffer.write(base64.b64decode(''.join(v for _, v in parts)))" > "$OUT"
echo "$SUM  $OUT" | sha256sum -c
