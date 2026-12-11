#!/bin/bash
# aineb-jobd: a small job runner for the GCP trial VMs, installed by the startup scripts as a systemd service.
# It runs the script in the instance metadata key "aineb-job" each time that key changes, and writes the output to
# serial port 1 (read it with: gcloud compute instances get-serial-port-output VM) and /var/log/aineb-jobs.log.
# This lets an operator with only Compute Engine API access drive the VMs without SSH. Anyone who can set instance
# metadata can already run code as root through startup scripts, so this adds no new privilege. Trial use only:
# jobs must not print secrets, because serial output is readable by anyone with compute viewer access.
set -u
MD=http://metadata.google.internal/computeMetadata/v1/instance/attributes/aineb-job
STATE=/var/lib/aineb-jobd
mkdir -p "$STATE"; chmod 700 "$STATE"
etag=0
while true; do
  hdr=$(mktemp); body=$(mktemp)
  code=$(curl -s -o "$body" -D "$hdr" -w '%{http_code}' -H 'Metadata-Flavor: Google' \
         "$MD?wait_for_change=true&last_etag=$etag&timeout_sec=300" || echo 000)
  new=$(tr -d '\r' < "$hdr" | sed -n 's/^[Ee][Tt]ag: *//p' | tail -1)
  [ -n "$new" ] && etag=$new
  if [ "$code" = 200 ] && [ -s "$body" ]; then
    sum=$(sha256sum "$body" | cut -c1-12)
    if [ "$sum" != "$(cat "$STATE/last" 2>/dev/null)" ]; then
      echo "$sum" > "$STATE/last"
      id=$(sed -n 's/^# *job: *//p' "$body" | head -1 | tr -cd 'A-Za-z0-9._-'); id=${id:-$sum}
      cp "$body" "$STATE/job-$id.sh"
      {
        echo "AINEB-JOB $id START $(date -u +%FT%TZ)"
        timeout 3600 bash "$STATE/job-$id.sh" < /dev/null 2>&1 | sed -u "s/^/AINEB-JOB $id | /"
        echo "AINEB-JOB $id END rc=${PIPESTATUS[0]} $(date -u +%FT%TZ)"
      } 2>&1 | tee -a /var/log/aineb-jobs.log > /dev/ttyS0
    fi
  elif [ "$code" != 200 ]; then
    sleep 5
  fi
  rm -f "$hdr" "$body"
done
