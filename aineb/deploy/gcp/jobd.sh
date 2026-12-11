#!/bin/bash
# aineb-jobd: a small job runner for the GCP trial VMs, installed by the startup scripts as a systemd service.
# It runs the script in the instance metadata key "aineb-job" each time that key changes, and publishes the output as
# guest attributes (namespace aineb-jobs; needs instance metadata enable-guest-attributes=TRUE; job.sh reads them) and
# appends it to /var/log/aineb-jobs.log.
# This lets an operator with only Compute Engine API access drive the VMs without SSH. Anyone who can set instance
# metadata can already run code as root through startup scripts, so this adds no new privilege. Trial use only:
# jobs must not print secrets, because guest attributes are readable by anyone with compute viewer access.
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
      # output goes to guest attributes (read with: gcloud compute instances get-guest-attributes VM
      # --query-path=aineb-jobs/), not the serial port: large outputs stalled the serial console (writes blocked, and
      # with them the job runner), and console messages got mixed into the lines
      out="$STATE/out-$id"
      timeout 3600 bash "$STATE/job-$id.sh" < /dev/null > "$out" 2>&1; rc=$?
      cat "$out" >> /var/log/aineb-jobs.log
      GA=http://metadata.google.internal/computeMetadata/v1/instance/guest-attributes/aineb-jobs
      for k in $(curl -s -H 'Metadata-Flavor: Google' "$GA/" 2>/dev/null | tr -d '\r'); do
        curl -s -X DELETE -H 'Metadata-Flavor: Google' "$GA/$k" > /dev/null   # one job's output at a time (1 MB cap)
      done
      tail -c 600000 "$out" | base64 -w0 | split -b 60000 -d - "$out.part."
      n=0; for f in "$out".part.*; do curl -s -X PUT --data-binary @"$f" -H 'Metadata-Flavor: Google' "$GA/$id-$n" > /dev/null; n=$((n+1)); done
      curl -s -X PUT --data "rc=$rc parts=$n" -H 'Metadata-Flavor: Google' "$GA/$id-done" > /dev/null
      rm -f "$out".part.*
      echo "AINEB-JOB $id END rc=$rc" > /dev/kmsg 2>/dev/null || true
    fi
  elif [ "$code" != 200 ]; then
    sleep 5
  fi
  rm -f "$hdr" "$body"
done
