# Startup script for aineb-laptop, the "employee machine" (create.sh prepends common.sh). Runs on every boot.
# Waits for aineb-gw's internal bundle, installs aineb-hostd, aineb-run and aineb-tool, and starts aineb-hostd.
set -uo pipefail
install_jobd
GW_IP=$(md aineb-gw-ip || echo 10.20.0.10)
# aineb-run enforces Landlock ABI 6 (filesystem, TCP port and scopes), which needs Linux 6.12 or later. Debian 12
# ships 6.1, so take the signed 6.12 cloud kernel from bookworm-backports and reboot into it once.
if [ "$(printf '%s\n' 6.12 "$(uname -r | cut -d- -f1)" | sort -V | head -1)" != 6.12 ] && [ ! -f /var/lib/aineb-kernel ]; then
  log "kernel $(uname -r) is older than 6.12: installing the backports kernel and rebooting"
  echo 'deb http://deb.debian.org/debian bookworm-backports main' > /etc/apt/sources.list.d/backports.list
  apt-get update -q && apt-get install -yq -t bookworm-backports linux-image-cloud-amd64 && touch /var/lib/aineb-kernel && systemctl reboot
  exit 0
fi
if [ ! -x /usr/local/bin/aineb-hostd ]; then
  apt-get update -q && apt-get install -yq curl ca-certificates python3 jq
  log "waiting for the host-agent bundle on $GW_IP:8090 (the gateway VM builds it first)"
  for i in $(seq 1 120); do curl -fsS "http://$GW_IP:8090/ready" >/dev/null 2>&1 && break; sleep 30; done
  T=$(mktemp -d); cd "$T"
  for f in SHA256SUMS aineb-hostd aineb-run aineb-tool aineb-discover hostd.json admin.token aineb-hostd.service; do
    curl -fsS -o "$f" "http://$GW_IP:8090/$f" || { log "download of $f failed"; exit 1; }
  done
  sha256sum -c --quiet SHA256SUMS || { log "checksum mismatch"; exit 1; }
  install -m 0755 aineb-hostd aineb-run aineb-tool aineb-discover /usr/local/bin/
  install -d -m 0700 /etc/aineb-hostd /var/lib/aineb-hostd
  install -m 0600 hostd.json /etc/aineb-hostd/hostd.json
  install -m 0600 admin.token /etc/aineb-hostd/admin.token
  install -m 0644 aineb-hostd.service /etc/systemd/system/
  cd / && rm -rf "$T"
  systemctl daemon-reload && systemctl enable --now aineb-hostd
fi
# an ordinary employee account that runs agents
id priya >/dev/null 2>&1 || useradd -m -s /bin/bash priya
log "aineb-hostd: $(systemctl is-active aineb-hostd); user namespaces: $(sysctl -n kernel.unprivileged_userns_clone 2>/dev/null || echo n/a)"
