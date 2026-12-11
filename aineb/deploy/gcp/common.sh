# Shared by both startup scripts (sourced). Reads instance metadata and installs aineb-jobd.
md() { curl -fsS -H 'Metadata-Flavor: Google' "http://metadata.google.internal/computeMetadata/v1/instance/attributes/$1"; }
log() { echo "aineb-setup: $*"; }
install_jobd() {
  md aineb-jobd > /usr/local/sbin/aineb-jobd && chmod 0755 /usr/local/sbin/aineb-jobd
  cat > /etc/systemd/system/aineb-jobd.service <<'UNIT'
[Unit]
Description=AINEB trial job runner (runs the "aineb-job" metadata script)
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/local/sbin/aineb-jobd
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload && systemctl enable --now aineb-jobd && systemctl restart aineb-jobd
}
