#!/bin/bash
# Integration lab, part 1: a real SPIRE 1.11 deployment across two machines.
#   aineb-gw      SPIRE server (10.20.0.10:8081), trust domain aineb.lab; the bundle for aineb-idsvc
#   aineb-laptop  SPIRE agent (join-token node attestation, unix workload attestation, socket /run/spire/agent.sock)
# Registration: spiffe://aineb.lab/agent/research-bot for uid 1000 (priya) on the laptop node.
# Run on aineb-gw as root (it reaches the laptop over SSH with the lab key). Idempotent: re-running restarts both.
set -euo pipefail
B=/opt/aineb/aineb/tools/spire/bin; S=/opt/aineb-lab/spire; LAP=10.20.0.20
K=(-i /root/.ssh/aineb_lab -o BatchMode=yes -o StrictHostKeyChecking=accept-new)
[ -x $B/spire-server ] || sh /opt/aineb/aineb/tools/fetch-spire.sh
systemctl stop aineb-spire-server 2>/dev/null; systemctl reset-failed aineb-spire-server 2>/dev/null
rm -rf $S /tmp/spire-server; mkdir -p $S/data
cat > $S/server.conf <<'C'
server {
  bind_address = "10.20.0.10"
  bind_port = "8081"
  trust_domain = "aineb.lab"
  data_dir = "/opt/aineb-lab/spire/data"
  log_level = "INFO"
  ca_key_type = "ec-p256"
  jwt_issuer = "https://spire.aineb.lab"
  default_jwt_svid_ttl = "5m"
}
plugins {
  DataStore "sql" { plugin_data { database_type = "sqlite3" connection_string = "/opt/aineb-lab/spire/data/datastore.sqlite3" } }
  KeyManager "disk" { plugin_data { keys_path = "/opt/aineb-lab/spire/data/keys.json" } }
  NodeAttestor "join_token" { plugin_data {} }
}
C
# its own systemd unit: a process backgrounded from this script stays in the caller's cgroup and is killed with it
# (the server stopped as soon as the setup unit ended), and a backgrounded "cd X && cmd &" list holds the caller's
# stdout open
systemd-run --unit aineb-spire-server --property=Restart=on-failure --working-directory=$S \
  bash -c "exec $B/spire-server run -config $S/server.conf >> $S/server.log 2>&1"
for i in $(seq 1 30); do $B/spire-server healthcheck >/dev/null 2>&1 && break; sleep 1; done
$B/spire-server healthcheck
TOKEN=$($B/spire-server token generate -spiffeID spiffe://aineb.lab/node/laptop -ttl 600 | awk '{print $2}')
$B/spire-server entry create -parentID spiffe://aineb.lab/node/laptop -spiffeID spiffe://aineb.lab/agent/research-bot -selector unix:uid:1000 -jwtSVIDTTL 300 | grep -E "Entry ID|SPIFFE ID"
$B/spire-server bundle show > $S/bundle.pem
$B/spire-server bundle show -format spiffe > $S/bundle.spiffe.json
echo "bundle: $(python3 -c "import json;d=json.load(open('$S/bundle.spiffe.json'));print([k.get('use') for k in d['keys']])")"

# the agent on the laptop
scp -q "${K[@]}" $B/spire-agent $S/bundle.pem lab@$LAP:/tmp/
ssh "${K[@]}" lab@$LAP "sudo bash -s" <<R
set -e
pkill -x spire-agent || true; sleep 1
rm -rf /opt/aineb-lab/spire-agent; mkdir -p /opt/aineb-lab/spire-agent /run/spire
install -m 0755 /tmp/spire-agent /usr/local/bin/spire-agent; install -m 0644 /tmp/bundle.pem /opt/aineb-lab/spire-agent/bundle.pem
cat > /opt/aineb-lab/spire-agent/agent.conf <<'C'
agent {
  data_dir = "/opt/aineb-lab/spire-agent"
  log_level = "INFO"
  server_address = "10.20.0.10"
  server_port = "8081"
  socket_path = "/run/spire/agent.sock"
  trust_bundle_path = "/opt/aineb-lab/spire-agent/bundle.pem"
  trust_domain = "aineb.lab"
}
plugins {
  NodeAttestor "join_token" { plugin_data {} }
  KeyManager "memory" { plugin_data {} }
  WorkloadAttestor "unix" { plugin_data {} }
}
C
cd /opt/aineb-lab/spire-agent; setsid nohup /usr/local/bin/spire-agent run -config agent.conf -joinToken $TOKEN > agent.log 2>&1 < /dev/null &
for i in \$(seq 1 30); do /usr/local/bin/spire-agent healthcheck -socketPath /run/spire/agent.sock >/dev/null 2>&1 && break; sleep 1; done
/usr/local/bin/spire-agent healthcheck -socketPath /run/spire/agent.sock
R
echo "spire ready"
