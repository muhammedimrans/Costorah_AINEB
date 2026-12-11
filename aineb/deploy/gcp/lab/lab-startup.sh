# Startup script for the multi-VM lab VMs (aineb-ra1..3, aineb-gw2); create-lab.sh prepends common.sh.
# The lab driver on aineb-gw reaches these VMs over SSH (user "lab", key in instance metadata) and installs the
# binaries itself; this script only adds the tools the fault tests need.
set -uo pipefail
install_jobd
command -v iptables >/dev/null && command -v chronyc >/dev/null || { apt-get update -q && apt-get install -yq iptables chrony; }
mkdir -p /opt/aineb-lab && chmod 755 /opt/aineb-lab
log "lab VM ready: $(uname -r), $(chronyc -n tracking 2>/dev/null | sed -n 's/^System time *: //p')"
