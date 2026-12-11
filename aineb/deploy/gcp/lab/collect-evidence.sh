#!/bin/bash
# Collects the evidence of the GCP test runs into one folder, with secrets redacted, plus a SHA256SUMS manifest.
# Run on aineb-gw as root after the lab drivers. Output: /opt/aineb-lab/evidence.tar.gz (and the folder).
#   - what ran where: VMs, kernels, clocks, image digests, binary hashes, git commit
#   - the trial: ./trial.sh try, container states, gateway metrics and traffic, Prometheus totals, audit checkpoint
#   - the laptop: a fresh aineb-run confinement run (sandbox report and what the agent could reach), host agent view
#   - the lab: driver logs, results JSON, every authority node's log and Raft state listing, both lab gateways'
#     logs and signed audit exports, Redis journals
# Secrets (tokens, passwords) are replaced by <redacted>; secret files and keys are never copied.
set -uo pipefail
E=/opt/aineb-lab/evidence; rm -rf "$E"; mkdir -p "$E"/{meta,trial,laptop,lab}
K=(-i /root/.ssh/aineb_lab -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5)
ssh_() { ssh "${K[@]}" "lab@$1" "sudo bash -c $(printf %q "$2")"; }
C=/opt/aineb/aineb/deploy/compose
. /etc/profile.d/aineb.sh
dc() { (cd $C && docker compose "$@"); }

# ---- meta
{
  echo "collected_at: $(date -u +%FT%TZ)"
  echo "git: $(git -C /opt/aineb log --oneline -1) ($(git -C /opt/aineb rev-parse --abbrev-ref HEAD))"
  echo "aineb-gw: $(uname -r), $(nproc) vCPU, $(free -m | awk '/Mem/{print $2}') MB, zone us-central1-a"
  for h in 10.20.0.11 10.20.0.20 10.20.0.31 10.20.0.32 10.20.0.33; do
    echo "$h: $(ssh_ $h 'echo "$(hostname) $(uname -r) $(nproc) vCPU; $(chronyc -n tracking 2>/dev/null | sed -n "s/^System time *: //p")"' 2>/dev/null)"
  done
} > "$E/meta/environment.txt"
docker image ls --digests --format '{{.Repository}}:{{.Tag}} {{.Digest}} {{.ID}} {{.CreatedAt}}' | grep -E 'aineb|prom|grafana|redis' > "$E/meta/images.txt"
(cd /opt/aineb-lab/bin && sha256sum aineb-*) > "$E/meta/lab-binaries.sha256"

# ---- trial
dc ps --format '{{.Service}}\t{{.Status}}\t{{.Image}}' > "$E/trial/containers.txt"
(cd $C && ./trial.sh try) > "$E/trial/trial-try.txt" 2>&1
GWQ() { dc exec -T gateway sh -c "curl -fsS -H \"Authorization: Bearer \$(cat /secrets/gateway/viewer_token.txt)\" http://127.0.0.1:8444$1"; }
GWQ /v1/metrics > "$E/trial/gateway-metrics.json"
GWQ '/v1/traffic?top=20' > "$E/trial/gateway-traffic.json"
GWQ /v1/metrics/prometheus > "$E/trial/gateway-metrics.prom"
GWQ /audit/checkpoint > "$E/trial/audit-checkpoint.json" 2>/dev/null
GWQ /audit/pubkey > "$E/trial/audit-pubkey.json" 2>/dev/null
for q in 'sum by (decision) (increase(aineb_decisions_total[1h]))' 'sum(increase(aineb_traffic_requests_total[1h]))' 'sum by (agent) (increase(aineb_agent_requests_total[1h]))' 'up'; do
  printf '%s\n' "$q"; curl -s -G http://127.0.0.1:9090/api/v1/query --data-urlencode "query=$q"; echo; echo
done > "$E/trial/prometheus-queries.txt"

# ---- laptop: a fresh confined run (pass minted by the trial's identity key, bound to priya's agent key)
PUB=$(ssh_ 10.20.0.20 'cat /home/priya/agent.pub')
PASS=$(dc run --rm -T --no-deps --entrypoint aineb-tool tools mint --sk /secrets/svc.key --kid 1 --iss aineb-trial --aud gw-trial --tenant trial \
  --agent "spiffe://trial.local/agent/laptop-evidence-$(date +%s)" --human trial:priya --cnf "$PUB" --ttl 120 2>/dev/null)
ssh_ 10.20.0.20 "printf %s '$PASS' > /home/priya/pass.txt; chown priya: /home/priya/pass.txt; chmod 600 /home/priya/pass.txt
  echo \"kernel \$(uname -r)\"; echo '\$ aineb-run --gateway 10.20.0.10:8443 ... -- /home/priya/agent.sh'
  su - priya -c 'aineb-run --gateway 10.20.0.10:8443 --ro /home/priya/agent.key,/home/priya/pass.txt,/home/priya/agent.sh --rw /home/priya/run --report /home/priya/run/report.txt -- /home/priya/agent.sh; echo \"aineb-run exit \$?\"; echo \"--- sandbox report\"; cat ~/run/report.txt'
  echo '--- the agent script'; cat /home/priya/agent.sh
  echo '--- host agent health'; curl -s -H \"Authorization: Bearer \$(cat /etc/aineb-hostd/admin.token)\" http://10.20.0.20:9470/v1/health; echo
  echo '--- host agent scan'; curl -s -H \"Authorization: Bearer \$(cat /etc/aineb-hostd/admin.token)\" http://10.20.0.20:9470/v1/host | head -c 4000; echo" > "$E/laptop/confinement-run.txt" 2>&1
unset PASS

# ---- lab
mkdir -p "$E/lab/logs"; cp /opt/aineb-lab/*.log "$E/lab/logs/" 2>/dev/null   # every driver run, including failed and superseded ones
cp /opt/aineb-lab/lab.log "$E/lab/test1-ra-cluster-driver.log"
cp /opt/aineb-lab/lab2.log "$E/lab/test2-redis-driver.log"
[ -f /opt/aineb-lab/lab2-first-run.log ] && cp /opt/aineb-lab/lab2-first-run.log "$E/lab/test2-redis-driver-first-run.log"
cp /opt/aineb-lab/results/*.json "$E/lab/"
for n in 1 2 3 4; do
  ip=10.20.0.3$n; [ $n = 4 ] && ip=10.21.0.31
  ssh_ $ip 'cat /opt/aineb-lab/ra.log' > "$E/lab/aineb-ra$n.log" 2>&1
  ssh_ $ip 'ls -la /opt/aineb-lab/state; for f in /opt/aineb-lab/state/*; do echo "== $f"; head -c 3000 "$f"; echo; done' > "$E/lab/aineb-ra$n-raft-state.txt" 2>&1
done
for ip in 10.20.0.32 10.20.0.33; do ssh_ $ip 'journalctl -u redis-server --no-pager --since "-3h"' > "$E/lab/redis-$ip.journal" 2>&1; done
W=/opt/aineb-lab/run
for g in gwA:10.20.0.10 gwB:10.20.0.11; do
  n=${g%%:*}; ip=${g##*:}; tok=$(cat $W/secrets-$n/admin_token.txt)
  curl -s -H "Authorization: Bearer $tok" http://$ip:9444/audit/export > "$E/lab/$n-audit-export.json"
  curl -s -H "Authorization: Bearer $tok" http://$ip:9444/audit/pubkey > "$E/lab/$n-audit-pubkey.json"
  # the signed audit files as written to disk (the export above only covers the running process, if any:
  # gateway A is started inside the driver's systemd unit and ends with it)
  mkdir -p "$E/lab/$n-audit-files"
  if [ $ip = 10.20.0.10 ]; then cp /opt/aineb-lab/$n/gw.log "$E/lab/$n-gateway.log"; cp -r /opt/aineb-lab/$n/audit/. "$E/lab/$n-audit-files/"
  else ssh_ $ip "cat /opt/aineb-lab/$n/gw.log" > "$E/lab/$n-gateway.log"; ssh_ $ip "tar -C /opt/aineb-lab/$n/audit -cf - ." | tar -C "$E/lab/$n-audit-files" -xf -; fi
  [ -s "$E/lab/$n-audit-export.json" ] || rm -f "$E/lab/$n-audit-export.json" "$E/lab/$n-audit-pubkey.json"
done

# ---- redact every secret we know of, then check
python3 - "$E" <<'PY'
import os, re, subprocess, sys
E = sys.argv[1]; S = set()
def add(v):
    v = (v or '').strip()
    if len(v) >= 8: S.add(v)
def rd(p):
    try: return open(p).read()
    except Exception: return ''
W = '/opt/aineb-lab/run'
add(rd(f'{W}/ra_admin.txt'))
for n in ('gwA', 'gwB'):
    for f in os.listdir(f'{W}/secrets-{n}') if os.path.isdir(f'{W}/secrets-{n}') else []:
        if f.endswith('.txt'): add(rd(f'{W}/secrets-{n}/{f}'))
env = rd('/opt/aineb/aineb/deploy/compose/.env')
for l in env.splitlines():
    if '=' in l: add(l.split('=', 1)[1])
try:
    for f in ('console_password.txt', 'console_viewer_password.txt', 'ra_admin.txt', 'attack_admin.txt', 'gateway/admin_token.txt', 'gateway/viewer_token.txt'):
        add(subprocess.run(['docker', 'run', '--rm', '-v', 'aineb-trial_aineb-secrets:/s:ro', '--entrypoint', 'cat',
                            subprocess.run("cd /opt/aineb/aineb/deploy/compose && docker compose config --images | grep /aineb: | head -1", shell=True, capture_output=True, text=True).stdout.strip(), f'/s/{f}'],
                           capture_output=True, text=True).stdout)
except Exception as e:
    print('trial secrets not read:', e)
add(rd('/var/lib/aineb-setup/host-token'))
for m in re.finditer(r'lab-redis-[0-9a-f]{16}', rd('/opt/aineb-lab/lab2.log') + rd('/opt/aineb-lab/lab.log')): add(m.group(0))
red = 0
for root, _, files in os.walk(E):
    for f in files:
        p = os.path.join(root, f); t = rd(p); o = t
        for s in S: t = t.replace(s, '<redacted>')
        t = re.sub(r'requirepass \S+|masterauth \S+', lambda m: m.group(0).split()[0] + ' <redacted>', t)
        if t != o: open(p, 'w').write(t); red += 1
bad = [os.path.join(r, f) for r, _, fs in os.walk(E) for f in fs if re.search(r'ya29\.|BEGIN [A-Z ]*PRIVATE KEY', rd(os.path.join(r, f)))]
print(f'{len(S)} known secrets; redacted in {red} files; suspicious files left: {bad}')
PY
(cd "$E" && find . -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS)
tar -C /opt/aineb-lab -czf /opt/aineb-lab/evidence.tar.gz evidence
ls -la /opt/aineb-lab/evidence.tar.gz; du -sh "$E"/*
