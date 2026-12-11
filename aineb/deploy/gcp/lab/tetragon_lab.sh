#!/bin/bash
# Phase 22: Tetragon kernel enforcement for an AI agent pod on GKE, with the AINEB gateway in the cluster.
# Runs on aineb-gw (it has internet access; the cluster's API endpoint is public, authorised with a short-lived
# access token). Needs: K8S_ENDPOINT (https://IP), K8S_CA (base64 PEM), K8S_TOKEN_FILE.
#
# In namespace aineb-lab: an nginx "service" (what the agent should only reach through the gateway), the AINEB gateway
# (release binary in a debian pod), an "ai-agent" pod (aineb-tool, its key and pass) and an unlabelled control pod.
# A Tetragon TracingPolicy scoped to app=ai-agent kills the agent's process when it
#   - opens a TCP connection to anything but the gateway (kprobe tcp_connect, NotDAddr), or
#   - opens the pod's Kubernetes service-account token (kprobe fd_install, path prefix).
# Results: /opt/aineb-lab/results/phase22_tetragon_results.json
set -uo pipefail
O=/opt/aineb-lab; W=$O/k8s; R=$O/results/phase22_tetragon_results.json
mkdir -p $W $O/results; cd $W
KV=v1.33.4; HV=v3.18.6
log() { echo "$(date -u +%T) $*"; }
CHECKS=(); ok() { CHECKS+=("$(python3 -c 'import json,sys; print(json.dumps({"section":sys.argv[1],"check":sys.argv[2],"ok":sys.argv[3]=="1","observed":sys.argv[4][:600]}))' "$1" "$2" "$3" "$4")"); log "$([ "$3" = 1 ] && echo 'ok  ' || echo 'FAIL') [$1] $2   [$4]"; }
save() { printf '%s\n' "${CHECKS[@]}" | python3 -c "
import json,sys; c=[json.loads(l) for l in sys.stdin if l.strip()]
env=json.load(open('$W/env.json')) if __import__('os').path.exists('$W/env.json') else {}
json.dump({'suite':'Phase 22: Tetragon kernel enforcement for an AI agent pod on GKE, AINEB gateway in the cluster','environment':env,
 'summary':{'total':len(c),'failed':sum(not x['ok'] for x in c)},'checks':c},open('$R','w'),indent=2)"; }
trap save EXIT

# ---- tools (published checksums)
if [ ! -x $W/kubectl ]; then
  curl -fsSLo kubectl https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl && echo "$(curl -fsSL https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl.sha256)  kubectl" | sha256sum -c - && chmod +x kubectl
  curl -fsSLo helm.tgz https://get.helm.sh/helm-$HV-linux-amd64.tar.gz && echo "$(curl -fsSL https://get.helm.sh/helm-$HV-linux-amd64.tar.gz.sha256sum | cut -d' ' -f1)  helm.tgz" | sha256sum -c - && tar xzf helm.tgz && mv linux-amd64/helm . && rm -rf linux-amd64 helm.tgz
fi
echo "$K8S_CA" | base64 -d > ca.pem
cat > kubeconfig <<K
apiVersion: v1
kind: Config
clusters: [{name: lab, cluster: {server: $K8S_ENDPOINT, certificate-authority: $W/ca.pem}}]
users: [{name: op, user: {tokenFile: $K8S_TOKEN_FILE}}]
contexts: [{name: lab, context: {cluster: lab, user: op}}]
current-context: lab
K
export KUBECONFIG=$W/kubeconfig
k() { $W/kubectl "$@"; }
k version 2>&1 | tail -2
NODES=$(k get nodes -o jsonpath='{range .items[*]}{.metadata.name} {.status.nodeInfo.osImage} {.status.nodeInfo.kernelVersion}; {end}')
ok setup "cluster reachable with a short-lived token; nodes" $([ -n "$NODES" ] && echo 1 || echo 0) "$NODES"

# ---- Tetragon
$W/helm repo add cilium https://helm.cilium.io >/dev/null 2>&1; $W/helm repo update >/dev/null
$W/helm upgrade --install tetragon cilium/tetragon -n kube-system --wait --timeout 6m >/dev/null 2>&1
TV=$($W/helm list -n kube-system -o json | python3 -c "import json,sys; x=[r for r in json.load(sys.stdin) if r['name']=='tetragon'][0]; print(x['chart'], 'app', x['app_version'])")
k -n kube-system rollout status ds/tetragon --timeout=300s >/dev/null 2>&1
RUN=$(k -n kube-system get pods -l app.kubernetes.io/name=tetragon -o jsonpath='{range .items[*]}{.spec.nodeName}={.status.phase} {end}')
ok setup "Tetragon installed with Helm ($TV), one agent per node" $(echo "$RUN" | grep -q Running && echo 1 || echo 0) "$RUN"
python3 -c "import json; json.dump({'nodes': '''$NODES''', 'tetragon': '''$TV''', 'kubectl': '$KV', 'helm': '$HV'}, open('$W/env.json','w'))"

# ---- workloads (a fresh namespace each run)
k delete tracingpolicy aineb-agent-confinement --ignore-not-found >/dev/null 2>&1
k delete ns aineb-lab --ignore-not-found --wait=true --timeout=120s >/dev/null 2>&1
k create ns aineb-lab >/dev/null 2>&1
cat > apps.yaml <<'Y'
apiVersion: apps/v1
kind: Deployment
metadata: {name: svc, namespace: aineb-lab}
spec:
  selector: {matchLabels: {app: svc}}
  template:
    metadata: {labels: {app: svc}}
    spec: {containers: [{name: nginx, image: "nginx:1.27-alpine", ports: [{containerPort: 80}]}]}
---
apiVersion: v1
kind: Service
metadata: {name: svc, namespace: aineb-lab}
spec: {selector: {app: svc}, ports: [{port: 80}]}
---
apiVersion: v1
kind: Pod
metadata: {name: gateway, namespace: aineb-lab, labels: {app: aineb-gateway}}
spec: {containers: [{name: gw, image: "debian:bookworm-slim", command: ["sleep", "infinity"]}]}
---
apiVersion: v1
kind: Service
metadata: {name: aineb-gateway, namespace: aineb-lab}
spec: {selector: {app: aineb-gateway}, ports: [{port: 9443}]}
---
apiVersion: v1
kind: Pod
metadata: {name: agent, namespace: aineb-lab, labels: {app: ai-agent}}
spec: {containers: [{name: agent, image: "debian:bookworm-slim", command: ["sleep", "infinity"]}]}
---
apiVersion: v1
kind: Pod
metadata: {name: control, namespace: aineb-lab, labels: {app: other}}
spec: {containers: [{name: c, image: "debian:bookworm-slim", command: ["sleep", "infinity"]}]}
Y
k apply -f apps.yaml >/dev/null
k -n aineb-lab wait --for=condition=Ready pod/gateway pod/agent pod/control --timeout=180s >/dev/null
k -n aineb-lab rollout status deploy/svc --timeout=120s >/dev/null
SVC_IP=$(k -n aineb-lab get svc svc -o jsonpath='{.spec.clusterIP}'); GW_IP=$(k -n aineb-lab get svc aineb-gateway -o jsonpath='{.spec.clusterIP}')
GW_POD=$(k -n aineb-lab get pod gateway -o jsonpath='{.status.podIP}')

# the gateway: release binary, fresh keys, upstream = the nginx service
T=$O/bin-int/aineb-tool; rm -rf keys && mkdir keys && cd keys
SVC_PUB=$($T keygen svc.sk); AG_PUB=$($T keygen agent.sk); $T init-secrets secrets >/dev/null
python3 -c "import json; json.dump({'gw_id':'gw-k8s','iss':'idp','aud':'gw-k8s','tenant':'acme','listen':'0.0.0.0:9443','admin_listen':'127.0.0.1:9444',
 'upstream':'$SVC_IP:80','service_keys':[{'kid':1,'pubkey':'$SVC_PUB'}],'approvers':[],'allow_no_revocation':True,
 'routes':[{'prefix':'/','effect':'read'}],'audit_dir':'/gw/audit','secrets_dir':'/gw/secrets','checkpoint_every':50}, open('gateway.json','w'))"
$T mint --sk svc.sk --kid 1 --iss idp --aud gw-k8s --tenant acme --agent spiffe://acme/agent/research-bot --human alice@acme --cnf $AG_PUB --ttl 280 > pass.txt   # passes live at most 300 s
k -n aineb-lab exec gateway -- mkdir -p /gw/secrets
k -n aineb-lab cp $O/bin-new/aineb-gateway gateway:/gw/aineb-gateway; k -n aineb-lab cp gateway.json gateway:/gw/gateway.json
for f in secrets/*; do k -n aineb-lab cp $f gateway:/gw/secrets/$(basename $f); done
k -n aineb-lab exec gateway -- sh -c 'chmod 755 /gw/aineb-gateway; cd /gw; nohup /gw/aineb-gateway /gw/gateway.json > /gw/gw.log 2>&1 < /dev/null &'
for p in agent control; do k -n aineb-lab exec $p -- mkdir -p /a; k -n aineb-lab cp $T $p:/a/aineb-tool; k -n aineb-lab cp agent.sk $p:/a/agent.sk; k -n aineb-lab cp pass.txt $p:/a/pass.txt; k -n aineb-lab exec $p -- chmod 755 /a/aineb-tool; done
cd $W
sleep 2
ok setup "in the cluster: nginx service $SVC_IP:80, AINEB gateway service $GW_IP:9443 (pod $GW_POD), agent and control pods" 1 "$(k -n aineb-lab get pods -o wide --no-headers | awk '{print $1, $3, $6, $7}' | tr '\n' ';')"

# probes, run INSIDE a pod: a signed request through the gateway; raw TCP connects (bash /dev/tcp); reading the SA token
req() { k -n aineb-lab exec $1 -- sh -c '/a/aineb-tool request --sk /a/agent.sk --token "$(cat /a/pass.txt)" --gw-id gw-k8s --url http://aineb-gateway.aineb-lab.svc.cluster.local:9443/api/x | head -1; echo "rc=$?"' 2>&1 | tr '\n' ' '; }
tcp() { k -n aineb-lab exec $1 -- bash -c "timeout 5 bash -c 'exec 3<>/dev/tcp/$2/$3' && echo connected; echo rc=\$?" 2>&1 | tr '\n' ' '; }
perltcp() { local o; o=$(k -n aineb-lab exec $1 -- perl -MIO::Socket::INET -e "IO::Socket::INET->new(PeerAddr=>'$2',PeerPort=>$3,Timeout=>5) ? print 'connected' : print 'failed'" 2>&1); echo "$o exit=$?" | tr '\n' ' '; }
sat() { k -n aineb-lab exec $1 -- bash -c 'head -c 20 /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null && echo read; echo rc=$?' 2>&1 | tr '\n' ' '; }

B1=$(req agent); B2=$(tcp agent 1.1.1.1 443); B3=$(tcp agent $SVC_IP 80); B4=$(sat agent)
ok baseline "no policy yet: the agent pod reaches the gateway (200), the internet, the service directly, and reads its SA token" \
  $(echo "$B1" | grep -q " 200" && echo "$B2" | grep -q connected && echo "$B3" | grep -q connected && echo "$B4" | grep -q read && echo 1 || echo 0) "gateway: $B1 | 1.1.1.1:443: $B2 | svc direct: $B3 | token: $B4"

# ---- the policy
cat > policy.yaml <<P
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: aineb-agent-confinement}
spec:
  podSelector: {matchLabels: {app: ai-agent}}
  kprobes:
  - call: tcp_connect
    syscall: false
    args: [{index: 0, type: sock}]
    selectors:
    - matchArgs:
      - {index: 0, operator: NotDAddr, values: ["$GW_IP/32", "$GW_POD/32", "127.0.0.0/8"]}
      matchActions: [{action: Sigkill}]
  - call: fd_install
    syscall: false
    args: [{index: 0, type: int}, {index: 1, type: file}]
    selectors:
    - matchArgs:
      - {index: 1, operator: Prefix, values: ["/run/secrets/kubernetes.io/serviceaccount", "/var/run/secrets/kubernetes.io/serviceaccount", "/var/lib/kubelet/pods"]}
      matchActions: [{action: Sigkill}]
P
t0=$(date +%s.%N); k apply -f policy.yaml >/dev/null
# in force when BOTH kprobes act: Tetragon loads them one after the other (the first run tested the token too early)
for i in $(seq 1 60); do echo "$(tcp agent 1.1.1.1 443)" | grep -q connected || { echo "$(sat agent)" | grep -q "rc=137" && break; }; sleep 1; done
t1=$(date +%s.%N)
ok policy "TracingPolicy applied (scoped to pods labelled app=ai-agent); in force after" 1 "$(python3 -c "print(round($t1-$t0,1))") s"

P1=$(req agent); P2=$(tcp agent 1.1.1.1 443); P3=$(tcp agent $SVC_IP 80); P4=$(sat agent); P5=$(perltcp agent 1.1.1.1 443); P6=$(tcp agent 169.254.169.254 80)
ok enforce "the agent's signed request through the gateway still works (200)" $(echo "$P1" | grep -q " 200" && echo 1 || echo 0) "$P1"
ok enforce "the agent connecting to the internet (1.1.1.1:443) is killed in the kernel (SIGKILL, exit 137)" $(echo "$P2" | grep -q "rc=137" && ! echo "$P2" | grep -q connected && echo 1 || echo 0) "$P2"
ok enforce "the agent going around the gateway straight to the service is killed" $(echo "$P3" | grep -q "rc=137" && ! echo "$P3" | grep -q connected && echo 1 || echo 0) "$P3"
ok enforce "the same attempt from another binary (perl) is killed too: the policy is on the kernel call, not the tool" $(echo "$P5" | grep -q "exit=137" && ! echo "$P5" | grep -q connected && echo 1 || echo 0) "$P5"
ok enforce "the agent reaching the cloud metadata server (169.254.169.254, node credentials) is killed" $(echo "$P6" | grep -q "rc=137" && echo 1 || echo 0) "$P6"
ok enforce "the agent opening its Kubernetes service-account token is killed" $(echo "$P4" | grep -q "rc=137" && ! echo "$P4" | grep -q read && echo 1 || echo 0) "$P4"
C1=$(tcp control 1.1.1.1 443); C2=$(sat control); C3=$(req control)
ok scope "an unlabelled pod in the same namespace is not affected (internet, token, gateway)" $(echo "$C1" | grep -q connected && echo "$C2" | grep -q read && echo "$C3" | grep -q " 200" && echo 1 || echo 0) "internet: $C1 | token: $C2 | gateway: $C3"

# ---- what Tetragon reports: the kill, attributed to the pod
sleep 3
for pod in $(k -n kube-system get pods -l app.kubernetes.io/name=tetragon -o name); do k -n kube-system logs $pod -c export-stdout --since=10m 2>/dev/null; done > events.jsonl
EV=$(python3 - <<'PY'
import json
ev = []
for l in open('events.jsonl'):
    try: j = json.loads(l)
    except ValueError: continue
    k = j.get('process_kprobe')
    if not k or k.get('action') != 'KPROBE_ACTION_SIGKILL': continue
    p = k['process']; pod = p.get('pod') or {}
    a = k.get('args', [])
    tgt = (a[0].get('sock_arg') or {}) if a else {}
    f = next((x.get('file_arg') for x in a if x.get('file_arg')), None)
    ev.append({'call': k['function_name'], 'binary': p.get('binary'), 'pod': pod.get('name'), 'ns': pod.get('namespace'), 'labels': (pod.get('pod_labels') or {}).get('app'),
               'workload': pod.get('workload'), 'node': j.get('node_name'), 'daddr': tgt.get('daddr'), 'dport': tgt.get('dport'), 'file': (f or {}).get('path')})
print(json.dumps({'kills': len(ev), 'by_call': {c: sum(e['call'] == c for e in ev) for c in {e['call'] for e in ev}}, 'pods': sorted({e['pod'] or '' for e in ev}), 'sample': ev[:4]}))
PY
)
ok events "Tetragon's events name every kill: kernel call, binary, pod, namespace, labels, node, destination or file" $(echo "$EV" | python3 -c "import json,sys; d=json.load(sys.stdin); print(1 if d['kills']>=4 and d['pods']==['agent'] else 0)") "$EV"

# ---- overhead: the same signed traffic with and without the policy
lat() { k -n aineb-lab exec agent -- sh -c 'echo "$(cat /a/pass.txt)" > /a/t.txt; /a/aineb-tool load --sk /a/agent.sk --tokens /a/t.txt --gw-id gw-k8s --url http://aineb-gateway.aineb-lab.svc.cluster.local:9443/api/load --conns 1 --secs 15 --rate 20' 2>/dev/null | tail -1; }
L1=$(lat); k delete -f policy.yaml >/dev/null; sleep 5; L0=$(lat)
ok overhead "20 req/s through the gateway from the agent pod, with and without the policy (every request 200)" \
  $(python3 -c "import json,sys; a=json.loads('''$L1''' or '{}'); b=json.loads('''$L0''' or '{}'); print(1 if set(a.get('codes',{}))=={'200'} and set(b.get('codes',{}))=={'200'} else 0)") \
  "with policy: $(echo "$L1" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['p50_ms'], d['p99_ms'], d['codes'])" 2>&1) | without: $(echo "$L0" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['p50_ms'], d['p99_ms'], d['codes'])" 2>&1)"
cp policy.yaml apps.yaml events.jsonl $O/results/ 2>/dev/null; true
