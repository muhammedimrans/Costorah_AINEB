#!/bin/bash
# v2 projects end to end: starts a gateway with projects turned on, the identity service, aineb-projects and two consoles (password sign-in,
# each password named as a person) on loopback, all under $E2E_DIR. Then: node e2e-projects.cjs. Stop: projects.sh stop
#   lead@acme.test   company admin      console :18080, administrator password
#   priya@acme.test  requests, owns    console :18081, administrator password
#   sam@acme.test    second admin       console :18081, read-only password (the projects service decides, not the role)
set -euo pipefail
: "${E2E_DIR:?set E2E_DIR}" "${AINEB_BIN:?set AINEB_BIN (the folder with aineb-gateway, aineb-projects, aineb-tool)}"
L=$E2E_DIR; T=$AINEB_BIN; HERE=$(cd "$(dirname "$0")/.." && pwd)
if [ "${1:-}" = stop ]; then for f in gw ids svc conA conB; do [ -f "$L/$f.pid" ] && kill "$(cat "$L/$f.pid")" 2>/dev/null || true; rm -f "$L/$f.pid"; done; exit 0; fi
rm -rf "$L"/gw "$L"/ids "$L"/svc "$L"/con "$L"/shots; mkdir -p "$L"/gw/secrets "$L"/gw/audit "$L"/gw/projects "$L"/ids "$L"/svc/state "$L"/con
"$T"/aineb-tool init-secrets "$L"/gw/secrets >/dev/null
SKP=$("$T"/aineb-tool keygen "$L"/svc/idsvc.key)
RP=$("$T"/aineb-tool keygen "$L"/svc/release.key)
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$L"/svc/console_token.txt
# the identity service (M4): passes for a project's agents only for its members. Stand-in issuer and SPIFFE keys.
"$T"/aineb-tool keygen "$L"/ids/signing.key >/dev/null
head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$L"/ids/admin_token.txt
node -e '
const c = require("crypto"), fs = require("fs"), d = process.argv[1];
const rsa = c.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "jwk" });
const ec = c.generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "jwk" });
fs.writeFileSync(d + "/idp.json", JSON.stringify({ keys: [{ ...rsa, kid: "e1", use: "sig", alg: "RS256" }] }));
fs.writeFileSync(d + "/bundle.json", JSON.stringify({ keys: [{ ...ec, kid: "s1", use: "jwt-svid" }] }));' "$L"/ids
cat > "$L"/ids/idsvc.json <<J
{"iss":"aineb-idsvc","aud":"gw.lab","kid":1,"signing_key_file":"$L/ids/signing.key","listen":"127.0.0.1:17440",
 "human_issuers":[{"name":"lab","issuer":"https://idp.lab.test/v2.0","audience":"api://aineb","algs":["RS256"],"keys":{"file":"$L/ids/idp.json"},"subject_claim":"oid","required_scope":"agent.delegate"}],
 "spiffe":{"trust_domain":"acme","audience":"aineb-idsvc","bundle":{"file":"$L/ids/bundle.json"}},"grants":[],
 "management":{"admin_listen":"127.0.0.1:17441","admin_token_file":"$L/ids/admin_token.txt","grants_file":"$L/ids/grants.json","groups_claims":{"lab":"groups"}},
 "projects":{"release_pubkey":"RELPUB","table_file":"$L/ids/table.json","tenant":"acme"}}
J
cat > "$L"/gw/gateway.json <<J
{"gw_id":"gw-a","iss":"idp.lab","aud":"gw.lab","tenant":"acme","listen":"127.0.0.1:18443","admin_listen":"127.0.0.1:18444",
 "upstream":"127.0.0.1:19000","service_keys":[{"kid":1,"pubkey":"$SKP"}],"allow_no_revocation":true,"routes":[],
 "audit_dir":"$L/gw/audit","secrets_dir":"$L/gw/secrets","checkpoint_every":5,"verbose_errors":true,
 "projects":{"release_pubkey":"$RP","state_dir":"$L/gw/projects","baseline":{}}}
J
cat > "$L"/svc/projects.json <<J
{"listen":"127.0.0.1:17300","state_dir":"$L/svc/state","console_token_file":"$L/svc/console_token.txt",
 "company_admins":["lead@acme.test"],"max_admins":2,"agent_prefix_root":"spiffe://acme/agent/","baseline":{},
 "release_key_file":"$L/svc/release.key","gateways":[{"name":"gw-a","url":"http://127.0.0.1:18444","token_file":"$L/gw/secrets/admin_token.txt"}],
 "push_interval_secs":3,"idsvc":{"url":"http://127.0.0.1:17441","token_file":"$L/ids/admin_token.txt"}}
J
sed -i "s/RELPUB/$RP/" "$L"/ids/idsvc.json
echo lead-password-1 > "$L"/con/a.pw; echo priya-password-1 > "$L"/con/b.pw; echo sam-password-12 > "$L"/con/b.vpw
"$T"/aineb-gateway "$L"/gw/gateway.json > "$L"/gw.log 2>&1 & echo $! > "$L"/gw.pid
"$T"/aineb-idsvc "$L"/ids/idsvc.json > "$L"/ids.log 2>&1 & echo $! > "$L"/ids.pid
"$T"/aineb-projects "$L"/svc/projects.json > "$L"/svc.log 2>&1 & echo $! > "$L"/svc.pid
GWS="[{\"name\":\"gw-a\",\"url\":\"http://127.0.0.1:18444\",\"token_file\":\"$L/gw/secrets/admin_token.txt\"}]"
cd "$HERE"
CONSOLE_LISTEN=127.0.0.1:18080 CONSOLE_PASSWORD_FILE=$L/con/a.pw CONSOLE_GATEWAYS=$GWS \
  CONSOLE_PROJECTS="{\"url\":\"http://127.0.0.1:17300\",\"token_file\":\"$L/svc/console_token.txt\",\"password_actors\":{\"admin\":\"lead@acme.test\"}}" \
  node --import tsx server/main.ts > "$L"/conA.log 2>&1 & echo $! > "$L"/conA.pid
CONSOLE_LISTEN=127.0.0.1:18081 CONSOLE_PASSWORD_FILE=$L/con/b.pw CONSOLE_VIEWER_PASSWORD_FILE=$L/con/b.vpw CONSOLE_GATEWAYS=$GWS \
  CONSOLE_PROJECTS="{\"url\":\"http://127.0.0.1:17300\",\"token_file\":\"$L/svc/console_token.txt\",\"password_actors\":{\"admin\":\"priya@acme.test\",\"viewer\":\"sam@acme.test\"}}" \
  node --import tsx server/main.ts > "$L"/conB.log 2>&1 & echo $! > "$L"/conB.pid
for i in $(seq 1 60); do curl -sf -o /dev/null http://127.0.0.1:18080/api/auth/options && curl -sf -o /dev/null http://127.0.0.1:18081/api/auth/options && exit 0; sleep 0.25; done
echo "the consoles did not start; see $L/*.log" >&2; exit 1
