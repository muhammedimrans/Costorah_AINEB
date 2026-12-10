#!/bin/sh
# Builds waf/aineb-waf: OWASP Coraza v3.3.3 + OWASP CRS v4 (coraza-coreruleset v4.24.0), Go 1.24.
# go.sum pins every module by hash. golang.org/x modules are fetched from their GitHub mirrors (see the replace
# block in go.mod) because the lab network only reaches GitHub; on a normal network plain `go build` works too.
# Coraza >= 3.4 needs Go 1.25, and coraza-coreruleset >= 4.24.1 uses a directive Coraza 3.3.3 does not parse.
set -eu
cd "$(dirname "$0")"
GOFLAGS=-mod=mod GOPROXY=${GOPROXY:-direct} GOSUMDB=${GOSUMDB:-off} go build -o aineb-waf .
echo "ok: waf/aineb-waf"
