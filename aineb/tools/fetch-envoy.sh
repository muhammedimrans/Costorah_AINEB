#!/bin/sh
# Real Envoy 1.31.0 for the scanner's and deployer's live checks (tests/scan.rs, tests/deploy.rs).
# Pinned by SHA-256; the download is refused if it does not match.
set -eu
cd "$(dirname "$0")"
mkdir -p envoy
curl -sSL -o envoy/envoy.part https://github.com/envoyproxy/envoy/releases/download/v1.31.0/envoy-1.31.0-linux-x86_64
echo "59c34f2ead46e56f647993324faed008a6910f1606ba34d78e77acf5d3ab89c3  envoy/envoy.part" | sha256sum -c -
mv envoy/envoy.part envoy/envoy && chmod +x envoy/envoy
echo "ok: tools/envoy/envoy"
