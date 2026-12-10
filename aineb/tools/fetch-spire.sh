#!/bin/sh
# Real SPIRE 1.11.0 server + agent for the live identity checks (tests/identity.rs). Pinned by SHA-256.
set -eu
cd "$(dirname "$0")"
mkdir -p spire
curl -sSL -o spire/spire.tgz https://github.com/spiffe/spire/releases/download/v1.11.0/spire-1.11.0-linux-amd64-musl.tar.gz
echo "62feda9ba3daa386eabd54792f3b9c21b738555150402c6dac81adbd415042bb  spire/spire.tgz" | sha256sum -c -
tar xzf spire/spire.tgz -C spire && rm -rf spire/bin && mv spire/spire-1.11.0/bin spire/bin && rm -rf spire/spire-1.11.0 spire/spire.tgz
echo "ok: tools/spire/bin"
