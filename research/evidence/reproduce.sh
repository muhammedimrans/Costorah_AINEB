#!/usr/bin/env bash
# One command that rebuilds the AINEB reference implementation and re-runs every suite behind the published numbers.
#
#   evidence/reproduce.sh              build + all Rust test suites + both real-binary smoke tests, then compare
#   evidence/reproduce.sh --kernel     also the eBPF kernel suites (needs root, Linux 6.x, cgroup v2, clang, libbpf)
#   evidence/reproduce.sh --mutants    also the mutation sweep (deliberately breaks the code; about 1 minute per mutant)
#   evidence/reproduce.sh --multihost  also the phase 17 emulated multi-host lab (root, iproute2, nftables; about 7 minutes)
#   evidence/reproduce.sh --zip PATH   test a different package (default: phase17/aineb-token.zip, hash-checked)
#
# Phase 14 also builds the phase 13 package (phase13/aineb-token.zip) so the compatibility suite can run phase 13
# binaries next to the new code, and runs aineb-run confinement checks (needs Linux with Landlock ABI >= 6).
# Phase 17 --multihost also builds the phase 14 package for the rolling-upgrade scenario.
#
# Phase 13 suites also need real tools, fetched from GitHub and pinned by SHA-256: Envoy 1.31.0, SPIRE 1.11.0,
# and the Coraza WAF sidecar built with Go 1.24 (tools/fetch-envoy.sh, tools/fetch-spire.sh, waf/build.sh in the package).
#
# Fresh result files land in <work dir>/aineb-token/results/ and are compared with evidence/results/.
# Exit code 0 means every re-run file reproduced: same checks present, none failing.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
ZIP="$REPO/phase17/aineb-token.zip"
P13ZIP="$REPO/phase13/aineb-token.zip"
P14ZIP="$REPO/phase14/aineb-token.zip"
WORK="${TMPDIR:-/tmp}/aineb-reproduce"
KERNEL=0; MUTANTS=0; MULTIHOST=0; CUSTOM_ZIP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --kernel) KERNEL=1 ;;
    --mutants) MUTANTS=1 ;;
    --multihost) MULTIHOST=1 ;;
    --zip) ZIP=$(cd "$(dirname "$2")" && pwd)/$(basename "$2"); CUSTOM_ZIP=1; shift ;;
    --work) WORK="$2"; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

step() { printf '\n== %s\n' "$*"; }
die() { echo "ERROR: $*" >&2; exit 1; }

step "1/6 check tools"
missing=()
for t in cargo cc python3 unzip redis-server redis-cli openssl go curl; do command -v "$t" >/dev/null || missing+=("$t"); done
[ ${#missing[@]} -eq 0 ] || die "missing tools: ${missing[*]} (Redis, openssl and Go are required: without them those suites report SKIPPED, not passed)"
command -v cmake >/dev/null || echo "note: cmake not found; the aws-lc-rs crypto backend may need it to build"
cargo --version; python3 --version; redis-server --version | head -1; openssl version; go version

step "2/6 verify the package"
if [ "$CUSTOM_ZIP" -eq 0 ]; then
  for z in phase17/aineb-token.zip phase14/aineb-token.zip phase13/aineb-token.zip; do
    want=$(awk -v f="$z" '$2==f{print $1}' "$HERE/SHA256SUMS")
    got=$(sha256sum "$REPO/$z" | awk '{print $1}')
    [ "$want" = "$got" ] || die "$z hash $got does not match SHA256SUMS ($want)"
    echo "sha256 ok: $z $got"
  done
else
  echo "custom package, hash not checked: $ZIP"
fi

step "3/6 unpack into $WORK"
rm -rf "$WORK"; mkdir -p "$WORK"
unzip -q "$ZIP" -d "$WORK"
SRC="$WORK/aineb-token"
[ -f "$SRC/Cargo.toml" ] || die "package does not contain aineb-token/Cargo.toml"
# The kernel scripts were written for the lab VM and write to a fixed path; point them at this copy.
grep -rl '/home/claude/aineb-token' "$SRC" 2>/dev/null | xargs -r sed -i "s#/home/claude/aineb-token#$SRC#g"
step "3b/6 fetch Envoy and SPIRE (sha256-pinned) and build the WAF sidecar"
sh "$SRC/tools/fetch-envoy.sh" && sh "$SRC/tools/fetch-spire.sh" && sh "$SRC/waf/build.sh" || die "could not fetch or build the phase 13 tools (needs GitHub access and Go 1.24)"
step "3c/6 build the phase 13 binaries (for the compatibility suite)"
mkdir -p "$WORK/p13" && unzip -q "$P13ZIP" -d "$WORK/p13"
(cd "$WORK/p13/aineb-token" && CARGO_TARGET_DIR="$WORK/p13/target" cargo build --bins 2>&1 | tail -1)
export AINEB_P13_BIN_DIR="$WORK/p13/target/debug"
if [ "$MULTIHOST" -eq 1 ]; then
  step "3d/6 build the phase 14 binaries (rolling upgrade in the multi-host lab)"
  mkdir -p "$WORK/p14" && unzip -q "$P14ZIP" -d "$WORK/p14"
  (cd "$WORK/p14/aineb-token" && CARGO_TARGET_DIR="$WORK/p14/target" cargo build --release --bins 2>&1 | tail -1)
  export AINEB_P14_BIN_DIR="$WORK/p14/target/release"
fi
STARTED=$(date +%s)
sleep 1   # result files written by this run are strictly newer than STARTED

step "4/6 build and run the Rust suites (phases 7-17; the multi-host lab only with --multihost)"
cd "$SRC"
cargo build --release 2>&1 | tail -3
cargo test --release --no-fail-fast -- --test-threads=1 --skip phase17_multihost 2>&1 | tee "$WORK/cargo-test.log" | grep -E '^test result|FAILED|panicked' || true
if [ "$MULTIHOST" -eq 1 ]; then
  [ "$(id -u)" -eq 0 ] || die "--multihost needs root (network namespaces, nftables)"
  cargo test --release --test p17_multihost -- --nocapture 2>&1 | tee -a "$WORK/cargo-test.log" | grep -E '^\[|^test result' || true
fi
grep -q 'FAILED\|error\[' "$WORK/cargo-test.log" && echo "WARNING: cargo test reported failures; see $WORK/cargo-test.log"

step "5/6 real-binary smoke tests"
python3 demo/smoke.py > "$WORK/smoke.log" 2>&1 || echo "WARNING: demo/smoke.py failed; see $WORK/smoke.log"
tail -1 "$WORK/smoke.log"
python3 demo/ha_smoke.py > "$WORK/ha_smoke.log" 2>&1 || echo "WARNING: demo/ha_smoke.py failed; see $WORK/ha_smoke.log"
tail -1 "$WORK/ha_smoke.log"

if [ "$KERNEL" -eq 1 ]; then
  step "kernel suites (root)"
  [ "$(id -u)" -eq 0 ] || die "--kernel needs root"
  mountpoint -q /mnt/cg2 || { mkdir -p /mnt/cg2; mount -t cgroup2 none /mnt/cg2; }
  (cd kernel-rig && python3 rig.py) > "$WORK/kernel-rig.log" 2>&1 || echo "WARNING: kernel-rig failed; see $WORK/kernel-rig.log"
  (cd kernel-bypass && sh build.sh && python3 bypass_rig.py && python3 v6_mut.py && python3 run_mem.py) > "$WORK/kernel-bypass.log" 2>&1 \
    || echo "WARNING: kernel-bypass failed; see $WORK/kernel-bypass.log"
fi

if [ "$MUTANTS" -eq 1 ]; then
  step "mutation sweep"
  python3 "$SRC/tools/mutation/run_mutants_p14.py" --src "$SRC" --out "$SRC/results/mutation_p14_rerun.json" | tee "$WORK/mutants.log"
  python3 "$SRC/tools/mutation/run_mutants_p14.py" --src "$SRC" --legacy "$HERE/mutation/run_mutants.py" --legacy-files all --out "$SRC/results/mutation_p13_on_p14_rerun.json" | tee -a "$WORK/mutants.log"
  python3 "$SRC/tools/mutation/run_mutants_p17.py" --src "$SRC" --out "$SRC/results/mutation_p17_rerun.json" | tee -a "$WORK/mutants.log"
fi

step "6/6 compare with evidence/results"
RERUN=""
[ "$KERNEL" -eq 1 ] && RERUN="$RERUN --kernel"
[ "$MULTIHOST" -eq 1 ] && RERUN="$RERUN --multihost"
python3 "$HERE/compare.py" "$HERE/results" "$SRC/results" "$STARTED" $RERUN
