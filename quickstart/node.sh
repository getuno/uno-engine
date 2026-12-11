#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs inside the `make up` container (quickstart/up.sh starts it): builds the engine, boots it on
# seL4 in QEMU and puts the app front in front of it. Steps (each logs to spark/build/up/<step>.log):
#   1 toolchains   spark/scripts/setup-linux.sh --core and spark/crates/spark-builder/setup-tools.sh
#   2 kernel       the patched seL4 + Microkit SDK (spark/cells/scripts/make-sdk.sh), once per patch set
#   3 node image   make sel4-image ARCH=x86_64 LINK=net: the cell manager, the broker with its TCP link
#                  through an emulated Intel NIC, the network console; TEST signing key in build/sign
#   4 front        spark-serve (crates/spark-serve): HTTP on port 8787, builds apps, sends them over the link
#   5 boot         the image in QEMU (KVM if /dev/kvm is usable, else TCG) via cell-system/scripts/netcheck.py hold
#   6 ready        spark-serve with SPARK_CELL=link:...: every app runs in a cell on the seL4 node, never
#                  in this process (no fallback is configured: if the node is away, apps answer 503)
# Then it stays up until the container is stopped (make down).
set -uo pipefail
cd /src/spark || exit 1
L=/src/spark/build/up; mkdir -p "$L"
W=/tmp/up; mkdir -p "$W"
PORT=41500
OUT=cell-system/out/x86_64_generic-release-net
JOBS=${JOBS:-$(nproc)}
export CARGO_BUILD_JOBS=$JOBS PATH="$HOME/.cargo/bin:$PATH"
t0=$(date +%s)
say() { printf '[up] %4ss  %s\n' "$(( $(date +%s) - t0 ))" "$*"; }
step() { # <name> <command...>: run, log, stop the container with the log's tail on failure
  local n=$1; shift
  if ! "$@" > "$L/$n.log" 2>&1; then
    say "FAILED: $n (spark/build/up/$n.log):"; tail -25 "$L/$n.log" | sed 's/^/    /'; exit 1
  fi
}

say "1/6 toolchains (pinned downloads, once)"
step setup scripts/setup-linux.sh --core
step tools crates/spark-builder/setup-tools.sh "$HOME/.cache/spark-tools"

say "2/6 seL4 kernel and Microkit SDK with our patches"
SDK=$(ROOT=$(pwd); . scripts/host.sh; echo "$SPARK_CELLS_VENDOR/sdk/microkit-sdk-2.3.1-cells")
want=$(cat cells/patches/*.patch cells/scripts/make-sdk.sh | shasum -a 256 | cut -d' ' -f1)
if [ "$(cat "$SDK/.spark-built-from" 2>/dev/null)" != "$want" ]; then
  step sdk nice -n 10 cells/scripts/make-sdk.sh
else
  say "    up to date"
fi

say "3/6 the node image (x86_64, network link)"
step image nice -n 10 make sel4-image ARCH=x86_64 LINK=net NETCHECK_PORT=$PORT

say "4/6 the app front (spark-serve)"
step front nice -n 10 cargo build --release -p spark-serve
BIN=$(pwd)/target/release/spark-serve

ACCEL=tcg
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ACCEL=kvm; fi
say "5/6 booting seL4 in QEMU ($ACCEL)"
# netcheck.py's own lock (one QEMU at a time) is for shared build servers; this container has its own
export SPARK_QEMU_LOCK=$W/qemu.lock NETCHECK_FWD_ADDR=127.0.0.1
python3 -I cell-system/scripts/netcheck.py hold "$OUT" --accel "$ACCEL" --port $PORT --timeout 2000000000 > "$L/qemu.log" 2>&1 &
qpid=$!
for _ in $(seq 1 600); do
  grep -q 'NODE UP' "$L/qemu.log" && break
  kill -0 $qpid 2>/dev/null || { say "FAILED: QEMU (spark/build/up/qemu.log):"; tail -25 "$L/qemu.log" | sed 's/^/    /'; exit 1; }
  sleep 1
done
grep -q 'NODE UP' "$L/qemu.log" || { say "FAILED: the node did not come up in 10 min (spark/build/up/qemu.log)"; exit 1; }
say "    $(grep -o 'NODE UP after [0-9.]* s' "$L/qemu.log"): the broker listens; serial console in $OUT/netcheck-hold/"

say "6/6 starting the front on :8787, apps run on the seL4 node"
. crates/spark-builder/env-local.sh
export SPARK_TOOLS_PREFIX="$HOME/.cache/spark-tools"
export SPARK_DOMAIN=spark.localhost SPARK_LISTEN=0.0.0.0:8787 SPARK_STATE_DIR=$W/state SPARK_ACCESS_FILE=$W/access.conf
# the builder's work directory keeps the shared JS/Python runtimes it compiled: the next `make up` reuses them
export SPARK_ALLOW_TEST_KEYS=1 SPARK_KV=memory SPARK_BUILDER=preview SPARK_BUILD_DIR=$HOME/.cache/uno-engine-builds
export SPARK_SIGN_KEY=$(pwd)/build/sign/test-signing.key SPARK_TOOLS_ROOT=$(pwd)
export SPARK_CELL=link:127.0.0.1:$PORT SPARK_LINK_KEY=$(pwd)/$OUT/link.key
: > "$SPARK_ACCESS_FILE"
# one local account on the largest plan: TCG is slow, and the plan's CPU limit counts emulated time
(umask 077; "$BIN" token --account 1 --apps 10 --plan max --label you --append "$SPARK_ACCESS_FILE" > $W/token 2>> "$L/front.log") \
  || { say "FAILED: token (spark/build/up/front.log)"; exit 1; }
"$BIN" run > "$L/serve.log" 2>&1 &
spid=$!
for _ in $(seq 1 120); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: api.spark.localhost' http://127.0.0.1:8787/healthz)" = 200 ] && break
  kill -0 $spid 2>/dev/null || { say "FAILED: spark-serve (spark/build/up/serve.log):"; tail -25 "$L/serve.log" | sed 's/^/    /'; exit 1; }
  sleep 1
done
say "READY"
trap 'kill $spid 2>/dev/null; kill $qpid 2>/dev/null; wait' TERM INT
wait -n $spid $qpid
say "stopped: $(kill -0 $qpid 2>/dev/null && echo 'the front exited (spark/build/up/serve.log)' || echo 'QEMU exited (spark/build/up/qemu.log)')"
kill $spid $qpid 2>/dev/null; wait
exit 1
