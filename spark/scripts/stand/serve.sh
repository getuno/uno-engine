#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# servecheck (the data service's (6b) check + the edge parts 4-6) on the image of img-build.sh.
# Run INSIDE the stand (the stand passes no env through — put variables inside sh -c):
#   sh scripts/stand/run.sh sh -c "KV_BOOT=22 TIMERS_PREV=21 TAG=serve sh scripts/stand/serve.sh 47"
# Variables: KV_BOOT / TIMERS_PREV (boots so far on this disk, from the previous run's last lines),
#   NOKEEPER=1 (no copy keeper: degrade answers at once with durability node; strict answers 503),
#   KEEPER_ARGS (more flags for the keeper, e.g. "--history --marks --marks-min-mib 1": docs/M6.md),
#   NETCHECK_TIMEOUT (s, default 1800), stand steps: SERVECHECK_KV_QUERY=1, SERVECHECK_U1=1, SERVECHECK_LINE_CUTS=N (servecheck_parts/stand.rs),
#   SERVECHECK_FULL=1 (the restart on the disk SERVECHECK_KV_QUERY filled: servecheck_parts/full.rs),
#   STAND_DATA (data dir: disk, keeper, keys, logs; default ~/.cache/spark-edge-data — a second dir lets two servecheck streams run, each on its own image copy),
#   KEEPER_PORT (8791) and NETCHECK_PORT (41600, takes it..+5): other ports on a shared host (NATIVE=1, no container's own network),
#   NETCHECK_LINK=auto|shared|keys, SPARK_LINK_STREAMS=0, GW_ARGS, SERVECHECK_HOSTFNS (guest wasm), SPARK_GW (servecheck binary).
# Pass: "ALL PASS" in the output; count with  grep -cE '^\s*(\[servecheck\] )?ok +- '
R=$(cd "$(dirname "$0")/../.." && pwd); cd "$R"
D=${STAND_DATA:-$HOME/.cache/spark-edge-data}; T=$D/bin
N=${1:-1}; IMG=${2:-cell-system/out/x86_64_generic-release-net-guardian-store-edge}
mkdir -p $D/logs $D/keeper
if [ "${NOKEEPER:-}" = 1 ]; then sleep 0 & else $T/uno-repl-recv serve --dir $D/keeper --addr 127.0.0.1:${KEEPER_PORT:-8791} --key-file $D/repl/keeper.env ${KEEPER_ARGS:-} > $D/logs/keeper-$N.log 2>&1 & fi
KP=$!
sleep 1
NETCHECK_DISK=$D/disk.img SPARK_GW=${SPARK_GW:-$HOME/.cache/spark-gw-edge-target/debug/examples/servecheck} SPARK_REPL_LOCAL=127.0.0.1:${KEEPER_PORT:-8791} \
  SPARK_WASMTIME_CLI=$PWD/vendor/linux-x86_64/wasmtime-cli/wasmtime-v49.0.2-x86_64-linux/wasmtime \
  FND_OPRUN_CWASM=$D/fnd-oprun-none.cwasm FND_OPRUN_SIGNED=$D/fnd-oprun-none.signed \
  SERVECHECK_TICKET=$(cat $D/repl/ticket-ok) SERVECHECK_TICKET_EXPIRED=$(cat $D/repl/ticket-expired) \
  SERVECHECK_TICKET_WRONG_SPACE=$(cat $D/repl/ticket-wrong-space) SERVECHECK_EXPECT_EDGE=1 SERVECHECK_KV_BOOT=${KV_BOOT:-} SERVECHECK_TIMERS_PREV=${TIMERS_PREV:-} \
  python3 -I cell-system/scripts/netcheck.py gw $IMG --accel ${ACCEL:-tcg} --port ${NETCHECK_PORT:-41600} --timeout ${NETCHECK_TIMEOUT:-1800} ${GW_ARGS:-}
echo "NETCHECK EXIT $?"
kill $KP 2>/dev/null; wait $KP 2>/dev/null
[ "${NOKEEPER:-}" = 1 ] || { $T/uno-repl-recv status --dir $D/keeper; $T/uno-repl-recv verify --dir $D/keeper --stream fnd-node; }
cp $IMG/netcheck-gw/serial.log $D/logs/serial-${TAG:-serve}-$N.log 2>/dev/null
echo "RUN DONE"
