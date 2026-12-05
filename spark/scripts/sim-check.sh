#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Run a spark-gw suite against the native model of the cell system (spark-cell-sim) through
# `--cell remote`: the wire protocol and the gateway's remote path end to end, without seL4
# (docs/S1D_E2E.md §4). Starts the model on 127.0.0.1, runs the suite, stops the model.
# Usage: scripts/sim-check.sh <selftest|langs|components> <suite args...>
#   SPARK_BIN=<dir with spark-gw and spark-cell-sim>   default target/debug
#   SPARK_SIM_PORT=<port>                              default 0 = any free port
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${SPARK_BIN:-$ROOT/target/debug}"
PORT="${SPARK_SIM_PORT:-0}"
[ -x "$BIN/spark-gw" ] && [ -x "$BIN/spark-cell-sim" ] || { echo "[sim-check] no spark-gw/spark-cell-sim in $BIN (make e2e-tools)" >&2; exit 2; }
LOG="$(mktemp "${TMPDIR:-/tmp}/spark-sim.XXXXXX")"
"$BIN/spark-cell-sim" "127.0.0.1:$PORT" >"$LOG" 2>&1 &
SPID=$!
trap 'kill $SPID 2>/dev/null; wait $SPID 2>/dev/null; rm -f "$LOG"' EXIT
ADDR=
for _ in $(seq 100); do
  ADDR="$(sed -n 's/^spark-cell-sim listening on //p' "$LOG")"
  [ -n "$ADDR" ] && break
  kill -0 $SPID 2>/dev/null || break
  sleep 0.1
done
[ -n "$ADDR" ] || { echo "[sim-check] spark-cell-sim did not start:" >&2; cat "$LOG" >&2; exit 2; }
echo "[sim-check] spark-cell-sim on $ADDR"
"$BIN/spark-gw" --cell remote "$ADDR" "$@"
RC=$?
grep -v '^spark-cell-sim listening' "$LOG" | tail -20 | sed 's/^/[sim] /'
exit $RC
