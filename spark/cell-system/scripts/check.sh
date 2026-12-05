#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Boot the cell system in QEMU (single PL011/COM1 = transport) and run a spark-gw command against
# it. Usage: scripts/check.sh <out dir> <aarch64|x86_64> <sock|port> <timeout_s> <spark-gw args...>
# `sock` (recommended) = a private Unix socket in a fresh 0700 temp dir; a number = TCP port.
# Prints the gateway's stdout+stderr; leaves QEMU's own log in /tmp/spark-cells-qemu.log
# (SPARK_QEMU_LOG to put it elsewhere). QEMU_ACCEL=kvm: see run-qemu.sh.
set -u
DIR="$1"; ARCH="$2"; PORT="$3"; TMO="$4"; shift 4
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GW="${SPARK_GW:-$ROOT/target-e2e/debug/spark-gw}"
QLOG="${SPARK_QEMU_LOG:-/tmp/spark-cells-qemu.log}"
[ -x "$GW" ] || { echo "[check.sh] no gateway binary $GW (cargo build -p spark-gw, or SPARK_GW=...)" >&2; exit 2; }
[ -f "$DIR/loader.img" ] || { echo "[check.sh] no image in $DIR (make in cell-system/)" >&2; exit 2; }
. "$ROOT/scripts/qemu-lock.sh"   # one QEMU at a time on the shared server; taken before the timeout starts
if [ "$PORT" = sock ]; then
  SOCKDIR="$(mktemp -d)"; chmod 700 "$SOCKDIR"; LINK="$SOCKDIR/link.sock"; ADDR="unix:$LINK"
else
  LINK="$PORT"; ADDR="127.0.0.1:$PORT"
fi
"$(dirname "$0")/run-qemu.sh" "$DIR" "$ARCH" "$LINK" >"$QLOG" 2>&1 &
QPID=$!
sleep 2
"$GW" --cell remote "$ADDR" "$@" &
GPID=$!
END=$(( $(date +%s) + TMO ))
while kill -0 $GPID 2>/dev/null; do
  [ "$(date +%s)" -ge "$END" ] && { echo "[check.sh] TIMEOUT after $TMO s"; kill $GPID 2>/dev/null; break; }
  sleep 1
done
wait $GPID 2>/dev/null; RC=$?
kill $QPID 2>/dev/null; wait $QPID 2>/dev/null
[ "$PORT" = sock ] && rm -rf "$SOCKDIR"
exit $RC
