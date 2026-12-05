#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Usage: scripts/run-qemu.sh <loader.img> [timeout_s] [stop_marker] [extra qemu args...]
# Boots a Microkit image on QEMU virt (aarch64), prints serial output with host timestamps,
# stops when stop_marker appears in the output or after timeout_s.
set -u
IMG="$1"; TMO="${2:-20}"; MARK="${3:-}"; shift 3 2>/dev/null || shift $#
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
. "$ROOT/scripts/host.sh"        # PATH: qemu-system-aarch64 on the Linux build server
. "$ROOT/scripts/qemu-lock.sh"   # one QEMU at a time on the shared server
LOG="$(mktemp "${TMPDIR:-/tmp}/spark-qemu.XXXXXX")"
MACHINE="${QEMU_MACHINE:-virt,virtualization=on}"
CPU="${QEMU_CPU:-cortex-a53}"
ACCEL="${QEMU_ACCEL:-tcg}"
MEM="${QEMU_MEM:-2G}"
START=$(python3 -c 'import time;print(time.time())')
qemu-system-aarch64 -machine "$MACHINE" -accel "$ACCEL" -cpu "$CPU" -m size="$MEM" \
  -serial mon:stdio -nographic -display none \
  -device loader,file="$IMG",addr=0x70000000,cpu-num=0 "$@" >"$LOG" 2>&1 </dev/null &
QPID=$!
END=$(( $(date +%s) + TMO ))
while kill -0 $QPID 2>/dev/null; do
  if { [ -n "$MARK" ] && grep -q -- "$MARK" "$LOG"; } || grep -q -E "PANIC|MON\|ERROR|FAULT" "$LOG"; then
    STOP=$(python3 -c 'import time;print(time.time())'); sleep 0.3; break
  fi
  [ "$(date +%s)" -ge "$END" ] && break
  sleep 0.05
done
STOP="${STOP:-$(python3 -c 'import time;print(time.time())')}"
kill $QPID 2>/dev/null; wait $QPID 2>/dev/null
cat "$LOG"
python3 -c "print('[run-qemu] host wall time from qemu launch to marker/stop: %.3f s' % ($STOP-$START))"
rm -f "$LOG"
