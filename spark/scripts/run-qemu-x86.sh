#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Usage: scripts/run-qemu-x86.sh <build dir with sel4_32.elf + loader.img> [timeout_s] [stop_marker]
# Boots a Microkit x86_64_generic image on QEMU (TCG on Apple Silicon). On a Linux host with
# /dev/kvm: QEMU_ACCEL=kvm runs under VT-x with -cpu host; QEMU_CPU overrides the CPU model either way.
set -u
DIR="$1"; TMO="${2:-30}"; MARK="${3:-}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
. "$ROOT/scripts/qemu-lock.sh"   # one QEMU at a time on the shared server
LOG="$(mktemp "${TMPDIR:-/tmp}/spark-qemu-x86.XXXXXX")"
ACCEL="${QEMU_ACCEL:-tcg}"
if [ "$ACCEL" = kvm ]; then CPU="${QEMU_CPU:-host}"; else CPU="${QEMU_CPU:-qemu64,+fsgsbase,+pdpe1gb,+xsaveopt,+xsave}"; fi
START=$(python3 -c 'import time;print(time.time())')
qemu-system-x86_64 -accel "$ACCEL" -cpu "$CPU" -m "${QEMU_MEM:-1G}" -display none -serial mon:stdio \
  -kernel "$DIR/sel4_32.elf" -initrd "$DIR/loader.img" >"$LOG" 2>&1 </dev/null &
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
python3 -c "print('[run-qemu-x86] host wall time from qemu launch to marker/stop: %.3f s' % ($STOP-$START))"
rm -f "$LOG"
