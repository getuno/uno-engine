#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Usage: scripts/run-qemu.sh <out dir> <aarch64|x86_64> [timeout_s] [stop_marker]
# Boots the cells image in QEMU (TCG), prints serial output; stops at the marker, at
# "CELLMGR FATAL", or after the timeout. Faults are expected output here, not a stop reason.
# x86_64 on a Linux host with /dev/kvm: QEMU_ACCEL=kvm runs under VT-x with -cpu host (real
# TSC-deadline timer); QEMU_CPU overrides the CPU model either way.
set -u
DIR="$1"; ARCH="$2"; TMO="${3:-120}"; MARK="${4:-CELLS SPIKE DONE}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$ROOT/scripts/host.sh"        # PATH: qemu-system-aarch64 on the Linux build server
. "$ROOT/scripts/qemu-lock.sh"   # one QEMU at a time on the shared server
LOG="$(mktemp "${TMPDIR:-/tmp}/cells-qemu.XXXXXX")"
ACCEL="${QEMU_ACCEL:-tcg}"
if [ "$ACCEL" = kvm ]; then CPU="${QEMU_CPU:-host}"; else CPU="${QEMU_CPU:-qemu64,+fsgsbase,+pdpe1gb,+xsaveopt,+xsave}"; fi
START=$(python3 -c 'import time;print(time.time())')
if [ "$ARCH" = aarch64 ]; then
  qemu-system-aarch64 -machine virt,virtualization=on -accel tcg -cpu cortex-a53 -m size=2G \
    -serial mon:stdio -nographic -display none \
    -device loader,file="$DIR/loader.img",addr=0x70000000,cpu-num=0 >"$LOG" 2>&1 </dev/null &
else
  qemu-system-x86_64 -accel "$ACCEL" -cpu "$CPU" -m 2G -display none \
    -serial mon:stdio -kernel "$DIR/sel4_32.elf" -initrd "$DIR/loader.img" >"$LOG" 2>&1 </dev/null &
fi
QPID=$!
END=$(( $(date +%s) + TMO ))
while kill -0 $QPID 2>/dev/null; do
  if grep -q -E -- "$MARK|CELLMGR FATAL|PANIC|panicked|MON\|ERROR" "$LOG"; then sleep 0.3; break; fi
  [ "$(date +%s)" -ge "$END" ] && { echo "[run-qemu] TIMEOUT after $TMO s"; break; }
  sleep 0.1
done
STOP=$(python3 -c 'import time;print(time.time())')
kill $QPID 2>/dev/null; wait $QPID 2>/dev/null
cat "$LOG"
python3 -c "print('[run-qemu] host wall time: %.2f s' % ($STOP-$START))"
rm -f "$LOG"
