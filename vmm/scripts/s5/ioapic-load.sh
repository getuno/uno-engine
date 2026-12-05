#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# uno-vmm S5: reproduce the guest's boot panic "IO-APIC + timer doesn't work" under host load.
# The X1 Linux guest (VT-x, QEMU+KVM; built with -DX1_EARLYCON so that the guest's early messages reach
# the serial port before its virtio console exists) boots <runs> times with QEMU pinned to one host core
# that <loops> busy loops share (load 1 + <loops>: the guest and its VMM get ~1/(1+loops) of the core).
# Each boot ends at the welcome line before the login prompt (ok), at the panic (PANIC), or at the timeout (HANG). The guest's
# check_timer lines (..TIMER, ..MP-BIOS bug, Check: ...) are kept: they show a timer test that failed
# and a fallback that worked. Usage:
#   ioapic-load.sh <loader.img> <sel4_32.elf> <disk> <core> <loops> <runs> <timeout s> <log dir> [extra -cpu]
set -u
IMG=$1 KERNEL=$2 DISK=$3 CORE=$4 LOOPS=$5 RUNS=$6 T=$7 OUT=$8 CPU=${9:-host,+vmx}
QEMU=${QEMU:-qemu-system-x86_64}
mkdir -p "$OUT"
pids=""
i=0
while [ "$i" -lt "$LOOPS" ]; do
  taskset -c "$CORE" sh -c 'while :; do :; done' &
  pids="$pids $!"
  i=$((i + 1))
done
trap 'kill $pids 2>/dev/null' EXIT INT TERM
ok=0 panic=0 hang=0
r=1
while [ "$r" -le "$RUNS" ]; do
  log=$OUT/load$LOOPS-run$r.log
  t0=$(date +%s)
  # stdin stays open (a pipe from sleep) so that QEMU's serial on stdio does not see EOF
  sleep "$T" | taskset -c "$CORE" timeout "$T" "$QEMU" -machine pc -accel kvm -cpu "$CPU" -smp 1 -m size=2G \
    -nographic -serial mon:stdio -vga none -kernel "$KERNEL" -initrd "$IMG" \
    -drive "file=$DISK,format=raw,if=none,id=hd" -device virtio-blk-pci,drive=hd,addr=0x3.0 \
    -device virtio-net-pci,netdev=netdev0,addr=0x2.0 -netdev user,id=netdev0 > "$log" 2>&1 &
  q=$!
  res=HANG
  while [ $(( $(date +%s) - t0 )) -lt "$T" ]; do
    if grep -aq "IO-APIC + timer doesn't work" "$log"; then res=PANIC; break; fi
    if grep -aq "Kernel panic" "$log"; then res=PANIC-OTHER; break; fi
    if grep -aq "Welcome to Buildroot" "$log"; then res=OK; break; fi
    sleep 2
  done
  pkill -P $q 2>/dev/null; kill $q 2>/dev/null; pkill -P $$ -x sleep 2>/dev/null  # the stdin pipe too
  wait $q 2>/dev/null
  case $res in OK) ok=$((ok + 1));; PANIC*) panic=$((panic + 1));; *) hang=$((hang + 1));; esac
  timer=$(grep -a -E "\.\.TIMER|MP-BIOS bug|timer doesn.t work|trying to set up timer|\.\.\.\.\. (works|failed)|Kernel panic" "$log" |
          tr -d '\r' | head -6 | tr '\n' '|')
  echo "load $LOOPS run $r: $res after $(( $(date +%s) - t0 )) s  [$timer]"
  r=$((r + 1))
done
echo "IOAPIC-LOAD loops=$LOOPS runs=$RUNS ok=$ok panic=$panic hang=$hang"
