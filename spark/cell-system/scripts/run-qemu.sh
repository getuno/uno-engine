#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Boot the Spark cell system in QEMU with its single PL011/COM1 wired to the gateway transport.
# Third arg: a path → private Unix socket (preferred: no other local process can grab the single
# connection first), or a number → TCP port on 127.0.0.1. QEMU waits for the client, then boots.
# Release kernel: the line is binary (spark-proto frames after an 8-byte preamble).
# x86_64 on a Linux host with /dev/kvm: QEMU_ACCEL=kvm runs under VT-x with -cpu host (real
# TSC-deadline timer); QEMU_CPU overrides the CPU model either way. Under TCG the model carries SSE3..SSE4.2:
# x86_64 cell artifacts are compiled for them (spark_deploy::cpu_flags) and the cell refuses to load one otherwise.
set -u
DIR="$1"; ARCH="$2"; PORT="${3:-7000}"
MEM="${QEMU_MEM:-2G}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$ROOT/scripts/host.sh"        # PATH: qemu-system-aarch64 on the Linux build server
. "$ROOT/scripts/qemu-lock.sh"   # one QEMU at a time on the shared server (check.sh already holds it)
ACCEL="${QEMU_ACCEL:-tcg}"
if [ "$ACCEL" = kvm ]; then CPU="${QEMU_CPU:-host}"; else CPU="${QEMU_CPU:-qemu64,+fsgsbase,+pdpe1gb,+xsaveopt,+xsave,+sse3,+ssse3,+sse4.1,+sse4.2}"; fi
case "$PORT" in
  /*) SER="unix:$PORT,server" ;;
  *)  SER="tcp:127.0.0.1:$PORT,server" ;;
esac
if [ "$ARCH" = aarch64 ]; then
  exec qemu-system-aarch64 -machine virt,virtualization=on -accel tcg -cpu cortex-a53 -m size="$MEM" \
    -nographic -display none -serial "$SER" \
    -device loader,file="$DIR/loader.img",addr=0x70000000,cpu-num=0
else
  exec qemu-system-x86_64 -accel "$ACCEL" -cpu "$CPU" -m "$MEM" \
    -display none -serial "$SER" -kernel "$DIR/sel4_32.elf" -initrd "$DIR/loader.img"
fi
