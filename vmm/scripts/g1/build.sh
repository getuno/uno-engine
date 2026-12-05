#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# G1 microbenchmarks: build the kernel and the benchmark root task (g1/bench.c) into build/g1.
#   kernel  seL4 16.0.0 + Spark's kernel patches (../spark/cells/patches) + kernel-patches/svm, configured like the X1
#           kernel (Microkit 2.3.1's x86_64_generic_vtx: MCS, KernelVTX, 64-bit guests, no SVM);
#           with <nodes> > 1 also -DKernelMaxNumNodes=<nodes> (SMP, one big kernel lock)
#   image   g1/bench.c + g1/guest.S, a plain seL4 root task (no Microkit), linked like tests/svm
#           + kernel-patches/vtx (fixes of the VT-x path found by this stream). G1_VTXFIX=0 leaves
#           them out (variant suffix -nofix), to show what they fix.
#           + kernel-patches/mcs (MCS budget timer). G1_MCSFIX=0 leaves it out (suffix -nomcsfix).
#           G1_VTX_SKIP=0008,0010 leaves out those kernel-patches/vtx (suffix -skip0008-0010): a kernel
#           without one fix, to show that the self-check notices (scripts/vtx/mutants.sh)
#   G1_CFLAGS  extra compiler flags for the benchmark (e.g. -DG1_MCS_N=500: longer budget runs)
# Usage: build.sh [release|debug] [nodes]      (default: release 1)
# Output: build/g1/kernel-<variant>/sel4_32.elf and build/g1/g1bench-<variant>.elf,
#         variant = <config>[-smp<nodes>][-nofix][-nomcsfix][-dl][-x<patch>][-kopts]
set -eu
CFG=${1:-release}
NODES=${2:-1}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
W=$ROOT/build/g1
VAR=$CFG
# A root CNode of 2^19 slots (the X1 kernel: 2^17): the dirty-log measurement maps 1 GiB of
# guest memory as 262144 frames of 4 KiB, one capability each.
KOPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=OFF -DKernelRootCNodeSizeBits=19"
# SMP as Microkit's smp-<config> boards do it: the domain scheduler is not supported with SMP
# (KernelMaxNumNodes silently stays 1 unless KernelNumDomains is 1).
if [ "$NODES" != 1 ]; then VAR=$CFG-smp$NODES; KOPTS="$KOPTS -DKernelMaxNumNodes=$NODES -DKernelNumDomains=1"; fi
VTXFIX=${G1_VTXFIX:-1}
[ "$VTXFIX" = 1 ] || VAR=$VAR-nofix
SKIP=${G1_VTX_SKIP:-}
[ -z "$SKIP" ] || VAR=$VAR-skip$(echo "$SKIP" | tr , -)  # no commas: QEMU options split on them
# vtx/0018 amends vtx/0012: leaving out 0012 leaves out 0018 too (the variant name stays -skip0012)
case ",$SKIP," in *,0012,*) SKIP=$SKIP,0018;; esac
# G1_SVM_SKIP=0013 leaves out those kernel-patches/svm (suffix -skipsvm0013; scripts/vtx/mutants.sh)
SVMSKIP=${G1_SVM_SKIP:-}
[ -z "$SVMSKIP" ] || VAR=$VAR-skipsvm$(echo "$SVMSKIP" | tr , -)
KPATCH_SKIP=$(for n in $(echo "$SVMSKIP" | tr , ' '); do printf 'svm/%s ' "$n"; done)
export KPATCH_SKIP
# kernel-patches/mcs (the timer that ends an MCS budget): G1_MCSFIX=0 leaves it out (variant
# suffix -nomcsfix), to show what it changes.
MCSFIX=${G1_MCSFIX:-1}
[ "$MCSFIX" = 1 ] || VAR=$VAR-nomcsfix
# G1_DEADLINE=1: the kernel with KernelX86VTXDeadline (kernel-patches/vtx/0013, VMEnter with a
# deadline; variant suffix -dl); the benchmark then runs its self-check DL (selfcheck_dl).
if [ "${G1_DEADLINE:-0}" = 1 ]; then VAR=$VAR-dl; KOPTS="$KOPTS -DKernelX86VTXDeadline=ON"; fi
# G1_KPATCH_EXTRA=<file.patch ...>: kernel patches applied after all the others, e.g. a mutant of
# tests/vtx/dl-mutants (variant suffix -x<name of the first one without .patch>)
EXTRA=${G1_KPATCH_EXTRA:-}
if [ -n "$EXTRA" ]; then set -- $EXTRA; VAR=$VAR-x$(basename "$1" .patch); fi
# G1_KOPTS: extra kernel cmake options for an experiment (variant suffix -kopts), e.g.
# G1_KOPTS=-DKernelWcetScale=5
if [ -n "${G1_KOPTS:-}" ]; then VAR=$VAR-kopts; KOPTS="$KOPTS $G1_KOPTS"; fi
K=$W/kernel-$VAR
OUT=$W/g1bench-$VAR.elf
if [ "$(uname -s)" = Linux ]; then X86_CROSS=${X86_CROSS:-x86_64-linux-gnu-}; else X86_CROSS=${X86_CROSS:-x86_64-elf-}; fi
say() { printf '[g1-build] %s\n' "$*"; }

mkdir -p "$W"
# The kernel is rebuilt only when a patch or a kernel script is newer than it.
stale=1
if [ -f "$K/sel4_32.elf" ] && [ -f "$K/install/libsel4/include/sel4/sel4.h" ]; then
  stale=0
  for f in "$ROOT"/kernel-patches/svm/*.patch "$ROOT"/kernel-patches/vtx/*.patch "$ROOT"/kernel-patches/mcs/*.patch "$ROOT"/scripts/svm/prepare-src.sh "$ROOT"/scripts/svm/build-kernel.sh \
           "$ROOT"/scripts/g1/build.sh $EXTRA; do
    [ "$f" -nt "$K/sel4_32.elf" ] && stale=1
  done
fi
if [ "$stale" = 1 ]; then
  say "kernel $VAR ($KOPTS)"
  "$ROOT/scripts/svm/prepare-src.sh" "$W/sel4-src" | sed 's/^/[g1-build]   /'
  if [ "$VTXFIX" = 1 ]; then
    for p in "$ROOT"/kernel-patches/vtx/*.patch; do
      case ",$SKIP," in *",$(basename "$p" | cut -c1-4),"*) say "  - $(basename "$p") (G1_VTX_SKIP)"; continue;; esac
      (cd "$W/sel4-src" && patch -p1 -F0 -s < "$p"); say "  + $(basename "$p")"
    done
  fi
  if [ "$MCSFIX" = 1 ]; then
    for p in "$ROOT"/kernel-patches/mcs/*.patch; do
      (cd "$W/sel4-src" && patch -p1 -F0 -s < "$p"); say "  + $(basename "$p")"
    done
  fi
  for p in $EXTRA; do
    (cd "$W/sel4-src" && patch -p1 -F0 -s < "$p"); say "  + $p (G1_KPATCH_EXTRA)"
  done
  # shellcheck disable=SC2086
  JOBS=${JOBS:-4} "$ROOT/scripts/svm/build-kernel.sh" "$W/sel4-src" "$K" "$CFG" $KOPTS | sed 's/^/[g1-build]   /'
  grep -q "^#define CONFIG_MAX_NUM_NODES  $NODES\$" "$K/install/libsel4/include/kernel/gen_config.h" || {
    say "kernel was configured with another node count than $NODES"; rm -f "$K/sel4_32.elf"; exit 1; }
  rm -rf "$K/build" "$W/sel4-src"
else
  say "kernel $VAR is up to date"
fi

INC=$K/install/libsel4/include
O=$W/obj-$VAR
rm -rf "$O"
mkdir -p "$O"
# without kernel-patches/vtx the kernel has no DirtyLog for EPT
[ "$VTXFIX" = 1 ] || G1_CFLAGS="${G1_CFLAGS:-} -DG1_NO_DIRTYLOG"
CFLAGS="-std=gnu11 -O2 -g -ffreestanding -fno-stack-protector -fno-pic -fno-pie -mgeneral-regs-only -mno-red-zone
        -fno-asynchronous-unwind-tables -Wall -Wextra -Wno-unused-parameter -Werror -I$INC ${G1_CFLAGS:-}"
# shellcheck disable=SC2086
"${X86_CROSS}gcc" $CFLAGS -c "$ROOT/g1/bench.c" -o "$O/bench.o"
# the screen console (fb/): used when the boot loader passes a framebuffer (the test server)
# shellcheck disable=SC2086
"${X86_CROSS}gcc" $CFLAGS -c "$ROOT/fb/fbcon.c" -o "$O/fbcon.o"
"${X86_CROSS}gcc" -c "$ROOT/tests/svm/crt0.S" -o "$O/crt0.o"
"${X86_CROSS}gcc" -c "$ROOT/g1/guest.S" -o "$O/guest.o"
"${X86_CROSS}ld" -nostdlib -static -T "$ROOT/tests/svm/link.ld" "$O/crt0.o" "$O/bench.o" "$O/fbcon.o" "$O/guest.o" -o "$OUT"
rm -rf "$O"
ls -la "$K/sel4_32.elf" "$OUT"
