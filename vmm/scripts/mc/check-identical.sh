#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Which kernels do the patches of step MC (docs/SMP_MULTICORE_REPORT.md) change? Like
# scripts/k1/check-identical.sh: the patches are applied one at a time, in order, and after each one
# these kernels are rebuilt in the SAME directory (paths end up in the binary) and compared (sha256
# of kernel.elf and of the installed libsel4 headers) with the step before:
#   svm    the SVM spike / V5a kernel: seL4 + Spark patches + kernel-patches/svm, KernelX86SVM (one node)
#   spark  the Spark kernel: the same source, no virtualisation (scripts/svm/build-kernel.sh alone)
#   vmx    the X1/G1 kernel: + kernel-patches/vtx, KernelVTX without SVM (one node)
#   vmx4   the same with 4 nodes (X2 on VT-x, x1smp4): the kernel the patches are for
# debug and release each. Base: every patch of main (kernel-patches/svm without 0013, vtx without 0012
# and the later 0013, which scripts/vtx/check-deadline-identical.sh checks).
# MC_EXPECTED lists, per patch, the kernels whose RELEASE build may change; a release change
# elsewhere fails the script (a debug-only change is reported: assertions carry line numbers).
#   svm/0013  only multi-node kernels (the change is under ENABLE_SMP_SUPPORT): vmx4
#   vtx/0012  the VMX backend (src/arch/x86/object/vcpu.c): vmx, vmx4
#   vtx/0018  its amendment (NMI re-injection, failed VM entries; same file): vmx, vmx4
# Usage: check-identical.sh <work dir>
set -eu
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
EXPECTED=${MC_EXPECTED:-"svm/0013:vmx4 vtx/0012:vmx,vmx4 vtx/0018:vmx,vmx4"}
SVM_OPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=ON"
VMX_OPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=OFF"
rm -rf "$W"; mkdir -p "$W"
patchfile() { ls "$ROOT/kernel-patches/$(dirname "$1")/$(basename "$1")"-*.patch; }

# base trees: s (svm, spark) and v (vmx: + kernel-patches/vtx without 0012)
# svm/0014, vtx/0019 (S5 guest TSC scaling, later step, options default OFF): scripts/s5/check-identical.sh
KPATCH_SKIP="svm/0013 svm/0014" "$ROOT/scripts/svm/prepare-src.sh" "$W/s" >/dev/null
cp -a "$W/s" "$W/v"
for p in "$ROOT"/kernel-patches/vtx/*.patch; do
  # 0013 (later step): vtx-deadline-identical; 0018 amends 0012: applied after it below
  case "$(basename "$p")" in 0012-*|0013-*|0018-*|0019-*) continue;; esac
  (cd "$W/v" && patch -p1 -F0 -s < "$p")
done

build() { # tree, name, cfg -> prints "<kernel sha> <headers sha>"
  opts=""
  [ "$2" = svm ] && opts=$SVM_OPTS
  [ "$2" = vmx ] && opts=$VMX_OPTS
  [ "$2" = vmx4 ] && opts="$VMX_OPTS -DKernelMaxNumNodes=4 -DKernelNumDomains=1"
  # shellcheck disable=SC2086
  JOBS=${JOBS:-4} "$ROOT/scripts/svm/build-kernel.sh" "$W/$1" "$W/k" "$3" $opts >/dev/null
  printf '%s %s\n' "$(sha256sum "$W/k/install/bin/kernel.elf" | cut -d' ' -f1)" \
    "$(cd "$W/k/install/libsel4/include" && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1)"
  rm -rf "$W/k" "$W/k.cmake.log" "$W/k.build.log"
}
hash_all() { # step -> $W/<step>.<name>-<cfg>
  for cfg in debug release; do
    for name in svm spark vmx vmx4; do
      t=s; case $name in vmx*) t=v;; esac
      rm -rf "$W/b"; cp -a "$W/$t" "$W/b"
      build b $name $cfg > "$W/$1.$name-$cfg"
    done
  done
}

hash_all base
prev=base
rc=0
for n in svm/0013 vtx/0012 vtx/0018; do
  p=$(patchfile "$n")
  case $n in svm/*) (cd "$W/s" && patch -p1 -F0 -s < "$p");; esac
  (cd "$W/v" && patch -p1 -F0 -s < "$p")
  cur=$(echo "$n" | tr / _)
  hash_all "$cur"
  allowed=$(for e in $EXPECTED; do case $e in "$n":*) echo "${e#*:}";; esac; done | tr , ' ')
  line="$n"
  for name in svm spark vmx vmx4; do
    d=same; r=same
    cmp -s "$W/$prev.$name-debug" "$W/$cur.$name-debug" || d=CHANGED
    cmp -s "$W/$prev.$name-release" "$W/$cur.$name-release" || r=CHANGED
    verdict=""
    if [ $d = CHANGED ] || [ $r = CHANGED ]; then
      case " $allowed " in
        *" $name "*) verdict=" (expected)";;
        *) if [ $r = same ]; then verdict=" (debug only)"; else verdict=" UNEXPECTED"; rc=1; fi;;
      esac
    fi
    line="$line  $name: debug $d, release $r$verdict"
  done
  echo "$line"
  prev=$cur
done
for cfg in debug release; do
  a=$(cut -d' ' -f1 "$W/base.spark-$cfg"); b=$(cut -d' ' -f1 "$W/$prev.spark-$cfg")
  if [ "$a" = "$b" ]; then echo "MC patches: Spark kernel $cfg identical  $a"
  elif [ $cfg = debug ]; then echo "MC patches: Spark kernel debug differs (line numbers; release decides)"
  else echo "MC patches: Spark kernel release DIFFERENT"; rc=1; fi
done
rm -rf "$W/s" "$W/v" "$W/b"
exit $rc
