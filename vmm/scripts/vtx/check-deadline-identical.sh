#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Does kernel-patches/vtx/0013 (VMEnter with a deadline on VT-x, KernelX86VTXDeadline) change any
# kernel built WITHOUT the option? As scripts/svm/check-deadline-identical.sh: every configuration is
# built twice in the SAME directory (paths end up in the binary), from the source without 0013 and
# from the source with it (both: seL4 + Spark patches + kernel-patches/svm + every other
# kernel-patches/vtx patch); kernel.elf is compared byte for byte (sha256), the installed libsel4
# headers too.
#   vmx     the X1/G1 kernel: KernelVTX without SVM (one node)
#   vmx4    the same with 4 nodes (X2 on VT-x, x1smp4)
#   svm     the SVM spike / V5a kernel: KernelVTX + KernelX86SVM (if 0013 went into a shared source)
#   svmdl   the same with KernelX86SVMDeadline (V5a with deadlines on VMEnter)
#   spark   the Spark kernel: the same source, no virtualisation (scripts/svm/build-kernel.sh alone)
# debug and release each. Release kernels must be identical. Debug kernels carry the line numbers of
# assertions and debug information, which move when a patch adds lines to a .c file: reported, not a
# failure. The libsel4 headers gain the VT-x deadline definitions inside #ifdef CONFIG_X86_VTX_DEADLINE
# and the generated kernel config the line of the (off) option: the headers must be identical once
# that block and every line naming X86_VTX_DEADLINE are removed.
# Usage: check-deadline-identical.sh <work dir>
set -eu
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
P=$(ls "$ROOT"/kernel-patches/vtx/0013-*.patch)
SVM_OPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=ON"
VMX_OPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=OFF"
rm -rf "$W"; mkdir -p "$W"

# svm/0014, vtx/0019 (S5 guest TSC scaling, built on the deadline patches, options default OFF): left out,
# checked by scripts/s5/check-identical.sh
KPATCH_SKIP="svm/0014" "$ROOT/scripts/svm/prepare-src.sh" "$W/s1" >/dev/null
for p in "$ROOT"/kernel-patches/vtx/*.patch; do
  case "$(basename "$p")" in 0019-*) continue;; esac
  (cd "$W/s1" && patch -p1 -F0 -s < "$p")
done
cp -a "$W/s1" "$W/s0"
(cd "$W/s0" && patch -p1 -R -F0 -s < "$P")

build() { # tree, name, cfg -> "<kernel sha> <headers sha> <headers sha without the VTX_DEADLINE block>"
  case $2 in
    vmx) opts=$VMX_OPTS;;
    vmx4) opts="$VMX_OPTS -DKernelMaxNumNodes=4 -DKernelNumDomains=1";;
    svm) opts=$SVM_OPTS;;
    svmdl) opts="$SVM_OPTS -DKernelX86SVMDeadline=ON";;
    *) opts="";;
  esac
  rm -rf "$W/b"; cp -a "$W/$1" "$W/b"
  # shellcheck disable=SC2086
  JOBS=${JOBS:-4} "$ROOT/scripts/svm/build-kernel.sh" "$W/b" "$W/k" "$3" $opts >/dev/null
  G=$W/k/build/gen_config/kernel/gen_config.h
  grep -Eq 'CONFIG_X86_VTX_DEADLINE +1' "$G" && { echo "option on in $2 $3?" >&2; exit 1; }
  if [ "$2" = svmdl ]; then
    grep -Eq 'CONFIG_X86_SVM_DEADLINE +1' "$G" || { echo "KernelX86SVMDeadline off in svmdl $3?" >&2; exit 1; }
  fi
  rm -rf "$W/inc"; cp -a "$W/k/install/libsel4/include" "$W/inc"
  find "$W/inc" -type f -exec sed -i '/^#ifdef CONFIG_X86_VTX_DEADLINE$/,/^#endif$/d; /X86_VTX_DEADLINE/d' {} +
  printf '%s %s %s\n' "$(sha256sum "$W/k/install/bin/kernel.elf" | cut -d' ' -f1)" \
    "$(cd "$W/k/install/libsel4/include" && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1)" \
    "$(cd "$W/inc" && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1)"
  rm -rf "$W/k" "$W/k.cmake.log" "$W/k.build.log" "$W/b" "$W/inc"
}

short() { echo "$1" | cut -c1-16; }
rc=0
for name in vmx vmx4 svm svmdl spark; do
  for cfg in release debug; do
    set -- $(build s0 $name $cfg); ka=$1; ha=$2; xa=$3
    set -- $(build s1 $name $cfg); kb=$1; hb=$2; xb=$3
    if [ "$ha" = "$hb" ]; then hdr="libsel4 headers same"
    elif [ "$xa" = "$xb" ]; then hdr="libsel4 headers: only the X86_VTX_DEADLINE block and config line added"
    else hdr="libsel4 headers CHANGED outside the option"; rc=1; fi
    if [ "$ka" = "$kb" ]; then
      echo "identical  $name $cfg  kernel $(short "$ka")  ($hdr)"
    elif [ $cfg = debug ]; then
      echo "debug only $name $cfg  kernel differs (line numbers / debug info; release decides)  ($hdr)"
    else
      echo "DIFFERENT  $name $cfg  kernel $(short "$ka") -> $(short "$kb")  ($hdr)"
      rc=1
    fi
  done
done
rm -rf "$W/s0" "$W/s1"
if [ $rc = 0 ]; then echo "[vtx-deadline-identical] PASS: no release kernel changes without KernelX86VTXDeadline"
else echo "[vtx-deadline-identical] FAIL"; fi
exit $rc
