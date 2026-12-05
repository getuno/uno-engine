#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Does kernel-patches/vtx/0015 (KernelVTDIntRemap, default off) change kernels built without the
# option? Build each configuration twice in the SAME directories (paths end up in the binary) - once
# from the source with the vtx patches up to 0014, once with 0015 - and compare kernel.elf (sha256).
# Configurations, debug and release:
#   x1     KernelVTX, VMX backend (the X1 kernel; it carries all vtx patches)
#   g1     x1 + KernelRootCNodeSizeBits=19 (the G1 kernel)
#   svm    KernelVTX + KernelX86SVM (the SVM spike kernel)
#   spark  the options of scripts/svm/build-kernel.sh alone (no virtualisation)
# Release kernel.elf must be identical (FAIL otherwise). A debug difference is reported, not failed
# (scripts/vtx/check-identical.sh treats debug the same way), with whether kernel.elf without its debug
# information (objcopy --strip-debug) is identical: the hooks keep every line number, but a hook
# written before a statement on the same line moves its column, which DWARF records. The installed libsel4 headers do
# change (interface XML, gen_config.h, the new sel4/arch/vtd_ir.h) and are only reported.
# VTD_PATCH=0017 checks kernel-patches/vtx/0017 (KernelVTDGuestDMA, step P3) the same way, against the
# source up to 0016, with one more configuration: ir = spark + KernelVTDIntRemap (the E2 kernel; 0017
# hooks into code that only it compiles).
# Usage: check-identical.sh <work dir>
set -eu
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
NEW=${VTD_PATCH:-0015}
case $NEW in
  0015) BASE=0014; OPT=CONFIG_VTD_INTREMAP; OPTNAME=KernelVTDIntRemap; NAMES="x1 g1 svm spark";;
  0017) BASE=0016; OPT=CONFIG_VTD_GUEST_DMA; OPTNAME=KernelVTDGuestDMA; NAMES="x1 g1 svm spark ir";;
  *) echo "VTD_PATCH: 0015 or 0017"; exit 2;;
esac
if [ "$(uname -s)" = Linux ]; then X86_CROSS=${X86_CROSS:-x86_64-linux-gnu-}; else X86_CROSS=${X86_CROSS:-x86_64-elf-}; fi
X1="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=OFF"
rm -rf "$W"; mkdir -p "$W"
for pass in $BASE $NEW; do
  rm -rf "$W/src"
  "$ROOT/scripts/vtd/prepare-src.sh" "$W/src" $pass >/dev/null
  for cfg in debug release; do
    for name in $NAMES; do
      case $name in
        x1) opts=$X1;;
        g1) opts="$X1 -DKernelRootCNodeSizeBits=19";;
        svm) opts="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=ON";;
        spark) opts="";;
        ir) opts="-DKernelVTDIntRemap=ON";;
      esac
      # shellcheck disable=SC2086
      JOBS=${JOBS:-4} "$ROOT/scripts/svm/build-kernel.sh" "$W/src" "$W/k" $cfg $opts >/dev/null
      grep -q "^#define $OPT" "$W/k/install/libsel4/include/kernel/gen_config.h" 2>/dev/null &&
        { echo "ERROR: $OPTNAME is on in $name $cfg"; exit 1; }
      sha256sum "$W/k/install/bin/kernel.elf" | cut -d' ' -f1 > "$W/$name-$cfg.$pass.elf"
      "${X86_CROSS}objcopy" --strip-debug "$W/k/install/bin/kernel.elf" "$W/stripped.elf"
      sha256sum "$W/stripped.elf" | cut -d' ' -f1 > "$W/$name-$cfg.$pass.code"; rm -f "$W/stripped.elf"
      (cd "$W/k/install/libsel4/include" && find . -type f | LC_ALL=C sort | xargs sha256sum) | sha256sum |
        cut -d' ' -f1 > "$W/$name-$cfg.$pass.inc"
      rm -rf "$W/k" "$W/k.cmake.log" "$W/k.build.log"
    done
  done
done
rc=0
for name in $NAMES; do
  for cfg in debug release; do
    a=$(cat "$W/$name-$cfg.$BASE.elf"); b=$(cat "$W/$name-$cfg.$NEW.elf")
    i=same; cmp -s "$W/$name-$cfg.$BASE.inc" "$W/$name-$cfg.$NEW.inc" || i=changed
    if [ "$a" = "$b" ]; then echo "identical  $name $cfg  kernel.elf $a  (libsel4 headers $i)"
    elif [ $cfg = debug ] && cmp -s "$W/$name-$cfg.$BASE.code" "$W/$name-$cfg.$NEW.code"; then
      echo "different  $name $cfg  kernel.elf $a -> $b  (debug information only: without it identical, $(cat "$W/$name-$cfg.$NEW.code"); libsel4 headers $i)"
    elif [ $cfg = debug ]; then echo "different  $name $cfg  kernel.elf $a -> $b  (debug kernel, code changed too; libsel4 headers $i)"
    else echo "DIFFERENT  $name $cfg  kernel.elf $a -> $b"; rc=1; fi
  done
done
rm -rf "$W/src"
if [ $rc = 0 ]; then echo "[vtd-identical] PASS: $NEW leaves the release kernels without $OPTNAME byte-identical"
else echo "[vtd-identical] FAIL: $NEW changes a release kernel without the option"; fi
exit $rc
