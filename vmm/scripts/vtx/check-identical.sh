#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Which of kernel-patches/vtx change kernels that do NOT use the VMX backend? The x1/g1 builds
# apply them on top of scripts/svm/prepare-src.sh; nothing else does today. This answers what
# would change if they went into a shared kernel source: the SVM spike kernel (KernelVTX +
# KernelX86SVM) and the Spark kernel (no virtualisation: the options of
# scripts/svm/build-kernel.sh alone), debug and release.
# The source is prepared once and the patches are applied one at a time in the SAME directory;
# after each one every configuration is rebuilt in the same build directory (paths end up in the
# binary) and kernel.elf and the installed libsel4 headers are compared (sha256) with the step
# before. A patch listed in VTX_EXPECTED may change kernels; so may any patch that changes only the
# debug kernels (release identical: line numbers of assertions and debug information move when a
# patch adds lines). Any other change makes the script fail. libsel4 headers are compared twice: as
# installed and without the blocks #ifdef CONFIG_X86_VTX_DEADLINE ... #endif and the lines naming
# X86_VTX_DEADLINE (0013's definitions and its config line; the option is off in these builds); a patch that only adds such a block (release kernels
# identical) is reported as "option block only", not a failure.
# VTX_EXPECTED, default "0002 0006" (result of 09.10.2026, docs/X1_G1_HW.md A4.4; 0003 moved to
# kernel-patches/svm/0008 on step K1, docs/K1_HARDENING_REPORT.md, so every kernel gets it):
#   0002  boot fix, generic x86 code: changes every kernel, wanted by Spark as well
#   0006  dirty log for EPT: one more field in the EPT ASID map entry, so the SVM kernel's code
#         changes (+384 bytes of text); the SVM spike passes with it
# VTX_HEADERS_ONLY, default "0014 0015 0017 0019 0020": patches whose release kernel.elf must stay identical, while
# the installed libsel4 headers (and the debug kernels: line numbers) may change:
#   0014  VCPU state for snapshots (step S2): code under KernelX86VTXSnapshot (off here); the
#         interface XML and gen_config.h are installed with the headers, so their text changes
#   0015  VT-d interrupt remapping (step E2): code under KernelVTDIntRemap (off here); the same
#         (XML method, gen_config.h, a new header sel4/arch/vtd_ir.h)
#   0017  VT-d 2 MiB I/O pages and caching mode (step P3): code under KernelVTDGuestDMA (off here);
#         gen_config.h changes
#   0019  guest TSC multiplier (step S5): code under KernelX86VTXTSCScaling (off here); gen_config.h and
#         the VMCS field number in libsel4 change
#   0020  L1D flush / VERW before VM entry (comparison with Firecracker, docs/X1_G1_HW.md): code under
#         KernelX86VTXMitProbe (off here); gen_config.h changes
# Usage: check-identical.sh <work dir>
set -eu
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
EXPECTED=${VTX_EXPECTED:-0002 0006}
HEADERS_ONLY=${VTX_HEADERS_ONLY:-0014 0015 0017 0019 0020}
SVM_OPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=ON"
rm -rf "$W"; mkdir -p "$W"
"$ROOT/scripts/svm/prepare-src.sh" "$W/src" >/dev/null

hash_all() { # step name -> $W/<step>.<name>-<cfg>.{elf,inc}
  for cfg in debug release; do
    for name in svm spark; do
      opts=""; [ $name = svm ] && opts=$SVM_OPTS
      # shellcheck disable=SC2086
      "$ROOT/scripts/svm/build-kernel.sh" "$W/src" "$W/k" $cfg $opts >/dev/null
      sha256sum "$W/k/install/bin/kernel.elf" | cut -d' ' -f1 > "$W/$1.$name-$cfg.elf"
      (cd "$W/k/install/libsel4/include" && find . -type f | LC_ALL=C sort | xargs sha256sum) | sha256sum | cut -d' ' -f1 \
        > "$W/$1.$name-$cfg.inc"
      rm -rf "$W/inc"; cp -a "$W/k/install/libsel4/include" "$W/inc"
      find "$W/inc" -type f -exec sed -i '/^#ifdef CONFIG_X86_VTX_DEADLINE$/,/^#endif$/d; /X86_VTX_DEADLINE/d' {} +
      (cd "$W/inc" && find . -type f | LC_ALL=C sort | xargs sha256sum) | sha256sum | cut -d' ' -f1 > "$W/$1.$name-$cfg.inx"
      rm -rf "$W/inc"
      rm -rf "$W/k" "$W/k.cmake.log" "$W/k.build.log"
    done
  done
}

hash_all base
prev=base
rc=0
for p in "$ROOT"/kernel-patches/vtx/*.patch; do
  n=$(basename "$p" | cut -c1-4)
  (cd "$W/src" && patch -p1 -F0 -s < "$p")
  hash_all "$n"
  line="$n"
  changed=0
  for name in svm spark; do
    for cfg in debug release; do
      e=same; i=same
      cmp -s "$W/$prev.$name-$cfg.elf" "$W/$n.$name-$cfg.elf" || { e=CHANGED; changed=1; }
      cmp -s "$W/$prev.$name-$cfg.inc" "$W/$n.$name-$cfg.inc" || { i=CHANGED; changed=1; }
      line="$line  $name-$cfg: kernel $e, libsel4 $i"
    done
  done
  if [ $changed = 1 ]; then
    rel=same; inc=same
    for name in svm spark; do
      cmp -s "$W/$prev.$name-release.elf" "$W/$n.$name-release.elf" || rel=changed
      cmp -s "$W/$prev.$name-release.inx" "$W/$n.$name-release.inx" || rel=changed
      cmp -s "$W/$prev.$name-release.inc" "$W/$n.$name-release.inc" || inc=changed
    done
    kel=same
    for name in svm spark; do
      cmp -s "$W/$prev.$name-release.elf" "$W/$n.$name-release.elf" || kel=changed
    done
    case " $EXPECTED " in
      *" $n "*) line="$line  (expected)";;
      *) case " $HEADERS_ONLY " in
           *" $n "*) if [ $kel = same ]; then line="$line  (headers only, expected)"; else line="$line  UNEXPECTED (kernel)"; rc=1; fi;;
           *) if [ $rel = same ] && [ $inc = changed ]; then line="$line  (release kernels identical; libsel4: option block only)"
              elif [ $rel = same ]; then line="$line  (debug kernels only)"; else line="$line  UNEXPECTED"; rc=1; fi;;
         esac;;
    esac
  fi
  echo "$line"
  prev=$n
done
for name in svm spark; do
  for cfg in debug release; do
    a=$(cat "$W/base.$name-$cfg.elf"); b=$(cat "$W/$prev.$name-$cfg.elf")
    if [ "$a" = "$b" ]; then echo "all vtx patches: identical  $name $cfg  $a"
    else echo "all vtx patches: DIFFERENT  $name $cfg  $a -> $b"; fi
  done
done
rm -rf "$W/src"
if [ $rc = 0 ]; then echo "[vtx-identical] PASS: only patches in VTX_EXPECTED ($EXPECTED) change the SVM or Spark kernel; VTX_HEADERS_ONLY ($HEADERS_ONLY): headers only"
else echo "[vtx-identical] FAIL: a patch outside VTX_EXPECTED ($EXPECTED) changes the SVM or Spark kernel"; fi
exit $rc
