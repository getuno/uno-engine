#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Do the guest TSC scaling patches of step S5 (kernel-patches/svm/0014, KernelX86SVMTSCRatio, and
# kernel-patches/vtx/0019, KernelX86VTXTSCScaling; both default OFF) change any kernel built WITHOUT
# their option? Every configuration is built twice in the SAME directory (paths end up in the binary):
# from the source without the two patches and from the source with them; kernel.elf is compared byte
# for byte (sha256), the installed libsel4 headers are compared and reported (they change: the
# options' gen_config lines, the field numbers).
#   spark     the Spark kernel: no virtualisation (scripts/svm/build-kernel.sh alone)
#   svm       the SVM spike / V5a / S1 kernel without options: KernelVTX + KernelX86SVM
#   svm-dl    + KernelX86SVMDeadline (V5a, S1 default)
#   vmx       the X1/G1 kernel: + kernel-patches/vtx, KernelVTX without SVM
#   vmx-dl    + KernelX86VTXDeadline (x1-intel default)
#   vmx-snap  + KernelX86VTXDeadline + KernelX86VTXSnapshot + root CNode 2^18 (the S2 kernel before S5)
#   vmx4-dl   4 nodes + KernelX86VTXDeadline (X2 on VT-x / S3 before S5)
# Release builds of all of them, debug of spark/svm/vmx. Release kernels must be identical; debug
# kernels carry line numbers of assertions and debug information (reported, not a failure).
# Usage: check-identical.sh <work dir>
set -eu
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SVM_OPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=ON"
VMX_OPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=OFF"
rm -rf "$W"; mkdir -p "$W"

# s1/v1: with svm/0014 (and vtx/0019); s0/v0: without
"$ROOT/scripts/svm/prepare-src.sh" "$W/s1" >/dev/null
KPATCH_SKIP="svm/0014" "$ROOT/scripts/svm/prepare-src.sh" "$W/s0" >/dev/null
for t in 0 1; do
  cp -a "$W/s$t" "$W/v$t"
  for p in "$ROOT"/kernel-patches/vtx/*.patch; do
    case "$(basename "$p")" in 0019-*) [ $t = 0 ] && continue;; esac
    (cd "$W/v$t" && patch -p1 -F0 -s < "$p")
  done
done
grep -q KernelX86SVMTSCRatio "$W/s1/src/arch/x86/config.cmake" && ! grep -q KernelX86SVMTSCRatio "$W/s0/src/arch/x86/config.cmake" &&
  grep -q KernelX86VTXTSCScaling "$W/v1/src/arch/x86/config.cmake" && ! grep -q KernelX86VTXTSCScaling "$W/v0/src/arch/x86/config.cmake" ||
  { echo "source trees are not as expected" >&2; exit 1; }

opts_of() {
  case $1 in
    spark) echo "";;
    svm) echo "$SVM_OPTS";;
    svm-dl) echo "$SVM_OPTS -DKernelX86SVMDeadline=ON";;
    vmx) echo "$VMX_OPTS";;
    vmx-dl) echo "$VMX_OPTS -DKernelX86VTXDeadline=ON";;
    vmx-snap) echo "$VMX_OPTS -DKernelX86VTXDeadline=ON -DKernelX86VTXSnapshot=ON -DKernelRootCNodeSizeBits=18";;
    vmx4-dl) echo "$VMX_OPTS -DKernelX86VTXDeadline=ON -DKernelMaxNumNodes=4 -DKernelNumDomains=1";;
  esac
}

build() { # tree, name, cfg -> "<kernel sha> <headers sha>"
  rm -rf "$W/b"; cp -a "$W/$1" "$W/b"
  # shellcheck disable=SC2046
  JOBS=${JOBS:-4} "$ROOT/scripts/svm/build-kernel.sh" "$W/b" "$W/k" "$3" $(opts_of "$2") >/dev/null
  grep -Eq 'CONFIG_X86_SVM_TSC_RATIO +1|CONFIG_X86_VTX_TSC_SCALING +1' "$W/k/build/gen_config/kernel/gen_config.h" &&
    { echo "option on in $2 $3?" >&2; exit 1; }
  printf '%s %s\n' "$(sha256sum "$W/k/install/bin/kernel.elf" | cut -d' ' -f1)" \
    "$(cd "$W/k/install/libsel4/include" && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1)"
  rm -rf "$W/k" "$W/k.cmake.log" "$W/k.build.log" "$W/b"
}

rc=0
for nc in spark:release svm:release svm-dl:release vmx:release vmx-dl:release vmx-snap:release vmx4-dl:release \
          spark:debug svm:debug vmx:debug; do
  name=${nc%:*}; cfg=${nc#*:}
  t=s; case $name in vmx*) t=v;; esac
  a=$(build ${t}0 "$name" "$cfg"); b=$(build ${t}1 "$name" "$cfg")
  ka=${a% *}; kb=${b% *}; ha=${a#* }; hb=${b#* }
  hdr=same; [ "$ha" = "$hb" ] || hdr=CHANGED
  if [ "$ka" = "$kb" ]; then
    echo "identical  $name $cfg  kernel ${ka%"${ka#????????????????}"}  (libsel4 headers $hdr)"
  elif [ "$cfg" = debug ]; then
    echo "debug only $name $cfg  kernel differs (line numbers / debug info; release decides)  (libsel4 headers $hdr)"
  else
    echo "DIFFERENT  $name $cfg  kernel ${ka%"${ka#????????????????}"} -> ${kb%"${kb#????????????????}"}  (libsel4 headers $hdr)"
    rc=1
  fi
done
rm -rf "$W/s0" "$W/s1" "$W/v0" "$W/v1"
[ $rc = 0 ] && echo "S5 IDENTICAL: every release kernel without the options is byte-identical" || echo "S5 IDENTICAL: FAILED"
exit $rc
