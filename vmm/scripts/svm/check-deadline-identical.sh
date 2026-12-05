#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Does kernel-patches/svm/0012 (VMEnter with a deadline, KernelX86SVMDeadline) change any kernel
# built WITHOUT the option? Every configuration is built twice in the SAME directory (paths end up
# in the binary): from the source without 0012 and from the source with it; kernel.elf is compared
# byte for byte (sha256), the installed libsel4 headers are compared and reported.
#   svm    the SVM spike / V5a kernel without the option: KernelVTX + KernelX86SVM
#   spark  the Spark kernel: the same source, no virtualisation (scripts/svm/build-kernel.sh alone)
#   vmx    the X1/G1 kernel: + kernel-patches/vtx (without 0013), KernelVTX without SVM
# debug and release each. Release kernels must be identical. Debug kernels carry the line numbers
# of assertions and debug information, which move when a patch adds lines to a .c file: reported,
# not a failure (as scripts/k1/check-identical.sh does).
# Usage: check-deadline-identical.sh <work dir>
set -eu
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
P=$(ls "$ROOT"/kernel-patches/svm/0012-*.patch)
SVM_OPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=ON"
VMX_OPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=OFF"
rm -rf "$W"; mkdir -p "$W"

# with 0012 (prepare-src applies every svm patch but svm/0014: S5 guest TSC scaling, built on 0012's
# lines, option default OFF, checked by scripts/s5/check-identical.sh)
KPATCH_SKIP="svm/0014" "$ROOT/scripts/svm/prepare-src.sh" "$W/s1" >/dev/null
cp -a "$W/s1" "$W/s0"
(cd "$W/s0" && patch -p1 -R -F0 -s < "$P")
for t in 0 1; do
  cp -a "$W/s$t" "$W/v$t"
  for p in "$ROOT"/kernel-patches/vtx/*.patch; do
    # vtx/0013 (VMEnter deadline on VT-x) is built on 0012's definitions: checked on its own by
    # scripts/vtx/check-deadline-identical.sh
    # vtx/0019 (S5, needs 0013): scripts/s5/check-identical.sh
    case "$(basename "$p")" in 0013-*|0019-*) continue;; esac
    (cd "$W/v$t" && patch -p1 -F0 -s < "$p")
  done
done

build() { # tree, name, cfg -> "<kernel sha> <headers sha>"
  opts=""
  [ "$2" = svm ] && opts=$SVM_OPTS
  [ "$2" = vmx ] && opts=$VMX_OPTS
  rm -rf "$W/b"; cp -a "$W/$1" "$W/b"
  # shellcheck disable=SC2086
  JOBS=${JOBS:-4} "$ROOT/scripts/svm/build-kernel.sh" "$W/b" "$W/k" "$3" $opts >/dev/null
  grep -Eq 'CONFIG_X86_SVM_DEADLINE +1' "$W/k/build/gen_config/kernel/gen_config.h" && { echo "option on in $2 $3?" >&2; exit 1; }
  printf '%s %s\n' "$(sha256sum "$W/k/install/bin/kernel.elf" | cut -d' ' -f1)" \
    "$(cd "$W/k/install/libsel4/include" && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1)"
  rm -rf "$W/k" "$W/k.cmake.log" "$W/k.build.log" "$W/b"
}

rc=0
for name in svm spark vmx; do
  t=s; [ $name = vmx ] && t=v
  for cfg in release debug; do
    a=$(build ${t}0 $name $cfg); b=$(build ${t}1 $name $cfg)
    ka=${a% *}; kb=${b% *}; ha=${a#* }; hb=${b#* }
    hdr=same; [ "$ha" = "$hb" ] || hdr=CHANGED
    if [ "$ka" = "$kb" ]; then
      echo "identical  $name $cfg  kernel ${ka%"${ka#????????????????}"}  (libsel4 headers $hdr)"
    elif [ $cfg = debug ]; then
      echo "debug only $name $cfg  kernel differs (line numbers / debug info; release decides)  (libsel4 headers $hdr)"
    else
      echo "DIFFERENT  $name $cfg  kernel ${ka%"${ka#????????????????}"} -> ${kb%"${kb#????????????????}"}  (libsel4 headers $hdr)"
      rc=1
    fi
  done
done
rm -rf "$W/s0" "$W/s1" "$W/v0" "$W/v1"
exit $rc
