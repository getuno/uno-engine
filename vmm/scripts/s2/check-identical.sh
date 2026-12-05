#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# S2: does kernel-patches/vtx/0014 (VCPU state for snapshots, KernelX86VTXSnapshot) change any kernel
# built WITHOUT the option? Same method as scripts/svm/check-deadline-identical.sh: every
# configuration is built twice in the SAME directory (paths end up in the binary), from the source
# without 0014 and from the source with it; kernel.elf is compared byte for byte (sha256), the
# installed libsel4 headers are compared and reported (they change: the interface XML and
# gen_config.h are installed with them).
#   vmx    the X1/G1 kernel: spark patches + kernel-patches/svm + kernel-patches/vtx, KernelVTX without SVM
#   svm    the same tree configured as the SVM / V5a kernel (KernelVTX + KernelX86SVM): a kernel that
#          is never built with vtx patches, here only to show 0014 cannot reach it either
#   spark  the same tree with no virtualisation (scripts/svm/build-kernel.sh alone)
# debug and release each. Release kernels must be identical. Debug kernels carry the line numbers of
# assertions, which move when a patch adds lines to a .c file: reported, not a failure.
# Usage: check-identical.sh <work dir>
set -eu
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
P=$(ls "$ROOT"/kernel-patches/vtx/0014-*VTX*.patch)
SVM_OPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=ON"
VMX_OPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=OFF"
rm -rf "$W"; mkdir -p "$W"

"$ROOT/scripts/svm/prepare-src.sh" "$W/t1" >/dev/null
for p in "$ROOT"/kernel-patches/vtx/*.patch; do
  (cd "$W/t1" && patch -p1 -F0 -s < "$p")
done
# t0 = every vtx patch except 0014. Patches after 0014 (0015 VT-d, ...) may carry 0014's lines as
# context, so they are taken off in reverse order first (exact, -F0), then 0014, then put back. On the
# way back a patch that only needs 0014's context gets fuzz (-F3, the context lines are 0014's own);
# the result was checked against "git revert 0014" on the full tree: same files. Logged, .orig dropped.
cp -a "$W/t1" "$W/t0"
LATER=$(for p in "$ROOT"/kernel-patches/vtx/*.patch; do [ "$(basename "$p")" \> "$(basename "$P")" ] && echo "$p"; done)
for p in $(echo "$LATER" | sort -r); do (cd "$W/t0" && patch -p1 -R -F0 -s < "$p"); done
(cd "$W/t0" && patch -p1 -R -F0 -s < "$P")
for p in $LATER; do
  if ! (cd "$W/t0" && patch -p1 -F0 -s --dry-run < "$p" >/dev/null 2>&1); then
    echo "note: $(basename "$p") goes onto the tree without 0014 with fuzz (-F3): its context includes 0014 lines"
    (cd "$W/t0" && patch -p1 -F3 -s < "$p" >/dev/null)
  else
    (cd "$W/t0" && patch -p1 -F0 -s < "$p")
  fi
done
find "$W/t0" -name '*.orig' -delete
[ -z "$(find "$W/t0" -name '*.rej')" ] || { echo "rejects in t0" >&2; exit 1; }

build() { # tree, name, cfg -> "<kernel sha> <headers sha>"
  opts=""
  [ "$2" = svm ] && opts=$SVM_OPTS
  [ "$2" = vmx ] && opts=$VMX_OPTS
  rm -rf "$W/b"; cp -a "$W/$1" "$W/b"
  # shellcheck disable=SC2086
  JOBS=${JOBS:-4} "$ROOT/scripts/svm/build-kernel.sh" "$W/b" "$W/k" "$3" $opts >/dev/null
  grep -q 'CONFIG_X86_VTX_SNAPSHOT 1' "$W/k/build/gen_config/kernel/gen_config.h" && { echo "option on in $2 $3?" >&2; exit 1; }
  printf '%s %s\n' "$(sha256sum "$W/k/install/bin/kernel.elf" | cut -d' ' -f1)" \
    "$(cd "$W/k/install/libsel4/include" && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1)"
  rm -rf "$W/k" "$W/k.cmake.log" "$W/k.build.log" "$W/b"
}

rc=0
for name in vmx svm spark; do
  for cfg in release debug; do
    a=$(build t0 $name $cfg); b=$(build t1 $name $cfg)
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
rm -rf "$W/t0" "$W/t1"
if [ $rc = 0 ]; then echo "[s2-identical] PASS: release kernels without KernelX86VTXSnapshot are byte for byte the same with and without vtx/0014"
else echo "[s2-identical] FAIL"; fi
exit $rc
