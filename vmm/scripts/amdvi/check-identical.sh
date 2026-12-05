#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Do the amdvi kernel patches change kernels built without KernelAMDVi? Build each configuration
# twice in the SAME directories (paths end up in the binary) - once from the source without the
# amdvi patches, once with them - and compare kernel.elf byte for byte (sha256).
# Configurations: the SVM spike kernel (KernelVTX + KernelX86SVM) and the Spark kernel
# (no virtualisation: the options of scripts/svm/build-kernel.sh alone), debug and release.
# Usage: check-identical.sh <work dir>
set -eu
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SVM_OPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=ON"
rm -rf "$W"; mkdir -p "$W"
for pass in base amdvi; do
  if [ $pass = base ]; then "$ROOT/scripts/amdvi/prepare-src.sh" "$W/src" base >/dev/null
  else "$ROOT/scripts/amdvi/prepare-src.sh" "$W/src" >/dev/null; fi
  for cfg in debug release; do
    for name in svm spark; do
      opts=""; [ $name = svm ] && opts=$SVM_OPTS
      # shellcheck disable=SC2086
      "$ROOT/scripts/svm/build-kernel.sh" "$W/src" "$W/k" $cfg $opts >/dev/null
      sha256sum "$W/k/install/bin/kernel.elf" | cut -d' ' -f1 > "$W/$name-$cfg.$pass.sha256"
      rm -rf "$W/k" "$W/k.cmake.log" "$W/k.build.log"
    done
  done
done
rc=0
for name in svm spark; do
  for cfg in debug release; do
    a=$(cat "$W/$name-$cfg.base.sha256"); b=$(cat "$W/$name-$cfg.amdvi.sha256")
    if [ "$a" = "$b" ]; then echo "identical  $name $cfg  $a"; else echo "DIFFERENT  $name $cfg  $a -> $b"; rc=1; fi
  done
done
rm -rf "$W/src"
exit $rc
