#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# X1: libvmm + sDDF for Intel VT-x, in build/x1/libvmm.
#   = the V5a tree (vendor/libvmm d2e3716 + v5/patches/libvmm, sDDF 1fb8889 + v5/patches/sddf;
#     scripts/v5/prepare-libvmm.sh) + x1/patches/libvmm/*.patch on top.
# One source tree for both backends: every SVM change in v5/patches is behind CONFIG_X86_SVM, which
# comes from the kernel configuration (our x86_64_generic_vtx kernel does not define it), so this
# tree built against build/x1/sdk is the VMX libvmm, and the same tree built against build/v5/sdk
# is the SVM one. docs/X1_G1_HW.md says why the choice is at build time and not at start.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${1:-$ROOT/build/x1/libvmm}
"$ROOT/scripts/v5/prepare-libvmm.sh" "$DEST"
n=0
for p in "$ROOT"/x1/patches/libvmm/*.patch; do
  [ -f "$p" ] || continue
  # a patch that moved into the common stack v5/patches/libvmm (x1/0007 = v5/0008, the HPET fix) is
  # already in the tree: its change reverses cleanly, and applying it again would fail
  if git -C "$DEST" apply --check -R "$p" 2>/dev/null; then
    echo "[x1-libvmm] $(basename "$p"): already in the V5a tree, skipped"; continue
  fi
  git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q --committer-date-is-author-date "$p"
  n=$((n + 1))
done
echo "[x1-libvmm] $DEST: + $n x1 patches -> $(git -C "$DEST" rev-parse --short HEAD)"
