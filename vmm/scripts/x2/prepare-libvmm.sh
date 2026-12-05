#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# X2: libvmm + sDDF for guests with several VCPUs, in build/x2/libvmm.
#   = the V5a tree (vendor/libvmm d2e3716 + v5/patches/libvmm, sDDF 1fb8889 + v5/patches/sddf;
#     scripts/v5/prepare-libvmm.sh) + x2/patches/libvmm/*.patch on top
#   + v13/patches/libvmm/*.patch last (the frame filter hook, and the fixes of R3/R4 and 8.1 fuzzing a guest
#     reaches); a v13 patch whose context differs here has its X2 copy in x2/patches/libvmm-v13 (same number).
# With X2_WITH_X1=1 the Intel patches x1/patches/libvmm are applied in between, and
# x2/patches/libvmm-vmx (several VCPUs on the VMX backend) on top: make x2-vmx (one VCPU, the X1
# VMM: the common x86 code still runs with VMX) and make x2-vmx-smp (docs/X2_VMX_SMP_REPORT.md).
# The AMD tree (without X2_WITH_X1) does not get libvmm-vmx.
# LIBVMM_SKIP='x2/0003 vmx/0001': leave these patches out (x2 = x2/patches/libvmm, vmx = libvmm-vmx,
# x1 = x1/patches/libvmm; mutants of docs/SMP_MULTICORE_REPORT.md).
# Usage: prepare-libvmm.sh [dest]
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${1:-$ROOT/build/x2/libvmm}
"$ROOT/scripts/v5/prepare-libvmm.sh" "$DEST"
am() { # <patch dir> <label for LIBVMM_SKIP>
  n=0
  for p in "$1"/*.patch; do
    [ -f "$p" ] || continue
    case " ${LIBVMM_SKIP:-} " in *" $2/$(basename "$p" | cut -c1-4) "*) echo "[x2-libvmm] $(basename "$p"): left out (LIBVMM_SKIP)" >&2; continue;; esac
    # a patch that moved into the common stack v5/patches/libvmm (x1/0007 = v5/0008, the HPET fix) is
    # already in the tree: its change reverses cleanly, and applying it again would fail
    if git -C "$DEST" apply --check -R "$p" 2>/dev/null; then
      echo "[x2-libvmm] $(basename "$p"): already in the tree, skipped" >&2; continue
    fi
    git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q -3 --committer-date-is-author-date "$p"
    n=$((n + 1))
  done
  echo "$n"
}
x1=0
if [ "${X2_WITH_X1:-0}" = 1 ]; then x1=$(am "$ROOT/x1/patches/libvmm" x1); fi
x2=$(am "$ROOT/x2/patches/libvmm" x2)
vmx=0
if [ "${X2_WITH_X1:-0}" = 1 ]; then vmx=$(am "$ROOT/x2/patches/libvmm-vmx" vmx);
# the AMD tree only: debug hooks around VMEnter (x2/client_vmm.c X2_DIAG_*, docs/SMP_MULTICORE_REPORT.md 6.1)
else amd=$(am "$ROOT/x2/patches/libvmm-amd" amd); x2=$((x2 + amd)); fi
v13=0
for p in "$ROOT"/v13/patches/libvmm/*.patch; do
  own=$(ls "$ROOT"/x2/patches/libvmm-v13/"$(basename "$p" | cut -c1-4)"-*.patch 2>/dev/null || true)
  git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q -3 --committer-date-is-author-date "${own:-$p}"
  v13=$((v13 + 1))
done
echo "[x2-libvmm] $DEST: + $x1 x1 patches + $x2 x2 patches + $vmx x2 VMX patches + $v13 v13 patches -> $(git -C "$DEST" rev-parse --short HEAD)"
