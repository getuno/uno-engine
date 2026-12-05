#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# V5a: libvmm + sDDF with the AMD SVM backend, in build/v5/libvmm.
#   = vendor/libvmm (pinned d2e3716, deps.lock) + v5/patches/libvmm/*.patch
#   + its sDDF submodule (pinned 1fb8889) + v5/patches/sddf/*.patch
# vendor/libvmm is only read (it is shared with V0/V2). The result is a git checkout with the
# patches as commits on branch uno-svm, so `git -C build/v5/libvmm log` shows what changed.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SRC=$ROOT/vendor/libvmm
DEST=${1:-$ROOT/build/v5/libvmm}
LIBVMM_REV=d2e37165285a28c7eae95501594d0807ea482c9c
SDDF_REV=1fb88897e84f3634e701c6e4a9fc9fe689ac7fbd
if [ ! -d "$SRC/.git" ] || [ ! -e "$SRC/dep/sddf/.git" ]; then
  echo "need vendor/libvmm with its sddf submodule: make deps" >&2; exit 1
fi
git_am() { # <repo> <patch dir>
  git -C "$1" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q --committer-date-is-author-date "$2"/*.patch
}
rm -rf "$DEST"
git clone -q --no-checkout "$SRC" "$DEST"
git -C "$DEST" -c advice.detachedHead=false checkout -q "$LIBVMM_REV"
git -C "$DEST" checkout -q -b uno-svm
rm -rf "$DEST/dep/sddf"
git clone -q --no-checkout "$SRC/dep/sddf" "$DEST/dep/sddf"
git -C "$DEST/dep/sddf" -c advice.detachedHead=false checkout -q "$SDDF_REV"
git -C "$DEST/dep/sddf" checkout -q -b uno-svm
git_am "$DEST" "$ROOT/v5/patches/libvmm"
git_am "$DEST/dep/sddf" "$ROOT/v5/patches/sddf"
echo "[v5-libvmm] $DEST: libvmm $(git -C "$DEST" rev-parse --short HEAD) ($(ls "$ROOT"/v5/patches/libvmm/*.patch | wc -l | tr -d ' ') patches)," \
     "sddf $(git -C "$DEST/dep/sddf" rev-parse --short HEAD) ($(ls "$ROOT"/v5/patches/sddf/*.patch | wc -l | tr -d ' ') patches)"
