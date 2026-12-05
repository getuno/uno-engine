#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# uno-vmm 2.2: build the /dev/uno-ctl kernel module (svm/guest/uno_ctl.c) for the service VM's kernel.
#
#   scripts/svm/build-module.sh OUT_DIR [KTREE_DIR]
#
# The service VM runs the D1 guest kernel (build/d1/linux/bzImage: Linux 7.1 + d1/guest/patches, config
# build/d1/linux/config; scripts/d1/build-guest-kernel.sh). Its build tree is not kept, so this prepares one
# for external modules: the same tarball (sha256 pinned as there), the same patches and the same .config,
# `make modules_prepare` (minutes, no kernel build). No CONFIG_MODVERSIONS / MODULE_SIG in that config: a
# module loads when its vermagic matches, which is checked here against the bzImage's version string.
# KTREE_DIR (default OUT_DIR/ktree): 1.8 GB while it is prepared, ~100 MB once pruned to what external modules
# need. Idempotent (a stamp of the config and patches).
# Result: OUT_DIR/uno_ctl.ko
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:?usage: build-module.sh OUT_DIR [KTREE_DIR]}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
KT=${2:-$OUT/ktree}
mkdir -p "$KT"
KT=$(cd "$KT" && pwd)
JOBS=${JOBS:-4}
VER=7.1
TAR_SHA=691f44797fbe790dc8a321604c927087526ad27b6d649925d60f8eed0a2564a0
TAR=$ROOT/vendor/_downloads/linux/linux-$VER.tar.xz
D1K=${D1_KDIR:-$ROOT/build/d1/linux}
CONFIG=$D1K/config
BZ=$D1K/bzImage
PATCHES=$ROOT/d1/guest/patches
SRC=$KT/linux-$VER
say() { printf '[svm-kmod] %s\n' "$*"; }

[ -f "$CONFIG" ] && [ -f "$BZ" ] || { say "need the D1 guest kernel and its config in $D1K (make d1-kernel)"; exit 1; }
[ -f "$TAR" ] || { say "need $TAR (make d1-kernel fetches it)"; exit 1; }
STAMP=$( (sha256sum < "$CONFIG"; for p in "$PATCHES"/*.patch; do [ -f "$p" ] && sha256sum < "$p"; done) | sha256sum | cut -c1-16)
if [ "$(cat "$SRC/.uno-kmod" 2>/dev/null)" != "$STAMP" ]; then
  echo "$TAR_SHA  $TAR" | sha256sum -c --status || { say "sha256 mismatch: $TAR"; exit 1; }
  say "unpacking linux-$VER into $KT"
  rm -rf "$SRC"
  tar -xJf "$TAR" -C "$KT"
  for p in "$PATCHES"/*.patch; do
    [ -f "$p" ] || continue
    patch -s -p1 -F0 -d "$SRC" --no-backup-if-mismatch < "$p"
  done
  cp "$CONFIG" "$SRC/.config"
  NOTOOLS="RUSTC=/nonexistent/rustc PAHOLE=/nonexistent/pahole"
  (cd "$SRC" && make -s ARCH=x86_64 $NOTOOLS olddefconfig && make -s ARCH=x86_64 $NOTOOLS -j"$JOBS" modules_prepare)
  cmp -s "$CONFIG" "$SRC/.config" || { say "olddefconfig changed the D1 config: not the same kernel"; exit 1; }
  # keep what external modules need (headers, scripts, objtool, arch/x86): 1.8 GB -> ~100 MB
  (cd "$SRC" && rm -rf drivers sound net fs Documentation samples virt crypto block mm kernel lib security ipc \
      io_uring init certs usr LICENSES rust \
    && find arch -mindepth 1 -maxdepth 1 ! -name x86 -exec rm -rf {} + \
    && find tools -mindepth 1 -maxdepth 1 ! -name objtool ! -name include ! -name scripts ! -name build \
      ! -name Makefile -exec rm -rf {} +)
  echo "$STAMP" > "$SRC/.uno-kmod"
fi

# the module sources, copied: kbuild writes its objects next to them
K=$OUT/kmod
mkdir -p "$K"
for f in svm/guest/uno_ctl.c svm/guest/uno_ctl_uapi.h svm/guest/Kbuild svm/uctl_dev.h; do
  cmp -s "$ROOT/$f" "$K/$(basename "$f")" || cp "$ROOT/$f" "$K/"
done
rm -f "$K/uno_ctl.ko"
make -s -C "$SRC" ARCH=x86_64 M="$K" KBUILD_MODPOST_WARN=1 modules 2>&1 | grep -v 'WARNING: Module.symvers is missing\|is missing\|undefined!' || true
[ -f "$K/uno_ctl.ko" ] || { say "no uno_ctl.ko"; exit 1; }

# the module must say the version the kernel says
KREL=$(cat "$SRC/include/config/kernel.release")
strings "$BZ" | grep -q "^$KREL (" || { say "kernel.release $KREL is not the version of $BZ"; exit 1; }
VM=$(strings "$K/uno_ctl.ko" | sed -n 's/^vermagic=//p')
case "$VM" in "$KREL "*) ;; *) say "vermagic '$VM' does not start with $KREL"; exit 1 ;; esac
cp "$K/uno_ctl.ko" "$OUT/uno_ctl.ko"
say "$OUT/uno_ctl.ko: vermagic '$VM'"
