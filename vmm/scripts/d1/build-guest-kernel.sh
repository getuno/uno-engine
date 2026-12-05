#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# D1: guest Linux kernel with virtio-vsock, virtio-balloon (+ free page reporting), virtio-mem, virtio-rng
# and vmgenid. The prebuilt V5a bzImage (libvmm's, x86_64 defconfig-based) has none of them and no
# /proc/config.gz (docs/D1_REPORT.md §1).
#
#   scripts/d1/build-guest-kernel.sh [OUT_DIR] [EXTRA_FRAGMENT]      default build/d1/linux, no extra
#
# EXTRA_FRAGMENT (R4 of gap 2.3: svm/guest/linux-svm.fragment, the service VM's kernel = this one + tun/tap and
# the bridge) is merged after the D1 fragment and checked the same way; the image then differs from the pinned one.
#
# Source: linux-7.1.tar.xz from kernel.org (same tag v7.1 as the prebuilt image), sha256 pinned below.
# Patches: d1/guest/patches/*.patch (patch -p1, in name order) on a freshly unpacked tree; the tree keeps
# the sha256 of the set it has (.uno-patches) and is unpacked again when the set changes.
# Config: libvmm's linux_config + d1/guest/linux-d1.fragment, olddefconfig; every fragment line is checked.
# Host tools a build host may lack without root (bc, libelf headers) come from Ubuntu .debs unpacked into
# OUT_DIR/hosttools (apt-get download, no root). Build: nice -n 10, JOBS (default 4) threads.
# Result: OUT_DIR/bzImage, OUT_DIR/config, OUT_DIR/bzImage.sha256. Idempotent: skips when bzImage is newer
# than this script, the fragment and the patches.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:-$ROOT/build/d1/linux}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd) # the build runs in the source tree
JOBS=${JOBS:-4}
VER=7.1
TAR_SHA=691f44797fbe790dc8a321604c927087526ad27b6d649925d60f8eed0a2564a0
# the bzImage this script gives with the build host's toolchain (Ubuntu 24.04: gcc 13.3.0, binutils 2.42),
# checked from scratch in two trees (docs/D1_REPORT.md §2, docs/B3_REPORT.md §5); another toolchain gives
# another image. 279bd147... was the image without patches.
BZ_SHA=c76612d4c264deaf982ce2d56762fc621ade90441ad6cb2532f5cbbe00d0058d
URL=https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-$VER.tar.xz
DL=$ROOT/vendor/_downloads/linux
FRAG=$ROOT/d1/guest/linux-d1.fragment
XFRAG=${2:-}
[ -z "$XFRAG" ] || XFRAG=$(cd "$(dirname "$XFRAG")" && pwd)/$(basename "$XFRAG")
PATCHES=$ROOT/d1/guest/patches
BASE=$ROOT/vendor/libvmm/examples/guest_images/x86_64/linux_config
SRC=$OUT/linux-$VER
HT=$OUT/hosttools

patch_set() { for p in "$PATCHES"/*.patch; do [ -f "$p" ] && sha256sum < "$p"; done | sha256sum | cut -c1-64; }
PSET=$(patch_set)
fresh=1
for p in "$PATCHES"/*.patch; do [ -f "$p" ] && [ "$p" -nt "$OUT/bzImage" ] && fresh=0; done
if [ -f "$OUT/bzImage" ] && [ "$OUT/bzImage" -nt "$0" ] && [ "$OUT/bzImage" -nt "$FRAG" ] && [ $fresh = 1 ] \
  && { [ -z "$XFRAG" ] || [ "$OUT/bzImage" -nt "$XFRAG" ]; }; then
  echo "[d1-linux] $OUT/bzImage up to date ($(cut -c1-16 "$OUT/bzImage.sha256"))"; exit 0
fi
mkdir -p "$DL" "$OUT" "$HT"
tar=$DL/linux-$VER.tar.xz
[ -f "$tar" ] || curl -sSfL -o "$tar" "$URL"
echo "$TAR_SHA  $tar" | sha256sum -c --status || { echo "[d1-linux] sha256 mismatch: $tar" >&2; exit 1; }

# host tools without root: bc (kernel/time/timeconst.bc), libelf headers (objtool)
if ! command -v bc >/dev/null || [ ! -f /usr/include/libelf.h ]; then
  if [ ! -f "$HT/.ok" ]; then
    (cd "$HT" && rm -f ./*.deb && apt-get download bc libelf-dev >/dev/null 2>&1) \
      || { echo "[d1-linux] apt-get download bc libelf-dev failed" >&2; exit 1; }
    for d in "$HT"/*.deb; do dpkg -x "$d" "$HT/root"; done
    mkdir -p "$HT/lib"
    ln -sf /usr/lib/x86_64-linux-gnu/libelf.so.1 "$HT/lib/libelf.so"
    touch "$HT/.ok"
  fi
  PATH=$HT/root/usr/bin:$PATH; export PATH
  HOSTCFLAGS_X="-I$HT/root/usr/include"
  HOSTLDFLAGS_X="-L$HT/lib"
else
  HOSTCFLAGS_X=""; HOSTLDFLAGS_X=""
fi

if [ ! -f "$SRC/Makefile" ] || [ "$(cat "$SRC/.uno-patches" 2>/dev/null)" != "$PSET" ]; then
  echo "[d1-linux] unpacking linux-$VER"
  rm -rf "$SRC"; tar -xJf "$tar" -C "$OUT"
  for p in "$PATCHES"/*.patch; do
    [ -f "$p" ] || continue
    echo "[d1-linux] patch $(basename "$p")"
    patch -s -p1 -F0 -d "$SRC" --no-backup-if-mismatch < "$p" || { echo "[d1-linux] patch failed: $p" >&2; exit 1; }
  done
  echo "$PSET" > "$SRC/.uno-patches"
fi
cd "$SRC"
cp "$BASE" .config
./scripts/kconfig/merge_config.sh -m .config "$FRAG" $XFRAG >/dev/null
# whatever rustc/pahole the PATH has must not leak into the configuration (CONFIG_RUSTC_VERSION etc.)
NOTOOLS="RUSTC=/nonexistent/rustc PAHOLE=/nonexistent/pahole"
make -s ARCH=x86_64 $NOTOOLS olddefconfig
bad=0
grep -hE '^CONFIG_[A-Z0-9_]+=' "$FRAG" $XFRAG | while read -r line; do
  grep -qx "$line" .config || { echo "[d1-linux] not in .config after olddefconfig: $line" >&2; echo x; }
done | grep -q x && bad=1
[ $bad = 0 ] || exit 1

# Linux's own objtool/resolve_btfids need the libelf headers; HOSTCFLAGS reaches them via the env
echo "[d1-linux] building bzImage: nice -n 10, $JOBS jobs (log $OUT/build.log)"
# fixed build stamps: the same source, config and compiler give the same bzImage (sha256 below)
export KBUILD_BUILD_TIMESTAMP='Fri Oct  9 00:00:00 UTC 2026' KBUILD_BUILD_USER=uno KBUILD_BUILD_HOST=uno-vmm KBUILD_BUILD_VERSION=1
nice -n 10 make ARCH=x86_64 -j"$JOBS" $NOTOOLS \
  HOSTCFLAGS="$HOSTCFLAGS_X" HOSTLDFLAGS="$HOSTLDFLAGS_X" bzImage > "$OUT/build.log" 2>&1 \
  || { tail -30 "$OUT/build.log" >&2; exit 1; }
cp arch/x86/boot/bzImage "$OUT/bzImage"
cp .config "$OUT/config"
sha256sum "$OUT/bzImage" | cut -d' ' -f1 > "$OUT/bzImage.sha256"
echo "[d1-linux] $OUT/bzImage sha256 $(cat "$OUT/bzImage.sha256")"
if [ "$(cat "$OUT/bzImage.sha256")" = "$BZ_SHA" ]; then
  echo "[d1-linux] same as the pinned image"
else
  echo "[d1-linux] NOTE: differs from the pinned image $BZ_SHA (toolchain or source changed?)"
fi
