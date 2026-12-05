#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# QEMU 11.1.2 (the pinned test emulator) + tests/vtd/qemu-vtd-test.patch, x86_64-softmmu only, into
# build/qemu-vtd/install. TEST ONLY (docs/E2_VTD_IR_REPORT.md): the patch closes three gaps of QEMU's
# intel-iommu model that would hide what the E2 tests check, nothing else:
#   - GCMD.CFI / GSTS.CFIS: stock QEMU lets interrupts in the compatibility format through while
#     interrupt remapping is on; real VT-d blocks them unless CFIS is set (spec 5.1.4);
#   - a device's DMA (pci_dma_rw) carries the requester ID of the device; in stock QEMU it carries
#     none, so a DMA write to the interrupt range (0xfeexxxxx) skips the source ID check;
#   - the IOAPIC's messages (TCG; with kernel-irqchip=split they are KVM routes, unchanged) carry the
#     IOAPIC's source ID (ff:00.0, its DMAR device scope); in stock QEMU none, so the source ID of
#     the IOAPIC's entries is not checked.
# The installed ~/opt/qemu-11.1.2 is not touched. The tarball is checked against the sha256 pin of
# deps.lock; an existing copy (QEMU_TARBALL, or build/qemu-mc of another worktree) avoids a download.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VER=11.1.2
SHA=731b5681e4bb18be313231579b8efd0296c5b015fa36dc533874b639ba838016
PATCH=$ROOT/tests/vtd/qemu-vtd-test.patch
W=$ROOT/build/qemu-vtd
PREFIX=$W/install
STAMP=$PREFIX/.patched-$(sha256sum "$PATCH" | cut -c1-16)
[ -f "$STAMP" ] && { echo "[qemu-vtd] $PREFIX is up to date"; exit 0; }
mkdir -p "$W"
T=$W/qemu-$VER.tar.xz
if [ ! -f "$T" ]; then
  for c in ${QEMU_TARBALL:-} "$ROOT/build/qemu-mc/qemu-$VER.tar.xz" "$HOME"/wt/*/build/qemu-mc/qemu-$VER.tar.xz; do
    [ -f "$c" ] && { cp "$c" "$T"; break; }
  done
fi
[ -f "$T" ] || curl -sSfL -o "$T" "https://download.qemu.org/qemu-$VER.tar.xz"
echo "$SHA  $T" | sha256sum -c --quiet
rm -rf "$W/src" "$W/build" "$PREFIX"
mkdir -p "$W/src" "$W/build"
tar -xJf "$T" -C "$W/src"
(cd "$W/src/qemu-$VER" && patch -p1 -F0 -s < "$PATCH")
cd "$W/build"
"$W/src/qemu-$VER/configure" --prefix="$PREFIX" --target-list=x86_64-softmmu \
  --enable-slirp --disable-docs --disable-gtk --disable-sdl --disable-vnc --disable-opengl \
  --disable-guest-agent --disable-curses --disable-werror > "$W/configure.log" 2>&1 || { tail -30 "$W/configure.log"; exit 1; }
nice -n 10 make -j"${JOBS:-4}" > "$W/make.log" 2>&1 || { tail -40 "$W/make.log"; exit 1; }
make install > "$W/install.log" 2>&1 || { tail -20 "$W/install.log"; exit 1; }
rm -rf "$W/src" "$W/build"
touch "$STAMP"
"$PREFIX/bin/qemu-system-x86_64" --version | head -1
echo "[qemu-vtd] done: $PREFIX"
