#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# QEMU 11.1.2 (the pinned test emulator, scripts/linux/install-qemu.sh) + scripts/s5/qemu-tsc-ratio.patch,
# x86_64-softmmu only, into build/qemu-tsc/install. The patch is a TEST emulator for guest TSC scaling
# (S5, docs/SNAPSHOT_CPU_PROFILE.md step 3): under TCG, -cpu ...,tsc-frequency=HZ makes the TSC tick at
# HZ of the virtual clock (so two instances are "hosts" with different TSC frequencies), and the AMD
# TSC_RATIO MSR (0xC0000104, CPUID 8000000A EDX[4] TscRateMsr) is emulated: it scales RDTSC/RDTSCP in
# guest mode. The installed ~/opt/qemu-11.1.2 is not touched. Used by `make s5-svm`.
# The tarball is checked against the sha256 pin of deps.lock (the same file install-qemu.sh verifies with PGP).
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VER=11.1.2
SHA=731b5681e4bb18be313231579b8efd0296c5b015fa36dc533874b639ba838016
W=$ROOT/build/qemu-tsc
PREFIX=$W/install
STAMP=$PREFIX/.patched-$(sha256sum "$ROOT/scripts/s5/qemu-tsc-ratio.patch" | cut -c1-16)
[ -f "$STAMP" ] && { echo "[qemu-tsc] $PREFIX is up to date"; exit 0; }
mkdir -p "$W"
T=$W/qemu-$VER.tar.xz
[ -f "$T" ] || curl -sSfL -o "$T" "https://download.qemu.org/qemu-$VER.tar.xz"
echo "$SHA  $T" | sha256sum -c --quiet
rm -rf "$W/src" "$W/build" "$PREFIX"
mkdir -p "$W/src" "$W/build"
tar -xJf "$T" -C "$W/src"
(cd "$W/src/qemu-$VER" && patch -p1 -F0 -s < "$ROOT/scripts/s5/qemu-tsc-ratio.patch")
cd "$W/build"
"$W/src/qemu-$VER/configure" --prefix="$PREFIX" --target-list=x86_64-softmmu \
  --enable-slirp --disable-docs --disable-gtk --disable-sdl --disable-vnc --disable-opengl \
  --disable-guest-agent --disable-curses --disable-werror > "$W/configure.log" 2>&1 || { tail -30 "$W/configure.log"; exit 1; }
nice -n 10 make -j"${JOBS:-4}" > "$W/make.log" 2>&1 || { tail -40 "$W/make.log"; exit 1; }
make install > "$W/install.log" 2>&1 || { tail -20 "$W/install.log"; exit 1; }
rm -rf "$W/src" "$W/build"
touch "$STAMP"
"$PREFIX/bin/qemu-system-x86_64" --version | head -1
echo "[qemu-tsc] done: $PREFIX"
