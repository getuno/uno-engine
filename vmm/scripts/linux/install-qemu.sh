#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Build QEMU from the official source tarball into $UNO_OPT/qemu-<ver> (default ~/opt/qemu-11.1.2).
# Why not the distro QEMU: only QEMU >= 11.1.2 emulates AMD SVM + NPT the way tests/svm and V5a expect.
# Only aarch64-softmmu and x86_64-softmmu; user-mode netdev needs libslirp-dev.
# Verification: sha256 of the tarball (pin in deps.lock) AND the PGP signature (Michael Roth's release
# key, fingerprint pinned below) in a throw-away GNUPGHOME.
# Apt packages (root, once): libglib2.0-dev libpixman-1-dev libslirp-dev flex bison  (+ build-essential, ninja-build, python3-venv)
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/scripts/linux/lib.sh"
VER=11.1.2
SHA=731b5681e4bb18be313231579b8efd0296c5b015fa36dc533874b639ba838016
FPR=CEACC9E15534EBABB82D3FA03353C9CEF108B584
PREFIX=$UNO_OPT/qemu-$VER
if [ -x "$PREFIX/bin/qemu-system-x86_64" ] && [ "$("$PREFIX/bin/qemu-system-x86_64" --version | sed -n '1s/.*version //p')" = "$VER" ]; then
  echo "[install-qemu] $PREFIX already has QEMU $VER"; exit 0
fi
W=$ROOT/vendor/_downloads/qemu-$VER        # its own directory; the tarball is untrusted until checked
mkdir -p "$W"
[ -f "$W/qemu-$VER.tar.xz" ] || curl -sSfL -o "$W/qemu-$VER.tar.xz" "https://download.qemu.org/qemu-$VER.tar.xz"
[ -f "$W/qemu-$VER.tar.xz.sig" ] || curl -sSfL -o "$W/qemu-$VER.tar.xz.sig" "https://download.qemu.org/qemu-$VER.tar.xz.sig"
sha256_check "$SHA" "$W/qemu-$VER.tar.xz" || { echo "[install-qemu] sha256 mismatch" >&2; exit 1; }
export GNUPGHOME=$W/gnupg
mkdir -p -m 700 "$GNUPGHOME"
gpg --batch --keyserver hkps://keys.openpgp.org --recv-keys "$FPR" >/dev/null 2>&1
gpg --batch --status-fd 1 --verify "$W/qemu-$VER.tar.xz.sig" "$W/qemu-$VER.tar.xz" 2>/dev/null \
  | grep -q "^\[GNUPG:\] VALIDSIG $FPR " || { echo "[install-qemu] PGP signature is not valid for $FPR" >&2; exit 1; }
echo "[install-qemu] sha256 and PGP (fingerprint $FPR) OK"
rm -rf "$W/src" "$W/build"
mkdir -p "$W/src" "$W/build"
tar -xJf "$W/qemu-$VER.tar.xz" -C "$W/src"
cd "$W/build"
"$W/src/qemu-$VER/configure" --prefix="$PREFIX" --target-list=aarch64-softmmu,x86_64-softmmu \
  --enable-slirp --disable-docs --disable-gtk --disable-sdl --disable-vnc --disable-opengl \
  --disable-guest-agent --disable-curses --disable-werror > "$W/configure.log" 2>&1 || { tail -30 "$W/configure.log"; exit 1; }
nice -n 10 make -j"$(uno_jobs)" > "$W/make.log" 2>&1 || { tail -40 "$W/make.log"; exit 1; }
make install > "$W/install.log" 2>&1 || { tail -20 "$W/install.log"; exit 1; }
"$PREFIX/bin/qemu-system-x86_64" --version | head -1
rm -rf "$W/src" "$W/build"      # sources are not needed after install
rm -f "$W/qemu-$VER.tar.xz"
echo "[install-qemu] done: $PREFIX"
