#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Official Microkit SDK 2.3.1 (linux-x86-64) -> vendor/microkit/microkit-sdk-2.3.1.
# Checked as on macOS: PGP signature of Julia Vassiliki (UNSW), fingerprint
# FE91 4864 43B0 F4EB 9ECC 3652 4D86 8A34 EDF3 FDCA, checked in a throw-away GNUPGHOME; plus the sha256 below
# (computed after the signature verified; pinned in deps.lock).
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/scripts/linux/lib.sh"
VER=2.3.1
SHA=b1b285b8785db7557eba6d0665dd4fbf2f265ea5c0b39d6f91ae3dcc43d2c424
FPR=FE91486443B0F4EB9ECC36524D868A34EDF3FDCA
NAME=microkit-sdk-$VER-linux-x86-64.tar.gz
DEST=$ROOT/vendor/microkit
if [ "$(cat "$DEST/microkit-sdk-$VER/VERSION" 2>/dev/null)" = "$VER" ]; then
  echo "[install-microkit-sdk] $DEST/microkit-sdk-$VER already there"; exit 0
fi
W=$ROOT/vendor/_downloads/microkit-$VER
mkdir -p "$W" "$DEST"
for f in "$NAME" "$NAME.asc"; do
  [ -f "$W/$f" ] || curl -sSfL -o "$W/$f" "https://github.com/seL4/microkit/releases/download/$VER/$f"
done
sha256_check "$SHA" "$W/$NAME" || { echo "[install-microkit-sdk] sha256 mismatch" >&2; exit 1; }
export GNUPGHOME=$W/gnupg
mkdir -p -m 700 "$GNUPGHOME"
gpg --batch --keyserver hkps://keys.openpgp.org --recv-keys "$FPR" >/dev/null 2>&1
gpg --batch --status-fd 1 --verify "$W/$NAME.asc" "$W/$NAME" 2>/dev/null \
  | grep -q "^\[GNUPG:\] VALIDSIG $FPR " || { echo "[install-microkit-sdk] PGP signature not valid for $FPR" >&2; exit 1; }
if tar -tzf "$W/$NAME" | grep -E '(^/|\.\./)'; then echo "[install-microkit-sdk] unsafe paths" >&2; exit 1; fi
tar -xzf "$W/$NAME" -C "$DEST"
[ "$(cat "$DEST/microkit-sdk-$VER/VERSION")" = "$VER" ]
rm -f "$W/$NAME"
echo "[install-microkit-sdk] PGP + sha256 OK -> $DEST/microkit-sdk-$VER"
