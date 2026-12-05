#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Python 3.14.x without PPAs: uv (pinned release, sha256) -> python-build-standalone (uv checks its own
# embedded sha256) in $UNO_OPT/python; `python3.14` is linked into $UNO_OPT/bin (which env puts on PATH).
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/scripts/linux/lib.sh"
UV_VER=0.12.23
UV_SHA=9167d72b3319674b6303c4cbe071854bba13ebdf3d76b1a7cbdc175471fb66d6
PY_VER=3.14.4
mkdir -p "$UNO_OPT/bin" "$UNO_OPT/uv"
if [ ! -x "$UNO_OPT/uv/uv" ]; then
  W=$ROOT/vendor/_downloads/uv-$UV_VER
  mkdir -p "$W"
  [ -f "$W/uv.tar.gz" ] || curl -sSfL -o "$W/uv.tar.gz" \
    "https://github.com/astral-sh/uv/releases/download/$UV_VER/uv-x86_64-unknown-linux-gnu.tar.gz"
  sha256_check "$UV_SHA" "$W/uv.tar.gz" || { echo "[install-python] uv sha256 mismatch" >&2; exit 1; }
  tar -xzf "$W/uv.tar.gz" -C "$UNO_OPT/uv" --strip-components=1
fi
export UV_PYTHON_INSTALL_DIR=$UNO_OPT/python UV_PYTHON_BIN_DIR=$UNO_OPT/bin UV_NO_CONFIG=1 UV_CACHE_DIR=$UNO_OPT/uv-cache
"$UNO_OPT/uv/uv" python install --no-progress "$PY_VER"
ls -la "$UNO_OPT/bin"
"$UNO_OPT/bin/python3.14" --version
