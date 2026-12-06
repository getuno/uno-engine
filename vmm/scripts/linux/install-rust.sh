#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# rustup + toolchain 1.99.0 (profile minimal, llvm-tools, aarch64-unknown-none, x86_64-unknown-uefi) into $UNO_OPT/{rustup,cargo}.
# Nothing outside $UNO_OPT is touched (no ~/.rustup, no shell profile edits).
# rustup-init is pinned by sha256 (deps.lock); toolchain components are verified by rustup itself
# against the signed-over-HTTPS channel manifest.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/scripts/linux/lib.sh"
RUSTUP_VER=1.29.0
RUSTUP_SHA=4acc9acc76d5079515b46346a485974457b5a79893cfb01112423c89aeb5aa10
TC=1.99.0
export RUSTUP_HOME=$UNO_OPT/rustup CARGO_HOME=$UNO_OPT/cargo
if [ -x "$CARGO_HOME/bin/rustup" ] && "$CARGO_HOME/bin/rustup" run "$TC" rustc --version >/dev/null 2>&1; then
  echo "[install-rust] toolchain $TC already installed in $RUSTUP_HOME"
else
  W=$ROOT/vendor/_downloads/rustup-$RUSTUP_VER
  mkdir -p "$W"
  [ -f "$W/rustup-init" ] || curl -sSfL -o "$W/rustup-init" \
    "https://static.rust-lang.org/rustup/archive/$RUSTUP_VER/x86_64-unknown-linux-gnu/rustup-init"
  sha256_check "$RUSTUP_SHA" "$W/rustup-init" || { echo "[install-rust] rustup-init sha256 mismatch" >&2; exit 1; }
  chmod +x "$W/rustup-init"
  "$W/rustup-init" -y --no-modify-path --profile minimal --default-toolchain none >/dev/null 2>&1
fi
PATH=$CARGO_HOME/bin:$PATH
rustup toolchain install "$TC" --profile minimal -c llvm-tools -t aarch64-unknown-none -t x86_64-unknown-uefi --no-self-update
rustup default "$TC" >/dev/null
rustc --version
