#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Wasmtime 49.0.2 for the seL4 cell runtime with one small Uno patch: the engine's epoch counter can
# live outside the engine (Config::epoch_counter_external). The cell puts it in its mailbox page and
# the cell manager advances it on every MCS budget expiry while the cell is stopped — the in-cell
# CPU limit (docs/S1D_E2E.md §7). Only the cell crate uses this copy ([patch.crates-io] in
# cell-system/cell/Cargo.toml); the gateway, the native suites and the sim use stock Wasmtime.
#
# Source: the crate cargo already downloaded and verified (~/.cargo/registry), else crates.io with the
# checksum pinned in cell-system/cell/Cargo.lock. Output: vendor/wasmtime-49.0.2-spark (gitignored).
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/vendor/wasmtime-49.0.2-spark"
PATCH="$ROOT/cell-system/patches/wasmtime-49.0.2-external-epoch.patch"
SUM=1801b9c9f91e16e352ed77656824e7c4556a7538dbfc1a50b37243f0e12ea045
STAMP="$OUT/.uno-patched"
if [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$(shasum -a 256 "$PATCH" | cut -d' ' -f1)" ]; then
  exit 0
fi
rm -rf "$OUT"
SRC="$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/wasmtime-49.0.2 2>/dev/null | head -1 || true)"
if [ -n "$SRC" ]; then
  cp -R "$SRC" "$OUT"
else
  TMP="$(mktemp -d)"
  curl -sSfL -o "$TMP/w.crate" https://static.crates.io/crates/wasmtime/wasmtime-49.0.2.crate
  echo "$SUM  $TMP/w.crate" | shasum -a 256 -c - >/dev/null
  tar -xzf "$TMP/w.crate" -C "$TMP"
  mv "$TMP/wasmtime-49.0.2" "$OUT"
  rm -rf "$TMP"
fi
(cd "$OUT" && patch -s -p1 < "$PATCH")
shasum -a 256 "$PATCH" | cut -d' ' -f1 > "$STAMP"
echo "wasmtime 49.0.2 + external epoch -> $OUT"
