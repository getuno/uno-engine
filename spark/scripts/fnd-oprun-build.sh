#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the op cell (guest/fnd-oprun) for wasm32-wasip1 and print the module's path.
#   scripts/fnd-oprun-build.sh            → $CARGO_TARGET_DIR/wasm32-wasip1/release/fnd_oprun.wasm
# Env: CARGO_TARGET_DIR (default guest/fnd-oprun/target), CARGO_BUILD_JOBS. Needs the target:
#   rustup target add wasm32-wasip1
# Host N runs it with FND_RUNNER=cell:<path> (every op in its own cell); the tests of
# uno-foundation-serve pick it up from FND_OPRUN_WASM or this default location.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
export PATH=$HOME/.cargo/bin:$PATH CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$here/guest/fnd-oprun/target}
(cd "$here/guest/fnd-oprun" && cargo build -q --release --target wasm32-wasip1 ${CARGO_BUILD_JOBS:+-j $CARGO_BUILD_JOBS})
echo "$CARGO_TARGET_DIR/wasm32-wasip1/release/fnd_oprun.wasm"
