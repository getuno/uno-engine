#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Replay every target of this crate over its committed inputs (seeds/<target>/, regressions/<target>/):
# a crash, a panic or a failed property fails the script. Gap 8.1.
#   PATH=$HOME/.cargo/bin:$PATH ./replay.sh [TARGET...]
set -eu
cd "$(dirname "$0")"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$HOME/.cache/uno-vmm-build/fuzz81/target}
TARGETS=${*:-"parse manager ring ring_blk ring_net ctl_rsp"}
for t in $TARGETS; do
  dirs=""
  for d in seeds/$t regressions/$t; do [ -d "$d" ] && dirs="$dirs $d"; done
  [ -n "$dirs" ] || { echo "replay: $t: no inputs"; continue; }
  cargo fuzz build -O -a "$t" >/dev/null 2>&1 || cargo fuzz build -O -a "$t"
  n=$(cat $(find $dirs -type f) /dev/null | wc -c)
  # -runs=0 over directories: every file once
  "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/$t" -runs=0 -rss_limit_mb=2048 $dirs >/dev/null 2>&1 \
    || { echo "replay: $t: FAILED"; "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/$t" -runs=0 $dirs 2>&1 | grep -A5 panicked; exit 1; }
  echo "replay: $t: $(find $dirs -type f | wc -l) inputs ($n bytes): PASS"
done
