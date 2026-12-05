#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# The fuzz targets of the night of 12.11 (GAPS Z1, docs/EDGE_FUZZ.md "night run"): env.AI streams
# through the edge, fetch bodies in parts, the keeper's sidecars. One target at a time, each for
# $1 seconds, nice 19, one core; corpora, crashes and logs under $FUZZ_OUT.
#   scripts/fuzz-night.sh 60              # a smoke run of every target
#   scripts/fuzz-night.sh 1200 sidecar    # one target, 20 minutes
# Needs nightly and cargo-fuzz. CARGO_TARGET_DIR: one build dir for all three crates.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SECS=${1:?seconds per target}
shift
ALL="open_chunked edge_open relay body_scan fetch_big sidecar"
T=${*:-$ALL}
FUZZ_OUT=${FUZZ_OUT:-$HOME/.cache/spark-fuzz-night}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$HOME/.cache/spark-target-fuzz}
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-1}
CARGO=${CARGO:-$HOME/.cargo/bin/cargo}
crate() {
  case $1 in
    open_chunked|edge_open) echo "$ROOT/edge/core/fuzz" ;;
    relay|body_scan|fetch_big) echo "$ROOT/fetch/core/fuzz" ;;
    sidecar) echo "$ROOT/crates/uno-repl/fuzz" ;;
    *) echo "unknown target $1" >&2; exit 2 ;;
  esac
}
maxlen() {
  case $1 in
    edge_open|fetch_big) echo 4096 ;;
    sidecar) echo 2048 ;;
    *) echo 0 ;;
  esac
}
for t in $T; do
  d=$(crate "$t")
  mkdir -p "$FUZZ_OUT/corpus/$t" "$FUZZ_OUT/artifacts/$t"
  ml=$(maxlen "$t")
  extra=""
  # The slow targets start from short seeds; libFuzzer's len_control would keep them that short for
  # hours (the 20-minute run on 12.11 never grew past the longest seed: fetch_big 53 bytes).
  [ "$ml" != 0 ] && extra="-max_len=$ml -len_control=0"
  (cd "$d" && nice -n 19 "$CARGO" +nightly fuzz run -O "$t" "$FUZZ_OUT/corpus/$t" "corpus/$t" -- \
    -max_total_time="$SECS" -rss_limit_mb=2048 -timeout=60 $extra -print_final_stats=1 \
    -artifact_prefix="$FUZZ_OUT/artifacts/$t/") > "$FUZZ_OUT/$t.log" 2>&1
  echo "== $t: $(grep -E '^#[0-9]+.*DONE' "$FUZZ_OUT/$t.log" | tail -1) crashes: $(ls "$FUZZ_OUT/artifacts/$t" | wc -l)"
done
