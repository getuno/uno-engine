#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# uno-vmm 8.1: build and run the frame filter harness in uno-fuzz:1 (clang-18, libFuzzer, ASan/UBSan).
#   v13/fuzz/frame_filter/run.sh [libFuzzer args...]     e.g. -max_total_time=600, or a file to replay
# WORK (default ~/.cache/uno-vmm-build/fuzz81): bin/fuzz_filter, corpus/filter, artifacts/filter.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
V13=$(cd "$HERE/../.." && pwd)
WORK=${WORK:-${UNO_CACHE:-$HOME/.cache/uno-vmm-build}/fuzz81}
mkdir -p "$WORK/bin" "$WORK/corpus/filter" "$WORK/artifacts/filter"
exec docker run --rm --init --entrypoint sh --user "$(id -u):$(id -g)" -e ASAN_OPTIONS=detect_leaks=1 \
  -v "$HERE:/h:ro" -v "$V13:/v:ro" -v "$WORK:/w" -w /w uno-fuzz:1 -c '
set -eu
clang-18 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -I/v \
  -o /w/bin/fuzz_filter.new /h/fuzz_filter.c /v/frame_filter.c && mv /w/bin/fuzz_filter.new /w/bin/fuzz_filter
exec nice -n 15 /w/bin/fuzz_filter -rss_limit_mb=2048 -timeout=10 -max_len=1600 -artifact_prefix=/w/artifacts/filter/ \
  -print_final_stats=1 "$@" /w/corpus/filter /h/seeds' sh "$@"
