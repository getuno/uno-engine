#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# uno-vmm 8.1: run a libvmm harness in the uno-fuzz:1 container (build.sh first).
#   v13/fuzz/libvmm/run.sh blk|net [libFuzzer args...]       # fuzz: corpus in $WORK/corpus/<h>, seeds/<h> merged in
#   v13/fuzz/libvmm/run.sh blk FILE...                       # run single inputs (FILE under $WORK or this dir)
# WORK (default ~/.cache/uno-vmm-build/fuzz81): bin/ (BIN=another dir under WORK), corpus/, artifacts/.
# Runs at nice 15, RSS limit 2 GB.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-${UNO_CACHE:-$HOME/.cache/uno-vmm-build}/fuzz81}
H=$1; shift
mkdir -p "$WORK/corpus/$H" "$WORK/artifacts/$H"
exec docker run --rm --init --entrypoint nice --user "$(id -u):$(id -g)" ${FUZZ_DOCKER_OPTS:-} \
  -e FUZZ_VERBOSE -e FUZZ_ASSERT_ABORT -e UBSAN_OPTIONS=print_stacktrace=1 -e ASAN_OPTIONS=detect_leaks=0 \
  -v "$HERE:/h:ro" -v "$WORK:/w" -w /w uno-fuzz:1 -n 15 "/w/${BIN:-bin}/fuzz_$H" -rss_limit_mb=2048 -timeout=10 \
  -artifact_prefix="/w/artifacts/$H/" "$@"
