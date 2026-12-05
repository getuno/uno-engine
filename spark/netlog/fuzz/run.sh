#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# The netlog fuzz targets under libFuzzer (docs/FUZZING.md, "netlog"):
#   netlog/fuzz/run.sh build                         clang -fsanitize=fuzzer,address,undefined
#   netlog/fuzz/run.sh run <netlog_rx|netlog_tx|all> [seconds] [processes]
#   netlog/fuzz/run.sh merge                         the grown corpus, minimized, into netlog/fuzz/corpus/<t>
#   netlog/fuzz/run.sh repro <target> <file>         one input, with the stack of what failed
# Without a clang that has the fuzzer runtime it runs itself in the uno-fuzz:1 container
# (fuzz/docker/Dockerfile). Work (grown corpus, artifacts, binaries) goes to $NETLOG_FUZZ_WORK
# (default ~/.cache/netlog-fuzz), logs to $FUZZ_LOG (default ~/log/fuzz). Every run is nice 15 and
# stops at 4 GiB of memory. The quick check without libFuzzer is `make -C netlog fuzz-smoke`.
set -euo pipefail
cd "$(dirname "$0")"
FUZZ=$PWD
NL=$(dirname "$FUZZ")
WORK=${NETLOG_FUZZ_WORK:-$HOME/.cache/netlog-fuzz}
LOG=${FUZZ_LOG:-$HOME/log/fuzz}
CC=${FUZZ_CC:-clang-18}
TARGETS="netlog_rx netlog_tx"

if ! command -v "$CC" >/dev/null 2>&1 || ! echo 'int LLVMFuzzerTestOneInput(const char *d, unsigned long n){(void)d;(void)n;return 0;}' |
        "$CC" -x c -fsanitize=fuzzer - -o /dev/null 2>/dev/null; then
    [ -z "${NETLOG_FUZZ_IN_DOCKER:-}" ] || { echo "run.sh: no $CC with libFuzzer in the container either" >&2; exit 2; }
    IMAGE=${FUZZ_IMAGE:-uno-fuzz:1}
    docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "run.sh: no $CC with libFuzzer and no image $IMAGE (docker build -t $IMAGE fuzz/docker)" >&2; exit 2; }
    mkdir -p "$WORK" "$LOG"
    exec docker run --rm -i -u "$(id -u):$(id -g)" -v "$HOME:$HOME" -e HOME="$HOME" \
        -e PATH="/usr/lib/llvm-18/bin:/usr/local/bin:/usr/bin:/bin" -e NETLOG_FUZZ_IN_DOCKER=1 \
        -e NETLOG_FUZZ_WORK="$WORK" ${NETLOG_FUZZ_NOBUILD:+-e NETLOG_FUZZ_NOBUILD=1} -e FUZZ_LOG="$LOG" -w "$FUZZ" "$IMAGE" ./run.sh "$@"
fi

build() {
    mkdir -p "$WORK/bin"
    for t in $TARGETS; do
        nice -n 10 "$CC" -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=fuzzer,address,undefined \
            -fno-sanitize-recover=undefined -I"$NL" "$FUZZ/$t.c" "$NL/proto.c" "$NL/sha256.c" -o "$WORK/bin/$t"
    done
}

run_one() { # target seconds processes
    local t=$1 secs=$2 procs=$3
    mkdir -p "$WORK/corpus/$t" "$WORK/artifacts/$t" "$LOG"
    local par=()
    [ "$procs" -gt 1 ] && par=(-fork="$procs")
    echo "$(date -u +%FT%TZ) $t: ${secs}s, $procs process(es)" >>"$LOG/$t.log"
    set +e
    nice -n 15 "$WORK/bin/$t" -rss_limit_mb=4096 -max_len=4096 -max_total_time="$secs" -print_final_stats=1 \
        -artifact_prefix="$WORK/artifacts/$t/" "${par[@]}" "$WORK/corpus/$t" "$FUZZ/corpus/$t" >>"$LOG/$t.log" 2>&1
    local rc=$?
    set -e
    echo "$(date -u +%FT%TZ) $t: rc=$rc artifacts: $(ls "$WORK/artifacts/$t" | wc -l)" | tee -a "$LOG/$t.log"
}

case "${1:-}" in
build) build ;;
run)
    [ $# -ge 2 ] || { echo "usage: run.sh run <target|all> [seconds] [processes]" >&2; exit 2; }
    [ -n "${NETLOG_FUZZ_NOBUILD:-}" ] || build # NETLOG_FUZZ_NOBUILD=1: two runs side by side on one build
    ts=$2; [ "$ts" = all ] && ts=$TARGETS
    for t in $ts; do run_one "$t" "${3:-600}" "${4:-1}"; done
    ;;
merge)
    build
    for t in $TARGETS; do
        tmp=$(mktemp -d "$WORK/merge.XXXX")
        "$WORK/bin/$t" -merge=1 -max_len=4096 "$tmp" "$FUZZ/corpus/$t" "$WORK/corpus/$t" >/dev/null 2>&1
        rm -rf "$FUZZ/corpus/$t" && mv "$tmp" "$FUZZ/corpus/$t" && chmod 755 "$FUZZ/corpus/$t"
        echo "$t: $(ls "$FUZZ/corpus/$t" | wc -l) inputs, $(du -sh "$FUZZ/corpus/$t" | cut -f1)"
    done
    ;;
repro)
    [ $# -eq 3 ] || { echo "usage: run.sh repro <target> <file>" >&2; exit 2; }
    build
    "$WORK/bin/$2" "$3"
    ;;
*) sed -n '2,10p' "$0"; exit 2 ;;
esac
