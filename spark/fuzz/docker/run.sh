#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# fuzz/run.sh inside the uno-fuzz:1 container (fuzz/docker/Dockerfile): for a machine without
# clang's fuzzer runtime. The repository and the host's Rust toolchain are mounted
# at their own paths, so target/, work/, artifacts/ and ~/log/fuzz land where fuzz/run.sh
# expects them; the container runs as the calling user.
#
#   fuzz/docker/run.sh build | run <target|all> [seconds] [processes] | status | merge | repro | cover
#
# FUZZ_JOBS, FUZZ_LOG, FUZZ_RT pass through. Build the image once:
#   docker build -t uno-fuzz:1 fuzz/docker
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${FUZZ_IMAGE:-uno-fuzz:1}
docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "fuzz/docker/run.sh: no image $IMAGE; docker build -t $IMAGE fuzz/docker" >&2; exit 2; }
mkdir -p "${FUZZ_LOG:-$HOME/log/fuzz}"
exec docker run --rm -i \
    -u "$(id -u):$(id -g)" \
    -v "$HOME:$HOME" \
    -e HOME="$HOME" -e USER="${USER:-fuzz}" \
    -e PATH="$HOME/.cargo/bin:/usr/lib/llvm-18/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    -e FUZZ_JOBS="${FUZZ_JOBS:-6}" -e FUZZ_LOG="${FUZZ_LOG:-$HOME/log/fuzz}" ${FUZZ_RT:+-e FUZZ_RT="$FUZZ_RT"} \
    ${FUZZ_LINKER:+-e CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$FUZZ_LINKER"} \
    -w "$PWD" "$IMAGE" ./run.sh "$@"
