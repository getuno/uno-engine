#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Run a command in the uno-vmm stand container (docs/LINUX_HOST.md, Docker stand).
#
#   scripts/linux/docker/run.sh make deps          # from any worktree: the worktree is the git top level of $PWD
#   scripts/linux/docker/run.sh make d1 d1-run
#   scripts/linux/docker/run.sh                    # interactive shell
#   scripts/linux/docker/run.sh --build-image      # (re)build the image only
#
# What is where (all on the host disk, nothing in /tmp):
#   image        uno-vmm-stand:1   (ubuntu:24.04 + apt packages + QEMU 11.1.2 in /opt/uno; Dockerfile next to this file)
#   /work        the worktree (bind mount, same uid/gid as on the host)
#   /work/build  $UNO_CACHE/<worktree name>/build   (UNO_CACHE default ~/.cache/uno-vmm-build)
#   $HOME        $UNO_CACHE/home   shared by all worktrees: ~/opt (Rust 1.99.0, Python 3.14 — installed on first
#                use by the stand's own install-*.sh, cargo registry), ~/.cache. QEMU is a symlink into the image.
#   vendor/, out/  stay in the worktree (fetched by make deps; not in git)
# Environment passed through: JOBS (default 5), CARGO_BUILD_JOBS (= JOBS), D1_KJOBS (= JOBS),
# UNO_VMM_PORT_RANGE (default 42000-42299), UNO_DOCKER_OPTS (extra docker run options, e.g. "--memory 12g").
# The container only needs the network for downloads (make deps, first install); tests bind 127.0.0.1 inside it.
set -eu
D=$(cd "$(dirname "$0")" && pwd)
IMAGE=${UNO_IMAGE:-uno-vmm-stand:1}
JOBS=${JOBS:-5}
UNO_CACHE=${UNO_CACHE:-$HOME/.cache/uno-vmm-build}
WT=${UNO_WT:-$(cd "$D/../../.." && pwd)}   # the checkout this script is in (in uno-engine: vmm/, not the repo root)
WT=$(cd "$WT" && pwd)
NAME=$(basename "$WT")
say() { printf '[stand] %s\n' "$*" >&2; }

build_image() {
  say "building $IMAGE (JOBS=$JOBS; QEMU 11.1.2 from source, ~10-20 min the first time)"
  docker build --build-arg "JOBS=$JOBS" -t "$IMAGE" -f "$D/Dockerfile" "$D/.." 
}
if [ "${1:-}" = --build-image ]; then build_image; exit 0; fi
docker image inspect "$IMAGE" >/dev/null 2>&1 || build_image

[ -f "$WT/Makefile" ] && [ -f "$WT/scripts/linux/host.mk" ] || { say "$WT is not a uno-vmm checkout"; exit 1; }
mkdir -p "$UNO_CACHE/home/opt" "$UNO_CACHE/$NAME/build" "$WT/build" "$WT/out"

# a worktree's .git is a file pointing into the main repo: mount that .git dir at the same path so git works inside
GITMOUNT=
if [ -f "$WT/.git" ]; then
  gd=$(sed -n 's/^gitdir: //p' "$WT/.git"); gd=$(cd "$gd" && pwd)
  common=$(cd "$gd" && cd "$(cat commondir 2>/dev/null || echo .)" && pwd)
  GITMOUNT="-v $common:$common"
fi
TTY=; [ -t 0 ] && [ -t 1 ] && TTY=-it
if [ $# -eq 0 ]; then set -- bash; TTY=-it; fi

# first use: Python 3.14 and Rust 1.99.0 into ~/opt (idempotent, quick when present; one container at a time)
INIT='mkdir -p "$HOME/opt" && ln -sfn /opt/uno/qemu-11.1.2 "$HOME/opt/qemu-11.1.2" &&
  flock "$HOME/opt/.init-lock" sh -c "[ -x \"\$HOME/opt/bin/python3.14\" ] || nice -n 10 scripts/linux/install-python.sh >\"\$HOME/opt/install-python.log\" 2>&1 || { tail -5 \"\$HOME/opt/install-python.log\"; exit 1; };
    [ -x \"\$HOME/opt/cargo/bin/cargo\" ] && \"\$HOME/opt/cargo/bin/rustup\" run 1.99.0 rustc --version >/dev/null 2>&1 || nice -n 10 scripts/linux/install-rust.sh >\"\$HOME/opt/install-rust.log\" 2>&1 || { tail -5 \"\$HOME/opt/install-rust.log\"; exit 1; }"'

exec docker run --rm --init $TTY --name "uno-stand-$NAME-$$" \
  --user "$(id -u):$(id -g)" -e HOME=/home/build -e USER=build \
  -e "JOBS=$JOBS" -e "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-$JOBS}" -e "D1_KJOBS=${D1_KJOBS:-$JOBS}" \
  -e "UNO_VMM_PORT_RANGE=${UNO_VMM_PORT_RANGE:-42000-42299}" -e UNO_OPT=/home/build/opt \
  -v "$WT:/work" -v "$UNO_CACHE/$NAME/build:/work/build" -v "$UNO_CACHE/home:/home/build" $GITMOUNT \
  -w /work ${UNO_DOCKER_OPTS:-} "$IMAGE" sh -c "$INIT"' && exec nice -n 10 "$@"' sh "$@"
