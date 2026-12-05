#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# The Spark build stand: docker with $HOME mounted as it is, our uid, no network services.
# usage: run.sh <command…>   (runs in the repo this script lives in)
# STAND_CPUS (8), STAND_MEM (10g), STAND_NICE (10; 0 for timing runs).
# NATIVE=1: no docker - the command runs here directly (cwd the repo, nice STAND_NICE, env passed through), with
#   ~/.cargo/bin and STAND_PATH (default ~/fnd-tools/bin: the stand's QEMU 8.2.2 wrapper) in front of PATH. For a host
#   with the stand's tools installed natively; STAND_CPUS/MEM do nothing.
R=$(cd "$(dirname "$0")/../.." && pwd)
if [ "${NATIVE:-0}" = 1 ]; then
  cd "$R" || exit 1
  P=${STAND_PATH-$HOME/fnd-tools/bin}; export PATH="$HOME/.cargo/bin${P:+:$P}:$PATH"
  exec nice -n "${STAND_NICE:-10}" "$@"
fi
exec docker run --rm -u "$(id -u):$(id -g)" -e HOME="$HOME" -e USER="$USER" -v "$HOME:$HOME" -w "$R" \
  --cpus "${STAND_CPUS:-8}" --memory "${STAND_MEM:-10g}" --name spark-stand-$$ spark-stand:1 nice -n "${STAND_NICE:-10}" "$@"
