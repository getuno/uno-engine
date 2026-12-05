#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# scripts/fnd-crash-qemu.py inside the stand's container (QEMU only in Docker, image spark-stand:1).
# Refuses to start while another QEMU runs on the machine (the host's view: containers included).
set -e
# FND_QEMU_ALONGSIDE=1: run next to other sessions' QEMU (a shared build host); the
# Spark QEMU lock (~/spark-qemu.lock) still keeps to one Spark QEMU.
busy=$(pgrep -fa qemu-system | grep -v fnd-tools || true)
if [ -n "$busy" ] && [ "${FND_QEMU_ALONGSIDE:-0}" != 1 ]; then
  echo "another QEMU runs on this machine, not starting:"; echo "$busy"; exit 75
fi
here=$(cd "$(dirname "$0")/.." && pwd)
exec docker run --rm -u "$(id -u):$(id -g)" -e HOME="$HOME" -e USER="$USER" -e CARGO_TARGET_DIR \
  -v "$HOME:$HOME" -w "$here" --cpus 4 --memory 6g --name "fnd-accept-qemu-$$" \
  spark-stand:1 nice -n ${STAND_NICE:-10} python3 scripts/fnd-crash-qemu.py --in-container "$@"
