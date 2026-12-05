# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced (sh/bash) by every script that starts QEMU. The Linux build server is shared and the
# agents working on it run one QEMU at a time: whoever starts one holds an exclusive flock on
# ~/spark-qemu.lock (`flock ~/spark-qemu.lock <command>` by hand). This takes the same lock on
# fd 9 of the calling shell; QEMU inherits the descriptor, so the lock lasts until both are gone.
# It is taken before the caller starts its timeout, and once per process tree
# (SPARK_QEMU_LOCK_HELD). No lock file (macOS), no flock, or SPARK_QEMU_LOCK=none: nothing happens.
#   SPARK_QEMU_LOCK=<file>   another lock file
if [ -z "${SPARK_QEMU_LOCK_HELD:-}" ]; then
  _spark_lock="${SPARK_QEMU_LOCK-$HOME/spark-qemu.lock}"
  if [ -n "$_spark_lock" ] && [ "$_spark_lock" != none ] && [ -e "$_spark_lock" ] && command -v flock >/dev/null 2>&1; then
    exec 9>>"$_spark_lock"
    flock -n 9 || { echo "[qemu-lock] waiting for $_spark_lock" >&2; flock 9; }
    SPARK_QEMU_LOCK_HELD=1; export SPARK_QEMU_LOCK_HELD
  fi
  unset _spark_lock
fi
