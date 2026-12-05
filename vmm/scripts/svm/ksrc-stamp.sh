#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Prints the stamp of the seL4 kernel source that scripts/svm/prepare-src.sh prepares: sha256 (16 hex)
# of the patch content it applies — Spark's cells/patches/sel4-*.patch (../spark/), kernel-patches/svm/*.patch
# minus KPATCH_SKIP, plus KPATCH_EXTRA. prepare-src.sh writes it to <dest>/.ksrc-stamp, the SDK scripts
# copy it next to the kernel (board/<board>/<cfg>/.ksrc-stamp); an SDK whose stamp differs from this
# output was built from other kernel patches and must be rebuilt (24.10: the manager and S1 took the
# board from build/v5/sdk "if present" and ran a kernel without Spark's 0006–0009 for a day).
# Usage: ksrc-stamp.sh      (SPARK_ENGINE, KPATCH_SKIP, KPATCH_EXTRA as for prepare-src.sh)
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SPARK=${SPARK_ENGINE:-$ROOT/vendor/spark}
case "$SPARK" in "$ROOT"/vendor/spark*) "$ROOT/scripts/linux/sync-spark-patches.sh" ;; esac
{
  cat "$SPARK"/cells/patches/sel4-*.patch
  for p in "$ROOT"/kernel-patches/svm/*.patch; do
    case " ${KPATCH_SKIP:-} " in *" svm/$(basename "$p" | cut -c1-4) "*) echo "skip $(basename "$p")"; continue;; esac
    cat "$p"
  done
  for p in ${KPATCH_EXTRA:-}; do cat "$p"; done
} | sha256sum | cut -c1-16
