#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Prepare the seL4 source for the AMD-Vi spike: what scripts/svm/prepare-src.sh makes
# (seL4 16.0.0 + Spark's kernel patches (../spark/cells/patches) + kernel-patches/svm) plus kernel-patches/amdvi.
# No fuzz (-F0). Usage: prepare-src.sh <dest dir> [base]   ("base": stop before the amdvi patches)
set -eu
DEST=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
"$ROOT/scripts/svm/prepare-src.sh" "$DEST"
[ "${2:-}" = base ] && exit 0
n=0
for p in "$ROOT"/kernel-patches/amdvi/*.patch; do
  (cd "$DEST" && patch -p1 -F0 -s < "$p"); n=$((n + 1))
done
echo "seL4 source ready: $DEST (+ $n amdvi patches)"
