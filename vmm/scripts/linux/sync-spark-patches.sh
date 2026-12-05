#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Keep vendor/spark/cells/patches — the Linux stand-in for ../spark/cells/patches that
# scripts/linux/make-spark-mirror.sh creates once (make deps) — equal to scripts/linux/spark-patches.
# Called by scripts/svm/prepare-src.sh and scripts/svm/ksrc-stamp.sh whenever SPARK_ENGINE points into
# vendor/spark, so a kernel is never prepared (or stamped) from a stale copy of Spark's patches.
# 28.10: a vendor/ copied from an older worktree carried 5 of the 9 sel4-*.patch; the manager SDK was
# built and stamped without Spark's 0006–0009 and nothing noticed, because the stamp is taken from the mirror.
# Exit 0 when there is no mirror yet (make deps builds it); exit 1 when scripts/linux/spark-patches
# does not match its own SHA256SUMS.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
P=$ROOT/scripts/linux/spark-patches
S=${SPARK_ENGINE:-$ROOT/vendor/spark}/cells/patches
[ -d "$S" ] || exit 0
(cd "$P" && if command -v sha256sum >/dev/null 2>&1; then sha256sum -c --quiet SHA256SUMS; else shasum -a 256 -c --quiet SHA256SUMS; fi) \
  || { echo "[spark-patches] scripts/linux/spark-patches differ from SHA256SUMS" >&2; exit 1; }
changed=0
for f in "$P"/*.patch; do
  b=$(basename "$f")
  cmp -s "$f" "$S/$b" || { cp "$f" "$S/$b"; changed=1; }
done
for f in "$S"/*.patch; do
  b=$(basename "$f")
  [ -f "$P/$b" ] || { rm -f "$f"; changed=1; }
done
[ "$changed" = 0 ] || echo "[spark-patches] vendor/spark/cells/patches refreshed from scripts/linux/spark-patches" >&2
