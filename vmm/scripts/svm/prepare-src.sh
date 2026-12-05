#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Prepare the seL4 source for the AMD SVM spike:
#   seL4 16.0.0 (6e7c3b7, the commit pinned by Microkit 2.3.1), sha256-checked
#   + Spark's kernel patches (cells/patches/sel4-*.patch as in ../spark/, read-only, applied first)
#   + uno-vmm kernel-patches/svm/*.patch
# No fuzz (-F0): a patch that does not apply exactly stops the build.
# Usage: prepare-src.sh <dest dir>     (SPARK_ENGINE=... to point at another Spark tree; default vendor/spark)
set -eu
DEST=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SPARK=${SPARK_ENGINE:-$ROOT/vendor/spark}
# Linux: the mirror vendor/spark must carry the current scripts/linux/spark-patches before anything is read from it
case "$SPARK" in "$ROOT"/vendor/spark*) "$ROOT/scripts/linux/sync-spark-patches.sh" ;; esac
REV=6e7c3b733d296cfd88d5fbf635c96e447a882374
SHA=80cece739ca4f59139299e732d44b058344fff2f9430d8f4dee6bd62e9c8b0d4
T=$ROOT/vendor/_downloads/seL4-$REV.tar.gz
mkdir -p "$ROOT/vendor/_downloads"
if [ ! -f "$T" ]; then
  if [ -f "$SPARK/vendor/cells/_downloads/seL4-$REV.tar.gz" ]; then
    cp "$SPARK/vendor/cells/_downloads/seL4-$REV.tar.gz" "$T"
  else
    curl -sSfL -o "$T" "https://codeload.github.com/seL4/seL4/tar.gz/$REV"
  fi
fi
echo "$SHA  $T" | shasum -a 256 -c >/dev/null || { echo "sha256 mismatch: $T" >&2; exit 1; }
# Build tools for the kernel (ninja + generator modules), hash-pinned like Spark's (../spark/).
VENV=$ROOT/vendor/sel4-venv
if [ ! -x "$VENV/bin/ninja" ]; then
  python3.14 -m venv "$VENV"
  REQ=$ROOT/scripts/svm/sel4-build-requirements.txt
  [ "$(uname -s)" = Linux ] && REQ=$ROOT/scripts/linux/sel4-build-requirements.txt
  "$VENV/bin/pip" install -q --no-cache-dir --only-binary :all: --require-hashes -r "$REQ"
fi
rm -rf "$DEST" "$DEST.tmp"
mkdir -p "$DEST.tmp"
tar -xzf "$T" -C "$DEST.tmp"
mv "$DEST.tmp/seL4-$REV" "$DEST"
rmdir "$DEST.tmp"
n=0
for p in "$SPARK"/cells/patches/sel4-*.patch; do
  (cd "$DEST" && patch -p1 -F0 -s < "$p"); n=$((n + 1))
done
[ "$n" -gt 0 ] || { echo "no Spark kernel patches found in $SPARK/cells/patches" >&2; exit 1; }
for p in "$ROOT"/kernel-patches/svm/*.patch; do
  # KPATCH_SKIP="svm/0013 ...": leave these out (kernels for mutant tests, scripts/mc/verify.sh)
  case " ${KPATCH_SKIP:-} " in *" svm/$(basename "$p" | cut -c1-4) "*) echo "left out: svm/$(basename "$p")"; continue;; esac
  (cd "$DEST" && patch -p1 -F0 -s < "$p")
done
# KPATCH_EXTRA="file.patch ...": debug aids applied after kernel-patches/svm (scripts/mc/diag-*.patch)
for p in ${KPATCH_EXTRA:-}; do
  (cd "$DEST" && patch -p1 -F0 -s < "$p"); echo "extra: $p"
done
"$ROOT/scripts/svm/ksrc-stamp.sh" > "$DEST/.ksrc-stamp"
echo "seL4 source ready: $DEST ($n Spark patches + $(ls "$ROOT"/kernel-patches/svm/*.patch | wc -l | tr -d ' ') svm patches)"
