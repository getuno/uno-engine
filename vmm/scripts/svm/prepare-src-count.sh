#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# The SVM kernel source (scripts/svm/prepare-src.sh) + tests/svm/count-entries.patch: kernel entry
# counters, printed on seL4_DebugDumpScheduler. MEASUREMENT ONLY - never for a product kernel.
# Used as SDK_PREPARE by scripts/svm/deadline-measure.sh.   Usage: prepare-src-count.sh <dest dir>
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
"$ROOT/scripts/svm/prepare-src.sh" "$1"
(cd "$1" && patch -p1 -F0 -s < "$ROOT/tests/svm/count-entries.patch")
echo "kernel entry counters added (tests/svm/count-entries.patch): measurement kernel"
