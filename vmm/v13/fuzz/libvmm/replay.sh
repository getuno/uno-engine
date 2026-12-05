#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# uno-vmm 8.1: replay the regression inputs (regress/blk, regress/net) and the seeds against the built harnesses.
# A libvmm assert counts as a failure here (FUZZ_ASSERT_ABORT=1: in the debug build we ship it traps the VMM).
# Exit 0 only when every input runs clean. Needs build.sh first. BIN=bin-base (built with LIBVMM=<unpatched tree>
# OUT=$WORK/bin-base ./build.sh) replays against libvmm without the fixes: every regress input must fail there.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
fail=0
for h in blk net; do
  for f in "$HERE"/regress/$h/* "$HERE"/seeds/$h/*; do
    [ -f "$f" ] || continue
    rel=${f#$HERE/}
    if out=$(FUZZ_ASSERT_ABORT=1 "$HERE/run.sh" $h -timeout=5 "/h/$rel" 2>&1); then
      echo "ok    $h $rel"
    else
      why=$(printf '%s\n' "$out" | grep -m1 -E 'HARNESS PROPERTY|VMM ASSERT|runtime error|ERROR: (AddressSanitizer|libFuzzer)' | cut -c1-160)
      echo "FAIL  $h $rel: $why"
      fail=1
    fi
  done
done
exit $fail
