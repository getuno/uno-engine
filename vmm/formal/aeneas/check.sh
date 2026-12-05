#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Re-check every Lean proof under formal/aeneas against the committed extraction.
#   ./check.sh              all three libraries (UnoRing, Rtc, RingBlk)
#   ./check.sh UnoRing      one of them (UnoRing, Rtc, RingBlk; Tsccal once extracted)
#   ./check.sh --extract    first regenerate Types.lean/Funs.lean from the Rust (Charon + Aeneas)
# Prints the `#print axioms` lines (expected: [propext, Classical.choice, Quot.sound] or a subset,
# never sorryAx), the build result and the number of `sorry` in the proof sources; exit 1 on any
# error, sorryAx or sorry. One Lean thread, nice 19 (the dev machine is shared).
set -e
A=$(cd "$(dirname "$0")" && pwd); . "$A/env.sh"
EXTRACT=""; LIBS=""
for x in "$@"; do case $x in --extract) EXTRACT=1 ;; *) LIBS="$LIBS $x" ;; esac; done
[ -n "$LIBS" ] || LIBS="UnoRing Rtc RingBlk"
for l in $LIBS; do
  case $l in
    UnoRing) d=uno-ring ;; Rtc) d=rtc ;; RingBlk) d=ring-blk ;; Tsccal) d=tsccal ;; *) echo "unknown library $l" >&2; exit 2 ;;
  esac
  # (ring-blk/extract.sh is run by hand: it writes ring-blk/extracted/ and prints what to copy)
  [ -n "$EXTRACT" ] && [ -x "$A/$d/extract.sh" ] && [ "$l" != RingBlk ] && "$A/$d/extract.sh"
  [ -f "$A/$d/$l/Axioms.lean" ] && touch "$A/$d/$l/Axioms.lean"   # re-elaborate: axioms lines printed
done
LOG=$(mktemp)
set +e
run_lake $LIBS > "$LOG" 2>&1; RC=$?
set -e
grep -E 'error|declaration uses|axioms|Build completed|build failed' "$LOG" | sed 's/^info: //'
S=0
for l in $LIBS; do
  case $l in UnoRing) d=uno-ring ;; Rtc) d=rtc ;; RingBlk) d=ring-blk ;; Tsccal) d=tsccal ;; esac
  x=""; [ "$l" = RingBlk ] && x="$A/$d/UnoRingBlk"/*.lean   # the extraction and its hand models
  n=$(cat "$A/$d/$l"/*.lean $x | grep -v '^ *--' | grep -c -w sorry || true)
  echo "sorry in $d sources: $n"; S=$((S + n))
done
BAD=0
grep -q sorryAx "$LOG" && BAD=1
rm -f "$LOG"
[ $RC -eq 0 ] && [ $S -eq 0 ] && [ $BAD -eq 0 ] && echo "OK" && exit 0
echo "FAILED (lake rc=$RC, sorry=$S, sorryAx=$BAD)"; exit 1
