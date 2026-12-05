#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Rust -> LLBC (Charon) -> Lean (Aeneas) for the disk server of manager/ring-blk (crate uno-ring-blk,
# lib only): `Server::attach`, `serve`, `complete` and everything they call (`take`, `deliver`,
# `in_flight`, `owed`, `older_in_flight`, `copy_in_use`, `still_there`, `stop`, `owner`), plus
# `unconsumed`. The product crate is read as it is (no copy). Output: UnoRingBlk/Types.lean and
# UnoRingBlk/Funs.lean (generated, committed). Hand-written and kept:
#   UnoRingBlk/TypesExternal.lean  models of VecDeque, Flatten, option::Iter
#   UnoRingBlk/FunsExternal.lean   models of the core/alloc functions the Aeneas library lacks, and
#                                  the link of every `uno_ring::*` call to the UnoRing model
# The templates Aeneas writes for those two files (signatures as axioms) go to ring-blk/extracted/
# (git-ignored): compare them with the hand-written files when the list of externals changes.
# net.rs, `serial` and `publish_info` are not extracted (not reachable from the start points).
# `-filter-trait-methods`: the Aeneas `Iterator` model has no `flatten/collect/any/rev` fields.
# ~25 s (Aeneas spends ~20 s on `serve`), nice 19.
set -e
A=$(cd "$(dirname "$0")/.." && pwd); . "$A/env.sh"
R=$(cd "$A/../../manager/ring-blk" && pwd)
mkdir -p "$A/llbc" "$A/ring-blk/extracted"
SF=""
for f in attach serve complete in_flight unconsumed; do
  SF="$SF --start-from crate::Server::$f"
done
ensure_rust
(cd "$R" && CARGO_TARGET_DIR=$AENEAS_HOME/target-charon nice -n $NICE \
   charon cargo --preset=aeneas $SF --dest-file "$A/llbc/uno_ring_blk.llbc" -- --lib)
D="$A/ring-blk/UnoRingBlk"
mkdir -p "$D"
rm -f "$D/Types.lean" "$D/Funs.lean"
LOG="$A/ring-blk/extracted/aeneas.log"
nice -n $NICE "$AENEAS_HOME/dl/aeneas/aeneas" -backend lean -dest "$D" -split-files -no-progress-bar \
   -filter-trait-methods "$A/llbc/uno_ring_blk.llbc" > "$LOG" 2>&1 || true
mv -f "$D"/*_Template.lean "$A/ring-blk/extracted/" 2>/dev/null || true
# Types.lean: Aeneas declares its own copies of uno-ring's types (BlkOp, BlkRefuse, RingOwner,
# BlkHostile, BlkIo) inside `namespace uno_ring_blk`. They are dropped here and UnoRing.Types is
# imported instead, so `uno_ring.BlkOp` etc. in Funs.lean ARE the types of the UnoRing library
# (the copies could not even be imported next to it: both would declare the same
# `instDiscriminant…` instances). Lean checks that every constructor and field ring-blk uses exists
# there with the same type.
awk '
  /^\/-- / { drop = ($0 ~ /^\/-- \[uno_ring::/) }
  /^end uno_ring_blk/ { drop = 0 }
  /^public import Aeneas$/ { print; print "public import UnoRing.Types"; next }
  !drop { print }
' "$D/Types.lean" > "$D/Types.lean.tmp" && mv "$D/Types.lean.tmp" "$D/Types.lean"
# errors stop the script; the six known warnings (missing Iterator/Step fields) are only counted
sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' "$LOG" | grep -E '^\[Error' && { echo "Aeneas reported errors: $LOG" >&2; exit 1; }
echo "aeneas warnings: $(grep -c 'Warn' "$LOG" || true) (expected 6: Iterator::{flatten,collect,any,rev}, Step::{forward,backward}_overflowing)"
[ -f "$D/Types.lean" ] && [ -f "$D/Funs.lean" ]
