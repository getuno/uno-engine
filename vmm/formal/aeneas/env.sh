# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by every check.sh/extract.sh under formal/aeneas/. One shared Lake project (this directory)
# for all crates, so Mathlib is downloaded once. Nothing here builds a tool from source.
#
#   AENEAS_HOME  prebuilt Aeneas + Charon (dl/aeneas, dl/charon), the Charon-pinned Rust nightly
#                (rustup/) and the Lake packages incl. Mathlib (lake/). Default: the scout's cache.
#   NICE         niceness of every heavy step (default 19: the dev machine is shared).
AENEAS_HOME=${AENEAS_HOME:-$HOME/.cache/formal-scout/aeneas}
NICE=${NICE:-19}
# The caller sets A = this directory (formal/aeneas) before sourcing.
[ -f "$A/lakefile.lean" ] || { echo "env.sh: set A=<formal/aeneas> first" >&2; exit 1; }
export RUSTUP_HOME=$AENEAS_HOME/rustup
export PATH=$AENEAS_HOME/dl/charon:$HOME/.elan/bin:$HOME/.cargo/bin:$PATH
RUST_TC=nightly-2026-09-17          # pinned by Charon 0.1.315 (dl/charon/rust-toolchain)
# .aeneas -> the Aeneas Lean library (prebuilt oleans in the tarball); .lake -> cache (Mathlib ~7 GB)
ln -sfn "$AENEAS_HOME/dl/aeneas/backends/lean" "$A/.aeneas"
mkdir -p "$AENEAS_HOME/lake-uno"
[ -e "$A/.lake" ] || ln -s "$AENEAS_HOME/lake-uno" "$A/.lake"

ensure_rust() {
  rustup toolchain list 2>/dev/null | grep -q $RUST_TC || \
    nice -n $NICE rustup toolchain install $RUST_TC --profile minimal -c rustc-dev,llvm-tools,rust-src --no-self-update
}
# $1 = crate dir, $2 = llbc out, rest = charon options (e.g. --start-from)
run_charon() {
  ensure_rust
  c=$1; out=$2; shift 2
  (cd "$c" && CARGO_TARGET_DIR=$AENEAS_HOME/target-charon nice -n $NICE charon cargo --preset=aeneas "$@" --dest-file "$out")
}
# $1 = llbc, $2 = dest dir (its last component is the Lean module prefix)
run_aeneas() {
  nice -n $NICE "$AENEAS_HOME/dl/aeneas/aeneas" -backend lean -dest "$2" -split-files "$1"
  # the hand-written FunsExternal.lean is kept; the template only stays while there is none yet
  [ -f "$2/FunsExternal.lean" ] && rm -f "$2/FunsExternal_Template.lean"; true
}
# $@ = Lean modules to build (one Lean thread: the dev machine is shared)
run_lake() {
  (cd "$A" && LEAN_NUM_THREADS=${LEAN_NUM_THREADS:-1} nice -n $NICE lake build "$@")
}
