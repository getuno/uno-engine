-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
import Lake
open Lake DSL

-- `.aeneas` is a symlink to the prebuilt Aeneas Lean library ($AENEAS_HOME/dl/aeneas/backends/lean),
-- made by env.sh; Mathlib v4.35.0 comes in through it (`lake exe cache get`, never built here).
require aeneas from ".aeneas"

package «uno_aeneas» where

-- one library per crate: generated Types/Funs, hand-written FunsExternal/Proofs; the root
-- <Lib>/Axioms.lean imports the proofs and prints the axioms of the headline theorems
@[default_target] lean_lib UnoRing where
  srcDir := "uno-ring"
  globs := #[.submodules `UnoRing]
@[default_target] lean_lib Rtc where
  srcDir := "rtc"
  globs := #[.submodules `Rtc]
-- ring-blk: UnoRingBlk = the extraction (generated Types/Funs, hand-written TypesExternal/
-- FunsExternal: models of VecDeque etc. and the link to UnoRing); RingBlk = the hand-written spec
-- (Book.lean) and the proofs that the extracted functions follow it (Refine.lean)
@[default_target] lean_lib RingBlk where
  srcDir := "ring-blk"
  globs := #[.submodules `UnoRingBlk, .submodules `RingBlk]
-- tsccal (branch tsccfg): NOT a default target until extracted on the build machine;
-- `lake build Tsccal` / tsccal/check.sh after tsccal/extract.sh
lean_lib Tsccal where
  srcDir := "tsccal"
  globs := #[.submodules `Tsccal]
