-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
-- HAND-WRITTEN (not generated): the core library functions uno-ring calls that the Aeneas library
-- (nightly-2026.11.09) does not model. Definitions, not axioms, so the proofs use no axiom beyond
-- Lean's three. TRUSTED: that each definition is what Rust's core does (rustc 1.100 nightly-2026-09-17).
module
public import Aeneas
public import UnoRing.Types
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow Error
set_option linter.dupNamespace false
set_option linter.unusedVariables false
open uno_ring

/-- `<[T] as PartialEq<[U; N]>>::ne`: not (same length and every pair `PartialEq::eq`). -/
def Slice.Insts.CoreCmpPartialEqArray.ne {T : Type _} {U : Type _} {N : Std.Usize}
    (cmpPartialEqInst : core.cmp.PartialEq T U) (s : Slice T) (a : Array U N) : Result Bool := do
  if s.val.length = a.val.length then
    let eqs ← (s.val.zip a.val).mapM (fun p => cmpPartialEqInst.eq p.1 p.2)
    ok (!eqs.all id)
  else ok true

/-- `bool::then_some`: `Some(t)` if true (the argument is evaluated by the caller, as in Rust). -/
def core.bool.Bool.then_some {T : Type _} (b : Bool) (t : T) : Result (Option T) :=
  ok (if b then some t else none)

/-- `<u32 as TryFrom<i32>>::try_from`: Ok for 0 <= x (every non-negative i32 fits a u32). -/
def U32.Insts.CoreConvertTryFromI32TryFromIntError.try_from (x : Std.I32) :
    Result (core.result.Result Std.U32 core.num.error.TryFromIntError) :=
  if 0 ≤ x.val then ok (.Ok (IScalar.hcast .U32 x)) else ok (.Err ())

/-- `<Option<T> as Try>::branch` (the `?` operator): Some(v) continues with v, None breaks. -/
def core.option.Option.Insts.CoreOpsTry_traitTry.branch {T : Type _} :
    Option T → Result (core.ops.control_flow.ControlFlow (Option Never) T)
  | some v => ok (.Continue v)
  | none => ok (.Break none)

/-- `<Option<T> as FromResidual<Option<!>>>::from_residual`: always None. -/
def core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual
    (T : Type _) (_ : Option Never) : Result (Option T) :=
  ok none
