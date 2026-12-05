-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
-- HAND-WRITTEN (not generated): the core library functions rtc.rs calls that the Aeneas library
-- (nightly-2026.11.09) does not model. Definitions, not axioms. TRUSTED: that each is what Rust's
-- core does (rustc 1.100 nightly-2026-09-17).
module
public import Aeneas
public import Rtc.Types
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow Error
set_option linter.dupNamespace false
set_option linter.unusedVariables false
open uno_rtc

/-- `bool::then_some`: `Some(t)` if true (the argument is evaluated by the caller, as in Rust). -/
def core.bool.Bool.then_some {T : Type _} (b : Bool) (t : T) : Result (Option T) :=
  ok (if b then some t else none)

/-- `RangeInclusive::contains` (`(a..=b).contains(&x)`, via `RangeBounds::contains`): `a <= x` and
    `x <= b` through the `PartialOrd` instances; an exhausted range's end bound is excluded (`x < b`). -/
def core.ops.range.RangeInclusive.contains {Idx : Type _} {U : Type _}
    (cmpPartialOrdInst : core.cmp.PartialOrd Idx Idx)
    (cmpPartialOrdInst1 : core.cmp.PartialOrd Idx U) (cmpPartialOrdInst2 : core.cmp.PartialOrd U Idx)
    (r : core.ops.range.RangeInclusive Idx) (x : U) : Result Bool := do
  let lo ← cmpPartialOrdInst1.le r.start x
  let hi ← if r.exhausted then cmpPartialOrdInst2.lt x r.«end» else cmpPartialOrdInst2.le x r.«end»
  ok (lo && hi)

/-- `<Option<T> as Try>::branch` (the `?` operator): Some(v) continues with v, None breaks. -/
def core.option.Option.Insts.CoreOpsTry_traitTry.branch {T : Type _} :
    Option T → Result (core.ops.control_flow.ControlFlow (Option Never) T)
  | some v => ok (.Continue v)
  | none => ok (.Break none)

/-- `<Option<T> as FromResidual<Option<!>>>::from_residual`: always None. -/
def core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual
    (T : Type _) (_ : Option Never) : Result (Option T) :=
  ok none
