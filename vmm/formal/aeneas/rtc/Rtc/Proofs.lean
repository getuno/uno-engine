-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
/-
rtc (manager/sel4/mgr/src/rtc.rs, branch `rtc`, copied into rtc/crate/src/rtc.rs): properties of
the pure functions, proved over the model Aeneas extracted from the Rust (Rtc/Funs.lean, generated;
Rtc/FunsExternal.lean, 4 hand-written models of core functions). `⦃ P ⦄` is Aeneas total
correctness: the call returns `ok` (no panic, no arithmetic overflow, terminates) and the result
satisfies `P`. Nothing here is about the CMOS chip, the port I/O, or x86: only about what the Rust
functions compute from the register bytes they are given.
-/
import Rtc.Funs
import Mathlib.Tactic.IntervalCases
open Aeneas Aeneas.Std Result ControlFlow Error
open uno_rtc

set_option maxHeartbeats 1000000
set_option maxRecDepth 8192

namespace uno_rtc.proofs

/-! ## Arithmetic models in ℕ -/

/-- `days_from_civil` over ℕ, the same formula line by line (truncated subtraction is never hit in
    the range the theorems assume). -/
def dfc (y m d : Nat) : Nat :=
  let y := if m ≤ 2 then y - 1 else y
  let era := y / 400
  let yoe := y - era * 400
  let mp := if m > 2 then m - 3 else m + 9
  let doy := (153 * mp + 2) / 5 + d - 1
  let doe := yoe * 365 + yoe / 4 - yoe / 100 + doy
  era * 146097 + doe - 719468

/-- Days in month `m` of year `y` (Gregorian). -/
def dim (y m : Nat) : Nat :=
  if m = 2 then (if y % 4 = 0 ∧ (y % 100 ≠ 0 ∨ y % 400 = 0) then 29 else 28)
  else if m = 4 ∨ m = 6 ∨ m = 9 ∨ m = 11 then 30 else 31

/-- The calendar day after `(y, m, d)`. -/
def nextDay (y m d : Nat) : Nat × Nat × Nat :=
  if d < dim y m then (y, m, d + 1) else if m < 12 then (y, m + 1, 1) else (y + 1, 1, 1)

theorem dfc_2000_1_1 : dfc 2000 1 1 = 10957 := by decide
theorem dfc_2100_1_1 : dfc 2100 1 1 = 47482 := by decide

theorem dfc_succ_day (y m d : Nat) (hy : 2000 ≤ y ∧ y ≤ 2099) (hm : 1 ≤ m ∧ m ≤ 12) (hd : 1 ≤ d) :
    dfc y m (d + 1) = dfc y m d + 1 := by
  unfold dfc; dsimp only; split_ifs <;> omega

theorem dfc_new_year (y : Nat) (hy : 2000 ≤ y ∧ y ≤ 2098) : dfc (y + 1) 1 1 = dfc y 12 31 + 1 := by
  unfold dfc; dsimp only; split_ifs <;> omega

theorem dfc_new_month (y m : Nat) (hy : 2000 ≤ y ∧ y ≤ 2099) (hm : 1 ≤ m ∧ m < 12) :
    dfc y (m + 1) 1 = dfc y m (dim y m) + 1 := by
  obtain ⟨hm1, hm2⟩ := hm
  unfold dfc dim; dsimp only
  interval_cases m <;> split_ifs <;> omega

/-- Kani `rtc_days_from_civil_steps_by_one`, over ℕ: from every valid date of 2000..2099 to the
    next calendar day (when that is still in 2099 or earlier) the day count grows by exactly 1. -/
theorem dfc_step (y m d : Nat) (hy : 2000 ≤ y ∧ y ≤ 2099) (hm : 1 ≤ m ∧ m ≤ 12) (hd : 1 ≤ d)
    (hdim : d ≤ dim y m) (hnext : (nextDay y m d).1 ≤ 2099) :
    dfc (nextDay y m d).1 (nextDay y m d).2.1 (nextDay y m d).2.2 = dfc y m d + 1 := by
  unfold nextDay at hnext ⊢
  by_cases h1 : d < dim y m
  · simp only [h1, ↓reduceIte]; exact dfc_succ_day y m d hy hm hd
  · simp only [h1, ↓reduceIte] at hnext ⊢
    have hd' : d = dim y m := by omega
    by_cases h2 : m < 12
    · simp only [h2, ↓reduceIte]; subst hd'; exact dfc_new_month y m hy ⟨hm.1, h2⟩
    · simp only [h2, ↓reduceIte] at hnext ⊢
      have hm12 : m = 12 := by omega
      subst hm12
      have : dim y 12 = 31 := by unfold dim; rfl
      rw [hd', this]
      exact dfc_new_year y ⟨hy.1, by simp at hnext; omega⟩

/-- Every date of 2000..2099 with a day number 1..31 lies between 2000-01-01 (day 10957) and
    2099-12-31 (day 47481). -/
theorem dfc_bounds (y m d : Nat) (hy : 2000 ≤ y ∧ y ≤ 2099) (hm : 1 ≤ m ∧ m ≤ 12) (hd : 1 ≤ d ∧ d ≤ 31) :
    10957 ≤ dfc y m d ∧ dfc y m d ≤ 47481 := by
  unfold dfc; dsimp only; split_ifs <;> omega

/-! ## The Rust functions -/

/-- `days_from_civil` for 2000 <= y <= 2099, 1 <= m <= 12, 1 <= d <= 31: no panic, no overflow,
    and the result is the ℕ formula `dfc`. -/
@[step] theorem days_from_civil_spec (y m d : U64) (hy : 2000 ≤ y.val ∧ y.val ≤ 2099)
    (hm : 1 ≤ m.val ∧ m.val ≤ 12) (hd : 1 ≤ d.val ∧ d.val ≤ 31) :
    rtc.days_from_civil y m d ⦃ r => r.val = dfc y.val m.val d.val ∧ 10957 ≤ r.val ∧ r.val ≤ 47481 ⦄ := by
  suffices h : rtc.days_from_civil y m d ⦃ r => r.val = dfc y.val m.val d.val ⦄ by
    apply WP.spec_mono h; intro r hr; rw [hr]; exact ⟨rfl, dfc_bounds _ _ _ hy hm hd⟩
  unfold rtc.days_from_civil
  split
  all_goals (try step*)
  all_goals (try split)
  all_goals (try step*)
  all_goals (
    unfold dfc; dsimp only
    split_ifs <;> scalar_tac)

/-- `days_in_month`: total, and the Gregorian month length `dim`. -/
@[step] theorem days_in_month_spec (y m : U64) :
    rtc.days_in_month y m ⦃ r => r.val = dim y.val m.val ∧ r.val ≤ 31 ⦄ := by
  suffices h : rtc.days_in_month y m ⦃ r => r.val = dim y.val m.val ⦄ by
    apply WP.spec_mono h; intro r hr; refine ⟨hr, ?_⟩; rw [hr]; unfold dim; split_ifs <;> omega
  have l2 : (2#64#uscalar : U64).val = 2 := rfl
  have l4 : (4#64#uscalar : U64).val = 4 := rfl
  have l6 : (6#64#uscalar : U64).val = 6 := rfl
  have l9 : (9#64#uscalar : U64).val = 9 := rfl
  have l11 : (11#64#uscalar : U64).val = 11 := rfl
  have l28 : (28#u64 : U64).val = 28 := rfl
  have l29 : (29#u64 : U64).val = 29 := rfl
  have l30 : (30#u64 : U64).val = 30 := rfl
  have l31 : (31#u64 : U64).val = 31 := rfl
  have l0 : (0#u64 : U64).val = 0 := rfl
  unfold rtc.days_in_month
  split
  · step; split
    · step; split
      · simp only [WP.spec_ok, dim, l2, l29]; split_ifs <;> scalar_tac
      · step; split
        · simp only [WP.spec_ok, dim, l2, l29]; split_ifs <;> scalar_tac
        · simp only [WP.spec_ok, dim, l2, l28]; split_ifs <;> scalar_tac
    · simp only [WP.spec_ok, dim, l2, l28]; split_ifs <;> scalar_tac
  all_goals try (simp [WP.spec_ok, dim, l4, l6, l9, l11, l30]; done)
  rename_i h2 h4 h6 h9 h11
  have n2 : m.val ≠ 2 := fun h => h2 (UScalar.eq_of_val_eq (by rw [h]; rfl))
  have n4 : m.val ≠ 4 := fun h => h4 (UScalar.eq_of_val_eq (by rw [h]; rfl))
  have n6 : m.val ≠ 6 := fun h => h6 (UScalar.eq_of_val_eq (by rw [h]; rfl))
  have n9 : m.val ≠ 9 := fun h => h9 (UScalar.eq_of_val_eq (by rw [h]; rfl))
  have n11 : m.val ≠ 11 := fun h => h11 (UScalar.eq_of_val_eq (by rw [h]; rfl))
  simp only [WP.spec_ok, dim]
  split_ifs <;> omega

/-- `bcd`: total for every byte; `Some n` exactly when both nibbles are decimal digits, and then
    n = 10 * high nibble + low nibble (so n <= 99). -/
@[step] theorem bcd_spec (v : U8) :
    rtc.bcd v ⦃ r => (r.isSome ↔ (v.val / 16 ≤ 9 ∧ v.val % 16 ≤ 9)) ∧
      ∀ n, r = some n → n.val = 10 * (v.val / 16) + v.val % 16 ⦄ := by
  unfold rtc.bcd
  step*
  split
  all_goals step*
  all_goals (
    have hv : v.val ≤ 255 := by scalar_tac
    have hhi : hi.val = v.val / 16 := by rw [hi_post, Nat.shiftRight_eq_div_pow]
    have hlo : lo.val = v.val % 16 := by
      rw [lo_post, UScalar.val_and]; exact Nat.and_two_pow_sub_one_eq_mod v.val 4
    (try simp only [UScalar.le_equiv] at *))
  all_goals (have l9 : (9#u8 : U8).val = 9 := rfl; simp only [l9] at *)
  all_goals (try scalar_tac)
  all_goals (simp only [core.bool.Bool.then_some, WP.spec_ok])
  all_goals (split_ifs <;> simp_all <;> omega)

/-- The register-format closure of `unix_seconds` (binary or BCD): total. -/
@[step] theorem conv_spec (b x : U8) :
    rtc.unix_seconds.closure.Insts.CoreOpsFunctionFnTupleU8OptionU8.call b x ⦃ _ => True ⦄ := by
  unfold rtc.unix_seconds.closure.Insts.CoreOpsFunctionFnTupleU8OptionU8.call
  simp only [lift]
  step*

@[step] theorem option_branch_spec (o : Option U8) :
    core.option.Option.Insts.CoreOpsTry_traitTry.branch o ⦃ cf =>
      (∀ v, cf = .Continue v → o = some v) ∧ (∀ r, cf = .Break r → o = none) ⦄ := by
  cases o <;> simp [core.option.Option.Insts.CoreOpsTry_traitTry.branch, WP.spec_ok]

@[step] theorem option_from_residual_spec (r : Option Never) :
    core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual U64 r ⦃ o => o = none ⦄ := by
  simp [core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual, WP.spec_ok]

@[step] theorem range_contains_u64_spec (ri : core.ops.range.RangeInclusive U64) (x : U64)
    (h : ri.exhausted = false) :
    core.ops.range.RangeInclusive.contains core.cmp.PartialOrdU64 core.cmp.PartialOrdU64
      core.cmp.PartialOrdU64 ri x ⦃ b => b = true ↔ ri.start.val ≤ x.val ∧ x.val ≤ ri.«end».val ⦄ := by
  simp [core.ops.range.RangeInclusive.contains, h, liftFun2, core.cmp.impls.PartialOrdU64.le, WP.spec_ok]

/-- Kani `rtc_unix_seconds_total` (uno-ctl 1.6), first half: for EVERY content of the seven RTC
    registers, `unix_seconds` does not panic or overflow, and an accepted value is exactly
    `days * 86400 + h * 3600 + min * 60 + s` of a real date and time of 2000..2099. -/
theorem unix_seconds_spec (r : rtc.RtcRegs) :
    rtc.unix_seconds r ⦃ o => ∀ t, o = some t → ∃ y m d hh mm ss : Nat,
      2000 ≤ y ∧ y ≤ 2099 ∧ 1 ≤ m ∧ m ≤ 12 ∧ 1 ≤ d ∧ d ≤ dim y m ∧ hh ≤ 23 ∧ mm ≤ 59 ∧ ss ≤ 59 ∧
      t.val = dfc y m d * 86400 + hh * 3600 + mm * 60 + ss ⦄ := by
  unfold rtc.unix_seconds
  simp only [lift]
  step*
  all_goals (try split)
  all_goals (try step*)
  all_goals (
    intro t ht; simp only [Option.some.injEq] at ht; subst ht
    have hri : ri.start.val = 1 ∧ ri.«end».val = 12 := by simp only [ri_post, ri_post1]; exact ⟨rfl, rfl⟩
    simp only [gt_iff_lt, UScalar.lt_equiv, UScalar.eq_equiv, not_lt] at *
    first
    | refine ⟨year.val, (core.convert.num.FromU64U8.from val4).val,
        (core.convert.num.FromU64U8.from val3).val, hour.val, (core.convert.num.FromU64U8.from val1).val,
        (core.convert.num.FromU64U8.from val).val, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
    | refine ⟨year.val, (core.convert.num.FromU64U8.from val4).val,
        (core.convert.num.FromU64U8.from val3).val, (core.convert.num.FromU64U8.from val2).val,
        (core.convert.num.FromU64U8.from val1).val,
        (core.convert.num.FromU64U8.from val).val, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩)
  all_goals scalar_tac

/-- Kani `rtc_unix_seconds_total`, second half: an accepted value is in [Y2000, Y2100), its day
    number is in [days_from_civil(2000,1,1), days_from_civil(2100,1,1)) = [10957, 47482), and the
    seconds of the day split into hours < 24, minutes < 60, seconds < 60. -/
theorem unix_seconds_range (r : rtc.RtcRegs) :
    rtc.unix_seconds r ⦃ o => ∀ t, o = some t →
      946684800 ≤ t.val ∧ t.val < 4102444800 ∧
      dfc 2000 1 1 ≤ t.val / 86400 ∧ t.val / 86400 < dfc 2100 1 1 ∧
      t.val % 86400 / 3600 < 24 ∧ t.val % 3600 / 60 < 60 ∧ t.val % 60 < 60 ⦄ := by
  apply WP.spec_mono (unix_seconds_spec r)
  intro o h t ht
  obtain ⟨y, m, d, hh, mm, ss, hy1, hy2, hm1, hm2, hd1, hd2, hhh, hmm, hss, ht⟩ := h t ht
  have hdim : dim y m ≤ 31 := by unfold dim; split_ifs <;> omega
  have hb := dfc_bounds y m d ⟨hy1, hy2⟩ ⟨hm1, hm2⟩ ⟨hd1, by omega⟩
  rw [dfc_2000_1_1, dfc_2100_1_1]
  omega

/-- The constants `Y2000`/`Y2100` of rtc.rs are the bounds used above. -/
theorem Y2000_Y2100_val : rtc.Y2000.val = 946684800 ∧ rtc.Y2100.val = 4102444800 := by
  unfold rtc.Y2000 rtc.Y2100; exact ⟨rfl, rfl⟩

theorem ok_of_spec {α} {m : Result α} {P : α → Prop} (h : m ⦃ P ⦄) : ∃ r, m = ok r ∧ P r := by
  cases m <;> simp_all

/-- Kani `rtc_days_from_civil_steps_by_one` for the Rust `days_from_civil`: from every valid date
    (y, m, d) of 2000..2099 to the next calendar day (y', m', d'), when y' <= 2099, both calls return
    (no panic) and the second result is the first + 1. -/
theorem days_from_civil_steps_by_one (y m d y' m' d' : U64)
    (hy : 2000 ≤ y.val ∧ y.val ≤ 2099) (hm : 1 ≤ m.val ∧ m.val ≤ 12) (hd : 1 ≤ d.val)
    (hdim : d.val ≤ dim y.val m.val) (hn : (y'.val, m'.val, d'.val) = nextDay y.val m.val d.val)
    (hy' : y'.val ≤ 2099) :
    ∃ a b, rtc.days_from_civil y m d = ok a ∧ rtc.days_from_civil y' m' d' = ok b ∧
      b.val = a.val + 1 := by
  have h31 : dim y.val m.val ≤ 31 := by unfold dim; split_ifs <;> omega
  have hn' : 2000 ≤ y'.val ∧ 1 ≤ m'.val ∧ m'.val ≤ 12 ∧ 1 ≤ d'.val ∧ d'.val ≤ 31 := by
    unfold nextDay at hn
    split_ifs at hn <;> simp only [Prod.mk.injEq] at hn <;> omega
  obtain ⟨a, ha, ha'⟩ := ok_of_spec (days_from_civil_spec y m d hy hm ⟨hd, by omega⟩)
  obtain ⟨b, hb, hb'⟩ := ok_of_spec (days_from_civil_spec y' m' d' ⟨hn'.1, hy'⟩ ⟨hn'.2.1, hn'.2.2.1⟩
    ⟨hn'.2.2.2.1, hn'.2.2.2.2⟩)
  refine ⟨a, b, ha, hb, ?_⟩
  have hs := dfc_step y.val m.val d.val hy hm hd hdim (by rw [← hn]; exact hy')
  rw [← hn] at hs
  rw [hb'.1, ha'.1]; exact hs

end uno_rtc.proofs
