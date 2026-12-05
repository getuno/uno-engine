-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
/-
tsccal (manager/sel4/mgr/src/tsccal.rs, branch `tsccfg`, copied into tsccal/crate/src/tsccal.rs):
the properties of the extracted functions.

STATUS 11.11: STATEMENTS ONLY, NOT EXTRACTED, NOT CHECKED. The names below (`uno_tsccal.tsccal.rate`,
`.median`, `.narrowest`, the `Reading`/`Bracket` fields) are the ones Aeneas gives by its naming
rules (see rtc/Rtc/Funs.lean for the same wrapper layout); the exact signatures, especially of
`median` (a `&mut [u64]` comes back as a second result) and the FunsExternal.lean models the code
needs (`Option::filter`, `Option::and_then`, `Option::unwrap_or`, `Iterator::take_while`/`count`,
`Iterator::enumerate`, `slice::swap`, `first`/`last`), are fixed after the first extraction on the
build machine (step T).
-/
import Tsccal.Funs
import Tsccal.Math
open Aeneas Aeneas.Std Result
open uno_tsccal Tsccal.Math

namespace uno_tsccal.proofs

/-- T1 `rate`: for EVERY pair of readings no panic and no overflow (the `checked_*` give 0 instead),
    and the value is `rateNat`: ⌊dt * 10^9 / dn⌋ as a mathematical integer when 0 < dn < 18 s and it
    fits in u64, else 0. Via Math.rate_split, rem_term_fits, checked_ok_iff. -/
theorem rate_spec (pre post : tsccal.Reading) :
    tsccal.rate pre post ⦃ r => r.val = rateNat pre.tsc.val post.tsc.val pre.ns.val post.ns.val ⦄ := by
  sorry

/-- T1' the headline form: when the driver's clock moved forward by 0 < dn < 18 s and the TSC by dt
    (mod 2^64), and the rate fits in u64, `rate` is exactly ⌊dt * 10^9 / dn⌋. -/
theorem rate_exact (pre post : tsccal.Reading) (hns : pre.ns.val < post.ns.val)
    (hdn : post.ns.val - pre.ns.val < 18 * G)
    (hfit : ((post.tsc.val + (18446744073709551616 - pre.tsc.val)) % 18446744073709551616) * G /
              (post.ns.val - pre.ns.val) < 18446744073709551616) :
    tsccal.rate pre post ⦃ r => r.val =
      ((post.tsc.val + (18446744073709551616 - pre.tsc.val)) % 18446744073709551616) * G /
        (post.ns.val - pre.ns.val) ⦄ := by
  -- from rate_spec: unfold rateNat; the two `if`s are decided by hns, hdn, hfit
  sorry

/-- T2 `median`: no panic for every slice; it returns the slice sorted (a permutation of the input),
    and (m, lo, hi) = (ok[len/2], ok.first, ok.last) of its non-zero part `ok`, or (0, 0, 0). -/
theorem median_spec (hz : Slice U64) :
    tsccal.median hz ⦃ res => let (mlh, hz') := res;
      (hz'.val.map (·.val)).Perm (hz.val.map (·.val)) ∧
      (hz'.val.map (·.val)).Pairwise (· ≤ ·) ∧
      (let ok := (hz'.val.map (·.val)).filter (· ≠ 0)
       if h : ok = [] then mlh.1.val = 0 ∧ mlh.2.1.val = 0 ∧ mlh.2.2.val = 0
       else mlh.1.val = ok[ok.length / 2]'(by have := List.length_pos_of_ne_nil h; omega) ∧
            mlh.2.1.val = ok.head h ∧ mlh.2.2.val = ok.getLast h) ⦄ := by
  -- insertion sort: loop invariant "prefix 0..i sorted, whole slice a permutation"; inner loop
  -- "hz[j..=i] sorted, hz[j-1] > hz[j] moves it down"; take_while/count: the zeros are a prefix of
  -- a sorted list of naturals
  sorry

/-- T2' the required property for RUNS = 5 runs that all say something (no 0): the median is one of
    the five rates, at least 3 of them (itself and two others) are <= it and at least 3 are >= it. -/
theorem median_of_five (hz : Slice U64) (h5 : hz.val.length = 5) (hnz : ∀ x ∈ hz.val, x.val ≠ 0) :
    tsccal.median hz ⦃ res =>
      res.1.1.val ∈ hz.val.map (·.val) ∧
      3 ≤ ((hz.val.map (·.val)).filter (· ≤ res.1.1.val)).length ∧
      3 ≤ ((hz.val.map (·.val)).filter (res.1.1.val ≤ ·)).length ⦄ := by
  -- from median_spec: ok = the sorted list (no zeros), length 5, m = ok[2];
  -- Math.median_sorted gives 3 and 3 on ok, Math.filter_length_perm carries them to the input
  sorry

/-- T3 `narrowest`: no panic; for a non-empty slice the result is the first try of least width
    `after - before` (mod 2^64), its ns, and the TSC at the middle `before + width / 2` (mod 2^64). -/
theorem narrowest_spec (tries : Slice tsccal.Bracket) (hne : tries.val ≠ []) :
    tsccal.narrowest tries ⦃ r => ∃ k, ∃ hk : k < tries.val.length,
      let t := tries.val[k]
      let w := (t.after.val + (18446744073709551616 - t.before.val)) % 18446744073709551616
      r.width.val = w ∧ r.ns = t.ns ∧
      r.tsc.val = (t.before.val + w / 2) % 18446744073709551616 ∧
      (∀ j (hj : j < tries.val.length),
        w ≤ ((tries.val[j].after.val + (18446744073709551616 - tries.val[j].before.val)) % 18446744073709551616)) ∧
      (∀ j (hj : j < k),
        w < ((tries.val[j].after.val + (18446744073709551616 - tries.val[j].before.val)) % 18446744073709551616)) ⦄ := by
  -- loop over iter().enumerate(): invariant "best is the first narrowest of tries[0..k]"
  sorry

end uno_tsccal.proofs
