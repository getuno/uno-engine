-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
/-
tsccal (manager/sel4/mgr/src/tsccal.rs, branch `tsccfg`): the arithmetic facts the properties of
`rate` and `median` reduce to, over ℕ and lists, independent of the extraction.

STATUS 11.11: WRITTEN, NOT YET CHECKED BY LEAN (the lemmas are written first, then run on the build
machine). The `sorry`s are marked with what is left.
-/
import Mathlib.Data.List.Perm.Basic

namespace Tsccal.Math

/-- 10^9 (`const G` of `rate`). -/
abbrev G : Nat := 1000000000

/-- The split formula of `rate` is the plain one: dt / dn * 10^9 + (dt % dn) * 10^9 / dn
    = ⌊dt * 10^9 / dn⌋, for every dt and every dn > 0 (as mathematical integers, no overflow). -/
theorem rate_split (dt dn : Nat) (hdn : 0 < dn) :
    dt / dn * G + dt % dn * G / dn = dt * G / dn := by
  have h := Nat.div_add_mod dt dn            -- dn * (dt / dn) + dt % dn = dt
  have e : dt * G = dt % dn * G + dn * (dt / dn * G) := by
    conv_lhs => rw [← h]
    rw [Nat.add_mul, Nat.mul_assoc, Nat.add_comm]
  rw [e, Nat.add_mul_div_left _ _ hdn]
  exact Nat.add_comm _ _

/-- No u64 overflow in `dt % dn * G` (the only product `rate` computes unchecked) when 0 < dn < 18 s:
    it is below 18 * 10^18 < 2^64. The division after it only makes it smaller. -/
theorem rem_term_fits (dt dn : Nat) (hdn0 : 0 < dn) (hdn : dn < 18 * G) :
    dt % dn * G < 18446744073709551616 := by
  have := Nat.mod_lt dt hdn0
  have : dt % dn * G < 18000000000 * G := Nat.mul_lt_mul_of_pos_right (by omega) (by decide)
  omega

/-- The checked part: `(dt / dn).checked_mul(G)` and `.checked_add(rem)` both succeed exactly when the
    final value ⌊dt * G / dn⌋ fits in u64 (if `dt / dn * G` already overflows, so does the sum). -/
theorem checked_ok_iff (dt dn : Nat) (hdn : 0 < dn) :
    (dt / dn * G < 18446744073709551616 ∧ dt / dn * G + dt % dn * G / dn < 18446744073709551616) ↔
      dt * G / dn < 18446744073709551616 := by
  rw [← rate_split dt dn hdn]; omega

/-- `rate` over ℕ, as the Rust computes it: dt is the TSC difference mod 2^64, dn the driver's
    nanoseconds; 0 when dn is not in (0, 18 s) or the result does not fit in u64. -/
def rateNat (preTsc postTsc preNs postNs : Nat) : Nat :=
  let dt := (postTsc + (18446744073709551616 - preTsc)) % 18446744073709551616
  if postNs < preNs then 0
  else
    let dn := postNs - preNs
    if dn = 0 ∨ 18 * G ≤ dn then 0
    else if dt * G / dn < 18446744073709551616 then dt * G / dn else 0

/-! ## Median of the sorted runs -/

/-- In a sorted list of n > 0 elements, the element at n / 2 has at least n / 2 + 1 elements <= it
    and at least n - n / 2 elements >= it (itself included); for n = 5: 3 and 3, i.e. two others on
    each side. -/
theorem median_sorted (l : List Nat) (hs : l.Pairwise (· ≤ ·)) (hn : 0 < l.length) :
    l.length / 2 + 1 ≤ (l.filter (· ≤ l[l.length / 2]'(by omega))).length ∧
    l.length - l.length / 2 ≤ (l.filter (l[l.length / 2]'(by omega) ≤ ·)).length := by
  -- left: the prefix `l.take (n/2 + 1)` is a sublist of l all of whose elements are <= l[n/2]
  -- (List.pairwise_iff_getElem), so its filter is itself; Sublist.filter + length_le.
  -- right: the same with `l.drop (n/2)` and >=.
  sorry

/-- The counts do not depend on the order: they hold for the input as well as for its sorted
    permutation (`median` sorts in place; the input multiset is unchanged). -/
theorem filter_length_perm {l l' : List Nat} (p : Nat → Bool) (h : l.Perm l') :
    (l.filter p).length = (l'.filter p).length :=
  (h.filter p).length_eq

end Tsccal.Math
