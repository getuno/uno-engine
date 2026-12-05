-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
/-
uno-ring (manager/ring/src/lib.rs): properties of the pure functions, proved over the model Aeneas
extracted from the Rust (UnoRing/Funs.lean, generated; UnoRing/FunsExternal.lean, 4 hand-written
models of core functions). `⦃ P ⦄` is Aeneas total correctness: the call returns `ok` (no panic,
no arithmetic overflow of a checked operation, terminates) and the result satisfies `P`.
The headline form `∃ r, f … = ok r ∧ P r` says the same without the notation.

Every theorem is for ALL inputs of the stated types unless a hypothesis says otherwise.
-/
import UnoRing.Funs
open Aeneas Aeneas.Std Result ControlFlow

namespace uno_ring

/-- A spec turned into plain form: the call returns `ok r` and `P r`. -/
theorem ok_of_spec {α} {m : Result α} {P : α → Prop} (h : m ⦃ P ⦄) : ∃ r, m = ok r ∧ P r := by
  cases m <;> simp_all

/-! ## Constants of the window layout (computed by the extracted code: shifts, sums) -/

@[step] theorem BLK_REQ_ENTRIES_OFF_spec : BLK_REQ_ENTRIES_OFF ⦃ o => o.val = 16400 ⦄ := by
  unfold BLK_REQ_ENTRIES_OFF BLK_REQ_Q_OFF; step*

@[step] theorem BLK_RESP_ENTRIES_OFF_spec : BLK_RESP_ENTRIES_OFF ⦃ o => o.val = 53256 ⦄ := by
  unfold BLK_RESP_ENTRIES_OFF BLK_RESP_Q_OFF; step*

@[step] theorem DATA_OFF_spec : DATA_OFF ⦃ o => o.val = 1048576 ⦄ := by
  unfold DATA_OFF; step*

@[step] theorem DATA_SIZE_spec : DATA_SIZE ⦃ o => o.val = 3145728 ⦄ := by
  unfold DATA_SIZE; step*

theorem u32_zero_lit : (0#32#uscalar : U32).val = 0 := rfl

/-! ## F-SINK: the ring board -/

/-- The successor of the manager's attach counter, in naturals: +1, and 2^32-1 goes to 1 (0 skipped). -/
def genNext (p : Nat) : Nat := if p = 2^32 - 1 then 1 else p + 1

theorem u32_bound (x : U32) : x.val < 2^32 := by scalar_tac
theorem u16_bound (x : U16) : x.val < 2^16 := by scalar_tac
theorem wadd32 (x y : U32) : (core.num.U32.wrapping_add x y).val = (x.val + y.val) % 2^32 := by
  simp [U32.size_def, U32.numBits]
theorem wsub32 (x y : U32) : (core.num.U32.wrapping_sub x y).val = (x.val + (2^32 - y.val)) % 2^32 := by
  simp [U32.size_def, U32.numBits]
theorem wsub16 (x y : U16) : (core.num.U16.wrapping_sub x y).val = (x.val + (2^16 - y.val)) % 2^16 := by
  simp [U16.size_def, U16.numBits]

theorem satsub32 (x y : U32) : (core.num.U32.saturating_sub x y).val = x.val - y.val := by
  have hx := u32_bound x
  unfold core.num.U32.saturating_sub UScalar.saturating_sub
  change (BitVec.ofNat _ (max 0 (x.val - y.val))).toNat = _
  rw [BitVec.toNat_ofNat]
  simp only [UScalarTy.numBits]
  omega

theorem u32size : U32.size = 4294967296 := by simp [U32.size_def, U32.numBits]
theorem u16size : U16.size = 65536 := by simp [U16.size_def, U16.numBits]

/-- Models of FunsExternal.lean as step specs. -/
@[step] theorem then_some_spec {T : Type _} (b : Bool) (t : T) :
    core.bool.Bool.then_some b t ⦃ r => r = if b then some t else none ⦄ := by
  simp [core.bool.Bool.then_some]

@[step] theorem try_from_i32_spec (x : I32) :
    U32.Insts.CoreConvertTryFromI32TryFromIntError.try_from x ⦃ r =>
      (0 ≤ x.val → ∃ n : U32, r = .Ok n ∧ (n.val : Int) = x.val) ∧ (x.val < 0 → r = .Err ()) ⦄ := by
  unfold U32.Insts.CoreConvertTryFromI32TryFromIntError.try_from
  split
  · rename_i h
    have hc := IScalar.hcast_inBounds_spec .U32 x ⟨h, by scalar_tac⟩
    simp only [lift, WP.spec_ok] at hc
    simp only [WP.spec_ok]
    exact ⟨fun _ => ⟨_, rfl, by rw [hc]⟩, fun h' => by omega⟩
  · rename_i h
    simp only [WP.spec_ok]
    exact ⟨fun h' => absurd h' h, fun _ => by simp⟩

/-- `ring_gen_next` is `genNext`: it never panics, and its value is `prev + 1`, except that
    after `u32::MAX` comes 1 (never 0). -/
theorem ring_gen_next_spec (p : U32) : ring_gen_next p ⦃ n => n.val = genNext p.val ⦄ := by
  unfold ring_gen_next genNext
  simp only [lift, bind_ok]
  have hp := u32_bound p
  have hw := wadd32 p 1#u32
  have h1 : (1#u32 : U32).val = 1 := rfl
  rw [h1] at hw
  split
  · rename_i h
    rw [h, u32_zero_lit] at hw
    simp only [WP.spec_ok]
    have : p.val = 2^32 - 1 := by omega
    simp [this]
  · rename_i x h
    simp only [WP.spec_ok, hw]
    have h' : (p.val + 1) % 2^32 ≠ 0 := by
      intro h0; apply h; apply UScalar.eq_of_val_eq; rw [u32_zero_lit, hw, h0]
    split <;> omega

/-- P1 (gen never 0, never the previous value, +1 except at the wrap). -/
theorem ring_gen_next_props (p : U32) :
    ∃ n, ring_gen_next p = ok n ∧ n.val ≠ 0 ∧ n ≠ p ∧
      (p.val < 2^32 - 1 → n.val = p.val + 1) ∧ (p.val = 2^32 - 1 → n.val = 1) := by
  obtain ⟨n, hn, hv⟩ := ok_of_spec (ring_gen_next_spec p)
  refine ⟨n, hn, ?_, ?_, ?_, ?_⟩
  · simp only [hv, genNext]; split <;> omega
  · intro h; subst h; simp only [genNext] at hv; split at hv <;> omega
  · intro h; simp only [hv, genNext]; split <;> omega
  · intro h; simp [hv, genNext, h]

/-- In naturals: `k` steps of the counter from a non-zero `g` land on `(g - 1 + k) mod (2^32-1) + 1`. -/
theorem genNext_iterate (g k : Nat) (hg0 : 0 < g) (hg : g < 2^32) :
    genNext^[k] g = (g - 1 + k) % (2^32 - 1) + 1 := by
  induction k with
  | zero => simp; omega
  | succ k ih =>
    rw [Function.iterate_succ_apply', ih, genNext]
    split <;> omega

/-- P2 (one counter for all windows): a non-zero generation comes back only after 2^32 - 1 attaches.
    For every `0 < k < 2^32 - 1`, `k` more calls of the counter give a value different from `g`. -/
theorem genNext_no_repeat (g k : Nat) (hg0 : 0 < g) (hg : g < 2^32) (hk0 : 0 < k) (hk : k < 2^32 - 1) :
    genNext^[k] g ≠ g := by
  rw [genNext_iterate g k hg0 hg]; omega

/-- P2 over the extracted function: any run of the counter `gs 0, gs 1, …` where every
    `gs (i+1)` is what `ring_gen_next (gs i)` returns, starting anywhere (also from 0, a fresh
    manager): from step 1 on no value repeats within 2^32 - 1 consecutive attaches, and none is 0. -/
theorem ring_gen_run_no_repeat (gs : Nat → U32) (hrun : ∀ i, ring_gen_next (gs i) = ok (gs (i+1)))
    (i j : Nat) (hi : 0 < i) (hij : i < j) (hj : j < i + (2^32 - 1)) : gs j ≠ gs i ∧ (gs i).val ≠ 0 := by
  have step : ∀ i, (gs (i+1)).val = genNext (gs i).val := fun i => by
    have h := ring_gen_next_spec (gs i); rw [hrun i] at h; simpa using h
  have pos : ∀ i, 0 < (gs (i+1)).val := fun i => by rw [step i, genNext]; split <;> omega
  have it : ∀ k, (gs (i + k)).val = genNext^[k] (gs i).val := by
    intro k; induction k with
    | zero => simp
    | succ k ih => rw [← Nat.add_assoc, step, ih, Function.iterate_succ_apply']
  obtain ⟨i', rfl⟩ : ∃ i', i = i' + 1 := ⟨i - 1, by omega⟩
  have hb := (gs (i'+1)).hBounds
  simp [UScalarTy.numBits] at hb
  refine ⟨?_, by have := pos i'; omega⟩
  intro heq
  have := it (j - (i'+1))
  rw [show i' + 1 + (j - (i'+1)) = j by omega, heq] at this
  exact genNext_no_repeat _ (j - (i'+1)) (pos i') hb (by omega) (by omega) this.symm

/-- P3 `ring_live` is exactly "attached under a non-zero generation that the board still has". -/
theorem ring_live_spec (a b : U32) : ring_live a b ⦃ r => (r = true ↔ (a.val ≠ 0 ∧ b = a)) ⦄ := by
  unfold ring_live; step*

/-- P3': never live on a sunk window (board 0), never after the window was given again (the
    board holds the counter's next value), live again under the new generation. -/
theorem ring_live_regive (a : U32) :
    ring_live a 0#u32 = ok false ∧
    ∃ n, ring_gen_next a = ok n ∧ ring_live a n = ok false ∧ ring_live n n = ok true := by
  obtain ⟨n, hn, hn0, hna, -⟩ := ring_gen_next_props a
  refine ⟨?_, n, hn, ?_, ?_⟩
  · unfold ring_live; split <;> simp_all
  · unfold ring_live; split <;> simp_all
  · unfold ring_live; split <;> simp_all

/-- P4 every window's board word is inside the board page; none past the last window. -/
theorem ring_board_offset_spec (w : U32) :
    ring_board_offset w ⦃ r => (w.val < 1024 → ∃ x, r = some x ∧ x.val = 4 * w.val) ∧
                               (1024 ≤ w.val → r = none) ⦄ := by
  unfold ring_board_offset
  simp only [RING_WINDOWS]
  by_cases h : w < 1024#u32
  · simp only [h, decide_true, core.bool.Bool.then_true]
    simp only [ring_board_offset.closure.Insts.CoreOpsFunctionFnOnceTupleU64.call_once, lift, RING_BOARD_WORD]
    step*
  · simp only [h, decide_false]
    simp only [core.bool.Bool.then_false, WP.spec_ok]
    refine ⟨fun h' => by scalar_tac, fun _ => trivial⟩

/-- P4' words of distinct windows do not overlap, and each is 4-aligned inside the 4 KiB page. -/
theorem ring_board_words_disjoint (a b : U32) (x y : U64)
    (ha : ring_board_offset a = ok (some x)) (hb : ring_board_offset b = ok (some y)) :
    x.val % 4 = 0 ∧ x.val + 4 ≤ 4096 ∧ (a = b ∨ x.val + 4 ≤ y.val ∨ y.val + 4 ≤ x.val) := by
  have sa := ring_board_offset_spec a; rw [ha] at sa
  have sb := ring_board_offset_spec b; rw [hb] at sb
  simp only [WP.spec_ok] at sa sb
  have hal : a.val < 1024 := by
    by_contra h; have := sa.2 (by omega); simp at this
  have hbl : b.val < 1024 := by
    by_contra h; have := sb.2 (by omega); simp at this
  obtain ⟨_, ⟨⟩, hx⟩ := sa.1 hal
  obtain ⟨_, ⟨⟩, hy⟩ := sb.1 hbl
  refine ⟨by omega, by omega, ?_⟩
  by_cases hab : a.val = b.val
  · left; exact UScalar.eq_of_val_eq hab
  · right; omega

theorem zip_all_eq {α} [DecidableEq α] : ∀ (xs ys : List α), xs.length = ys.length →
    ((xs.zip ys).all (fun p => decide (p.1 = p.2)) = true ↔ xs = ys)
  | [], [], _ => by simp
  | x :: xs, y :: ys, h => by
    simp only [List.length_cons, Nat.add_right_cancel_iff] at h
    simp [List.zip_cons_cons, List.all_cons, zip_all_eq xs ys h]
  | [], _ :: _, h => by simp at h
  | _ :: _, [], h => by simp at h

theorem mapM_eq_u8 : ∀ (l : List (U8 × U8)),
    l.mapM (fun p => core.cmp.PartialEqU8.eq p.1 p.2) = ok (l.map fun p => decide (p.1 = p.2))
  | [] => rfl
  | p :: l => by
    simp only [List.mapM_cons, List.map_cons, mapM_eq_u8 l]
    simp [core.cmp.PartialEqU8, liftFun2]
    first | rfl | (simp only [Functor.map]; rfl) | (simp [Functor.map]) | (simp [Functor.map, Result.bind]) 

/-- Model check: `[u8] != [u8; N]` is "the bytes differ". -/
@[step] theorem slice_ne_u8_spec {N : Usize} (s : Slice U8) (a : Array U8 N) :
    Slice.Insts.CoreCmpPartialEqArray.ne core.cmp.PartialEqU8 s a ⦃ b => (b = true ↔ s.val ≠ a.val) ⦄ := by
  unfold Slice.Insts.CoreCmpPartialEqArray.ne
  split
  · rename_i h
    rw [mapM_eq_u8, bind_ok, WP.spec_ok, List.all_map]
    have := zip_all_eq s.val a.val h
    simp only [Function.comp_def, id] at this ⊢
    cases hb : (s.val.zip a.val).all (fun p => decide (p.1 = p.2)) <;> simp_all
  · rename_i h
    simp only [WP.spec_ok, true_iff]
    intro he; exact h (by rw [he])

/-- `header_check` never panics, for every 40 header bytes (Kani `header_check_total`). -/
theorem header_check_total (raw : Array U8 40#usize) (kind window : U32) :
    header_check raw kind window ⦃ _ => True ⦄ := by
  unfold header_check
  simp only [header_check.closure.Insts.CoreOpsFunctionFnTupleUsizeU32.call,
    header_check.closure_1.Insts.CoreOpsFunctionFnTupleUsizeU64.call, lift, Array.to_slice_mut]
  step*

/-- P5 F-SINK attach: a backend attaches only under one non-zero board generation seen before and
    after its copies, and then exactly to the VM the header names; board 0 is never attached to. -/
theorem ring_owner_spec (raw : Array U8 40#usize) (kind window before after : U32) :
    ∃ r, ring_owner raw kind window before after = ok r ∧
      (before.val = 0 ∨ before ≠ after → r = none) ∧
      (∀ o, r = some o → before.val ≠ 0 ∧ before = after ∧ o.gen = before ∧
         header_check raw kind window = ok (some (o.vm_id, o.incarnation))) := by
  obtain ⟨h, hh, -⟩ := ok_of_spec (header_check_total raw kind window)
  unfold ring_owner
  by_cases h0 : before = 0#u32
  · simp only [h0, ite_true]
    exact ⟨none, rfl, by simp, by simp⟩
  · have h0' : before.val ≠ 0 := fun h => h0 (UScalar.eq_of_val_eq (by simpa using h))
    simp only [h0, ite_false]
    by_cases hba : before = after
    · simp only [hba, bne_self_eq_false, Bool.false_eq_true, ite_false, hh, bind_ok]
      cases h with
      | none =>
        simp only [core.option.Option.Insts.CoreOpsTry_traitTry.branch, bind_ok,
          core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual]
        exact ⟨none, rfl, by simp, by simp⟩
      | some v =>
        obtain ⟨vm, inc⟩ := v
        simp only [core.option.Option.Insts.CoreOpsTry_traitTry.branch, bind_ok]
        refine ⟨_, rfl, fun hc => ?_, fun o ho => ?_⟩
        · subst hba; rcases hc with hc | hc
          · exact absurd hc h0'
          · exact absurd rfl hc
        · simp only [Option.some.injEq] at ho; subst ho
          refine ⟨?_, ?_, ?_, ?_⟩ <;> simp_all
    · have : (before != after) = true := by simpa using hba
      simp only [this, ite_true]
      exact ⟨none, rfl, by simp, by simp⟩

/-! ## R2/R3: a request entry checked as the backend reads it (Kani `blk_check_total`) -/

@[step] theorem blk_verdict_u64_at_spec (raw : Array U8 32#usize) (k : Usize) (hk : k.val + 8 ≤ 32) :
    blk_verdict.closure.Insts.CoreOpsFunctionFnTupleUsizeU64.call raw k ⦃ _ => True ⦄ := by
  unfold blk_verdict.closure.Insts.CoreOpsFunctionFnTupleUsizeU64.call
  simp only [lift, Array.to_slice_mut]
  step*

/-- P14 for EVERY 32 request bytes the VMM wrote, every disk size and read-only flag: no panic, and
    an accepted read or write has 1+ blocks, a block-aligned data range inside the window's data
    area, a block range inside the disk; a write is never accepted on a read-only disk. -/
theorem blk_verdict_spec (raw : Array U8 32#usize) (disk : U64) (ro : Bool) :
    blk_verdict raw disk ro ⦃ r =>
      (∀ block count data, (r = .Ok (BlkOp.Read block count data) ∨ r = .Ok (BlkOp.Write block count data)) →
         1 ≤ count.val ∧ data.val % 4096 = 0 ∧ 1048576 ≤ data.val ∧
         data.val + count.val * 4096 ≤ 1048576 + 3145728 ∧ block.val + count.val ≤ disk.val) ∧
      (∀ block count data, r = .Ok (BlkOp.Write block count data) → ro = false) ⦄ := by
  unfold blk_verdict
  simp only [lift, BLOCK]
  iterate 8 step
  split
  all_goals (try step*)
  all_goals (
    (try simp only [core.convert.num.FromU64U16.from_val_eq] at *)
    refine ⟨?_, ?_⟩ <;> intros <;> simp_all)
  all_goals (try scalar_tac)

/-- Kani `blk_check_total` (P14): `blk_check` never panics on any 32 bytes, and its verdict is
    exactly `blk_verdict`'s, so every property of `blk_verdict_spec` holds for what the backend acts on. -/
theorem blk_check_spec (raw : Array U8 32#usize) (disk : U64) (ro : Bool) :
    blk_check raw disk ro ⦃ r =>
      (∀ block count data, (r.2 = .Ok (BlkOp.Read block count data) ∨ r.2 = .Ok (BlkOp.Write block count data)) →
         1 ≤ count.val ∧ data.val % 4096 = 0 ∧ 1048576 ≤ data.val ∧
         data.val + count.val * 4096 ≤ 1048576 + 3145728 ∧ block.val + count.val ≤ disk.val) ∧
      (∀ block count data, r.2 = .Ok (BlkOp.Write block count data) → ro = false) ⦄ := by
  unfold blk_check
  simp only [lift]
  step*
  have h := blk_verdict_spec raw disk ro
  obtain ⟨v, hv, hp⟩ := ok_of_spec h
  simp only [hv, bind_ok]
  simp only [WP.spec_ok]; exact hp

/-! ## R3: the block request and response queues -/

/-- `(tail - head) mod 2^32`: entries between two u32 indices, as `wrapping_sub` computes it. -/
def dist (head tail : U32) : Nat := (tail.val + (2^32 - head.val)) % 2^32

/-- P6 `blk_next`: the place taken is inside the queue and only when something is queued (and no
    more than the capacity is claimed). -/
theorem blk_next_spec (head tail : U32) :
    blk_next head tail ⦃ r =>
      (∀ p, r = some p → p.val < 1024 ∧ p.val = head.val % 1024 ∧ tail ≠ head ∧ dist head tail ≤ 1024) ∧
      (r = none ↔ (dist head tail = 0 ∨ 1024 < dist head tail)) ⦄ := by
  unfold blk_next
  simp only [lift, BLK_QUEUE_CAP]
  step*
  all_goals (have hw := wsub32 tail head; simp only [dist] at *)
  all_goals (try simp only [UScalar.eq_equiv, UScalar.lt_equiv, gt_iff_lt] at *)
  all_goals (try simp at *)
  all_goals (have := u32_bound tail; have := u32_bound head; simp only [u32size] at *; omega)

/-- P7 the entry of every request place lies in the request area, before the response queue. -/
theorem blk_req_offset_spec (i : U32) :
    blk_req_offset i ⦃ o => o.val = 16400 + (i.val % 1024) * 32 ∧ 16400 ≤ o.val ∧ o.val + 32 ≤ 53248 ⦄ := by
  unfold blk_req_offset
  simp only [lift, BLK_QUEUE_CAP, BLK_REQ_SIZE]
  step*
  simp only [core.convert.num.FromU64U32.from_val_eq, UScalar.cast_val_eq] at *
  simp at *
  omega

/-- P7' the entry of every response place lies in the response area, inside the queues (64 KiB from 16 KiB). -/
theorem blk_resp_offset_spec (i : U32) :
    blk_resp_offset i ⦃ o => o.val = 53256 + (i.val % 1024) * 12 ∧ 53256 ≤ o.val ∧ o.val + 12 ≤ 16384 + 65536 ⦄ := by
  unfold blk_resp_offset
  simp only [lift, BLK_QUEUE_CAP, BLK_RESP_SIZE]
  step*
  simp only [core.convert.num.FromU64U32.from_val_eq, UScalar.cast_val_eq] at *
  simp at *
  omega

/-- P8 `blk_resp_room`: the room is the capacity minus the responses written and not consumed;
    `None` exactly when the VMM's head claims more consumed than written. -/
@[step] theorem blk_resp_room_spec (head tail : U32) :
    blk_resp_room head tail ⦃ r =>
      (dist head tail ≤ 1024 → ∃ x, r = some x ∧ x.val = 1024 - dist head tail) ∧
      (1024 < dist head tail → r = none) ⦄ := by
  unfold blk_resp_room
  simp only [lift, BLK_QUEUE_CAP]
  step*
  all_goals (have hw := wsub32 tail head; simp only [dist] at *)
  all_goals (try simp only [UScalar.eq_equiv, UScalar.lt_equiv, gt_iff_lt] at *)
  all_goals (try simp at *)
  all_goals (have := u32_bound tail; have := u32_bound head; simp only [u32size] at *; omega)

/-- P9 R3 `blk_take` (Kani `blk_take_bounded`): for every index pair of either side and every
    count: what it may take is queued, fits the response queue's room next to what is owed, and
    stays within the depth; a hostile index is reported as such. -/
theorem blk_take_spec (head tail resp_head resp_tail owed depth : U32) :
    blk_take head tail resp_head resp_tail owed depth ⦃ r =>
      (∀ n, r = .Ok n → n.val ≤ dist head tail ∧ dist head tail ≤ 1024 ∧ dist resp_head resp_tail ≤ 1024 ∧
          (n.val = 0 ∨ n.val + owed.val ≤ 1024 - dist resp_head resp_tail) ∧
          (n.val = 0 ∨ n.val + owed.val ≤ min depth.val 1024)) ∧
      (∀ t, r = .Err (BlkHostile.ReqTail t) → t = tail ∧ 1024 < dist head tail) ∧
      (∀ h, r = .Err (BlkHostile.RespHead h) → h = resp_head ∧ 1024 < dist resp_head resp_tail) ⦄ := by
  unfold blk_take
  simp only [lift, BLK_QUEUE_CAP]
  have hw := wsub32 tail head
  have := u32_bound tail; have := u32_bound head
  step*
  · refine ⟨by simp, fun t ht => ?_, by simp⟩
    simp only [core.result.Result.Err.injEq, BlkHostile.ReqTail.injEq] at ht; subst ht
    refine ⟨rfl, ?_⟩
    simp only [dist]; scalar_tac
  · have hq : dist head tail ≤ 1024 := by simp only [dist]; scalar_tac
    by_cases hd : dist resp_head resp_tail ≤ 1024
    · obtain ⟨x, rfl, hx⟩ := o_post hd
      simp only [core.option.Option.ok_or_some, bind_ok, core.result.Result.Insts.CoreOpsTry.branch,
        WP.spec_ok]
      refine ⟨fun n hn => ?_, by simp, by simp⟩
      simp only [core.result.Result.Ok.injEq] at hn; subst hn
      have h1024 : (1024#u32 : U32).val = 1024 := rfl
      simp only [core.cmp.impls.OrdU32.min_val, satsub32, hw, h1024]
      simp only [dist] at hq hx hd ⊢
      have := u32_bound depth
      refine ⟨by omega, hq, hd, by omega, by omega⟩
    · rw [o_post1 (by omega)]
      simp only [core.option.Option.ok_or_none, bind_ok, core.result.Result.Insts.CoreOpsTry.branch,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
      simp only [core.convert.FromSame.from, bind_ok, WP.spec_ok]
      simp only [dist] at hd ⊢
      simp_all

/-- P10 R3 the fence: "quiesced" exactly when plugged, the queue empty and nothing owed. -/
theorem blk_quiesced_spec (plugged head tail owed : U32) :
    blk_quiesced plugged head tail owed ⦃ r => (r = true ↔ (plugged.val ≠ 0 ∧ head = tail ∧ owed.val = 0)) ⦄ := by
  unfold blk_quiesced
  step*

/-- P11 R3 `blk_io` (Kani `blk_io_bounded`): for every kernel result, a short transfer continues
    strictly inside the range, and nothing past `len` is counted as done. -/
theorem blk_io_spec (len done : U32) (res : I32) :
    blk_io len done res ⦃ r =>
      (∀ d, r = BlkIo.More d → done.val < d.val ∧ d.val < len.val ∧ 0 < res.val ∧ (d.val : Int) - done.val = res.val) ∧
      (r = BlkIo.Done → (len.val ≤ done.val ∧ res.val = 0) ∨
                        (done.val < len.val ∧ 0 < res.val ∧ (done.val : Int) + res.val = len.val)) ⦄ := by
  unfold blk_io
  step*
  all_goals (
    rcases Int.lt_or_le res.val 0 with hneg | hpos
    · have := r_post1 hneg; simp_all
    · obtain ⟨m, hm, hmv⟩ := r_post hpos
      simp_all
      try scalar_tac)

/-! ## R4: the network queues -/

def dist16 (head tail : U16) : Nat := (tail.val + (2^16 - head.val)) % 2^16

/-- P12 R4 (Kani `net_queue_bounded`): the queue length and the room are within the capacity and
    add up to it; `None` exactly when the producer claims more than the capacity. -/
theorem net_queued_spec (head tail : U16) :
    net_queued head tail ⦃ r =>
      (dist16 head tail ≤ 512 → ∃ n, r = some n ∧ n.val = dist16 head tail) ∧
      (512 < dist16 head tail → r = none) ⦄ := by
  unfold net_queued
  simp only [lift, NET_QUEUE_CAP]
  step*
  subst r_post
  have hw := wsub16 tail head
  have hv := core.convert.num.FromU32U16.from_val_eq (core.num.U16.wrapping_sub tail head)
  rw [hw] at hv
  simp only [dist16]
  split
  · rename_i h; simp only [decide_eq_true_eq] at h
    refine ⟨fun _ => ⟨_, rfl, hv⟩, fun h' => ?_⟩
    have : (core.convert.num.FromU32U16.from (core.num.U16.wrapping_sub tail head)).val ≤ 512 := by scalar_tac
    omega
  · rename_i h; simp only [decide_eq_true_eq] at h
    refine ⟨fun h' => ?_, fun _ => by simp⟩
    exfalso; apply h; scalar_tac

theorem net_room_spec (head tail : U16) :
    net_room head tail ⦃ r =>
      (dist16 head tail ≤ 512 → ∃ n, r = some n ∧ n.val = 512 - dist16 head tail) ∧
      (512 < dist16 head tail → r = none) ⦄ := by
  unfold net_room
  obtain ⟨o, ho, h1, h2⟩ := ok_of_spec (net_queued_spec head tail)
  rw [ho, bind_ok]
  by_cases hd : dist16 head tail ≤ 512
  · obtain ⟨n, rfl, hn⟩ := h1 hd
    rw [core.option.Option.map_some]
    simp only [net_room.closure.Insts.CoreOpsFunctionFnOnceTupleU32U32,
      net_room.closure.Insts.CoreOpsFunctionFnOnceTupleU32U32.call_once, NET_QUEUE_CAP]
    step*
  · rw [h2 (by omega)]
    simp only [core.option.Option.map_none, WP.spec_ok]
    exact ⟨fun h => absurd h hd, fun _ => by simp⟩

/-- P13 R4 (Kani `net_entry_in_queue`): an entry lies inside its queue's 16 KiB page, after the
    index words, on a 16-byte boundary (for every queue base below 2^63: the four bases are
    0x4000..0x10000). -/
theorem net_entry_offset_spec (q : U64) (i : U16) (hq : q.val < 2^63) :
    net_entry_offset q i ⦃ e => e.val = q.val + 8 + (i.val % 512) * 16 ∧
      q.val + 8 ≤ e.val ∧ e.val + 16 ≤ q.val + 0x4000 ⦄ := by
  unfold net_entry_offset
  simp only [lift, NET_Q_ENTRIES, NET_QUEUE_CAP, NET_DESC_SIZE]
  step*
  simp only [core.convert.num.FromU64U32.from_val_eq, core.convert.num.FromU32U16.from_val_eq,
    UScalar.cast_val_eq] at *
  simp at *
  omega

end uno_ring
