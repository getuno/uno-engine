-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
/-
ring-blk (manager/ring-blk/src/lib.rs, `Server`): the request accounting, proved over the code
Aeneas extracted from the Rust (UnoRingBlk/Funs.lean, generated; UnoRingBlk/FunsExternal.lean, the
hand-written models of `VecDeque`, `Vec::pop` and the iterator calls).

The hand model `Book` (Book.lean) stays as the specification. Here: the extracted
`Server::{attach, take, complete, deliver}` are steps of that model (`Rel`, Rel.lean), so what
Book.lean proves about the model holds for the fields of the real `Server` (the last section).
`serve` (which calls them in two nested loops) is not done yet.

Everything is "if the call returns" (`Ret`, Ret.lean): no claim when the Aeneas model of a call
fails (a panic, an index out of bounds, an overflow of a checked `+`, `-`, `*`) or does not end.
`io: &mut I` and `win: &mut W` are any implementations of the traits `Io` and `Window`: nothing is
assumed about what they return.
-/
import RingBlk.Ret
import RingBlk.Rel
import UnoRing.Proofs
open Aeneas Aeneas.Std Result ControlFlow
open uno_ring_blk

-- The leaves of one function are closed by one list of alternatives: in a given leaf some simp
-- arguments are not needed, and `done` (which makes an alternative fail instead of leaving a goal)
-- has nothing left to do where the alternative succeeds.
set_option linter.unusedSimpArgs false
set_option linter.unusedTactic false

namespace RingBlk

/-! ## What the library calls return -/

theorem set_opt_none {α} : ∀ (l : List α) (i : Nat), l.set_opt i none = l
  | [], _ => by simp [List.set_opt]
  | a :: l, i => by
    by_cases h : i = 0 <;> simp [List.set_opt, h, set_opt_none l]

theorem set_opt_some {α} (x : α) : ∀ (l : List α) (i : Nat), l.set_opt i (some x) = l.set i x
  | [], _ => by simp [List.set_opt]
  | a :: l, 0 => by simp [List.set_opt]
  | a :: l, i + 1 => by simp [List.set_opt, set_opt_some x l]

@[simp] theorem vec_mk_val {α} (sl : Slice α) : (alloc.vec.Vec.mk sl).val = sl.val := rfl
theorem vec_slice_val {α} (v : alloc.vec.Vec α) : v.slice.val = v.val := rfl

namespace Ret

theorem vec_pop {α : Type} {v : alloc.vec.Vec α} {P : Option α × alloc.vec.Vec α → Prop}
    (hn : v.val = [] → ∀ v' : alloc.vec.Vec α, v'.val = [] → P (none, v'))
    (hs : ∀ x (v' : alloc.vec.Vec α), v.val = v'.val ++ [x] → P (some x, v')) :
    Ret (alloc.vec.Vec.pop alloc.alloc.Global v) P := by
  apply Ret.ok
  rcases List.eq_nil_or_concat v.val with h | ⟨l, x, h⟩
  · simp only [h, List.getLast?_nil]
    exact hn h _ (by simp)
  · have : v.val.getLast? = some x := by rw [h]; simp
    simp only [this]
    exact hs x _ (by simp only [alloc.vec.Vec.from_val]; rw [h]; simp)

theorem push_back {α : Type} {A : Type} {d : alloc.collections.vec_deque.VecDeque α A} {x : α}
    {P : alloc.collections.vec_deque.VecDeque α A → Prop}
    (h : ∀ d' : alloc.collections.vec_deque.VecDeque α A, d'.val = d.val ++ [x] → P d') :
    Ret (alloc.collections.vec_deque.VecDeque.push_back d x) P := by
  refine Ret.intro fun d' hd => ?_
  unfold alloc.collections.vec_deque.VecDeque.push_back at hd
  split at hd
  · simp at hd; exact h d' (by rw [← hd])
  · simp at hd

theorem pop_front {α : Type} {A : Type} {d : alloc.collections.vec_deque.VecDeque α A}
    {P : Option α × alloc.collections.vec_deque.VecDeque α A → Prop}
    (hn : d.val = [] → P (none, d))
    (hs : ∀ x (d' : alloc.collections.vec_deque.VecDeque α A), d.val = x :: d'.val → P (some x, d')) :
    Ret (alloc.collections.vec_deque.VecDeque.pop_front d) P := by
  refine Ret.intro fun r hr => ?_
  unfold alloc.collections.vec_deque.VecDeque.pop_front at hr
  split at hr
  · simp at hr; exact hr ▸ hn (by assumption)
  · simp at hr; exact hr ▸ hs _ _ (by assumption)

/-- `slots.get_mut(i)`: `None` out of range; the write-back is `set_opt`. -/
theorem slice_get_mut {α : Type} {s : Slice α} {i : Usize}
    {P : Option α × (Option α → Slice α) → Prop}
    (hn : s.val[i.val]? = none → P (none, s.set_opt i))
    (hs : ∀ x, s.val[i.val]? = some x → P (some x, s.set_opt i)) :
    Ret (core.slice.Slice.get_mut (core.slice.index.SliceIndexUsizeSlice α) s i) P := by
  have e : core.slice.Slice.get_mut (core.slice.index.SliceIndexUsizeSlice α) s i =
      Result.ok (s.val[i.val]?, s.set_opt i) := rfl
  rw [e]
  apply Ret.ok
  cases h : s.val[i.val]? with
  | none => exact hn h
  | some x => exact hs x h

end Ret

/-! ## The view of a `Server` -/

/-- The request-accounting fields of the extracted `Server`, in naturals. -/
def view (s : Server) : View :=
  { depth := s.depth.val
    slots := s.slots.val.map (Option.map (fun sl => sl.seq.val))
    free := s.free.val.map (fun t => t.val)
    answers := s.answers.val.length
    served := s.counters.served.val
    answered := s.counters.answered.val
    outOfOrder := s.counters.out_of_order.val
    nextSeq := s.next_seq.val
    respTail := s.resp_tail.val }

theorem view_slot {s : Server} {i : Nat} {o : Option Slot} (h : s.slots.val[i]? = some o) :
    (view s).slots[i]? = some (o.map (fun sl => sl.seq.val)) := by
  simp [view, h]

/-! ## `older_in_flight`: `slots.iter().flatten().any(|s| s.seq < seq)` -/

theorem loop_unfold {α : Type u} {β : Type v} (body : α → Result (ControlFlow α β)) (x : α) :
    loop body x = Std.bind (body x) (fun r => match r with
      | ControlFlow.cont x => loop body x
      | ControlFlow.done y => ok y) := by
  rw [loop]; rfl

/-- `slots.iter().flatten()`, as the extraction types it. -/
abbrev SlotIter := core.iter.adapters.flatten.Flatten (core.slice.iter.Iter (Option Slot))
  (Option Slot) Slot (core.option.Iter Slot)

local notation "flNext" => core.iter.adapters.flatten.Flatten.Insts.CoreIterTraitsIteratorIterator.next
    (core.iter.traits.iterator.IteratorSliceIter (Option Slot))
    (SharedAOption.Insts.CoreIterTraitsCollectIntoIteratorSharedATIter Slot)
    (core.option.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAA Slot)

/-- The slots the iterator has still to give. -/
def remaining (it : SlotIter) : List Slot :=
  (match it.frontiter with | some ⟨some x⟩ => [x] | _ => []) ++
    (it.iter.slice.val.drop it.iter.i).reduceOption

def fuel (it : SlotIter) : Nat :=
  2 * (it.iter.slice.val.length - it.iter.i) + (if it.frontiter.isSome then 1 else 0)

theorem remaining_step {sl : Slice (Option Slot)} {i : Nat} (h : i < sl.val.length) :
    remaining { iter := { slice := sl, i := i + 1 }, frontiter := some { inner := sl.val[i] } } =
    remaining { iter := { slice := sl, i := i }, frontiter := none } := by
  simp only [remaining]
  rw [List.drop_eq_getElem_cons h]
  cases sl.val[i] <;> simp [List.reduceOption]

theorem flatten_next_aux : ∀ (n : Nat) (it : SlotIter), fuel it = n →
    ∃ it', flNext it = ok ((remaining it).head?, it') ∧ remaining it' = (remaining it).tail := by
  intro n
  induction n using Nat.strong_induction_on with
  | _ n ih =>
    intro it hn
    obtain ⟨⟨sl, i⟩, fi⟩ := it
    unfold core.iter.adapters.flatten.Flatten.Insts.CoreIterTraitsIteratorIterator.next
    rw [loop_unfold]
    rcases fi with _ | ⟨_ | x⟩
    · by_cases h : i < sl.val.length
      · simp [core.iter.adapters.flatten.Flatten.Insts.CoreIterTraitsIteratorIterator.next.body,
          core.slice.iter.IteratorSliceIter.next, h,
          SharedAOption.Insts.CoreIterTraitsCollectIntoIteratorSharedATIter.into_iter]
        obtain ⟨it', h1, h2⟩ := ih _ (by simp [fuel] at hn ⊢; omega)
          { iter := { slice := sl, i := i + 1 }, frontiter := some { inner := sl.val[i] } } rfl
        rw [remaining_step h] at h1 h2
        exact ⟨it', h1, h2⟩
      · simp [core.iter.adapters.flatten.Flatten.Insts.CoreIterTraitsIteratorIterator.next.body,
          core.slice.iter.IteratorSliceIter.next, h, remaining,
          List.drop_eq_nil_of_le (Nat.le_of_not_lt h), List.reduceOption]
    · simp [core.iter.adapters.flatten.Flatten.Insts.CoreIterTraitsIteratorIterator.next.body,
          core.option.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAA.next]
      obtain ⟨it', h1, h2⟩ := ih _ (by simp [fuel] at hn ⊢; omega)
          { iter := { slice := sl, i := i }, frontiter := none } rfl
      exact ⟨it', h1, h2⟩
    · simp [core.iter.adapters.flatten.Flatten.Insts.CoreIterTraitsIteratorIterator.next.body,
          core.option.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAA.next, remaining]

theorem flatten_next (it : SlotIter) :
    ∃ it', flNext it = ok ((remaining it).head?, it') ∧ remaining it' = (remaining it).tail :=
  flatten_next_aux _ it rfl

local notation "anyOlder" => core.iter.traits.iterator.Iterator.any.default
    (core.iter.adapters.flatten.Flatten.Insts.CoreIterTraitsIteratorIterator
      (core.iter.traits.iterator.IteratorSliceIter (Option Slot))
      (SharedAOption.Insts.CoreIterTraitsCollectIntoIteratorSharedATIter Slot)
      (core.option.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAA Slot))
    Server.older_in_flight.closure.Insts.CoreOpsFunctionFnMutTupleShared0SlotBool

theorem any_older (seq : U64) : ∀ (l : List Slot) (it : SlotIter), remaining it = l →
    ∃ it', anyOlder it seq = ok (l.any (fun sl => decide (sl.seq < seq)), it') := by
  intro l
  induction l with
  | nil =>
    intro it hl
    obtain ⟨it', h1, h2⟩ := flatten_next it
    unfold core.iter.traits.iterator.Iterator.any.default
    rw [loop_unfold]
    simp [core.iter.traits.iterator.Iterator.any.default.body, h1, hl]
  | cons x tl ih =>
    intro it hl
    obtain ⟨it', h1, h2⟩ := flatten_next it
    obtain ⟨it'', h3⟩ := ih it' (by rw [h2, hl]; rfl)
    unfold core.iter.traits.iterator.Iterator.any.default
    rw [loop_unfold]
    simp [core.iter.traits.iterator.Iterator.any.default.body, h1, hl,
      Server.older_in_flight.closure.Insts.CoreOpsFunctionFnMutTupleShared0SlotBool.call_mut]
    by_cases hlt : x.seq.val < seq.val
    · simp [hlt]
    · simp [hlt]
      exact ⟨it'', by simpa [core.iter.traits.iterator.Iterator.any.default] using h3⟩

theorem reduceOption_any {α} (p : α → Bool) : ∀ l : List (Option α),
    l.reduceOption.any p = l.any (fun o => o.any p)
  | [] => rfl
  | none :: l => by simp [List.reduceOption, ← reduceOption_any p l]
  | some x :: l => by simp [List.reduceOption, ← reduceOption_any p l]

/-- `older_in_flight(seq)`: some slot holds a request whose `seq` is smaller. It always returns. -/
theorem older_in_flight_eq (s : Server) (seq : U64) :
    Server.older_in_flight s seq =
      ok ((view s).slots.any (fun o => o.any (fun q => decide (q < seq.val)))) := by
  unfold Server.older_in_flight
  obtain ⟨it', h⟩ := any_older seq _
    { iter := { slice := alloc.vec.Vec.deref s.slots, i := 0 }, frontiter := none } rfl
  simp only [core.slice.Slice.iter, core.iter.traits.iterator.Iterator.flatten.default,
    Std.bind_ok, h, Std.uncurry_apply_pair]
  simp [remaining, reduceOption_any, view, List.any_map, alloc.vec.Vec.deref, Function.comp_def]
  congr 1; funext o; cases o <;> simp


theorem Ret.older {s : Server} {seq : U64} {P : Bool → Prop}
    (h : ∀ bb : Bool,
      (bb = true ↔ (view s).slots.any (fun o => o.any (fun q => decide (q < seq.val))) = true) →
      P bb) :
    Ret (Server.older_in_flight s seq) P :=
  Ret.of_eq (older_in_flight_eq s seq) (h _ Iff.rfl)

/-- One step through the extracted code: the next call, or the next `match`/`if`. A call with no
    rule here is stepped over with nothing known about its result (`Ret.any`). -/
macro "ret_step" : tactic => `(tactic| first
  | with_reducible apply Ret.bind
  | with_reducible apply Ret.ok
  | with_reducible apply Ret.uncurry
  | with_reducible apply Ret.lift
  | with_reducible apply Ret.uadd
  | with_reducible apply Ret.usub
  | with_reducible apply Ret.vec_push
  | with_reducible apply Ret.vec_index_mut
  | with_reducible apply Ret.vec_pop
  | with_reducible apply Ret.push_back
  | with_reducible apply Ret.pop_front
  | with_reducible apply Ret.slice_get_mut
  | with_reducible apply Ret.older
  | intro _
  | split
  | refine Ret.any ?_)

/-! ## `take` -/

/-- What `blk_check` said, as the model's `take` sees it. -/
def verdictOf : core.result.Result uno_ring.BlkOp uno_ring.BlkRefuse → Verdict
  | .Err _ => .refused
  | .Ok .Barrier => .barrier
  | .Ok _ => .io

theorem Rel.take_started' {s : Server} {b : Book} (hr : Rel (view s) b) (hi : Inv b)
    {v' : alloc.vec.Vec U32} {tag : U32} (hf : s.free.val = v'.val ++ [tag]) {o : Option Slot}
    (ho : s.slots.val[(UScalar.cast .Usize tag).val]? = some o) {w : View}
    (hv : w = { view s with slots := (view s).slots.set tag.val (some (view s).nextSeq),
                            free := v'.val.map (fun t => t.val),
                            served := (view s).served + 1, nextSeq := (view s).nextSeq + 1 }) :
    Rel w (take b .io true) :=
  Rel.take_started hr hi (fr := v'.val.map (fun t => t.val)) (t := tag.val) (by simp [view, hf])
    (view_slot (by simpa using ho)) hv

theorem Rel.take_notstarted' {s : Server} {b : Book} (hr : Rel (view s) b) (hi : Inv b)
    {v' : alloc.vec.Vec U32} {tag : U32} (hf : s.free.val = v'.val ++ [tag]) {o : Option Slot}
    (ho : s.slots.val[(UScalar.cast .Usize tag).val]? = some o) {w : View}
    (hv : w = { view s with slots := (view s).slots.set tag.val none,
                            served := (view s).served + 1, answers := (view s).answers + 1,
                            nextSeq := (view s).nextSeq + 1 }) :
    Rel w (take b .io false) :=
  Rel.take_notstarted hr hi (fr := v'.val.map (fun t => t.val)) (t := tag.val) (by simp [view, hf])
    (view_slot (by simpa using ho)) hv

/-- `Server::take`, when it returns, is a `take` of the model (`st` = what `io.start` said). -/
theorem take_refines {I : Type} (IoInst : Io I) (s : Server) (io : I) (id : U32)
    (verdict : core.result.Result uno_ring.BlkOp uno_ring.BlkRefuse) (b : Book)
    (hr : Rel (view s) b) (hi : Inv b) :
    Ret (Server.take IoInst s io id verdict)
      (fun r => ∃ st, Rel (view r.1) (take b (verdictOf verdict) st)) := by
  unfold Server.take
  repeat' ret_step
  -- (a refusal and a barrier are the same step of the model: `Rel.take_refused` closes both)
  all_goals first
    | (refine ⟨true, Rel.take_refused hr true ?_⟩; simp [view, *]; done)
    | (refine ⟨true, Rel.take_nofree hr true ?_ ?_⟩ <;> simp [view, *] <;> done)
    | (refine ⟨true, ?_⟩; apply Rel.take_started' hr hi; assumption; assumption; simp [view, *]; done)
    | (refine ⟨false, ?_⟩; apply Rel.take_notstarted' hr hi; assumption; assumption; simp [view, *]; done)

/-! ## `complete` -/

theorem Rel.complete_none' {s : Server} {b : Book} (hr : Rel (view s) b) {tag : U32}
    (ho : s.slots.val[(UScalar.cast .Usize tag).val]? = none) {w : View} (hw : w = view s) :
    Rel w (complete b tag.val true) := by
  subst hw
  have ho' : s.slots.val[tag.val]? = none := by simpa using ho
  exact Rel.complete_unknown hr true (fun q h => by simp [view, ho'] at h)

theorem Rel.complete_empty' {s : Server} {b : Book} (hr : Rel (view s) b) {tag : U32}
    (ho : s.slots.val[(UScalar.cast .Usize tag).val]? = some none) {w : View}
    (hw : w = { view s with slots := (view s).slots.set tag.val none }) :
    Rel w (complete b tag.val true) := by
  have hv : (view s).slots[tag.val]? = some none := view_slot (by simpa using ho)
  have : w = view s := by rw [hw, set_self hv]
  subst this
  exact Rel.complete_unknown hr true (fun q h => by rw [hv] at h; simp at h)

theorem Rel.complete_continued' {s : Server} {b : Book} (hr : Rel (view s) b) {tag : U32}
    {slot : Slot} (ho : s.slots.val[(UScalar.cast .Usize tag).val]? = some (some slot)) {w : View}
    (hw : w = { view s with slots := (view s).slots.set tag.val (some slot.seq.val) }) :
    Rel w (complete b tag.val false) :=
  Rel.complete_continued hr (view_slot (by simpa using ho)) hw

theorem Rel.complete_finished' {s : Server} {b : Book} (hr : Rel (view s) b) (hi : Inv b)
    {tag : U32} {slot : Slot} (ho : s.slots.val[(UScalar.cast .Usize tag).val]? = some (some slot))
    {s1 : Server} {bb : Bool}
    (hb : bb = true ↔
      (view s1).slots.any (fun o => o.any (fun q => decide (q < slot.seq.val))) = true)
    (hs1 : (view s1).slots = (view s).slots.set tag.val none) {w : View}
    (hw : w = { view s with slots := (view s).slots.set tag.val none,
                            free := (view s).free ++ [tag.val],
                            answers := (view s).answers + 1,
                            outOfOrder := (view s).outOfOrder + (if bb then 1 else 0) }) :
    Rel w (complete b tag.val true) := by
  rw [hs1] at hb
  have hb := Bool.eq_iff_iff.mpr hb
  subst hb
  exact Rel.complete_finished hr hi (view_slot (by simpa using ho)) hw

set_option maxRecDepth 8192 in
/-- `Server::complete`, when it returns, is a `complete` of the model (`fin = false`: a short
    transfer went on and its I/O started). -/
theorem complete_refines {I : Type} (IoInst : Io I) (s : Server) (io : I) (tag : U32) (res : I32)
    (b : Book) (hr : Rel (view s) b) (hi : Inv b) :
    Ret (Server.complete IoInst s io tag res)
      (fun r => ∃ fin, Rel (view r.1) (complete b tag.val fin)) := by
  unfold Server.complete
  repeat' ret_step
  all_goals (try simp only [alloc.vec.Vec.deref_mut, Option.some.injEq, vec_slice_val] at *)
  all_goals (try subst_vars)
  all_goals first
    | contradiction
    | (refine ⟨true, ?_⟩; apply Rel.complete_none' hr; assumption
       simp [view, vec_slice_val, set_opt_none, set_opt_some, List.map_set, *]; done)
    | (refine ⟨true, ?_⟩; apply Rel.complete_empty' hr; assumption
       simp [view, vec_slice_val, set_opt_none, set_opt_some, List.map_set, *]; done)
    | (refine ⟨false, ?_⟩; apply Rel.complete_continued' hr; assumption
       simp [view, vec_slice_val, set_opt_none, set_opt_some, List.map_set, *]; done)
    | (refine ⟨true, ?_⟩; apply Rel.complete_finished' hr hi; assumption; assumption
       · simp [view, vec_slice_val, set_opt_none, set_opt_some, List.map_set]
       · simp [view, vec_slice_val, set_opt_none, set_opt_some, List.map_set, *])

/-! ## `deliver` -/

/-- `deliver`'s loop leaves: nothing more may be written (`room` used up) or nothing is waiting. -/
theorem deliver_exit {b0 b1 : Book} {v v' : View} {room n : Nat} (hr : Rel v b1)
    (hd : deliver b1 (room - n) = deliver b0 room) (hv : v' = v)
    (h : room ≤ n ∨ v.answers = 0) : Rel v' (deliver b0 room) := by
  subst hv
  rw [← hd]
  rcases h with h | h
  · rw [show room - n = 0 by omega]; simpa [deliver] using hr
  · rw [deliver_none (by rw [hr.answers]; exact h)]; exact hr

/-- One round of `deliver`'s loop, in the model: `n` answers written so far out of `room`. -/
theorem deliver_step {b0 b1 : Book} {v v' : View} {room n n' : Nat} (hr : Rel v b1)
    (hd : deliver b1 (room - n) = deliver b0 room) (hlt : n < room) (hn' : n' = n + 1)
    (ha : v.answers ≠ 0)
    (hv : v' = { v with answers := v.answers - 1, answered := v.answered + 1,
                        respTail := (v.respTail + 1) % 4294967296 }) :
    n' ≤ room ∧ ∃ b1', Rel v' b1' ∧ deliver b1' (room - n') = deliver b0 room := by
  refine ⟨by omega, _, Rel.deliver_one hr (a := v.answers - 1) (by omega) hv, ?_⟩
  rw [← hd, show room - n = (room - n') + 1 by omega]
  have : b1.answers ≠ 0 := by rw [hr.answers]; exact ha
  simp [deliver, this]

/-- `Server::deliver(win, room)`, when it returns, is `deliver room` of the model. -/
theorem deliver_refines {W : Type} (WindowInst : Window W) (s : Server) (win : W) (room : U32)
    (b : Book) (hr : Rel (view s) b) :
    Ret (Server.deliver WindowInst s win room)
      (fun r => Rel (view r.2.1) (deliver b room.val)) := by
  unfold Server.deliver Server.deliver_loop
  apply Ret.loop_inv (fun (x : Server × W × U32) => x.2.2.val ≤ room.val ∧
    ∃ b1, Rel (view x.1) b1 ∧ deliver b1 (room.val - x.2.2.val) = deliver b room.val)
  · rintro ⟨s1, w1, n1⟩ ⟨hle, b1, hr1, hd⟩
    dsimp only at hle hr1 hd
    show Ret (Server.deliver_loop.body WindowInst room s1 w1 n1) _
    unfold Server.deliver_loop.body
    repeat' ret_step
    all_goals (try simp only [ControlFlow.cont.injEq, ControlFlow.done.injEq, reduceCtorEq] at *)
    all_goals (try subst_vars)
    all_goals first
      | contradiction
      | (refine deliver_exit hr1 hd rfl (Or.inl ?_); scalar_tac)
      | (refine deliver_exit hr1 hd rfl (Or.inr ?_); simp [view, *]; done)
      | (refine deliver_step hr1 hd ?_ ?_ ?_ ?_ <;> first
          | (apply (UScalar.lt_equiv _ _).mp; assumption)
          | (simp [view, U32.size, U32.numBits, *]; done))
  · exact ⟨by simp, b, hr, by simp⟩

/-- What `deliver` does to the fields, without the model: it writes `n` answers, `n` being the
smaller of `room` and the number waiting; `answered` grows by `n` and `resp_tail` by `n` mod 2^32. -/
theorem deliver_count {W : Type} (WindowInst : Window W) (s : Server) (win : W) (room : U32) :
    Ret (Server.deliver WindowInst s win room) (fun r =>
      r.1.val = min room.val s.answers.val.length ∧
      r.2.1.answers.val.length + r.1.val = s.answers.val.length ∧
      r.2.1.counters.answered.val = s.counters.answered.val + r.1.val ∧
      r.2.1.resp_tail.val = (s.resp_tail.val + r.1.val) % 4294967296) := by
  unfold Server.deliver Server.deliver_loop
  apply Ret.loop_inv (fun (x : Server × W × U32) => x.2.2.val ≤ room.val ∧
    x.1.answers.val.length + x.2.2.val = s.answers.val.length ∧
    x.1.counters.answered.val = s.counters.answered.val + x.2.2.val ∧
    x.1.resp_tail.val = (s.resp_tail.val + x.2.2.val) % 4294967296)
  · rintro ⟨s1, w1, n1⟩ ⟨hle, hlen, hans, htail⟩
    dsimp only at hle hlen hans htail
    show Ret (Server.deliver_loop.body WindowInst room s1 w1 n1) _
    unfold Server.deliver_loop.body
    repeat' ret_step
    all_goals (try simp only [ControlFlow.cont.injEq, ControlFlow.done.injEq, reduceCtorEq] at *)
    all_goals (try subst_vars)
    all_goals first
      | contradiction
      | (simp_all [uno_ring.u32size] <;> omega)
  · have := uno_ring.u32_bound s.resp_tail
    simp

/-! ## The properties, on the fields of the real `Server`

`Good tail0 s`: the accounting fields of `s` are those of a state of the model that satisfies the
model's invariant, for a server attached when the ring's `resp_tail` was `tail0`. `attach` returns
a `Good` server; `take`, `complete` and `deliver` keep it; and it implies the five facts below. -/

def Good (tail0 : Nat) (s : Server) : Prop := ∃ b, Rel (view s) b ∧ Inv b ∧ b.tail0 = tail0

/-- Slots holding a request in flight. -/
def occupied (s : Server) : Nat := (s.slots.val.filter Option.isSome).length

theorem view_occupied (s : Server) : ((view s).slots.filter Option.isSome).length = occupied s := by
  simp [view, occupied, List.filter_map, Function.comp_def]

theorem take_good {I : Type} (IoInst : Io I) {t : Nat} {s : Server} (io : I) (id : U32)
    (verdict : core.result.Result uno_ring.BlkOp uno_ring.BlkRefuse) (h : Good t s) :
    Ret (Server.take IoInst s io id verdict) (fun r => Good t r.1) := by
  obtain ⟨b, hr, hi, ht⟩ := h
  refine Ret.mono (take_refines IoInst s io id verdict b hr hi) ?_
  rintro r ⟨st, hr'⟩
  exact ⟨_, hr', take_inv _ _ _ hi, by rw [take_tail0, ht]⟩

theorem complete_good {I : Type} (IoInst : Io I) {t : Nat} {s : Server} (io : I) (tag : U32)
    (res : I32) (h : Good t s) :
    Ret (Server.complete IoInst s io tag res) (fun r => Good t r.1) := by
  obtain ⟨b, hr, hi, ht⟩ := h
  refine Ret.mono (complete_refines IoInst s io tag res b hr hi) ?_
  rintro r ⟨fin, hr'⟩
  exact ⟨_, hr', complete_inv _ _ _ hi, by rw [complete_tail0, ht]⟩

theorem deliver_good {W : Type} (WindowInst : Window W) {t : Nat} {s : Server} (win : W)
    (room : U32) (h : Good t s) :
    Ret (Server.deliver WindowInst s win room) (fun r => Good t r.2.1) := by
  obtain ⟨b, hr, hi, ht⟩ := h
  refine Ret.mono (deliver_refines WindowInst s win room b hr) ?_
  intro r hr'
  exact ⟨_, hr', deliver_inv _ _ hi, by rw [deliver_tail0, ht]⟩

/-! ### `attach` returns a `Good` server

`attach` builds `slots` with `vec![None; depth]` and `free` with `(0..depth).rev().collect()`: the
library's `from_elem`, and the iterator chain `Range`/`Rev`/`collect` followed down to the list it
returns (`collect` is a `partial_fixpoint` of the Aeneas library: same "if it returns" induction as
for loops). -/

local notation "RevInst" =>
  core.iter.adapters.rev.Rev.Insts.CoreIterTraitsIteratorIterator
    (core.ops.range.Range.Insts.DoubleEndedIterator core.iter.range.StepU32)

theorem rev_range_next (e : U32) {P : Option U32 × core.iter.adapters.rev.Rev (core.ops.range.Range U32) → Prop}
    (h0 : e.val = 0 → P (none, ⟨{ start := 0#u32, «end» := e }⟩))
    (h1 : ∀ e' : U32, e'.val + 1 = e.val → P (some e', ⟨{ start := 0#u32, «end» := e' }⟩)) :
    Ret ((RevInst).next ⟨{ start := 0#u32, «end» := e }⟩) P := by
  apply Ret.intro
  intro r hr
  simp only [core.iter.adapters.rev.Rev.Insts.CoreIterTraitsIteratorIterator.next,
    core.ops.range.Range.Insts.CoreIterTraitsDoubleEndedIterator.next_back] at hr
  simp [core.iter.range.StepU32, core.iter.range.UScalarStep, core.iter.range.UScalarStep.backward_checked,
    core.cmp.PartialOrdU32, core.cmp.impls.PartialOrdU32.lt, liftFun2] at hr
  by_cases h : 0 < e.val
  · have h' : 1 ≤ e.val := h
    simp [h, h'] at hr
    rw [← hr]
    exact h1 _ (by simp; omega)
  · simp [h] at hr
    rw [← hr]
    exact h0 (by omega)

/-- `(0..e).rev()` collected: `e-1, …, 0`. -/
theorem iterToList_rev_range : ∀ (e : U32) (acc : List U32),
    Ret (alloc.vec.FromIteratorVec.iterToList RevInst ⟨{ start := 0#u32, «end» := e }⟩ acc)
      (fun l => l.map (fun t => t.val) = acc.reverse.map (fun t => t.val) ++ (List.range e.val).reverse) := by
  apply alloc.vec.FromIteratorVec.iterToList.fixpoint_induct RevInst
    (fun f => ∀ (e : U32) (acc : List U32), Ret (f ⟨{ start := 0#u32, «end» := e }⟩ acc)
      (fun l => l.map (fun t => t.val) = acc.reverse.map (fun t => t.val) ++ (List.range e.val).reverse))
  · apply Lean.Order.admissible_pi; intro e
    apply Lean.Order.admissible_pi; intro acc
    refine Lean.Order.admissible_apply (β := fun _ => List U32 → Result (List U32))
      (fun _ g => Ret (g acc) _) _ ?_
    exact Lean.Order.admissible_apply (β := fun _ => Result (List U32)) (fun _ m => Ret m _) acc
      (Ret.admissible _)
  · intro f hf e acc
    apply Ret.bind
    apply rev_range_next
    · intro h0
      apply Ret.uncurry
      apply Ret.ok
      simp [h0]
    · intro e' he
      apply Ret.uncurry
      refine Ret.mono (hf e' (e' :: acc)) ?_
      intro l hl
      rw [hl, ← he, List.range_succ]
      simp

theorem collect_rev_range (e : U32) {P : alloc.vec.Vec U32 → Prop}
    (h : ∀ v : alloc.vec.Vec U32, v.val.map (fun t => t.val) = (List.range e.val).reverse → P v) :
    Ret (core.iter.traits.iterator.Iterator.collect.default RevInst
      (core.iter.traits.collect.FromIteratorVec U32) ⟨{ start := 0#u32, «end» := e }⟩) P := by
  simp only [core.iter.traits.iterator.Iterator.collect.default,
    alloc.vec.FromIteratorVec.from_iter, core.iter.traits.collect.IntoIterator.Blanket.into_iter]
  apply Ret.bind; apply Ret.ok
  apply Ret.bind
  refine Ret.mono (iterToList_rev_range e []) ?_
  intro l hl
  split
  · apply Ret.ok; apply h; simpa using hl
  · apply Ret.intro; intro r hr; simp at hr

theorem rev_range {P : core.iter.adapters.rev.Rev (core.ops.range.Range U32) → Prop} (r : core.ops.range.Range U32)
    (h : P ⟨r⟩) :
    Ret (core.iter.traits.iterator.Iterator.rev.trait_default
        (core.iter.traits.iterator.IteratorRange core.iter.range.StepU32)
        (core.ops.range.Range.Insts.DoubleEndedIterator core.iter.range.StepU32) r) P := by
  refine Ret.of_spec (core.iter.traits.iterator.Iterator.rev.trait_default.spec _ _ r) ?_
  rintro ⟨x⟩ hx
  simp at hx
  rw [hx]; exact h

theorem from_elem_none (n : Usize) {P : alloc.vec.Vec (Option Slot) → Prop}
    (h : ∀ v : alloc.vec.Vec (Option Slot), v.val = List.replicate n.val none → P v) :
    Ret (alloc.vec.from_elem (core.option.Option.Insts.CoreCloneClone Slot.Insts.CoreCloneClone) none n) P := by
  refine Ret.of_spec (alloc.vec.from_elem_spec _ none n (by rfl)) ?_
  intro v hv; exact h v hv.1

theorem from_residual_none {T : Type} (r : Option Never) {P : Option T → Prop} (h : P none) :
    Ret (core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual T r) P :=
  Ret.ok h

theorem counters_default {P : Counters → Prop}
    (h : ∀ c : Counters, c.served.val = 0 → c.answered.val = 0 → c.out_of_order.val = 0 → P c) :
    Ret Counters.Insts.CoreDefaultDefault.default P := by
  unfold Counters.Insts.CoreDefaultDefault.default
  apply Ret.ok
  apply h <;> rfl

theorem deque_new {T : Type} {P : alloc.collections.vec_deque.VecDeque T alloc.alloc.Global → Prop}
    (h : ∀ d : alloc.collections.vec_deque.VecDeque T alloc.alloc.Global, d.val = [] → P d) :
    Ret (alloc.collections.vec_deque.VecDequeTGlobal.new T) P :=
  Ret.ok (h _ rfl)

theorem flightsFrom_replicate_none : ∀ (n i : Nat), flightsFrom i (List.replicate n none) = []
  | 0, _ => rfl
  | n + 1, i => by simp [List.replicate_succ, flightsFrom, flightsFrom_replicate_none n]

/-- The fields `attach` writes are the model's `init`. -/
theorem good_init {s : Server} {n : Nat} (hslots : s.slots.val = List.replicate n none)
    (hfree : s.free.val.map (fun t => t.val) = (List.range s.depth.val).reverse)
    (hans : s.answers.val = []) (hserved : s.counters.served.val = 0)
    (hanswered : s.counters.answered.val = 0) (hooo : s.counters.out_of_order.val = 0)
    (hseq : s.next_seq.val = 0) : Good s.resp_tail.val s := by
  have := uno_ring.u32_bound s.resp_tail
  refine ⟨init s.depth.val s.resp_tail.val, ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩, init_inv _ _, rfl⟩ <;>
    simp [init, view, flightsFrom_replicate_none, *]

macro "attach_step" : tactic => `(tactic| first
  | with_reducible apply rev_range | with_reducible apply collect_rev_range
  | with_reducible apply from_elem_none | with_reducible apply from_residual_none
  | with_reducible apply counters_default | with_reducible apply deque_new | ret_step)

/-- `Server::attach`, when it returns a server, returns a `Good` one (for the `resp_tail` it read
from the ring). -/
theorem attach_good {W : Type} (WindowInst : Window W) (win : W) (window : U32) (blocks : U64)
    (read_only : Bool) (depth : U32) :
    Ret (Server.attach WindowInst win window blocks read_only depth)
      (fun r => ∀ s, r = some s → Good s.resp_tail.val s) := by
  unfold Server.attach
  repeat' attach_step
  all_goals (try simp only [Option.some.injEq, reduceCtorEq] at *)
  all_goals (try subst_vars)
  all_goals first
    | contradiction
    | (apply good_init <;> first | assumption | rfl)

/-- (1) Every request taken is answered (written to the ring), waiting in `answers`, or in a slot:
none is lost and none is counted twice. -/
theorem Good.served_eq {t : Nat} {s : Server} (h : Good t s) :
    s.counters.served.val = s.counters.answered.val + s.answers.val.length + occupied s := by
  obtain ⟨b, hr, hi, -⟩ := h
  have := hr.served_eq hi
  rw [view_occupied] at this
  simpa [view] using this

/-- Used slots and free tags together are `depth`. -/
theorem Good.in_use {t : Nat} {s : Server} (h : Good t s) :
    occupied s + s.free.val.length = s.depth.val := by
  obtain ⟨b, hr, hi, -⟩ := h
  have := hr.in_use hi
  rw [view_occupied] at this
  simpa [view] using this

/-- (1) When nothing is owed (no answer waiting, no slot in use), every request taken has been
answered: `answered = served`. -/
theorem Good.answered_eq_served {t : Nat} {s : Server} (h : Good t s) (ha : s.answers.val = [])
    (ho : occupied s = 0) : s.counters.answered.val = s.counters.served.val := by
  have := h.served_eq
  simp [ha, ho] at this
  omega

/-- (2) A tag in the free list (so: any tag `take` can hand out) is below `depth` and the slot it
names holds no request. -/
theorem Good.free_tag {t : Nat} {s : Server} (h : Good t s) {tag : U32} (hm : tag ∈ s.free.val) :
    tag.val < s.depth.val ∧ ∀ slot, s.slots.val[tag.val]? ≠ some (some slot) := by
  obtain ⟨b, hr, hi, -⟩ := h
  have := hr.free_tag hi (t := tag.val) (by simp only [view, List.mem_map]; exact ⟨tag, hm, rfl⟩)
  refine ⟨by simpa [view] using this.1, ?_⟩
  intro slot hs
  exact this.2 slot.seq.val (by simp [view, hs])

/-- (2) No tag is in the free list twice. -/
theorem Good.free_nodup {t : Nat} {s : Server} (h : Good t s) : s.free.val.Nodup := by
  obtain ⟨b, hr, hi, -⟩ := h
  exact List.Nodup.of_map _ (hr.free_nodup hi)

/-- (3) `answered` and `out_of_order` never exceed `served`. -/
theorem Good.counters_le {t : Nat} {s : Server} (h : Good t s) :
    s.counters.answered.val ≤ s.counters.served.val ∧
    s.counters.out_of_order.val ≤ s.counters.served.val := by
  obtain ⟨b, hr, hi, -⟩ := h
  simpa [view] using hr.counters_le hi

/-- (4) `resp_tail` has moved by exactly `answered` (mod 2^32) since attach. -/
theorem Good.resp_tail {t : Nat} {s : Server} (h : Good t s) :
    s.resp_tail.val = (t + s.counters.answered.val) % 4294967296 := by
  obtain ⟨b, hr, hi, ht⟩ := h
  have := hr.resp_tail hi
  rw [ht] at this
  simpa [view] using this

end RingBlk
