-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
/-
ring-blk (manager/ring-blk/src/lib.rs, `Server`): the request/answer bookkeeping of the disk
backend.

HAND-WRITTEN MODEL: THE SPECIFICATION. Refine.lean proves that the code Aeneas extracts from lib.rs
(UnoRingBlk/Funs.lean: `attach`, `take`, `complete`, `deliver`) follows it. It models only the fields
that count requests:

  Rust (lib.rs)                          here
  counters.served / answered / out_of_order   served / answered / outOfOrder
  slots: Vec<Option<Slot>> (by tag)     inflight: the `Some` slots, as (tag, seq)
  free: Vec<u32> (a stack)              free (head = the element `Vec::pop` returns)
  answers: VecDeque<[u8; 12]>           answers (only how many)
  next_seq, resp_tail                   nextSeq, respTail (u32: mod 2^32)
  in_flight() = depth - free.len()      `inflight_count` below proves it equals inflight.length

The theorems are about this model. That the model is what the Rust does is checked by reading
(review), by the unit tests of lib.rs (`parallel_and_answered_in_any_order` etc.) and, once the
extraction works, can be proved against the extracted `Server::take/complete/deliver`.
-/
import Mathlib.Data.List.Perm.Basic

namespace RingBlk

/-- A request in flight: its tag (index of its `Some` slot) and `Slot::seq`. -/
structure Flight where
  tag : Nat
  seq : Nat
deriving DecidableEq

structure Book where
  depth : Nat
  inflight : List Flight
  free : List Nat
  answers : Nat
  served : Nat
  answered : Nat
  outOfOrder : Nat
  nextSeq : Nat
  respTail : Nat
  /-- ghost: `resp_tail` when the server attached (not a Rust field) -/
  tail0 : Nat

/-- `Server::attach`: no slot used, `free = (0..depth).rev().collect()`, counters 0. -/
def init (depth tail0 : Nat) : Book :=
  { depth, inflight := [], free := List.range depth, answers := 0, served := 0, answered := 0,
    outOfOrder := 0, nextSeq := 0, respTail := tail0 % 4294967296, tail0 }

/-- What `blk_check` said about the request, as `take` sees it. -/
inductive Verdict
  | refused   -- Err(why): answered now
  | barrier   -- Ok(Barrier): answered now
  | io        -- Ok(Read | Write | Flush): gets a slot and starts its I/O

/-- `Server::take` (lib.rs 524-577). `started` = what `io.start` returned. -/
def take (b : Book) (v : Verdict) (started : Bool) : Book :=
  let b := { b with served := b.served + 1 }
  match v with
  | .refused | .barrier => { b with answers := b.answers + 1 }
  | .io =>
    let seq := b.nextSeq
    let b := { b with nextSeq := b.nextSeq + 1 }
    match b.free with
    | [] => { b with answers := b.answers + 1 }                      -- no tag: ERR_IO answer
    | t :: rest =>
      if started then { b with free := rest, inflight := ⟨t, seq⟩ :: b.inflight }
      else { b with answers := b.answers + 1 }                       -- slot cleared, tag pushed back

/-- `Server::complete` (lib.rs 451-491). `finished = false`: a short transfer continued and
    `io.start` took it (the slot stays); `true`: every other path (done, failed, not restarted). -/
def complete (b : Book) (tag : Nat) (finished : Bool) : Book :=
  match b.inflight.find? (·.tag == tag) with
  | none => b                                                         -- unknown tag: ignored
  | some f =>
    if finished then
      let rest := b.inflight.erase f
      { b with inflight := rest, free := tag :: b.free, answers := b.answers + 1,
               outOfOrder := b.outOfOrder + (if rest.any (·.seq < f.seq) then 1 else 0) }
    else b

/-- `Server::deliver` (lib.rs 508-520): up to `room` answers written, `resp_tail.wrapping_add(1)`
    and `answered += 1` for each. -/
def deliver : Book → Nat → Book
  | b, 0 => b
  | b, r + 1 =>
    if b.answers = 0 then b
    else deliver { b with answers := b.answers - 1, answered := b.answered + 1,
                          respTail := (b.respTail + 1) % 4294967296 } r

/-- The invariant. -/
structure Inv (b : Book) : Prop where
  /-- every tag 0..depth is either in use by exactly one request in flight or free, once -/
  tags : (b.inflight.map Flight.tag ++ b.free).Perm (List.range b.depth)
  /-- every request taken is answered (written), waiting to be written, or in flight -/
  acct : b.served = b.answered + b.answers + b.inflight.length
  ooo : b.outOfOrder + b.inflight.length ≤ b.served
  seqNodup : (b.inflight.map Flight.seq).Nodup
  seqLt : ∀ f ∈ b.inflight, f.seq < b.nextSeq
  tail : b.respTail = (b.tail0 + b.answered) % 4294967296

theorem init_inv (depth tail0 : Nat) : Inv (init depth tail0) where
  tags := by simp [init]
  acct := by simp [init]
  ooo := by simp [init]
  seqNodup := by simp [init]
  seqLt := by simp [init]
  tail := by simp [init]

theorem take_inv (b : Book) (v : Verdict) (started : Bool) (h : Inv b) : Inv (take b v started) := by
  obtain ⟨htags, hacct, hooo, hsn, hsl, htail⟩ := h
  cases v with
  | refused => exact ⟨htags, by simp [take]; omega, by simp [take]; omega, hsn, hsl, htail⟩
  | barrier => exact ⟨htags, by simp [take]; omega, by simp [take]; omega, hsn, hsl, htail⟩
  | io =>
    unfold take
    cases hf : b.free with
    | nil =>
      refine ⟨?_, ?_, ?_, hsn, ?_, htail⟩
      · simpa [hf] using htags
      · simp; omega
      · simp; omega
      · intro f hfm; have := hsl f hfm; simp; omega
    | cons t rest =>
      cases started with
      | true =>
        refine ⟨?_, ?_, ?_, ?_, ?_, htail⟩
        · simp only [ite_true, List.map_cons, List.cons_append]
          rw [hf] at htags
          exact (List.perm_middle.symm).trans htags
        · simp; omega
        · simp; omega
        · simp only [ite_true, List.map_cons, List.nodup_cons]
          exact ⟨fun hm => by
            obtain ⟨f, hfm, hfs⟩ := List.mem_map.mp hm
            have := hsl f hfm; omega, hsn⟩
        · intro f hfm
          simp only [ite_true, List.mem_cons] at hfm
          rcases hfm with rfl | hfm
          · simp
          · have := hsl f hfm; simp; omega
      | false =>
        refine ⟨?_, ?_, ?_, hsn, ?_, htail⟩
        · simpa [hf] using htags
        · simp; omega
        · simp; omega
        · intro f hfm; have := hsl f hfm; simp; omega

theorem complete_inv (b : Book) (tag : Nat) (finished : Bool) (h : Inv b) :
    Inv (complete b tag finished) := by
  unfold complete
  cases hfind : b.inflight.find? (·.tag == tag) with
  | none => exact h
  | some f =>
    cases finished with
    | false => exact h
    | true =>
      obtain ⟨htags, hacct, hooo, hsn, hsl, htail⟩ := h
      have hmem : f ∈ b.inflight := List.mem_of_find?_eq_some hfind
      have htag : f.tag = tag := by simpa using List.find?_some hfind
      have hlen : (b.inflight.erase f).length = b.inflight.length - 1 := List.length_erase_of_mem hmem
      have hpos : 0 < b.inflight.length := List.length_pos_of_mem hmem
      refine ⟨?_, ?_, ?_, ?_, ?_, htail⟩
      · simp only [ite_true]
        have hp : (b.inflight.map Flight.tag).Perm (tag :: (b.inflight.erase f).map Flight.tag) := by
          have := ((List.perm_cons_erase hmem).map Flight.tag)
          simpa [htag] using this
        exact List.perm_middle.trans ((hp.append_right b.free).symm.trans htags)
      · simp only [ite_true]; omega
      · simp only [ite_true]; split <;> omega
      · simp only [ite_true]
        exact hsn.sublist ((List.erase_sublist).map _)
      · intro g hg; simp only [ite_true] at hg; exact hsl g ((List.erase_sublist).subset hg)

theorem deliver_inv (r : Nat) : ∀ b : Book, Inv b → Inv (deliver b r) := by
  induction r with
  | zero => intro b h; exact h
  | succ r ih =>
    intro b h
    unfold deliver
    split
    · exact h
    · apply ih
      obtain ⟨htags, hacct, hooo, hsn, hsl, htail⟩ := h
      refine ⟨htags, ?_, ?_, hsn, hsl, ?_⟩
      · simp; omega
      · simp; omega
      · simp only; rw [htail]; omega

/-- The states the server can be in: from `attach`, any sequence of `take`, `complete`, `deliver`. -/
inductive Reachable : Book → Prop
  | init (depth tail0 : Nat) : Reachable (init depth tail0)
  | take {b} (v : Verdict) (started : Bool) : Reachable b → Reachable (take b v started)
  | complete {b} (tag : Nat) (finished : Bool) : Reachable b → Reachable (complete b tag finished)
  | deliver {b} (room : Nat) : Reachable b → Reachable (deliver b room)

theorem reachable_inv {b : Book} (h : Reachable b) : Inv b := by
  induction h with
  | init d t => exact init_inv d t
  | take v s _ ih => exact take_inv _ v s ih
  | complete t f _ ih => exact complete_inv _ t f ih
  | deliver r _ ih => exact deliver_inv r _ ih

/-! ## What the invariant says -/

/-- Rust's `in_flight() = depth - free.len()` is the number of requests in flight. -/
theorem inflight_count {b : Book} (h : Inv b) : b.depth - b.free.length = b.inflight.length := by
  have := h.tags.length_eq; simp at this; omega

/-- A tag `Vec::pop` hands out is never one in use: no request in flight is overwritten (so none
    loses its answer). -/
theorem popped_tag_unused {b : Book} (h : Inv b) {t : Nat} {rest : List Nat} (hf : b.free = t :: rest) :
    t ∉ b.inflight.map Flight.tag := by
  have hn := h.tags.nodup_iff.mpr (List.nodup_range)
  rw [hf] at hn
  intro hm
  exact (List.nodup_append.mp hn).2.2 t hm t (List.mem_cons_self) rfl

/-- `served` = `answered` + owed (`owed() = in_flight() + answers.len()`). -/
theorem served_eq {b : Book} (h : Inv b) :
    b.served = b.answered + (b.answers + (b.depth - b.free.length)) := by
  rw [inflight_count h]; have := h.acct; omega

/-- Every request taken is answered exactly once: when nothing is owed (the quiesce condition),
    `answered = served`. -/
theorem answered_eq_served {b : Book} (h : Inv b) (hq : b.answers + (b.depth - b.free.length) = 0) :
    b.answered = b.served := by
  have := served_eq h; omega

/-- `answered` never exceeds `served`, nor does `out_of_order`. -/
theorem counters_le {b : Book} (h : Inv b) : b.answered ≤ b.served ∧ b.outOfOrder ≤ b.served := by
  have := h.acct; have := h.ooo; omega

/-- `resp_tail` has moved by exactly `answered` (mod 2^32) since attach. -/
theorem resp_tail_moved {b : Book} (h : Inv b) : b.respTail = (b.tail0 + b.answered) % 4294967296 :=
  h.tail

/-- Completing the oldest request in flight is never counted as out of order. -/
theorem oldest_not_out_of_order (b : Book) (tag : Nat) (f : Flight)
    (hf : b.inflight.find? (·.tag == tag) = some f) (hold : ∀ g ∈ b.inflight, f.seq ≤ g.seq) :
    (complete b tag true).outOfOrder = b.outOfOrder := by
  unfold complete; rw [hf]
  simp only [ite_true]
  have : (b.inflight.erase f).any (·.seq < f.seq) = false := by
    rw [List.any_eq_false]; intro g hg
    have := hold g ((List.erase_sublist).subset hg); simp; omega
  simp [this]

/-- A completion counted as out of order had a request taken before it still in flight. -/
theorem out_of_order_means_older (b : Book) (tag : Nat) (f : Flight)
    (hf : b.inflight.find? (·.tag == tag) = some f)
    (hc : (complete b tag true).outOfOrder = b.outOfOrder + 1) :
    ∃ g ∈ b.inflight, g ≠ f ∧ g.seq < f.seq := by
  unfold complete at hc; rw [hf] at hc
  simp only [ite_true] at hc
  split at hc
  · rename_i ha
    obtain ⟨g, hg, hlt⟩ := List.any_eq_true.mp ha
    refine ⟨g, (List.erase_sublist).subset hg, ?_, by simpa using hlt⟩
    rintro rfl; simp at hlt
  · omega

/-! ## The response queue: no write over an unconsumed response -/

/-- R3, response queue (1024 entries, index `i % 1024` of a u32 `i`): with `used` responses written
    and not consumed (`tail = head + used` mod 2^32, `used <= 1024`), the next `1024 - used` writes
    (`deliver` with `room = blk_resp_room`, proved in uno-ring) go to entries none of which holds an
    unconsumed response. -/
theorem resp_no_overwrite (head tail used k j : Nat) (hu : used ≤ 1024)
    (ht : tail = (head + used) % 4294967296) (hk : k < 1024 - used) (hj : j < used) :
    (tail + k) % 4294967296 % 1024 ≠ (head + j) % 4294967296 % 1024 := by
  subst ht; omega

end RingBlk
