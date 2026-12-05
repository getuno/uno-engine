-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
/-
The link between the request-accounting fields of the real `Server` (seen as naturals: `View`) and
the hand model `Book` of Book.lean. Pure Lean, no extracted code here: Refine.lean shows that the
extracted `take`/`complete`/`deliver` change the `View` exactly as the lemmas below assume.

`Rel v b`: the book `b` describes the server fields `v`.
  slots (`Vec<Option<Slot>>`, by tag)   the `Some` slots are `b.inflight`, as (tag, seq), in any order
  free (`Vec<u32>`, a stack)            `b.free` reversed (the model pops at the head)
  the counters, `next_seq`, `resp_tail` equal
-/
import RingBlk.Book

namespace RingBlk

/-- The request-accounting fields of a `Server`, in naturals. -/
structure View where
  depth : Nat
  /-- per tag: `Slot::seq` of the request in that slot, if any -/
  slots : List (Option Nat)
  /-- as the Rust `Vec`: the last element is the one `pop` returns -/
  free : List Nat
  answers : Nat
  served : Nat
  answered : Nat
  outOfOrder : Nat
  nextSeq : Nat
  respTail : Nat

/-- The requests in flight of a slot table whose first slot has tag `i`. -/
def flightsFrom (i : Nat) : List (Option Nat) → List Flight
  | [] => []
  | none :: l => flightsFrom (i + 1) l
  | some q :: l => ⟨i, q⟩ :: flightsFrom (i + 1) l

theorem mem_flightsFrom {f : Flight} : ∀ {l : List (Option Nat)} {i : Nat},
    f ∈ flightsFrom i l ↔ ∃ t, f.tag = i + t ∧ l[t]? = some (some f.seq)
  | [], i => by simp [flightsFrom]
  | none :: l, i => by
    rw [flightsFrom, mem_flightsFrom (l := l)]
    constructor
    · rintro ⟨t, ht, hl⟩; exact ⟨t + 1, by omega, by simpa using hl⟩
    · rintro ⟨t, ht, hl⟩
      cases t with
      | zero => simp at hl
      | succ t => exact ⟨t, by omega, by simpa using hl⟩
  | some q :: l, i => by
    rw [flightsFrom, List.mem_cons, mem_flightsFrom (l := l)]
    constructor
    · rintro (rfl | ⟨t, ht, hl⟩)
      · exact ⟨0, rfl, by simp⟩
      · exact ⟨t + 1, by omega, by simpa using hl⟩
    · rintro ⟨t, ht, hl⟩
      cases t with
      | zero =>
        left; cases f; simp at hl ht; simp [ht, hl]
      | succ t => right; exact ⟨t, by omega, by simpa using hl⟩

/-- Clearing a used slot removes exactly its request. -/
theorem flightsFrom_set_none {q : Nat} : ∀ {l : List (Option Nat)} {i t : Nat},
    l[t]? = some (some q) → (flightsFrom i l).Perm (⟨i + t, q⟩ :: flightsFrom i (l.set t none))
  | [], _, _, h => by simp at h
  | o :: l, i, 0, h => by
    simp at h; subst h; simp [flightsFrom]
  | o :: l, i, t + 1, h => by
    have ih := flightsFrom_set_none (l := l) (i := i + 1) (t := t) (by simpa using h)
    have e : i + 1 + t = i + (t + 1) := by omega
    rw [e] at ih
    cases o with
    | none => simpa [flightsFrom] using ih
    | some p =>
      simp only [flightsFrom, List.set_cons_succ]
      exact (ih.cons _).trans (List.Perm.swap _ _ _)

theorem set_self {α} : ∀ {l : List α} {t : Nat} {x : α}, l[t]? = some x → l.set t x = l
  | [], _, _, h => by simp at h
  | a :: l, 0, x, h => by simp at h; simp [h]
  | a :: l, t + 1, x, h => by simp at h; simp [set_self h]

/-- Filling an empty slot adds exactly its request. -/
theorem flightsFrom_set_some {q : Nat} {l : List (Option Nat)} {i t : Nat} (h : l[t]? = some none) :
    (flightsFrom i (l.set t (some q))).Perm (⟨i + t, q⟩ :: flightsFrom i l) := by
  have hlt : t < l.length := by
    rcases Nat.lt_or_ge t l.length with h' | h'
    · exact h'
    · simp [List.getElem?_eq_none h'] at h
  have h1 : (l.set t (some q))[t]? = some (some q) := by simp [hlt]
  have := flightsFrom_set_none (i := i) h1
  simpa [List.set_set, set_self h] using this

theorem flightsFrom_any (p : Nat → Bool) : ∀ (l : List (Option Nat)) (i : Nat),
    (flightsFrom i l).any (fun f => p f.seq) = l.any (fun o => o.any p)
  | [], _ => rfl
  | none :: l, i => by simp [flightsFrom, flightsFrom_any p l]
  | some q :: l, i => by simp [flightsFrom, flightsFrom_any p l]

theorem find_tag_of_nodup : ∀ {l : List Flight} {f : Flight}, (l.map Flight.tag).Nodup → f ∈ l →
    l.find? (·.tag == f.tag) = some f
  | [], _, _, h => by simp at h
  | g :: l, f, hn, h => by
    simp only [List.map_cons, List.nodup_cons] at hn
    by_cases hg : g.tag = f.tag
    · rcases List.mem_cons.mp h with rfl | h'
      · simp
      · exact absurd (hg ▸ List.mem_map_of_mem h') hn.1
    · rcases List.mem_cons.mp h with rfl | h'
      · exact absurd rfl hg
      · simp [hg, find_tag_of_nodup hn.2 h']

/-- The book `b` describes the server fields `v`. -/
structure Rel (v : View) (b : Book) : Prop where
  depth : b.depth = v.depth
  inflight : b.inflight.Perm (flightsFrom 0 v.slots)
  free : b.free = v.free.reverse
  answers : b.answers = v.answers
  served : b.served = v.served
  answered : b.answered = v.answered
  outOfOrder : b.outOfOrder = v.outOfOrder
  nextSeq : b.nextSeq = v.nextSeq
  respTail : b.respTail = v.respTail

theorem Rel.mem {v : View} {b : Book} (h : Rel v b) {f : Flight} :
    f ∈ b.inflight ↔ v.slots[f.tag]? = some (some f.seq) := by
  rw [h.inflight.mem_iff, mem_flightsFrom]
  constructor
  · rintro ⟨t, ht, hl⟩; simpa [ht] using hl
  · intro hl; exact ⟨f.tag, by simp, hl⟩

theorem Inv.tag_nodup {b : Book} (h : Inv b) : (b.inflight.map Flight.tag).Nodup :=
  (List.nodup_append.mp (h.tags.nodup_iff.mpr List.nodup_range)).1

/-- A tag on top of the free stack names an empty slot. -/
theorem Rel.free_slot_empty {v : View} {b : Book} (h : Rel v b) (hi : Inv b) {fr : List Nat} {t : Nat}
    (hf : v.free = fr ++ [t]) {o : Option Nat} (ho : v.slots[t]? = some o) : o = none := by
  cases o with
  | none => rfl
  | some q =>
    have hb : b.free = t :: fr.reverse := by rw [h.free, hf]; simp
    have hm : (⟨t, q⟩ : Flight) ∈ b.inflight := h.mem.mpr ho
    exact absurd (List.mem_map_of_mem (f := Flight.tag) hm) (popped_tag_unused hi hb)

/-! ## `take` -/

/-- Refused (`Err(why)`): answered at once. -/
theorem Rel.take_refused {v v' : View} {b : Book} (h : Rel v b) (st : Bool)
    (hv : v' = { v with served := v.served + 1, answers := v.answers + 1 }) :
    Rel v' (take b .refused st) := by
  subst hv
  exact ⟨h.depth, h.inflight, h.free, by simp [take, h.answers], by simp [take, h.served],
    h.answered, h.outOfOrder, h.nextSeq, h.respTail⟩

/-- A barrier: answered at once. -/
theorem Rel.take_barrier {v v' : View} {b : Book} (h : Rel v b) (st : Bool)
    (hv : v' = { v with served := v.served + 1, answers := v.answers + 1 }) :
    Rel v' (take b .barrier st) := by
  subst hv
  exact ⟨h.depth, h.inflight, h.free, by simp [take, h.answers], by simp [take, h.served],
    h.answered, h.outOfOrder, h.nextSeq, h.respTail⟩

/-- Read/write/flush with no free tag: an `ERR_IO` answer. -/
theorem Rel.take_nofree {v v' : View} {b : Book} (h : Rel v b) (st : Bool) (hf : v.free = [])
    (hv : v' = { v with served := v.served + 1, answers := v.answers + 1,
                        nextSeq := v.nextSeq + 1 }) :
    Rel v' (take b .io st) := by
  subst hv
  have hb : b.free = [] := by rw [h.free, hf]; rfl
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [take, hb, h.depth, h.answers, h.served, h.answered, h.outOfOrder, h.nextSeq, h.respTail,
      hf, h.inflight]

/-- Read/write/flush, tag `t` popped, the I/O started: slot `t` holds the request. -/
theorem Rel.take_started {v v' : View} {b : Book} (h : Rel v b) (hi : Inv b) {fr : List Nat}
    {t : Nat} (hf : v.free = fr ++ [t]) {o : Option Nat} (ho : v.slots[t]? = some o)
    (hv : v' = { v with slots := v.slots.set t (some v.nextSeq), free := fr,
                        served := v.served + 1, nextSeq := v.nextSeq + 1 }) :
    Rel v' (take b .io true) := by
  subst hv
  have hb : b.free = t :: fr.reverse := by rw [h.free, hf]; simp
  have hn : v.slots[t]? = some none := by rw [ho, h.free_slot_empty hi hf ho]
  have hp := flightsFrom_set_some (q := v.nextSeq) (i := 0) hn
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [take, hb, h.depth, h.answers, h.served, h.answered, h.outOfOrder, h.nextSeq, h.respTail]
  simp only [Nat.zero_add] at hp
  exact (h.inflight.cons _).trans hp.symm

/-- Read/write/flush, tag `t` popped, the I/O refused to start: the slot is cleared again, the tag
    goes back on the stack, an `ERR_IO` answer. -/
theorem Rel.take_notstarted {v v' : View} {b : Book} (h : Rel v b) (hi : Inv b) {fr : List Nat}
    {t : Nat} (hf : v.free = fr ++ [t]) {o : Option Nat} (ho : v.slots[t]? = some o)
    (hv : v' = { v with slots := v.slots.set t none, served := v.served + 1,
                        answers := v.answers + 1, nextSeq := v.nextSeq + 1 }) :
    Rel v' (take b .io false) := by
  subst hv
  have hb : b.free = t :: fr.reverse := by rw [h.free, hf]; simp
  have hn : v.slots[t]? = some none := by rw [ho, h.free_slot_empty hi hf ho]
  have hs : v.slots.set t none = v.slots := set_self hn
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [take, hb, hs, h.depth, h.answers, h.served, h.answered, h.outOfOrder, h.nextSeq,
      h.respTail, h.inflight, hf]

/-! ## `complete` -/

/-- A tag with no request in its slot (or out of range): ignored. -/
theorem Rel.complete_unknown {v : View} {b : Book} (h : Rel v b) {t : Nat} (fin : Bool)
    (ht : ∀ q, v.slots[t]? ≠ some (some q)) : Rel v (complete b t fin) := by
  have : b.inflight.find? (·.tag == t) = none := by
    rw [List.find?_eq_none]
    intro f hf
    have := h.mem.mp hf
    intro he
    have he : f.tag = t := by simpa using he
    exact ht f.seq (he ▸ this)
  unfold complete; rw [this]; exact h

/-- A short transfer continued and its I/O started: the request stays in its slot. -/
theorem Rel.complete_continued {v v' : View} {b : Book} (h : Rel v b) {t q : Nat}
    (ht : v.slots[t]? = some (some q)) (hv : v' = { v with slots := v.slots.set t (some q) }) :
    Rel v' (complete b t false) := by
  have hb : complete b t false = b := by unfold complete; split <;> simp
  have : v' = v := by rw [hv, set_self ht]
  rw [hb, this]; exact h

/-- Every other path of `complete` for a tag in use: slot cleared, tag pushed back, one answer;
    `out_of_order` counts it iff a request with a smaller `seq` is still in a slot. -/
theorem Rel.complete_finished {v v' : View} {b : Book} (h : Rel v b) (hi : Inv b) {t q : Nat}
    (ht : v.slots[t]? = some (some q))
    (hv : v' = { v with slots := v.slots.set t none, free := v.free ++ [t],
                        answers := v.answers + 1,
                        outOfOrder := v.outOfOrder +
                          (if (v.slots.set t none).any (fun o => o.any (fun s => decide (s < q)))
                           then 1 else 0) }) :
    Rel v' (complete b t true) := by
  subst hv
  have hm : (⟨t, q⟩ : Flight) ∈ b.inflight := h.mem.mpr ht
  have hfind : b.inflight.find? (·.tag == t) = some ⟨t, q⟩ := find_tag_of_nodup hi.tag_nodup hm
  have hp : (b.inflight.erase ⟨t, q⟩).Perm (flightsFrom 0 (v.slots.set t none)) := by
    have h1 := h.inflight.trans (flightsFrom_set_none (i := 0) ht)
    simp only [Nat.zero_add] at h1
    simpa using h1.erase ⟨t, q⟩
  have hany : (b.inflight.erase ⟨t, q⟩).any (fun f => decide (f.seq < q)) =
      (v.slots.set t none).any (fun o => o.any (fun s => decide (s < q))) := by
    rw [hp.any_eq, flightsFrom_any (fun s => decide (s < q))]
  unfold complete; rw [hfind]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [hany, hp, h.depth, h.free, h.answers, h.served, h.answered, h.outOfOrder, h.nextSeq,
      h.respTail]

/-! ## `deliver` -/

theorem deliver_none {b : Book} (h : b.answers = 0) (r : Nat) : deliver b r = b := by
  cases r <;> simp [deliver, h]

/-- One answer written: `resp_tail.wrapping_add(1)`, `answered += 1`. -/
theorem Rel.deliver_one {v v' : View} {b : Book} (h : Rel v b) {a : Nat} (ha : v.answers = a + 1)
    (hv : v' = { v with answers := a, answered := v.answered + 1,
                        respTail := (v.respTail + 1) % 4294967296 }) :
    Rel v' { b with answers := b.answers - 1, answered := b.answered + 1,
                    respTail := (b.respTail + 1) % 4294967296 } := by
  subst hv
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [ha, h.depth, h.free, h.answers, h.served, h.answered, h.outOfOrder, h.nextSeq,
      h.respTail, h.inflight]

/-! ## The model's steps keep the ghost `tail0` -/

theorem take_tail0 (b : Book) (v : Verdict) (st : Bool) : (take b v st).tail0 = b.tail0 := by
  unfold take
  cases v <;> simp only
  split
  · rfl
  · split <;> rfl

theorem complete_tail0 (b : Book) (t : Nat) (fin : Bool) : (complete b t fin).tail0 = b.tail0 := by
  unfold complete
  split
  · rfl
  · split <;> rfl

theorem deliver_tail0 (r : Nat) : ∀ b : Book, (deliver b r).tail0 = b.tail0 := by
  induction r with
  | zero => intro b; rfl
  | succ r ih =>
    intro b
    by_cases h : b.answers = 0
    · simp [deliver, h]
    · simp [deliver, h, ih]

/-! ## What `Rel` and the invariant say about the fields -/

theorem length_flightsFrom : ∀ (l : List (Option Nat)) (i : Nat),
    (flightsFrom i l).length = (l.filter Option.isSome).length
  | [], _ => rfl
  | none :: l, i => by simp [flightsFrom, length_flightsFrom l]
  | some q :: l, i => by simp [flightsFrom, length_flightsFrom l]

/-- (1) Every request taken is answered (written), waiting to be written, or in a slot. -/
theorem Rel.served_eq {v : View} {b : Book} (h : Rel v b) (hi : Inv b) :
    v.served = v.answered + v.answers + (v.slots.filter Option.isSome).length := by
  have := hi.acct
  rw [h.inflight.length_eq, length_flightsFrom, h.served, h.answered, h.answers] at this
  exact this

/-- Used slots and free tags together are `depth`. -/
theorem Rel.in_use {v : View} {b : Book} (h : Rel v b) (hi : Inv b) :
    (v.slots.filter Option.isSome).length + v.free.length = v.depth := by
  have := hi.tags.length_eq
  simp only [List.length_append, List.length_map, List.length_range] at this
  rw [h.inflight.length_eq, length_flightsFrom, h.free, h.depth, List.length_reverse] at this
  exact this

/-- (2) A free tag is below `depth` and the slot it names holds no request. -/
theorem Rel.free_tag {v : View} {b : Book} (h : Rel v b) (hi : Inv b) {t : Nat} (ht : t ∈ v.free) :
    t < v.depth ∧ ∀ q, v.slots[t]? ≠ some (some q) := by
  have hb : t ∈ b.free := by rw [h.free]; simpa using ht
  have hn := hi.tags.nodup_iff.mpr List.nodup_range
  constructor
  · have : t ∈ List.range b.depth := hi.tags.mem_iff.mp (List.mem_append_right _ hb)
    rw [← h.depth]; simpa using this
  · intro q hq
    have hm : (⟨t, q⟩ : Flight) ∈ b.inflight := h.mem.mpr hq
    exact (List.nodup_append.mp hn).2.2 _ (List.mem_map_of_mem (f := Flight.tag) hm) _ hb rfl

/-- (2) No tag is in the free list twice. -/
theorem Rel.free_nodup {v : View} {b : Book} (h : Rel v b) (hi : Inv b) : v.free.Nodup := by
  have hn := (List.nodup_append.mp (hi.tags.nodup_iff.mpr List.nodup_range)).2.1
  rw [h.free] at hn
  exact (List.reverse_perm _).nodup_iff.mp hn

/-- (3) -/
theorem Rel.counters_le {v : View} {b : Book} (h : Rel v b) (hi : Inv b) :
    v.answered ≤ v.served ∧ v.outOfOrder ≤ v.served := by
  have := RingBlk.counters_le hi
  rwa [h.answered, h.served, h.outOfOrder] at this

/-- (4) -/
theorem Rel.resp_tail {v : View} {b : Book} (h : Rel v b) (hi : Inv b) :
    v.respTail = (b.tail0 + v.answered) % 4294967296 := by
  rw [← h.respTail, ← h.answered]; exact hi.tail

end RingBlk
