-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
/-
"If the call returns": the partial-correctness predicate used by Refine.lean, and what each library
call ring-blk's `Server` makes says about its result when it returns `ok`.

`Ret m P` = for every `r`, `m = ok r → P r`. It says nothing when `m` fails (in the Aeneas model: a
panic, an out-of-bounds index, an overflow of a checked `+`/`*`/`-`, a collection past `usize::MAX`)
or does not terminate. So the theorems of Refine.lean are about the calls that return.
-/
import UnoRingBlk.Funs
open Aeneas Aeneas.Std Result ControlFlow

namespace RingBlk

/-- If `m` returns `r`, then `P r`. -/
def Ret {α : Type u} (m : Result α) (P : α → Prop) : Prop := ∀ r, m = ok r → P r

theorem bind_eq_ok {α : Type u} {β : Type v} {m : Result α} {k : α → Result β} {r : β}
    (h : Std.bind m k = ok r) : ∃ x, m = ok x ∧ k x = ok r := by
  cases m <;> simp_all

section
open Aeneas.Data.Coinductive
unseal Result

/-- The reading of the `fail` effect under which a failed run satisfies every postcondition. -/
@[reducible] def failAny : EffectWP RustEffect where
  State := Unit
  wp _ _ _ := True

instance : EffectWP.Monotonic failAny where
  wp_monotonic _ _ h := h
instance : EffectWP.Conjunctive failAny where
  wp_conj _ _ _ := trivial

theorem ret_iff_dwlp {α : Type u} (m : Result α) (P : α → Prop) :
    Ret m P ↔ DWLP failAny m (fun v _ => P v) () := by
  cases m with
  | ret r => 
    rw [show (Result.ok r : Result α) = ITree.ret r from rfl, DWLP.ret_iff]
    constructor
    · intro h; exact h r rfl
    · intro h r' hr'; have := Result.ok_injective hr'; exact this ▸ h
  | vis i k =>
    constructor
    · intro _; exact DWLP.vis trivial
    · intro _ r hr; simp at hr
  | div =>
    constructor
    · intro _; exact DWLP.div
    · intro _ r hr; simp at hr

end

namespace Ret

theorem intro {α : Type u} {m : Result α} {P : α → Prop} (h : ∀ r, m = Result.ok r → P r) :
    Ret m P := h

theorem elim {α : Type u} {m : Result α} {P : α → Prop} (h : Ret m P) {r : α}
    (hr : m = Result.ok r) : P r := h r hr

theorem ok {α : Type u} {x : α} {P : α → Prop} (h : P x) : Ret (Result.ok x) P := by
  intro r hr; simp at hr; exact hr ▸ h

theorem lift {α : Type u} {x : α} {P : α → Prop} (h : P x) : Ret (Std.lift x) P := ok h

theorem bind {α : Type u} {β : Type v} {m : Result α} {k : α → Result β} {P : β → Prop}
    (h : Ret m (fun x => Ret (k x) P)) : Ret (Std.bind m k) P := by
  intro r hr
  obtain ⟨x, hx, hk⟩ := bind_eq_ok hr
  exact h x hx r hk

/-- `let (a, b) ← …` of the extracted code, on a pair. -/
theorem uncurry {α : Type u} {β : Type v} {γ : Type w} {f : α → β → Result γ} {a : α} {b : β}
    {P : γ → Prop} (h : Ret (f a b) P) : Ret (Std.uncurry f (a, b)) P := by
  rw [Std.uncurry_apply_pair]; exact h

theorem uncurry_var {α : Type u} {β : Type v} {γ : Type w} {f : α → β → Result γ} {p : α × β}
    {P : γ → Prop} (h : ∀ a b, p = (a, b) → Ret (f a b) P) : Ret (Std.uncurry f p) P := by
  obtain ⟨a, b⟩ := p; exact uncurry (h a b rfl)

/-- Nothing is known (or needed) about the result. -/
theorem any {α : Type u} {m : Result α} {P : α → Prop} (h : ∀ x, P x) : Ret m P :=
  fun r _ => h r

theorem of_eq {α : Type u} {m : Result α} {x : α} {P : α → Prop} (hm : m = Result.ok x) (h : P x) :
    Ret m P := hm ▸ ok h

theorem mono {α : Type u} {m : Result α} {P Q : α → Prop} (h : Ret m P) (hpq : ∀ x, P x → Q x) :
    Ret m Q := fun r hr => hpq r (h r hr)

/-- From a specification in the Aeneas library's form (`m ⦃ Q ⦄`: `m` returns and `Q` holds). -/
theorem of_spec {α : Type u} {m : Result α} {Q P : α → Prop} (h : m ⦃ Q ⦄) (hq : ∀ x, Q x → P x) :
    Ret m P := by
  intro r hr
  subst hr
  exact hq r (by simpa using h)

theorem and {α : Type u} {m : Result α} {P Q : α → Prop} (hp : Ret m P) (hq : Ret m Q) :
    Ret m (fun r => P r ∧ Q r) := fun r hr => ⟨hp r hr, hq r hr⟩

/-- Checked unsigned `+`: the sum, not wrapped. -/
theorem uadd {ty} {x y : UScalar ty} {P : UScalar ty → Prop}
    (h : ∀ z : UScalar ty, z.val = x.val + y.val → P z) : Ret (x + y) P := by
  intro z hz
  have := UScalar.add_equiv x y
  rw [hz] at this
  simp at this
  exact h z this.2.1

/-- Checked unsigned `-`: no borrow. -/
theorem usub {ty} {x y : UScalar ty} {P : UScalar ty → Prop}
    (h : ∀ z : UScalar ty, y.val ≤ x.val → z.val = x.val - y.val → P z) : Ret (x - y) P := by
  intro z hz
  have := UScalar.sub_equiv x y
  rw [hz] at this
  simp at this
  exact h z this.1 (by omega)

theorem vec_push {α : Type u} {v : alloc.vec.Vec α} {x : α} {P : alloc.vec.Vec α → Prop}
    (h : ∀ v' : alloc.vec.Vec α, v'.val = v.val ++ [x] → P v') : Ret (alloc.vec.Vec.push v x) P := by
  intro v' hv
  unfold alloc.vec.Vec.push at hv
  simp only at hv
  split at hv
  · simp at hv; exact h v' (by rw [← hv]; simp)
  · simp at hv

/-- `v[i] = x` (a `&mut`): in bounds; the write-back is `Vec.set`. -/
theorem vec_index_mut {α : Type u} {v : alloc.vec.Vec α} {i : Usize}
    {P : α × (α → alloc.vec.Vec α) → Prop}
    (h : ∀ x, v.val[i.val]? = some x → P (x, v.set i)) :
    Ret (alloc.vec.Vec.index_mut (core.slice.index.SliceIndexUsizeSlice α) v i) P := by
  intro r hr
  rw [alloc.vec.Vec.index_mut_slice_index] at hr
  unfold alloc.vec.Vec.index_mut_usize alloc.vec.Vec.index_usize at hr
  cases hx : v.val[i.val]? with
  | none => simp [hx] at hr
  | some x => simp [hx] at hr; exact hr ▸ h x hx

/-! ### Loops, with no termination argument

`loop` is a `partial_fixpoint`; "if it returns, `P`" is an admissible predicate (a run that fails or
never ends satisfies it), so an invariant of the body is enough. Admissibility comes from the Aeneas
library's partial-correctness predicate `DWLP`, read with failures allowed. -/

section
open Aeneas.Data.Coinductive Lean.Order
unseal Result

theorem admissible {α : Type u} (P : α → Prop) : Lean.Order.admissible (fun m : Result α => Ret m P) := by
  have h := DWLP.admissible failAny (fun (v : α) _ => P v) ()
  have e : (fun m : Result α => Ret m P) = (fun m : ITree RustEffect α => DWLP failAny m (fun v _ => P v) ()) := by
    funext m; exact propext (ret_iff_dwlp m P)
  rw [e]; exact h

theorem loop_inv {α : Type u} {β : Type v} {body : α → Result (ControlFlow α β)} {P : β → Prop}
    (inv : α → Prop)
    (hbody : ∀ x, inv x → Ret (body x) (fun r => match r with
      | ControlFlow.cont x' => inv x'
      | ControlFlow.done y => P y))
    {x : α} (hx : inv x) : Ret (loop body x) P := by
  have h : ∀ x, inv x → Ret (loop body x) P := by
    apply loop.fixpoint_induct body (fun f => ∀ x, inv x → Ret (f x) P)
    · apply admissible_pi; intro x; apply admissible_pi; intro _
      exact admissible_apply (fun _ m => Ret m P) x (admissible P)
    · intro f hf x hx
      apply bind
      refine mono (hbody x hx) ?_
      intro r hr
      cases r with
      | cont x' => exact hf x' hr
      | done y => exact ok hr
  exact h x hx

end

end Ret

-- from here on `Ret` is opened only through `Ret.intro` / `Ret.elim` (so that `intro` never does)
attribute [irreducible] Ret

end RingBlk
