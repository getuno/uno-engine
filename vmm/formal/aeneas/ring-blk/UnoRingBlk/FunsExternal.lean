-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
-- HAND-WRITTEN (not generated). Two parts.
--
-- 1. Models of the core/alloc functions ring-blk calls that the Aeneas library (nightly-2026.11.09)
--    lacks: `VecDeque::{new, len, pop_front, push_back}`, `Vec::pop`, `Iterator::{flatten, any}`
--    (the provided methods), `Flatten::next`, `option::Iter::next`, `<&Option<T>>::into_iter`, and
--    `Clone`/`Default`/`PartialEq` of `Option`, `PartialEq` of `Result` and of pairs. Definitions,
--    not axioms. TRUSTED: that each definition is what Rust's library does (rustc 1.100
--    nightly-2026-09-17); each doc comment says what was modelled and what was left out.
--    (`Option`'s `?` — `Try::branch`, `FromResidual::from_residual` — are the two models of
--    UnoRing/FunsExternal.lean, imported.)
--
-- 2. The link to uno-ring. For Charon, `uno_ring::*` are items of another crate: the extraction of
--    ring-blk (Funs.lean, namespace `uno_ring_blk`) only names them, and Aeneas' template declares
--    them as axioms. Here there are no such axioms: UnoRing/Funs.lean is imported, so each name IS
--    the function Aeneas extracted from manager/ring/src/lib.rs, over the same types (extract.sh
--    drops the copies of uno-ring's types from Types.lean), and what UnoRing/Proofs.lean proves
--    holds for the calls ring-blk makes. TRUSTED: that both extractions are of the same source
--    (both extract.sh read the worktree; `check.sh --extract` regenerates both).
module
public import Aeneas
public import UnoRingBlk.Types
public import UnoRing.Funs
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow Error
set_option linter.dupNamespace false
set_option linter.unusedVariables false

/-! ## 1. core / alloc -/

/-- `VecDeque::new`: empty. -/
def alloc.collections.vec_deque.VecDequeTGlobal.new (T : Type _) :
    Result (alloc.collections.vec_deque.VecDeque T alloc.alloc.Global) :=
  ok ⟨[], Nat.zero_le _⟩

/-- `VecDeque::len`. -/
def alloc.collections.vec_deque.VecDeque.len {T : Type _} {A : Type _}
    (d : alloc.collections.vec_deque.VecDeque T A) : Result Std.Usize :=
  ok (Usize.ofNatCore d.val.length (by have := d.property; scalar_tac))

/-- `VecDeque::pop_front`: the first element, if any, and the rest. -/
def alloc.collections.vec_deque.VecDeque.pop_front {T : Type _} {A : Type _}
    (d : alloc.collections.vec_deque.VecDeque T A) :
    Result ((Option T) × (alloc.collections.vec_deque.VecDeque T A)) :=
  match h : d.val with
  | [] => ok (none, d)
  | x :: tl => ok (some x, ⟨tl, by have := d.property; rw [h] at this; simp at this; omega⟩)

/-- `VecDeque::push_back`: appended at the back. Like the Aeneas model of `Vec::push`, it fails
    (Rust: "capacity overflow" panic) only when the length would pass `usize::MAX`; running out of
    memory (an abort in Rust) is not modelled. -/
def alloc.collections.vec_deque.VecDeque.push_back {T : Type _} {A : Type _}
    (d : alloc.collections.vec_deque.VecDeque T A) (x : T) :
    Result (alloc.collections.vec_deque.VecDeque T A) :=
  if h : d.val.length + 1 ≤ Std.Usize.max then ok ⟨d.val ++ [x], by simpa using h⟩
  else fail maximumSizeExceeded

/-- `Vec::pop`: the last element, if any, and the vector without it. -/
def alloc.vec.Vec.pop {T : Type _} (A : Type _) (v : alloc.vec.Vec T) :
    Result ((Option T) × (alloc.vec.Vec T)) :=
  ok (v.val.getLast?,
      alloc.vec.Vec.from v.val.dropLast (by have := v.property; simp only [List.length_dropLast]; omega))

/-- `<Option<T> as Clone>::clone`. -/
def core.option.Option.Insts.CoreCloneClone.clone {T : Type _}
    (cloneCloneInst : core.clone.Clone T) : Option T → Result (Option T)
  | none => ok none
  | some x => do
    let y ← cloneCloneInst.clone x
    ok (some y)

/-- `<Option<T> as Default>::default`: `None`. -/
def core.option.Option.Insts.CoreDefaultDefault.default (T : Type _) : Result (Option T) :=
  ok none

/-- `<Option<T> as PartialEq>::eq`: both `None`, or both `Some` with equal contents. -/
def core.option.Option.Insts.CoreCmpPartialEqOption.eq {T : Type _}
    (cmpPartialEqInst : core.cmp.PartialEq T T) : Option T → Option T → Result Bool
  | none, none => ok true
  | some a, some b => cmpPartialEqInst.eq a b
  | _, _ => ok false

/-- `<Result<T, E> as PartialEq>::eq` (derived): the same variant with equal contents. -/
def core.result.Result.Insts.CoreCmpPartialEqResult.eq {T : Type _} {E : Type _}
    (cmpPartialEqInst : core.cmp.PartialEq T T) (cmpPartialEqInst1 : core.cmp.PartialEq E E) :
    core.result.Result T E → core.result.Result T E → Result Bool
  | .Ok a, .Ok b => cmpPartialEqInst.eq a b
  | .Err a, .Err b => cmpPartialEqInst1.eq a b
  | _, _ => ok false

/-- `<(U, T) as PartialEq>::eq`: `self.0 == other.0 && self.1 == other.1` (the second comparison
    only when the first holds). -/
def Pair.Insts.CoreCmpPartialEqPair.eq {U : Type _} {T : Type _}
    (cmpPartialEqInst : core.cmp.PartialEq U U) (cmpPartialEqInst1 : core.cmp.PartialEq T T)
    (a : U × T) (b : U × T) : Result Bool := do
  let e ← cmpPartialEqInst.eq a.1 b.1
  if e then cmpPartialEqInst1.eq a.2 b.2 else ok false

/-- `<&Option<T> as IntoIterator>::into_iter` (`Option::iter`): an iterator over the item, if any. -/
def SharedAOption.Insts.CoreIterTraitsCollectIntoIteratorSharedATIter.into_iter {T : Type _}
    (o : Option T) : Result (core.option.Iter T) :=
  ok ⟨o⟩

/-- `<option::Iter<A> as Iterator>::next`: the item once, then `None`. -/
def core.option.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAA.next {A : Type _}
    (it : core.option.Iter A) : Result ((Option A) × (core.option.Iter A)) :=
  ok (it.inner, ⟨none⟩)

/-- `Iterator::flatten` (provided method): `Flatten::new(self)`, nothing drained yet. -/
def core.iter.traits.iterator.Iterator.flatten.default
    {Self : Type _} {Clause0_Item : Type _} {Clause1_Item : Type _} {Clause1_IntoIter : Type _}
    (IteratorInst : core.iter.traits.iterator.Iterator Self Clause0_Item)
    (collectIntoIteratorInst :
      core.iter.traits.collect.IntoIterator Clause0_Item Clause1_Item Clause1_IntoIter)
    (self : Self) :
    Result (core.iter.adapters.flatten.Flatten Self Clause0_Item Clause1_Item Clause1_IntoIter) :=
  ok { iter := self, frontiter := none }

/-- One round of `FlattenCompat::next`'s loop: the next item of the inner iterator in hand; when it
    has none, drop it and take the next inner iterator from the outer one; `None` when the outer one
    has none. -/
def core.iter.adapters.flatten.Flatten.Insts.CoreIterTraitsIteratorIterator.next.body
    {I : Type _} {U : Type _} {Clause0_Item : Type _} {Clause2_Item : Type _}
    (traitsiteratorIteratorInst : core.iter.traits.iterator.Iterator I Clause0_Item)
    (traitscollectIntoIteratorInst :
      core.iter.traits.collect.IntoIterator Clause0_Item Clause2_Item U)
    (traitsiteratorIteratorInst1 : core.iter.traits.iterator.Iterator U Clause2_Item)
    (self : core.iter.adapters.flatten.Flatten I Clause0_Item Clause2_Item U) :
    Result (ControlFlow (core.iter.adapters.flatten.Flatten I Clause0_Item Clause2_Item U)
      ((Option Clause2_Item) × (core.iter.adapters.flatten.Flatten I Clause0_Item Clause2_Item U))) :=
  match self.frontiter with
  | some inner => do
    let (o, inner1) ← traitsiteratorIteratorInst1.next inner
    match o with
    | some x => ok (done (some x, { self with frontiter := some inner1 }))
    | none => ok (cont { self with frontiter := none })
  | none => do
    let (o, iter1) ← traitsiteratorIteratorInst.next self.iter
    match o with
    | some c => do
      let inner ← traitscollectIntoIteratorInst.into_iter c
      ok (cont { iter := iter1, frontiter := some inner })
    | none => ok (done (none, { self with iter := iter1 }))

/-- `<Flatten<I> as Iterator>::next` (`FlattenCompat::next`): rounds of the body above until an item
    comes out or the outer iterator ends. -/
def core.iter.adapters.flatten.Flatten.Insts.CoreIterTraitsIteratorIterator.next
    {I : Type _} {U : Type _} {Clause0_Item : Type _} {Clause2_Item : Type _}
    (traitsiteratorIteratorInst : core.iter.traits.iterator.Iterator I Clause0_Item)
    (traitscollectIntoIteratorInst :
      core.iter.traits.collect.IntoIterator Clause0_Item Clause2_Item U)
    (traitsiteratorIteratorInst1 : core.iter.traits.iterator.Iterator U Clause2_Item)
    (self : core.iter.adapters.flatten.Flatten I Clause0_Item Clause2_Item U) :
    Result ((Option Clause2_Item) × (core.iter.adapters.flatten.Flatten I Clause0_Item Clause2_Item U)) :=
  loop (core.iter.adapters.flatten.Flatten.Insts.CoreIterTraitsIteratorIterator.next.body
    traitsiteratorIteratorInst traitscollectIntoIteratorInst traitsiteratorIteratorInst1) self

/-- One round of `Iterator::any`: the next item; `true` and stop when the closure holds for it,
    `false` and stop when there is none. -/
def core.iter.traits.iterator.Iterator.any.default.body
    {Self : Type _} {F : Type _} {Clause0_Item : Type _}
    (IteratorInst : core.iter.traits.iterator.Iterator Self Clause0_Item)
    (opsfunctionFnMutFTupleClause0_ItemBoolInst : core.ops.function.FnMut F Clause0_Item Bool)
    (st : Self × F) : Result (ControlFlow (Self × F) (Bool × Self)) := do
  let (o, it1) ← IteratorInst.next st.1
  match o with
  | none => ok (done (false, it1))
  | some x => do
    let (b, f1) ← opsfunctionFnMutFTupleClause0_ItemBoolInst.call_mut st.2 x
    if b then ok (done (true, it1)) else ok (cont (it1, f1))

/-- `Iterator::any` (provided method): items are taken one by one until the closure holds for one
    (`true`; the rest is not looked at) or there are no more (`false`). -/
def core.iter.traits.iterator.Iterator.any.default
    {Self : Type _} {F : Type _} {Clause0_Item : Type _}
    (IteratorInst : core.iter.traits.iterator.Iterator Self Clause0_Item)
    (opsfunctionFnMutFTupleClause0_ItemBoolInst : core.ops.function.FnMut F Clause0_Item Bool)
    (self : Self) (f : F) : Result (Bool × Self) :=
  loop (core.iter.traits.iterator.Iterator.any.default.body IteratorInst
    opsfunctionFnMutFTupleClause0_ItemBoolInst) (self, f)

/-! ## 2. uno-ring: what ring-blk calls is the UnoRing model

Nothing to define for the functions (`blk_check`, `blk_take`, `blk_io`, `blk_resp`, `blk_resp_room`,
`blk_resp_offset`, `blk_req_offset`, `blk_quiesced`, `blk_refuse_status`, `ring_live`, `ring_owner`,
`header_check`) and the computed constants (`DATA_OFF`, `DATA_SIZE`, `BLK_REQ_Q_OFF`,
`BLK_RESP_Q_OFF`): in Funs.lean (namespace `uno_ring_blk`) the name `uno_ring.blk_io` resolves to
`_root_.uno_ring.blk_io` of UnoRing/Funs.lean, with the same signature. Only two kinds of names need
a definition here. -/

namespace uno_ring_blk

/- Literal constants: a `Result` for the using crate, a plain value in UnoRing. -/
def uno_ring.KIND_DISK : Result Std.U32 := ok _root_.uno_ring.KIND_DISK
def uno_ring.HDR_PLUGGED : Result Std.U64 := ok _root_.uno_ring.HDR_PLUGGED
def uno_ring.HDR_IN_FLIGHT : Result Std.U64 := ok _root_.uno_ring.HDR_IN_FLIGHT
def uno_ring.BLOCK : Result Std.U64 := ok _root_.uno_ring.BLOCK
def uno_ring.BLK_QUEUE_CAP : Result Std.U32 := ok _root_.uno_ring.BLK_QUEUE_CAP
def uno_ring.BLK_Q_HEAD : Result Std.U64 := ok _root_.uno_ring.BLK_Q_HEAD
def uno_ring.BLK_Q_TAIL : Result Std.U64 := ok _root_.uno_ring.BLK_Q_TAIL
def uno_ring.BLK_RESP_OK : Result Std.U32 := ok _root_.uno_ring.BLK_RESP_OK
def uno_ring.BLK_RESP_ERR_IO : Result Std.U32 := ok _root_.uno_ring.BLK_RESP_ERR_IO

/-- `#[derive(PartialEq)]` of `uno_ring::BlkOp`: the same variant with equal fields. A hand model
    (the derived impl is not among the functions extracted into UnoRing). -/
def uno_ring.BlkOp.Insts.CoreCmpPartialEqBlkOp.eq :
    _root_.uno_ring.BlkOp → _root_.uno_ring.BlkOp → Result Bool
  | .Read b c d, .Read b' c' d' => ok (decide (b = b' ∧ c = c' ∧ d = d'))
  | .Write b c d, .Write b' c' d' => ok (decide (b = b' ∧ c = c' ∧ d = d'))
  | .Flush, .Flush => ok true
  | .Barrier, .Barrier => ok true
  | _, _ => ok false

/-- `#[derive(PartialEq)]` of `uno_ring::BlkRefuse`: the same variant. A hand model, as above. -/
def uno_ring.BlkRefuse.Insts.CoreCmpPartialEqBlkRefuse.eq :
    _root_.uno_ring.BlkRefuse → _root_.uno_ring.BlkRefuse → Result Bool
  | .BadCode, .BadCode => ok true
  | .Empty, .Empty => ok true
  | .Data, .Data => ok true
  | .Blocks, .Blocks => ok true
  | .ReadOnly, .ReadOnly => ok true
  | _, _ => ok false

end uno_ring_blk
