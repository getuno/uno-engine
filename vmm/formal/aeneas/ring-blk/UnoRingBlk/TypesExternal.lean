-- SPDX-FileCopyrightText: 2026 Uno
-- SPDX-License-Identifier: GPL-3.0-or-later
-- HAND-WRITTEN (not generated): the three standard-library types ring-blk uses that the Aeneas
-- library (nightly-2026.11.09) does not model. Aeneas' template declares them as axioms
-- (`axiom … : Type`); here they are definitions, so no proof rests on an axiom beyond Lean's three.
-- TRUSTED: that each is a faithful model of the Rust type as ring-blk uses it (rustc 1.100
-- nightly-2026-09-17); the functions over them are in FunsExternal.lean.
module
public import Aeneas
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow Error
set_option linter.dupNamespace false
set_option linter.unusedVariables false

/-- `core::iter::Flatten<I>` (`FlattenCompat { iter: Fuse<I>, frontiter, backiter }`): the outer
    iterator and the inner iterator being drained from the front. `backiter` is left out: it is only
    ever set by `next_back`, which this model does not offer (ring-blk never calls it). `Fuse` is
    left out too: the model's `next` may ask the outer iterator again after it returned `None`; for
    the only outer iterator ring-blk uses (`slice::Iter`) that returns `None` again and changes
    nothing. -/
structure core.iter.adapters.flatten.Flatten (I : Type u) (Clause0_Item : Type v)
    (Clause1_Item : Type w) (Clause1_IntoIter : Type x) where
  iter : I
  frontiter : Option Clause1_IntoIter

/-- `core::option::Iter<'a, A>` (the iterator of `&Option<A>`): the item not yet given out. -/
structure core.option.Iter (A : Type u) where
  inner : Option A

/-- `alloc::collections::VecDeque<T, A>`: the elements front to back. The length bound is that of
    the Aeneas `Vec` model (`len()` is a `usize`); the allocator parameter is a phantom, as there. -/
structure alloc.collections.vec_deque.VecDeque (T : Type u) (A : Type v) where
  val : List T
  property : val.length ≤ Std.Usize.max
