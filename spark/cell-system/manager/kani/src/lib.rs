// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The cell manager's `cellmsg.rs` (the image's own file, included by path) for the Kani proofs of
//! its KV meter ([`kani_proofs`]). Nothing else of the manager is needed: the file takes nothing
//! from `crate::`.
#![no_std]
// Under Kani, `alloc` is the model crate: the real `alloc` but for `collections::BTreeMap`, a
// sorted-Vec map with the same meaning (alloc-model/src/lib.rs, its test holds it equal to the
// real one), so `cellmsg.rs`, unchanged, is checked over a map the model checker can take whole.
#[cfg(kani)]
extern crate spark_alloc_model as alloc;
#[cfg(not(kani))]
extern crate alloc;

#[allow(dead_code)]
#[path = "../../src/cellmsg.rs"]
mod cellmsg;

#[cfg(kani)]
mod kani_proofs;
