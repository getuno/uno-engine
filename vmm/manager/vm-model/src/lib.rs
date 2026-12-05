// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `vm-model` — the VM manager's logic without seL4 (stage M1, `docs/VMM_PLAN.md` §5).
//!
//! Everything the manager decides is here: the VM table, the lifecycle and its allowed
//! transitions, the accounting of memory (per-VM ceiling, the shared pool of 2 MiB chunks) and
//! CPU (quota / N per vCPU, per-core load), ring windows, the flood limits and the event queue.
//! Everything the manager *does* to the kernel goes through the [`Backend`] trait: on seL4 it will
//! be the arena-and-`Revoke` code grown from the Spark cell manager; in the tests it is a model
//! that checks the manager never hands out memory that was not revoked first.
//!
//! The crate is `no_std`, allocation-free (the caller supplies the pool's storage) and has no
//! `unsafe`. Time is a parameter (`now_us`), never read from a clock.
//!
//! Entry points, by who is on the other side:
//!
//! | caller | entry | trust |
//! |---|---|---|
//! | service VM, `uno-ctl` | [`Manager::serve`] / [`Manager::handle_raw`] | untrusted |
//! | a VM's own VMM cell | [`Manager::vmm_mem_request`], [`Manager::vmm_mem_release`], [`Manager::vmm_report`] | trusted for its own VM only |
//! | kernel (fault endpoints) | [`Manager::vm_fault`], [`Manager::budget_timeout`] | trusted |
//! | manager's own loop | [`Manager::tick`] | — |
#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented
    )
)]

mod backend;
mod limiter;
mod manager;
mod pool;

pub use backend::{Backend, BackendError, IommuEvent, Slot, SnapBoard, SnapFileOp, VmSpec, VmmCmd};
pub use limiter::Bucket;
pub use manager::{
    Accounting, Config, ConfigError, Manager, Outcome, Served, VmmDeny, VmmReport, MAX_CORES, MAX_CTL,
    IDENTITY_IPV4, MAX_SNAPS, MAX_VMS, RING_WINDOWS, SNAP_GEN_MAX,
};
pub use pool::{Chunk, Pool, Scan};
