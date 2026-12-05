// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! UEFI-free, no_std diagnostic logic extracted from `boot/efi` (`bootlog.rs` and `cpu.rs`).
//! Compiled as `no_std` for `x86_64-unknown-uefi` and tested natively on the host with `cargo test`.
#![cfg_attr(not(test), no_std)]

pub mod bootlog;
pub mod cpu;
