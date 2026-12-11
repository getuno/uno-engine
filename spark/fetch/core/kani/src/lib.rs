// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The fetch PD's product files under Kani (see Cargo.toml): the harnesses are next to the code,
//! in `../src/guard_kani.rs` and `../src/dns_kani.rs`.
#![allow(dead_code)]
extern crate alloc;

#[path = "../../src/ip_rules.rs"]
pub mod ip_rules;

#[path = "../../src/guard.rs"]
pub mod guard;

#[path = "../../src/dns.rs"]
pub mod dns;
