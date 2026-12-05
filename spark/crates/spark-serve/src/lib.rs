// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Spark preview front, without seL4 (docs/PREVIEW.md): the gateway and the in-process cell in one
//! process on an ordinary Linux server, customers' programs separated by the Wasmtime sandbox only,
//! access by tokens we hand out (docs/PREVIEW_RUNBOOK.md).

pub mod access;
pub mod ai;
pub mod builder;
pub mod config;
pub mod core;
pub mod exit;
pub mod http;
pub mod keys;
pub mod kv;
pub mod limits;
pub mod logs;
pub mod machines;
pub mod node_cert;
pub mod owners;
pub mod preview;
pub mod spaces;
pub mod store;
pub mod timers;
pub mod uno;
pub mod usage;
pub mod util;

#[cfg(test)]
mod tests;
