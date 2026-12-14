// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Spark edge PD core (docs/EDGE_SEL4.md): the internet's way into the seL4 node — TCP
//! (smoltcp, raw IPv4 packets from netlog), TLS 1.3 (rustls, our crypto provider), HTTP/1.1.
//! `no_std` + `alloc`; the PD (edge/pd) gives it packets, a clock and randomness. Requests go to
//! the cell manager (cells.rs, docs/EDGE_CELLS.md) when the PD has the rings to it.
#![no_std]
// Kani proofs (http_kani.rs) name the substring searcher they stub, and `Allocator` for the
// generic `Vec::push` stub
#![cfg_attr(kani, feature(pattern, slice_internals, allocator_api))]
extern crate alloc;

pub mod cells;
pub mod cert;
pub mod demo;
pub mod dev;
pub mod edge;
pub mod http;
pub mod tls;

pub use edge::{Config, ConnRef, Edge, Request, Stats};
