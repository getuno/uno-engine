// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Spark fetch PD core (docs/FETCH_NODE.md): an app's outgoing `fetch` from the seL4 node,
//! without Linux — DNS (own stub resolver), the SSRF guard of the gateway, TCP (smoltcp, raw
//! IPv4 packets), TLS 1.3 and 1.2 with ECDHE + AEAD only (rustls client, pure-Rust crypto, the PD's clock), HTTP/1.1.
//! `no_std` + `alloc`; the PD gives it packets, a clock and randomness (RDRAND).
#![no_std]
extern crate alloc;

pub mod crypto;
pub mod datagram;
pub mod dev;
pub mod dns;
pub mod fetch;
pub mod guard;
pub mod ip_rules;
pub mod http;
pub mod secrets;
pub mod tls;
pub mod upload;

pub use fetch::{Config, Done, Fetcher, Opts, Roots, STREAM_AHEAD, Stats, StreamEv, UP_LOW, Via, Why};
pub use datagram::{Refused as TimeRefused, TimeDone, TimeStats};
pub use upload::{Upload, Want};
