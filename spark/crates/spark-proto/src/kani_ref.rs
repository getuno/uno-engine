// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A reference encoder of `CellOut::Done` written from postcard's wire format (varint integers,
//! one byte for a variant index of a unit enum and for `Option`'s tag, a varint length before the
//! bytes of a `Vec<u8>` / `String`), into a fixed buffer. The Kani proof
//! `kani_proofs::done_head_finds_the_body_of_a_real_done` encodes with it instead of
//! `postcard::to_slice`, whose generic serde code over a whole `CellOut::Done` does not fit a model
//! checker; the test below holds it equal to `postcard::to_allocvec` on many values.

/// Postcard's varint (LEB128, 7 bits a byte, low first) of `v` at `buf[*at..]`.
pub(crate) fn varint(buf: &mut [u8], at: &mut usize, mut v: u64) {
    while v >= 0x80 {
        buf[*at] = (v as u8) | 0x80;
        *at += 1;
        v >>= 7;
    }
    buf[*at] = v as u8;
    *at += 1;
}

fn bytes(buf: &mut [u8], at: &mut usize, b: &[u8]) {
    varint(buf, at, b.len() as u64);
    buf[*at..*at + b.len()].copy_from_slice(b);
    *at += b.len();
}

/// The fields of a `CellOut::Done` with a response, as plain values: `outcome` is the variant
/// index of [`crate::Outcome`]; `usage` its nine fields in declaration order.
pub(crate) struct Done<'a> {
    pub outcome: u8,
    pub usage: [u64; 9],
    pub head: &'a [u8],
    pub body: &'a [u8],
    pub error: Option<&'a [u8]>,
    pub runtime_init_us: u64,
    pub heap_bytes: u64,
}

/// Encodes `d` at the start of `buf`; gives the length of the encoding and where the body starts.
pub(crate) fn encode_done(d: &Done, buf: &mut [u8]) -> (usize, usize) {
    let mut at = 0;
    buf[at] = 2; // `CellOut::Done`
    at += 1;
    varint(buf, &mut at, d.outcome as u64);
    for u in d.usage {
        varint(buf, &mut at, u);
    }
    buf[at] = 1; // `Some(response)`
    at += 1;
    bytes(buf, &mut at, d.head);
    varint(buf, &mut at, d.body.len() as u64);
    let body_at = at;
    buf[at..at + d.body.len()].copy_from_slice(d.body);
    at += d.body.len();
    match d.error {
        None => {
            buf[at] = 0;
            at += 1;
        }
        Some(e) => {
            buf[at] = 1;
            at += 1;
            bytes(buf, &mut at, e);
        }
    }
    varint(buf, &mut at, d.runtime_init_us);
    varint(buf, &mut at, d.heap_bytes);
    (at, body_at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cell::CellOut;
    use crate::{Outcome, Usage};
    use alloc::vec::Vec;

    const OUTCOMES: [Outcome; 8] = [
        Outcome::Ok,
        Outcome::Trap,
        Outcome::CpuLimit,
        Outcome::WallLimit,
        Outcome::Oom,
        Outcome::NoResponse,
        Outcome::Cancelled,
        Outcome::Unavailable,
    ];

    /// The reference encoder gives exactly postcard's bytes, on 200 000 values: every outcome,
    /// numbers of every varint length (0, 2^7k - 1, 2^7k, u64::MAX and pseudo-random), heads,
    /// bodies and error texts of 0..40 bytes; and the body sits where it says.
    #[test]
    fn reference_encoder_is_postcard() {
        let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let edge = |r: u64| -> u64 {
            match r % 6 {
                0 => 0,
                1 => (1u64 << (7 * (1 + (r >> 8) % 9))) - 1,
                2 => 1u64 << (7 * (1 + (r >> 8) % 9)),
                3 => u64::MAX,
                4 => (r >> 3) & 0xff,
                _ => r >> ((r >> 8) % 64),
            }
        };
        for _ in 0..200_000 {
            let o = (next() % 8) as u8;
            let mut u = [0u64; 9];
            for (i, x) in u.iter_mut().enumerate() {
                let v = edge(next());
                // `hostcalls` and `log_bytes` are u32
                *x = if i == 5 || i == 7 { v as u32 as u64 } else { v };
            }
            fn text(next: &mut impl FnMut() -> u64) -> Vec<u8> {
                let n = next() % 40;
                (0..n).map(|_| (next() % 128) as u8).collect()
            }
            let head = text(&mut next);
            let body = text(&mut next);
            let error = if next() % 2 == 0 {
                Some(text(&mut next))
            } else {
                None
            };
            let (ri, hb) = (edge(next()), edge(next()));
            let usage = Usage {
                cpu_us: u[0],
                wall_us: u[1],
                io_wait_us: u[2],
                instantiate_us: u[3],
                init_us: u[4],
                hostcalls: u[5] as u32,
                mem_peak_bytes: u[6],
                log_bytes: u[7] as u32,
                cell_cpu_us: u[8],
            };
            let real = postcard::to_allocvec(&CellOut::Done {
                outcome: OUTCOMES[o as usize],
                usage,
                response: Some((head.clone(), body.clone())),
                error: error
                    .as_ref()
                    .map(|e| alloc::string::String::from_utf8(e.clone()).unwrap()),
                runtime_init_us: ri,
                heap_bytes: hb,
            })
            .unwrap();
            let mut buf = [0u8; 256];
            let d = Done {
                outcome: o,
                usage: u,
                head: &head,
                body: &body,
                error: error.as_deref(),
                runtime_init_us: ri,
                heap_bytes: hb,
            };
            let (n, body_at) = encode_done(&d, &mut buf);
            assert_eq!(&buf[..n], &real[..]);
            assert_eq!(&buf[body_at..body_at + body.len()], &body[..]);
        }
    }
}
