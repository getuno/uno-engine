// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Encoding of a [`Batch`] for a [`crate::JournalSink`] — format version 1.
//!
//! One batch = one commit of one space = one `COMMIT` record of `uno-store-log` (M1_SPEC §13.4).
//! Little-endian, no padding, no checksum (the sink's framing carries the crc32c):
//!
//! ```text
//! batch   = magic "UNOB" · version u8 (= 1) · flags u8 (= 0, reserved)
//!           · space_len u16 · space (UTF-8; empty: writes outside a commit, e.g. a raw put)
//!           · pos u64 (journal position this batch commits; u64::MAX: none)
//!           · count u32 · write × count
//! write   = kind u8 (1 = put, 2 = delete) · key_len u32 · key (UTF-8)
//!           · [value_len u32 · value]            (put only)
//! ```
//!
//! The writes are what a store applies, in order, unconditionally: for a commit they are
//! `put s/{space}/j/{pos:016}` (the canonical JSON entry — the hash chain), then rows, meta and
//! the retry-id record, then `put s/{space}/head`. Replay = apply every write of every batch in
//! LSN order. The conditions of the commit (entry absent, head version) were checked before the
//! batch was appended and are not part of it.

use alloc::string::String;
use alloc::vec::Vec;

use crate::store::{Batch, Write};

pub const MAGIC: &[u8; 4] = b"UNOB";
pub const VERSION: u8 = 1;
const PUT: u8 = 1;
const DELETE: u8 = 2;
/// `pos` of a batch that commits no journal entry.
pub const NO_POS: u64 = u64::MAX;

/// A decoded batch: what to apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub space: String,
    pub pos: u64,
    pub writes: Vec<Write>,
}

fn put_u32(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&(n as u32).to_le_bytes());
}

fn put_write(out: &mut Vec<u8>, w: &Write) {
    match w {
        Write::Put { key, value } => put_kv(out, key, Some(value)),
        Write::Delete { key } => put_kv(out, key, None),
    }
}

fn put_kv(out: &mut Vec<u8>, key: &str, value: Option<&[u8]>) {
    out.push(if value.is_some() { PUT } else { DELETE });
    put_u32(out, key.len());
    out.extend_from_slice(key.as_bytes());
    if let Some(v) = value {
        put_u32(out, v.len());
        out.extend_from_slice(v);
    }
}

fn header(out: &mut Vec<u8>, space: &str, pos: u64, count: usize) {
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(0);
    out.extend_from_slice(&(space.len().min(u16::MAX as usize) as u16).to_le_bytes());
    out.extend_from_slice(&space.as_bytes()[..space.len().min(u16::MAX as usize)]);
    out.extend_from_slice(&pos.to_le_bytes());
    put_u32(out, count);
}

/// Encodes a commit: entry (if any), writes, head.
pub fn encode(b: &Batch) -> Vec<u8> {
    let count = b.entry.is_some() as usize + b.writes.len() + 1;
    let mut out = Vec::with_capacity(32 + b.space.len() + b.writes.iter().map(|w| w.key().len() + 16).sum::<usize>());
    header(&mut out, &b.space, b.pos, count);
    if let Some((k, v)) = &b.entry {
        put_kv(&mut out, k, Some(v));
    }
    for w in &b.writes {
        put_write(&mut out, w);
    }
    put_kv(&mut out, &b.head.0, Some(&b.head.2));
    out
}

/// Encodes plain writes (no commit): `space` may be empty, `pos` [`NO_POS`].
pub fn encode_writes(space: &str, pos: u64, writes: &[Write]) -> Vec<u8> {
    let mut out = Vec::new();
    header(&mut out, space, pos, writes.len());
    for w in writes {
        put_write(&mut out, w);
    }
    out
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        if self.0.len() < n {
            return Err("truncated batch");
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, &'static str> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().map_err(|_| "truncated batch")?))
    }
    fn u32(&mut self) -> Result<usize, &'static str> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| "truncated batch")?) as usize)
    }
    fn u64(&mut self) -> Result<u64, &'static str> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().map_err(|_| "truncated batch")?))
    }
    fn str(&mut self, n: usize) -> Result<String, &'static str> {
        core::str::from_utf8(self.take(n)?).map(String::from).map_err(|_| "key is not UTF-8")
    }
}

/// Decodes a batch; any malformed or trailing byte is an error.
pub fn decode(bytes: &[u8]) -> Result<Decoded, &'static str> {
    let mut r = Reader(bytes);
    if r.take(4)? != MAGIC {
        return Err("not a batch (magic)");
    }
    if r.u8()? != VERSION {
        return Err("unknown batch version");
    }
    let _flags = r.u8()?;
    let n = r.u16()? as usize;
    let space = r.str(n)?;
    let pos = r.u64()?;
    let count = r.u32()?;
    // A count can't promise more writes than there are bytes (6 bytes at least each).
    if count > r.0.len() / 5 + 1 {
        return Err("bad write count");
    }
    let mut writes = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = r.u8()?;
        let kl = r.u32()?;
        let key = r.str(kl)?;
        match kind {
            PUT => {
                let vl = r.u32()?;
                writes.push(Write::Put { key, value: r.take(vl)?.to_vec() });
            }
            DELETE => writes.push(Write::Delete { key }),
            _ => return Err("unknown write kind"),
        }
    }
    if !r.0.is_empty() {
        return Err("trailing bytes after the batch");
    }
    Ok(Decoded { space, pos, writes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn round_trip_and_rejects() {
        let b = Batch {
            space: "bank:main".into(),
            pos: 7,
            entry: Some(("s/bank:main/j/0000000000000007".into(), b"{\"pos\":7}".to_vec())),
            writes: vec![Write::Put { key: "s/bank:main/r/accounts/alice".into(), value: b"{}".to_vec() }, Write::Delete { key: "s/bank:main/r/x/y".into() }],
            head: ("s/bank:main/head".into(), 3, b"{\"pos\":7}".to_vec()),
        };
        let e = encode(&b);
        let d = decode(&e).unwrap();
        assert_eq!((d.space.as_str(), d.pos, d.writes.len()), ("bank:main", 7, 4));
        assert_eq!(d.writes[0].key(), "s/bank:main/j/0000000000000007");
        assert_eq!(d.writes[2], Write::Delete { key: "s/bank:main/r/x/y".to_string() });
        assert_eq!(d.writes[3], Write::Put { key: "s/bank:main/head".into(), value: b"{\"pos\":7}".to_vec() });
        for cut in 0..e.len() {
            assert!(decode(&e[..cut]).is_err(), "cut at {cut}");
        }
        let mut long = e.clone();
        long.push(0);
        assert!(decode(&long).is_err());
        let mut bad = e.clone();
        bad[4] = 2;
        assert!(decode(&bad).is_err());
        let w = encode_writes("", NO_POS, &[Write::Delete { key: "k".into() }]);
        assert_eq!(decode(&w).unwrap(), Decoded { space: String::new(), pos: NO_POS, writes: vec![Write::Delete { key: "k".into() }] });
    }
}
