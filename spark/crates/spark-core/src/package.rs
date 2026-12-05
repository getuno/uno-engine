// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Runtime package (docs/SHARED_RUNTIME.md): a shared language runtime's code artifact with the
//! files every app of that runtime reads (Python: the stdlib, componentize-py's helpers, the SDK)
//! appended. One artifact, one region in the cell system, one hash in every app's manifest: the
//! files come with the engine instead of with each app, and the app's own bundle stays small.
//!
//! Layout: `cwasm | base bundle blob (vfs::Bundle::to_blob) | u64 cwasm_len | u64 base_len |
//! "SPKRTPK1"`. The cwasm stays at offset 0, so a premapped package loads in place as before; a
//! code artifact without the trailer is a plain cwasm.

use crate::vfs::Bundle;
use alloc::string::String;
use alloc::vec::Vec;

pub const MAGIC: &[u8; 8] = b"SPKRTPK1";
const TRAILER: usize = 8 + 8 + 8;

/// Append `base` (a bundle blob) to `cwasm`.
pub fn pack(cwasm: &[u8], base: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(cwasm.len() + base.len() + TRAILER);
    out.extend_from_slice(cwasm);
    out.extend_from_slice(base);
    out.extend_from_slice(&(cwasm.len() as u64).to_le_bytes());
    out.extend_from_slice(&(base.len() as u64).to_le_bytes());
    out.extend_from_slice(MAGIC);
    out
}

/// The cwasm and, for a runtime package, its base bundle blob. A trailer whose lengths do not add
/// up is not a package (the whole artifact is then taken as a cwasm, which the loader refuses).
pub fn split(code: &[u8]) -> (&[u8], Option<&[u8]>) {
    let n = code.len();
    if n < TRAILER || &code[n - 8..] != MAGIC {
        return (code, None);
    }
    let u64_at = |at: usize| u64::from_le_bytes(code[at..at + 8].try_into().unwrap());
    let (cw, base) = (u64_at(n - TRAILER), u64_at(n - TRAILER + 8));
    match cw.checked_add(base).and_then(|s| s.checked_add(TRAILER as u64)) {
        Some(total) if total == n as u64 => {
            let cw = cw as usize;
            (&code[..cw], Some(&code[cw..cw + base as usize]))
        }
        _ => (code, None),
    }
}

/// [`split`] for a package that stays mapped for the life of the runtime (a cell's code region):
/// the base bundle borrows its files.
pub fn split_static(code: &'static [u8]) -> Result<(&'static [u8], Option<Bundle>), String> {
    let (cw, base) = split(code);
    let base = match base {
        Some(b) => Some(Bundle::from_blob(b).map_err(|e| alloc::format!("runtime package: {e}"))?),
        None => None,
    };
    Ok((cw, base))
}

/// The app's bundle on top of its runtime's base bundle (if any).
pub fn with_base(app: Bundle, base: Option<&Bundle>) -> Result<Bundle, String> {
    match base {
        Some(b) => app.layered_on(b),
        None => Ok(app),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_plain() {
        let p = pack(b"\x7fELFcode", b"SPKBblob");
        assert_eq!(split(&p), (&b"\x7fELFcode"[..], Some(&b"SPKBblob"[..])));
        assert_eq!(split(b"\x7fELFcode"), (&b"\x7fELFcode"[..], None));
        // A trailer that does not add up is no package.
        let mut bad = p.clone();
        bad[p.len() - 24] ^= 1;
        assert_eq!(split(&bad).1, None);
        assert_eq!(split(&p[1..]).1, None);
        assert_eq!(split(MAGIC).1, None);
    }
}
