// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The device key (docs/DEVICE_KEY.md): the laptop's own X25519 key, made by our EFI loader on the first boot from
//! the disk and kept on the disk's ESP as `\uno\device.key` (32 raw bytes). On every boot from the disk the loader
//! writes it into the system component's key block, in the verified copy in memory, for the Spark broker.
//!
//! The block (Spark's format, post A 26.11; the broker's `.data`): 64 bytes, `UNO-DEVICE-KEY/1` (16 ASCII bytes,
//! no NUL) at 0..16, the key at 16..48 (zeros in the image), zeros at 48..64.
//!
//! This crate is what can be tested on the host: [`find`] / [`write_key`] on the system component, [`check_file`]
//! on what was read from the ESP, [`mix`] of the random sources. The firmware side (EFI_RNG_PROTOCOL, RDRAND, the
//! file) is the loader's (boot/efi/src/devkey.rs). Nothing here prints or formats a key.
#![no_std]
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};

/// The block's first 16 bytes.
pub const MARKER: [u8; 16] = *b"UNO-DEVICE-KEY/1";
/// The markers are kept masked in the code ([`unmask`]): a binary built with this crate (our EFI loader, carried on
/// the installer's ESP inside its system) must not hold a marker itself, or `find` in that system would count it.
/// `make efi-loader` checks the loader has none.
const MASK: u8 = 0xa5;
const fn masked(m: [u8; 16]) -> [u8; 16] {
    let mut o = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        o[i] = m[i] ^ MASK;
        i += 1;
    }
    o
}
/// The marker for the scan, built at run time from its masked copy (black_box: not folded back into the literal).
fn unmask(m: &[u8; 16]) -> [u8; 16] {
    let k = core::hint::black_box(MASK);
    core::array::from_fn(|i| m[i] ^ k)
}
const MARKER_MASKED: [u8; 16] = masked(MARKER);

/// The whole block.
pub const BLOCK_LEN: usize = 64;
/// The key's place in the block.
pub const KEY_AT: usize = 16;
pub const KEY_LEN: usize = 32;
/// `\uno\device.key`: the key, raw.
pub const FILE_LEN: usize = KEY_LEN;

pub type Key = [u8; KEY_LEN];

/// What the system component has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    /// No marker: a system without the broker. Nothing to write.
    Absent,
    /// No marker of the system itself, this many inside the signed images it carries (the installer's payload,
    /// manager/sys/payload.S): those belong to the system the installer puts on a disk, not to this one. Nothing
    /// to write.
    OnlyCarried(usize),
    /// Exactly one marker, at this offset, with 48 zero bytes after it: the place for the key.
    One(usize),
    /// Exactly one marker at this offset, but the 48 bytes after it are not all zero (or the component ends
    /// first): not the blank block of the format, nothing is written.
    NotBlank(usize),
    /// The marker this many times (two or more): which one is the broker's is not ours to guess.
    Many(usize),
}

/// Where a signed image carried inside `sys` ends, when a valid image header (magic and layout, docs/IMAGE_SIGNING.md)
/// starts at `at`: `at` is the header, the image began [`uno_image::ENVELOPE_LEN`] bytes before it. A stray magic
/// (the manager's own constant) does not decode and is not an image.
fn carried_end(sys: &[u8], at: usize) -> Option<usize> {
    let hdr: &[u8; uno_image::HEADER_LEN] = sys.get(at..at.checked_add(uno_image::HEADER_LEN)?)?.try_into().ok()?;
    let h = uno_image::Header::decode(hdr).ok()?;
    let start = at.checked_sub(uno_image::ENVELOPE_LEN)?;
    let end = start.checked_add(usize::try_from(h.file_len()).ok()?)?;
    Some(end.min(sys.len()))
}

/// Where `marker` is in `sys` outside the signed images `sys` carries: (how many, the first one, how many inside
/// carried images).
fn scan(sys: &[u8], marker: &[u8]) -> (usize, usize, usize) {
    let (mut count, mut first, mut carried) = (0usize, 0usize, 0usize);
    let mut i = 0usize;
    let mut carried_to = 0usize; // inside a carried image below this
    while i + marker.len() <= sys.len() {
        if i >= carried_to && sys[i] == uno_image::MAGIC[0] && sys[i..].starts_with(&uno_image::MAGIC) {
            if let Some(end) = carried_end(sys, i) {
                carried_to = end;
            }
        }
        if sys[i] == marker[0] && sys[i..i + marker.len()] == *marker {
            if i < carried_to {
                carried += 1;
            } else {
                if count == 0 {
                    first = i;
                }
                count += 1;
            }
            i += marker.len();
        } else {
            i += 1;
        }
    }
    (count, first, carried)
}

/// Looks for the block in `sys` (the system component, `loader.img`). Markers inside a signed image that `sys`
/// carries (the installer's payload) are not the system's own and are not counted (only in [`Block::OnlyCarried`]).
pub fn find(sys: &[u8]) -> Block {
    let (count, first, carried) = scan(sys, &unmask(&MARKER_MASKED));
    match count {
        0 if carried > 0 => Block::OnlyCarried(carried),
        0 => Block::Absent,
        1 => {
            let blank = first + BLOCK_LEN <= sys.len() && sys[first + MARKER.len()..first + BLOCK_LEN].iter().all(|&b| b == 0);
            if blank { Block::One(first) } else { Block::NotBlank(first) }
        }
        n => Block::Many(n),
    }
}

/// [`find`], and when it is [`Block::One`], the key into bytes 16..48 of the block. Any other answer: `sys` is
/// left as it was. Returns what [`find`] said.
pub fn write_key(sys: &mut [u8], key: &Key) -> Block {
    let b = find(sys);
    if let Block::One(at) = b {
        sys[at + KEY_AT..at + KEY_AT + KEY_LEN].copy_from_slice(key);
    }
    b
}

/// Why `\uno\device.key` is not used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileBad {
    /// Not 32 bytes: this many.
    Length(u64),
    /// 32 zero bytes.
    Zeros,
}

/// `len` is the file's size as the firmware says, `read` the bytes read (at most 33 are asked for). The key when
/// the file is exactly 32 bytes, not all zero.
pub fn check_file(len: u64, read: &[u8]) -> Result<Key, FileBad> {
    if len != FILE_LEN as u64 {
        return Err(FileBad::Length(len));
    }
    if read.len() != FILE_LEN {
        return Err(FileBad::Length(read.len() as u64));
    }
    if read.iter().all(|&b| b == 0) {
        return Err(FileBad::Zeros);
    }
    let mut k = [0u8; KEY_LEN];
    k.copy_from_slice(read);
    Ok(k)
}

/// A source's 32 bytes look like output, not like a stuck source: not all four 64-bit words the same (all zeros,
/// all ones — the RDRAND erratum of some CPUs returns 0xffff_ffff_ffff_ffff with CF set —, one value repeated).
pub fn plausible(src: &[u8; 32]) -> bool {
    let w0 = &src[0..8];
    !(src[8..16] == *w0 && src[16..24] == *w0 && src[24..32] == *w0)
}

/// Which sources went into a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sources {
    Both,
    RngOnly,
    RdrandOnly,
}

impl Sources {
    pub fn as_str(self) -> &'static str {
        match self {
            Sources::Both => "EFI_RNG_PROTOCOL and RDRAND",
            Sources::RngOnly => "EFI_RNG_PROTOCOL (no RDRAND)",
            Sources::RdrandOnly => "RDRAND (no EFI_RNG_PROTOCOL)",
        }
    }
}

const MIX_TAG: &[u8] = b"UNO-DEVICE-KEY/1 mix";

/// The key from the sources that answered: SHA-256 over a tag, which sources there are, and their bytes. A source
/// that is not [`plausible`] counts as absent. `None` when no source is left: no key is made (a weak key is worse
/// than none). The key is never all zeros (checked; a SHA-256 output of zeros is not a thing that happens).
pub fn mix(rng: Option<&[u8; 32]>, rdrand: Option<&[u8; 32]>) -> Option<(Key, Sources)> {
    let rng = rng.filter(|s| plausible(s));
    let rdrand = rdrand.filter(|s| plausible(s));
    let sources = match (rng.is_some(), rdrand.is_some()) {
        (true, true) => Sources::Both,
        (true, false) => Sources::RngOnly,
        (false, true) => Sources::RdrandOnly,
        (false, false) => return None,
    };
    let mut h = Sha256::new();
    h.update(MIX_TAG);
    h.update([rng.is_some() as u8, rdrand.is_some() as u8]);
    if let Some(s) = rng {
        h.update(s);
    }
    if let Some(s) = rdrand {
        h.update(s);
    }
    let mut k = [0u8; KEY_LEN];
    k.copy_from_slice(&h.finalize());
    if k.iter().all(|&b| b == 0) {
        return None;
    }
    Some((k, sources))
}

#[cfg(test)]
mod tests;

/// The screen block (Spark's broker draws on the GOP framebuffer, 27.11): 32 bytes in the broker's `.data`,
/// `UNO-SCREEN/1` padded with zeros to 16 bytes, then one byte, the pixel format, then 15 zero bytes. The loader
/// writes the format on every boot (both paths) into the verified copy in memory, from GOP's PixelFormat; the same
/// search as the key block, markers inside carried images not counted.
pub mod screen {
    use super::{masked, scan, unmask, Block};

    pub const MARKER: [u8; 16] = *b"UNO-SCREEN/1\0\0\0\0";
    const MARKER_MASKED: [u8; 16] = masked(MARKER);
    pub const BLOCK_LEN: usize = 32;
    pub const FORMAT_AT: usize = 16;

    /// The byte at [`FORMAT_AT`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(u8)]
    pub enum Format {
        /// Not set: the broker takes Bgr.
        Unset = 0,
        /// GOP PixelBlueGreenRedReserved8BitPerColor.
        Bgr = 1,
        /// GOP PixelRedGreenBlueReserved8BitPerColor.
        Rgb = 2,
    }

    /// The block in `sys`: [`Block::One`] when it is there once with bytes 17..32 zero (the format byte itself may
    /// hold anything: it is written on every boot). [`Block::NotBlank`]: once, but 17..32 not zero or cut by the end.
    pub fn find(sys: &[u8]) -> Block {
        let (count, first, carried) = scan(sys, &unmask(&MARKER_MASKED));
        match count {
            0 if carried > 0 => Block::OnlyCarried(carried),
            0 => Block::Absent,
            1 => {
                let ok = first + BLOCK_LEN <= sys.len() && sys[first + FORMAT_AT + 1..first + BLOCK_LEN].iter().all(|&b| b == 0);
                if ok { Block::One(first) } else { Block::NotBlank(first) }
            }
            n => Block::Many(n),
        }
    }

    /// [`find`], and when it is [`Block::One`], `f` at [`FORMAT_AT`]. Any other answer: `sys` is left as it was.
    pub fn write_format(sys: &mut [u8], f: Format) -> Block {
        let b = find(sys);
        if let Block::One(at) = b {
            sys[at + FORMAT_AT] = f as u8;
        }
        b
    }
}
