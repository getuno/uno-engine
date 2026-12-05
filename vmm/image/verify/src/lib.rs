// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-vmm signed image: format and verification (docs/IMAGE_SIGNING.md).
//!
//! An image is what our EFI loader boots from a slot (A/B) and what the manager accepts as an update
//! before writing it to the inactive slot. On disk and on the wire it is one file:
//!
//! ```text
//! 0      key id (8)  = first 8 bytes of SHA-256 of the ed25519 public key
//! 8      signature (64) = pure ed25519 (RFC 8032, verify_strict) over the 384 header bytes
//! 72     header (384), fixed layout, little endian, one valid encoding
//! 4096·k components (seL4 kernel, Microkit system image, data), each at a 4 KiB boundary
//! ```
//!
//! The signature covers only the header; the header names every component by kind, offset, length
//! and SHA-256, so a component is trusted once its bytes hash to what the signed header says. Padding
//! between components is not signed and is never read.
//!
//! Order of checks in [`open`]: key id → signature → header layout → file layout → target → epoch →
//! version. Nothing unsigned except the key id is parsed. no_std, no allocation, no signing code.
#![no_std]

#[cfg(test)]
extern crate std;

use sha2::{Digest, Sha256};

pub const MAGIC: [u8; 12] = *b"UNOVMMIMAGE\0";
pub const FORMAT: u16 = 1;
pub const KEY_ID_LEN: usize = 8;
pub const SIG_LEN: usize = 64;
pub const ENVELOPE_LEN: usize = KEY_ID_LEN + SIG_LEN;
pub const HEADER_LEN: usize = 384;
/// Bytes a reader needs before it can call [`open`].
pub const PREFIX_LEN: usize = ENVELOPE_LEN + HEADER_LEN;
/// Components start at multiples of this (the first one at 4096 at the earliest).
pub const ALIGN: u64 = 4096;
pub const MAX_COMPONENTS: usize = 4;
pub const NAME_LEN: usize = 32;

const COMP_AT: usize = 96;
const COMP_LEN: usize = 56;
const TAIL_AT: usize = COMP_AT + MAX_COMPONENTS * COMP_LEN; // 320; 320..384 reserved

/// What a component is. Unknown kinds are refused: a new kind is a new format number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Kind {
    /// seL4 kernel ELF, handed to by multiboot2.
    Kernel = 1,
    /// Microkit system image (loader + PDs: the manager and its drivers).
    System = 2,
    /// Optional data the system reads (guest images, fonts…).
    Data = 3,
    /// Optional second seL4 kernel built with `KernelLAPICMode=X2APIC`: the loader boots it instead of
    /// [`Kind::Kernel`] when the firmware left the local APIC in x2APIC mode (IA32_APIC_BASE.EXTD; newer
    /// laptops do, and an xAPIC kernel cannot take the APIC back). Same system component for both.
    KernelX2apic = 4,
}

impl Kind {
    pub fn from_u16(v: u16) -> Option<Kind> {
        match v {
            1 => Some(Kind::Kernel),
            2 => Some(Kind::System),
            3 => Some(Kind::Data),
            4 => Some(Kind::KernelX2apic),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Kind::Kernel => "kernel",
            Kind::System => "system",
            Kind::Data => "data",
            Kind::KernelX2apic => "kernel-x2apic",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Component {
    pub kind: Kind,
    /// From the start of the file (the key id byte 0). Multiple of [`ALIGN`].
    pub offset: u64,
    /// Exact length in bytes, > 0.
    pub len: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Monotonic image version. The loader and the manager refuse anything below the highest version
    /// they have accepted (anti-rollback); the same version is allowed (reinstall).
    pub version: u64,
    /// Signer epoch: images below the build's `min-epoch` are revoked without changing keys.
    pub epoch: u32,
    /// What the image is for (`x86_64-uefi-laptop`…): 1..=31 bytes of `[a-z0-9_-]`, NUL padded.
    pub target: [u8; NAME_LEN],
    /// Informative build id (git commit, date): 0..=31 printable ASCII bytes, NUL padded.
    pub build: [u8; NAME_LEN],
    count: u8,
    comps: [Option<Component>; MAX_COMPONENTS],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Fewer than [`PREFIX_LEN`] bytes.
    Short,
    /// No trusted key has this id.
    UnknownKey,
    BadSignature,
    BadMagic,
    BadFormat,
    /// A reserved byte or an unused component entry is not zero.
    Reserved,
    BadCount,
    BadKind,
    DuplicateKind,
    MissingKernel,
    MissingSystem,
    BadName,
    /// Offset not aligned, before the first 4 KiB, out of order, overlapping, zero length, overflow.
    BadLayout,
    /// The file is not exactly the components rounded up to 4 KiB.
    FileLength,
    WrongTarget,
    /// Epoch below the build's minimum.
    EpochRevoked,
    /// Version below the highest accepted.
    Rollback,
    LengthMismatch,
    HashMismatch,
}

impl Error {
    pub fn as_str(self) -> &'static str {
        match self {
            Error::Short => "image shorter than its header",
            Error::UnknownKey => "image signed by an unknown key",
            Error::BadSignature => "bad image signature",
            Error::BadMagic => "not a uno-vmm image",
            Error::BadFormat => "unknown image format version",
            Error::Reserved => "reserved header bytes are not zero",
            Error::BadCount => "bad component count",
            Error::BadKind => "unknown component kind",
            Error::DuplicateKind => "component kind repeated",
            Error::MissingKernel => "no kernel component",
            Error::MissingSystem => "no system component",
            Error::BadName => "bad target or build name",
            Error::BadLayout => "bad component layout",
            Error::FileLength => "file length does not match the components",
            Error::WrongTarget => "image is for another target",
            Error::EpochRevoked => "image epoch revoked",
            Error::Rollback => "image older than the installed one",
            Error::LengthMismatch => "component length mismatch",
            Error::HashMismatch => "component hash mismatch",
        }
    }
}

/// A public key the build trusts. `test` keys are for QEMU only (docs/IMAGE_SIGNING.md §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustedKey {
    pub key: [u8; 32],
    pub test: bool,
}

mod baked {
    use super::TrustedKey;
    include!(concat!(env!("OUT_DIR"), "/baked.rs"));
}

/// The keys baked into this build (`UNO_IMAGE_PUBKEYS`). Empty: every image is refused.
pub static BAKED_KEYS: &[TrustedKey] = baked::KEYS;
pub const BAKED_MIN_EPOCH: u32 = baked::MIN_EPOCH;

/// True if this build trusts a test key: the loader and the manager must say so on screen.
pub fn trusts_test_key(keys: &[TrustedKey]) -> bool {
    keys.iter().any(|k| k.test)
}

#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    pub keys: &'a [TrustedKey],
    pub min_epoch: u32,
    /// Exact target this machine accepts (without NUL padding).
    pub target: &'a [u8],
    /// Highest version accepted so far (anti-rollback).
    pub min_version: u64,
}

impl<'a> Policy<'a> {
    /// The baked keys and min-epoch with the machine's target and its highest accepted version.
    pub fn baked(target: &'a [u8], min_version: u64) -> Policy<'a> {
        Policy { keys: BAKED_KEYS, min_epoch: BAKED_MIN_EPOCH, target, min_version }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified {
    pub header: Header,
    pub key_id: [u8; KEY_ID_LEN],
    pub test_key: bool,
}

pub fn key_id(public: &[u8; 32]) -> [u8; KEY_ID_LEN] {
    let d = Sha256::digest(public);
    let mut id = [0u8; KEY_ID_LEN];
    id.copy_from_slice(&d[..KEY_ID_LEN]);
    id
}

fn ed25519_ok(public: &[u8; 32], msg: &[u8], sig: &[u8; SIG_LEN]) -> bool {
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(public) else { return false };
    key.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig)).is_ok()
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// Length of a NUL-padded name, or None if a non-NUL byte follows the first NUL.
fn name_len(n: &[u8; NAME_LEN]) -> Option<usize> {
    let len = n.iter().position(|&c| c == 0).unwrap_or(NAME_LEN);
    if len == NAME_LEN || n[len..].iter().any(|&c| c != 0) {
        return None; // at least one NUL: the name is also a C string
    }
    Some(len)
}

fn target_ok(n: &[u8; NAME_LEN]) -> bool {
    matches!(name_len(n), Some(l) if l > 0 && n[..l].iter().all(|&c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-')))
}

fn build_ok(n: &[u8; NAME_LEN]) -> bool {
    matches!(name_len(n), Some(l) if n[..l].iter().all(|&c| (0x20..=0x7e).contains(&c)))
}

impl Header {
    /// A header with the given components (in file order). Offsets are checked by [`Header::encode`].
    pub fn new(version: u64, epoch: u32, target: &[u8], build: &[u8], comps: &[Component]) -> Result<Header, Error> {
        if comps.is_empty() || comps.len() > MAX_COMPONENTS {
            return Err(Error::BadCount);
        }
        if target.len() >= NAME_LEN || build.len() >= NAME_LEN {
            return Err(Error::BadName);
        }
        let mut h = Header { version, epoch, target: [0; NAME_LEN], build: [0; NAME_LEN], count: comps.len() as u8, comps: [None; MAX_COMPONENTS] };
        h.target[..target.len()].copy_from_slice(target);
        h.build[..build.len()].copy_from_slice(build);
        for (slot, c) in h.comps.iter_mut().zip(comps) {
            *slot = Some(*c);
        }
        h.check()?;
        Ok(h)
    }

    pub fn components(&self) -> impl Iterator<Item = &Component> {
        self.comps.iter().flatten()
    }

    pub fn component(&self, kind: Kind) -> Option<&Component> {
        self.components().find(|c| c.kind == kind)
    }

    pub fn target_str(&self) -> &str {
        let l = name_len(&self.target).unwrap_or(0);
        core::str::from_utf8(&self.target[..l]).unwrap_or("")
    }

    pub fn build_str(&self) -> &str {
        let l = name_len(&self.build).unwrap_or(0);
        core::str::from_utf8(&self.build[..l]).unwrap_or("")
    }

    /// End of the last component rounded up to [`ALIGN`]: the exact file length.
    pub fn file_len(&self) -> u64 {
        let end = self.components().map(|c| c.offset + c.len).max().unwrap_or(0);
        end.div_ceil(ALIGN) * ALIGN
    }

    /// Everything that does not need the signature or the file: names, kinds, layout.
    fn check(&self) -> Result<(), Error> {
        let n = self.count as usize;
        if n == 0 || n > MAX_COMPONENTS {
            return Err(Error::BadCount);
        }
        if self.comps[..n].iter().any(|c| c.is_none()) || self.comps[n..].iter().any(|c| c.is_some()) {
            return Err(Error::BadCount);
        }
        if !target_ok(&self.target) || !build_ok(&self.build) {
            return Err(Error::BadName);
        }
        let mut seen = 0u8;
        let mut next_free = ALIGN; // the envelope and header live in the first 4 KiB
        for c in self.components() {
            let bit = 1u8 << (c.kind as u16);
            if seen & bit != 0 {
                return Err(Error::DuplicateKind);
            }
            seen |= bit;
            if c.len == 0 || c.offset % ALIGN != 0 || c.offset < next_free {
                return Err(Error::BadLayout);
            }
            let end = c.offset.checked_add(c.len).ok_or(Error::BadLayout)?;
            // room for the padding to the next boundary, so file_len() cannot overflow
            next_free = end.checked_add(ALIGN - 1).ok_or(Error::BadLayout)? / ALIGN * ALIGN;
        }
        if seen & (1 << Kind::Kernel as u16) == 0 {
            return Err(Error::MissingKernel);
        }
        if seen & (1 << Kind::System as u16) == 0 {
            return Err(Error::MissingSystem);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; HEADER_LEN], Error> {
        self.check()?;
        let mut b = [0u8; HEADER_LEN];
        b[0..12].copy_from_slice(&MAGIC);
        b[12..14].copy_from_slice(&FORMAT.to_le_bytes());
        b[14] = self.count;
        b[16..24].copy_from_slice(&self.version.to_le_bytes());
        b[24..28].copy_from_slice(&self.epoch.to_le_bytes());
        b[32..64].copy_from_slice(&self.target);
        b[64..96].copy_from_slice(&self.build);
        for (i, c) in self.components().enumerate() {
            let at = COMP_AT + i * COMP_LEN;
            b[at..at + 2].copy_from_slice(&(c.kind as u16).to_le_bytes());
            b[at + 8..at + 16].copy_from_slice(&c.offset.to_le_bytes());
            b[at + 16..at + 24].copy_from_slice(&c.len.to_le_bytes());
            b[at + 24..at + 56].copy_from_slice(&c.sha256);
        }
        debug_assert_eq!(Header::decode(&b), Ok(*self));
        Ok(b)
    }

    /// Parses the 384 header bytes. Only meaningful after the signature is checked ([`open`]).
    pub fn decode(b: &[u8; HEADER_LEN]) -> Result<Header, Error> {
        if b[0..12] != MAGIC {
            return Err(Error::BadMagic);
        }
        if u16_at(b, 12) != FORMAT {
            return Err(Error::BadFormat);
        }
        if b[15] != 0 || u32_at(b, 28) != 0 || b[TAIL_AT..].iter().any(|&x| x != 0) {
            return Err(Error::Reserved);
        }
        let count = b[14];
        if count == 0 || count as usize > MAX_COMPONENTS {
            return Err(Error::BadCount);
        }
        let mut h = Header {
            version: u64_at(b, 16),
            epoch: u32_at(b, 24),
            target: b[32..64].try_into().unwrap(),
            build: b[64..96].try_into().unwrap(),
            count,
            comps: [None; MAX_COMPONENTS],
        };
        for i in 0..MAX_COMPONENTS {
            let e = &b[COMP_AT + i * COMP_LEN..COMP_AT + (i + 1) * COMP_LEN];
            if i >= count as usize {
                if e.iter().any(|&x| x != 0) {
                    return Err(Error::Reserved);
                }
                continue;
            }
            if u16_at(e, 2) != 0 || u32_at(e, 4) != 0 {
                return Err(Error::Reserved);
            }
            let kind = Kind::from_u16(u16_at(e, 0)).ok_or(Error::BadKind)?;
            h.comps[i] = Some(Component { kind, offset: u64_at(e, 8), len: u64_at(e, 16), sha256: e[24..56].try_into().unwrap() });
        }
        h.check()?;
        Ok(h)
    }
}

/// The signed bytes inside a prefix (what the gate / HSM signs).
pub fn signed_part(prefix: &[u8; PREFIX_LEN]) -> &[u8; HEADER_LEN] {
    prefix[ENVELOPE_LEN..].try_into().unwrap()
}

/// Checks the envelope and the header of an image of `file_len` bytes against `policy`.
/// `prefix` is the first [`PREFIX_LEN`] (or more) bytes of the file. The components still have to
/// be hashed: [`ComponentHasher`] for each, or [`verify_image`] for an image in memory.
pub fn open(prefix: &[u8], file_len: u64, policy: &Policy) -> Result<Verified, Error> {
    let prefix: &[u8; PREFIX_LEN] = prefix.get(..PREFIX_LEN).ok_or(Error::Short)?.try_into().unwrap();
    let id: [u8; KEY_ID_LEN] = prefix[..KEY_ID_LEN].try_into().unwrap();
    let sig: &[u8; SIG_LEN] = prefix[KEY_ID_LEN..ENVELOPE_LEN].try_into().unwrap();
    let msg = signed_part(prefix);
    let mut known = false;
    let mut good: Option<&TrustedKey> = None;
    for k in policy.keys.iter().filter(|k| key_id(&k.key) == id) {
        known = true;
        if ed25519_ok(&k.key, msg, sig) {
            good = Some(k);
            break;
        }
    }
    let Some(key) = good else { return Err(if known { Error::BadSignature } else { Error::UnknownKey }) };
    let header = Header::decode(msg)?;
    if header.file_len() != file_len {
        return Err(Error::FileLength);
    }
    if header.target[..name_len(&header.target).unwrap()] != *policy.target {
        return Err(Error::WrongTarget);
    }
    if header.epoch < policy.min_epoch {
        return Err(Error::EpochRevoked);
    }
    if header.version < policy.min_version {
        return Err(Error::Rollback);
    }
    Ok(Verified { header, key_id: id, test_key: key.test })
}

/// Streaming check of one component: feed exactly its bytes in any chunks, then [`finish`](Self::finish).
pub struct ComponentHasher {
    want: Component,
    seen: u64,
    h: Sha256,
}

impl ComponentHasher {
    pub fn new(c: &Component) -> ComponentHasher {
        ComponentHasher { want: *c, seen: 0, h: Sha256::new() }
    }
    pub fn update(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let n = bytes.len() as u64;
        if n > self.want.len - self.seen {
            return Err(Error::LengthMismatch);
        }
        self.seen += n;
        self.h.update(bytes);
        Ok(())
    }
    pub fn finish(self) -> Result<(), Error> {
        if self.seen != self.want.len {
            return Err(Error::LengthMismatch);
        }
        if self.h.finalize()[..] != self.want.sha256 {
            return Err(Error::HashMismatch);
        }
        Ok(())
    }
}

/// Whole check of an image held in memory: envelope, header, every component's hash.
pub fn verify_image(file: &[u8], policy: &Policy) -> Result<Verified, Error> {
    let v = open(file, file.len() as u64, policy)?;
    for c in v.header.components() {
        // open() checked offset + len <= file_len == file.len()
        let bytes = &file[c.offset as usize..(c.offset + c.len) as usize];
        let mut h = ComponentHasher::new(c);
        h.update(bytes)?;
        h.finish()?;
    }
    Ok(v)
}

#[cfg(test)]
mod tests;
