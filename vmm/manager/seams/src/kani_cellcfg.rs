// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! X2 of docs/FFI_SEAMS_1110.md, the TSC words (docs/TSC_FROM_MANAGER.md, docs/TSC_TOLERANCE.md): what the
//! manager (Rust, sel4/mgr/src/cellcfg.rs) writes into `.cell_config`, which the cell's VMM (C, another PD:
//! manager/sys/cell.h) reads at `tsc_hz` 224 and `tsc_tol_ppm` 232. The checks are plain functions: the
//! Kani harnesses (`proofs`, below) call them on every input, the host tests on a few
//! (`cargo test -p uno-seams cellcfg`). formal/kani/QUEUE_KANI3.md has the commands.
//!
//! What the Rust side does about the values: it checks nothing for `tsc_hz` (any u64, 0 = not known; the
//! reader, libvmm 0011 `tsc_set_host_hz`, takes only 100 MHz..20 GHz and measures otherwise), and
//! `tsc_tol_ppm` is `tsccal::tol_ppm` of the build's setting: 0 or 1..=`TOL_PPM_MAX`, or the build fails
//! (the VMM cuts to the same maximum, s1_tsc_set_tolerance_ppm). That is what is proved, no more.
use super::cellcfg::{
    put_config, put_words, tsc_hz_word, CellConfig, CELL_CONFIG_SECTION, CFG_TSC_HZ, CFG_TSC_TOL_PPM,
};
use super::tsccal::{tol_ppm, TOL_PPM_MAX};

/// `CellConfig` as words (it is repr(C) and made only of u64: 240 bytes, cellcfg.rs asserts it).
pub const WORDS: usize = core::mem::size_of::<CellConfig>() / 8;
/// `.cell_config` as words: 256 bytes.
pub const SECTION_WORDS: usize = CELL_CONFIG_SECTION / 8;
const HZ_W: usize = CFG_TSC_HZ as usize / 8;
const TOL_W: usize = CFG_TSC_TOL_PPM as usize / 8;
const _: () = assert!(WORDS == 30 && SECTION_WORDS == 32 && HZ_W == 28 && TOL_W == 29);
const _: () = assert!(core::mem::size_of::<CellConfig>() == WORDS * 8);

/// The image's `.cell_config`: exactly 256 bytes, 64-byte aligned as cell.ld places it. Under Kani a write
/// past its end is a failed pointer check, so "the writes stay inside the section" is proved, not assumed.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct Section(pub [u64; SECTION_WORDS]);

impl Section {
    fn base(&mut self) -> *mut u8 {
        self.0.as_mut_ptr().cast::<u8>()
    }
    /// Byte `i` as the VMM (C, little-endian x86_64) sees it.
    fn byte(&self, i: usize) -> u8 {
        // SAFETY: `i` < 256 (the callers' indexes), the array is 256 bytes, u8 has no alignment.
        unsafe { *self.0.as_ptr().cast::<u8>().add(i) }
    }
}

pub fn config(words: [u64; WORDS]) -> CellConfig {
    // SAFETY: CellConfig is repr(C), WORDS u64 and nothing else (sizes asserted above and in cellcfg.rs).
    unsafe { core::mem::transmute::<[u64; WORDS], CellConfig>(words) }
}

/// CREATE (`put_config`), for any configuration, any `tsc_hz` and `tsc_tol_ppm`, and whatever the image's
/// file had in `.cell_config`: bytes 224..232 are `hz` and 232..240 `tol`, little-endian; bytes 0..224 are
/// the other fields in their order and the same as with both TSC words 0 (the old manager's config, which
/// had zeros there: an image's own bytes); bytes 240..256 (the section's padding) keep the file's bytes.
pub fn create_tsc_layout(words: [u64; WORDS], hz: u64, tol: u64, file: [u64; SECTION_WORDS]) {
    let zero = CellConfig { tsc_hz: 0, tsc_tol_ppm: 0, ..config(words) };
    let (mut a, mut z) = (Section(file), Section(file));
    // SAFETY: both sections are 256 bytes, 64-byte aligned.
    unsafe {
        put_config(a.base(), CellConfig { tsc_hz: hz, tsc_tol_ppm: tol, ..zero });
        put_config(z.base(), zero);
    }
    for k in 0..SECTION_WORDS {
        match k {
            HZ_W => assert!(a.0[k] == hz && z.0[k] == 0),
            TOL_W => assert!(a.0[k] == tol && z.0[k] == 0),
            WORDS.. => assert!(a.0[k] == file[k] && z.0[k] == file[k], "the padding past the struct is not written"),
            _ => assert!(a.0[k] == words[k] && z.0[k] == words[k], "the other fields, unchanged, where cell.h has them"),
        }
    }
    let (h, t) = (hz.to_le_bytes(), tol.to_le_bytes());
    for i in 0..8 {
        assert!(a.byte(CFG_TSC_HZ as usize + i) == h[i] && a.byte(CFG_TSC_TOL_PPM as usize + i) == t[i]);
    }
}

/// `set_tsc_hz` on a cell already built (`put_words(&[tsc_hz_word(hz)])`), for any `hz`: (1) the word is
/// `(224, hz)`, inside the struct, 8-byte aligned, the value as given (no range check, 0 included); (2) on
/// any section contents it changes bytes 224..232 to `hz` little-endian and nothing else; (3) CREATE with
/// `tsc_hz` 0 and then this word gives the same 256 bytes as CREATE with `tsc_hz` = `hz` (the service VM's
/// cell, built before the calibration, ends up with the configuration a later cell gets).
pub fn set_tsc_hz_word(words: [u64; WORDS], hz: u64, file: [u64; SECTION_WORDS]) {
    let (off, val) = tsc_hz_word(hz);
    assert!(off == CFG_TSC_HZ && off % 8 == 0 && off as usize + 8 <= core::mem::size_of::<CellConfig>());
    assert!(val == hz);
    let mut w = Section(file);
    // SAFETY: 256 bytes, 64-byte aligned; the offset is checked just above.
    unsafe { put_words(w.base(), &[tsc_hz_word(hz)]) };
    for k in 0..SECTION_WORDS {
        assert!(w.0[k] == if k == HZ_W { hz } else { file[k] });
    }
    let h = hz.to_le_bytes();
    for i in 0..8 {
        assert!(w.byte(CFG_TSC_HZ as usize + i) == h[i]);
    }
    let early = CellConfig { tsc_hz: 0, ..config(words) };
    let (mut a, mut b) = (Section(file), Section(file));
    // SAFETY: as above.
    unsafe {
        put_config(a.base(), early);
        put_words(a.base(), &[tsc_hz_word(hz)]);
        put_config(b.base(), CellConfig { tsc_hz: hz, ..early });
    }
    for k in 0..SECTION_WORDS {
        assert!(a.0[k] == b.0[k]);
    }
}

/// The decimal value of `b` if it is digits only (any length, so no overflow: `None` past u64).
pub fn decimal(b: &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for &d in b {
        if !d.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(d - b'0'))?;
    }
    Some(v)
}

/// What `tol_ppm` must accept: digits only (empty included) worth at most `TOL_PPM_MAX`.
pub fn tol_setting_ok(b: &[u8]) -> bool {
    matches!(decimal(b), Some(v) if v <= TOL_PPM_MAX)
}

/// `tol_ppm` on a setting it accepts: the decimal value, at most `TOL_PPM_MAX`; "" and "0" give 0 (the VMM's
/// default), as does no setting at all. `s` is ASCII (the caller's; ASCII is valid UTF-8).
pub fn tol_accepted(s: &str) {
    assert!(tol_ppm(None) == 0);
    let want = decimal(s.as_bytes()).unwrap();
    let got = tol_ppm(Some(s));
    assert!(got == want && got <= TOL_PPM_MAX);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(seed: u64) -> [u64; WORDS] {
        core::array::from_fn(|k| seed.wrapping_mul(k as u64 + 1) ^ 0x5555_aaaa_0000_ffff)
    }

    #[test]
    fn cellcfg_create_and_set_tsc_on_some_inputs() {
        let file: [u64; SECTION_WORDS] = core::array::from_fn(|k| 0x0101_0101_0101_0101 * k as u64);
        for (hz, tol) in [(0, 0), (4_469_249_241, 500), (u64::MAX, u64::MAX), (99_999_999, 100_001), (20_000_000_001, 1)] {
            create_tsc_layout(words(hz | 1), hz, tol, file);
            set_tsc_hz_word(words(tol | 1), hz, file);
            set_tsc_hz_word(words(7), hz, [0; SECTION_WORDS]);
        }
    }

    #[test]
    fn cellcfg_tol_settings() {
        for s in ["", "0", "000", "1", "500", "10000", "099999", "100000", "0100000"] {
            assert!(tol_setting_ok(s.as_bytes()), "{s}");
            tol_accepted(s);
        }
        for s in ["100001", "1%", "-5", " 5", "0x10", "9999999", "99999999999999999999999"] {
            assert!(!tol_setting_ok(s.as_bytes()), "{s}");
            assert!(std::panic::catch_unwind(|| tol_ppm(Some(s))).is_err(), "{s}");
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Unwinding: the 32-word loops (33), `put_words` over one word, 8-byte loops.
    #[kani::proof]
    #[kani::unwind(33)]
    fn cellcfg_create_tsc_layout() {
        create_tsc_layout(kani::any(), kani::any(), kani::any(), kani::any());
    }

    #[kani::proof]
    #[kani::unwind(33)]
    fn cellcfg_set_tsc_hz_word() {
        set_tsc_hz_word(kani::any(), kani::any(), kani::any());
    }

    /// Settings of up to `LEN` ASCII bytes.
    const LEN: usize = 7;

    fn setting() -> &'static str {
        let b: &'static mut [u8; LEN] = Box::leak(Box::new(kani::any()));
        let n: usize = kani::any();
        kani::assume(n <= LEN);
        for &c in b.iter() {
            kani::assume(c < 0x80);
        }
        // SAFETY: ASCII only (assumed just above), which is valid UTF-8.
        unsafe { core::str::from_utf8_unchecked(&b[..n]) }
    }

    /// Every setting up to 7 ASCII bytes that is digits worth at most 100000 (with leading zeros, empty):
    /// `tol_ppm` returns exactly its value, without a panic or an overflow; no setting: 0.
    #[kani::proof]
    #[kani::unwind(9)]
    fn tsc_tol_ppm_accepted() {
        let s = setting();
        kani::assume(tol_setting_ok(s.as_bytes()));
        tol_accepted(s);
    }

    /// Every other setting up to 7 ASCII bytes (a non-digit anywhere, or a value above 100000): `tol_ppm`
    /// panics (in the const of backend.rs: the build fails), and only by its own asserts, never by an
    /// overflow. The `cover!` is the proof that no such setting returns: Kani must report it UNSATISFIABLE.
    #[kani::proof]
    #[kani::should_panic]
    #[kani::unwind(9)]
    fn tsc_tol_ppm_rejected() {
        let s = setting();
        kani::assume(!tol_setting_ok(s.as_bytes()));
        let v = tol_ppm(Some(s));
        kani::cover!(true, "tol_ppm returned on a setting it must refuse");
        let _ = v;
    }
}
