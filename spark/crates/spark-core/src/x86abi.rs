// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! x86_64 cells: which artifacts the runtime may execute at all.
//!
//! The runtime in a cell is built for `x86_64-unknown-none`, a soft-float target: its functions
//! take `f32`/`f64` in integer registers. Code that Wasmtime compiles passes them in SSE registers.
//! The two meet only in the engine's own helpers ("libcalls") that take floats or vectors
//! (wasmtime 49.0.2, `crates/environ/src/builtin.rs`):
//!
//! | helper | compiled code calls it when the artifact was compiled |
//! |---|---|
//! | `ceil/floor/trunc/nearest` for `f32` and `f64` (scalars and vector lanes) | without SSE4.1 |
//! | `i8x16_swizzle`, `i8x16_shuffle` | without SSSE3 |
//! | `fma_f32x4`, `fma_f64x2` | without FMA **and** with deterministic relaxed SIMD — a setting the cell's engine does not have, so Wasmtime itself refuses such an artifact |
//!
//! Called from a soft-float runtime such a helper reads garbage and its answer is never looked at:
//! `floor(2.5)` was 2.5 in an x86_64 cell, silently. Wasmtime refuses to run on this target for
//! that reason unless told the condition is met (`Config::x86_float_abi_ok`, set in `wt::config`);
//! the condition — "modules loaded are compiled with enough x86 features to avoid float-related
//! hostcalls" — is what [`helpers_unused`] checks for every artifact before the engine sees it.
//! Whether the CPU has the features is the engine's own check at load (`wt::config`, by CPUID).
//!
//! The settings an artifact was compiled with are in its ELF section `.wasmtime.engine`: a version
//! header, then the postcard-encoded `Metadata` with `isa_flags: Vec<(&str, FlagValue)>`. In
//! postcard a string is its length and its bytes, `FlagValue::Bool(true)` is `02 01`. The format is
//! Wasmtime 49.0.2's; the manifest of a signed artifact pins that version.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

const ENGINE_SECTION: &[u8] = b".wasmtime.engine";

/// Compiler settings (Cranelift names) with which x86_64 code calls none of the helpers above.
/// `spark_deploy::cpu_flags` turns exactly these on.
pub const NO_HELPER_FLAGS: [&str; 4] = ["has_sse3", "has_ssse3", "has_sse41", "has_sse42"];

fn num(b: &[u8], at: usize, len: usize) -> Option<usize> {
    let mut v = [0u8; 8];
    v[..len].copy_from_slice(b.get(at..at.checked_add(len)?)?);
    usize::try_from(u64::from_le_bytes(v)).ok()
}

/// Name offset and file contents of section `i` (ELF64, little-endian).
fn section(elf: &[u8], shoff: usize, shentsize: usize, i: usize) -> Option<(usize, &[u8])> {
    let h = shoff.checked_add(i.checked_mul(shentsize)?)?;
    let (off, size) = (num(elf, h.checked_add(0x18)?, 8)?, num(elf, h.checked_add(0x20)?, 8)?);
    Some((num(elf, h, 4)?, elf.get(off..off.checked_add(size)?)?))
}

fn engine_section(elf: &[u8]) -> Option<&[u8]> {
    if elf.get(..6)? != b"\x7fELF\x02\x01" {
        return None;
    }
    let (shoff, shentsize, shnum, shstrndx) = (num(elf, 0x28, 8)?, num(elf, 0x3a, 2)?, num(elf, 0x3c, 2)?, num(elf, 0x3e, 2)?);
    let names = section(elf, shoff, shentsize, shstrndx)?.1;
    (0..shnum).find_map(|i| {
        let (name, data) = section(elf, shoff, shentsize, i)?;
        let name = names.get(name..)?;
        (name.get(..ENGINE_SECTION.len())? == ENGINE_SECTION && name.get(ENGINE_SECTION.len()) == Some(&0)).then_some(data)
    })
}

/// `Ok` if `cwasm` (a precompiled module or component) was compiled with every setting of
/// [`NO_HELPER_FLAGS`]; otherwise why not, in words for a log. Anything that does not read as such
/// an artifact is refused.
pub fn helpers_unused(cwasm: &[u8]) -> Result<(), String> {
    let Some(meta) = engine_section(cwasm) else {
        return Err("refused: no compiler settings found in the artifact (not a Wasmtime artifact for a cell?)".into());
    };
    for flag in NO_HELPER_FLAGS {
        let mut pat = Vec::with_capacity(flag.len() + 3);
        pat.push(flag.len() as u8);
        pat.extend_from_slice(flag.as_bytes());
        pat.extend_from_slice(&[2, 1]);
        if !meta.windows(pat.len()).any(|w| w == pat.as_slice()) {
            return Err(format!(
                "refused: this artifact was compiled without the CPU feature {} (compiler setting {flag}); an x86_64 cell executes only code compiled with SSE3, SSSE3, SSE4.1 and SSE4.2, because without them float rounding and byte shuffles call runtime helpers that this soft-float runtime cannot serve (the answers would be wrong). Build it with spark-deploy",
                &flag[4..]
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal ELF64 with the sections "", `name`, ".shstrtab"; `data` is the second one's contents.
    fn elf(name: &str, data: &[u8]) -> Vec<u8> {
        let mut names = Vec::from(&b"\0"[..]);
        let name_at = names.len();
        names.extend_from_slice(name.as_bytes());
        names.push(0);
        let strtab_at = names.len();
        names.extend_from_slice(b".shstrtab\0");
        let mut f = alloc::vec![0u8; 64];
        f[..6].copy_from_slice(b"\x7fELF\x02\x01");
        let data_off = f.len();
        f.extend_from_slice(data);
        let names_off = f.len();
        f.extend_from_slice(&names);
        let shoff = f.len();
        for (n, off, size) in [(0, 0, 0), (name_at, data_off, data.len()), (strtab_at, names_off, names.len())] {
            let mut h = [0u8; 64];
            h[..4].copy_from_slice(&(n as u32).to_le_bytes());
            h[0x18..0x20].copy_from_slice(&(off as u64).to_le_bytes());
            h[0x20..0x28].copy_from_slice(&(size as u64).to_le_bytes());
            f.extend_from_slice(&h);
        }
        f[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        f[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        f[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes());
        f[0x3e..0x40].copy_from_slice(&2u16.to_le_bytes());
        f
    }

    /// The engine section as Wasmtime writes it: version byte, version string, then (here) only
    /// the flags, each `(name, Bool(on))`.
    fn meta(flags: &[(&str, bool)]) -> Vec<u8> {
        let mut m = Vec::from(&b"\0\x0649.0.2\x13x86_64-unknown-none\0"[..]);
        m.push(flags.len() as u8);
        for (name, on) in flags {
            m.push(name.len() as u8);
            m.extend_from_slice(name.as_bytes());
            m.extend_from_slice(&[2, *on as u8]);
        }
        m
    }

    #[test]
    fn an_artifact_compiled_with_the_four_features_passes() {
        let all = [("has_avx", false), ("has_sse3", true), ("has_ssse3", true), ("has_sse41", true), ("has_sse42", true), ("has_popcnt", false)];
        assert_eq!(helpers_unused(&elf(".wasmtime.engine", &meta(&all))), Ok(()));
    }

    #[test]
    fn an_artifact_without_one_of_them_is_refused_by_name() {
        for missing in NO_HELPER_FLAGS {
            let off: Vec<(&str, bool)> = NO_HELPER_FLAGS.iter().map(|f| (*f, *f != missing)).collect();
            let e = helpers_unused(&elf(".wasmtime.engine", &meta(&off))).unwrap_err();
            assert!(e.contains(missing) && e.contains("refused"), "{e}");
            let absent: Vec<(&str, bool)> = NO_HELPER_FLAGS.iter().filter(|f| **f != missing).map(|f| (*f, true)).collect();
            assert!(helpers_unused(&elf(".wasmtime.engine", &meta(&absent))).unwrap_err().contains(missing));
        }
        // Plain x86_64: what `wasmtime compile --target x86_64-unknown-none` makes without CPU flags.
        assert!(helpers_unused(&elf(".wasmtime.engine", &meta(&[("has_sse3", false), ("has_sse41", false)]))).unwrap_err().contains("has_sse3"));
    }

    #[test]
    fn what_is_not_an_artifact_is_refused() {
        let all: Vec<(&str, bool)> = NO_HELPER_FLAGS.iter().map(|f| (*f, true)).collect();
        let good = elf(".wasmtime.engine", &meta(&all));
        assert!(helpers_unused(&[]).is_err() && helpers_unused(b"\0asm\x01\0\0\0").is_err());
        // The flags somewhere else than the engine section do not count.
        assert!(helpers_unused(&elf(".wasmtime.engin", &meta(&all))).is_err());
        assert!(helpers_unused(&elf(".wasmtime.engine2", &meta(&all))).is_err());
        // Cut anywhere: an error, never a panic. (The last 24 bytes are fields of the last
        // section header that nobody reads.)
        for n in 0..good.len() - 24 {
            assert!(helpers_unused(&good[..n]).is_err(), "a prefix of {n} bytes passed");
        }
        let mut bad = good.clone();
        bad[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(helpers_unused(&bad).is_err());
    }
}
