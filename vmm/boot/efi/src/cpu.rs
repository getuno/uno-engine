// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! What the kernel will demand of this CPU, checked before the hand-off (docs/BOOT_DIAG.md §2). seL4 checks these
//! itself only after ExitBootServices, and then it halts with a line on a serial port the laptop does not have: a
//! dark screen. Here the same facts go to the screen and to `\uno\boot.log`, and a missing one stops the loader with
//! a sentence a person can act on.
//!
//! - local APIC mode (IA32_APIC_BASE): xAPIC → the image's `kernel`; x2APIC (EXTD, newer laptops' firmware) →
//!   `kernel-x2apic`: an xAPIC seL4 says "x2APIC enabled in BIOS but kernel does not support that" and halts;
//! - FSGSBASE (CPUID.7:EBX[0], Ivy Bridge and newer): the kernel is built with `KernelFSGSBase=inst`;
//! - XSAVE (CPUID.1:ECX[26]): the kernel's FPU mode;
//! - VT-x (the `x86_64_generic_vtx` kernel: `vtx_init()` failing fails the boot): CPUID.1:ECX[5], and
//!   IA32_FEATURE_CONTROL not locked with VMX off (the BIOS switch "Intel Virtualization Technology");
//! - an AMD CPU: the VT-x kernel cannot run (no SVM kernel in this image).
//!
//! The first three stop the loader; VT-x and AMD only warn (and wait 10 s on the screen): see [`vtx_warning`].
use crate::println;
use core::arch::x86_64::{__cpuid, __cpuid_count};
pub use uno_efi_diag::cpu::{refusal, vtx_warning, Cpu};
use uno_efi_diag::cpu::{decode_cpu, decode_family_model, APIC_EXTD};

const IA32_APIC_BASE: u32 = 0x1b;
const IA32_FEATURE_CONTROL: u32 = 0x3a;

fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { core::arch::asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) };
    ((hi as u64) << 32) | lo as u64
}

fn wrmsr(msr: u32, v: u64) {
    unsafe {
        core::arch::asm!("wrmsr", in("ecx") msr, in("eax") v as u32, in("edx") (v >> 32) as u32, options(nomem, nostack, preserves_flags))
    };
}

/// Reads the facts and prints them (one block, for the screen and the log).
pub fn facts() -> Cpu {
    let v = __cpuid(0);
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&v.ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&v.edx.to_le_bytes());
    vendor[8..12].copy_from_slice(&v.ecx.to_le_bytes());
    let intel = &vendor == b"GenuineIntel";
    let max = v.eax;
    let l1 = __cpuid(1);
    let (fam, model, stepping) = decode_family_model(l1.eax);
    let l7b = if max >= 7 { __cpuid_count(7, 0).ebx } else { 0 };
    let mut brand = [0u8; 48];
    if __cpuid(0x8000_0000).eax >= 0x8000_0004 {
        for (i, leaf) in (0x8000_0002u32..=0x8000_0004).enumerate() {
            let r = __cpuid(leaf);
            for (j, w) in [r.eax, r.ebx, r.ecx, r.edx].iter().enumerate() {
                brand[i * 16 + j * 4..i * 16 + j * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
    }
    let bn = brand.iter().position(|&b| b == 0).unwrap_or(48);
    let apic = rdmsr(IA32_APIC_BASE);
    let vmx = l1.ecx & (1 << 5) != 0;
    // IA32_FEATURE_CONTROL exists when VMX (or SMX) does; read it only then (#GP otherwise)
    let fc = if intel && vmx { rdmsr(IA32_FEATURE_CONTROL) } else { 0 };
    let c = decode_cpu(&vendor, l1.ecx, l7b, apic, fc);
    println!(
        "cpu: {} '{}' family {:#x} model {:#x} stepping {}",
        core::str::from_utf8(&vendor).unwrap_or("?"),
        core::str::from_utf8(&brand[..bn]).unwrap_or("?").trim(),
        fam,
        model,
        stepping
    );
    println!(
        "cpu: APIC base {:#x} ({}, {} mode; x2APIC {}), FSGSBASE {}, XSAVE {}, VT-x {}{}",
        apic & !0xfff,
        if c.apic_enabled { "enabled" } else { "DISABLED" },
        if c.x2apic_mode { "x2APIC" } else { "xAPIC" },
        if c.x2apic_capable { "supported" } else { "not supported" },
        yes(c.fsgsbase),
        yes(c.xsave),
        yes(vmx),
        if !vmx { "" } else if c.vmx_locked_off { " but switched off in the BIOS (IA32_FEATURE_CONTROL locked)" } else { "" }
    );
    c
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "NO" }
}

/// TEST images only (variant.conf UNO_TEST_X2APIC=1): put the APIC into x2APIC mode as newer firmware does, so a
/// rehearsal in QEMU takes the path of such a laptop. xAPIC → x2APIC is a legal transition (Intel SDM 3A §11.12.5).
pub fn test_enter_x2apic(c: &mut Cpu) {
    if c.x2apic_mode || !c.x2apic_capable || !c.apic_enabled {
        println!("test: x2APIC mode not entered (already in it, or not supported, or the APIC is disabled)");
        return;
    }
    wrmsr(IA32_APIC_BASE, rdmsr(IA32_APIC_BASE) | APIC_EXTD);
    c.x2apic_mode = rdmsr(IA32_APIC_BASE) & APIC_EXTD != 0;
    println!("test: the APIC is now in {} mode (UNO_TEST_X2APIC, as the firmware of newer laptops leaves it)", if c.x2apic_mode { "x2APIC" } else { "xAPIC (refused)" });
}
