// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure CPUID/MSR decoding and decision logic for `boot/efi/src/cpu.rs` (docs/BOOT_DIAG.md §2).

pub const APIC_EN: u64 = 1 << 11;
pub const APIC_EXTD: u64 = 1 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cpu {
    pub intel: bool,
    pub x2apic_mode: bool,
    pub x2apic_capable: bool,
    pub apic_enabled: bool,
    pub fsgsbase: bool,
    pub xsave: bool,
    pub vmx: bool,
    /// IA32_FEATURE_CONTROL locked with VMX outside SMX off: the BIOS switched VT-x off.
    pub vmx_locked_off: bool,
}

/// Decodes (family, model, stepping) from CPUID leaf 1 EAX (exact formula of `cpu.rs::facts`).
pub const fn decode_family_model(leaf1_eax: u32) -> (u32, u32, u32) {
    let base_fam = (leaf1_eax >> 8) & 0xf;
    let fam = base_fam + if base_fam == 0xf { (leaf1_eax >> 20) & 0xff } else { 0 };
    let base_model = (leaf1_eax >> 4) & 0xf;
    let model = base_model | if base_fam == 6 || base_fam == 0xf { ((leaf1_eax >> 16) & 0xf) << 4 } else { 0 };
    let stepping = leaf1_eax & 0xf;
    (fam, model, stepping)
}

/// Decodes CPUID/MSR register values into [`Cpu`] (exact bit logic of `cpu.rs::facts`).
/// `feature_control` is only meaningful when `vendor == b"GenuineIntel"` and VMX bit is set.
pub fn decode_cpu(
    vendor: &[u8; 12],
    leaf1_ecx: u32,
    leaf7_ebx: u32,
    apic_base: u64,
    feature_control: u64,
) -> Cpu {
    let intel = vendor == b"GenuineIntel";
    let vmx = leaf1_ecx & (1 << 5) != 0;
    let fc = if intel && vmx { feature_control } else { 0 };
    Cpu {
        intel,
        x2apic_mode: apic_base & APIC_EXTD != 0,
        x2apic_capable: leaf1_ecx & (1 << 21) != 0,
        apic_enabled: apic_base & APIC_EN != 0,
        fsgsbase: leaf7_ebx & 1 != 0,
        xsave: leaf1_ecx & (1 << 26) != 0,
        vmx,
        vmx_locked_off: vmx && fc & 1 != 0 && fc & (1 << 2) == 0,
    }
}

/// What certainly stops the kernel on this CPU, as a sentence for the screen; `None`: it can start.
pub fn refusal(c: &Cpu) -> Option<&'static str> {
    if !c.apic_enabled {
        return Some("the firmware left the local APIC disabled");
    }
    if !c.fsgsbase {
        return Some("this processor is too old for the system (no FSGSBASE: Intel Core 2nd generation or older)");
    }
    if !c.xsave {
        return Some("this processor has no XSAVE, which the system needs");
    }
    None
}

/// What stops a VT-x kernel (every system this loader boots on laptops today: `x86_64_generic_vtx`). Said, not
/// enforced: the loader cannot tell the kernel's configuration, and an SVM kernel would run on AMD.
pub fn vtx_warning(c: &Cpu) -> Option<&'static str> {
    if !c.intel {
        return Some("not an Intel processor: the system's kernel needs Intel VT-x and will most likely stop");
    }
    if !c.vmx {
        return Some("this processor has no VT-x: the system's kernel will most likely stop");
    }
    if c.vmx_locked_off {
        return Some("virtualization (Intel VT-x) is switched off in the BIOS: switch on 'Intel Virtualization Technology'");
    }
    None
}

/// Kernel selection decision matching `boot/efi/src/main.rs` and `docs/BOOT_DIAG.md` §2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelChoice {
    XApic,
    X2Apic,
    MissingX2Apic,
}

pub const fn choose_kernel(c: &Cpu, has_x2apic_kernel: bool) -> KernelChoice {
    if c.x2apic_mode {
        if has_x2apic_kernel { KernelChoice::X2Apic } else { KernelChoice::MissingX2Apic }
    } else {
        KernelChoice::XApic
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTEL: [u8; 12] = *b"GenuineIntel";
    const AMD: [u8; 12] = *b"AuthenticAMD";
    const ECX_ALL: u32 = (1 << 5) | (1 << 21) | (1 << 26); // VMX + x2APIC + XSAVE
    const EBX_FSGS: u32 = 1;
    const APIC_XAPIC: u64 = 0xfee0_0000 | APIC_EN;
    const APIC_X2: u64 = 0xfee0_0000 | APIC_EN | APIC_EXTD;
    const FC_LOCKED_ON: u64 = 1 | (1 << 2);  // Lock=1, VMX outside SMX=1
    const FC_LOCKED_OFF: u64 = 1;            // Lock=1, VMX outside SMX=0
    const FC_UNLOCKED_OFF: u64 = 0;          // Lock=0 (not locked off)

    #[test]
    fn clean_intel_xapic_and_x2apic_boot_without_refusal_or_warning() {
        let xapic = decode_cpu(&INTEL, ECX_ALL, EBX_FSGS, APIC_XAPIC, FC_LOCKED_ON);
        assert_eq!(refusal(&xapic), None);
        assert_eq!(vtx_warning(&xapic), None);
        assert!(!xapic.x2apic_mode);
        assert_eq!(choose_kernel(&xapic, false), KernelChoice::XApic);
        assert_eq!(choose_kernel(&xapic, true), KernelChoice::XApic);

        let x2 = decode_cpu(&INTEL, ECX_ALL, EBX_FSGS, APIC_X2, FC_LOCKED_ON);
        assert_eq!(refusal(&x2), None);
        assert_eq!(vtx_warning(&x2), None);
        assert!(x2.x2apic_mode);
        assert_eq!(choose_kernel(&x2, true), KernelChoice::X2Apic);
        assert_eq!(choose_kernel(&x2, false), KernelChoice::MissingX2Apic);
    }

    #[test]
    fn refusal_table_and_precedence() {
        // APIC disabled stops first even if FSGSBASE and XSAVE are also missing
        let no_apic = decode_cpu(&INTEL, 0, 0, 0xfee0_0000, 0);
        assert!(refusal(&no_apic).unwrap().contains("APIC disabled"));

        // No FSGSBASE (e.g., Sandy Bridge / Core 2nd gen) stops before XSAVE check
        let no_fsgs = decode_cpu(&INTEL, 1 << 5, 0, APIC_XAPIC, FC_LOCKED_ON);
        assert!(refusal(&no_fsgs).unwrap().contains("FSGSBASE"));

        // Has APIC + FSGSBASE, missing XSAVE -> stops with XSAVE message
        let no_xsave = decode_cpu(&INTEL, 1 << 5, EBX_FSGS, APIC_XAPIC, FC_LOCKED_ON);
        assert!(refusal(&no_xsave).unwrap().contains("XSAVE"));
    }

    #[test]
    fn vtx_warning_table_for_amd_no_vmx_and_bios_locked_off() {
        // AMD CPU: passes refusal (if APIC+FSGSBASE+XSAVE present), triggers non-Intel warning
        let amd = decode_cpu(&AMD, 1 << 26, EBX_FSGS, APIC_XAPIC, FC_LOCKED_OFF);
        assert_eq!(refusal(&amd), None);
        assert!(!amd.vmx_locked_off); // FC ignored on non-Intel
        assert!(vtx_warning(&amd).unwrap().contains("not an Intel processor"));

        // Intel without VMX bit
        let no_vmx = decode_cpu(&INTEL, 1 << 26, EBX_FSGS, APIC_XAPIC, FC_LOCKED_OFF);
        assert_eq!(refusal(&no_vmx), None);
        assert!(vtx_warning(&no_vmx).unwrap().contains("no VT-x"));

        // Intel with VMX bit, IA32_FEATURE_CONTROL locked with VMX off
        let locked_off = decode_cpu(&INTEL, ECX_ALL, EBX_FSGS, APIC_XAPIC, FC_LOCKED_OFF);
        assert_eq!(refusal(&locked_off), None);
        assert!(locked_off.vmx_locked_off);
        assert!(vtx_warning(&locked_off).unwrap().contains("switched off in the BIOS"));

        // Intel with VMX bit, IA32_FEATURE_CONTROL unlocked -> NOT locked off, no warning
        let unlocked = decode_cpu(&INTEL, ECX_ALL, EBX_FSGS, APIC_XAPIC, FC_UNLOCKED_OFF);
        assert!(!unlocked.vmx_locked_off);
        assert_eq!(vtx_warning(&unlocked), None);
    }

    #[test]
    fn family_model_stepping_decoding() {
        // Broadwell-EP: family 6, model 0x4f, stepping 1 -> EAX = 0x0004_06f1
        assert_eq!(decode_family_model(0x0004_06f1), (6, 0x4f, 1));
        // AMD Zen 4: base family 0xf + ext family 0xa = 0x19, ext model 6 << 4 | 1 = 0x61, stepping 2
        assert_eq!(decode_family_model(0x00a6_0f12), (0x19, 0x61, 2));
        // Older family 5 (base_fam != 6 and != 0xf): ext model ignored
        assert_eq!(decode_family_model(0x0003_0524), (5, 2, 4));
    }
}
