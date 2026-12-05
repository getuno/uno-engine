// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The chipset watchdog on seL4 (docs/TCO_WATCHDOG.md): the manager's I/O ports and GCS mapping
//! for the register logic of `tco.rs`, armed at start with the boot timeout, re-armed with the run
//! timeout when the serving loop starts, reloaded from that loop.
//!
//! Lines (on COM2 and the screen):
//!   MGR|INFO: watchdog TCO v2 at 0x660: armed, reset 300.0 s without a reload (boot)
//!   MGR|WARN: watchdog TCO v6 at 0x400: not armed: NO_REBOOT locked by the firmware — a hang needs the power button
//!   MGR|WARN: watchdog TCO v2 at 0x660: not armed: the chipset has it at 0x460, RCBA 0xfed1c000 — a hang needs the power button
//!   MGR|INFO: watchdog test: reloads stop after 40 s of serving
//!   MGR|INFO: watchdog test: reloads stopped, reset within 12.0 s
use crate::backend::MK_BASE_IOPORT;
use crate::cfg::{MgrConfig, NO_CHANNEL};
use crate::k;
use crate::println;
use crate::tco::{self, Due, Found, Schedule, Ver};

struct Hw {
    port: k::Cptr,
    base: u16,
    gcs: *mut u32,
}

impl tco::Io for Hw {
    fn in16(&mut self, off: u16) -> Option<u16> {
        k::ioport_in16(self.port, self.base + off).ok()
    }
    fn out16(&mut self, off: u16, v: u16) -> Option<()> {
        k::ioport_out16(self.port, self.base + off, v).ok()
    }
    fn gcs_read(&mut self) -> Option<u32> {
        if self.gcs.is_null() {
            return None;
        }
        // SAFETY: cfg::validate checked the mapping is page aligned; meta.py maps the page RCBA+0x3000
        // uncached at tco_gcs_vaddr for the life of the system; GCS is at +0x410, 4-byte aligned.
        Some(unsafe { core::ptr::read_volatile(self.gcs) })
    }
    fn gcs_write(&mut self, v: u32) -> Option<()> {
        if self.gcs.is_null() {
            return None;
        }
        // SAFETY: as in gcs_read.
        unsafe { core::ptr::write_volatile(self.gcs, v) };
        Some(())
    }
}

struct Dog {
    hw: Hw,
    ver: Ver,
    reset_after_ms: u64,
    sched: Option<Schedule>,
}

// the manager is one thread (Cargo.toml: sel4 "single-threaded"): nothing else touches it
static mut DOG: Option<Dog> = None;

fn dog() -> &'static mut Option<Dog> {
    // SAFETY: one thread, and no reference to it outlives a call of this module.
    unsafe { &mut *core::ptr::addr_of_mut!(DOG) }
}

fn ver_n(v: Ver) -> u32 {
    match v {
        Ver::V2 => 2,
        Ver::V6 => 6,
    }
}

fn arm(d: &mut Dog, timeout_s: u64, what: &str) -> bool {
    match tco::arm(&mut d.hw, d.ver, timeout_s) {
        Ok(a) => {
            d.reset_after_ms = a.reset_after_ms;
            println!(
                "MGR|INFO: watchdog TCO v{} at {:#x}: armed, reset {}.{} s without a reload ({}){}",
                ver_n(d.ver),
                d.hw.base,
                a.reset_after_ms / 1000,
                a.reset_after_ms % 1000 / 100,
                what,
                if a.prev_by_watchdog { "; SECOND_TO_STS was set" } else { "" }
            );
            true
        }
        Err(e) => {
            println!(
                "MGR|WARN: watchdog TCO v{} at {:#x}: not armed: {} — a hang needs the power button",
                ver_n(d.ver),
                d.hw.base,
                e.as_str()
            );
            false
        }
    }
}

/// At start, before anything that can hang: arm with the boot timeout. Nothing in the build: a line.
pub fn boot(cfg: &MgrConfig) {
    if cfg.tco_ioport == NO_CHANNEL {
        println!("MGR|INFO: watchdog: none in this build");
        return;
    }
    // validate() checked: version known, base 32-aligned below 64 Ki, GCS page for version 2
    let Some(ver) = Ver::from_u64(cfg.tco_ver) else { return };
    let gcs = if ver == Ver::V2 { (cfg.tco_gcs_vaddr + (tco::GCS_OFF & 0xfff)) as *mut u32 } else { core::ptr::null_mut() };
    let mut d = Dog { hw: Hw { port: MK_BASE_IOPORT + cfg.tco_ioport, base: cfg.tco_base as u16, gcs }, ver, reset_after_ms: 0, sched: None };
    if let Err(why) = chipset_agrees(cfg, ver) {
        println!(
            "MGR|WARN: watchdog TCO v{} at {:#x}: not armed: {} — a hang needs the power button",
            ver_n(ver),
            cfg.tco_base,
            why
        );
        return;
    }
    if arm(&mut d, cfg.tco_boot_s, "boot") {
        *dog() = Some(d);
    }
}

/// A dword of PCI configuration space through the manager's 0xCF8/0xCFC ports (`u32::MAX`: no access).
fn pci_read32(cfg: &MgrConfig, bdf: u16, off: u8) -> u32 {
    let port = MK_BASE_IOPORT + cfg.cfg_ioport;
    let a = 0x8000_0000 | u32::from(bdf) << 8 | u32::from(off & 0xFC);
    if k::ioport_out32(port, 0xCF8, a).is_err() {
        return u32::MAX;
    }
    k::ioport_in32(port, 0xCFC).unwrap_or(u32::MAX)
}

/// Before touching a port or GCS: the chipset itself must place the TCO (and for version 2 RCBA)
/// where the build says. A wrong inventory then costs a line on screen, not a write into some other
/// device. The line carries what the chipset says, so one boot gives the inventory its numbers.
fn chipset_agrees(cfg: &MgrConfig, ver: Ver) -> Result<(), &'static str> {
    if cfg.cfg_ioport == NO_CHANNEL {
        return Err("no PCI config access in this build to check the chipset");
    }
    let found = match ver {
        Ver::V2 => tco::found_v2(
            pci_read32(cfg, tco::LPC_BDF, tco::LPC_PMBASE),
            pci_read32(cfg, tco::LPC_BDF, tco::LPC_RCBA),
        ),
        Ver::V6 => tco::found_v6(
            pci_read32(cfg, tco::SMBUS_BDF, tco::SMBUS_TCOBASE),
            pci_read32(cfg, tco::SMBUS_BDF, tco::SMBUS_TCOCTL),
        ),
    };
    match found {
        Found::At { base, rcba } if u64::from(base) == cfg.tco_base && rcba == cfg.tco_rcba => Ok(()),
        Found::At { base, rcba } => {
            println!("MGR|INFO: watchdog: the chipset has TCO v{} at {:#x}, RCBA {:#x}", ver_n(ver), base, rcba);
            Err("the build's base or RCBA differs from the chipset's (line above)")
        }
        Found::NoBase => Err("the firmware left the TCO I/O range unset"),
        Found::RcbaOff => Err("RCBA is off in the firmware (no NO_REBOOT bit)"),
        Found::BaseOff => Err("TCO_BASE_EN is off in the firmware"),
    }
}

/// The serving loop starts: re-arm with the run timeout and start reloading.
pub fn serving(cfg: &MgrConfig, now_ns: u64) {
    let Some(d) = dog().as_mut() else { return };
    if !arm(d, cfg.tco_run_s, "serving") {
        *dog() = None;
        return;
    }
    let a = tco::Armed { ticks: 0, reset_after_ms: d.reset_after_ms, prev_by_watchdog: false };
    d.sched = Some(Schedule::new(now_ns, &a, cfg.tco_stop_s));
    if cfg.tco_stop_s != 0 {
        println!("MGR|INFO: watchdog test: reloads stop after {} s of serving", cfg.tco_stop_s);
    }
}

/// From the serving loop: reload when due. Returns the loop's next wake-up for it (`u64::MAX`: none).
pub fn tick(now_ns: u64) -> u64 {
    let Some(d) = dog().as_mut() else { return u64::MAX };
    let Some(s) = d.sched.as_mut() else { return u64::MAX };
    match s.due(now_ns) {
        Due::Kick => {
            if tco::kick(&mut d.hw).is_none() {
                println!("MGR|WARN: watchdog: reload failed");
            }
        }
        Due::Stop => println!(
            "MGR|INFO: watchdog test: reloads stopped, reset within {}.{} s",
            d.reset_after_ms / 1000,
            d.reset_after_ms % 1000 / 100
        ),
        Due::No => {}
    }
    s.next()
}
