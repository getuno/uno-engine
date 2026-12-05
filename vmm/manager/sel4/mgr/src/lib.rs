// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-vmm VM manager: a Microkit protection domain that creates and destroys VM cells at run
//! time from the untyped memory, ASID pool and SchedControl capability the system description
//! gives it (Spark's "cells" patch of the Microkit tool). Design: docs/M1_BACKEND_DESIGN.md.
//!
//! The C runtime is libmicrokit (entry point, IPC buffer, the symbols the Microkit tool patches);
//! `init()` never returns: the manager runs its own receive loop on its own endpoint, where the
//! calls and faults of its cells and the notifications of its static channels all arrive.
#![no_std]

mod backend;
mod blk;
mod cellcfg;
mod cfg;
pub mod dbg;
#[allow(dead_code)]
mod gpt;
mod image;
#[cfg(feature = "ab")]
mod install;
mod k;
mod kbd;
mod kbdline;
mod lazy;
mod rtc;
mod selftest;
mod server;
mod snaprep;
mod svm;
mod tco;
mod watchdog;
mod vmmcall;
mod svc;
mod tsccal;
mod ucon;

extern "C" {
    /// libmicrokit: address of this thread's IPC buffer (the top page of every PD and cell).
    static mut __sel4_ipc_buffer: *mut sel4::IpcBuffer;
}

fn run(ipc_buffer: u64) -> Result<(), vm_model::BackendError> {
    let Some(cfg) = cfg::get() else {
        println!("MGR|FAIL: no valid .mgr_config in this image");
        return Err(vm_model::BackendError(backend::ERR_CONFIG));
    };
    // first, before anything that can hang (docs/TCO_WATCHDOG.md)
    watchdog::boot(&cfg);
    selftest::run(cfg, ipc_buffer)
}

#[no_mangle]
pub extern "C" fn init() {
    // SAFETY: libmicrokit set the pointer to this thread's IPC buffer before calling init();
    // the manager has one thread and this is the only reference made to the buffer.
    let ipc_buffer = unsafe {
        let p = core::ptr::read(core::ptr::addr_of!(__sel4_ipc_buffer));
        sel4::set_ipc_buffer(&mut *p);
        p as u64
    };
    println!("MGR|INFO: uno VM manager starting (x86_64, seL4 MCS)");
    match run(ipc_buffer) {
        Ok(()) => println!("MGR|INFO: done"),
        Err(e) => println!("MGR|FAIL: backend error {:#x}", e.0),
    }
    // Nothing left to serve in this build: wait forever.
    loop {
        let _ = k::recv(1, backend::MK_REPLY);
    }
}

#[no_mangle]
pub extern "C" fn notified(_ch: u32) {}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("MGR|PANIC: {}", info);
    loop {
        // SAFETY: a deliberate fault at address 0: the monitor reports the manager's death.
        unsafe { core::ptr::write_volatile(core::ptr::null_mut::<u64>(), 0) };
    }
}
