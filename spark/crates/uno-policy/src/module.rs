// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The wasm module's exports (feature `module`), ABI version 1. The host (the guardian PD's
//! Wasmtime) owns the calls; all buffers live in the module's memory:
//!
//! - `uno_policy_abi() -> u32` — 1;
//! - `uno_policy_alloc(len) -> ptr` / `uno_policy_free(ptr, len)` — buffers for requests and
//!   replies;
//! - `uno_policy_init(ptr, len) -> u32` — the tickets' root public key (hex ed25519, as
//!   `FND_ROOT_PUBKEY`): 0 ok, 1 bad key. One instance = one root (one per space in the PD);
//! - `uno_policy_call(ptr, len) -> u64` — one `wire` request (JSON) → the reply, as
//!   `ptr << 32 | len`; the host reads it and frees it with `uno_policy_free`. 0: not initialised.
//!
//! The module needs WASI only for randomness (`attenuate` signs a new block with a fresh key)
//! and the clock Biscuit's authorizer limits use.

use std::cell::RefCell;

use crate::{NativePolicy, dispatch, ticket};

thread_local! {
    static POLICY: RefCell<Option<NativePolicy>> = const { RefCell::new(None) };
}

fn leak(v: Vec<u8>) -> (u32, u32) {
    let b = v.into_boxed_slice();
    let len = b.len() as u32;
    (Box::into_raw(b) as *mut u8 as u32, len)
}

#[unsafe(no_mangle)]
pub extern "C" fn uno_policy_abi() -> u32 {
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn uno_policy_alloc(len: u32) -> u32 {
    leak(vec![0u8; len as usize]).0
}

/// # Safety
/// `ptr, len` must come from `uno_policy_alloc` or a `uno_policy_call` reply, freed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uno_policy_free(ptr: u32, len: u32) {
    if ptr != 0 {
        drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr as *mut u8, len as usize)) });
    }
}

fn input<'a>(ptr: u32, len: u32) -> &'a [u8] {
    if ptr == 0 || len == 0 {
        return &[];
    }
    // SAFETY: the host wrote `len` bytes at `ptr` (a buffer from `uno_policy_alloc`).
    unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) }
}

#[unsafe(no_mangle)]
pub extern "C" fn uno_policy_init(ptr: u32, len: u32) -> u32 {
    let Ok(hex) = std::str::from_utf8(input(ptr, len)) else { return 1 };
    match ticket::parse_public_key(hex) {
        Ok(root) => {
            POLICY.with(|p| *p.borrow_mut() = Some(NativePolicy::new(root)));
            0
        }
        Err(_) => 1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn uno_policy_call(ptr: u32, len: u32) -> u64 {
    let req = input(ptr, len);
    let out = POLICY.with(|p| p.borrow().as_ref().map(|p| dispatch(p, req)));
    match out {
        Some(v) => {
            let (p, l) = leak(v);
            ((p as u64) << 32) | l as u64
        }
        None => 0,
    }
}
