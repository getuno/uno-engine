// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! `spark` ABI v1 imports (sdk/rust/src/lib.rs `sys`) as stubs answering `internal` (-9).
#![no_std]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

macro_rules! stub {
    ($($name:literal $f:ident ($($a:ident: $t:ty),*) $(-> $r:ty)?;)*) => {$(
        #[unsafe(export_name = $name)]
        pub extern "C" fn $f($(_: $t),*) $(-> $r)? { $(return -9 as $r;)? }
    )*};
}

stub! {
    "log" log(a: u32, b: u32, c: u32);
    "buf_len" buf_len(a: u32) -> i64;
    "buf_read" buf_read(a: u32, b: u32, c: u32, d: u32) -> i64;
    "buf_drop" buf_drop(a: u32);
    "req_head" req_head() -> i64;
    "req_body" req_body() -> i64;
    "respond" respond(a: u32, b: u32, c: u32, d: u32) -> i64;
    "kv_get" kv_get(a: u32, b: u32, c: u32, d: u32) -> i64;
    "kv_put" kv_put(a: u32, b: u32, c: u32, d: u32, e: u32, f: u32, g: u32, h: u32) -> i64;
    "kv_delete" kv_delete(a: u32, b: u32, c: u32, d: u32) -> i64;
    "kv_list" kv_list(a: u32, b: u32, c: u32, d: u32) -> i64;
    "kv_incr" kv_incr(a: u32, b: u32, c: u32, d: u32, e: i64, f: u32) -> i64;
    "storage_get" storage_get(a: u32, b: u32) -> i64;
    "storage_put" storage_put(a: u32, b: u32, c: u32, d: u32, e: u32, f: u32) -> i64;
    "storage_delete" storage_delete(a: u32, b: u32) -> i64;
    "storage_list" storage_list(a: u32, b: u32) -> i64;
    "storage_url" storage_url(a: u32, b: u32, c: u32, d: u32) -> i64;
    "db_query" db_query(a: u32, b: u32, c: u32, d: u32, e: u32, f: u32) -> i64;
    "db_batch" db_batch(a: u32, b: u32, c: u32, d: u32) -> i64;
    "ai_chat" ai_chat(a: u32, b: u32) -> i64;
    "fetch" fetch(a: u32, b: u32, c: u32, d: u32, e: u32) -> i64;
    "env_get" env_get(a: u32, b: u32) -> i64;
    "secret_eq" secret_eq(a: u32, b: u32, c: u32, d: u32) -> i64;
    "secret_hmac" secret_hmac(a: u32, b: u32, c: u32, d: u32, e: u32, f: u32) -> i64;
}
