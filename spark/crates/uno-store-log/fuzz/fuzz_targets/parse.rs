// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
#![no_main]
//! `cargo fuzz run parse` (M1_SPEC §18 fuzzing). Logic: `uno_store_log::fuzzing::fuzz_parse`.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    uno_store_log::fuzzing::fuzz_parse(data);
});
