// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The §18 write fault bench. `cargo run --release -p uno-store-log --features std --example
//! faultbench -- [runs=10000] [seed=0x5EED0000] [flip_percent=30]`.

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let runs = a.get(1).and_then(|v| v.parse().ok()).unwrap_or(10_000u64);
    let seed = a.get(2).and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok()).unwrap_or(0x5EED_0000);
    let flips = a.get(3).and_then(|v| v.parse().ok()).unwrap_or(30u64);
    let t = std::time::Instant::now();
    let st = uno_store_log::faultbench::run(seed, runs, flips);
    println!("{st:#?}");
    println!("elapsed {:.1} s, failures {}", t.elapsed().as_secs_f64(), st.failures());
    if st.failures() != 0 {
        std::process::exit(1);
    }
}
