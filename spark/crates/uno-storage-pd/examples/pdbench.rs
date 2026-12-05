// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `cargo run --release -p uno-storage-pd --features std --example pdbench -- [runs] [seed] [flip%]`
//! The §18 fault bench through the Storage PD (Guardian link → fnd-log → PD → sDDF queues →
//! mock driver → FaultyBlockDevice).

fn main() {
    let a: Vec<u64> = std::env::args().skip(1).map(|s| s.parse().expect("number")).collect();
    let runs = a.first().copied().unwrap_or(10_000);
    let seed = a.get(1).copied().unwrap_or(1);
    let flip = a.get(2).copied().unwrap_or(10);
    let t = std::time::Instant::now();
    let st = uno_storage_pd::pdbench::run(seed, runs, flip);
    println!("{st:#?}");
    println!("failures: {} in {:.1} s", st.failures(), t.elapsed().as_secs_f64());
    if st.failures() > 0 {
        std::process::exit(1);
    }
}
