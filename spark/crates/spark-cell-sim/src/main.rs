// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `spark-cell-sim [ADDR] [--link KEYFILE] [--data ADDR] [--repl-node ADDR]`: the native model of the cell system as a binary; the
//! model itself is the library (spark-serve's tests run it in a thread).

fn main() {
    spark_cell_sim::main_from_args(std::env::args().skip(1));
}
