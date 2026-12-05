// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
// The VMM's V13 frame filter (C, v13/frame_filter.c), linked into the `ring` target so the backend's
// `net_frame_is_from` is checked against the very code the cell's VMM runs (gap 8.1).
fn main() {
    println!("cargo:rerun-if-changed=../../v13/frame_filter.c");
    println!("cargo:rerun-if-changed=../../v13/frame_filter.h");
    cc::Build::new().file("../../v13/frame_filter.c").include("../../v13").opt_level(2).compile("frame_filter");
}
