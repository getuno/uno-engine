// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Float and vector arithmetic with a known answer. One source, two builds: the guest (guest/hostfns,
// ops `floats` and `simd`) runs it as WebAssembly in whatever executes the artifact; the gateway's
// suites (crates/spark-gw, `include!`) run the same code as host code and compare line by line.
//
// Why: for some of these operations the engine does not emit CPU instructions but calls its own
// helpers, with the operands in float registers — f32/f64 floor, ceil, trunc, nearest without
// SSE4.1, byte shuffles without SSSE3 (x86_64). The cell runtime on x86_64 is a soft-float build
// that does not read those registers: floor(2.5) answered 2.5 there (docs/X86_COMPONENTS.md).
// Everything goes through `black_box`, so the compiler cannot fold it at build time.
use core::hint::black_box as bb;

fn h64(x: f64) -> String {
    if x.is_nan() { "nan".to_string() } else { format!("{:016x}", x.to_bits()) }
}

fn h32(x: f32) -> String {
    if x.is_nan() { "nan".to_string() } else { format!("{:08x}", x.to_bits()) }
}

/// Halves (ties), both zeros, the neighbours of 0.5, the edges of i32/u32/i64/u64 and of exact
/// integers in f64, a subnormal, a number f32 cannot hold, infinities, NaN.
const XS: [f64; 30] = [
    0.0,
    -0.0,
    0.5,
    -0.5,
    1.5,
    -1.5,
    2.5,
    -2.5,
    0.49999999999999994,
    -0.49999999999999994,
    0.1,
    -7.9,
    16777217.0,
    2147483647.5,
    -2147483648.5,
    4294967295.5,
    4503599627370495.5,
    -4503599627370495.5,
    9007199254740992.0,
    9223372036854775808.0,
    -9223372036854775808.0,
    18446744073709551616.0,
    1e300,
    -1e300,
    5e-324,
    3.4028235677973366e38,
    f64::INFINITY,
    f64::NEG_INFINITY,
    f64::NAN,
    123456.789,
];

const INTS: [i64; 12] = [0, 1, -1, 16777217, -16777217, 9007199254740993, -9007199254740993, i64::MAX, i64::MIN, 0x7fff_ffff_ffff_fc01, 4294967295, -2147483649];

const PAIRS: [(f64, f64); 6] = [(1.0, 2.0), (-1.0, -2.0), (0.5, -0.5), (f64::NAN, 1.0), (1.0, f64::NAN), (f64::INFINITY, f64::NEG_INFINITY)];

fn line64(x: f64) -> String {
    let x = bb(x);
    format!(
        "f64 {}: floor {} ceil {} trunc {} nearest {} sqrt {} abs {} neg {} copysign {} {} | i32 {} u32 {} i64 {} u64 {} | demote {}",
        h64(x),
        h64(x.floor()),
        h64(x.ceil()),
        h64(x.trunc()),
        h64(x.round_ties_even()),
        h64(x.sqrt()),
        h64(x.abs()),
        h64(-x),
        h64(bb(3.0f64).copysign(x)),
        h64(x.copysign(bb(-1.0))),
        x as i32,
        x as u32,
        x as i64,
        x as u64,
        h32(x as f32)
    )
}

fn line32(x: f32) -> String {
    let x = bb(x);
    format!(
        "f32 {}: floor {} ceil {} trunc {} nearest {} sqrt {} abs {} neg {} copysign {} {} | i32 {} u32 {} i64 {} u64 {} | promote {}",
        h32(x),
        h32(x.floor()),
        h32(x.ceil()),
        h32(x.trunc()),
        h32(x.round_ties_even()),
        h32(x.sqrt()),
        h32(x.abs()),
        h32(-x),
        h32(bb(3.0f32).copysign(x)),
        h32(x.copysign(bb(-1.0))),
        x as i32,
        x as u32,
        x as i64,
        x as u64,
        h64(x as f64)
    )
}

fn line_int(i: i64) -> String {
    let i = bb(i);
    let u = i as u64;
    format!(
        "i64 {i}: f64 {} f32 {} | u64 {u}: f64 {} f32 {} | i32 {}: f64 {} f32 {} | u32 {}: f64 {} f32 {}",
        h64(i as f64),
        h32(i as f32),
        h64(u as f64),
        h32(u as f32),
        i as i32,
        h64(i as i32 as f64),
        h32(i as i32 as f32),
        i as u32,
        h64(i as u32 as f64),
        h32(i as u32 as f32)
    )
}

fn line_minmax(a: f64, b: f64) -> String {
    let (a, b) = (bb(a), bb(b));
    let (c, d) = (bb(a as f32), bb(b as f32));
    format!("min, max of {} {}: {} {} | f32 {} {}", h64(a), h64(b), h64(a.min(b)), h64(a.max(b)), h32(c.min(d)), h32(c.max(d)))
}

/// Fused multiply-add: (1 + e)(1 - e) - 1 is -e² fused and 0 otherwise. WebAssembly has no scalar
/// instruction for it: in a guest this is the language's own library.
fn line_fma() -> String {
    let e = bb(1.0f64 / (1u64 << 30) as f64);
    let (a, b, c) = (bb(1.0 + e), bb(1.0 - e), bb(-1.0f64));
    let e32 = bb(1.0f32 / 8192.0);
    let (a32, b32, c32) = (bb(1.0 + e32), bb(1.0 - e32), bb(-1.0f32));
    format!("mul_add: {} | f32 {}", h64(a.mul_add(b, c)), h32(a32.mul_add(b32, c32)))
}

/// Scalar floats: one line per input.
pub fn float_set() -> Vec<String> {
    let mut out = Vec::new();
    for x in XS {
        out.push(line64(x));
        out.push(line32(x as f32));
    }
    for i in INTS {
        out.push(line_int(i));
    }
    for (a, b) in PAIRS {
        out.push(line_minmax(a, b));
    }
    out.push(line_fma());
    out
}

// ---- vectors (WebAssembly SIMD): rounding of f64x2 / f32x4, byte swizzle and shuffle, relaxed
// multiply-add (operands whose product and sum are exact: fused or not, one answer).

const VD: [f64; 2] = [2.5, -2.5];
const VS: [f32; 4] = [2.5, -2.5, 0.5, -1.5];
const BYTES_A: [u8; 16] = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f];
const BYTES_B: [u8; 16] = [0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf];
const SWIZZLE: [u8; 16] = [0, 15, 1, 14, 16, 255, 7, 8, 3, 3, 3, 128, 31, 2, 9, 4];
const SHUFFLE: [usize; 16] = [0, 16, 1, 17, 2, 18, 3, 19, 31, 15, 30, 14, 8, 24, 9, 25];
const MA: [f32; 4] = [1.5, -3.0, 2.0, 0.5];
const MB: [f32; 4] = [2.0, 0.5, 4.0, 8.0];
const MC: [f32; 4] = [0.25, 1.0, -8.0, 0.0];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn round_line(name: &str, d: [f64; 2], s: [f32; 4]) -> String {
    format!("{name}: f64x2 {} {} | f32x4 {} {} {} {}", h64(d[0]), h64(d[1]), h32(s[0]), h32(s[1]), h32(s[2]), h32(s[3]))
}

fn madd_line(s: [f32; 4], d: [f64; 2]) -> String {
    format!("relaxed_madd: f32x4 {} {} {} {} | f64x2 {} {}", h32(s[0]), h32(s[1]), h32(s[2]), h32(s[3]), h64(d[0]), h64(d[1]))
}

/// What `simd_got` must answer, by scalar code (the gateway's side).
#[allow(dead_code)]
pub fn simd_want() -> Vec<String> {
    let mut swizzled = [0u8; 16];
    let mut shuffled = [0u8; 16];
    for i in 0..16 {
        swizzled[i] = if SWIZZLE[i] < 16 { BYTES_A[SWIZZLE[i] as usize] } else { 0 };
        shuffled[i] = if SHUFFLE[i] < 16 { BYTES_A[SHUFFLE[i]] } else { BYTES_B[SHUFFLE[i] - 16] };
    }
    vec![
        round_line("ceil", VD.map(f64::ceil), VS.map(f32::ceil)),
        round_line("floor", VD.map(f64::floor), VS.map(f32::floor)),
        round_line("trunc", VD.map(f64::trunc), VS.map(f32::trunc)),
        round_line("nearest", VD.map(f64::round_ties_even), VS.map(f32::round_ties_even)),
        format!("swizzle: {}", hex(&swizzled)),
        format!("shuffle: {}", hex(&shuffled)),
        madd_line([0, 1, 2, 3].map(|i| MA[i] * MB[i] + MC[i]), [0, 1].map(|i| MA[i] as f64 * MB[i] as f64 + MC[i] as f64)),
    ]
}

#[cfg(target_arch = "wasm32")]
pub fn simd_got() -> Vec<String> {
    #[allow(unused_unsafe)]
    unsafe {
        simd_impl()
    }
}

#[cfg(target_arch = "wasm32")]
#[target_feature(enable = "simd128,relaxed-simd")]
fn simd_impl() -> Vec<String> {
    use core::arch::wasm32::*;
    fn d2(v: v128) -> [f64; 2] {
        unsafe { core::mem::transmute(v) }
    }
    fn s4(v: v128) -> [f32; 4] {
        unsafe { core::mem::transmute(v) }
    }
    fn b16(v: v128) -> [u8; 16] {
        unsafe { core::mem::transmute(v) }
    }
    let v = |b: [u8; 16]| -> v128 { unsafe { core::mem::transmute(bb(b)) } };
    let d = bb(f64x2(VD[0], VD[1]));
    let s = bb(f32x4(VS[0], VS[1], VS[2], VS[3]));
    let (a, b, z) = (v(BYTES_A), v(BYTES_B), v(SWIZZLE));
    let (ma, mb, mc) = (bb(f32x4(MA[0], MA[1], MA[2], MA[3])), bb(f32x4(MB[0], MB[1], MB[2], MB[3])), bb(f32x4(MC[0], MC[1], MC[2], MC[3])));
    let (da, db, dc) = (bb(f64x2(MA[0] as f64, MA[1] as f64)), bb(f64x2(MB[0] as f64, MB[1] as f64)), bb(f64x2(MC[0] as f64, MC[1] as f64)));
    vec![
        round_line("ceil", d2(f64x2_ceil(d)), s4(f32x4_ceil(s))),
        round_line("floor", d2(f64x2_floor(d)), s4(f32x4_floor(s))),
        round_line("trunc", d2(f64x2_trunc(d)), s4(f32x4_trunc(s))),
        round_line("nearest", d2(f64x2_nearest(d)), s4(f32x4_nearest(s))),
        format!("swizzle: {}", hex(&b16(i8x16_swizzle(a, z)))),
        format!("shuffle: {}", hex(&b16(i8x16_shuffle::<0, 16, 1, 17, 2, 18, 3, 19, 31, 15, 30, 14, 8, 24, 9, 25>(a, b)))),
        madd_line(s4(f32x4_relaxed_madd(ma, mb, mc)), d2(f64x2_relaxed_madd(da, db, dc))),
    ]
}
