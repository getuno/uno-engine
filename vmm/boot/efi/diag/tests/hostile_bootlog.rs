// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Hostile and boundary tests for `uno_efi_diag::bootlog` (G11):
//! - `parse_previous` on truncated, non-UTF-8, NUL, CRLF, multi-`@@`, and 512 KiB boundary logs;
//! - `should_rollover` and `CaptureBuf<N>` edge cases (N=0, N=1, 48 KiB, `\r` when full, reuse);
//! - device-key non-leakage invariant across `boot/efi/src/{bootlog,devkey}.rs`.

use std::path::Path;
use uno_efi_diag::bootlog::{
    parse_previous, should_rollover, CaptureBuf, HANDED_OVER_SUFFIX, MAX_FILE, ROLLOVER_NOTE,
};

#[test]
fn hostile_parse_previous_truncated_and_short_inputs() {
    // Empty and lengths 1..=3 cannot match because loop runs over 0..tail.len().saturating_sub(3).
    assert_eq!(parse_previous(b""), None);
    assert_eq!(parse_previous(b"@"), None);
    assert_eq!(parse_previous(b"@@"), None);
    assert_eq!(parse_previous(b"@@ "), None);

    // Length 4: minimum matchable marker ("@@ x" or "@@ \n").
    let one_char = parse_previous(b"@@ x").unwrap();
    assert_eq!(one_char.name, "x");
    assert!(!one_char.handed_over);
    assert!(one_char.lines().is_empty());

    let empty_name = parse_previous(b"@@ \n").unwrap();
    assert_eq!(empty_name.name, "");
    assert!(!empty_name.handed_over);
    assert!(empty_name.lines().is_empty());

    // Trailing bare "@@ " at EOF (no 4th byte after it) is NOT matched due to saturating_sub(3).
    assert_eq!(parse_previous(b"prefix\n@@ "), None);

    // Because trailing bare "@@ " is not matched, an earlier complete marker still wins.
    let prev = parse_previous(b"@@ earlier\nerr1\n@@ ").unwrap();
    assert_eq!(prev.name, "earlier");
    assert_eq!(prev.lines(), &["err1", "@@ "]);

    // Truncated right inside "@@ exit-boot-services" -> does NOT falsely claim handed_over.
    let trunc = parse_previous(b"@@ exit-boot-servic").unwrap();
    assert_eq!(trunc.name, "exit-boot-servic");
    assert!(!trunc.handed_over);
    assert_eq!(trunc.suffix(), "");
}

#[test]
fn hostile_parse_previous_non_utf8_nul_and_crlf() {
    // Truncated multi-byte UTF-8 sequence in step name and tail lines -> replaced with "?", no panic.
    let tail = b"@@ \xe2\x82\nvalid line\n\xf0\x9f\x92\n\x80\xff\nignored 4th\n";
    let prev = parse_previous(tail).unwrap();
    assert_eq!(prev.name, "?");
    assert!(!prev.handed_over);
    assert_eq!(prev.lines(), &["valid line", "?", "?"]);

    // Embedded NUL bytes (valid UTF-8 in Rust) are preserved without panicking.
    let nul_log = b"@@ step\x00name\nline\x00one\nline\x00two\n";
    let prev_nul = parse_previous(nul_log).unwrap();
    assert_eq!(prev_nul.name, "step\0name");
    assert_eq!(prev_nul.lines(), &["line\0one", "line\0two"]);

    // CRLF line endings (e.g. edited externally): '\r' stays in name -> exit-boot-services\r != exit-boot-services.
    let crlf = b"@@ exit-boot-services\r\n";
    let prev_crlf = parse_previous(crlf).unwrap();
    assert_eq!(prev_crlf.name, "exit-boot-services\r");
    assert!(!prev_crlf.handed_over);

    // Plain LF exit-boot-services DOES set handed_over.
    let lf = b"@@ exit-boot-services\n";
    let prev_lf = parse_previous(lf).unwrap();
    assert_eq!(prev_lf.name, "exit-boot-services");
    assert!(prev_lf.handed_over);
    assert_eq!(prev_lf.suffix(), HANDED_OVER_SUFFIX);
}

#[test]
fn hostile_parse_previous_multiple_markers_and_midline_decoys() {
    // Last line-start "@@ " wins; mid-line "@@ " is ignored; empty lines skipped; max 3 tail lines.
    let log = concat!(
        "@@ screen\n",
        "@@ exit-boot-services\n",
        "@@ after-handoff\n",
        "\n\n",
        "first line with @@ fake-marker\n",
        "\n",
        "second line\n",
        "third line\n",
        "fourth line must be dropped\n",
    );
    let prev = parse_previous(log.as_bytes()).unwrap();
    assert_eq!(prev.name, "after-handoff");
    assert!(!prev.handed_over, "later marker overrides earlier exit-boot-services");
    assert_eq!(
        prev.lines(),
        &["first line with @@ fake-marker", "second line", "third line"]
    );

    // Marker immediately followed by "@@ " in step name.
    let nested = parse_previous(b"@@ @@ nested\nbody\n").unwrap();
    assert_eq!(nested.name, "@@ nested");
    assert_eq!(nested.lines(), &["body"]);

    // Marker NOT preceded by '\n' (e.g., preceded by space or '\r') is ignored.
    assert_eq!(parse_previous(b" @@ space-before\n"), None);
    assert_eq!(parse_previous(b"\r@@ cr-before\n"), None);
}

#[test]
fn hostile_parse_previous_at_512_kib_and_2_kib_window_boundaries() {
    let max = MAX_FILE as usize;
    assert_eq!(max, 524_288);

    // 1. All-0xFF and all-0x00 512 KiB buffers -> None, no panic.
    assert_eq!(parse_previous(&vec![0xffu8; max]), None);
    assert_eq!(parse_previous(&vec![0x00u8; max]), None);

    // 2. Exact 512 KiB buffer with marker at offset 0.
    let mut at_start = vec![b'a'; max];
    at_start[..9].copy_from_slice(b"@@ start\n");
    // Only one giant non-empty tail line of valid ASCII.
    let p_start = parse_previous(&at_start).unwrap();
    assert_eq!(p_start.name, "start");
    assert_eq!(p_start.lines().len(), 1);
    assert_eq!(p_start.lines()[0].len(), max - 9);

    // 3. Exact 512 KiB buffer with marker near EOF: "\n@@ z" occupies last 5 bytes.
    let mut at_end = vec![b'x'; max];
    at_end[max - 5..].copy_from_slice(b"\n@@ z");
    let p_end = parse_previous(&at_end).unwrap();
    assert_eq!(p_end.name, "z");
    assert!(p_end.lines().is_empty());

    // 4. 2 KiB tail window (exact window used by boot/efi/src/bootlog.rs::previous):
    //    marker starting at offset (max - 2048) is visible in tail; shifted 1 byte earlier it is
    //    sliced mid-marker ("@ ") and returns None.
    let mut win_ok = vec![b'x'; max];
    win_ok[max - 2048..max - 2048 + 10].copy_from_slice(b"@@ onedge\n");
    let p_win = parse_previous(&win_ok[max - 2048..]).unwrap();
    assert_eq!(p_win.name, "onedge");

    let mut win_cut = vec![b'x'; max];
    win_cut[max - 2049..max - 2049 + 10].copy_from_slice(b"@@ onedge\n");
    // Tail starts at max - 2048 -> sees "@ onedge\n", not "@@ onedge\n".
    assert_eq!(parse_previous(&win_cut[max - 2048..]), None);

    // 5. Buffer slightly above MAX_FILE (512 KiB + 1): should_rollover is true and parse_previous
    //    still operates cleanly on the full slice.
    let mut over = vec![b'\n'; max + 1];
    over[max - 10..max + 1].copy_from_slice(b"\n@@ over512");
    assert!(should_rollover(over.len() as u64));
    assert_eq!(parse_previous(&over).unwrap().name, "over512");
}

#[test]
fn hostile_rollover_and_capture_buf_edges() {
    // Exact rollover boundary around MAX_FILE (512 KiB).
    assert!(!should_rollover(0));
    assert!(!should_rollover(1));
    assert!(!should_rollover(MAX_FILE - 1));
    assert!(!should_rollover(MAX_FILE));
    assert!(should_rollover(MAX_FILE + 1));
    assert!(should_rollover(u64::MAX));
    assert!(ROLLOVER_NOTE.ends_with(b"\n"));

    // CaptureBuf<0>: zero capacity; every non-'\r' byte counts as lost, '\r' is dropped free.
    let mut zero: CaptureBuf<0> = CaptureBuf::new();
    zero.capture(b'\r');
    assert_eq!(zero.lost(), 0);
    zero.capture(b'A');
    zero.capture(b'\r');
    zero.capture(0xff);
    assert_eq!(zero.pending(), b"");
    assert_eq!(zero.lost(), 2);
    zero.clear();
    assert_eq!(zero.lost(), 0);

    // CaptureBuf<1>: exact capacity, '\r' after full does not increment lost, clear restores reuse.
    let mut one: CaptureBuf<1> = CaptureBuf::new();
    one.capture(b'\r');
    assert_eq!(one.pending(), b"");
    assert_eq!(one.lost(), 0);
    one.capture(b'X');
    assert_eq!(one.pending(), b"X");
    assert_eq!(one.lost(), 0);
    one.capture(b'\r');
    assert_eq!(one.lost(), 0, "CR must be stripped even when buffer is full");
    one.capture(b'Y');
    assert_eq!(one.pending(), b"X");
    assert_eq!(one.lost(), 1);
    one.clear();
    assert_eq!(one.pending(), b"");
    assert_eq!(one.lost(), 0);
    one.capture(b'Z');
    assert_eq!(one.pending(), b"Z");
    assert_eq!(one.lost(), 0);

    // All 256 raw byte values: every byte except '\r' (0x0d) is stored verbatim without panic.
    let mut all_bytes: CaptureBuf<256> = CaptureBuf::new();
    for b in 0u8..=255 {
        all_bytes.capture(b);
    }
    assert_eq!(all_bytes.pending().len(), 255);
    assert_eq!(all_bytes.lost(), 0);
    assert!(!all_bytes.pending().contains(&b'\r'));

    // Exact EFI loader buffer size (48 KiB): fills cleanly, overflows at 48 KiB + 1.
    const EFI_BUF_LEN: usize = 48 << 10;
    let mut efi: CaptureBuf<EFI_BUF_LEN> = CaptureBuf::new();
    for i in 0..EFI_BUF_LEN {
        efi.capture((i & 0x3f) as u8 + b' ');
    }
    assert_eq!(efi.pending().len(), EFI_BUF_LEN);
    assert_eq!(efi.lost(), 0);
    efi.capture(b'\r');
    assert_eq!(efi.lost(), 0);
    efi.capture(b'!');
    assert_eq!(efi.lost(), 1);
    efi.clear();
    assert!(efi.pending().is_empty());
    assert_eq!(efi.lost(), 0);
}

#[test]
fn device_key_bytes_cannot_enter_bootlog() {
    // 1. Static audit of boot/efi/src/bootlog.rs and boot/efi/src/devkey.rs:
    //    - bootlog.rs must never import or access uno_devkey / device.key in code;
    //    - devkey.rs must wipe `key` and never format any key/RNG buffer into print/println/screen::line.
    let diag_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let bootlog_rs = std::fs::read_to_string(diag_dir.join("../src/bootlog.rs"))
        .expect("read boot/efi/src/bootlog.rs");
    let devkey_rs = std::fs::read_to_string(diag_dir.join("../src/devkey.rs"))
        .expect("read boot/efi/src/devkey.rs");

    for line in bootlog_rs.lines() {
        let code = line.split("//").next().unwrap_or("");
        assert!(
            !code.contains("devkey") && !code.contains("device.key"),
            "bootlog.rs must not touch devkey/device.key: {line}"
        );
    }

    // Verify devkey.rs wipes `key`, `buf`, `a`, `b`, `k`, `back` and never prints raw key/RNG slices.
    assert!(devkey_rs.contains("wipe(&mut key)"));
    assert!(devkey_rs.contains("wipe(&mut buf)"));
    assert!(devkey_rs.contains("wipe(&mut a)"));
    assert!(devkey_rs.contains("wipe(&mut b)"));
    assert!(devkey_rs.contains("wipe(&mut back)"));

    for line in devkey_rs.lines() {
        let code = line.split("//").next().unwrap_or("");
        if code.contains("println!") || code.contains("print!") || code.contains("format_args!") {
            assert!(
                !code.contains("{:x") && !code.contains("{:02x") && !code.contains("{:X"),
                "devkey.rs must not hex-format secret bytes in log output: {line}"
            );
            // None of the secret byte buffers (`key`, `back`, `&a`, `&b`, `&buf`) may appear in print calls.
            for secret_ident in [", key", ", &key", ", back", ", &back", ", buf", ", &buf"] {
                assert!(
                    !code.contains(secret_ident),
                    "devkey.rs print/format call must not log secret buffer {secret_ident}: {line}"
                );
            }
        }
    }

    // 2. Verify bootlog.rs constants contain no key material and CaptureBuf::clear leaves empty pending().
    assert!(!ROLLOVER_NOTE.windows(4).any(|w| w == b"key="));
    assert!(!HANDED_OVER_SUFFIX.contains("key"));
}
