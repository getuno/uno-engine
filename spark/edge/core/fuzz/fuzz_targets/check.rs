// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! What every answer the edge writes must be, whatever came in.

/// One response: a status line, header lines without a CR, LF or other control character inside,
/// the blank line. Returns the header block's length (blank line included).
pub fn well_formed(resp: &[u8]) -> usize {
    let end = resp.windows(4).position(|w| w == b"\r\n\r\n").expect("a response has a blank line") + 4;
    let head = &resp[..end - 4];
    let mut lines = Vec::new();
    let mut at = 0;
    while let Some(p) = head[at..].windows(2).position(|w| w == b"\r\n") {
        lines.push(&head[at..at + p]);
        at += p + 2;
    }
    lines.push(&head[at..]);
    let bad = |l: &[u8]| l.iter().any(|&c| (c < 0x20 && c != b'\t') || c == 0x7f);
    assert!(lines[0].starts_with(b"HTTP/1.1 ") && !bad(lines[0]), "status line {:?}", String::from_utf8_lossy(lines[0]));
    for l in &lines[1..] {
        assert!(!bad(l), "control character in a header line: {:?}", String::from_utf8_lossy(l));
        let colon = l.iter().position(|&c| c == b':').expect("name: value");
        assert!(colon > 0 && l[..colon].iter().all(|c| c.is_ascii_graphic()), "header name {:?}", String::from_utf8_lossy(l));
    }
    end
}
