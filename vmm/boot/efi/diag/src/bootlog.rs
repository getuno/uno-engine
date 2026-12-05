// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure logic for `\uno\boot.log` (docs/BOOT_DIAG.md §4): 512 KiB rollover threshold,
//! line-capture buffer, and parsing of the previous boot's last `@@ <step>` marker.

pub const MAX_FILE: u64 = 512 << 10;
pub const ROLLOVER_NOTE: &[u8] = b"(the previous boot.log was longer than 512 KiB: started again)\n";
pub const HANDED_OVER_SUFFIX: &str = ": the loader handed over; the kernel or the system stopped after that";

/// True when an existing `boot.log` exceeds [`MAX_FILE`] and must be deleted and started again.
pub const fn should_rollover(file_size: u64) -> bool {
    file_size > MAX_FILE
}

/// Pure fixed-capacity capture buffer matching `boot/efi/src/bootlog.rs`: drops `\r`,
/// stores bytes up to `N`, and counts overflowed bytes in `lost`.
pub struct CaptureBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
    written: usize,
    lost: usize,
}

impl<const N: usize> CaptureBuf<N> {
    pub const fn new() -> Self {
        Self { buf: [0; N], len: 0, written: 0, lost: 0 }
    }

    pub fn capture(&mut self, b: u8) {
        if b == b'\r' {
            return;
        }
        if self.len < N {
            self.buf[self.len] = b;
            self.len += 1;
        } else {
            self.lost += 1;
        }
    }

    pub fn pending(&self) -> &[u8] {
        &self.buf[self.written..self.len]
    }

    pub fn lost(&self) -> usize {
        self.lost
    }

    pub fn clear(&mut self) {
        self.len = 0;
        self.written = 0;
        self.lost = 0;
    }
}

/// Parsed summary of the last `@@ <step>` marker in the tail of the previous `boot.log`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreviousBoot<'a> {
    pub name: &'a str,
    pub handed_over: bool,
    pub tail_lines: [&'a str; 3],
    pub tail_count: usize,
}

impl<'a> PreviousBoot<'a> {
    pub fn lines(&self) -> &[&'a str] {
        &self.tail_lines[..self.tail_count]
    }

    pub fn suffix(&self) -> &'static str {
        if self.handed_over { HANDED_OVER_SUFFIX } else { "" }
    }
}

/// Finds the last `@@ <step>` marker at a line start inside `tail` and extracts its step name
/// plus up to 3 non-empty lines following it (exact logic of `boot/efi/src/bootlog.rs::previous`).
pub fn parse_previous(tail: &[u8]) -> Option<PreviousBoot<'_>> {
    let mut at = None;
    for i in 0..tail.len().saturating_sub(3) {
        if (i == 0 || tail[i - 1] == b'\n') && &tail[i..i + 3] == b"@@ " {
            at = Some(i);
        }
    }
    let i = at?;
    let rest = &tail[i + 3..];
    let end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
    let name = core::str::from_utf8(&rest[..end]).unwrap_or("?");
    let mut tail_lines = [""; 3];
    let mut tail_count = 0;
    for l in rest[end..].split(|&b| b == b'\n').filter(|l| !l.is_empty()).take(3) {
        tail_lines[tail_count] = core::str::from_utf8(l).unwrap_or("?");
        tail_count += 1;
    }
    Some(PreviousBoot {
        name,
        handed_over: name == "exit-boot-services",
        tail_lines,
        tail_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollover_triggers_strictly_above_512_kib() {
        assert_eq!(MAX_FILE, 524_288);
        assert!(!should_rollover(0));
        assert!(!should_rollover(MAX_FILE - 1));
        assert!(!should_rollover(MAX_FILE));
        assert!(should_rollover(MAX_FILE + 1));
        assert!(should_rollover(u64::MAX));
    }

    #[test]
    fn capture_buf_strips_cr_tracks_lost_and_clears() {
        let mut buf: CaptureBuf<4> = CaptureBuf::new();
        for &b in b"a\r\nb\r\nc" {
            buf.capture(b);
        }
        // Stored: "a\nb\n" (4 bytes); 'c' overflowed -> lost = 1
        assert_eq!(buf.pending(), b"a\nb\n");
        assert_eq!(buf.lost(), 1);
        buf.clear();
        assert_eq!(buf.pending(), b"");
        assert_eq!(buf.lost(), 0);
    }

    #[test]
    fn parse_previous_extracts_last_step_and_up_to_three_lines() {
        let log = concat!(
            "@@ screen\n",
            "gop ok\n",
            "@@ cpu\n",
            "cpu: GenuineIntel\n",
            "@@ stopped\n",
            "\n",
            "line 1: bad image\n",
            "line 2: hash mismatch\n",
            "\n",
            "line 3: halted\n",
            "line 4: ignored\n"
        );
        let prev = parse_previous(log.as_bytes()).unwrap();
        assert_eq!(prev.name, "stopped");
        assert!(!prev.handed_over);
        assert_eq!(prev.suffix(), "");
        assert_eq!(prev.lines(), &["line 1: bad image", "line 2: hash mismatch", "line 3: halted"]);
    }

    #[test]
    fn parse_previous_flags_exit_boot_services_handoff() {
        let log = b"@@ image-verified\nok\n@@ exit-boot-services\n";
        let prev = parse_previous(log).unwrap();
        assert_eq!(prev.name, "exit-boot-services");
        assert!(prev.handed_over);
        assert_eq!(prev.suffix(), HANDED_OVER_SUFFIX);
        assert!(prev.lines().is_empty());
    }

    #[test]
    fn parse_previous_ignores_midline_marker_and_handles_missing_or_short_tail() {
        assert_eq!(parse_previous(b""), None);
        assert_eq!(parse_previous(b"@@ "), None); // saturating_sub(3) == 0, matches bootlog.rs
        assert_eq!(parse_previous(b"not at start @@ fake\n"), None);
        assert_eq!(parse_previous(b"plain lines without markers\n"), None);

        // Marker at byte 0 without trailing newline
        let prev = parse_previous(b"@@ screen").unwrap();
        assert_eq!(prev.name, "screen");
        assert!(prev.lines().is_empty());
    }

    #[test]
    fn parse_previous_handles_invalid_utf8_without_panicking() {
        let tail = b"@@ \xff\xfe\nbad \xff line\n";
        let prev = parse_previous(tail).unwrap();
        assert_eq!(prev.name, "?");
        assert_eq!(prev.lines(), &["?"]);
    }
}
