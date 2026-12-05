// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The installer's erase confirmation (docs/INSTALLER_KEYBOARD.md step 4), pure: a line of key presses compared by
//! their HID usages, not by characters — a USB keyboard does not know its layout (its `ascii` hint is always US). Two
//! answers are accepted: «СТЕРЕТЬ» typed on the Russian ЙЦУКЕН layout (the keys C N T H T N M) and «STERET» on the
//! US one. Shift and Caps Lock do not matter. Host tests and a Kani proof in manager/seams.

/// Keyboard-page usages (HID Usage Tables 0x07).
pub const KEY_ENTER: u8 = 0x28;
pub const KEY_ESC: u8 = 0x29;
pub const KEY_BACKSPACE: u8 = 0x2A;
pub const KEY_SPACE: u8 = 0x2C;
pub const KEY_KP_ENTER: u8 = 0x58;
/// The longest line kept; a longer one never matches.
pub const LINE_MAX: usize = 32;

/// «СТЕРЕТЬ» on ЙЦУКЕН: С=C, Т=N, Е=T, Р=H, Е=T, Т=N, Ь=M.
pub const ERASE_RU: [u8; 7] = [0x06, 0x11, 0x17, 0x0B, 0x17, 0x11, 0x10];
/// «STERET» on US.
pub const ERASE_US: [u8; 6] = [0x16, 0x17, 0x08, 0x15, 0x08, 0x17];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edit {
    /// The line changed (or the key was ignored): go on.
    More,
    /// Enter: the line is complete.
    Enter,
    /// Esc: the person refuses.
    Escape,
}

#[derive(Clone, Copy, Debug)]
pub struct Line {
    keys: [u8; LINE_MAX],
    len: usize,
    /// More than LINE_MAX keys were typed (and not all erased again): the line cannot match.
    over: usize,
}

impl Default for Line {
    fn default() -> Self {
        Self::new()
    }
}

/// A key that goes into the line: letters, digits, space and the punctuation keys (0x04..=0x38).
fn printable(usage: u8) -> bool {
    (0x04..=0x38).contains(&usage) && !matches!(usage, KEY_ENTER | KEY_ESC | KEY_BACKSPACE | 0x2B)
}

impl Line {
    pub const fn new() -> Line {
        Line { keys: [0; LINE_MAX], len: 0, over: 0 }
    }

    /// One key press. Modifiers, arrows, function keys and the rest are ignored.
    pub fn key(&mut self, usage: u8) -> Edit {
        match usage {
            KEY_ENTER | KEY_KP_ENTER => Edit::Enter,
            KEY_ESC => Edit::Escape,
            KEY_BACKSPACE => {
                if self.over > 0 {
                    self.over -= 1;
                } else if self.len > 0 {
                    self.len -= 1;
                }
                Edit::More
            }
            u if printable(u) => {
                if self.len < LINE_MAX && self.over == 0 {
                    self.keys[self.len] = u;
                    self.len += 1;
                } else {
                    self.over = self.over.saturating_add(1);
                }
                Edit::More
            }
            _ => Edit::More,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0 && self.over == 0
    }

    /// The line is one of the two answers, exactly (no other key in it).
    pub fn confirms(&self) -> bool {
        self.over == 0 && (self.keys[..self.len] == ERASE_RU[..] || self.keys[..self.len] == ERASE_US[..])
    }

    /// The echo: what the keys say on a US layout, upper case ('?' for punctuation), '_' as the cursor; "..." when
    /// longer than the line. ASCII only (the screen's font).
    pub fn echo<'a>(&self, out: &'a mut [u8; LINE_MAX + 4]) -> &'a str {
        let mut n = 0;
        for &u in &self.keys[..self.len] {
            out[n] = match u {
                0x04..=0x1D => b'A' + (u - 0x04),
                0x1E..=0x26 => b'1' + (u - 0x1E),
                0x27 => b'0',
                KEY_SPACE => b' ',
                _ => b'?',
            };
            n += 1;
        }
        if self.over > 0 {
            out[n..n + 3].copy_from_slice(b"...");
            n += 3;
        }
        out[n] = b'_';
        n += 1;
        // only ASCII bytes were written
        core::str::from_utf8(&out[..n]).unwrap_or("_")
    }
}
