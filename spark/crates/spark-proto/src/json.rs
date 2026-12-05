// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A bound of what a `serde_json::Value` of an untrusted text costs, read without allocating
//! (results/node-fuzz-z1-20261110.md, finding M1; results/guardian-json-heap-20261110.md). A
//! `Value` of `[{"":0},{"":0},…]` takes about 70–95 times the text's bytes (a map's node for every
//! object), so whoever builds one from a peer's text checks this first. Shared by the cell
//! manager (its 32 MiB heap) and the guardian PD (256 MiB); no dependencies, `no_std`.

/// An upper bound of the heap a `serde_json::Value` of `b` takes at its worst (measured on the
/// host: an object's map node, each entry and each value's slot as a vector grows, the strings'
/// bytes and the parser's scratch for escaped ones); the text need not be JSON. Calibrated for a
/// 32-byte `Value` (BTreeMap maps: the PD's and the manager's no_std builds); a build with another
/// `Value` calls [`json_cost_for`].
pub fn json_cost(b: &[u8]) -> usize {
    json_cost_for(b, VALUE_SIZE)
}

/// [`json_cost`] for a build whose `Value` is `value_size` bytes — pass
/// `size_of::<serde_json::Value>()`: 72 where `preserve_order` is unified in (host N), where nested
/// arrays took 142× the text against 80× of the 32-byte bound (10.11).
pub fn json_cost_for(b: &[u8], value_size: usize) -> usize {
    let val_cost = 5 * value_size.max(VALUE_SIZE);
    let (mut objs, mut vals, mut in_str, mut esc) = (0usize, 1usize, false, false);
    // The longest string with an escape in it, and where the current string started / whether it
    // has one.
    let (mut esc_max, mut start, mut escaped) = (0usize, 0usize, false);
    for (i, &c) in b.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
                escaped = true;
            } else if c == b'"' {
                in_str = false;
                if escaped {
                    esc_max = esc_max.max(i - start);
                }
            }
            continue;
        }
        match c {
            b'"' => {
                in_str = true;
                start = i + 1;
                escaped = false;
            }
            b'{' => {
                objs += 1;
                vals += 1;
            }
            b'[' | b',' => vals += 1,
            _ => {}
        }
    }
    if in_str && escaped {
        // a text cut inside a string: the parser has copied it out before it fails
        esc_max = esc_max.max(b.len() - start);
    }
    b.len()
        .saturating_add(objs.saturating_mul(OBJ_COST))
        .saturating_add(vals.saturating_mul(val_cost))
        .saturating_add(esc_max.saturating_mul(ESC_COST))
}
const OBJ_COST: usize = 1024;
/// A string with an escape in it is decoded into the parser's scratch vector before it is copied
/// out: the vector grows by doubling (up to twice the longest such string, kept for the whole
/// parse) and for a moment a reallocation holds the old block too — three times the string, on top
/// of its copy that the text's bytes count. A string without escapes is copied straight from the
/// text. (10.11, fuzz `mgr_cell`: one string of 976 bytes with `\\` at its end took 2917 bytes
/// against a bound of 1336.)
const ESC_COST: usize = 3;

/// How deep `b` nests (`[` and `{` outside strings), read without allocating; the text need not
/// be JSON. serde_json stops at 128 levels, but building and walking a `Value` that deep takes
/// more stack than a PD of 64 KiB has (results/guardian-json-heap-20261110.md: in the guardian an
/// insert of 125 levels overflowed 64 KiB on the host, release build), so a PD bounds the depth
/// itself.
pub fn json_depth(b: &[u8]) -> usize {
    let (mut depth, mut max, mut in_str, mut esc) = (0usize, 0usize, false, false);
    for &c in b {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'[' | b'{' => {
                depth += 1;
                max = max.max(depth);
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max
}
/// A `Value` of the no_std builds (BTreeMap maps): 32 bytes.
const VALUE_SIZE: usize = 32;
/// Five `Value`s' slots per value (a vector's growth and the map's entry).
#[cfg(test)]
const VAL_COST: usize = 5 * VALUE_SIZE;

#[cfg(test)]
mod tests {
    use super::{json_cost, json_depth};

    #[test]
    fn depth_counts_brackets_outside_strings() {
        assert_eq!(json_depth(b"1"), 0);
        assert_eq!(json_depth(br#"{"a":[1,{"b":[]}],"c":{}}"#), 4);
        assert_eq!(json_depth(br#"["[[[{{{", "\"[[["]"#), 1);
        assert_eq!(json_depth(b"]]][]"), 1, "a stray closer does not go below zero");
    }

    #[test]
    fn strings_count_their_bytes_objects_their_nodes() {
        let v = super::VAL_COST;
        assert_eq!(json_cost(b""), v);
        assert_eq!(json_cost(br#""{[,""#), 5 + v, "brackets inside a string are text");
        assert_eq!(json_cost(br#""a\"{""#), 6 + v + 3 * 4, "an escaped quote does not end the string; the scratch");
        assert_eq!(json_cost(br#"["ab","a\\b","abcdefgh"]"#), 24 + 4 * v + 3 * 4, "only strings with an escape count the scratch");
        assert_eq!(json_cost(br#""ab\"#), 4 + v + 3 * 3, "a text cut inside an escaped string");
        assert_eq!(json_cost(b"{}"), 2 + 1024 + 2 * v);
        assert_eq!(json_cost(b"[1,2]"), 5 + 3 * v);
    }
}
