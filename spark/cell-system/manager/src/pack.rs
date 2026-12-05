// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The demo node's boot pack (docs/DEMO_NODE.md §2.2): a node without a gateway gets its apps from
//! the image. The pack is the broker's ring messages of a gateway's deploy (artifacts, signed
//! deploys, the entry's policies, the account's grant), made by `spark-demo-pack` and put into the image as a prefilled region; at start, before
//! the main loop, [`replay`] passes each to the manager's own `handle` as if the broker had: the
//! signatures, hashes and replay checks are the same, the pack is trusted no more than a gateway.

// Microkit's setvars (cell-system/gen_system.py pack=): where the image's prefilled read-only region
// `demo_pack` is mapped and how many bytes of the pack it holds. An image without the region leaves
// them as they are; 1 (not 0) keeps them in .data, where the tool can patch them.
#[unsafe(no_mangle)]
static mut spark_demo_pack_vaddr: usize = 1;
#[unsafe(no_mangle)]
static mut spark_demo_pack_size: usize = 1;

/// The pack's bytes (empty: this image has none).
pub(crate) fn bytes() -> &'static [u8] {
    // SAFETY: the tool wrote both before the PD started and nothing writes them after; the region
    // is mapped read-only for the life of the PD, `size` bytes of it are the pack.
    unsafe {
        let a = core::ptr::read_volatile(&raw const spark_demo_pack_vaddr);
        let n = core::ptr::read_volatile(&raw const spark_demo_pack_size);
        if a == 1 || n == 0 {
            return &[];
        }
        core::slice::from_raw_parts(a as *const u8, n)
    }
}

/// The records of a pack: (header, payload). Stops at the first record that does not fit.
pub(crate) fn records(p: &[u8]) -> impl Iterator<Item = Result<(spark_bmsg::MsgHdr, &[u8]), usize>> + '_ {
    use spark_bmsg::MSG_HDR;
    let mut at = 0usize;
    let mut stop = false;
    core::iter::from_fn(move || {
        if stop || at >= p.len() {
            return None;
        }
        let Some(hb) = p.get(at..at + MSG_HDR) else {
            stop = true;
            return Some(Err(at));
        };
        let h = spark_bmsg::MsgHdr::from_bytes(hb.try_into().unwrap());
        let end = (at + MSG_HDR).checked_add(h.len as usize).filter(|&e| e <= p.len());
        let Some(end) = end else {
            stop = true;
            return Some(Err(at));
        };
        let body = &p[at + MSG_HDR..end];
        at = (end + 7) & !7;
        Some(Ok((h, body)))
    })
}
