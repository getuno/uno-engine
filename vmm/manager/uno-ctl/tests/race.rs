// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! The shared page changes while the manager reads it.
//!
//! The rule under test (VMM_PLAN §5, §9.2): every field is read once. The manager copies the
//! request out of the shared window with one load per word and parses only the copy, so whatever
//! the peer does to the page during or after the copy, the parser sees one fixed set of bytes.
//!
//! Three tests:
//! 1. a deterministic hostile peer that swaps the page between two valid requests on every load:
//!    the copy-then-parse path never accepts an inconsistent request, while a "validate the page,
//!    then read it again" parser (written here on purpose) provably does;
//! 2. the same with real threads rewriting the page (atomics: no undefined behaviour on the host);
//! 3. the copy performs exactly `REQ_WORDS` loads (also checked per word in `shared.rs`).

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use uno_ctl::shared::{snapshot_request, ReqWindow, REQ_WORDS};
use uno_ctl::testkit::{check_request, Rng};
use uno_ctl::*;

const GIB: u64 = 1 << 30;

fn request(mem: u64, vcpus: u16, ring: u32) -> Request {
    Request {
        hdr: Header { ver_minor: VERSION_MINOR, seq: 7, vm_id: 1, incarnation: 0 },
        cmd: Command::Create(Create {
            tenant: 1,
            mem_max_bytes: mem,
            mem_possible_bytes: mem,
            budget: Budget { quota_us: 1000 * u32::from(vcpus), period_us: 1000 },
            vcpu_online: vcpus,
            vcpu_possible: vcpus,
            boot_mode: BootMode::Snapshot,
            disk_ring: ring,
            net_ring: RING_NONE,
            disk2_ring: RING_NONE,
            boot_arg: 0,
            guest_mac: [0; 6],
            guest_ip4: [0; 4],
            pci_dev: 0,
            console_ring: 0,
            cpu_profile: 0,
            wall_clock_ns: 0,
        }),
    }
}

/// Two valid requests whose fields must not be mixed: `mem_max` of the big one with
/// `mem_possible` of the small one is a ceiling above the possible maximum; the quota of the small
/// one with the vCPU count of the big one is 15 us per vCPU.
fn small() -> Request {
    request(CHUNK_BYTES, 1, 1)
}
fn big() -> Request {
    request(64 * GIB, 64, 2)
}

fn words(raw: &[u8; REQ_SIZE]) -> [u64; REQ_WORDS] {
    core::array::from_fn(|i| u64::from_ne_bytes(raw[8 * i..8 * i + 8].try_into().unwrap()))
}

/// Word index of `mem_max_bytes` (offset 40) and of `mem_possible_bytes` (offset 48).
const W_MEM_MAX: usize = 5;
const W_MEM_POSSIBLE: usize = 6;

/// A peer that decides before *every single load* which of the two requests is on the page.
struct Flipper {
    a: [u64; REQ_WORDS],
    b: [u64; REQ_WORDS],
    pattern: u64,
    loads: Cell<u32>,
}

impl ReqWindow for Flipper {
    fn load(&self, word: usize) -> u64 {
        let n = self.loads.get();
        self.loads.set(n + 1);
        if (self.pattern >> (n % 64)) & 1 == 0 {
            self.a[word]
        } else {
            self.b[word]
        }
    }
}

/// What the rule forbids: check the page, then read the page again to use the values.
fn naive_double_fetch<W: ReqWindow>(w: &W) -> Option<(u64, u64)> {
    let max = u64::from_le(w.load(W_MEM_MAX));
    let possible = u64::from_le(w.load(W_MEM_POSSIBLE));
    if max > possible {
        return None; // "validated"
    }
    Some((u64::from_le(w.load(W_MEM_MAX)), u64::from_le(w.load(W_MEM_POSSIBLE)))) // "used"
}

#[test]
fn hostile_peer_flips_the_page_on_every_load() {
    let (a_raw, b_raw) = (small().encode(), big().encode());
    let (a, b) = (words(&a_raw), words(&b_raw));
    let mut rng = Rng::new(0x5EED_AACE);
    let (mut accepted, mut refused, mut torn, mut naive_fooled) = (0u32, 0u32, 0u32, 0u32);
    for _ in 0..200_000 {
        let pattern = rng.next_u64();

        let w = Flipper { a, b, pattern, loads: Cell::new(0) };
        let copy = snapshot_request(&w);
        assert_eq!(w.loads.get() as usize, REQ_WORDS, "one load per word, no more");
        if copy != a_raw && copy != b_raw {
            torn += 1;
        }
        match parse(&copy) {
            Ok(req) => {
                accepted += 1;
                // what was accepted is exactly the bytes of the private copy, and it is consistent
                assert_eq!(req.encode(), copy);
                check_request(&req).unwrap();
                let Command::Create(c) = req.cmd else { panic!("not a CREATE") };
                assert!(c.mem_max_bytes <= c.mem_possible_bytes);
                assert!(c.budget.per_vcpu_us(c.vcpu_online).is_some());
            }
            Err(rej) => {
                refused += 1;
                assert_eq!(rej.status, Status::InvalidArg);
            }
        }

        // the same peer against a parser that reads the page twice
        let w = Flipper { a, b, pattern, loads: Cell::new(0) };
        if let Some((max, possible)) = naive_double_fetch(&w) {
            if max > possible {
                naive_fooled += 1;
            }
        }
    }
    println!(
        "flipper: 200000 copies, {torn} torn; copy-then-parse: {accepted} accepted (all consistent), \
         {refused} refused; double-fetch parser fooled {naive_fooled} times"
    );
    assert!(torn > 100_000, "the peer did change the page during most copies");
    assert!(accepted > 0 && refused > 0);
    assert!(naive_fooled > 0, "the hazard is real: a double fetch does accept inconsistent values");
}

struct AtomicPage([AtomicU64; REQ_WORDS]);

impl ReqWindow for AtomicPage {
    fn load(&self, word: usize) -> u64 {
        self.0[word].load(Ordering::Relaxed)
    }
}

#[test]
fn page_rewritten_by_other_threads_during_the_copy() {
    let (a_raw, b_raw) = (small().encode(), big().encode());
    let (a, b) = (words(&a_raw), words(&b_raw));
    let page = Arc::new(AtomicPage(core::array::from_fn(|i| AtomicU64::new(a[i]))));
    let stop = Arc::new(AtomicBool::new(false));

    let writers: Vec<_> = (0..2u64)
        .map(|t| {
            let (page, stop) = (Arc::clone(&page), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut rng = Rng::new(0x5EED_0100 + t);
                let mut writes = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    match rng.below(16) {
                        // rewrite the whole request, word by word, like an honest client would
                        0..=5 => {
                            for i in 0..REQ_WORDS {
                                page.0[i].store(a[i], Ordering::Relaxed);
                            }
                        }
                        6..=11 => {
                            for i in 0..REQ_WORDS {
                                page.0[i].store(b[i], Ordering::Relaxed);
                            }
                        }
                        // change single fields
                        12..=14 => {
                            let i = rng.below(REQ_WORDS as u64) as usize;
                            let src = if rng.chance(1, 2) { &a } else { &b };
                            page.0[i].store(src[i], Ordering::Relaxed);
                        }
                        // garbage
                        _ => {
                            let i = rng.below(REQ_WORDS as u64) as usize;
                            page.0[i].store(rng.next_u64(), Ordering::Relaxed);
                        }
                    }
                    writes += 1;
                }
                writes
            })
        })
        .collect();

    let iters: u64 = 1_000_000;
    let (mut accepted, mut refused, mut changed) = (0u64, 0u64, 0u64);
    for _ in 0..iters {
        let copy = snapshot_request(&*page);
        // a second copy right after: if it differs, the page was being rewritten around this read
        if snapshot_request(&*page) != copy {
            changed += 1;
        }
        match parse(&copy) {
            Ok(req) => {
                accepted += 1;
                assert_eq!(req.encode(), copy, "the parsed request is exactly the private copy");
                check_request(&req).unwrap();
                // and stays what it was, whatever happens to the page afterwards
                assert_eq!(parse(&copy), Ok(req));
            }
            Err(rej) => {
                refused += 1;
                assert_ne!(rej.status, Status::Ok);
                assert_eq!(rej.seq, peek_seq(&copy), "the error echoes the seq of the copy");
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    let writes: u64 = writers.into_iter().map(|w| w.join().unwrap()).sum();
    println!(
        "threads: {iters} copies against {writes} page rewrites; page changed around {changed} copies; \
         {accepted} accepted (all consistent), {refused} refused"
    );
    assert!(writes > 0);
    if std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) > 1 {
        assert!(changed > 0, "the writers never raced with the reader: nothing was tested");
    }
}
