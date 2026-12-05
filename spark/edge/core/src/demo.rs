// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The public demo node's entry (docs/DEMO_NODE.md §1): `POST /run` checks before a runner app
//! gets the code, the abuse journal and the admin token. No I/O here: the edge feeds it the
//! client's address, the body and its own millisecond clock, and acts on the verdict.
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The demo's limits (build variables `SPARK_DEMO_*`, docs/DEMO_NODE.md §2.4).
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub per_minute: u32,
    pub per_day: u32,
    pub day_cap: u32,
    pub code_max: usize,
    /// The whole body, before it is parsed (JSON escaping included).
    pub body_max: usize,
    /// Addresses remembered at most; when full, those whose day is over go first, then the oldest.
    pub ips_max: usize,
    pub journal_max: usize,
    /// the wall (`/wall/…`) and the shared drawing boards (`/draw/…`): their writes and bodies ([`Shared`])
    pub wall: SharedLimits,
    pub draw: SharedLimits,
    /// the visitor's input to a built-in example (Lean, Verus), bytes after JSON decoding
    pub input_max: usize,
    /// runs on their way in the node at once, and from one address (the runners' memory: §2.7
    /// of docs/DEMO_NODE.md — the pool keeps room for `www` and `wall` whatever the runs do)
    pub runs_max: usize,
    pub ip_runs_max: usize,
    /// runs a minute for the whole node: a burst from many addresses waits a minute, not a day
    pub node_per_minute: u32,
    /// other requests (the pages of `www`, reads of the shared apps) a minute from one address
    pub pages_per_minute: u32,
    /// a body to `www` (bytes; `/run` has `body_max`, the shared apps their own)
    pub page_body_max: usize,
    /// a runner's answer at most (bytes): past it the run failed, nothing of it is read
    pub out_max: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            per_minute: 10,
            per_day: 200,
            day_cap: 200_000,
            code_max: 65_536,
            body_max: 96 << 10,
            ips_max: 50_000,
            journal_max: 65_536,
            wall: SharedLimits { per_minute: 30, per_day: 2000, node_per_minute: 300, body_max: 16 << 10, reads_node_per_minute: 0 },
            // a board's writes are batches of strokes, one each ~500 ms while a visitor draws; its reads are polls of
            // open boards, under a ceiling of the node's own so that they cannot take the single core from /run and
            // www (REVIEW-DRAW-ABUSE §1.2–1.4, the poll measurement 4.12 [emulator])
            draw: SharedLimits { per_minute: 120, per_day: 3000, node_per_minute: 500, body_max: 16 << 10, reads_node_per_minute: 1800 },
            input_max: 4096,
            runs_max: 4,
            ip_runs_max: 1,
            node_per_minute: 600,
            pages_per_minute: 240,
            page_body_max: 16 << 10,
            out_max: 128 << 10,
        }
    }
}

/// The limits of one shared app ([`Shared`]): its writes (requests other than GET and HEAD) a minute and a day
/// from one address, a minute from all addresses together, the body of any of its requests (bytes), and its
/// reads a minute from all addresses together (0: none but the address's own pages a minute).
#[derive(Clone, Copy, Debug)]
pub struct SharedLimits {
    pub per_minute: u32,
    pub per_day: u32,
    pub node_per_minute: u32,
    pub body_max: usize,
    pub reads_node_per_minute: u32,
}

/// The demo's shared apps (docs/DEMO_NODE.md §1.1): the app `<name>` answers `/<name>` and `/<name>/…` on the
/// domain; its writes have their own rates, the writer an id keyed by the node (`x-demo-client`), and the admin
/// may stop all its writes (`/admin/<name>/freeze`) or pass it a word (`/admin/<name>/clear`, … with a query).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shared {
    Wall,
    Draw,
}

impl Shared {
    pub const ALL: [Shared; 2] = [Shared::Wall, Shared::Draw];

    pub fn name(self) -> &'static str {
        match self {
            Shared::Wall => "wall",
            Shared::Draw => "draw",
        }
    }

    /// The shared app a path of the domain belongs to.
    pub fn of_path(path: &str) -> Option<Shared> {
        Shared::ALL.into_iter().find(|s| path.strip_prefix('/').and_then(|p| p.strip_prefix(s.name())).is_some_and(|r| r.is_empty() || r.starts_with('/')))
    }

    pub fn by_name(name: &str) -> Option<Shared> {
        Shared::ALL.into_iter().find(|s| s.name() == name)
    }

    fn i(self) -> usize {
        self as usize
    }

    /// What a visitor's write is called, and the thing itself, in the refusal's message.
    fn words(self) -> (&'static str, &'static str) {
        match self {
            Shared::Wall => ("pixels", "The wall"),
            Shared::Draw => ("drawing updates", "The board"),
        }
    }
}

impl Limits {
    pub fn shared(&self, s: Shared) -> &SharedLimits {
        match s {
            Shared::Wall => &self.wall,
            Shared::Draw => &self.draw,
        }
    }
}

/// A runner's memory (MiB): the pack's `InvokeLimits.mem_bytes` of `run-*` (spark-demo-pack
/// RUN_MEM); four runs at once with their runtimes leave the pool room for `www` and `wall`
/// (docs/DEMO_NODE.md §2.7).
pub const RUN_MEM_MIB: u32 = 64;

const MINUTE_MS: u64 = 60_000;
const DAY_MS: u64 = 86_400_000;

/// A bucket of the whole node (tokens × MINUTE_MS, at; `u64::MAX` tokens: never used — full):
/// `per_minute` a minute, as many at once. `Err`: seconds to wait.
fn bucket(b: &mut (u64, u64), per_minute: u32, now: u64) -> Result<(), u64> {
    let pm = per_minute.max(1) as u64;
    let full = pm * MINUTE_MS;
    let t = if b.0 == u64::MAX { full } else { (b.0 + now.saturating_sub(b.1) * pm).min(full) };
    *b = (t, now);
    if t < MINUTE_MS {
        return Err((MINUTE_MS - t).div_ceil(pm).div_ceil(1000).max(1));
    }
    b.0 -= MINUTE_MS;
    Ok(())
}

/// What happened to a run: the codes of docs/DEMO_NODE.md §1.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    RateMinute,
    RateDay,
    /// a shared app's writes a minute, a day from one address
    SharedMinute(Shared),
    SharedDay(Shared),
    DayCap,
    CodeTooLarge,
    InputTooLarge,
    BadRequest,
    UnknownLang,
    BadExample,
    CpuLimit,
    WallLimit,
    MemoryLimit,
    /// the node has its runs on their way (all of it, or this address's): try again in a second
    Busy,
    /// the node's runs a minute (all addresses)
    NodeMinute,
    /// pages and shared apps' reads a minute from one address
    PagesMinute,
    /// a shared app's writes a minute from all addresses
    SharedNode(Shared),
    /// a shared app is frozen by the admin
    SharedFrozen(Shared),
    /// a shared app's reads a minute from all addresses
    SharedReadsNode(Shared),
    /// a write to a shared app from another site's page (Origin, Sec-Fetch-Site)
    SharedCrossSite(Shared),
    /// a write to a shared app without `Content-Type: application/json`
    SharedContentType(Shared),
    /// `POST /run` from another site's page (Origin, Sec-Fetch-Site)
    CrossSite,
    /// `POST /run` without `Content-Type: application/json`
    ContentType,
    /// a body over what that address takes (the wall, `www`)
    TooLarge,
}

impl Limit {
    pub fn code(self) -> &'static str {
        match self {
            Limit::RateMinute => "rate_minute",
            Limit::RateDay => "rate_day",
            Limit::SharedMinute(Shared::Wall) => "wall_rate_minute",
            Limit::SharedDay(Shared::Wall) => "wall_rate_day",
            Limit::SharedMinute(Shared::Draw) => "draw_rate_minute",
            Limit::SharedDay(Shared::Draw) => "draw_rate_day",
            Limit::DayCap => "day_cap",
            Limit::CodeTooLarge => "code_too_large",
            Limit::InputTooLarge => "input_too_large",
            Limit::BadRequest => "bad_request",
            Limit::UnknownLang => "unknown_lang",
            Limit::BadExample => "bad_example",
            Limit::CpuLimit => "cpu_limit",
            Limit::WallLimit => "wall_limit",
            Limit::MemoryLimit => "memory_limit",
            Limit::Busy => "busy",
            Limit::NodeMinute => "node_rate_minute",
            Limit::PagesMinute => "rate_pages",
            Limit::SharedNode(Shared::Wall) => "wall_rate_node",
            Limit::SharedFrozen(Shared::Wall) => "wall_frozen",
            Limit::SharedNode(Shared::Draw) => "draw_rate_node",
            Limit::SharedFrozen(Shared::Draw) => "draw_frozen",
            Limit::SharedReadsNode(Shared::Wall) => "wall_reads_node",
            Limit::SharedReadsNode(Shared::Draw) => "draw_reads_node",
            Limit::SharedCrossSite(_) => "cross_site",
            Limit::SharedContentType(_) => "content_type",
            Limit::CrossSite => "cross_site",
            Limit::ContentType => "content_type",
            Limit::TooLarge => "too_large",
        }
    }

    /// Goes into the abuse journal (bad requests, unknown languages and examples are only counted).
    pub fn journaled(self) -> bool {
        !matches!(self, Limit::BadRequest | Limit::UnknownLang | Limit::BadExample | Limit::Busy | Limit::NodeMinute | Limit::PagesMinute | Limit::SharedNode(_) | Limit::SharedFrozen(_) | Limit::SharedReadsNode(_) | Limit::SharedContentType(_) | Limit::ContentType)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Ip {
    /// tokens × MINUTE_MS (one run costs MINUTE_MS; refills `per_minute` per minute)
    tokens: u64,
    at: u64,
    day_start: u64,
    day_runs: u32,
    /// the last minute a rate refusal of this address was journaled, and refusals since
    said_at: u64,
    suppressed: u32,
}

/// A refusal before the run: HTTP status, the limit, seconds to retry after (0: none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub limit: Limit,
    pub retry_after_s: u64,
}

/// One entry of the abuse journal (§1.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub seq: u64,
    pub at_ms: u64,
    pub ip: [u8; 4],
    pub lang: String,
    pub code_bytes: u32,
    pub code_sha256: Option<[u8; 32]>,
    pub limit: Limit,
    pub suppressed: u32,
    pub run: Option<u64>,
}

pub struct Demo {
    pub lim: Limits,
    ips: BTreeMap<u32, Ip>,
    /// runs a day for the whole node: (window start, runs)
    day: (u64, u32),
    journal: VecDeque<Entry>,
    next_seq: u64,
    pub dropped: u64,
    pub counts: BTreeMap<&'static str, u64>,
    admin_sha256: Option<[u8; 32]>,
    /// the languages this node runs: an app `run-<lang>` for each, in the image
    pub langs: Vec<String>,
    /// languages that run only built-in examples (Lean, Verus): lang -> example ids, an app
    /// `run-<lang>-<id>` for each; the visitor sends `example` and `input` instead of `code`
    pub examples: BTreeMap<String, Vec<String>>,
    next_run: u64,
    /// mixes run numbers so they do not count the node's runs out loud (set from the PD's randomness)
    pub salt: u64,
    /// the shared apps' writers by address ([`Shared::i`])
    shared_ips: [BTreeMap<u32, Ip>; 2],
    /// the node's key for `x-demo-client` (set from the PD's randomness; lost on reboot)
    pub client_key: [u8; 32],
    /// pages and shared apps' reads by address
    page_ips: BTreeMap<u32, Ip>,
    /// the node's own buckets (tokens × MINUTE_MS, at): runs, each shared app's writes
    node_runs: (u64, u64),
    node_shared: [(u64, u64); 2],
    /// each shared app's reads, all addresses together (its `reads_node_per_minute`)
    node_reads: [(u64, u64); 2],
    /// the admin froze a shared app: every write to it refused until unfrozen
    frozen: [bool; 2],
    /// the admin asked for maintenance (`POST /admin/maintenance`, a cutover review): the edge
    /// puts it in its diag page, the cell manager writes GRUB's maintenance marker and has wdog reset the node, and
    /// GRUB boots Ubuntu for the deploy. Never cleared: the node goes down.
    pub maintenance: bool,
}

impl Demo {
    pub fn new(lim: Limits, admin_sha256: Option<[u8; 32]>) -> Demo {
        Demo { lim, ips: BTreeMap::new(), day: (0, 0), journal: VecDeque::new(), next_seq: 1, dropped: 0, counts: BTreeMap::new(), admin_sha256, langs: vec!["js".into(), "python".into()], examples: BTreeMap::new(), next_run: 0, salt: 0, shared_ips: [BTreeMap::new(), BTreeMap::new()], client_key: [0; 32], page_ips: BTreeMap::new(), node_runs: (u64::MAX, 0), node_shared: [(u64::MAX, 0); 2], node_reads: [(u64::MAX, 0); 2], frozen: [false; 2], maintenance: false }
    }

    /// One more of `k` in the counters of `/admin/stats`.
    pub fn count(&mut self, k: &'static str) {
        *self.counts.entry(k).or_insert(0) += 1;
    }

    /// Every request to `/run` from `ip` at `now` (ms), before its body is looked at: may it go
    /// on? The address's own rate and the body's size; counts the attempt (refused ones too). The
    /// node's count (`day_cap`, `node_per_minute`) is [`Demo::take_run`]'s: only a run that goes to
    /// a runner spends it (audit 4.12 P0-4: 404s and GETs burnt the day for everyone).
    pub fn admit(&mut self, ip: [u8; 4], now: u64, body_len: usize) -> Result<(), Refusal> {
        self.count("attempts");
        let key = u32::from_be_bytes(ip);
        if !self.ips.contains_key(&key) && self.ips.len() >= self.lim.ips_max {
            self.evict(now);
        }
        let lim = self.lim;
        let full = lim.per_minute as u64 * MINUTE_MS;
        let e = self.ips.entry(key).or_insert(Ip { tokens: full, at: now, day_start: now, ..Ip::default() });
        e.tokens = (e.tokens + now.saturating_sub(e.at) * lim.per_minute as u64).min(full);
        e.at = now;
        if now.saturating_sub(e.day_start) >= DAY_MS {
            e.day_start = now;
            e.day_runs = 0;
        }
        let refusal = if e.tokens < MINUTE_MS {
            let wait_ms = (MINUTE_MS - e.tokens).div_ceil(lim.per_minute.max(1) as u64);
            Some(Refusal { status: 429, limit: Limit::RateMinute, retry_after_s: wait_ms.div_ceil(1000).max(1) })
        } else if e.day_runs >= lim.per_day {
            Some(Refusal { status: 429, limit: Limit::RateDay, retry_after_s: (e.day_start + DAY_MS - now).div_ceil(1000) })
        } else {
            None
        };
        if let Some(r) = refusal {
            // one journal entry a minute per address, the rest counted in it
            let say = now.saturating_sub(e.said_at) >= MINUTE_MS || e.said_at == 0;
            let suppressed = core::mem::take(&mut e.suppressed);
            if !say {
                e.suppressed = suppressed + 1;
            } else {
                e.said_at = now.max(1);
            }
            self.count(r.limit.code());
            if say {
                self.journal(now, ip, "", body_len, None, r.limit, suppressed, None);
            }
            return Err(r);
        }
        e.tokens -= MINUTE_MS;
        e.day_runs += 1;
        if body_len > lim.body_max {
            self.count("code_too_large");
            self.journal_ip(now, ip, "", body_len, None, Limit::CodeTooLarge);
            return Err(Refusal { status: 413, limit: Limit::CodeTooLarge, retry_after_s: 0 });
        }
        Ok(())
    }

    /// A parsed run about to go to its runner: the node's share. `in_flight`: runs on their way in
    /// the node now, `ip_in_flight`: of them from this address. Busy (all of the node's or this
    /// address's runs on their way), over the node's minute or its day: refused, and the address
    /// gets back what [`Demo::admit`] took (a busy node costs the visitor nothing). `Ok`: counted.
    pub fn take_run(&mut self, ip: [u8; 4], now: u64, in_flight: usize, ip_in_flight: usize) -> Result<(), Refusal> {
        let lim = self.lim;
        if now.saturating_sub(self.day.0) >= DAY_MS {
            self.day = (now, 0);
        }
        let r = if in_flight >= lim.runs_max || ip_in_flight >= lim.ip_runs_max {
            Some(Refusal { status: 503, limit: Limit::Busy, retry_after_s: 1 })
        } else if self.day.1 >= lim.day_cap {
            Some(Refusal { status: 503, limit: Limit::DayCap, retry_after_s: (self.day.0 + DAY_MS - now).div_ceil(1000) })
        } else if let Err(s) = bucket(&mut self.node_runs, lim.node_per_minute, now) {
            Some(Refusal { status: 503, limit: Limit::NodeMinute, retry_after_s: s })
        } else {
            None
        };
        let Some(r) = r else {
            self.day.1 += 1;
            return Ok(());
        };
        if let Some(e) = self.ips.get_mut(&u32::from_be_bytes(ip)) {
            e.tokens = (e.tokens + MINUTE_MS).min(lim.per_minute as u64 * MINUTE_MS);
            e.day_runs = e.day_runs.saturating_sub(1);
        }
        self.count(r.limit.code());
        if r.limit == Limit::DayCap && (self.counts.get("day_cap").copied() == Some(1)) {
            self.journal(now, ip, "", 0, None, r.limit, 0, None);
        }
        Err(r)
    }

    /// A page of `www` or a read of the wall from `ip`: its own rate by address (audit 4.12 P1-5:
    /// one address with many connections kept the cells of `www` and `wall` busy). Only counted.
    pub fn page_admit(&mut self, ip: [u8; 4], now: u64) -> Result<(), Refusal> {
        let key = u32::from_be_bytes(ip);
        if !self.page_ips.contains_key(&key) && self.page_ips.len() >= self.lim.ips_max {
            if let Some(k) = self.page_ips.iter().min_by_key(|(_, e)| e.at).map(|(k, _)| *k) {
                self.page_ips.remove(&k);
            }
        }
        let pm = self.lim.pages_per_minute.max(1) as u64;
        let full = pm * MINUTE_MS;
        let e = self.page_ips.entry(key).or_insert(Ip { tokens: full, at: now, ..Ip::default() });
        e.tokens = (e.tokens + now.saturating_sub(e.at) * pm).min(full);
        e.at = now;
        if e.tokens < MINUTE_MS {
            let s = (MINUTE_MS - e.tokens).div_ceil(pm).div_ceil(1000).max(1);
            self.count(Limit::PagesMinute.code());
            return Err(Refusal { status: 429, limit: Limit::PagesMinute, retry_after_s: s });
        }
        e.tokens -= MINUTE_MS;
        Ok(())
    }

    /// The journal's entry for a refusal of `ip` before a run: one a minute an address, as the
    /// rate refusals (audit 4.12 P0-4: oversized bodies at the rate of runs flushed the journal).
    #[allow(clippy::too_many_arguments)]
    fn journal_ip(&mut self, now: u64, ip: [u8; 4], lang: &str, n: usize, h: Option<[u8; 32]>, limit: Limit) {
        let say = match self.ips.get_mut(&u32::from_be_bytes(ip)) {
            Some(e) if e.said_at != 0 && now.saturating_sub(e.said_at) < MINUTE_MS => {
                e.suppressed += 1;
                false
            }
            Some(e) => {
                e.said_at = now.max(1);
                true
            }
            None => true,
        };
        if say {
            let suppressed = self.ips.get_mut(&u32::from_be_bytes(ip)).map_or(0, |e| core::mem::take(&mut e.suppressed));
            self.journal(now, ip, lang, n, h, limit, suppressed, None);
        }
    }

    pub fn is_frozen(&self, s: Shared) -> bool {
        self.frozen[s.i()]
    }

    pub fn set_frozen(&mut self, s: Shared, frozen: bool) {
        self.frozen[s.i()] = frozen;
    }

    /// A write to a shared app from `ip` (§1.1): its own rate by address and
    /// for the node, refusals journaled as runs' are (one a minute an address).
    /// A read of shared app `s` (GET, HEAD): the address's pages a minute, then the app's reads on the node.
    pub fn shared_read_admit(&mut self, s: Shared, ip: [u8; 4], now: u64) -> Result<(), Refusal> {
        self.page_admit(ip, now)?;
        let per_minute = self.lim.shared(s).reads_node_per_minute;
        if per_minute == 0 {
            return Ok(());
        }
        bucket(&mut self.node_reads[s.i()], per_minute, now).map_err(|w| {
            self.count(Limit::SharedReadsNode(s).code());
            Refusal { status: 429, limit: Limit::SharedReadsNode(s), retry_after_s: w }
        })
    }

    pub fn shared_admit(&mut self, s: Shared, ip: [u8; 4], now: u64) -> Result<(), Refusal> {
        self.count(match s {
            Shared::Wall => "wall_writes",
            Shared::Draw => "draw_writes",
        });
        if self.frozen[s.i()] {
            self.count(Limit::SharedFrozen(s).code());
            return Err(Refusal { status: 403, limit: Limit::SharedFrozen(s), retry_after_s: 0 });
        }
        let (key, max, lim) = (u32::from_be_bytes(ip), self.lim.ips_max, *self.lim.shared(s));
        let ips = &mut self.shared_ips[s.i()];
        if !ips.contains_key(&key) && ips.len() >= max {
            ips.retain(|_, e| now.saturating_sub(e.day_start) < DAY_MS);
            if ips.len() >= max {
                if let Some(k) = ips.iter().min_by_key(|(_, e)| e.at).map(|(k, _)| *k) {
                    ips.remove(&k);
                }
            }
        }
        let (pm, pd) = (lim.per_minute.max(1) as u64, lim.per_day);
        let full = pm * MINUTE_MS;
        let e = ips.entry(key).or_insert(Ip { tokens: full, at: now, day_start: now, ..Ip::default() });
        e.tokens = (e.tokens + now.saturating_sub(e.at) * pm).min(full);
        e.at = now;
        if now.saturating_sub(e.day_start) >= DAY_MS {
            e.day_start = now;
            e.day_runs = 0;
        }
        let r = if e.tokens < MINUTE_MS {
            Refusal { status: 429, limit: Limit::SharedMinute(s), retry_after_s: (MINUTE_MS - e.tokens).div_ceil(pm).div_ceil(1000).max(1) }
        } else if e.day_runs >= pd {
            Refusal { status: 429, limit: Limit::SharedDay(s), retry_after_s: (e.day_start + DAY_MS - now).div_ceil(1000) }
        } else if let Err(w) = bucket(&mut self.node_shared[s.i()], lim.node_per_minute, now) {
            // all writers together (audit 4.12 P1-5): this address keeps its own tokens
            self.count(Limit::SharedNode(s).code());
            return Err(Refusal { status: 429, limit: Limit::SharedNode(s), retry_after_s: w });
        } else {
            e.tokens -= MINUTE_MS;
            e.day_runs += 1;
            return Ok(());
        };
        let say = e.said_at == 0 || now.saturating_sub(e.said_at) >= MINUTE_MS;
        let suppressed = core::mem::take(&mut e.suppressed);
        if say {
            e.said_at = now.max(1);
        } else {
            e.suppressed = suppressed + 1;
        }
        self.count(r.limit.code());
        if say {
            self.journal(now, ip, s.name(), 0, None, r.limit, suppressed, None);
        }
        Err(r)
    }

    /// `x-demo-client` for the shared apps: HMAC-SHA256(node key, address), 32 hex digits — the same
    /// writer is the same id until the node restarts; the address itself never leaves the entry.
    pub fn client_id(&self, ip: [u8; 4]) -> String {
        let mut k = [0u8; 64];
        k[..32].copy_from_slice(&self.client_key);
        let pad = |x: u8| -> [u8; 64] { core::array::from_fn(|i| k[i] ^ x) };
        let inner = Sha256::new().chain_update(pad(0x36)).chain_update(ip).finalize();
        let mac = Sha256::new().chain_update(pad(0x5c)).chain_update(inner).finalize();
        mac[..16].iter().map(|b| format!("{b:02x}")).collect()
    }

    fn evict(&mut self, now: u64) {
        let over: Vec<u32> = self.ips.iter().filter(|(_, e)| now.saturating_sub(e.day_start) >= DAY_MS).map(|(k, _)| *k).collect();
        for k in over {
            self.ips.remove(&k);
        }
        if self.ips.len() >= self.lim.ips_max {
            if let Some(k) = self.ips.iter().min_by_key(|(_, e)| e.at).map(|(k, _)| *k) {
                self.ips.remove(&k);
            }
        }
    }

    /// The languages from the build (`SPARK_DEMO_LANGS`): `js,python,lean:sort+fastfib+primes,verus:search`
    /// — a language with `:ids` runs only those built-in examples.
    pub fn set_langs(&mut self, spec: &str) {
        self.langs.clear();
        self.examples.clear();
        for item in spec.split(',').map(str::trim).filter(|l| !l.is_empty()) {
            let (lang, ids) = item.split_once(':').unwrap_or((item, ""));
            self.langs.push(lang.into());
            let ids: Vec<String> = ids.split('+').filter(|i| !i.is_empty()).map(Into::into).collect();
            if !ids.is_empty() {
                self.examples.insert(lang.into(), ids);
            }
        }
    }

    /// The body of an admitted run: `(lang, app, payload)` — the runner app and what it gets: the
    /// code decoded from its JSON string, or for an example language the visitor's input — or
    /// the refusal (and its journal entry) with the language if it was read.
    pub fn parse(&mut self, ip: [u8; 4], now: u64, body: &[u8]) -> Result<(String, String, String), (Refusal, Option<String>, usize)> {
        #[derive(serde::Deserialize)]
        struct Run {
            lang: String,
            code: Option<String>,
            example: Option<String>,
            input: Option<String>,
        }
        let bad = |d: &mut Demo, lang: Option<String>| {
            d.count("bad_request");
            Err((Refusal { status: 400, limit: Limit::BadRequest, retry_after_s: 0 }, lang, 0))
        };
        let Ok(Run { lang, code, example, input }) = serde_json::from_slice::<Run>(body) else {
            return bad(self, None);
        };
        if !self.langs.iter().any(|l| *l == lang) {
            self.count("unknown_lang");
            return Err((Refusal { status: 400, limit: Limit::UnknownLang, retry_after_s: 0 }, Some(lang), 0));
        }
        if let Some(ids) = self.examples.get(&lang) {
            let Some(example) = example else { return bad(self, Some(lang)) };
            if !ids.iter().any(|i| *i == example) {
                self.count("bad_example");
                return Err((Refusal { status: 400, limit: Limit::BadExample, retry_after_s: 0 }, Some(lang), 0));
            }
            let input = input.unwrap_or_default();
            if input.len() > self.lim.input_max {
                self.count("input_too_large");
                let h: [u8; 32] = Sha256::digest(input.as_bytes()).into();
                self.journal_ip(now, ip, &lang, input.len(), Some(h), Limit::InputTooLarge);
                return Err((Refusal { status: 413, limit: Limit::InputTooLarge, retry_after_s: 0 }, Some(lang), input.len()));
            }
            self.count("runs");
            let app = format!("run-{lang}-{example}");
            return Ok((lang, app, input));
        }
        let Some(code) = code else { return bad(self, Some(lang)) };
        if code.len() > self.lim.code_max {
            self.count("code_too_large");
            let h: [u8; 32] = Sha256::digest(code.as_bytes()).into();
            self.journal_ip(now, ip, &lang, code.len(), Some(h), Limit::CodeTooLarge);
            return Err((Refusal { status: 413, limit: Limit::CodeTooLarge, retry_after_s: 0 }, Some(lang), code.len()));
        }
        self.count("runs");
        let app = format!("run-{lang}");
        Ok((lang, app, code))
    }

    /// [`refusal`] with this node's languages and, for an example language, its examples.
    pub fn refusal(&self, r: &Refusal, lang: Option<&str>, n: usize) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let ex = lang.and_then(|l| self.examples.get(l)).map(Vec::as_slice).unwrap_or(&[]);
        refusal_ex(r, &self.lim, &self.langs, lang, n, ex)
    }

    /// A run the cell stopped (CPU, wall, memory): into the journal with the code's hash.
    pub fn stopped(&mut self, ip: [u8; 4], now: u64, lang: &str, code: &[u8], limit: Limit, run: u64) {
        self.count(limit.code());
        let h: [u8; 32] = Sha256::digest(code).into();
        self.journal(now, ip, lang, code.len(), Some(h), limit, 0, Some(run));
    }

    #[allow(clippy::too_many_arguments)]
    fn journal(&mut self, now: u64, ip: [u8; 4], lang: &str, code_bytes: usize, code_sha256: Option<[u8; 32]>, limit: Limit, suppressed: u32, run: Option<u64>) {
        if self.journal.len() >= self.lim.journal_max {
            self.journal.pop_front();
            self.dropped += 1;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.journal.push_back(Entry { seq, at_ms: now, ip, lang: lang.into(), code_bytes: code_bytes.min(u32::MAX as usize) as u32, code_sha256, limit, suppressed, run });
    }

    /// Entries after `after`, at most `limit`.
    pub fn entries(&self, after: u64, limit: usize) -> impl Iterator<Item = &Entry> {
        self.journal.iter().filter(move |e| e.seq > after).take(limit)
    }

    /// The `Authorization` header's bearer is the admin token (its SHA-256 is in the image);
    /// compared in constant time. No token in the image: nobody is admin.
    pub fn is_admin(&self, authorization: Option<&str>) -> bool {
        let (Some(want), Some(h)) = (self.admin_sha256, authorization) else { return false };
        let Some(tok) = h.strip_prefix("Bearer ") else { return false };
        let got: [u8; 32] = Sha256::digest(tok.trim().as_bytes()).into();
        got.iter().zip(want.iter()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
    }
}

/// The visitor's answer to a refusal before the run (§1.4): JSON with the code and the message.
pub fn refusal(r: &Refusal, lim: &Limits, langs: &[String], lang: Option<&str>, code_bytes: usize) -> (u16, Vec<(String, String)>, Vec<u8>) {
    refusal_ex(r, lim, langs, lang, code_bytes, &[])
}

/// [`refusal`] for a language that runs only the built-in `examples` (empty: any other).
pub fn refusal_ex(r: &Refusal, lim: &Limits, langs: &[String], lang: Option<&str>, code_bytes: usize, examples: &[String]) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let l = lang.unwrap_or("");
    let msg = match r.limit {
        Limit::BadRequest if !examples.is_empty() => {
            format!(r#"{} runs the built-in examples: send JSON {{"lang": "{l}", "example": "{}", "input": "..."}} (examples: {}). Your own code: js or python."#, title(l), examples[0], examples.join(", "))
        }
        Limit::BadExample => format!("No such example in {}. Examples: {}.", title(l), examples.join(", ")),
        Limit::InputTooLarge => format!("Input is limited to {} bytes; yours is {code_bytes}.", lim.input_max),
        Limit::BadRequest => r#"Send JSON: {"lang": "js", "code": "..."}."#.to_string(),
        Limit::UnknownLang => format!("Unknown language \"{}\". This node runs: {}.", lang.unwrap_or(""), langs.join(", ")),
        Limit::CodeTooLarge => format!("Code is limited to {} bytes; yours is {code_bytes}.", lim.code_max),
        Limit::RateMinute => format!("Up to {} runs a minute from one address. Try again in {} s.", lim.per_minute, r.retry_after_s),
        Limit::SharedMinute(s) => format!("Up to {} {} a minute from one address. Try again in {} s.", lim.shared(s).per_minute, s.words().0, r.retry_after_s),
        Limit::SharedDay(s) => format!("Up to {} {} a day from one address. Try again in {} min.", lim.shared(s).per_day, s.words().0, r.retry_after_s.div_ceil(60)),
        Limit::RateDay => format!("Up to {} runs a day from one address. Try again in {} min.", lim.per_day, r.retry_after_s.div_ceil(60)),
        Limit::DayCap => format!("The demo has used its runs for today. It opens again in {} min.", r.retry_after_s.div_ceil(60)),
        Limit::Busy => "The node is busy. Try again in a second.".to_string(),
        Limit::NodeMinute => format!("The demo is busy: too many runs this minute. Try again in {} s.", r.retry_after_s),
        Limit::PagesMinute => format!("Up to {} requests a minute from one address. Try again in {} s.", lim.pages_per_minute, r.retry_after_s),
        Limit::SharedNode(s) => format!("{} is busy: too many {} this minute. Try again in {} s.", s.words().1, s.words().0, r.retry_after_s),
        Limit::SharedFrozen(s) => format!("{} is paused for now.", s.words().1),
        Limit::SharedReadsNode(s) => format!("{} has many visitors right now. Try again in {} s.", s.words().1, r.retry_after_s),
        Limit::SharedCrossSite(s) => format!("{} takes changes only from its own page.", s.words().1),
        Limit::SharedContentType(_) => "Send Content-Type: application/json and JSON.".to_string(),
        Limit::CrossSite => "Runs come only from this site's own page (or without Origin, as curl).".to_string(),
        Limit::ContentType => r#"Send Content-Type: application/json and JSON: {"lang": "js", "code": "..."}."#.to_string(),
        Limit::TooLarge => "The request's body is too large for this address.".to_string(),
        l => stop_message(l).to_string(),
    };
    let mut v = json!({ "status": "refused", "error": r.limit.code(), "message": msg });
    if let Some(l) = lang {
        v["lang"] = l.into();
    }
    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    if r.retry_after_s > 0 {
        v["retry_after_s"] = r.retry_after_s.into();
        headers.push(("Retry-After".into(), r.retry_after_s.to_string()));
    }
    (r.status, headers, serde_json::to_vec(&v).unwrap_or_default())
}

fn title(lang: &str) -> String {
    match lang {
        "lean" => "Lean".into(),
        "verus" => "Verus".into(),
        l => l.into(),
    }
}

fn stop_message(l: Limit) -> &'static str {
    match l {
        Limit::CpuLimit => "Stopped: your code used more than 50 ms of CPU.",
        Limit::WallLimit => "Stopped: your code ran longer than 5 s.",
        Limit::MemoryLimit => "Stopped: your code used more than 64 MB of memory.",
        _ => "",
    }
}

/// A run on its way: what the edge keeps between sending the code to `run-<lang>` and its answer.
#[derive(Clone, Debug)]
pub struct Run {
    pub run: u64,
    pub ip: [u8; 4],
    pub lang: String,
    pub code_bytes: usize,
    pub code_sha256: [u8; 32],
    /// the request whole at the edge, sent to the manager (µs, the edge's clock)
    pub at_us: u64,
    pub sent_us: u64,
}

/// Run number as the runner, the visitor and the journal see it.
pub fn run_hex(run: u64) -> String {
    format!("{run:016x}")
}

impl Demo {
    /// A run admitted and parsed: its number and the request the runner gets (§1.3):
    /// `(app, headers, run)`.
    pub fn start(&mut self, ip: [u8; 4], lang: String, app: String, code: &[u8], at_us: u64, sent_us: u64) -> (String, Vec<(String, String)>, Run) {
        self.next_run += 1;
        // splitmix64: distinct for every run of this boot, not their count
        let mut z = self.next_run.wrapping_add(self.salt).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let run = z ^ (z >> 31);
        let headers = vec![
            ("content-type".to_string(), "text/plain; charset=utf-8".to_string()),
            ("x-demo-run".to_string(), run_hex(run)),
            ("x-demo-limits".to_string(), format!("cpu_ms=50 wall_ms=5000 mem_mb={RUN_MEM_MIB} out_kb=64")),
        ];
        let r = Run { run, ip, lang, code_bytes: code.len(), code_sha256: Sha256::digest(code).into(), at_us, sent_us };
        (app, headers, r)
    }

    /// The runner's answer (or the platform's, if the cell was stopped) turned into the visitor's
    /// (§1.4), the stop journaled; `now_us`: the answer at the edge. `x-uno-spark-error` is the
    /// platform's own (the link takes it out of every app's answer, `cells::answer_owned`).
    /// An answer over `out_max` fails the run unread; the runner's JSON is checked, not built
    /// (audit 4.12 P1-5: 1 MiB of `[{"":0},…]` would take ~95 MiB of the edge's heap as a
    /// `Value`) and goes to the visitor as it came, inside the entry's own.
    pub fn finish(&mut self, r: &Run, status: u16, headers: &[(String, String)], body: &[u8], now_us: u64) -> (u16, Vec<(String, String)>, Vec<u8>) {
        #[derive(serde::Deserialize)]
        struct Phases {
            load: Option<u64>,
            exec: Option<u64>,
        }
        #[derive(serde::Deserialize)]
        struct Out {
            phases_us: Option<Phases>,
        }
        let err = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("x-uno-spark-error")).map(|(_, v)| v.as_str());
        let stop = match err {
            Some("cpu_limit") => Some(Limit::CpuLimit),
            Some("wall_limit") => Some(Limit::WallLimit),
            Some("oom") => Some(Limit::MemoryLimit),
            _ => None,
        };
        let big = body.len() > self.lim.out_max;
        let output = (err.is_none() && status == 200 && !big)
            .then(|| serde_json::from_slice::<&serde_json::value::RawValue>(body).ok())
            .flatten()
            .filter(|raw| raw.get().starts_with('{'));
        let (http, mut v) = if let Some(l) = stop {
            self.count(l.code());
            self.journal(now_us / 1000, r.ip, &r.lang, r.code_bytes, Some(r.code_sha256), l, 0, Some(r.run));
            (200, json!({ "status": "limit", "error": l.code(), "message": stop_message(l) }))
        } else if output.is_some() {
            self.count("ok");
            (200, json!({ "status": "ok" }))
        } else if matches!(err, Some("unavailable" | "rate_limited" | "limit_exhausted")) {
            self.count("busy");
            (503, json!({ "status": "failed", "error": "busy", "message": "The node is busy. Try again in a second.", "retry_after_s": 1 }))
        } else {
            self.count(if big { "runner_too_large" } else { "runner_failed" });
            (502, json!({ "status": "failed", "error": "runner_failed", "message": "The runner for this language failed. It is our bug, not your code." }))
        };
        v["run"] = run_hex(r.run).into();
        v["lang"] = r.lang.as_str().into();
        let runner = output.and_then(|o| serde_json::from_str::<Out>(o.get()).ok()).and_then(|o| o.phases_us).map(|p| {
            let mut m = serde_json::Map::new();
            if let Some(x) = p.load {
                m.insert("load".into(), x.into());
            }
            if let Some(x) = p.exec {
                m.insert("exec".into(), x.into());
            }
            Value::Object(m)
        });
        let t = Timing { edge_us: r.sent_us.saturating_sub(r.at_us), cell_us: now_us.saturating_sub(r.sent_us), journal_us: 0 };
        v["trace"] = t.json(runner.as_ref());
        let mut h = vec![("Content-Type".to_string(), "application/json".to_string()), ("Server-Timing".to_string(), t.header(runner.as_ref())), ("X-Content-Type-Options".to_string(), "nosniff".to_string())];
        if http == 503 {
            h.push(("Retry-After".into(), "1".into()));
        }
        let mut out = serde_json::to_vec(&v).unwrap_or_default();
        if let Some(o) = output {
            // `{"output":<the runner's JSON>,` + the rest: the object `v` is, never empty
            let mut w = Vec::with_capacity(out.len() + o.get().len() + 12);
            w.extend_from_slice(b"{\"output\":");
            w.extend_from_slice(o.get().as_bytes());
            w.push(b',');
            w.extend_from_slice(&out[1..]);
            out = w;
        }
        (http, h, out)
    }

    /// `GET /admin/abuse?after=&limit=` and `GET /admin/stats` (§1.5), the token already checked.
    pub fn admin(&self, path: &str, now_ms: u64) -> Option<Value> {
        let (p, q) = path.split_once('?').unwrap_or((path, ""));
        let arg = |k: &str| q.split('&').find_map(|kv| kv.strip_prefix(k).and_then(|v| v.strip_prefix('='))).and_then(|v| v.parse::<u64>().ok());
        match p {
            "/admin/abuse" => {
                let after = arg("after").unwrap_or(0);
                let limit = arg("limit").unwrap_or(1000).clamp(1, 1000) as usize;
                let e: Vec<Value> = self.entries(after, limit).map(entry_json).collect();
                let next = self.entries(after, limit).last().map_or(after, |e| e.seq);
                Some(json!({ "entries": e, "next": next, "dropped": self.dropped, "now_uptime_ms": now_ms }))
            }
            "/admin/stats" => Some(json!({
                "counts": self.counts, "journal": self.journal.len(), "dropped": self.dropped,
                "addresses": self.ips.len(), "runs_today": self.day.1, "day_cap": self.lim.day_cap,
                "langs": self.langs, "now_uptime_ms": now_ms, "wall_frozen": self.frozen[Shared::Wall.i()], "draw_frozen": self.frozen[Shared::Draw.i()], "maintenance": self.maintenance,
            })),
            _ => None,
        }
    }

    /// An admin request with a bad token or none: counted against the address as a run
    /// would be (§1.5) — `Err` if it is over its rate now.
    pub fn admin_refused(&mut self, ip: [u8; 4], now: u64) {
        self.count("admin_refused");
        let _ = self.admit(ip, now, 0);
    }
}

fn entry_json(e: &Entry) -> Value {
    let hex = |h: &[u8; 32]| h.iter().map(|b| format!("{b:02x}")).collect::<String>();
    json!({
        "seq": e.seq, "uptime_ms": e.at_ms, "ip": format!("{}.{}.{}.{}", e.ip[0], e.ip[1], e.ip[2], e.ip[3]),
        "lang": e.lang, "code_bytes": e.code_bytes, "code_sha256": e.code_sha256.as_ref().map(hex),
        "limit": e.limit.code(), "suppressed": e.suppressed, "run": e.run.map(run_hex),
    })
}

/// What the edge itself saw of a run, µs (§1.6). The manager's and the cell's own steps (mgr,
/// start, exec, cpu, keeper) come with the answer once the manager sends them; until then
/// `cell` is the whole round trip edge → manager → cell → edge.
#[derive(Clone, Copy, Debug, Default)]
pub struct Timing {
    pub edge_us: u64,
    pub cell_us: u64,
    pub journal_us: u64,
}

impl Timing {
    fn total(&self) -> u64 {
        self.edge_us + self.cell_us + self.journal_us
    }

    pub fn header(&self, runner: Option<&Value>) -> String {
        let ms = |us: u64| format!("{}.{:02}", us / 1000, (us % 1000) / 10);
        let mut s = format!("edge;dur={}, cell;dur={}", ms(self.edge_us), ms(self.cell_us));
        for k in ["load", "exec"] {
            if let Some(us) = runner.and_then(|r| r.get(k)).and_then(|v| v.as_u64()) {
                s += &format!(", runner-{k};dur={}", ms(us));
            }
        }
        s += &format!(", journal;dur={}, total;dur={}", ms(self.journal_us), ms(self.total()));
        s
    }

    pub fn json(&self, runner: Option<&Value>) -> Value {
        json!({
            "clock": "edge", "node": "seL4 x86_64",
            "steps": [
                { "name": "edge", "us": self.edge_us, "where": "edge" },
                { "name": "cell", "us": self.cell_us, "where": "cellmgr+cell" },
                { "name": "journal", "us": self.journal_us, "where": "edge" },
            ],
            "total_us": self.total(),
            "runner": runner.cloned().unwrap_or(Value::Null),
        })
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    const IP: [u8; 4] = [203, 0, 113, 7];

    #[test]
    fn ten_a_minute_then_429_with_retry() {
        let mut d = Demo::new(Limits::default(), None);
        for i in 0..10 {
            assert!(d.admit(IP, 1000 + i, 10).is_ok(), "run {i}");
        }
        let r = d.admit(IP, 1010, 10).unwrap_err();
        assert_eq!((r.status, r.limit), (429, Limit::RateMinute));
        assert!((1..=6).contains(&r.retry_after_s), "{r:?}");
        // one token back after 6 s
        assert!(d.admit(IP, 1010 + 6_000, 10).is_ok());
        // another address is not limited by this one
        assert!(d.admit([1, 2, 3, 4], 1010, 10).is_ok());
    }

    #[test]
    fn two_hundred_a_day() {
        let mut d = Demo::new(Limits::default(), None);
        let mut t = 0;
        for _ in 0..200 {
            t += 6_000;
            assert!(d.admit(IP, t, 10).is_ok());
        }
        t += 6_000;
        let r = d.admit(IP, t, 10).unwrap_err();
        assert_eq!(r.limit, Limit::RateDay);
        assert!(d.admit(IP, DAY_MS + 7_000, 10).is_ok(), "a new day");
    }

    #[test]
    fn day_cap_for_the_node() {
        let mut d = Demo::new(Limits { day_cap: 3, ..Limits::default() }, None);
        for i in 0..3u8 {
            assert!(d.admit([10, 0, 0, i], 5, 10).is_ok());
            assert!(d.take_run([10, 0, 0, i], 5, 0, 0).is_ok());
        }
        // what admit does not spend: only runs that go count for the node
        assert!(d.admit([10, 0, 0, 9], 5, 10).is_ok());
        let r = d.take_run([10, 0, 0, 9], 5, 0, 0).unwrap_err();
        assert_eq!((r.status, r.limit), (503, Limit::DayCap));
        // the refused run is given back to its address: ten more a minute still
        for t in 0..10 {
            assert!(d.admit([10, 0, 0, 9], 6 + t, 10).is_ok() || t == 9, "{t}");
        }
    }

    #[test]
    fn runs_at_once_and_the_nodes_minute() {
        let mut d = Demo::new(Limits { node_per_minute: 5, ..Limits::default() }, None);
        assert_eq!(d.take_run(IP, 1, 4, 0).unwrap_err().limit, Limit::Busy);
        assert_eq!(d.take_run(IP, 1, 0, 1).unwrap_err().limit, Limit::Busy);
        for i in 0..5u8 {
            assert!(d.take_run([10, 0, 0, i], 1, 0, 0).is_ok());
        }
        let r = d.take_run([10, 0, 0, 9], 1, 0, 0).unwrap_err();
        assert_eq!((r.status, r.limit, r.retry_after_s), (503, Limit::NodeMinute, 12));
        assert!(d.take_run([10, 0, 0, 9], 12_001, 0, 0).is_ok(), "a token back after 12 s");
        // the wall: all writers together
        let mut d = Demo::new(Limits { wall: SharedLimits { node_per_minute: 3, ..Limits::default().wall }, ..Limits::default() }, None);
        for i in 0..3u8 {
            assert!(d.shared_admit(Shared::Wall, [10, 0, 1, i], 1).is_ok());
        }
        assert_eq!(d.shared_admit(Shared::Wall, [10, 0, 1, 9], 1).unwrap_err().limit, Limit::SharedNode(Shared::Wall));
        d.set_frozen(Shared::Wall, true);
        assert_eq!(d.shared_admit(Shared::Wall, [10, 0, 1, 10], 60_000).unwrap_err().status, 403);
    }

    #[test]
    fn flood_journals_once_a_minute() {
        let mut d = Demo::new(Limits::default(), None);
        for i in 0..1000 {
            let _ = d.admit(IP, 100 + i, 10);
        }
        let e: Vec<_> = d.entries(0, 100).collect();
        assert_eq!(e.len(), 1, "{e:?}");
        let _ = d.admit(IP, 100 + MINUTE_MS + 1, 10);
        let e: Vec<_> = d.entries(0, 100).collect();
        assert!(e.len() == 1 || e[1].suppressed > 900, "{e:?}");
    }

    #[test]
    fn parse_and_sizes() {
        let mut d = Demo::new(Limits::default(), None);
        let (l, a, c) = d.parse(IP, 1, br#"{"lang":"js","code":"return 42"}"#).unwrap();
        assert_eq!((l.as_str(), a.as_str(), c.as_str()), ("js", "run-js", "return 42"));
        let (_, _, c) = d.parse(IP, 1, br#"{"lang":"js","code":"a\nb \u00e9"}"#).unwrap();
        assert_eq!(c, "a\nb \u{e9}");
        assert_eq!(d.parse(IP, 1, b"nope").unwrap_err().0.limit, Limit::BadRequest);
        assert_eq!(d.parse(IP, 1, br#"{"lang":"go","code":"x"}"#).unwrap_err().0.limit, Limit::UnknownLang);
        let big = alloc::format!(r#"{{"lang":"js","code":"{}"}}"#, "a".repeat(65_537));
        let (r, _, n) = d.parse(IP, 1, big.as_bytes()).unwrap_err();
        assert_eq!(n, 65_537);
        assert_eq!((r.status, r.limit), (413, Limit::CodeTooLarge));
        let e = d.entries(0, 10).next().unwrap();
        assert_eq!((e.code_bytes, e.code_sha256.is_some()), (65_537, true));
        // a body over the limit is refused before parsing
        assert_eq!(d.admit([9, 9, 9, 9], 1, 200_000).unwrap_err().status, 413);
    }

    #[test]
    fn examples_of_lean_and_verus() {
        let mut d = Demo::new(Limits::default(), None);
        d.set_langs("js,python,lean:sort+fastfib+primes,verus:search");
        assert_eq!(d.langs, ["js", "python", "lean", "verus"]);
        let (l, a, p) = d.parse(IP, 1, br#"{"lang":"lean","example":"primes","input":"100"}"#).unwrap();
        assert_eq!((l.as_str(), a.as_str(), p.as_str()), ("lean", "run-lean-primes", "100"));
        // the input may be absent or empty; the code of js still works
        let (_, a, p) = d.parse(IP, 1, br#"{"lang":"verus","example":"search"}"#).unwrap();
        assert_eq!((a.as_str(), p.as_str()), ("run-verus-search", ""));
        assert_eq!(d.parse(IP, 1, br#"{"lang":"js","code":"1"}"#).unwrap().1, "run-js");
        // own code in Lean: 400 bad_request that names the examples
        let (r, lang, _) = d.parse(IP, 1, br#"{"lang":"lean","code":"def x := 1"}"#).unwrap_err();
        assert_eq!((r.status, r.limit, lang.as_deref()), (400, Limit::BadRequest, Some("lean")));
        let v: Value = serde_json::from_slice(&d.refusal(&r, lang.as_deref(), 0).2).unwrap();
        assert!(v["message"].as_str().unwrap().starts_with("Lean runs the built-in examples"), "{v}");
        assert!(v["message"].as_str().unwrap().contains("sort, fastfib, primes"));
        // an id that is not there; js without code
        let (r, lang, _) = d.parse(IP, 1, br#"{"lang":"lean","example":"../x"}"#).unwrap_err();
        assert_eq!((r.status, r.limit.code()), (400, "bad_example"));
        let v: Value = serde_json::from_slice(&d.refusal(&r, lang.as_deref(), 0).2).unwrap();
        assert_eq!(v["message"], "No such example in Lean. Examples: sort, fastfib, primes.");
        assert_eq!(d.parse(IP, 1, br#"{"lang":"js","example":"sort"}"#).unwrap_err().0.limit, Limit::BadRequest);
        // input: 4 KiB at most, journaled with its hash as code over its limit is
        let big = alloc::format!(r#"{{"lang":"verus","example":"search","input":"{}"}}"#, "7".repeat(4097));
        let (r, _, n) = d.parse(IP, 1, big.as_bytes()).unwrap_err();
        assert_eq!((r.status, r.limit.code(), n), (413, "input_too_large", 4097));
        let e = d.entries(0, 10).last().unwrap();
        assert_eq!((e.lang.as_str(), e.code_bytes, e.limit), ("verus", 4097, Limit::InputTooLarge));
        let ok = alloc::format!(r#"{{"lang":"verus","example":"search","input":"{}"}}"#, "7".repeat(4096));
        assert!(d.parse(IP, 1, ok.as_bytes()).is_ok());
        assert_eq!(d.entries(0, 10).count(), 1, "bad requests and examples are only counted");
    }

    #[test]
    fn admin_token() {
        let tok = "c0ffee";
        let h: [u8; 32] = Sha256::digest(tok.as_bytes()).into();
        let d = Demo::new(Limits::default(), Some(h));
        assert!(d.is_admin(Some("Bearer c0ffee")));
        assert!(!d.is_admin(Some("Bearer c0ffef")));
        assert!(!d.is_admin(None));
        assert!(!Demo::new(Limits::default(), None).is_admin(Some("Bearer c0ffee")));
    }
    #[test]
    fn a_run_and_its_answers() {
        let mut d = Demo::new(Limits::default(), None);
        let (app, h, r) = d.start(IP, "js".into(), "run-js".into(), b"return 1", 1_000, 1_050);
        assert_eq!(app, "run-js");
        assert_eq!(h[1], ("x-demo-run".to_string(), run_hex(r.run)));
        let ok = br#"{"ok":true,"stdout":"","stderr":"","result":"1","error":null,"truncated":false,"phases_us":{"load":10,"exec":20}}"#;
        let (st, hd, body) = d.finish(&r, 200, &[], ok, 4_050);
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!((st, v["status"].as_str(), v["output"]["result"].as_str()), (200, Some("ok"), Some("1")));
        assert_eq!(v["trace"]["total_us"], 3050);
        assert!(hd.iter().any(|(k, v)| k == "Server-Timing" && v.contains("cell;dur=3.00") && v.contains("runner-exec;dur=0.02")), "{hd:?}");
        // the cell stopped: journaled with the code's hash, no output
        let (st, _, body) = d.finish(&r, 503, &[("X-Uno-Spark-Error".into(), "cpu_limit".into())], b"{}", 5_000);
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!((st, v["status"].as_str(), v["error"].as_str()), (200, Some("limit"), Some("cpu_limit")));
        let e = d.entries(0, 9).last().unwrap();
        assert_eq!((e.limit, e.run, e.code_sha256), (Limit::CpuLimit, Some(r.run), Some(r.code_sha256)));
        // not JSON from the runner: ours to fix
        assert_eq!(d.finish(&r, 200, &[], b"oops", 5_000).0, 502);
        assert_eq!(d.finish(&r, 503, &[("x-uno-spark-error".into(), "unavailable".into())], b"", 5_000).0, 503);
        let a = d.admin("/admin/abuse?after=0&limit=5", 9).unwrap();
        assert_eq!(a["entries"][0]["limit"], "cpu_limit");
        assert_eq!(a["entries"][0]["ip"], "203.0.113.7");
        assert!(d.admin("/admin/stats", 9).unwrap()["counts"]["ok"] == 1);
        assert!(d.admin("/admin/other", 9).is_none());
    }

    #[test]
    fn wall_writes_have_their_own_rate_and_a_keyed_id() {
        let mut d = Demo::new(Limits { wall: SharedLimits { per_minute: 2, ..Limits::default().wall }, ..Limits::default() }, None);
        d.client_key = [7; 32];
        assert!(d.shared_admit(Shared::Wall, IP, 1).is_ok() && d.shared_admit(Shared::Wall, IP, 2).is_ok());
        let r = d.shared_admit(Shared::Wall, IP, 3).unwrap_err();
        assert_eq!((r.status, r.limit.code()), (429, "wall_rate_minute"));
        // runs are not touched by the wall's count
        assert!(d.admit(IP, 3, 10).is_ok());
        let id = d.client_id(IP);
        assert_eq!(id.len(), 32);
        assert_eq!(id, d.client_id(IP));
        assert_ne!(id, d.client_id([1, 2, 3, 4]));
        d.client_key = [8; 32];
        assert_ne!(id, d.client_id(IP));
        // RFC 4231 case 2 shape: the HMAC of a known key and message (key "Jefe" padded is not
        // ours: check against sha2's own HMAC-free composition instead)
        let mut k = [0u8; 64];
        k[..32].copy_from_slice(&[8; 32]);
        let i: [u8; 32] = Sha256::new().chain_update(k.map(|b| b ^ 0x36)).chain_update(IP).finalize().into();
        let o: [u8; 32] = Sha256::new().chain_update(k.map(|b| b ^ 0x5c)).chain_update(i).finalize().into();
        assert_eq!(d.client_id(IP), o[..16].iter().map(|b| alloc::format!("{b:02x}")).collect::<String>());
    }

    #[test]
    fn refusals_say_why() {
        let lim = Limits::default();
        let langs = vec!["js".to_string(), "python".to_string()];
        let (st, h, b) = refusal(&Refusal { status: 429, limit: Limit::RateMinute, retry_after_s: 6 }, &lim, &langs, None, 0);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!((st, v["error"].as_str(), v["retry_after_s"].as_u64()), (429, Some("rate_minute"), Some(6)));
        assert!(h.iter().any(|(k, v)| k == "Retry-After" && v == "6"));
        let (_, _, b) = refusal(&Refusal { status: 400, limit: Limit::UnknownLang, retry_after_s: 0 }, &lim, &langs, Some("go"), 0);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["message"], "Unknown language \"go\". This node runs: js, python.");
    }
}
