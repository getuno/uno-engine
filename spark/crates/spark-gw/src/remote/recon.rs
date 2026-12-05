// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Reconciliation instead of "everything anew" (docs/CONTROL_CHANNEL.md §7), the gateway's side.
//!
//! A node whose `Hello` says `caps=keep` does not forget what it holds when a session begins: its
//! entry goes on serving the deploys it has, and the first frame of the new session's gateway
//! says what becomes of them. This gateway says `SyncBegin` first, then registers its deploys as
//! it always did — under the numbers they have, so the node keeps each one it still holds as it
//! is, with its warm cells — and says `SyncEnd`: what was not named goes.
//!
//! * A session after a break of the link (the same process): the gateway's table names the
//!   deploys, the node keeps them. Nothing was unavailable at the node's entry meanwhile.
//! * A gateway that has just started knows no deploy. Without more it would end the
//!   reconciliation with nothing named — the node would drop everything, as a new session always
//!   did. A front that deploys its apps from its own storage ([`RemoteCells::adopt_held`]) takes
//!   them over instead: the reconciliation stays open, the node tells what it holds
//!   ([`RemoteCells::held`]), a deploy of the same account, name, signed manifest and memory is
//!   registered under the node's number for it — kept — and the front ends the reconciliation
//!   when it has gone through the list ([`RemoteCells::adopted`]).
//! * A node without `caps=keep`, or `SPARK_LINK_KEEP=0` here: not a frame of this is sent, the
//!   session is what it was before (the node forgets at its start).
//!
//! The node speaks first (§2.2, step 6). A node whose `Hello` says `caps=report` is asked in
//! `SyncBegin` — on a session with streams — to say by itself what its entry served. Its reports
//! come on the stream it opens (`REPORT`), numbered; the session's reader files them
//! ([`Inbox`]), the owner counts each once ([`RemoteCells::node_reports`]) and says so
//! ([`RemoteCells::node_report_counted`]) — a report whose acknowledgement was lost with the link
//! comes again on the next session and is acknowledged again without being counted. Any other
//! node, a link without streams, or `SPARK_LINK_REPORTS=0` here: the gateway asks. A node whose
//! `Hello` says `caps=usage-ask` answers the ask with that same numbered report
//! ([`RemoteCells::node_usage_ask`], review 11.11 LOW-8): it gives nothing up until it is
//! acknowledged, so an answer lost on its way is asked for again — the same report, counted
//! once. Any other node, or `SPARK_LINK_USAGE_ASK=0` here: `EdgeUsage`, as before (the node hands
//! its counts over with the answer; an answer lost is calls not billed).
//!
//! The last report counted of each node is kept between runs of this gateway
//! ([`CountedFile`], `$SPARK_STATE_DIR/node-reports-counted` in spark-serve): written before the
//! acknowledgement is sent, so a gateway that counted a report and stopped before the node had
//! the acknowledgement does not count it again in its next run — the node says it again, it is
//! acknowledged and not counted. The same node under another `boot_id` is counted as always.
//!
//! The node's policy (§9). To a node whose `Hello` says `caps=debt` every session says
//! `NodePolicy`: for how long the node renews an account's last batch of calls by itself when
//! this gateway is not there — `SPARK_NODE_DEBT_S` seconds, 0 (never, as before) unless set.
use super::*;
use spark_proto::report::{Report, Seen};
use spark_proto::{EdgeKvUse, EdgeLog, EdgeUse, SyncDeploy};

/// `SPARK_LINK_KEEP=0`: do not reconcile — the node forgets everything at the start of every
/// session, as before `caps=keep`. The way back without another build.
fn reconciles() -> bool {
    std::env::var("SPARK_LINK_KEEP").map_or(true, |v| v.trim() != "0")
}

/// `SPARK_LINK_REPORTS=0`: do not ask the node for its reports — ask what its entry served
/// (`EdgeUsage`), as before `caps=report`. The way back without another build.
fn reads_reports() -> bool {
    std::env::var("SPARK_LINK_REPORTS").map_or(true, |v| v.trim() != "0")
}

/// `SPARK_LINK_USAGE_ASK=0`: ask a node that does not report by `EdgeUsage`, as before
/// `caps=usage-ask`. The way back without another build.
fn asks_for_reports() -> bool {
    std::env::var("SPARK_LINK_USAGE_ASK").map_or(true, |v| v.trim() != "0")
}

/// `SPARK_NODE_DEBT_S`: the node's policy of docs/CONTROL_CHANNEL.md §9 — for how many seconds a
/// node that hears nothing from this gateway renews an account's last batch of calls by itself
/// (then 503 until a grant comes). Not set, 0, or not a number: never — an account under load
/// gets 429 `limit_exhausted` seconds after the gateway is gone, as it always did. The node
/// takes at most `spark_proto::report::DEBT_MAX_S`.
fn debt_s() -> u32 {
    std::env::var("SPARK_NODE_DEBT_S").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0)
}

/// The last report counted of each node — (`boot_id`, `seq`) by the node's address — kept in a
/// file between runs of the gateway (docs/CONTROL_CHANNEL.md §2.2). One line a node:
/// `ADDRESS BOOT_ID SEQ`. Written whole (a file beside it, `fsync`, renamed over it) each time a
/// report is counted, before its acknowledgement goes. A file that is not there: nothing was
/// counted (a gateway's first run). A file that does not read: said in the log, and taken as not
/// there — each report the nodes say again is counted, as before the file — until the next write.
pub(super) struct CountedFile {
    file: Option<std::path::PathBuf>,
    nodes: Mutex<BTreeMap<String, (u64, u64)>>,
    warning: Option<String>,
}

impl CountedFile {
    /// Kept in this process only (a gateway not told where its state is).
    pub(super) fn in_memory() -> CountedFile {
        CountedFile { file: None, nodes: Mutex::new(BTreeMap::new()), warning: None }
    }

    pub(super) fn open(file: std::path::PathBuf) -> CountedFile {
        let parse = |text: &str| -> Option<BTreeMap<String, (u64, u64)>> {
            let mut nodes = BTreeMap::new();
            for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                let mut w = line.split_ascii_whitespace();
                let (node, boot_id, seq) = (w.next()?, w.next()?.parse().ok()?, w.next()?.parse().ok()?);
                if w.next().is_some() {
                    return None;
                }
                nodes.insert(node.to_string(), (boot_id, seq));
            }
            Some(nodes)
        };
        let (nodes, warning) = match std::fs::read_to_string(&file) {
            Ok(text) => match parse(&text) {
                Some(nodes) => (nodes, None),
                None => (BTreeMap::new(), Some(format!("{}: a line that is not «address boot_id seq» — what the last run counted is not known: a report it counted and the node had not had acknowledged is counted again", file.display()))),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => (BTreeMap::new(), None),
            Err(e) => (BTreeMap::new(), Some(format!("{}: {e} — what the last run counted is not known: a report it counted and the node had not had acknowledged is counted again", file.display()))),
        };
        CountedFile { file: Some(file), nodes: Mutex::new(nodes), warning }
    }

    /// What is wrong with the file, for the log at start.
    pub(super) fn warning(&self) -> Option<&str> {
        self.warning.as_deref()
    }

    /// The last report counted of the node at `node`: (`boot_id`, `seq`).
    fn last(&self, node: &str) -> Option<(u64, u64)> {
        self.nodes.lock().unwrap_or_else(|e| e.into_inner()).get(node).copied()
    }

    /// Report `seq` of boot `boot_id` of the node at `node` is counted. Kept in memory whatever
    /// becomes of the file; a file that cannot be written is said in the log (the next run would
    /// count that report again, if the node had not had its acknowledgement).
    fn note(&self, node: &str, boot_id: u64, seq: u64) {
        let mut nodes = self.nodes.lock().unwrap_or_else(|e| e.into_inner());
        if nodes.get(node).is_some_and(|&(b, s)| b == boot_id && s >= seq) {
            return;
        }
        nodes.insert(node.to_string(), (boot_id, seq));
        let Some(file) = &self.file else { return };
        let text: String = nodes.iter().map(|(n, (b, s))| format!("{n} {b} {s}\n")).collect();
        let tmp = file.with_extension("tmp");
        let r = (|| {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, file)?;
            if let Some(dir) = file.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::File::open(dir)?.sync_all()?;
            }
            Ok::<(), io::Error>(())
        })();
        if let Err(e) = r {
            eprintln!("[spark-gw] {}: {e} — report {seq} of {node} is counted, but a run of the gateway after this one would not know it", file.display());
        }
    }
}

/// What the node of one session said by itself on the stream it opens (`REPORT`), as the
/// session's reader files it: read by the owner under the link's lock.
#[derive(Default)]
pub(super) struct Inbox(Mutex<Said>);

#[derive(Default)]
struct Said {
    /// Of the last `NodeState`: the boot the reports after it are numbered in.
    boot_id: u64,
    states: u64,
    csrs: u64,
    /// The last certificate request the node said (`NodeCsr`) in this session.
    csr: Option<Vec<u8>>,
    /// Frames this gateway does not know to be the node's own words (a newer node).
    other: u64,
    usage: VecDeque<(u64, Report)>,
}

/// The reports one session keeps unread: the node says one at a time and waits for its
/// acknowledgement, so more than a few is a node that does not keep to that.
const INBOX_MAX: usize = 8;

impl Inbox {
    /// The reader of the node's stream, for as long as the session lives. A stream nobody reads
    /// fills, and the node's answers to everybody wait behind the frame that does not fit.
    pub(super) fn read(&self, mut s: impl Read) {
        while let Ok((_, f)) = read_frame(&mut s) {
            let mut said = self.0.lock().unwrap();
            match f {
                Frame::NodeState { boot_id, .. } => {
                    said.boot_id = boot_id;
                    said.states += 1;
                }
                Frame::NodeUsage { seq, items, kv, logs, logs_dropped } => {
                    if said.usage.len() >= INBOX_MAX {
                        said.usage.pop_front(); // not acknowledged: the node says it again
                    }
                    let boot_id = said.boot_id;
                    said.usage.push_back((boot_id, Report { seq, items, kv, logs, logs_dropped }));
                }
                Frame::NodeCsr { csr } => {
                    said.csrs += 1;
                    said.csr = Some(csr);
                }
                _ => said.other += 1,
            }
        }
    }
}

/// One report of a node, to be counted ([`RemoteCells::node_reports`]): what its entry served
/// per app — (account, app, counts) — the KV of those requests, and the requests for the apps'
/// logs. An account of 0: a deploy the node no longer knows the owner of.
#[derive(Debug, Default)]
pub struct NodeReport {
    pub seq: u64,
    pub items: Vec<(u64, String, EdgeUse)>,
    pub kv: Vec<(u64, String, EdgeKvUse)>,
    pub logs: Vec<(u64, String, EdgeLog)>,
    pub logs_dropped: u64,
}

fn node_report(r: Report) -> NodeReport {
    let name = |app: Vec<u8>| String::from_utf8_lossy(&app).into_owned();
    NodeReport {
        seq: r.seq,
        items: r.items.into_iter().map(|i| (i.tenant, name(i.app), i.used)).collect(),
        kv: r.kv.into_iter().map(|i| (i.tenant, name(i.app), i.used)).collect(),
        logs: r.logs.into_iter().map(|i| (i.tenant, name(i.app), i.log)).collect(),
        logs_dropped: r.logs_dropped,
    }
}

/// What the link knows of the reconciliation of its session.
pub(super) struct Recon {
    /// `SPARK_LINK_KEEP` is not 0.
    allowed: bool,
    /// The node of the last `Hello` keeps what it holds (`caps=keep`) and this gateway reconciles:
    /// a session installed here starts with `SyncBegin`.
    on: bool,
    /// Between this session's `SyncBegin` and its `SyncEnd`.
    open: bool,
    /// What the node said it holds at `SyncBegin`, less what was registered under its number since.
    held: Vec<SyncDeploy>,
    /// The owner takes over what the node holds ([`RemoteCells::adopt_held`]): `SyncEnd` is its
    /// to say, once ([`RemoteCells::adopted`]).
    adopting: bool,
    /// Reconciliations ended, and over all of them: deploys the node kept as they were, made,
    /// removed at the end.
    ended: u64,
    kept: u64,
    added: u64,
    dropped: u64,
    /// `SPARK_LINK_REPORTS` is not 0, and the node of the last `Hello` reports (`caps=report`).
    reports_allowed: bool,
    reports_cap: bool,
    /// This session's `SyncBegin` asked the node for its reports: its usage is not asked for.
    reporting: bool,
    /// `SPARK_LINK_USAGE_ASK` is not 0, and the node of the last `Hello` answers `NodeUsageAsk`
    /// with its report (`caps=usage-ask`).
    usage_ask_allowed: bool,
    usage_ask_cap: bool,
    /// The report [`RemoteCells::node_usage_ask`] gave to count last, and the session it came
    /// on: it is acknowledged on that session only.
    asked: Option<(u64, u64)>,
    /// The last report counted, over every session of this gateway — and of the runs before it,
    /// as [`CountedFile`] has it.
    seen: Seen,
    /// Where it is kept between runs, and this node's line in it (its address; `None`: a link
    /// that is not opened again by address — nothing is kept).
    counted_file: Arc<CountedFile>,
    node: Option<String>,
    /// Reports counted and not yet said counted ([`RemoteCells::node_report_counted`]): the boot
    /// each is of.
    counting: VecDeque<(u64, u64)>,
    /// Reports counted, and those that came again and were only acknowledged again.
    reports: u64,
    report_dups: u64,
    /// What else nodes said by themselves: `NodeState`, `NodeCsr`, frames this gateway does not
    /// know as a node's own words.
    said: (u64, u64, u64),
    /// `SPARK_NODE_DEBT_S`, and whether the node of the last `Hello` takes it (`caps=debt`).
    debt_s: u32,
    debt_cap: bool,
}

impl Recon {
    /// `node`: the node's address, its line in [`CountedFile`].
    pub(super) fn new(system: &str, node: Option<&str>, counted_file: Arc<CountedFile>) -> Recon {
        let allowed = reconciles();
        let mut r = Recon {
            allowed,
            on: false,
            open: false,
            held: Vec::new(),
            adopting: false,
            ended: 0,
            kept: 0,
            added: 0,
            dropped: 0,
            reports_allowed: reads_reports(),
            reports_cap: false,
            reporting: false,
            usage_ask_allowed: asks_for_reports(),
            usage_ask_cap: false,
            asked: None,
            seen: Seen::new(),
            counted_file: Arc::new(CountedFile::in_memory()),
            node: node.map(str::to_string),
            counting: VecDeque::new(),
            reports: 0,
            report_dups: 0,
            said: (0, 0, 0),
            debt_s: debt_s(),
            debt_cap: false,
        };
        r.greeted(system);
        r.remember(counted_file);
        r
    }

    /// Keep the last report counted in `file`, and take what it has of this node: a report of
    /// that boot up to that number is acknowledged and not counted.
    pub(super) fn remember(&mut self, file: Arc<CountedFile>) {
        self.seen = match self.node.as_deref().and_then(|n| file.last(n)) {
            Some((boot_id, seq)) => Seen::remembered(boot_id, seq),
            None => Seen::new(),
        };
        self.counted_file = file;
    }

    /// A report the owner is to count now.
    fn counting(&mut self, boot_id: u64, seq: u64) {
        if self.counting.len() >= 2 * INBOX_MAX {
            self.counting.pop_front();
        }
        self.counting.push_back((boot_id, seq));
    }

    /// Report `seq` is counted: kept as such between runs before it is acknowledged.
    fn counted(&mut self, seq: u64) {
        let Some(i) = self.counting.iter().position(|&(_, s)| s == seq) else { return };
        let (boot_id, _) = self.counting.remove(i).unwrap();
        if let Some(node) = &self.node {
            self.counted_file.note(node, boot_id, seq);
        }
    }

    /// The `Hello` of a new session.
    pub(super) fn greeted(&mut self, system: &str) {
        self.on = self.allowed && spark_proto::has_cap(system, spark_proto::CAP_KEEP);
        self.open = false;
        self.held.clear();
        self.reports_cap = self.on && self.reports_allowed && spark_proto::has_cap(system, spark_proto::CAP_REPORT);
        self.reporting = false;
        self.usage_ask_cap = self.usage_ask_allowed && spark_proto::has_cap(system, spark_proto::CAP_USAGE_ASK);
        self.debt_cap = spark_proto::has_cap(system, spark_proto::CAP_DEBT);
    }

    /// For the gateway's `/healthz` and the report, next to `gateway_link_streams`.
    pub(super) fn stats(&self, out: &mut Vec<(String, u64)>) {
        // 1: the node keeps what it holds across sessions and this gateway reconciles.
        out.push(("gateway_link_keep".into(), self.on as u64));
        out.push(("gateway_link_sync_open".into(), self.open as u64));
        for (n, v) in [("ended", self.ended), ("kept", self.kept), ("added", self.added), ("dropped", self.dropped)] {
            out.push((format!("gateway_link_sync_{n}"), v));
        }
        // 1: this session's node says what its entry served by itself (`caps=report`, streams).
        out.push(("gateway_link_reports".into(), self.reporting as u64));
        // 1: this session's node is asked for its report and keeps it until it is acknowledged
        // (`caps=usage-ask`; with `gateway_link_reports` 1 it says it by itself instead).
        out.push(("gateway_link_usage_ask".into(), (self.usage_ask_cap && !self.reporting) as u64));
        out.push(("gateway_node_reports".into(), self.reports));
        out.push(("gateway_node_report_dups".into(), self.report_dups));
        for (n, v) in [("states", self.said.0), ("csrs", self.said.1), ("unknown", self.said.2)] {
            out.push((format!("gateway_node_said_{n}"), v));
        }
        // The node's policy this gateway sets (`SPARK_NODE_DEBT_S`; 0: none), and 1 if the node takes one.
        out.push(("gateway_node_debt_s".into(), self.debt_s as u64));
        out.push(("gateway_node_debt_taken".into(), self.debt_cap as u64));
    }
}

/// The inbox of the session's reports, on a link with streams.
fn inbox(link: &Link) -> Option<&Arc<Inbox>> {
    match link {
        Link::Streams(s) => Some(&s.reports),
        _ => None,
    }
}

impl Conn {
    /// The first frame of a session installed on a node that keeps: `SyncBegin`, and what the
    /// node holds. New deploys are numbered above every number the node has, whoever made it.
    /// Nothing is sent to a node without `caps=keep`.
    ///
    /// Then the node's policy (§9), to a node that takes one (`caps=debt`) — in every session,
    /// also when it is "none": a node keeps the last one it was told.
    pub(super) fn sync_begin(&mut self, next_deploy: &AtomicU64) -> Result<(), Fail> {
        if self.recon.on {
            self.sync_say_begin(next_deploy)?;
        }
        if self.recon.debt_cap {
            let Some(link) = self.link.as_mut() else { return Err(Fail::Link(io::ErrorKind::NotConnected.into())) };
            link.tell(&Frame::NodePolicy { debt_s: self.recon.debt_s })?;
        }
        Ok(())
    }

    fn sync_say_begin(&mut self, next_deploy: &AtomicU64) -> Result<(), Fail> {
        let Some(link) = self.link.as_mut() else { return Err(Fail::Link(io::ErrorKind::NotConnected.into())) };
        // The node's reports are read on the stream it opens: only a session with streams has one.
        let reports = self.recon.reports_cap && inbox(link).is_some();
        match link.via().call(&[Frame::SyncBegin { reports }])? {
            Frame::SyncHeld { held } => {
                self.recon.reporting = reports;
                // (the gateway's own deploys have reserved numbers at the top: not counted)
                if let Some(top) = held.iter().map(|h| h.deploy).filter(|d| *d < u64::MAX / 2).max() {
                    next_deploy.fetch_max(top + 1, Ordering::Relaxed);
                }
                self.recon.held = held;
                self.recon.open = true;
                Ok(())
            }
            f => Err(out_of_step(format!("expected SyncHeld, got {f:?}"))),
        }
    }

    /// `SyncEnd`: the node removes what this session did not name. Nothing without an open
    /// reconciliation.
    pub(super) fn sync_end(&mut self) -> Result<(), Fail> {
        if !self.recon.open {
            return Ok(());
        }
        let Some(link) = self.link.as_mut() else { return Err(Fail::Link(io::ErrorKind::NotConnected.into())) };
        match link.via().call(&[Frame::SyncEnd])? {
            Frame::SyncDone { kept, added, dropped } => {
                let r = &mut self.recon;
                r.open = false;
                r.held.clear();
                r.ended += 1;
                r.kept += kept as u64;
                r.added += added as u64;
                r.dropped += dropped as u64;
                if kept + added + dropped > 0 {
                    eprintln!("[spark-gw] cell system reconciled: {kept} deploys kept as they were, {added} made, {dropped} removed");
                }
                Ok(())
            }
            f => Err(out_of_step(format!("expected SyncDone, got {f:?}"))),
        }
    }

    /// `NodeUsageAck`, on the stream of settings.
    fn report_ack(&mut self, seq: u64) {
        let Some(link) = self.link.as_mut() else { return };
        if let Err(e) = link.tell(&Frame::NodeUsageAck { seq }) {
            self.lost(&e);
        }
    }

    /// The session's deploys and settings are registered: the reconciliation ends — unless the
    /// owner is taking over what the node holds, then it ends it.
    pub(super) fn sync_installed(&mut self) -> Result<(), Fail> {
        if self.recon.adopting {
            let n = self.recon.held.iter().filter(|h| !self.deploys.contains_key(&h.deploy)).count();
            if self.recon.open && n > 0 {
                eprintln!("[spark-gw] cell system holds {n} deploys this gateway has not made: it keeps serving them until they are taken over");
            }
            return Ok(());
        }
        self.sync_end()
    }

    /// The number for a new deploy while what the node holds is being taken over: the node's own
    /// number of this very deploy — the account, the name, the signed manifest and the memory —
    /// if it holds one that this gateway has not registered. `None`: the next free number.
    pub(super) fn held_number(&mut self, tenant: u64, app: &str, signed: &[u8], mem_bytes: u64) -> Option<u64> {
        if !self.recon.open || self.link.is_none() || self.recon.held.is_empty() {
            return None;
        }
        let sig = sha256(signed);
        let (deploys, making) = (&self.deploys, &self.making);
        let free = |h: &SyncDeploy| !deploys.contains_key(&h.deploy) && !making.contains_key(&h.deploy);
        let i = self.recon.held.iter().position(|h| h.tenant == tenant && h.app == app.as_bytes() && h.sig == sig && h.mem_bytes == mem_bytes && free(h))?;
        Some(self.recon.held.remove(i).deploy)
    }
}

impl RemoteCells {
    /// What the node's entry served, as the node said it by itself since this was last asked:
    /// the reports to count, each once — then [`RemoteCells::node_report_counted`]. A report
    /// that was counted before (its acknowledgement was lost with the link, the node said it
    /// again) is acknowledged again here and not returned. `None`: this session's node does not
    /// report (or there is no session): ask it ([`RemoteCells::edge_usage`]), as before.
    pub fn node_reports(&self) -> Option<Vec<NodeReport>> {
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        if !c.recon.reporting {
            return None;
        }
        let said: Vec<(u64, Report)> = {
            let mut said = inbox(c.link.as_ref()?)?.0.lock().unwrap();
            c.recon.said.0 += std::mem::take(&mut said.states);
            c.recon.said.1 += std::mem::take(&mut said.csrs);
            c.recon.said.2 += std::mem::take(&mut said.other);
            said.usage.drain(..).collect()
        };
        let mut out = Vec::new();
        for (boot_id, r) in said {
            if !c.recon.seen.fresh(boot_id, r.seq) {
                c.recon.report_dups += 1;
                c.report_ack(r.seq);
                continue;
            }
            c.recon.reports += 1;
            c.recon.counting(boot_id, r.seq);
            out.push(node_report(r));
        }
        Some(out)
    }

    /// The certificate request of the node's own TLS key as the node said it by itself in this
    /// session (`NodeCsr`, §2.2) — the one it has now: it says it again when it changes. `None`:
    /// this session's node does not report, or has said none yet — ask it
    /// ([`RemoteCells::edge_csr`]), as before.
    pub fn node_csr(&self) -> Option<Vec<u8>> {
        let c = self.conn.lock().unwrap();
        if !c.recon.reporting {
            return None;
        }
        inbox(c.link.as_ref()?)?.0.lock().unwrap().csr.clone()
    }

    /// How many `NodeCsr` the nodes of this gateway's sessions have said: a new number is a
    /// request to look at (a new key after the node's reboot), at once rather than at the next
    /// round of the certificate's keeper.
    pub fn node_csrs(&self) -> u64 {
        let c = self.conn.lock().unwrap();
        let now = c.link.as_ref().and_then(inbox).map_or(0, |i| i.0.lock().unwrap().csrs);
        c.recon.said.1 + now
    }

    /// Report `seq` of [`RemoteCells::node_reports`] is in the meter: the node may forget it
    /// and say the next. A link error is not this call's failure — the node says the report
    /// again on the next session, and it is acknowledged then. Kept as counted between runs of
    /// the gateway ([`CountedFile`]) before the acknowledgement goes.
    pub fn node_report_counted(&self, seq: u64) {
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        c.recon.counted(seq);
        if let Some((epoch, asked)) = c.recon.asked {
            if asked == seq {
                c.recon.asked = None;
                // Asked on a session that is over: the node of this one may be another boot with
                // a report of the same number, not counted — not acknowledged here. The same node
                // gives the same report again to the next ask: a repeat, acknowledged then.
                if c.epoch != epoch {
                    return;
                }
            }
        }
        c.report_ack(seq);
    }

    /// A node that does not say its reports by itself (a link without streams,
    /// `SPARK_LINK_REPORTS=0`) and answers `NodeUsageAsk` (`caps=usage-ask`, review 11.11 LOW-8):
    /// it is asked for its report — what its entry served, numbered, kept on the node until this
    /// gateway acknowledges it ([`RemoteCells::node_report_counted`]). An answer lost on its way
    /// loses nothing: the next ask gets the same report, with what was served since left for the
    /// one after. A report counted before (the acknowledgement was lost) is acknowledged again
    /// and not returned.
    ///
    /// `None`: not this way — the node reports by itself ([`RemoteCells::node_reports`]), or it
    /// does not answer the ask (a node from before it, `SPARK_LINK_USAGE_ASK=0`): ask it by
    /// [`RemoteCells::edge_usage`], as before. `Some(Err)`: no answer (count nothing now; the
    /// node still has it all).
    pub fn node_usage_ask(&self) -> Option<Result<Vec<NodeReport>, String>> {
        {
            let mut guard = self.conn.lock().unwrap();
            let c = &mut *guard;
            if let Err(e) = self.ensure(c) {
                return Some(Err(e));
            }
            if c.recon.reporting || !c.recon.usage_ask_cap {
                return None;
            }
        }
        let (boot_id, r, epoch) = match self.edge_exchange_at(&Frame::NodeUsageAsk) {
            Err(e) => return Some(Err(e)),
            Ok((Frame::NodeUsageReply { boot_id, seq, items, kv, logs, logs_dropped }, epoch)) => (boot_id, Report { seq, items, kv, logs, logs_dropped }, epoch),
            Ok((other, epoch)) => {
                self.out_of_step(epoch, "expected NodeUsageReply");
                return Some(Err(format!("expected NodeUsageReply, got {other:?}")));
            }
        };
        if r.seq == 0 {
            return Some(Ok(Vec::new()));
        }
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        if !c.recon.seen.fresh(boot_id, r.seq) {
            c.recon.report_dups += 1;
            if c.epoch == epoch {
                c.report_ack(r.seq);
            }
            return Some(Ok(Vec::new()));
        }
        c.recon.reports += 1;
        c.recon.counting(boot_id, r.seq);
        c.recon.asked = Some((epoch, r.seq));
        Some(Ok(vec![node_report(r)]))
    }

    /// The first session of a gateway that connects by itself (the CLI gateway, the suites): it
    /// is not installed as later ones are — nothing is registered yet, and it is not reconciled
    /// (the node starts anew, as it always did for a gateway that has just started). The node's
    /// policy is said all the same, to a node that takes one.
    pub(super) fn first_session(&self) {
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        if !c.recon.debt_cap {
            return;
        }
        let Some(link) = c.link.as_mut() else { return };
        if let Err(e) = link.tell(&Frame::NodePolicy { debt_s: c.recon.debt_s }) {
            c.lost(&e);
        }
    }

    /// Tests: a gateway with `SPARK_LINK_REPORTS=0`.
    #[cfg(test)]
    pub(super) fn no_reports(self) -> RemoteCells {
        self.conn.lock().unwrap().recon.reports_allowed = false;
        self
    }

    /// Tests: a gateway with `SPARK_LINK_USAGE_ASK=0`.
    #[cfg(test)]
    pub(super) fn no_usage_ask(self) -> RemoteCells {
        self.conn.lock().unwrap().recon.usage_ask_allowed = false;
        self
    }

    /// Tests: a gateway that keeps what it counted in `file` (spark-serve: `<state>/node-reports-counted`).
    #[cfg(test)]
    pub(super) fn counting_into(self, file: Arc<CountedFile>) -> RemoteCells {
        self.conn.lock().unwrap().recon.remember(file);
        self
    }

    /// Tests: a gateway with `SPARK_NODE_DEBT_S=debt_s`.
    #[cfg(test)]
    pub(super) fn with_debt(self, debt_s: u32) -> RemoteCells {
        self.conn.lock().unwrap().recon.debt_s = debt_s;
        self
    }

    /// The owner deploys its apps from its own storage and takes over what the node holds
    /// (docs/CONTROL_CHANNEL.md §7): from the next session on, a reconciliation is left open
    /// until [`RemoteCells::adopted`]. Said once, before the link is first made; without it a
    /// gateway that has just started ends its first reconciliation with nothing named, and the
    /// node drops what it held — as a new session always did.
    pub fn adopt_held(&self) {
        self.conn.lock().unwrap().recon.adopting = true;
    }

    /// While what the node holds is being taken over: the apps (account, name) of the deploys it
    /// holds that this gateway has not registered. A deploy of one of them
    /// ([`RemoteCells::deploy`]) with the manifest and the memory the node has it under is kept
    /// by the node as it is. `None`: nothing is being taken over (no session, a node that does
    /// not keep, or it is done).
    pub fn held(&self) -> Option<Vec<(u64, String)>> {
        let c = self.conn.lock().unwrap();
        if !c.recon.adopting || !c.recon.open || c.link.is_none() {
            return None;
        }
        Some(c.recon.held.iter().filter(|h| h.tenant != 0 && !c.deploys.contains_key(&h.deploy)).map(|h| (h.tenant, String::from_utf8_lossy(&h.app).into_owned())).collect())
    }

    /// The owner has deployed what it wanted of what the node held: the reconciliation ends,
    /// the node removes the rest. `false`: not now (the link is down, or went on the way) — the
    /// next session begins again and this is to be said again. `true`: done, or there was
    /// nothing to end; later sessions are reconciled by the gateway alone.
    pub fn adopted(&self) -> bool {
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        if !c.recon.adopting {
            return true;
        }
        if c.link.is_none() {
            return false;
        }
        match c.sync_end() {
            Ok(()) => {
                c.recon.adopting = false;
                true
            }
            Err(Fail::Link(e)) => {
                c.lost(&e);
                false
            }
            Err(Fail::App(e)) => {
                eprintln!("[spark-gw] the end of the reconciliation: {e}");
                false
            }
        }
    }

    /// Tests: a gateway with `SPARK_LINK_KEEP=0`.
    #[cfg(test)]
    pub(super) fn no_keep(self) -> RemoteCells {
        {
            let mut c = self.conn.lock().unwrap();
            c.recon.allowed = false;
            c.recon.on = false;
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    const SHARED: [u8; spark_link::KEY_LEN] = [0x5b; spark_link::KEY_LEN];

    /// What a node that keeps holds, by the seL4 manager's rule (`spark_proto::sync::Sync`, the
    /// very bookkeeping the manager and the model use): deploys by number with their identity,
    /// how many times a deploy was made (a kept one is not made again — its cells stay), and the
    /// frames of every session.
    #[derive(Default)]
    struct Held {
        sync: spark_proto::sync::Sync,
        deploys: BTreeMap<u64, SyncDeploy>,
        made: u64,
        seen: Vec<(u64, String)>,
        done: Vec<(u32, u32, u32)>,
        /// The node's own reports, by the manager's rule too (`spark_proto::report::Ledger`):
        /// the session in force, whether its gateway asked for reports (every `SyncBegin`'s
        /// word), what the entry served and nobody was told yet, the policies it was sent.
        session: u64,
        report: spark_proto::report::Ledger,
        asked: Vec<bool>,
        state_said: bool,
        served: Vec<spark_proto::NodeUse>,
        policies: Vec<u32>,
        /// The certificate request of the node's key, and the one said in this session
        /// (`NodeCsr`: when there is one, and when it changes).
        csr: Vec<u8>,
        csr_said: Vec<u8>,
        /// The acknowledgements do not arrive (lost on their way, as with a link that breaks).
        deaf: bool,
        /// Answers to `NodeUsageAsk` to lose: the link breaks instead of each (`cut_now`).
        lose: u32,
        cut_now: bool,
    }

    impl Held {
        fn session(&mut self, session: u64) {
            self.session = session;
            self.sync.session();
            self.report.session();
            self.state_said = false;
            self.csr_said.clear();
        }

        /// What the node says by itself now, on the stream it opened in `session`; `None`: that
        /// session is over. `now_ms`: the node's clock.
        fn says(&mut self, session: u64, now_ms: u64) -> Option<Vec<Frame>> {
            use spark_proto::report::Due;
            if session != self.session {
                return None;
            }
            let mut out = Vec::new();
            if !self.report.is_on() {
                return Some(out);
            }
            if !self.state_said {
                self.state_said = true;
                out.push(Frame::NodeState { boot_id: 55, config_gen: self.made, deploys: self.deploys.len() as u32, csr_hash: 0, seal_pk: vec![] });
            }
            if !self.csr.is_empty() && self.csr != self.csr_said {
                self.csr_said = self.csr.clone();
                out.push(Frame::NodeCsr { csr: self.csr.clone() });
            }
            match self.report.due(now_ms) {
                Due::Again => out.extend(self.report.again(now_ms).map(|r| r.frame())),
                Due::Fresh => {
                    let items = std::mem::take(&mut self.served);
                    out.extend(self.report.fresh(now_ms, items, vec![], vec![], 0).map(|r| r.frame()));
                }
                Due::Nothing => {}
            }
            Some(out)
        }

        fn frame(&mut self, session: u64, f: &Frame) -> Option<Frame> {
            self.seen.push((session, format!("{f:?}").split([' ', '{', '(']).next().unwrap().to_string()));
            if self.sync.first(matches!(f, Frame::SyncBegin { .. })) {
                self.deploys.clear();
            }
            match f {
                Frame::SyncBegin { reports } => {
                    self.sync.begin();
                    self.asked.push(*reports);
                    if *reports {
                        self.report.open();
                    }
                    Some(Frame::SyncHeld { held: self.deploys.values().cloned().collect() })
                }
                Frame::NodeUsageAck { seq } => {
                    if !self.deaf {
                        self.report.ack(*seq);
                    }
                    None
                }
                Frame::NodePolicy { debt_s } => {
                    self.policies.push(*debt_s);
                    None
                }
                // by the manager's rule (`node_ask`): the report that waits, or a new one
                Frame::NodeUsageAsk => {
                    if !self.report.is_pending() {
                        let items = std::mem::take(&mut self.served);
                        let _ = self.report.fresh(0, items, vec![], vec![], 0);
                    }
                    let reply = match self.report.waiting() {
                        Some(r) => r.reply(55),
                        None => Frame::NodeUsageReply { boot_id: 55, seq: 0, items: vec![], kv: vec![], logs: vec![], logs_dropped: 0 },
                    };
                    if self.lose > 0 {
                        self.lose -= 1;
                        self.cut_now = true;
                        return None;
                    }
                    Some(reply)
                }
                // a gateway that asks gets everything, the report that waited too
                Frame::EdgeUsage => {
                    let back = self.report.take_back().map(|r| r.items).unwrap_or_default();
                    let items = back.into_iter().chain(std::mem::take(&mut self.served)).map(|i| i.used).collect();
                    Some(Frame::EdgeUsageReply { items, logs: vec![], logs_dropped: 0 })
                }
                Frame::SyncEnd => {
                    let held: Vec<u64> = self.deploys.keys().copied().collect();
                    let counts = match self.sync.end(held.into_iter()) {
                        Some((unnamed, counts)) => {
                            unnamed.iter().for_each(|d| drop(self.deploys.remove(d)));
                            counts
                        }
                        None => (0, 0, 0),
                    };
                    self.done.push(counts);
                    Some(Frame::SyncDone { kept: counts.0, added: counts.1, dropped: counts.2 })
                }
                // (every artifact is on the machine already: this is about deploys)
                Frame::ArtifactOffer { hash, .. } => Some(Frame::ArtifactStored { hash: *hash, error: None }),
                Frame::DeploySigned { deploy, tenant, app, signed, mem_bytes, .. } => {
                    let d = SyncDeploy { deploy: *deploy, tenant: *tenant, app: app.clone(), sig: sha256(signed), mem_bytes: *mem_bytes };
                    let same = self.deploys.get(deploy) == Some(&d);
                    if !self.sync.keeps(*deploy, same) {
                        self.deploys.insert(*deploy, d);
                        self.made += 1;
                        self.sync.made(*deploy);
                    }
                    Some(Frame::Deployed { deploy: *deploy, error: None })
                }
                Frame::Undeploy { deploy } => {
                    self.deploys.remove(deploy);
                    self.sync.removed(*deploy);
                    None
                }
                Frame::Stats => Some(Frame::StatsReply { items: vec![] }),
                Frame::EdgeCsr => Some(Frame::EdgeCsrReply { csr: self.csr.clone() }),
                _ => None,
            }
        }
    }

    /// A node on the network that keeps what it holds from session to session, with streams or
    /// from before them; sessions over the shared key.
    struct Node {
        addr: String,
        held: Arc<Mutex<Held>>,
        /// Ends the session in force, as a cable pulled.
        cuts: Arc<Mutex<Vec<Box<dyn Fn() + Send>>>>,
    }

    impl Node {
        fn start(label: &'static str, streams: bool) -> Node {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let node = Node { addr: l.local_addr().unwrap().to_string(), held: Arc::default(), cuts: Arc::default() };
            let (held, cuts) = (node.held.clone(), node.cuts.clone());
            std::thread::spawn(move || {
                for (n, sock) in l.incoming().enumerate() {
                    let (sock, session) = (sock.unwrap(), n as u64 + 1);
                    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let features = if streams { spark_link::FEAT_MUX } else { 0 };
                    let keys = spark_link::accept::Accept { kk: None, psk: Some(&SHARED), line: spark_link::kk::LINE_CONTROL, features, boot_id: *b"bootid55" };
                    let hello = Frame::Hello { system: label.as_bytes().to_vec(), max_cells: 4 };
                    let held = held.clone();
                    if streams {
                        let Ok((chan, _)) = chan::accept(sock, &keys, chan::Config::responder()) else { continue };
                        held.lock().unwrap().session(session);
                        let c = chan.clone();
                        cuts.lock().unwrap().push(Box::new(move || c.kill("the test pulls the cable")));
                        std::thread::spawn(move || {
                            let mut report = chan.open(service::REPORT, false, None).unwrap();
                            write_frame(&mut report, 0, &hello).unwrap();
                            // The node's own words go on that stream for as long as the session
                            // lives. Its clock runs a hundred times faster than the test's: a
                            // report every 50 ms.
                            let (says, t0) = (held.clone(), Instant::now());
                            std::thread::spawn(move || loop {
                                std::thread::sleep(Duration::from_millis(5));
                                let Some(frames) = says.lock().unwrap().says(session, t0.elapsed().as_millis() as u64 * 100) else { return };
                                if frames.iter().any(|f| write_frame(&mut report, 0, f).is_err()) {
                                    return;
                                }
                            });
                            while let Ok(Some(mut s)) = chan.accept(None) {
                                let (held, chan) = (held.clone(), chan.clone());
                                std::thread::spawn(move || {
                                    while let Ok((id, f)) = read_frame(&mut s) {
                                        let (answer, cut) = held_answer(&held, session, &f);
                                        if cut {
                                            return chan.kill("the test loses the answer");
                                        }
                                        if answer.is_some_and(|a| write_frame(&mut s, id, &a).is_err()) {
                                            return;
                                        }
                                    }
                                    let _ = s.finish();
                                });
                            }
                        });
                    } else {
                        let (cut, lose) = (sock.try_clone().unwrap(), sock.try_clone().unwrap());
                        let Ok((tx, mut rx, _)) = spark_link::duplex::accept_any(sock, &keys) else { continue };
                        held.lock().unwrap().session(session);
                        cuts.lock().unwrap().push(Box::new(move || drop(cut.shutdown(std::net::Shutdown::Both))));
                        let tx = Arc::new(Mutex::new(tx));
                        let pong = tx.clone();
                        rx.on_ping = Some(Box::new(move |echo| pong.lock().unwrap().pong(echo)));
                        std::thread::spawn(move || {
                            write_frame(&mut *tx.lock().unwrap(), 0, &hello).unwrap();
                            while let Ok((id, f)) = read_frame(&mut rx) {
                                let (answer, cut) = held_answer(&held, session, &f);
                                if cut {
                                    return drop(lose.shutdown(std::net::Shutdown::Both));
                                }
                                if answer.is_some_and(|a| write_frame(&mut *tx.lock().unwrap(), id, &a).is_err()) {
                                    return;
                                }
                            }
                        });
                    }
                }
            });
            node
        }

        fn target(&self, streams: bool) -> Target {
            Target { addr: self.addr.clone(), dial: Some(Arc::new(spark_link::dial::Dial::shared(SHARED))), dead_after: Duration::from_secs(5), streams }
        }

        /// A gateway that reconnects inline (the CLI gateway, the suites), connected.
        fn inline(&self, streams: bool) -> RemoteCells {
            let t = self.target(streams);
            let (link, boot_id) = open_secure(&t).unwrap();
            assert_eq!(matches!(link, Link::Streams(_)), streams);
            RemoteCells::greeted(link, Some(t), boot_id).unwrap()
        }

        /// A gateway of a front (spark-serve): its thread keeps the link; not connected yet.
        fn background(&self) -> RemoteCells {
            RemoteCells::with(None, Some(self.target(true)), [0; 8], String::new(), 0, true)
        }

        fn cut(&self) {
            self.cuts.lock().unwrap().last().unwrap()();
        }

        fn deploys(&self) -> Vec<u64> {
            self.held.lock().unwrap().deploys.keys().copied().collect()
        }

        /// The frames of `session` by their names, once there are `n` of them.
        fn frames(&self, session: u64, n: usize) -> Vec<String> {
            let by = Instant::now() + Duration::from_secs(10);
            loop {
                let of: Vec<String> = self.held.lock().unwrap().seen.iter().filter(|(s, _)| *s == session).map(|(_, f)| f.clone()).collect();
                if of.len() >= n {
                    return of;
                }
                assert!(Instant::now() < by, "the node saw {} frames of session {session}, not {n}: {of:?}", of.len());
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        /// (wiped, kept, added, dropped) over the node's life, and deploys made.
        fn counts(&self) -> ((u64, u64, u64, u64), u64) {
            let h = self.held.lock().unwrap();
            let s = h.sync.stats;
            ((s.wiped, s.kept, s.added, s.dropped), h.made)
        }
    }

    impl Node {
        /// The node's entry served requests: (account, app, deploy, calls) each. `deaf`: from
        /// now on the gateway's acknowledgements are lost on their way (or arrive again).
        fn serve(&self, rows: &[(u64, &str, u64, u64)], deaf: bool) {
            let mut h = self.held.lock().unwrap();
            h.deaf = deaf;
            for (tenant, app, deploy, calls) in rows {
                let used = EdgeUse { deploy: *deploy, calls: *calls, ok: *calls, ..Default::default() };
                h.served.push(spark_proto::NodeUse { tenant: *tenant, app: app.as_bytes().to_vec(), used });
            }
        }

        /// How many frames of that name the node has seen.
        fn saw(&self, name: &str) -> usize {
            self.held.lock().unwrap().seen.iter().filter(|(_, f)| f == name).count()
        }

        /// What every `SyncBegin` asked of the node's reports, the policies it was sent, and
        /// whether a report waits for its acknowledgement.
        fn told(&self) -> (Vec<bool>, Vec<u32>, bool) {
            let h = self.held.lock().unwrap();
            (h.asked.clone(), h.policies.clone(), h.report.is_pending())
        }
    }

    /// The node's answer to `f`, and whether the link is to break instead.
    fn held_answer(held: &Mutex<Held>, session: u64, f: &Frame) -> (Option<Frame>, bool) {
        let mut h = held.lock().unwrap();
        let answer = h.frame(session, f);
        (answer, std::mem::take(&mut h.cut_now))
    }

    /// The reports the gateway has to count now, counted: (seq, account, app, calls) of each row.
    fn counted(r: &RemoteCells) -> Option<Vec<(u64, u64, String, u64)>> {
        let reports = r.node_reports()?;
        let rows = reports.iter().flat_map(|n| n.items.iter().map(|(a, app, u)| (n.seq, *a, app.clone(), u.calls))).collect();
        reports.iter().for_each(|n| r.node_report_counted(n.seq));
        Some(rows)
    }

    /// Reports until there are `n` rows (they come one report a period).
    fn counted_until(r: &RemoteCells, n: usize) -> Vec<(u64, u64, String, u64)> {
        let rows = std::cell::RefCell::new(Vec::new());
        until("the node's reports did not come", || {
            rows.borrow_mut().extend(counted(r).expect("a node that reports"));
            rows.borrow().len() >= n
        });
        rows.into_inner()
    }

    fn deploy(r: &RemoteCells, tenant: u64, app: &str, signed: &[u8], mem_mb: u64) -> u64 {
        r.deploy(tenant, app, signed, b"code", None, false, mem_mb << 20, 1, 0, 1000).unwrap().id
    }

    fn until(what: &str, f: impl Fn() -> bool) {
        let by = Instant::now() + Duration::from_secs(10);
        while !f() {
            assert!(Instant::now() < by, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A background gateway's link kept by hand until it has made `connects` sessions.
    fn kept_up(r: &RemoteCells, connects: u64) {
        until("the link was not made", || r.maintain() && r.connects() >= connects);
    }

    fn stat(r: &RemoteCells, name: &str) -> Option<u64> {
        r.stats().into_iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    /// GAPS U1, step 5: a break of the link is not a restart of the node's apps. The new session
    /// begins with `SyncBegin`, the gateway registers its deploys under their numbers — the node
    /// keeps each as it is, none is made again — and `SyncEnd` removes nothing of them. With
    /// streams and on a link without them (`SPARK_LINK_STREAMS=0`).
    #[test]
    fn a_session_after_a_break_keeps_the_deploys_at_the_node() {
        for streams in [true, false] {
            let node = Node::start("node; caps=offer caps=keep", streams);
            let r = node.inline(streams);
            let (a, b, c) = (deploy(&r, 7, "a", b"a v1", 64), deploy(&r, 7, "b", b"b v1", 64), deploy(&r, 8, "c", b"c v1", 64));
            assert_eq!((a, b, c), (1, 2, 3));
            r.undeploy(c);
            until("the node did not take the undeploy", || node.deploys() == [1, 2]);
            // The first session of a gateway that reconnects inline is not reconciled: its first
            // frame made the node forget (it held nothing), as before.
            assert_eq!(node.counts(), ((1, 0, 0, 0), 3), "streams: {streams}");

            node.cut();
            until("the link was not made again", || {
                r.stats();
                r.connects() == 2
            });
            assert_eq!(node.frames(2, 5)[..4], ["SyncBegin", "DeploySigned", "DeploySigned", "SyncEnd"], "streams: {streams}");
            assert_eq!(node.counts(), ((1, 2, 0, 0), 3), "a kept deploy was made again (streams: {streams})");
            assert_eq!(node.held.lock().unwrap().done, [(2, 0, 0)]);
            assert_eq!(node.deploys(), [1, 2]);
            assert_eq!((stat(&r, "gateway_link_keep"), stat(&r, "gateway_link_sync_kept"), stat(&r, "gateway_link_sync_open")), (Some(1), Some(2), Some(0)));
            // A deploy made after that has a number of its own, as always.
            assert_eq!(deploy(&r, 7, "d", b"d v1", 64), 4);
        }
    }

    /// GAPS U1, step 5: a gateway that has just started (spark-serve restarted) takes over what
    /// the node holds. Until it says so the node serves everything it had; an app deployed
    /// again as what the node has is kept under the node's number, a changed one is made anew,
    /// and what the gateway did not deploy goes at the end — not before.
    #[test]
    fn a_gateway_that_has_just_started_takes_over_what_the_node_holds() {
        let node = Node::start("node; caps=offer caps=keep", true);
        let first = node.background();
        first.adopt_held();
        kept_up(&first, 1);
        // A node that holds nothing: nothing to take over, the reconciliation ends at once.
        assert_eq!(first.held(), Some(vec![]));
        assert!(first.adopted());
        assert_eq!(first.held(), None);
        assert_eq!((deploy(&first, 7, "a", b"a v1", 64), deploy(&first, 7, "b", b"b v1", 64), deploy(&first, 8, "c", b"c v1", 64)), (1, 2, 3));
        assert_eq!(node.counts(), ((0, 0, 0, 0), 3));
        drop(first);

        // The front's process is new: it knows no deploy, its numbers would start at 1 again.
        let r = node.background();
        r.adopt_held();
        kept_up(&r, 1);
        let mut held = r.held().unwrap();
        held.sort();
        assert_eq!(held, [(7, "a".to_string()), (7, "b".to_string()), (8, "c".to_string())]);
        assert_eq!((node.deploys(), node.counts().1), (vec![1, 2, 3], 3), "the node dropped what it held before it was asked to");
        // The same app as the node has it: under the node's number, not made again.
        assert_eq!(deploy(&r, 7, "a", b"a v1", 64), 1);
        assert_eq!(node.counts().1, 3);
        // The same manifest with another memory (the account's plan changed meanwhile), and an
        // app the node never had: new deploys, numbered above everything the node holds.
        assert_eq!((deploy(&r, 7, "b", b"b v1", 128), deploy(&r, 9, "d", b"d v1", 64)), (4, 5));
        // An app of another account under a held name and manifest is not that deploy.
        assert_eq!(deploy(&r, 9, "c", b"c v1", 64), 6);
        assert_eq!(r.held().unwrap(), [(7, "b".to_string()), (8, "c".to_string())]);
        assert_eq!(node.deploys(), [1, 2, 3, 4, 5, 6], "everything is served until the end of the reconciliation");
        assert!(r.adopted());
        assert_eq!(node.deploys(), [1, 4, 5, 6]);
        assert_eq!(*node.held.lock().unwrap().done.last().unwrap(), (1, 3, 2));
        assert_eq!((r.held(), r.adopted()), (None, true));

        // From here on the gateway reconciles alone: a break keeps all four.
        let made = node.counts().1;
        node.cut();
        r.stats();
        kept_up(&r, 2);
        assert_eq!(node.frames(3, 6), ["SyncBegin", "DeploySigned", "DeploySigned", "DeploySigned", "DeploySigned", "SyncEnd"]);
        assert_eq!((node.deploys(), node.counts().1), (vec![1, 4, 5, 6], made));
        assert_eq!(*node.held.lock().unwrap().done.last().unwrap(), (4, 0, 0));
    }

    /// A break in the middle of a take-over: the next session begins again with what the node
    /// holds, the deploys made so far are named by the gateway, the rest is still to take over.
    #[test]
    fn a_take_over_goes_on_after_a_break_of_the_link() {
        let node = Node::start("node; caps=offer caps=keep", true);
        let first = node.background();
        kept_up(&first, 1);
        assert_eq!((deploy(&first, 7, "a", b"a v1", 64), deploy(&first, 7, "b", b"b v1", 64)), (1, 2));
        drop(first);
        let r = node.background();
        r.adopt_held();
        kept_up(&r, 1);
        assert_eq!(deploy(&r, 7, "a", b"a v1", 64), 1);
        node.cut();
        r.stats();
        assert!(!r.adopted(), "the end of a reconciliation was said on no session");
        kept_up(&r, 2);
        assert_eq!(r.held().unwrap(), [(7, "b".to_string())]);
        assert_eq!(node.deploys(), [1, 2]);
        assert_eq!(deploy(&r, 7, "b", b"b v1", 64), 2);
        assert!(r.adopted());
        assert_eq!((node.deploys(), node.counts().1), (vec![1, 2], 2), "a deploy taken over was made again");
    }

    /// A front that does not take over (it never said [`RemoteCells::adopt_held`]): its first
    /// session ends the reconciliation with nothing named — the node holds nothing afterwards,
    /// as after the start of any session before `caps=keep`.
    #[test]
    fn a_gateway_that_does_not_take_over_starts_the_node_anew() {
        let node = Node::start("node; caps=offer caps=keep", true);
        let first = node.background();
        kept_up(&first, 1);
        assert_eq!((deploy(&first, 7, "a", b"a v1", 64), deploy(&first, 7, "b", b"b v1", 64)), (1, 2));
        drop(first);
        let r = node.background();
        kept_up(&r, 1);
        assert_eq!(node.frames(2, 2), ["SyncBegin", "SyncEnd"]);
        assert_eq!((node.deploys(), r.held()), (vec![], None));
        assert_eq!(*node.held.lock().unwrap().done.last().unwrap(), (0, 0, 2));
        // (numbered above what the node said it held, though it is gone)
        assert_eq!(deploy(&r, 7, "a", b"a v1", 64), 3);
    }

    /// Both ways of "one side is from before this". A node without `caps=keep` (a longer word
    /// that begins with it is not it) is sent no frame of the reconciliation and starts every
    /// session with nothing; so is a node that keeps, by a gateway told not to reconcile
    /// (`SPARK_LINK_KEEP=0`) — its first frame is then not `SyncBegin`, and the node forgets.
    #[test]
    fn a_node_or_a_gateway_from_before_the_reconciliation_gets_the_session_it_always_had() {
        for (label, gateway_keeps) in [("node; caps=offer caps=keeper", true), ("node; caps=offer caps=keep", false)] {
            let node = Node::start(label, true);
            let r = if gateway_keeps { node.inline(true) } else { node.inline(true).no_keep() };
            assert_eq!((deploy(&r, 7, "a", b"a v1", 64), deploy(&r, 7, "b", b"b v1", 64)), (1, 2));
            node.cut();
            until("the link was not made again", || {
                r.stats();
                r.connects() == 2
            });
            let second = node.frames(2, 3);
            assert_eq!(second, ["DeploySigned", "DeploySigned", "Stats"], "{label}");
            // The node forgot at the first frame of each session; both deploys were made again.
            assert_eq!(node.counts(), ((2, 0, 0, 0), 4), "{label}");
            assert_eq!(node.deploys(), [1, 2]);
            assert_eq!(stat(&r, "gateway_link_keep"), Some(0));
            r.adopt_held();
            assert_eq!(r.held(), None);
            assert!(r.adopted());
        }
    }

    /// GAPS U1, step 6: the node speaks first. A node that reports (`caps=report`) is asked to in
    /// `SyncBegin` and not asked what it served any more; each report is counted once — also the
    /// one whose acknowledgement was lost when the link broke: the node says it again on the
    /// next session, the gateway acknowledges it again and counts nothing. Rows come by account
    /// and app.
    #[test]
    fn a_node_that_reports_is_asked_to_and_every_report_is_counted_once() {
        let node = Node::start("node; caps=offer caps=keep caps=report caps=debt caps=edge", true);
        let r = node.background();
        kept_up(&r, 1);
        assert_eq!(deploy(&r, 42, "shop", b"shop v1", 64), 1);
        assert_eq!((node.told().0, stat(&r, "gateway_link_reports")), (vec![true], Some(1)));
        // nothing served: nothing to count
        assert_eq!(counted(&r), Some(vec![]));
        node.serve(&[(42, "shop", 1, 5)], false);
        assert_eq!(counted_until(&r, 1), [(1, 42, "shop".to_string(), 5)]);
        until("the acknowledgement did not arrive", || !node.told().2);
        // The next report is counted, its acknowledgement is lost, the link breaks.
        node.serve(&[(42, "shop", 1, 3), (7, "blog", 2, 1)], true);
        assert_eq!(counted_until(&r, 2), [(2, 42, "shop".to_string(), 3), (2, 7, "blog".to_string(), 1)]);
        until("the acknowledgement was not sent", || node.saw("NodeUsageAck") == 2);
        assert!(node.told().2, "the node took an acknowledgement that was lost");
        // (the entry serves meanwhile)
        node.serve(&[(42, "shop", 1, 4)], false);
        node.cut();
        r.stats();
        kept_up(&r, 2);
        // The same report again: acknowledged again, not counted; then what was served since.
        assert_eq!(counted_until(&r, 1), [(3, 42, "shop".to_string(), 4)]);
        until("the acknowledgement did not arrive", || !node.told().2);
        assert_eq!((stat(&r, "gateway_node_reports"), stat(&r, "gateway_node_report_dups")), (Some(3), Some(1)));
        // (what the node is, said once a session; read with the reports)
        assert_eq!((stat(&r, "gateway_node_said_states"), stat(&r, "gateway_node_said_unknown")), (Some(2), Some(0)));
        let l = node.held.lock().unwrap().report.stats;
        assert_eq!((l.made, l.again, l.acked, l.taken_back), (3, 1, 3, 0));
        // 13 calls served, 13 counted; the node was asked in both sessions and never for its usage
        assert_eq!((node.told().0, node.saw("EdgeUsage"), node.saw("NodeUsageAck")), (vec![true, true], 0, 4));
    }

    /// A folder of its own for a test's files, removed after.
    fn scratch(name: &str) -> std::path::PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("spark-gw-{name}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// §2.2, between runs of the gateway: a gateway counts a report and stops before the node
    /// has its acknowledgement (here: it is lost on its way, and the gateway is gone). The next
    /// run of the gateway reads what the last one counted: the node's report comes again, it is
    /// acknowledged and not counted; what was served since is. Every call is counted once. A
    /// gateway with nowhere to keep it counts that report again, as before the file.
    #[test]
    fn a_report_counted_by_a_gateway_that_stopped_before_its_acknowledgement_is_not_counted_by_the_next() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("counted");
        let file = dir.join("node-reports-counted");
        let node = Node::start("node; caps=offer caps=keep caps=report caps=edge", true);
        // A gateway with the file: counts report 1, its acknowledgement is lost, it is gone.
        let gone = |seq: u64| {
            let n = node.saw("NodeUsageAck");
            let r = node.background().counting_into(Arc::new(CountedFile::open(file.clone())));
            kept_up(&r, 1);
            assert_eq!(deploy(&r, 42, "shop", b"shop v1", 64), 1);
            let rows = counted_until(&r, 1);
            until("the acknowledgement was not sent", || node.saw("NodeUsageAck") == n + 1);
            assert!(node.told().2, "the node took an acknowledgement that was lost");
            node.cut();
            assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("{} 55 {seq}\n", node.addr));
            rows
        };
        node.serve(&[(42, "shop", 1, 5)], true);
        assert_eq!(gone(1), [(1, 42, "shop".to_string(), 5)]);
        assert!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o077 == 0);
        assert!(!file.with_extension("tmp").exists());

        // The next run: report 1 again — acknowledged, not counted; then what was served since.
        node.serve(&[(42, "shop", 1, 2)], false);
        let r = node.background().counting_into(Arc::new(CountedFile::open(file.clone())));
        kept_up(&r, 1);
        assert_eq!(counted_until(&r, 1), [(2, 42, "shop".to_string(), 2)]);
        until("the acknowledgement did not arrive", || !node.told().2);
        assert_eq!((stat(&r, "gateway_node_reports"), stat(&r, "gateway_node_report_dups")), (Some(1), Some(1)));
        let l = node.held.lock().unwrap().report.stats;
        assert_eq!((l.made, l.again, l.acked), (2, 1, 2));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("{} 55 2\n", node.addr));
        drop(r);
        node.cut();

        // Report 3 the same way; the next gateway has nowhere to keep it (not told where its
        // state is): report 3 is counted again — what this file is there for.
        node.serve(&[(42, "shop", 1, 3)], true);
        assert_eq!(gone(3), [(3, 42, "shop".to_string(), 3)]);
        node.serve(&[], false);
        let r = node.background();
        kept_up(&r, 1);
        assert_eq!(counted_until(&r, 1), [(3, 42, "shop".to_string(), 3)]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What the last run counted is of one boot of one node: the same numbers of another boot,
    /// or of another node, are counted. A file that does not read is said and taken as not there:
    /// counted as before the file — and written anew at the next report counted.
    #[test]
    fn what_the_last_run_counted_holds_for_that_boot_and_node_only_and_a_bad_file_counts_as_before() {
        let dir = scratch("counted-boot");
        let file = dir.join("node-reports-counted");
        let node = Node::start("node; caps=offer caps=keep caps=report caps=edge", true);
        // another boot of this node (54), and this boot (55) of a node at another address
        std::fs::write(&file, format!("{} 54 9\n127.0.0.1:1 55 9\n", node.addr)).unwrap();
        let f = Arc::new(CountedFile::open(file.clone()));
        assert!(f.warning().is_none());
        assert_eq!((f.last(&node.addr), f.last("127.0.0.1:1")), (Some((54, 9)), Some((55, 9))));
        let r = node.background().counting_into(f);
        kept_up(&r, 1);
        assert_eq!(deploy(&r, 42, "shop", b"shop v1", 64), 1);
        node.serve(&[(42, "shop", 1, 5)], true);
        assert_eq!(counted_until(&r, 1), [(1, 42, "shop".to_string(), 5)]);
        until("the acknowledgement was not sent", || node.saw("NodeUsageAck") == 1);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("127.0.0.1:1 55 9\n{} 55 1\n", node.addr));
        drop(r);
        node.cut();

        // The file does not read (it was cut short, edited by hand): said, and the report the
        // node says again is counted again — as before the file; then the file is written anew.
        for bad in ["not three words\n", "127.0.0.1:1 55 x\n", "127.0.0.1:1 55 9 1\n"] {
            std::fs::write(&file, bad).unwrap();
            let f = CountedFile::open(file.clone());
            assert!(f.warning().is_some_and(|w| w.contains("is counted again")), "{bad:?}");
            assert_eq!(f.last("127.0.0.1:1"), None);
        }
        node.serve(&[], false);
        let r = node.background().counting_into(Arc::new(CountedFile::open(file.clone())));
        kept_up(&r, 1);
        assert_eq!(counted_until(&r, 1), [(1, 42, "shop".to_string(), 5)]);
        until("the acknowledgement did not arrive", || !node.told().2);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("{} 55 1\n", node.addr));
        drop(r);

        // A file that is not there: nothing counted, nothing said. Nothing written by a gateway
        // with nowhere to keep it.
        std::fs::remove_file(&file).unwrap();
        let f = CountedFile::open(file.clone());
        assert!(f.warning().is_none() && f.last(&node.addr).is_none());
        let m = CountedFile::in_memory();
        m.note("a:1", 1, 2);
        m.note("a:1", 1, 1); // (an older number of the same boot does not go back)
        assert_eq!((m.last("a:1"), file.exists()), (Some((1, 2)), false));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// §2.2: the certificate request the node says by itself (`NodeCsr`) is the gateway's to
    /// take (`node_csr`) — the one in force, also after it changed — and each one said is a new
    /// number (`node_csrs`: the certificate's keeper looks at once). A node that does not report
    /// says none: `None`, the request is asked for (`EdgeCsr`), as before.
    #[test]
    fn the_certificate_request_the_node_says_is_taken_and_one_said_anew_is_seen() {
        let node = Node::start("node; caps=offer caps=keep caps=report caps=edge", true);
        let r = node.background();
        kept_up(&r, 1);
        assert_eq!((r.node_csr(), r.node_csrs()), (None, 0));
        node.held.lock().unwrap().csr = b"csr of key 1".to_vec();
        until("the node's request did not come", || r.node_csr().is_some());
        assert_eq!((r.node_csr().unwrap(), r.node_csrs()), (b"csr of key 1".to_vec(), 1));
        node.held.lock().unwrap().csr = b"csr of key 2".to_vec();
        until("the new request did not come", || r.node_csrs() == 2);
        assert_eq!(r.node_csr().unwrap(), b"csr of key 2");
        // read with the reports: the number goes on
        assert_eq!(counted(&r), Some(vec![]));
        assert_eq!((r.node_csrs(), stat(&r, "gateway_node_said_csrs")), (2, Some(2)));
        // a new session: the node says the request in force again — one more to look at
        node.cut();
        r.stats();
        kept_up(&r, 2);
        until("the request was not said in the new session", || r.node_csrs() == 3);
        assert_eq!(r.node_csr().unwrap(), b"csr of key 2");
        assert_eq!(node.saw("EdgeCsr"), 0);

        // no reports (here: `SPARK_LINK_REPORTS=0`): nothing said; asked, as before
        let node = Node::start("node; caps=offer caps=keep caps=report caps=edge", true);
        node.held.lock().unwrap().csr = b"csr of key 1".to_vec();
        let r = node.background().no_reports();
        kept_up(&r, 1);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!((r.node_csr(), r.node_csrs()), (None, 0));
        assert_eq!(r.edge_csr().unwrap(), b"csr of key 1");
    }

    /// Both ways of "one side is from before the reports": a node without `caps=report` (a longer
    /// word is not it), a link without streams (`SPARK_LINK_STREAMS=0`: there is no stream of the
    /// node's own to read), a gateway told not to read them (`SPARK_LINK_REPORTS=0`). The node is
    /// not asked to report and says nothing by itself; the gateway asks what the entry served and
    /// the node answers, as before. No policy is sent to a node that does not say `caps=debt`.
    #[test]
    fn a_node_or_a_gateway_from_before_the_reports_asks_as_before() {
        for (label, streams, reads) in [
            ("node; caps=offer caps=keep caps=reports caps=debts caps=edge", true, true),
            ("node; caps=offer caps=keep caps=report caps=edge", false, true),
            ("node; caps=offer caps=keep caps=report caps=edge", true, false),
        ] {
            let node = Node::start(label, streams);
            let r = match (streams, reads) {
                // (the first session of a gateway that connects by itself is not reconciled: its second)
                (false, _) => {
                    let r = node.inline(false);
                    node.cut();
                    until("the link was not made again", || {
                        r.stats();
                        r.connects() == 2
                    });
                    r
                }
                (true, true) => node.background().with_debt(1800),
                (true, false) => node.background().no_reports(),
            };
            kept_up(&r, 1);
            assert_eq!(deploy(&r, 42, "shop", b"shop v1", 64), 1);
            assert_eq!(node.told().0, [false], "{label}");
            assert_eq!((counted(&r).is_none(), stat(&r, "gateway_link_reports"), stat(&r, "gateway_node_debt_taken")), (true, Some(0), Some(0)), "{label}");
            node.serve(&[(42, "shop", 1, 5)], false);
            std::thread::sleep(Duration::from_millis(120)); // two of the node's periods: it says nothing
            let (items, _, _) = r.edge_usage().unwrap();
            assert_eq!(items.iter().map(|u| (u.deploy, u.calls)).collect::<Vec<_>>(), [(1, 5)], "{label}");
            assert_eq!((node.saw("NodeUsageAck"), node.saw("NodePolicy"), node.told().1.len()), (0, 0, 0), "{label}");
            let l = node.held.lock().unwrap().report.stats;
            assert_eq!((l.made, l.acked), (0, 0), "{label}");
        }
    }

    /// The node's policy of §9 (`SPARK_NODE_DEBT_S`): said in every session to a node that takes
    /// one (`caps=debt`), right after `SyncBegin` — "none" unless the gateway was told a term.
    #[test]
    fn the_nodes_policy_is_said_in_every_session_and_is_none_unless_set() {
        let label = "node; caps=offer caps=keep caps=debt caps=edge";
        let node = Node::start(label, true);
        let r = node.background();
        kept_up(&r, 1);
        until("no policy in the first session", || node.told().1.len() == 1);
        assert_eq!(node.frames(1, 1)[0], "SyncBegin");
        node.cut();
        r.stats();
        kept_up(&r, 2);
        until("no policy in the second session", || node.told().1.len() == 2);
        assert_eq!((node.told().1, node.frames(2, 1)[0].as_str()), (vec![0, 0], "SyncBegin"));
        assert_eq!((stat(&r, "gateway_node_debt_s"), stat(&r, "gateway_node_debt_taken")), (Some(0), Some(1)));

        // told a term: half an hour
        let node = Node::start(label, true);
        let r = node.background().with_debt(1800);
        kept_up(&r, 1);
        until("no policy", || node.told().1.len() == 1);
        assert_eq!((node.told().1, stat(&r, "gateway_node_debt_s")), (vec![1800], Some(1800)));

        // On a link without streams too, in the one stream of frames. The first session of a
        // gateway that connects by itself is not reconciled; its policy is said all the same.
        let node = Node::start(label, false);
        let r = node.inline(false);
        assert_eq!(node.frames(1, 1), ["NodePolicy"]);
        node.cut();
        until("the link was not made again", || {
            r.stats();
            r.connects() == 2
        });
        assert_eq!(node.frames(2, 2)[..2], ["SyncBegin", "NodePolicy"]);
        assert_eq!(node.told().1, [0, 0]);
    }

    /// The report asked for (`NodeUsageAsk`, review 11.11 LOW-8), counted: (seq, account, app,
    /// calls) of each row, acknowledged as `edge_sync` does. `None`: not asked this way.
    fn asked(r: &RemoteCells) -> Option<Result<Vec<(u64, u64, String, u64)>, String>> {
        let reports = match r.node_usage_ask()? {
            Ok(reports) => reports,
            Err(e) => return Some(Err(e)),
        };
        let rows = reports.iter().flat_map(|n| n.items.iter().map(|(a, app, u)| (n.seq, *a, app.clone(), u.calls))).collect();
        reports.iter().for_each(|n| r.node_report_counted(n.seq));
        Some(Ok(rows))
    }

    /// A node that does not say its reports by itself — a link without streams, a gateway with
    /// `SPARK_LINK_REPORTS=0` — and keeps what it is asked for until it is acknowledged
    /// (`caps=usage-ask`): the answer lost on its way (the link breaks) loses no call — the next
    /// ask, on the next session, gets the same counters under the same number, and what was
    /// served meanwhile comes in the report after; an acknowledgement lost has the report given
    /// again, acknowledged again and not counted. Every call served is counted once. A node
    /// without the word (a longer one is not it) or `SPARK_LINK_USAGE_ASK=0` here: not asked this
    /// way — `EdgeUsage`, as before.
    #[test]
    fn a_lost_answer_to_the_usage_ask_is_asked_again_and_counted_once() {
        let label = "node; caps=offer caps=keep caps=report caps=usage-ask caps=debt caps=edge";
        for streams in [false, true] {
            let node = Node::start(label, streams);
            let r = if streams { node.background().no_reports() } else { node.inline(false) };
            let again = |n: u64| {
                if streams {
                    r.stats();
                    kept_up(&r, n);
                } else {
                    until("the link was not made again", || {
                        r.stats();
                        r.connects() == n
                    });
                }
            };
            if streams {
                kept_up(&r, 1);
            }
            assert_eq!(deploy(&r, 42, "shop", b"shop v1", 64), 1);
            assert_eq!((counted(&r).is_none(), stat(&r, "gateway_link_usage_ask")), (true, Some(1)), "streams {streams}");
            let acked = || until("the acknowledgement did not arrive", || !node.told().2);

            // the answer is lost with the link: nothing counted, the node still has it
            node.serve(&[(42, "shop", 1, 5)], false);
            node.held.lock().unwrap().lose = 1;
            assert!(asked(&r).unwrap().is_err(), "streams {streams}");
            assert!(node.told().2, "the node gave up a report nobody acknowledged");
            node.serve(&[(42, "shop", 1, 2)], false); // served meanwhile
            again(2);
            assert_eq!(asked(&r).unwrap().unwrap(), [(1, 42, "shop".to_string(), 5)], "streams {streams}");
            acked();
            assert_eq!(asked(&r).unwrap().unwrap(), [(2, 42, "shop".to_string(), 2)], "streams {streams}");
            acked();

            // the acknowledgement is lost: the same report again, not counted twice
            node.serve(&[(42, "shop", 1, 3)], true);
            assert_eq!(asked(&r).unwrap().unwrap(), [(3, 42, "shop".to_string(), 3)], "streams {streams}");
            until("no acknowledgement was sent", || node.saw("NodeUsageAck") == 3);
            assert!(node.told().2);
            assert_eq!(asked(&r).unwrap().unwrap(), [], "streams {streams}");
            until("no acknowledgement was sent again", || node.saw("NodeUsageAck") == 4);
            node.serve(&[], false);
            assert_eq!(asked(&r).unwrap().unwrap(), [], "streams {streams}");
            acked();
            // nothing served: nothing said, nothing waits
            assert_eq!(asked(&r).unwrap().unwrap(), [], "streams {streams}");
            assert!(!node.told().2);

            // 10 calls served, 10 counted; never asked the old way
            assert_eq!((stat(&r, "gateway_node_reports"), stat(&r, "gateway_node_report_dups")), (Some(3), Some(2)), "streams {streams}");
            assert_eq!((node.saw("EdgeUsage"), node.saw("EdgeKvUsage"), node.saw("NodeUsageAsk")), (0, 0, 7), "streams {streams}");
            let l = node.held.lock().unwrap().report.stats;
            assert_eq!((l.made, l.acked, l.taken_back), (3, 3, 0), "streams {streams}");
        }

        // From before the ask, either side: asked by `EdgeUsage`, as before.
        for (label, ask) in [("node; caps=offer caps=keep caps=report caps=usage-asks caps=edge", true), (label, false)] {
            let node = Node::start(label, true);
            let r = if ask { node.background().no_reports() } else { node.background().no_reports().no_usage_ask() };
            kept_up(&r, 1);
            assert_eq!(deploy(&r, 42, "shop", b"shop v1", 64), 1);
            assert_eq!((asked(&r).is_none(), stat(&r, "gateway_link_usage_ask")), (true, Some(0)), "{label} {ask}");
            node.serve(&[(42, "shop", 1, 5)], false);
            let (items, _, _) = r.edge_usage().unwrap();
            assert_eq!(items.iter().map(|u| (u.deploy, u.calls)).collect::<Vec<_>>(), [(1, 5)], "{label} {ask}");
            assert_eq!((node.saw("NodeUsageAsk"), node.saw("NodeUsageAck")), (0, 0), "{label} {ask}");
        }
    }
}
