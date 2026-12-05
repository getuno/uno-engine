// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node speaks first (docs/CONTROL_CHANNEL.md §2.2), and how long an account's calls last
//! without a gateway (§9).
//!
//! To a gateway that asks for it (`SyncBegin` with `reports`, a session with streams) the manager
//! says by itself what it is (`NodeState`), its certificate request (`NodeCsr`) and what the
//! entry served (`NodeUsage`, numbered, kept until `NodeUsageAck`). To any other gateway it says
//! nothing but its `Hello` and answers what it is asked (`EdgeUsage`, `EdgeCsr`, `EdgeSealKey`),
//! as before — those are answered in every session.
//!
//! The rules — one report at a time, the same report again on the next session, when a batch of
//! calls is renewed without a gateway and when an account is overdue — are
//! `spark_proto::report`, with their tests on the host. Here: the manager's counters and clock.
use super::*;
use spark_proto::report::{self, Due, Ledger};
use spark_proto::{NodeKvUse, NodeLog, NodeUse};

/// The manager looks at its reports and at the accounts' batches this often, ms.
const TICK_MS: u64 = 1000;
/// Whose a removed deploy was is remembered for this many of them (the latest): what the entry
/// served of one is reported by account and app after the deploy is gone.
const GONE_MAX: usize = 1024;

/// Milliseconds of the manager's own clock (since boot).
pub(crate) fn mono_ms() -> u64 {
    let (now, f) = unsafe { (eng_now(), eng_freq()) };
    (now as u128 * 1000 / f.max(1) as u128) as u64
}

pub(crate) struct Node {
    /// This boot (0 until it is first said).
    boot_id: u64,
    /// Grows with every change of the deploys.
    pub(crate) config_gen: u64,
    pub(crate) report: Ledger,
    /// What this session's gateway was last told in `NodeState` (generation, deploys, hash of
    /// the certificate request, secrets key) and the request it was last sent, by its hash.
    said: Option<(u64, u32, u64, Vec<u8>)>,
    csr_said: u64,
    /// Removed deploys: the account and the app each was.
    gone: BTreeMap<u64, (u64, Vec<u8>)>,
    /// The node's policy (`NodePolicy`), ms; 0 — none.
    pub(crate) debt_ms: u64,
    /// Batches renewed without a gateway's grant; requests refused 503 after the term.
    pub(crate) renewed: u64,
    pub(crate) overdue: u64,
    /// When [`Manager::node_tick`] last looked (`eng_now`; 0 — never).
    at: u64,
}

impl Node {
    pub(crate) const fn new() -> Node {
        Node { boot_id: 0, config_gen: 0, report: Ledger::new(), said: None, csr_said: 0, gone: BTreeMap::new(), debt_ms: 0, renewed: 0, overdue: 0, at: 0 }
    }

    /// Deploy `deploy` of `tenant`'s `app` is gone.
    pub(crate) fn removed(&mut self, deploy: u64, tenant: u64, app: Vec<u8>) {
        self.config_gen += 1;
        if !self.gone.contains_key(&deploy) && self.gone.len() >= GONE_MAX {
            self.gone.pop_first();
        }
        self.gone.insert(deploy, (tenant, app));
    }

    /// A deploy was made under `deploy`.
    pub(crate) fn made(&mut self, deploy: u64) {
        self.config_gen += 1;
        self.gone.remove(&deploy);
    }
}

impl Manager {
    /// Whose deploy `deploy` is or was; (0, empty) — nobody remembers.
    fn node_ident(&self, deploy: u64) -> (u64, Vec<u8>) {
        match self.deploys.get(deploy) {
            Some(d) => (d.tenant, d.app.clone()),
            None => self.node.gone.get(&deploy).cloned().unwrap_or((0, Vec::new())),
        }
    }

    /// `SyncBegin`: the gateway of this session reads the node's reports (`reports`) or asks, as
    /// before. One that reads them is told what the node is before anything else of the session.
    pub(crate) fn node_begin(&mut self, reports: bool) {
        self.node.said = None;
        self.node.csr_said = 0;
        if reports {
            self.node.report.open();
            self.node_say();
        }
    }

    /// This boot's number (made when it is first said).
    fn node_boot(&mut self) -> u64 {
        if self.node.boot_id == 0 {
            let s = seed();
            self.node.boot_id = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]) | 1;
        }
        self.node.boot_id
    }

    /// `NodeUsageAsk` (review 11.11, LOW-8): a gateway that does not read the reports asks for
    /// one. The answer is the report that waits for its acknowledgement — the same again: what
    /// was served since stays in the counters for the next one — or, none waiting, a new one of
    /// what was served (`spark_proto::report::Ledger::waiting`). Nothing is given up until the
    /// gateway's `NodeUsageAck`, so an answer lost on its way is asked for again.
    pub(crate) fn node_ask(&mut self, inv: u64) {
        if !self.node.report.is_pending() {
            let (items, kv, logs, dropped) = self.node_rows();
            let _ = self.node.report.fresh(mono_ms(), items, kv, logs, dropped);
        }
        let boot_id = self.node_boot();
        let reply = match self.node.report.waiting() {
            Some(r) => r.reply(boot_id),
            None => Frame::NodeUsageReply { boot_id, seq: 0, items: Vec::new(), kv: Vec::new(), logs: Vec::new(), logs_dropped: 0 },
        };
        write_frame(inv, &reply);
    }

    /// `NodeState` when it is not what the gateway was told last; `NodeCsr` when the request is
    /// another.
    fn node_say(&mut self) {
        if !self.node.report.is_on() {
            return;
        }
        let boot_id = self.node_boot();
        let csr_hash = if self.edge_csr.is_empty() {
            0
        } else {
            let d = <sha2::Sha256 as sha2::Digest>::digest(&self.edge_csr);
            u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]).max(1)
        };
        let state = (self.node.config_gen, self.deploys.len() as u32, csr_hash, fetch::seal_key());
        if self.node.said.as_ref() != Some(&state) {
            write_frame(0, &Frame::NodeState { boot_id, config_gen: state.0, deploys: state.1, csr_hash, seal_pk: state.3.clone() });
            self.node.said = Some(state);
        }
        if csr_hash != 0 && self.node.csr_said != csr_hash {
            write_frame(0, &Frame::NodeCsr { csr: self.edge_csr.clone() });
            self.node.csr_said = csr_hash;
        }
    }

    /// Before every wait of the manager's loop. The accounts' batches, by the node's policy; the
    /// reports of a session whose gateway reads them. `Some`: look again by then (`eng_now`).
    pub(crate) fn node_tick(&mut self) -> Option<u64> {
        if !self.node.report.is_on() && (self.node.debt_ms == 0 || self.grants.is_empty()) {
            return None;
        }
        let now = unsafe { eng_now() };
        let step = ms_ticks(TICK_MS).max(1);
        if self.node.at != 0 && now < self.node.at.saturating_add(step) {
            return Some(self.node.at + step);
        }
        self.node.at = now.max(1);
        let ms = mono_ms();
        if self.node.debt_ms > 0 {
            for g in self.grants.values_mut() {
                if let Some(calls) = g.lease.renew(ms, self.node.debt_ms) {
                    g.calls_left = calls;
                    self.node.renewed += 1;
                }
            }
        }
        if self.node.report.is_on() {
            self.node_say();
            match self.node.report.due(ms) {
                Due::Again => {
                    if let Some(r) = self.node.report.again(ms) {
                        write_frame(0, &r.frame());
                    }
                }
                Due::Fresh => {
                    let (items, kv, logs, dropped) = self.node_rows();
                    if let Some(r) = self.node.report.fresh(ms, items, kv, logs, dropped) {
                        write_frame(0, &r.frame());
                    }
                }
                Due::Nothing => {}
            }
        }
        Some(now + step)
    }

    /// What the entry served since the last report, by account and app; the counters start from
    /// zero. (Each list is at most `MAX_PAIRS` as it is kept: `use_of`, `kv_use_of`, `edge_log`.)
    fn node_rows(&mut self) -> (Vec<NodeUse>, Vec<NodeKvUse>, Vec<NodeLog>, u64) {
        let items = core::mem::take(&mut self.edge_use)
            .into_values()
            .map(|used| {
                let (tenant, app) = self.node_ident(used.deploy);
                NodeUse { tenant, app, used }
            })
            .collect();
        let kv = core::mem::take(&mut self.kv_use)
            .into_values()
            .map(|used| {
                let (tenant, app) = self.node_ident(used.deploy);
                NodeKvUse { tenant, app, used }
            })
            .collect();
        let logs = core::mem::take(&mut self.edge_logs)
            .into_iter()
            .map(|log| {
                let (tenant, app) = self.node_ident(log.deploy);
                NodeLog { tenant, app, log }
            })
            .collect();
        self.edge_log_bytes = 0;
        (items, kv, logs, core::mem::take(&mut self.edge_logs_dropped))
    }

    /// A gateway asks what the entry served (`EdgeUsage`, `EdgeKvUsage`): a report that waits for
    /// its acknowledgement goes with the answer — its rows are the counters' again, under the
    /// numbers their deploys had.
    pub(crate) fn node_back(&mut self) {
        let Some(r) = self.node.report.take_back() else { return };
        for i in r.items {
            if self.deploys.get(i.used.deploy).is_none() {
                self.node.gone.entry(i.used.deploy).or_insert((i.tenant, i.app));
            }
            use_of(&mut self.edge_use, i.used.deploy).absorb(&i.used);
        }
        for k in r.kv {
            kv_use_of(&mut self.kv_use, k.used.deploy).absorb(&k.used);
        }
        // the older requests first, as they were; no more of them than the log keeps
        for l in r.logs.into_iter().rev() {
            self.edge_log_bytes += edge_log_size(&l.log);
            self.edge_logs.push_front(l.log);
        }
        self.edge_logs_dropped = self.edge_logs_dropped.saturating_add(r.logs_dropped);
        while self.edge_logs.len() > spark_proto::MAX_PAIRS || self.edge_log_bytes > EDGE_LOG_BYTES {
            let Some(old) = self.edge_logs.pop_front() else { break };
            self.edge_log_bytes -= edge_log_size(&old);
            self.edge_logs_dropped += 1;
        }
    }

    /// `NodePolicy`.
    pub(crate) fn node_policy(&mut self, debt_s: u64) {
        self.node.debt_ms = report::debt_ms(debt_s.min(u64::from(u32::MAX)) as u32);
    }
}

/// `tenant`'s gateway granted it calls once and has not for longer than the node's policy lets an
/// account run (§9): its request is refused 503, and counted. Never without a policy.
pub(crate) fn overdue(node: &mut Node, grants: &BTreeMap<u64, Grant>, tenant: u64) -> bool {
    if !is_overdue(node, grants, tenant) {
        return false;
    }
    node.overdue += 1;
    true
}

/// As [`overdue`], asked without a request to refuse.
pub(crate) fn is_overdue(node: &Node, grants: &BTreeMap<u64, Grant>, tenant: u64) -> bool {
    let debt = node.debt_ms;
    debt != 0 && grants.get(&tenant).is_some_and(|g| g.lease.overdue(mono_ms(), debt))
}
