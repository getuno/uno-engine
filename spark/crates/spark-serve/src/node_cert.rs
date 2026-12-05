// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The seL4 node's own certificate (docs/EDGE_CELLS.md, certificate): `spark_gw::acme`'s keeper
//! run by the front every `SPARK_ACME_EVERY_S` while the node's link is up — and, with
//! `SPARK_ACME_NODE_CSR` on (the default), as soon as the node says a request by itself
//! (`NodeCsr`, docs/CONTROL_CHANNEL.md §2.2).

use crate::config::{AcmeDns, AcmeSettings};
use spark_gw::Gateway;
use spark_gw::acme::{Acme, AcmeConfig, ChallTestSrv, Dns01, Keeper, Tick};
use std::sync::Mutex;

pub struct NodeCert {
    keeper: Mutex<Keeper>,
    acme: Acme,
    dns: Box<dyn Dns01>,
    /// `NodeCsr` said by the node, as far as looked at ([`NodeCert::said_tick`]).
    said: Mutex<u64>,
}

impl NodeCert {
    pub fn new(a: &AcmeSettings, domain: &str, state_dir: &std::path::Path) -> Result<NodeCert, String> {
        let ca_pem = match &a.ca_pem {
            Some(p) => Some(std::fs::read(p).map_err(|e| format!("SPARK_ACME_CA_PEM {}: {e}", p.display()))?),
            None => None,
        };
        let acme = Acme::new(AcmeConfig { directory: a.directory.clone(), ca_pem, account_key: a.account_key.clone(), contact: a.contact.clone() })?;
        let dns: Box<dyn Dns01> = match &a.dns {
            AcmeDns::ChallTestSrv(base) => Box::new(ChallTestSrv { base: base.clone() }),
        };
        let mut keeper = Keeper::new(domain, Some(state_dir.join("acme").join("node-cert.json")));
        keeper.node_csr = a.node_csr;
        Ok(NodeCert { keeper: Mutex::new(keeper), acme, dns, said: Mutex::new(0) })
    }

    /// Often (every `spark_gw::EDGE_SYNC`): the keeper looks now if the node has said a request
    /// by itself since the last look (`NodeCsr`: a new key, or the request in force said at the
    /// start of a session). Nothing else to do — the keeper's round (`tick`) does the rest.
    pub(crate) fn said_tick(&self, gw: &Gateway) {
        if said_anew(&mut self.said.lock().unwrap(), gw.node_csrs()) {
            self.tick(gw);
        }
    }

    pub(crate) fn tick(&self, gw: &Gateway) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        match self.keeper.lock().unwrap().tick(gw, &self.acme, self.dns.as_ref(), now) {
            Ok(Tick::Idle) => {}
            Ok(Tick::Renewed { names, not_after }) => eprintln!("[spark-serve] node certificate: new from the CA for {}, valid {} more days", names.join(", "), not_after.saturating_sub(now) / 86400),
            Ok(Tick::Restored { not_after }) => eprintln!("[spark-serve] node certificate: the kept one handed to the node again, valid {} more days", not_after.saturating_sub(now) / 86400),
            Err(e) => eprintln!("[spark-serve] node certificate FAILED (retried later): {e}"),
        }
    }
}

/// `n` requests said by the node so far; `seen`: as far as looked at. `true`: look now.
fn said_anew(seen: &mut u64, n: u64) -> bool {
    std::mem::replace(seen, n) != n
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_request_said_by_the_node_is_looked_at_once() {
        let mut seen = 0;
        // nothing said (a node that does not report, or nothing yet): never
        assert!(!super::said_anew(&mut seen, 0) && !super::said_anew(&mut seen, 0));
        // said: once; said again (a new key, a new session): once more
        assert!(super::said_anew(&mut seen, 1) && !super::said_anew(&mut seen, 1));
        assert!(super::said_anew(&mut seen, 3) && !super::said_anew(&mut seen, 3));
    }
}
