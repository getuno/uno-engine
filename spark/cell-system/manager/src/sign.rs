// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Signed artifacts (docs/ARTIFACT_SIGNING.md §4): the place where bytes from outside are allowed
//! to become executable in a cell — or are not.
//!
//! The gateway, the channel and the broker PD are not trusted with this. What reaches here is a
//! fixed-length envelope (key id, ed25519 signature, 240-byte manifest) as opaque bytes; it is
//! verified against the public keys baked into this image before any of it is interpreted, and
//! the manifest is then read at fixed offsets (`spark-manifest`, the same code the gateway and the
//! native model run). Two gates:
//!   * an artifact is taken for staging only if a verified manifest names exactly these bytes
//!     (hash, length) in exactly this role (code of this kind / file bundle) for this target,
//!     Wasmtime and build epoch — before the first chunk is accepted;
//!   * a deploy is registered only for the app and account its verified manifest is for, with
//!     the code and bundle the manifest names (the gateway cannot pair them), and never with a
//!     deploy sequence lower than the app's last.
use super::{eng_diag_op, eng_now, us_since, Manager, OP_RS_VERIFY};
use alloc::vec::Vec;
use spark_manifest::{baked, open_own, trust_items, Manifest, Policy, Refusal, Replay, Staged};
use spark_proto::ArtifactKind;

const _: () = assert!(spark_manifest::ENVELOPE_LEN == spark_bmsg::SIGNED_LEN && spark_manifest::ENVELOPE_LEN == spark_proto::SIGNED_LEN);
const _: () = assert!(spark_manifest::APP_MAX == spark_bmsg::APP_NAME_MAX && spark_manifest::APP_MAX == spark_proto::APP_NAME_MAX);

/// Apps whose last deploy sequence is remembered since boot: about 0.1 KiB each, so at most ~7 MiB
/// of the manager's 32 MiB heap, and only validly signed manifests add entries. Entries are never
/// dropped (dropping one would let its app be rolled back), so a system that has seen this many
/// different apps refuses new ones until it is restarted.
const REPLAY_APPS: usize = 65536;

pub struct Signing {
    replay: Replay,
    verified: u64,
    refused: u64,
    verify_us_last: u64,
    verify_us_max: u64,
    hash_us_last: u64,
    hash_bytes_last: u64,
    hash_us_total: u64,
    hash_bytes_total: u64,
}

impl Signing {
    pub const fn new() -> Signing {
        Signing { replay: Replay::new(REPLAY_APPS), verified: 0, refused: 0, verify_us_last: 0, verify_us_max: 0, hash_us_last: 0, hash_bytes_last: 0, hash_us_total: 0, hash_bytes_total: 0 }
    }

    /// Signature, manifest, this image's policy. Timed: the figure is in the counters.
    fn open(&mut self, envelope: &[u8]) -> Result<Manifest, Refusal> {
        let t = unsafe { eng_now() };
        let r = open_own(envelope);
        self.verify_us_last = us_since(t);
        self.verify_us_max = self.verify_us_max.max(self.verify_us_last);
        match r {
            Ok(_) => self.verified += 1,
            Err(_) => self.refused += 1,
        }
        r
    }

    pub fn refuse(&mut self, r: Refusal) -> Refusal {
        self.refused += 1;
        r
    }

    /// May `len` bytes with this hash be staged as `kind`?
    pub fn admit_artifact(&mut self, envelope: &[u8], hash: &[u8; 32], len: u64, kind: ArtifactKind) -> Result<(), Refusal> {
        let m = self.open(envelope)?;
        m.admits(hash, len, staged(kind)).map_err(|r| self.refuse(r))
    }

    pub fn hashed(&mut self, us: u64, bytes: u64) {
        (self.hash_us_last, self.hash_bytes_last) = (us, bytes);
        self.hash_us_total += us;
        self.hash_bytes_total += bytes;
    }

    pub fn items(&self) -> Vec<(Vec<u8>, u64)> {
        let mut v = trust_items(baked::KEYS, &Policy::OWN);
        for (n, x) in [
            ("sign_verified", self.verified),
            ("sign_refused", self.refused),
            ("sign_apps_seen", self.replay.len() as u64),
            ("sign_verify_us_last", self.verify_us_last),
            ("sign_verify_us_max", self.verify_us_max),
            ("sign_hash_us_last", self.hash_us_last),
            ("sign_hash_bytes_last", self.hash_bytes_last),
            ("sign_hash_us_total", self.hash_us_total),
            ("sign_hash_bytes_total", self.hash_bytes_total),
        ] {
            v.push((n.as_bytes().to_vec(), x));
        }
        v
    }
}

fn staged(kind: ArtifactKind) -> Staged {
    match kind {
        ArtifactKind::Module => Staged::Module,
        ArtifactKind::Component => Staged::Component,
        ArtifactKind::Bundle => Staged::Bundle,
    }
}

/// What the `Hello` label says about the keys of this image.
pub fn label() -> &'static [u8] {
    if baked::KEYS.is_empty() {
        b"; trusts NO artifact signing key (every deploy is refused)"
    } else if baked::KEYS.iter().any(|k| k.test) {
        b"; artifact signing: TEST key (not for production)"
    } else {
        b"; artifact signing: production keys"
    }
}

impl Manager {
    /// `K_DEPLOY_SIGNED`: `p` is the app name's length, the name, the signed manifest.
    pub(crate) fn deploy_signed(&mut self, deploy: u64, tenant: u64, p: &[u8], mem_bytes: u64) -> Option<Vec<u8>> {
        let no = |r: Refusal| Some(r.as_str().as_bytes().to_vec());
        let n = p.first().map_or(0, |n| *n as usize);
        if n == 0 || p.len() != 1 + n + spark_manifest::ENVELOPE_LEN {
            return no(self.sign.refuse(Refusal::Malformed));
        }
        let (app, envelope) = p[1..].split_at(n);
        unsafe { eng_diag_op(OP_RS_VERIFY, 1) };
        let opened = self.sign.open(envelope);
        unsafe { eng_diag_op(OP_RS_VERIFY, 0) };
        let m = match opened {
            Ok(m) => m,
            Err(r) => return no(r),
        };
        if let Err(r) = m.is_for(tenant, app) {
            return no(self.sign.refuse(r));
        }
        // The artifacts are the ones the manifest names, staged in the roles it gives them.
        match self.artifacts.get(&m.code) {
            Some(&(_, k)) if staged(k) == m.code_kind() => {}
            Some(_) => return no(self.sign.refuse(Refusal::Kind)),
            None => return Some(b"code artifact was not uploaded".to_vec()),
        }
        if let Some((b, _)) = m.bundle {
            match self.artifacts.get(&b) {
                Some(&(_, ArtifactKind::Bundle)) => {}
                Some(_) => return no(self.sign.refuse(Refusal::Kind)),
                None => return Some(b"bundle artifact was not uploaded".to_vec()),
            }
        }
        if let Err(r) = self.sign.replay.admit(&m) {
            return no(self.sign.refuse(r));
        }
        // In a reconciliation (docs/CONTROL_CHANNEL.md §7) the deploy this system holds under the
        // number, named again as what it is — the account, the name, these very signed bytes,
        // the memory — is kept: its cells, its route, its policy and its secrets are untouched.
        let sig: [u8; 32] = {
            use sha2::Digest;
            sha2::Sha256::digest(envelope).into()
        };
        let same = self.deploys.get(deploy).is_some_and(|d| d.sig == sig && d.tenant == tenant && d.app == app && d.mem_bytes == mem_bytes);
        if self.sync.keeps(deploy, same) {
            // Named, it serves its name as a deploy made now would (the last one named has it).
            if tenant != 0 && deploy != spark_bmsg::OPRUN_DEPLOY {
                self.route(app, deploy, m.component);
            }
            return None;
        }
        let error = self.do_deploy(deploy, m.code, m.bundle.map(|(b, _)| b), mem_bytes, sig);
        if error.is_none() {
            self.sync.made(deploy);
            self.node.made(deploy);
        }
        // The name the signature covers is the one the edge routes by (docs/EDGE_CELLS.md) — for
        // the apps of accounts only. A system deploy (tenant 0: the data service's op runner under
        // `OPRUN_DEPLOY`) is the guardian's to run: from the internet `fnd-oprun.<domain>` would
        // reach the op runner's warm cell with any input (CPU on the node, and a cell the
        // guardian's next op reuses), so it gets no route and the edge answers 404.
        if error.is_none() && tenant != 0 && deploy != spark_bmsg::OPRUN_DEPLOY {
            self.route(app, deploy, m.component);
        }
        error
    }
}
