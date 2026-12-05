// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The cell executes only artifacts signed by the build service (docs/ARTIFACT_SIGNING.md §6):
//! the refusals, checked the same way by `selftest` (the in-process cell, and through
//! `--cell remote` the native model of the cell system) and by `sel4check` (seL4 in QEMU).
//!
//! Every case is tried twice where there is a cell system. Once through the honest gateway
//! (`Gateway::deploy_signed`), which must refuse by itself. And once past it — the frames a
//! compromised gateway, storage or channel could put on the link (`Gateway::dev_cell_exchange`)
//! — where the refusal must come from the cell system: on seL4 that is the cell manager, the only
//! place the protection rests on. The harness plays the build service with the suites' TEST key;
//! "foreign" is a key made here that no build trusts.
use super::{Report, call, spark};
use serde_json::json;
use spark_core::vfs::Bundle;
use spark_gw::exec::Spark;
use spark_gw::plan::Plan;
use spark_gw::{Gateway, dev_seq, sha256};
use spark_manifest::{ENVELOPE_LEN, MANIFEST_LEN, Manifest, Refusal, WASMTIME_VERSION, baked};
use spark_proto::{ArtifactKind, Frame, InvokeLimits, Outcome};
use spark_signer::TestSigner;
use std::collections::HashMap;
use std::sync::Arc;

/// What the cell system answered to frames sent past the gateway; `None`: there is no cell
/// system (the cell is in the gateway's process and the gateway's own check is the executor's).
type Raw = Option<Result<(), String>>;

fn refused(r: &Raw, want: &str) -> bool {
    match r {
        None => true,
        Some(Err(e)) => e == want,
        Some(Ok(())) => false,
    }
}

fn show(r: &Raw) -> String {
    match r {
        None => "no cell system (in-process)".into(),
        Some(Err(e)) => format!("\"{e}\""),
        Some(Ok(())) => "ACCEPTED".into(),
    }
}

fn bundle(text: &'static [u8]) -> Bundle {
    let files: [(&str, &[u8]); 2] = [("data/a.txt", text), ("data/b.txt", b"b")];
    Bundle::new(files.map(|(p, d)| (p, Arc::<[u8]>::from(d))), 1_893_456_000_000_000_000).unwrap()
}

struct Probe<'a> {
    gw: &'a mut Gateway,
    target: String,
    /// Deploy numbers for raw frames, far above anything the gateway hands out.
    next_id: u64,
    /// Raw deploys that were refused: none of them may exist afterwards.
    raw_ids: Vec<u64>,
    /// Frames past the gateway that the cell system refused, and how many of them for the
    /// signature or the manifest (those its `sign_refused` counter must show, one for one).
    raw_refusals: u64,
    raw_sign_refusals: u64,
}

/// The broker PD's answer to a deploy frame that has not the shape of one (it never reaches the
/// manager, so the manager does not count it).
const BROKER_SHAPE: &str = "deploy refused: signed manifest is malformed";

impl Probe<'_> {
    fn manifest(&self, account: u64, app: &str, seq: u64, code: &[u8], files: Option<&[u8]>) -> Manifest {
        let component = matches!(wasmtime::Engine::detect_precompiled(code), Some(wasmtime::Precompiled::Component));
        Manifest::new(account, app, seq, component, sha256(code), code.len() as u64, files.map(|b| (sha256(b), b.len() as u64)), &self.target, WASMTIME_VERSION, 0, baked::MIN_EPOCH).unwrap()
    }

    fn count(&mut self, r: Raw) -> Raw {
        if let Some(Err(e)) = &r {
            self.raw_refusals += 1;
            if (e.starts_with("artifact refused: ") || e.starts_with("deploy refused: ")) && e != BROKER_SHAPE {
                self.raw_sign_refusals += 1;
            }
        }
        r
    }

    /// Announce `len(sent)` bytes as `hash` of `kind` under `signed`, then send them.
    fn raw_upload(&mut self, hash: [u8; 32], kind: ArtifactKind, sent: &[u8], signed: &[u8]) -> Raw {
        let frames = [Frame::Artifact { hash, len: sent.len() as u64, kind, sig: signed.to_vec() }, Frame::ArtifactChunk { hash, offset: 0, data: sent.to_vec() }];
        let r = self.gw.dev_cell_exchange(&frames).map(|r| match r {
            Ok(Frame::ArtifactStored { error: None, .. }) => Ok(()),
            Ok(Frame::ArtifactStored { error: Some(e), .. }) => Err(String::from_utf8_lossy(&e).into_owned()),
            Ok(f) => Err(format!("unexpected answer {f:?}")),
            Err(e) => Err(format!("link: {e}")),
        });
        self.count(r)
    }

    fn deployed(r: Option<Result<Frame, String>>) -> Raw {
        r.map(|r| match r {
            Ok(Frame::Deployed { error: None, .. }) => Ok(()),
            Ok(Frame::Deployed { error: Some(e), .. }) => Err(String::from_utf8_lossy(&e).into_owned()),
            Ok(f) => Err(format!("unexpected answer {f:?}")),
            Err(e) => Err(format!("link: {e}")),
        })
    }

    fn raw_deploy(&mut self, tenant: u64, app: &str, signed: &[u8]) -> Raw {
        self.next_id += 1;
        let id = self.next_id;
        self.raw_ids.push(id);
        let f = Frame::DeploySigned { deploy: id, tenant, app: app.as_bytes().to_vec(), signed: signed.to_vec(), mem_bytes: 256 << 20, max_cells: 1, warm_max: 1, idle_ms: 60_000 };
        let r = Self::deployed(self.gw.dev_cell_exchange(&[f]));
        self.count(r)
    }

    /// The deploy of the unsigned protocol, as every deploy was before signing.
    fn raw_deploy_unsigned(&mut self, tenant: u64, code: [u8; 32]) -> Raw {
        self.next_id += 1;
        let id = self.next_id;
        self.raw_ids.push(id);
        let f = Frame::Deploy { deploy: id, tenant, code, bundle: None, mem_bytes: 256 << 20, max_cells: 1, warm_max: 1, idle_ms: 60_000 };
        let r = Self::deployed(self.gw.dev_cell_exchange(&[f]));
        self.count(r)
    }

    /// Does the cell system know deploy `id`? An invocation of an unknown deploy ends at once
    /// with `unavailable`, before any cell exists.
    fn raw_exists(&self, id: u64) -> bool {
        let f = Frame::Invoke { deploy: id, limits: InvokeLimits { cpu_us: 10_000, wall_us: 1_000_000, mem_bytes: 64 << 20 }, seed: [0; 32], realtime_ns: 0, env: vec![], head: b"{}".to_vec(), body: vec![] };
        !matches!(self.gw.dev_cell_exchange(&[f]), None | Some(Ok(Frame::Done { outcome: Outcome::Unavailable, .. })))
    }

    fn alive(&self) -> bool {
        call(self.gw, "sign-alive", json!([])).status == 200
    }

    fn routed(&self, name: &str) -> bool {
        call(self.gw, name, json!([])).status != 404
    }
}

/// `code`: a valid module the suite has deployed before (so its bytes are staged already).
/// `tune`: the suite's adjustment of a Spark (CPU allowance under emulation).
pub fn run(gw: &mut Gateway, rep: &mut Report, code: &[u8], tune: impl Fn(Spark) -> Spark) {
    let ours = match TestSigner::load(&spark_signer::dev_key_path()) {
        Ok(s) => s,
        Err(e) => return rep.check("signing: the suites' test key", false, e),
    };
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(&dev_seq().to_le_bytes().repeat(2));
    seed[16..].copy_from_slice(&sha256(&std::process::id().to_le_bytes())[..16]);
    let foreign = TestSigner::from_seed(&seed);
    let target = match gw.sign_target() {
        Ok(t) => t,
        Err(e) => return rep.check("signing: the executor's target", false, e),
    };
    let stats = |gw: &Gateway| gw.cell_stats().into_iter().collect::<HashMap<String, u64>>();
    let mut p = Probe { gw, target, next_id: 9_000_000_000, raw_ids: Vec::new(), raw_refusals: 0, raw_sign_refusals: 0 };
    let mk = |name: &str, account: u64| tune(spark(name, account, Plan::Free));
    let text = |r: Refusal| r.to_string();
    let via_gw = |e: &Result<(), String>, r: Refusal| e.as_ref().err().is_some_and(|e| *e == r.to_string());
    let code_hash = sha256(code);
    // Small stand-ins for artifacts that must be refused before a byte of them matters, and one
    // that is validly signed but arrives changed. None of them is ever a real program.
    let junk: Vec<u8> = (0..4096u32).map(|i| (i * 31 + 7) as u8).collect();
    let fresh: Vec<u8> = sha256(&dev_seq().to_le_bytes()).iter().cycle().take(4096).copied().collect();

    // The app the "still alive" probes go to, deployed the honest way with an explicit manifest.
    let alive_env = ours.sign(&p.manifest(70, "sign-alive", dev_seq(), code, None));
    if let Err(e) = p.gw.deploy_signed(mk("sign-alive", 70), &alive_env, code, Bundle::empty()) {
        return rep.check("signing: a signed deploy works", false, e);
    }
    let before = stats(p.gw);
    let mut ok_alive = p.alive();

    // --- 1. no signature
    let g = p.gw.deploy_signed(mk("sign-none", 80), &[], code, Bundle::empty());
    let a = p.raw_upload(sha256(&junk), ArtifactKind::Module, &junk, &[]);
    let d = p.raw_deploy_unsigned(80, code_hash);
    ok_alive &= p.alive();
    rep.check(
        "signing: an unsigned artifact and an unsigned deploy of bytes already staged are refused",
        via_gw(&g, Refusal::Unsigned) && refused(&a, &text(Refusal::Unsigned)) && refused(&d, "deploy refused: not signed") && !p.routed("sign-none"),
        format!("gateway: {g:?}; cell system: artifact {}, deploy {}", show(&a), show(&d)),
    );

    // --- 2. a foreign key (and its signature under our key's id)
    let m = p.manifest(81, "sign-foreign", dev_seq(), code, None);
    let env = foreign.sign(&m);
    let mut ours_id = env;
    ours_id[..8].copy_from_slice(&ours.key_id());
    let g1 = p.gw.deploy_signed(mk("sign-foreign", 81), &env, code, Bundle::empty());
    let g2 = p.gw.deploy_signed(mk("sign-foreign", 81), &ours_id, code, Bundle::empty());
    let jm = Manifest::new(81, "sign-foreign", dev_seq(), false, sha256(&junk), junk.len() as u64, None, &p.target, WASMTIME_VERSION, 0, baked::MIN_EPOCH).unwrap();
    let a1 = p.raw_upload(sha256(&junk), ArtifactKind::Module, &junk, &foreign.sign(&jm));
    let mut jm_ours_id = foreign.sign(&jm);
    jm_ours_id[..8].copy_from_slice(&ours.key_id());
    let a2 = p.raw_upload(sha256(&junk), ArtifactKind::Module, &junk, &jm_ours_id);
    let d1 = p.raw_deploy(81, "sign-foreign", &env);
    let d2 = p.raw_deploy(81, "sign-foreign", &ours_id);
    ok_alive &= p.alive();
    rep.check(
        "signing: a manifest signed by a foreign key is refused, also under a trusted key's id",
        via_gw(&g1, Refusal::UnknownKey)
            && via_gw(&g2, Refusal::BadSignature)
            && refused(&a1, &text(Refusal::UnknownKey))
            && refused(&a2, &text(Refusal::BadSignature))
            && refused(&d1, &text(Refusal::UnknownKey))
            && refused(&d2, &text(Refusal::BadSignature))
            && !p.routed("sign-foreign"),
        format!("gateway: {g1:?} / {g2:?}; cell system: artifact {} / {}, deploy {} / {}", show(&a1), show(&a2), show(&d1), show(&d2)),
    );

    // --- 3. valid signature, one byte of the artifact changed
    let mut flipped = code.to_vec();
    let at = flipped.len() / 2;
    flipped[at] ^= 0x01;
    let m = p.manifest(82, "sign-flip", dev_seq(), code, None);
    let g = p.gw.deploy_signed(mk("sign-flip", 82), &ours.sign(&m), &flipped, Bundle::empty());
    // Past the gateway: bytes the cell system has not seen, announced under their valid manifest,
    // arrive with one bit changed.
    let fm = Manifest::new(82, "sign-flip", dev_seq(), false, sha256(&fresh), fresh.len() as u64, None, &p.target, WASMTIME_VERSION, 0, baked::MIN_EPOCH).unwrap();
    let mut fresh_flipped = fresh.clone();
    fresh_flipped[2048] ^= 0x01;
    let a = p.raw_upload(sha256(&fresh), ArtifactKind::Module, &fresh_flipped, &ours.sign(&fm));
    let d = p.raw_deploy(82, "sign-flip", &ours.sign(&fm));
    ok_alive &= p.alive();
    rep.check(
        "signing: a valid signature with one byte of the artifact changed is refused (nothing staged, nothing to deploy)",
        via_gw(&g, Refusal::NotNamed) && refused(&a, "artifact hash mismatch") && refused(&d, "code artifact was not uploaded") && !p.routed("sign-flip"),
        format!("gateway: {g:?}; cell system: artifact {}, deploy of it {}", show(&a), show(&d)),
    );

    // --- 4. a manifest of another app / another account
    let other_files = bundle(b"files of sign-other\n");
    let other_blob = other_files.to_blob();
    let other_env = ours.sign(&p.manifest(71, "sign-other", dev_seq(), code, Some(&other_blob)));
    let other_ok = p.gw.deploy_signed(mk("sign-other", 71), &other_env, code, other_files);
    let g1 = p.gw.deploy_signed(mk("sign-victim", 72), &other_env, code, bundle(b"files of sign-other\n"));
    let g2 = p.gw.deploy_signed(mk("sign-other", 72), &other_env, code, bundle(b"files of sign-other\n"));
    let d1 = p.raw_deploy(72, "sign-victim", &other_env);
    let d2 = p.raw_deploy(72, "sign-other", &other_env);
    let d3 = p.raw_deploy(71, "sign-othe", &other_env);
    ok_alive &= p.alive();
    rep.check(
        "signing: a valid manifest of another app or of another account is refused",
        other_ok.is_ok()
            && via_gw(&g1, Refusal::Identity)
            && via_gw(&g2, Refusal::Identity)
            && [&d1, &d2, &d3].iter().all(|d| refused(d, &text(Refusal::Identity)))
            && !p.routed("sign-victim"),
        format!("its own deploy: {other_ok:?}; gateway: other app {g1:?}, other account {g2:?}; cell system: {} / {} / {}", show(&d1), show(&d2), show(&d3)),
    );

    // --- 5. another file bundle under a validly signed .cwasm; files offered as code
    let files = bundle(b"files of sign-files\n").to_blob();
    let m = p.manifest(74, "sign-files", dev_seq(), code, Some(&files));
    let env = ours.sign(&m);
    let g1 = p.gw.deploy_signed(mk("sign-files", 74), &env, code, bundle(b"files of sign-other\n"));
    let g2 = p.gw.deploy_signed(mk("sign-files", 74), &env, code, Bundle::empty());
    // The other bundle is staged (sign-other's, validly). Under this manifest it is not named;
    // the deploy takes the bundle from the manifest, and that one was never uploaded.
    let a1 = p.raw_upload(sha256(&other_blob), ArtifactKind::Bundle, &other_blob, &env);
    let d = p.raw_deploy(74, "sign-files", &env);
    // The signed files themselves, offered as executable code.
    let a2 = p.raw_upload(sha256(&files), ArtifactKind::Module, &files, &env);
    ok_alive &= p.alive();
    rep.check(
        "signing: another file bundle under a validly signed .cwasm is refused, and signed files are never staged as code",
        via_gw(&g1, Refusal::Bundle)
            && via_gw(&g2, Refusal::Bundle)
            && refused(&a1, &text(Refusal::NotNamed))
            && refused(&d, "bundle artifact was not uploaded")
            && refused(&a2, &text(Refusal::Kind))
            && !p.routed("sign-files"),
        format!("gateway: {g1:?} / no files {g2:?}; cell system: other bundle {}, deploy {}, files as code {}", show(&a1), show(&d), show(&a2)),
    );

    // --- 6. truncated and garbage manifests
    let good = ours.sign(&p.manifest(75, "sign-junk", dev_seq(), code, None));
    let mut noise = [0u8; ENVELOPE_LEN];
    for (i, b) in noise.iter_mut().enumerate() {
        *b = sha256(&[i as u8, (i >> 8) as u8])[0];
    }
    let mut noise_ours_id = noise;
    noise_ours_id[..8].copy_from_slice(&ours.key_id());
    // Our own key's signature over 240 bytes that are not a manifest: the format check after it.
    let signed_noise = ours.sign_bytes(&[0x5a; MANIFEST_LEN]);
    let long = vec![0xa5u8; 70_000];
    let cases: [(&str, &[u8], Refusal); 6] = [
        ("cut to 100 bytes", &good[..100], Refusal::Malformed),
        ("one byte short", &good[..ENVELOPE_LEN - 1], Refusal::Malformed),
        ("70 KB", &long, Refusal::Malformed),
        ("noise", &noise, Refusal::UnknownKey),
        ("noise under our key id", &noise_ours_id, Refusal::BadSignature),
        ("our signature over garbage", &signed_noise, Refusal::Malformed),
    ];
    let (mut ok, mut detail) = (true, String::new());
    for (what, env, want) in cases {
        let g = p.gw.deploy_signed(mk("sign-junk", 75), env, code, Bundle::empty());
        let a = p.raw_upload(sha256(&junk), ArtifactKind::Module, &junk, env);
        let d = p.raw_deploy(75, "sign-junk", env);
        // A deploy frame that has not the shape of one is answered by the broker PD in front of
        // the manager (a refusal is the one thing it may decide); the native model has no broker.
        let d_ok = refused(&d, &text(want)) || (env.len() != ENVELOPE_LEN && refused(&d, BROKER_SHAPE));
        ok &= via_gw(&g, want) && refused(&a, &text(want)) && d_ok;
        detail += &format!("{what}: gateway {}, artifact {}, deploy {}; ", g.err().unwrap_or_else(|| "ACCEPTED".into()), show(&a), show(&d));
    }
    ok_alive &= p.alive();
    rep.check("signing: a truncated, oversized or garbage manifest is refused", ok && !p.routed("sign-junk"), detail);

    // --- 7. replay of an older signed version; roll-back is a new signed manifest
    let (s1, s2, s3) = (dev_seq(), dev_seq(), dev_seq());
    let v1 = ours.sign(&p.manifest(73, "sign-roll", s1, code, None));
    let v2 = ours.sign(&p.manifest(73, "sign-roll", s2, code, None));
    let v3 = ours.sign(&p.manifest(73, "sign-roll", s3, code, None));
    // (The gateway keeps a replaced deploy registered on the cell system, so the suites undeploy
    // before they deploy a name again; the version table is per app, not per registration.)
    let r1 = p.gw.deploy_signed(mk("sign-roll", 73), &v1, code, Bundle::empty());
    p.gw.undeploy("sign-roll");
    let r2 = p.gw.deploy_signed(mk("sign-roll", 73), &v2, code, Bundle::empty());
    let g = p.gw.deploy_signed(mk("sign-roll", 73), &v1, code, Bundle::empty());
    let d = p.raw_deploy(73, "sign-roll", &v1);
    let still_v2 = call(p.gw, "sign-roll", json!([])).status == 200;
    p.gw.undeploy("sign-roll");
    let r3 = p.gw.deploy_signed(mk("sign-roll", 73), &v3, code, Bundle::empty());
    let rolled = call(p.gw, "sign-roll", json!([])).status == 200;
    ok_alive &= p.alive();
    rep.check(
        "signing: replaying an older signed version of an app is refused; a new signed manifest (a roll-back) deploys",
        r1.is_ok() && r2.is_ok() && via_gw(&g, Refusal::Replay) && refused(&d, &text(Refusal::Replay)) && still_v2 && r3.is_ok() && rolled,
        format!("v1 {r1:?}, v2 {r2:?}; v1 again: gateway {g:?}, cell system {}; the app still answers: {still_v2}; v3 {r3:?}, answers: {rolled}", show(&d)),
    );

    // --- 8. nothing of the refused got in, and everything that was there is alive
    for n in ["sign-other", "sign-roll"] {
        p.gw.undeploy(n);
    }
    let ghosts: Vec<u64> = p.raw_ids.iter().copied().filter(|id| p.raw_exists(*id)).collect();
    ok_alive &= p.alive();
    let after = stats(p.gw);
    let delta = |k: &str| after.get(k).copied().unwrap_or(0) as i64 - before.get(k).copied().unwrap_or(0) as i64;
    let remote = p.gw.is_remote();
    // One artifact is new: sign-other's file bundle, staged under its own valid manifest.
    let counters = !remote || (delta("artifacts") == 1 && delta("deploys") == 0 && delta("sign_refused") == p.raw_sign_refusals as i64 && delta("broker_bad_msgs") == 0);
    rep.check(
        "signing: after every refusal nothing of it is staged, deployed or runnable; the cell system and the app deployed before answer",
        ok_alive && ghosts.is_empty() && counters && (!remote || p.raw_refusals >= 20),
        if remote {
            format!(
                "{} frames past the gateway refused by the cell system ({} for signature or manifest, its counter: +{}), {} refused deploys unknown to it, artifacts +{} (one valid bundle), deploys +{}, broker_bad_msgs +{}; probe app 200 after each case: {ok_alive}",
                p.raw_refusals,
                p.raw_sign_refusals,
                delta("sign_refused"),
                p.raw_ids.len() - ghosts.len(),
                delta("artifacts"),
                delta("deploys"),
                delta("broker_bad_msgs")
            )
        } else {
            format!("in-process cell: the gateway is the executor and refused every case before loading; probe app 200 after each case: {ok_alive}")
        },
    );
    p.gw.undeploy("sign-alive");
}
