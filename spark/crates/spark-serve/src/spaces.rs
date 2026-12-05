// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Spaces declared in an app's manifest (GAPS D2, `docs/SPACES_PUBLIC.md` «Creating a space»).
//!
//! Under `SPARK_SPACES_FROM_DEPLOY` (off by default) a deploy of a folder (`.tar.gz`) may carry
//! `spaces.json` at its root: `{"todo:main": {"tables": …, "policy": …, "ops": …}, …}` — the
//! definitions of the spaces the app works with, as `PUT /v1/spaces/{space}` takes them. The
//! deploy, after the build and before the new version goes live, has the guardian create each one
//! that is not there yet, as the deploying account's (`Meta.owner`):
//!
//! - one that exists is left as it is (`"created": false` in the deploy's answer): a redeploy never
//!   recreates a space, nor changes its definition, nor touches its rows;
//! - deleting the app leaves its spaces (the customer's data);
//! - `account`: names per account (`uno_guardian_core::names`): `todo:main` is this account's own,
//!   whatever another account calls its spaces; `global`: one name for everyone, as the internal
//!   entry always had it (another account's `todo:main` fails the deploy).
//!
//! The request is the internal entry's definition, vouched by this gateway as for a call of the
//! app (`PUT /internal/space/{space}`, ceiling `space:create:<space>` — the manifest is the grant,
//! the app's `ticket` line needs no `space:create`), plus `x-uno-space-create: absent` and, for
//! `account`, `x-uno-space-names: account`. Host N (`SPARK_SPACE_URL`) and the node's guardian
//! (`SPARK_SPACE_URL=cell`, over the data link) answer it alike.
//!
//! Off: `spaces.json` is not looked at (a file of the folder like any other), nothing is sent.

use std::io::Read;

use serde_json::{Value, json};
use uno_guardian_core::names::{CREATE_HEADER, NAMES_HEADER, is_internal, max_name_len};

use crate::owners::Internal;

/// The manifest's file at the root of the folder.
pub const FILE: &str = "spaces.json";
/// Its largest size: a few definitions with their ops' code.
pub const FILE_MAX: usize = 256 << 10;
/// Spaces one app may declare.
pub const MAX_SPACES: usize = 8;
/// Entries of the archive looked at for the file (the build has checked the archive by then).
const ENTRIES_MAX: usize = 20_000;

/// `SPARK_SPACES_FROM_DEPLOY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// `off` (or unset): no spaces from deploys.
    #[default]
    Off,
    /// `account`: names per account.
    Account,
    /// `global`: one name for everyone.
    Global,
}

impl Mode {
    pub fn parse(v: Option<&str>) -> Result<Mode, String> {
        match v.map(str::trim) {
            None | Some("") | Some("off") | Some("0") => Ok(Mode::Off),
            Some("account") => Ok(Mode::Account),
            Some("global") => Ok(Mode::Global),
            Some(o) => Err(format!("SPARK_SPACES_FROM_DEPLOY={o:?}: off, account (names per account) or global")),
        }
    }
}

/// One declared space: its name and definition (a JSON object).
#[derive(Debug, Clone, PartialEq)]
pub struct Declared {
    pub space: String,
    pub def: Value,
}

/// What the guardian did with one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// As the app names it.
    pub space: String,
    /// The guardian's id (with `account`: `todo:_7_main`, or the plain name of a space this
    /// account had before).
    pub id: String,
    pub created: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateError {
    /// The guardian refused the definition, or the name: the deploy's error (400).
    Refused(String),
    /// The guardian did not answer: transient (503).
    Unavailable(String),
}

/// `spaces.json` from a `.tar.gz` upload: at the root, or in the one folder holding everything
/// (`tar czf app.tgz app/`, as the builder lifts it). `Ok(None)`: no such file, or not an archive.
pub fn from_archive(body: &[u8], unpacked_max: u64) -> Result<Option<Vec<u8>>, String> {
    if !body.starts_with(&[0x1f, 0x8b]) {
        return Ok(None);
    }
    let gz = flate2::read::GzDecoder::new(body).take(unpacked_max.max(1));
    let mut ar = tar::Archive::new(gz);
    let entries = ar.entries().map_err(|e| format!("not a .tar.gz: {e}"))?;
    let mut tops: Option<Option<String>> = None;
    let (mut at_root, mut in_top): (Option<Vec<u8>>, Vec<(String, Vec<u8>)>) = (None, Vec::new());
    for (n, e) in entries.enumerate() {
        if n >= ENTRIES_MAX {
            break;
        }
        let mut e = e.map_err(|e| format!("the archive is damaged: {e}"))?;
        let path = String::from_utf8_lossy(&e.path_bytes()).into_owned();
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
        if parts.is_empty() || parts.last().is_some_and(|p| p.starts_with("._")) || parts[0] == "__MACOSX" {
            continue;
        }
        let ty = e.header().entry_type();
        if matches!(ty, tar::EntryType::XGlobalHeader | tar::EntryType::XHeader | tar::EntryType::GNULongName | tar::EntryType::GNULongLink) {
            continue;
        }
        let dir = ty == tar::EntryType::Directory;
        let top = (parts.len() > 1 || dir).then(|| parts[0].to_string());
        tops = Some(match tops {
            None => top,
            Some(t) if t == top => t,
            Some(_) => None,
        });
        let regular = matches!(ty, tar::EntryType::Regular | tar::EntryType::Continuous);
        if !regular || parts.last() != Some(&FILE) || parts.len() > 2 {
            continue;
        }
        let size = e.header().size().unwrap_or(u64::MAX);
        if size > FILE_MAX as u64 {
            return Err(format!("{}: {size} bytes, at most {FILE_MAX}", parts.join("/")));
        }
        let mut b = Vec::with_capacity(size as usize);
        e.read_to_end(&mut b).map_err(|e| format!("the archive is damaged: {e}"))?;
        match parts.len() {
            1 => at_root = Some(b),
            _ => in_top.push((parts[0].to_string(), b)),
        }
    }
    if at_root.is_some() {
        return Ok(at_root);
    }
    Ok(match tops.flatten() {
        Some(top) => in_top.into_iter().find(|(t, _)| *t == top).map(|(_, b)| b),
        None => None,
    })
}

/// The manifest's spaces, checked as far as the gateway can: the names (`<kind>:<name>`, not
/// `kv`, not the internal form, short enough for an id of the account's own with `account`), at
/// most [`MAX_SPACES`], each definition an object that names no owner. The definitions themselves
/// are the guardian's to check.
pub fn parse(file: &[u8], account: u64, mode: Mode) -> Result<Vec<Declared>, String> {
    let v: Value = serde_json::from_slice(file).map_err(|e| format!("{FILE}: not JSON: {e}"))?;
    let Value::Object(m) = v else {
        return Err(format!("{FILE}: an object {{\"<kind>:<name>\": {{\"tables\": …, \"policy\": …, \"ops\": …}}}}"));
    };
    if m.len() > MAX_SPACES {
        return Err(format!("{FILE}: {} spaces, at most {MAX_SPACES} per app", m.len()));
    }
    let mut out = Vec::with_capacity(m.len());
    for (space, def) in m {
        if !uno_space::valid_space(&space) {
            return Err(format!("{FILE}: {space:?} is not a space name: <kind>:<name>, each part 1–64 of a-z 0-9 _ -"));
        }
        if space.starts_with("kv:") {
            return Err(format!("{FILE}: {space}: the kind kv is the account's KV (env.KV), not a space to declare"));
        }
        if is_internal(&space) {
            return Err(format!("{FILE}: {space}: a name of the form _<number>_… is reserved"));
        }
        if mode == Mode::Account && space.split_once(':').is_some_and(|(_, n)| n.len() > max_name_len(account)) {
            return Err(format!("{FILE}: {space}: the part after ':' is at most {} characters", max_name_len(account)));
        }
        if !def.is_object() {
            return Err(format!("{FILE}: {space}: the definition is an object {{\"tables\", \"policy\", \"ops\"}}"));
        }
        if def.get("owner").is_some() {
            return Err(format!("{FILE}: {space}: no \"owner\" here — the space is the deploying account's"));
        }
        out.push(Declared { space, def });
    }
    Ok(out)
}

/// Percent-encodes a space id for the path (`:` stays).
fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':') { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Has the guardian create one declared space if it is not there (the module's note).
pub fn create(g: &dyn Internal, account: u64, app: &str, seq: u64, mode: Mode, d: &Declared) -> Result<Outcome, CreateError> {
    let mut headers = vec![
        ("x-uno-account", account.to_string()),
        ("x-uno-app", app.to_string()),
        ("x-uno-invocation", format!("deploy-{seq}")),
        ("x-uno-ceiling", format!("space:create:{}", d.space)),
        (CREATE_HEADER, "absent".to_string()),
    ];
    if mode == Mode::Account {
        headers.push((NAMES_HEADER, "account".to_string()));
    }
    let body = serde_json::to_vec(&d.def).map_err(|e| CreateError::Refused(e.to_string()))?;
    let path = format!("/internal/space/{}", enc(&d.space));
    let (st, b) = g.call_with("PUT", &path, &headers, Some(&body)).map_err(|e| CreateError::Unavailable(format!("space {}: {e}", d.space)))?;
    let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
    match st {
        200 => Ok(Outcome {
            space: d.space.clone(),
            id: v["space"].as_str().unwrap_or(&d.space).to_string(),
            created: v["created"].as_bool().unwrap_or(true),
        }),
        // 401: our token; 404 without the guardian's error: not the guardian.
        400..=499 if st != 401 && v["error"].is_string() => {
            let (code, msg) = (v["error"].as_str().unwrap_or("?"), v["message"].as_str().unwrap_or(""));
            let msg = if msg.contains("another account") { "the name is taken by another account; pick another name".to_string() } else { msg.to_string() };
            Err(CreateError::Refused(format!("space {}: {code}: {msg}", d.space)))
        }
        _ => Err(CreateError::Unavailable(format!("space {}: the guardian answered {st} {}", d.space, v["error"].as_str().unwrap_or("")))),
    }
}

/// The deploy answer's `spaces`.
pub fn answer(out: &[Outcome]) -> Value {
    Value::Array(out.iter().map(|o| json!({"space": o.space, "created": o.created})).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uno_guardian_core::{Clock, Config, Guardian, MemStore, NoSink, Request};
    use uno_guardian_link::{NoRunner, Service, VouchPolicy};

    struct Fixed;
    impl Clock for Fixed {
        fn now_ms(&self) -> u64 {
            1_792_000_000_000
        }
    }

    /// The node's guardian behind the data link, in the test.
    struct Node(Service<MemStore<NoSink>, NoRunner, NoRunner, Fixed, VouchPolicy>);
    impl Internal for Node {
        fn call(&self, method: &str, path_query: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
            self.call_with(method, path_query, &[], body)
        }
        fn call_with(&self, method: &str, path_query: &str, headers: &[(&str, String)], body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
            let headers = headers.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
            let r = self.0.handle(&Request { method: method.into(), path: path_query.into(), query: String::new(), headers, body: body.unwrap_or_default().to_vec() });
            Ok((r.status, r.body))
        }
    }

    fn node() -> Node {
        let key = [0x5a; 32];
        Node(Service::new(Guardian::new(MemStore::new(), NoRunner, NoRunner, Fixed, VouchPolicy::new(key), Config::default()), VouchPolicy::new(key)))
    }

    const MANIFEST: &str = r#"{"todo:main": {"tables": {"tasks": {"invariants": ["required title"]}}, "policy": ""}}"#;

    fn tgz(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut t = tar::Builder::new(Vec::new());
        for (p, b) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(b.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            t.append_data(&mut h, p, *b).unwrap();
        }
        let raw = t.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &raw).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn the_manifest_is_found_at_the_root_or_in_the_one_top_folder() {
        let m = MANIFEST.as_bytes();
        assert_eq!(from_archive(&tgz(&[("index.js", b"x"), ("spaces.json", m)]), 1 << 20).unwrap().as_deref(), Some(m));
        assert_eq!(from_archive(&tgz(&[("app/index.js", b"x"), ("app/spaces.json", m)]), 1 << 20).unwrap().as_deref(), Some(m));
        assert_eq!(from_archive(&tgz(&[("app/index.js", b"x"), ("other/spaces.json", m)]), 1 << 20).unwrap(), None, "not the one top folder");
        assert_eq!(from_archive(&tgz(&[("index.js", b"x"), ("files/spaces.json", m)]), 1 << 20).unwrap(), None, "a file of the app's tree");
        assert_eq!(from_archive(b"export default {}", 1 << 20).unwrap(), None, "one file: no manifest");
        let big = vec![b' '; FILE_MAX + 1];
        assert!(from_archive(&tgz(&[("spaces.json", &big)]), 1 << 20).is_err());
    }

    #[test]
    fn names_are_checked_before_anything_is_sent() {
        assert_eq!(parse(MANIFEST.as_bytes(), 7, Mode::Account).unwrap()[0].space, "todo:main");
        for bad in [r#"[]"#, r#"{"todo": {}}"#, r#"{"kv:7": {}}"#, r#"{"todo:_7_main": {}}"#, r#"{"todo:main": 1}"#, r#"{"todo:main": {"owner": 8}}"#] {
            assert!(parse(bad.as_bytes(), 7, Mode::Account).is_err(), "{bad}");
        }
        let long = format!(r#"{{"todo:{}": {{}}}}"#, "a".repeat(64));
        assert!(parse(long.as_bytes(), 7, Mode::Account).is_err(), "no room for the account");
        assert!(parse(long.as_bytes(), 7, Mode::Global).is_ok());
        let many: serde_json::Map<String, Value> = (0..=MAX_SPACES).map(|i| (format!("todo:n{i}"), json!({}))).collect();
        assert!(parse(&serde_json::to_vec(&many).unwrap(), 7, Mode::Account).is_err());
        assert_eq!(Mode::parse(None), Ok(Mode::Off));
        assert_eq!(Mode::parse(Some("account")), Ok(Mode::Account));
        assert!(Mode::parse(Some("yes")).is_err());
    }

    /// Two accounts deploy apps whose manifests declare the same `todo:main`: each gets its own,
    /// a redeploy creates nothing; with `global` the second account is refused the name.
    #[test]
    fn two_accounts_declare_the_same_name() {
        let n = node();
        let d = &parse(MANIFEST.as_bytes(), 7, Mode::Account).unwrap()[0];
        let a = create(&n, 7, "todo", 1, Mode::Account, d).unwrap();
        assert_eq!(a, Outcome { space: "todo:main".into(), id: "todo:_7_main".into(), created: true });
        let b = create(&n, 8, "todo", 2, Mode::Account, d).unwrap();
        assert_eq!((b.id.as_str(), b.created), ("todo:_8_main", true));
        let again = create(&n, 7, "todo", 3, Mode::Account, d).unwrap();
        assert_eq!((again.id.as_str(), again.created), ("todo:_7_main", false), "a redeploy creates nothing");
        assert_eq!(n.0.guardian.journal("todo:_7_main").unwrap().len(), 1);
        assert_eq!(n.0.guardian.meta("todo:_8_main").unwrap().unwrap().owner, Some(8));
        assert_eq!(answer(&[a]), json!([{"space": "todo:main", "created": true}]));
        // Back to global (the flag rolled back): 7's own todo:main is still found, nothing made.
        let back = create(&n, 7, "todo", 4, Mode::Global, d).unwrap();
        assert_eq!((back.id.as_str(), back.created), ("todo:_7_main", false));
        // global from the start: one name for everyone.
        let n = node();
        let shared = create(&n, 7, "todo", 4, Mode::Global, d).unwrap();
        assert_eq!((shared.id.as_str(), shared.created), ("todo:main", true), "the shared todo:main, 7's");
        match create(&n, 8, "todo", 5, Mode::Global, d) {
            Err(CreateError::Refused(m)) => assert!(m.contains("taken by another account"), "{m}"),
            o => panic!("{o:?}"),
        }
        // A definition the guardian refuses is the deploy's error.
        let bad = Declared { space: "bad:x".into(), def: json!({"tables": {"t": {"invariants": ["no such thing"]}}, "policy": ""}) };
        assert!(matches!(create(&n, 7, "todo", 6, Mode::Account, &bad), Err(CreateError::Refused(_))));
    }

    #[test]
    fn a_guardian_away_is_transient() {
        struct Down;
        impl Internal for Down {
            fn call(&self, _: &str, _: &str, _: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
                Err("connection refused".into())
            }
            fn call_with(&self, _: &str, _: &str, _: &[(&str, String)], _: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
                Err("connection refused".into())
            }
        }
        let d = &parse(MANIFEST.as_bytes(), 7, Mode::Account).unwrap()[0];
        assert!(matches!(create(&Down, 7, "todo", 1, Mode::Account, d), Err(CreateError::Unavailable(_))));
    }
}
