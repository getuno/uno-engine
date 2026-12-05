// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `spark-serve owners`: owners for the spaces made before `Meta.owner` (GAPS D2), once.
//!
//! The guardian lists its ownerless spaces with what their journals say (`GET /internal/owners`:
//! the function that created each, the accounts whose functions wrote to it); this gateway's
//! records add which accounts' apps name each space in their ticket line (`<state>/apps/*/app.json`).
//! [`uno_guardian_core::owners::propose`] names one account per space, or none when the records
//! name none or more than one, or a user or an admin wrote to the space too.
//!
//! Without `--apply` nothing is written: the table of proposals is the dry run. With it only the
//! strong ones are written: the account whose function created the space (`creator`) and the
//! operator's own word (`--assign SPACE=ACCOUNT`). The weaker evidence (`writer`: the one account
//! whose functions wrote to it; `ceiling`: the one account whose apps' ticket lines name it) is
//! shown and waits for `--assign`: an owner is for good, and before 10.11 any account's function
//! could write to any space of its kind, and a ticket line is its developer's to write. Each
//! written one goes to the guardian (`POST /internal/owners`), which writes the owner into the
//! space's journal once (a `schema` entry, so copies and `verify` carry it), answers `already` to
//! the same owner again and refuses another (`409 owner_set`): running it twice changes nothing.
//! Every assignment is printed as a line here and logged by the guardian (`owners: …`).
//!
//! Where the guardian is: `SPARK_SPACE_URL` (its internal entry, the service token of
//! `SPARK_SPACE_TOKEN_FILE`) or `cell` (the data link of `SPARK_CELL_DATA`). The data link holds
//! one session: this one displaces the running gateway's for as long as it runs, so with `cell`
//! it is run while `spark-serve` is stopped (the release window), see docs/GAPS_SEL4_1109.md D2.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use uno_guardian_core::owners::{AppUse, OWNERS_PAGE, OWNERS_PATH, Ownerless, Proposal, propose, valid_by};

/// One request to the guardian's internal entry: status and body.
pub trait Internal {
    fn call(&self, method: &str, path_query: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String>;
    /// With headers of the request (a deploy's space definition, vouched: `crate::spaces`).
    fn call_with(&self, method: &str, path_query: &str, headers: &[(&str, String)], body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
        let _ = (method, path_query, headers, body);
        Err("this channel to the guardian takes no headers".into())
    }
}

impl Internal for spark_gw::space_http::HttpSpace {
    fn call(&self, method: &str, path_query: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
        self.internal(method, path_query, body)
    }
    fn call_with(&self, method: &str, path_query: &str, headers: &[(&str, String)], body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
        self.internal_with(method, path_query, headers, body)
    }
}

/// The guardian PD over the data link (`SPARK_SPACE_URL=cell`).
pub struct LinkInternal {
    pub link: Arc<spark_gw::data_link::DataLink>,
    pub timeout: Duration,
}

/// The largest answer taken over the data link (a page of the list).
const LINK_ROOM: usize = 1 << 20;

impl Internal for LinkInternal {
    fn call(&self, method: &str, path_query: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
        self.call_with(method, path_query, &[], body)
    }
    fn call_with(&self, method: &str, path_query: &str, extra: &[(&str, String)], body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
        let (path, query) = path_query.split_once('?').unwrap_or((path_query, ""));
        // The gateway's clock, as on every call over the link: a node that has not learned the wall
        // time yet answers 503 no_clock without it.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        let mut headers: Vec<(String, String)> = vec![("x-uno-now".into(), now.to_string())];
        if body.is_some() {
            headers.push(("content-type".into(), "application/json".into()));
        }
        headers.extend(extra.iter().map(|(k, v)| (k.to_string(), v.clone())));
        let head = json!({ "method": method, "path": path, "query": query, "headers": headers }).to_string().into_bytes();
        let (rhead, rbody) = self.link.guardian_room(head, body.unwrap_or_default().to_vec(), self.timeout, LINK_ROOM).map_err(|e| format!("{method} {path}: the data link did not answer ({e:?})"))?;
        let status = serde_json::from_slice::<Value>(&rhead).ok().and_then(|v| v["status"].as_u64()).unwrap_or(0) as u16;
        Ok((status, rbody))
    }
}

/// Who assigns, in the journal entry, unless `--by` says otherwise.
pub const DEFAULT_BY: &str = "spark-serve-owners";

/// What the operator asked for.
#[derive(Debug, Clone)]
pub struct Options {
    /// Write; without it, the dry run.
    pub apply: bool,
    /// `--assign SPACE=ACCOUNT`: the operator's word, over the records.
    pub assign: BTreeMap<String, u64>,
    /// Who assigns, in the journal entry (`by`): 1–128 of `[A-Za-z0-9_.:@-]`.
    pub by: String,
    /// Spaces per page of the list (the guardian gives at most [`OWNERS_PAGE`]).
    pub page: usize,
}

impl Default for Options {
    fn default() -> Options {
        Options { apply: false, assign: BTreeMap::new(), by: DEFAULT_BY.into(), page: OWNERS_PAGE }
    }
}

/// How a run ended.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Ownerless spaces the guardian listed.
    pub ownerless: usize,
    /// With an account proposed (or assigned by the operator).
    pub proposed: usize,
    /// Proposed on weaker evidence (`writer`, `ceiling`): shown, not written without `--assign`.
    pub held: usize,
    /// Written now (`--apply`).
    pub assigned: usize,
    /// The guardian already had that owner.
    pub already: usize,
    /// Refused by the guardian, or not answered.
    pub failed: usize,
}

/// The gateway's records: every app's account and ceiling.
pub fn apps_of(store: &crate::store::Store) -> (Vec<AppUse>, Vec<String>) {
    let (apps, errors) = store.load_all();
    (apps.into_iter().map(|(m, _)| AppUse { account: m.account, app: m.name, ceiling: m.ticket }).collect(), errors)
}

fn answer_json(status: u16, body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap_or_else(|_| json!({ "error": format!("HTTP {status}"), "message": String::from_utf8_lossy(body) }))
}

/// Every ownerless space, page by page.
pub fn list(g: &dyn Internal, page: usize) -> Result<Vec<Ownerless>, String> {
    let mut out = Vec::new();
    let mut after = String::new();
    loop {
        let q = format!("{OWNERS_PATH}?limit={}&after={}", page.max(1), pct(&after));
        let (st, body) = g.call("GET", &q, None)?;
        let v = answer_json(st, &body);
        if st != 200 {
            return Err(format!("GET {OWNERS_PATH}: {st} {} {}", v["error"].as_str().unwrap_or("?"), v["message"].as_str().unwrap_or("")));
        }
        let spaces: Vec<Ownerless> = serde_json::from_value(v["spaces"].clone()).map_err(|e| format!("GET {OWNERS_PATH}: an answer this tool does not read: {e}"))?;
        out.extend(spaces);
        match v["next"].as_str() {
            Some(n) if n > after.as_str() => after = n.to_string(),
            Some(n) => return Err(format!("GET {OWNERS_PATH}: the next page ({n:?}) does not move on")),
            None => return Ok(out),
        }
    }
}

/// Percent-encodes a space id for the query (`:` and the rest of what is not unreserved).
fn pct(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// The dry run's table and, with `--apply`, the assignments; every line goes to `out`.
pub fn run(g: &dyn Internal, apps: &[AppUse], opts: &Options, out: &mut dyn FnMut(String)) -> Result<Summary, String> {
    if !valid_by(&opts.by) {
        return Err(format!("--by {:?}: 1 to 128 of A-Z a-z 0-9 _ . : @ - (the guardian's journal takes nothing else)", opts.by));
    }
    let spaces = list(g, if opts.page == 0 { OWNERS_PAGE } else { opts.page })?;
    let mut s = Summary { ownerless: spaces.len(), ..Summary::default() };
    for name in opts.assign.keys().filter(|n| !spaces.iter().any(|o| &o.space == *n)) {
        out(format!("{name}: --assign names a space that is not ownerless here (owned already, a KV space, or none such); the guardian decides"));
    }
    let mut proposals: Vec<Proposal> = spaces.iter().map(|o| propose(o, apps, opts.assign.get(&o.space).copied())).collect();
    proposals.extend(opts.assign.iter().filter(|(n, _)| !spaces.iter().any(|o| &o.space == *n)).map(|(n, &a)| Proposal { space: n.clone(), owner: Some(a), source: "explicit", apply: true, why: "named by the operator, not in the list".into() }));
    out(format!("{:<40} {:>8}  {:<9} {:<6} why", "space", "owner", "source", "apply"));
    for p in &proposals {
        out(format!("{:<40} {:>8}  {:<9} {:<6} {}", p.space, p.owner.map_or("-".to_string(), |a| a.to_string()), p.source, if p.apply { "yes" } else { "no" }, p.why));
    }
    s.proposed = proposals.iter().filter(|p| p.owner.is_some()).count();
    s.held = proposals.iter().filter(|p| p.owner.is_some() && !p.apply).count();
    if !opts.apply {
        out(format!(
            "dry run: {} ownerless, {} would be written by --apply, {} proposed on weaker evidence (written only with --assign SPACE=ACCOUNT), nothing written",
            s.ownerless,
            s.proposed - s.held,
            s.held
        ));
        return Ok(s);
    }
    for p in &proposals {
        let Some(owner) = p.owner else { continue };
        if !p.apply {
            out(format!("owners: {} not written: only {} evidence for account {owner}; if right: --assign {}={owner}", p.space, p.source, p.space));
            continue;
        }
        let body = json!({ "space": p.space, "owner": owner, "by": opts.by }).to_string();
        match g.call("POST", OWNERS_PATH, Some(body.as_bytes())) {
            Ok((200, b)) => {
                let v = answer_json(200, &b);
                if v["already"] == json!(true) {
                    s.already += 1;
                    out(format!("owners: {} already account {owner}", p.space));
                } else {
                    s.assigned += 1;
                    out(format!("owners: {} → account {owner} (journal pos {}, by {}, {})", p.space, v["pos"], opts.by, p.source));
                }
            }
            Ok((st, b)) => {
                let v = answer_json(st, &b);
                s.failed += 1;
                out(format!("owners: {} REFUSED {st} {}: {}", p.space, v["error"].as_str().unwrap_or("?"), v["message"].as_str().unwrap_or("")));
            }
            Err(e) => {
                s.failed += 1;
                out(format!("owners: {} NOT ANSWERED: {e}", p.space));
            }
        }
    }
    out(format!(
        "applied: {} assigned, {} already so, {} failed, {} left without an owner (assign them with --assign SPACE=ACCOUNT)",
        s.assigned,
        s.already,
        s.failed,
        s.ownerless.saturating_sub(proposals.iter().filter(|p| p.owner.is_some() && p.apply && spaces.iter().any(|o| o.space == p.space)).count())
    ));
    Ok(s)
}

/// `spark-serve owners [--apply] [--assign SPACE=ACCOUNT]… [--by WHO]`: the settings from the
/// environment, as `run`.
pub fn main(args: &[String]) -> Result<(), String> {
    let mut opts = Options::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--apply" => opts.apply = true,
            "--assign" => {
                let v = val()?;
                let (space, account) = v.split_once('=').ok_or("--assign SPACE=ACCOUNT")?;
                let account = account.parse::<u64>().ok().filter(|&a| a > 0).ok_or("--assign SPACE=ACCOUNT: the account is a positive number")?;
                if opts.assign.insert(space.to_string(), account).is_some() {
                    return Err(format!("--assign {space}: named twice"));
                }
            }
            "--by" => {
                let b = val()?;
                if !valid_by(&b) {
                    return Err(format!("--by {b:?}: 1 to 128 of A-Z a-z 0-9 _ . : @ -"));
                }
                opts.by = b;
            }
            other => return Err(format!("unknown option {other}")),
        }
    }
    let cfg = crate::config::Config::from_env()?;
    let store = crate::store::Store::open(&cfg.state_dir)?;
    let (apps, errors) = apps_of(&store);
    for e in &errors {
        eprintln!("[spark-serve] owners: an app record not read: {e}");
    }
    if opts.apply && !errors.is_empty() {
        return Err(format!("{} app records were not read: their accounts would be missing from the evidence; fix them, or run without --apply", errors.len()));
    }
    let g: Box<dyn Internal> = match cfg.space_url.as_deref() {
        None => return Err("SPARK_SPACE_URL is not set: this gateway gives apps no spaces, there is nothing to own".into()),
        Some("cell") => {
            let addr = cfg.cell_data.as_deref().ok_or("SPARK_SPACE_URL=cell needs SPARK_CELL_DATA")?;
            eprintln!("[spark-serve] owners: over the data link {addr}; it displaces a running gateway's session, run this with spark-serve stopped");
            spark_gw::remote::link_kk_seen_file(cfg.state_dir.join("link-kk-seen"));
            let link = spark_gw::data_link::DataLink::new(addr, None).map_err(|e| format!("SPARK_CELL_DATA={addr}: {e}"))?;
            let t = std::time::Instant::now();
            while !link.maintain() {
                if t.elapsed() > Duration::from_secs(20) {
                    return Err(format!("the data link {addr} did not come up in 20 s"));
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            Box::new(LinkInternal { link, timeout: cfg.kv_timeout.max(Duration::from_secs(10)) })
        }
        Some(url) => {
            let token = spark_gw::kv_http::token_from_file(&cfg.space_token_file).map_err(|e| format!("SPARK_SPACE_TOKEN_FILE: {e}"))?;
            Box::new(spark_gw::space_http::HttpSpace::new(url, token, cfg.kv_connect, cfg.kv_timeout.max(Duration::from_secs(10))).map_err(|e| format!("SPARK_SPACE_URL: {e}"))?)
        }
    };
    eprintln!("[spark-serve] owners: {} apps in {}", apps.len(), cfg.state_dir.display());
    let s = run(g.as_ref(), &apps, &opts, &mut |l| println!("{l}"))?;
    if s.failed > 0 {
        return Err(format!("{} assignments failed (above); running it again repeats only those", s.failed));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use uno_guardian_core::engine::{Draft, Step};
    use uno_guardian_core::{Clock, Config, Guardian, MemStore, NoSink, Request};
    use uno_guardian_link::{NoRunner, VouchPolicy};

    struct Fixed;
    impl Clock for Fixed {
        fn now_ms(&self) -> u64 {
            1_792_000_000_000
        }
    }

    /// The guardian's internal entry, in the test: what came in is counted.
    struct Fake {
        g: Guardian<MemStore<NoSink>, NoRunner, NoRunner, Fixed, VouchPolicy>,
        calls: RefCell<usize>,
        posts: RefCell<usize>,
        down: bool,
    }
    impl Internal for Fake {
        fn call(&self, method: &str, path_query: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
            *self.calls.borrow_mut() += 1;
            if self.down && method == "POST" {
                return Err("connection refused".into());
            }
            let (path, query) = path_query.split_once('?').unwrap_or((path_query, ""));
            assert_eq!(path, OWNERS_PATH);
            if method == "POST" {
                *self.posts.borrow_mut() += 1;
            }
            let r = self.g.owners_route(&Request { method: method.into(), path: path.into(), query: query.into(), headers: vec![], body: body.unwrap_or_default().to_vec() });
            Ok((r.status, r.body))
        }
    }

    fn space(g: &Fake, name: &str, by: &str, writers: &[&str]) {
        let def = json!({"tables": {"tasks": {}}, "policy": ""});
        let mut steps = vec![("genesis", by, def)];
        steps.extend(writers.iter().map(|w| ("insert", *w, json!({"table": "tasks"}))));
        for (op, by, args) in steps {
            g.g.commit(name, |_| Ok(Step::Write(Draft { id: String::new(), by: by.into(), op: op.into(), args: args.clone(), diff: vec![], blobs: vec![] }))).unwrap();
        }
    }

    fn app(account: u64, name: &str, ceiling: Option<&str>) -> AppUse {
        AppUse { account, app: name.into(), ceiling: ceiling.map(String::from) }
    }

    fn fake() -> Fake {
        let f = Fake { g: Guardian::new(MemStore::new(), NoRunner, NoRunner, Fixed, VouchPolicy::new([0x5a; 32]), Config::default()), calls: RefCell::new(0), posts: RefCell::new(0), down: false };
        // Synthetic spaces from before Meta.owner:
        // - todo:main: 7's function made it and wrote to it (creator: written);
        // - shop:main: an admin made it, only 8's ticket line names it (ceiling: shown only);
        // - old:w: an admin made it, only 9's function wrote to it (writer: shown only);
        // - notes:a: 7 made it, 9's function wrote to it (conflict);
        // - user:a: 7 made it, a user wrote to it on the public API (conflict);
        // - legacy:k: an admin made it, an app names the whole kind `legacy` (none: a kind names no space);
        // - ops:x: an admin made it, nobody names it (none).
        space(&f, "todo:main", "fn:7:todo", &["fn:7:todo"]);
        space(&f, "shop:main", "alice", &[]);
        space(&f, "old:w", "alice", &["fn:9:old"]);
        space(&f, "notes:a", "fn:7:notes", &["fn:9:notes"]);
        space(&f, "user:a", "fn:7:user", &["bob"]);
        space(&f, "legacy:k", "alice", &[]);
        space(&f, "ops:x", "alice", &[]);
        f
    }

    fn apps() -> Vec<AppUse> {
        vec![app(7, "todo", Some("read:todo:main, op:todo/insert")), app(8, "shop", Some("read:shop:main")), app(6, "grab", Some("read:legacy, op:legacy/insert")), app(9, "plain", None)]
    }

    const ALL: [&str; 7] = ["todo:main", "shop:main", "old:w", "notes:a", "user:a", "legacy:k", "ops:x"];

    fn opts(apply: bool) -> Options {
        Options { apply, by: "release-1111".into(), page: 2, ..Options::default() }
    }

    fn lines(f: &Fake, o: &Options) -> (Summary, Vec<String>) {
        let mut out = Vec::new();
        let s = run(f, &apps(), o, &mut |l| out.push(l)).unwrap();
        (s, out)
    }

    fn owner(f: &Fake, space: &str) -> Option<u64> {
        f.g.meta(space).unwrap().unwrap().owner
    }

    #[test]
    fn the_dry_run_lists_every_ownerless_space_and_writes_nothing() {
        let f = fake();
        let (s, out) = lines(&f, &opts(false));
        assert_eq!(s, Summary { ownerless: 7, proposed: 3, held: 2, ..Summary::default() }, "{out:#?}");
        assert_eq!(*f.posts.borrow(), 0);
        let row = |space: &str| out.iter().find(|l| l.starts_with(&format!("{space} "))).cloned().unwrap_or_else(|| panic!("{space}: {out:#?}"));
        assert!(row("todo:main").contains("7  creator   yes"), "{}", row("todo:main"));
        assert!(row("shop:main").contains("8  ceiling   no"), "{}", row("shop:main"));
        assert!(row("old:w").contains("9  writer    no"), "{}", row("old:w"));
        assert!(row("notes:a").contains("-  conflict  no"), "{}", row("notes:a"));
        assert!(row("user:a").contains("-  conflict  no") && row("user:a").contains("bob"), "{}", row("user:a"));
        assert!(row("legacy:k").contains("-  none"), "a whole-kind grant names no space: {}", row("legacy:k"));
        assert!(row("ops:x").contains("-  none"), "{}", row("ops:x"));
        assert!(out.last().unwrap().starts_with("dry run: 7 ownerless, 1 would be written by --apply, 2 proposed on weaker evidence"), "{}", out.last().unwrap());
        for name in ALL {
            assert_eq!(owner(&f, name), None);
        }
    }

    #[test]
    fn apply_writes_only_the_creator_by_default_and_a_second_run_changes_nothing() {
        let f = fake();
        // Out of the box: the default `by` is one the guardian takes.
        let (s, out) = lines(&f, &Options { apply: true, ..Options::default() });
        assert_eq!((s.assigned, s.already, s.failed, s.held), (1, 0, 0, 2), "{out:#?}");
        assert!(out.iter().any(|l| l == "owners: todo:main → account 7 (journal pos 2, by spark-serve-owners, creator)"), "{out:#?}");
        assert!(out.iter().any(|l| l == "owners: shop:main not written: only ceiling evidence for account 8; if right: --assign shop:main=8"), "{out:#?}");
        assert!(out.iter().any(|l| l == "owners: old:w not written: only writer evidence for account 9; if right: --assign old:w=9"), "{out:#?}");
        assert!(out.last().unwrap().contains("6 left without an owner"), "{}", out.last().unwrap());
        assert_eq!(*f.posts.borrow(), 1, "only the creator's");
        assert_eq!(owner(&f, "todo:main"), Some(7));
        for name in ["shop:main", "old:w", "notes:a", "user:a", "legacy:k", "ops:x"] {
            assert_eq!(owner(&f, name), None, "{name}");
        }
        assert_eq!(f.g.verify("todo:main").unwrap()["ok"], json!(true));
        let entry = f.g.entry("todo:main", 2).unwrap().unwrap();
        assert_eq!((entry.op.as_str(), entry.by.as_str()), ("schema", "spark-serve-owners"));
        // Again: the assigned one is not listed any more, nothing written.
        let (s, _) = lines(&f, &opts(true));
        assert_eq!((s.ownerless, s.assigned, s.failed), (6, 0, 0));
        assert_eq!(*f.posts.borrow(), 1);
        // The operator's word for the shown ones and a conflict, and a repeat of one already set.
        let mut o = opts(true);
        o.assign.insert("shop:main".into(), 8);
        o.assign.insert("notes:a".into(), 9);
        o.assign.insert("todo:main".into(), 7);
        let (s, out) = lines(&f, &o);
        assert_eq!((s.assigned, s.already, s.failed), (2, 1, 0), "{out:#?}");
        assert!(out.iter().any(|l| l == "owners: notes:a → account 9 (journal pos 2, by release-1111, explicit)"), "{out:#?}");
        assert!(out.iter().any(|l| l == "owners: shop:main → account 8 (journal pos 1, by release-1111, explicit)"), "{out:#?}");
        assert!(out.iter().any(|l| l == "owners: todo:main already account 7"), "{out:#?}");
        assert_eq!((owner(&f, "notes:a"), owner(&f, "shop:main"), owner(&f, "old:w")), (Some(9), Some(8), None));
    }

    #[test]
    fn a_by_the_journal_would_refuse_is_refused_before_any_request() {
        let f = fake();
        let mut out = Vec::new();
        let e = run(&f, &apps(), &Options { apply: true, by: "spark-serve owners".into(), ..Options::default() }, &mut |l| out.push(l)).unwrap_err();
        assert!(e.contains("--by"), "{e}");
        assert_eq!((*f.calls.borrow(), out.len()), (0, 0));
        assert!(valid_by(DEFAULT_BY));
    }

    #[test]
    fn an_owner_is_never_replaced_and_a_failure_is_counted() {
        let f = fake();
        lines(&f, &opts(true));
        let mut o = opts(true);
        o.assign.insert("todo:main".into(), 8);
        let (s, out) = lines(&f, &o);
        assert_eq!((s.assigned, s.failed), (0, 1), "{out:#?}");
        assert!(out.iter().any(|l| l.starts_with("owners: todo:main REFUSED 409 owner_set")), "{out:#?}");
        assert_eq!(owner(&f, "todo:main"), Some(7));
        // The guardian away while writing: counted as failed, nothing written.
        let f = Fake { down: true, ..fake() };
        let (s, out) = lines(&f, &opts(true));
        assert_eq!((s.assigned, s.failed), (0, 1), "{out:#?}");
        assert!(out.iter().any(|l| l.starts_with("owners: todo:main NOT ANSWERED")));
        assert_eq!(owner(&f, "todo:main"), None);
    }

    #[test]
    fn a_space_id_goes_into_the_query_encoded() {
        assert_eq!(pct("todo:main"), "todo%3Amain");
        assert_eq!(pct("a b&c=d"), "a%20b%26c%3Dd");
        assert_eq!(pct(""), "");
    }
}
