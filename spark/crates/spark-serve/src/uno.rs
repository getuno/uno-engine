// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Sign-in with Uno (`SPARK_AUTH=uno`): the control API takes a client's Uno token (`uno_…`,
//! limited to `spark:*`) and asks the Uno console whose it is: `GET <console>/api/v1/spark/session`
//! with that token answers the account (`users.id`), its plan and whether it is claimed. The console
//! refuses the account key, console sessions, machine tokens and tokens with more than `spark:*`, so
//! the front never holds anything that opens the rest of an account.
//!
//! Answers are kept for [`OK_TTL`] (a revoked token stops working within it); refusals for
//! [`NO_TTL`]. When the console cannot be reached, a known token keeps working on its last answer
//! for up to [`STALE_MAX`]; an unknown one gets 503. Lookups of new tokens are capped per second so
//! random tokens cannot turn the front into a load on the console.
//!
//! The last plan seen per account is kept in `<state>/plans` (one `account plan` a line), so a
//! paid account's apps keep its limits across a restart, not Free's until its owner comes back.
//!
//! No money: the front counts calls and holds the plan's limits; nothing is charged.

use crate::access::sha256_hex;
use spark_gw::plan::Plan;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const TOKEN_PREFIX: &str = "uno_";
pub const OK_TTL: Duration = Duration::from_secs(60);
pub const NO_TTL: Duration = Duration::from_secs(10);
pub const STALE_MAX: Duration = Duration::from_secs(600);
/// Console lookups of tokens not in the cache, per second, all clients together.
pub const LOOKUPS_PER_S: u32 = 20;
const CACHE_MAX: usize = 100_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub user_id: u64,
    pub plan: Plan,
    /// The account's Uno AI key for its apps (`ai.rs`): `None` — the console did not say (one
    /// from before keys were issued), `Some(None)` — it has none or it was revoked.
    pub llm_key: Option<Option<LlmKey>>,
    /// The account's Uno machine key for Linux runs (`machines.rs`), the same way: `None` — the
    /// console did not say (one from before it issued them), `Some(None)` — none or revoked.
    pub machine_key: Option<Option<MachineKey>>,
}

/// An `unollm_` key: compared, never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct LlmKey(pub String);

impl std::fmt::Debug for LlmKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unollm_…")
    }
}

/// A machine key of the console (`boxes:write` with machine limits, named «spark · machines»):
/// compared, never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct MachineKey(pub String);

impl std::fmt::Debug for MachineKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("machine_key…")
    }
}

/// What the client is told when the console says no (status, code, message for an agent).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Ok(Session),
    No(Refusal),
}

/// Where answers come from: the console over HTTPS, or a table in tests.
pub trait Source: Send + Sync {
    /// `Err` — the console did not answer (unreachable, timeout, 5xx, not the contract).
    fn check(&self, token: &str) -> Result<Answer, String>;
}

pub struct Console {
    url: String,
    agent: ureq::Agent,
    /// `X-Uno-Spark-Gateway`: proves to the console this is the gateway, so its answer may carry
    /// the account's machine key (`machines.rs`). `None`: sign-in without keys of that kind.
    gateway_token: Option<String>,
}

impl Console {
    pub fn new(base: &str) -> Result<Console, String> {
        // the gateway token and the clients' uno_ tokens go there: https://, plain http:// for loopback only
        let base = spark_gw::console::http::check_base_url(base).map_err(|e| format!("SPARK_UNO_CONSOLE={base:?}: {e}"))?;
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .user_agent("Uno-Spark-Gateway/1")
            .build();
        Ok(Console { url: format!("{base}/api/v1/spark/session"), agent, gateway_token: None })
    }

    /// The gateway's own token for the console (`SPARK_UNO_GATEWAY_TOKEN_FILE`, 0600): one line.
    pub fn with_gateway_token_file(mut self, path: &std::path::Path) -> Result<Console, String> {
        let t = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let t = t.trim();
        if t.is_empty() || t.len() > 300 || !t.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!("{}: one line of printable ASCII expected", path.display()));
        }
        self.gateway_token = Some(t.to_string());
        Ok(self)
    }
}

/// The console's answer to the front's answer.
pub fn read_answer(status: u16, body: &str) -> Result<Answer, String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|_| format!("console answered {status} without JSON"))?;
    if status == 200 {
        let user_id = v.get("user_id").and_then(|x| x.as_u64()).filter(|&n| n > 0 && n < (1 << 31)).ok_or("console: no user_id")?;
        if v.get("claimed").and_then(|x| x.as_bool()) != Some(true) {
            return Err("console: 200 for an unclaimed account".into());
        }
        let plan = v.get("plan").and_then(|x| x.as_str()).unwrap_or("free").parse().unwrap_or(Plan::Free);
        // A key that is not one is the console's mistake: the account just has none.
        let llm_key = v.get("llm_key").map(|k| k.as_str().filter(|k| crate::ai::valid_key(k)).map(|k| LlmKey(k.to_string())));
        let machine_key = v.get("machine_key").map(|k| k.as_str().filter(|k| crate::machines::valid_key(k)).map(|k| MachineKey(k.to_string())));
        return Ok(Answer::Ok(Session { user_id, plan, llm_key, machine_key }));
    }
    if status == 401 || status == 403 {
        let code = v.get("error").and_then(|x| x.as_str()).unwrap_or("unauthorized").to_string();
        let detail = v.get("detail").and_then(|x| x.as_str()).unwrap_or("");
        let message = match code.as_str() {
            "UNAUTHORIZED" => "this Uno token is not valid (expired or revoked?)".to_string(),
            _ if detail.is_empty() => code.clone(),
            _ => detail.to_string(),
        };
        return Ok(Answer::No(Refusal { status, code: code.to_ascii_lowercase(), message }));
    }
    Err(format!("console answered {status}"))
}

impl Source for Console {
    fn check(&self, token: &str) -> Result<Answer, String> {
        let mut req = self.agent.get(&self.url).set("Authorization", &format!("Bearer {token}"));
        if let Some(g) = &self.gateway_token {
            req = req.set("X-Uno-Spark-Gateway", g);
        }
        let r = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => return Err(format!("console unreachable: {}", t.kind())),
        };
        let status = r.status();
        let mut body = String::new();
        use std::io::Read;
        r.into_reader().take(64 << 10).read_to_string(&mut body).map_err(|e| format!("console: {e}"))?;
        read_answer(status, &body)
    }
}

struct Entry {
    answer: Answer,
    at: Instant,
}

pub struct UnoAuth {
    source: Box<dyn Source>,
    cache: Mutex<HashMap<String, Entry>>,
    /// Lookups this second: (second started, count).
    lookups: Mutex<(Instant, u32)>,
    /// The last plan seen per account: the limits of its apps between the owner's visits.
    plans: Mutex<HashMap<u64, Plan>>,
    /// Where `plans` is kept between starts (`None` in tests: memory only).
    plans_file: Option<PathBuf>,
}

/// Why the front could not tell who the token is.
#[derive(Debug, PartialEq, Eq)]
pub enum Unknown {
    /// The console is away and the token is not known: 503.
    Unavailable,
    /// Too many new tokens this second: 503 with Retry-After.
    Busy,
}

impl UnoAuth {
    pub fn new(source: Box<dyn Source>) -> UnoAuth {
        UnoAuth { source, cache: Mutex::new(HashMap::new()), lookups: Mutex::new((Instant::now(), 0)), plans: Mutex::new(HashMap::new()), plans_file: None }
    }

    /// Keep the plans in `path`, starting from what it holds. A missing file is an empty one; a
    /// line that does not read is skipped (that account is Free until its owner signs in).
    pub fn with_plans_file(mut self, path: PathBuf) -> Result<UnoAuth, String> {
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let plans = text
            .lines()
            .filter_map(|l| {
                let (a, p) = l.split_once(' ')?;
                Some((a.parse::<u64>().ok()?, p.parse::<Plan>().ok()?))
            })
            .collect();
        self.plans = Mutex::new(plans);
        self.plans_file = Some(path);
        Ok(self)
    }

    fn remember(&self, account: u64, plan: Plan) {
        let mut plans = self.plans.lock().unwrap();
        if plans.insert(account, plan) == Some(plan) {
            return;
        }
        let Some(path) = &self.plans_file else { return };
        let mut text = String::new();
        for (a, p) in plans.iter() {
            text.push_str(&format!("{a} {}\n", p.as_str()));
        }
        // Under the lock: two changes never write over each other. A failed write only costs the
        // next start this change (in memory it holds), so it is logged, not returned.
        if let Err(e) = crate::store::write_atomic(path, text.as_bytes(), 0o600) {
            eprintln!("[spark-serve] {}: {e}", path.display());
        }
    }

    pub fn is_uno_token(token: &str) -> bool {
        token.starts_with(TOKEN_PREFIX) && token.len() <= 200 && token.bytes().all(|b| b.is_ascii_graphic())
    }

    pub fn check(&self, token: &str) -> Result<Answer, Unknown> {
        let key = sha256_hex(token.as_bytes());
        let now = Instant::now();
        let cached = self.cache.lock().unwrap().get(&key).map(|e| (e.answer.clone(), now.duration_since(e.at)));
        if let Some((a, age)) = &cached {
            let ttl = if matches!(a, Answer::Ok(_)) { OK_TTL } else { NO_TTL };
            if *age < ttl {
                return Ok(a.clone());
            }
        }
        if cached.is_none() {
            let mut l = self.lookups.lock().unwrap();
            if now.duration_since(l.0) >= Duration::from_secs(1) {
                *l = (now, 0);
            }
            if l.1 >= LOOKUPS_PER_S {
                return Err(Unknown::Busy);
            }
            l.1 += 1;
        }
        match self.source.check(token) {
            Ok(a) => {
                if let Answer::Ok(s) = &a {
                    self.remember(s.user_id, s.plan);
                }
                let mut c = self.cache.lock().unwrap();
                if c.len() >= CACHE_MAX {
                    c.retain(|_, e| now.duration_since(e.at) < OK_TTL);
                }
                c.insert(key, Entry { answer: a.clone(), at: now });
                Ok(a)
            }
            Err(_) => match cached {
                Some((a @ Answer::Ok(_), age)) if age < STALE_MAX => Ok(a),
                _ => Err(Unknown::Unavailable),
            },
        }
    }

    /// The account's plan as last seen (with no plans file: Free until its owner has signed in
    /// since the start).
    pub fn plan(&self, account: u64) -> Option<Plan> {
        self.plans.lock().unwrap().get(&account).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    #[test]
    fn console_base_url_must_be_https_unless_loopback() {
        for bad in ["http://console.example", "http://localhost.evil.com", "http://127.0.0.1.evil.com", "http://127.0.0.1@evil.com", "http://localhost@evil.com"] {
            assert!(Console::new(bad).is_err(), "{bad} must be refused");
        }
        for ok in ["https://console.uno.place/", "http://127.0.0.1:41400", "http://localhost:8080"] {
            assert!(Console::new(ok).is_ok(), "{ok} must be taken");
        }
    }

    struct Table {
        calls: Arc<AtomicU32>,
        down: Arc<AtomicBool>,
    }
    impl Source for Table {
        fn check(&self, token: &str) -> Result<Answer, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.down.load(Ordering::SeqCst) {
                return Err("down".into());
            }
            match token {
                "uno_good" => read_answer(200, r#"{"user_id":42,"plan":"plus","claimed":true,"can_read":true}"#),
                "uno_unclaimed" => read_answer(403, r#"{"error":"ACCOUNT_NOT_CLAIMED","detail":"Spark needs a claimed account"}"#),
                _ => read_answer(401, r#"{"error":"UNAUTHORIZED"}"#),
            }
        }
    }

    fn auth() -> (UnoAuth, Arc<AtomicU32>, Arc<AtomicBool>) {
        let calls = Arc::new(AtomicU32::new(0));
        let down = Arc::new(AtomicBool::new(false));
        (UnoAuth::new(Box::new(Table { calls: calls.clone(), down: down.clone() })), calls, down)
    }

    #[test]
    fn answers_are_cached_and_refusals_carry_the_console_text() {
        let (a, calls, _) = auth();
        assert_eq!(a.check("uno_good"), Ok(Answer::Ok(Session { user_id: 42, plan: Plan::Plus, llm_key: None, machine_key: None })));
        assert_eq!(a.check("uno_good"), Ok(Answer::Ok(Session { user_id: 42, plan: Plan::Plus, llm_key: None, machine_key: None })));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(a.plan(42), Some(Plan::Plus));
        match a.check("uno_unclaimed") {
            Ok(Answer::No(r)) => assert_eq!((r.status, r.code.as_str(), r.message.as_str()), (403, "account_not_claimed", "Spark needs a claimed account")),
            x => panic!("{x:?}"),
        }
        assert!(matches!(a.check("uno_bad"), Ok(Answer::No(Refusal { status: 401, .. }))));
    }

    #[test]
    fn console_away_keeps_known_tokens_and_refuses_unknown_ones() {
        let (a, _, down) = auth();
        a.check("uno_good").unwrap();
        // Make the cached answer old enough to be looked up again.
        a.cache.lock().unwrap().values_mut().for_each(|e| e.at -= OK_TTL + Duration::from_secs(1));
        down.store(true, Ordering::SeqCst);
        assert!(matches!(a.check("uno_good"), Ok(Answer::Ok(_))));
        assert_eq!(a.check("uno_other"), Err(Unknown::Unavailable));
        a.cache.lock().unwrap().values_mut().for_each(|e| e.at -= STALE_MAX);
        assert_eq!(a.check("uno_good"), Err(Unknown::Unavailable));
    }

    #[test]
    fn the_last_plan_seen_outlives_a_restart() {
        let dir = std::env::temp_dir().join(format!("spark-serve-plans-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("plans");
        let open = || UnoAuth::new(Box::new(Table { calls: Arc::new(AtomicU32::new(0)), down: Arc::new(AtomicBool::new(false)) })).with_plans_file(file.clone()).unwrap();
        let a = open();
        assert_eq!(a.plan(42), None, "no file: nothing known");
        a.check("uno_good").unwrap();
        assert_eq!(a.plan(42), Some(Plan::Plus));
        drop(a);
        // A line from a newer or broken gateway does not cost the others.
        std::fs::write(&file, format!("{}7 platinum\nnonsense\n9 max\n", std::fs::read_to_string(&file).unwrap())).unwrap();
        let b = open();
        assert_eq!((b.plan(42), b.plan(9), b.plan(7)), (Some(Plan::Plus), Some(Plan::Max), None), "restart: plans read back");
        use std::os::unix::fs::PermissionsExt;
        b.remember(9, Plan::Small);
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(open().plan(9), Some(Plan::Small), "a change is written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_tokens_are_capped_per_second() {
        let (a, calls, _) = auth();
        for i in 0..LOOKUPS_PER_S {
            a.check(&format!("uno_random{i}")).unwrap();
        }
        assert_eq!(a.check("uno_one_more"), Err(Unknown::Busy));
        assert_eq!(calls.load(Ordering::SeqCst), LOOKUPS_PER_S);
    }

    #[test]
    fn the_console_contract_is_read_strictly() {
        assert!(read_answer(200, r#"{"user_id":0,"plan":"free","claimed":true}"#).is_err());
        assert!(read_answer(200, r#"{"user_id":5,"plan":"free","claimed":false}"#).is_err());
        assert!(read_answer(502, "bad gateway").is_err());
        assert!(read_answer(500, r#"{"error":"x"}"#).is_err());
        assert_eq!(read_answer(200, r#"{"user_id":5,"plan":"weird","claimed":true}"#), Ok(Answer::Ok(Session { user_id: 5, plan: Plan::Free, llm_key: None, machine_key: None })));
        let key = |body: &str| match read_answer(200, body) {
            Ok(Answer::Ok(s)) => s.llm_key,
            other => panic!("{other:?}"),
        };
        assert_eq!(key(r#"{"user_id":5,"claimed":true,"llm_key":"unollm_x1"}"#), Some(Some(LlmKey("unollm_x1".into()))));
        assert_eq!(key(r#"{"user_id":5,"claimed":true,"llm_key":null}"#), Some(None));
        assert_eq!(key(r#"{"user_id":5,"claimed":true,"llm_key":"sk-x"}"#), Some(None));
        assert!(!format!("{:?}", key(r#"{"user_id":5,"claimed":true,"llm_key":"unollm_x1"}"#)).contains("x1"));
        assert!(UnoAuth::is_uno_token("uno_abc") && !UnoAuth::is_uno_token("unoapikey_abc") && !UnoAuth::is_uno_token("uno_a b"));
    }
}
