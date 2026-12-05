// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `POST /v1/run`: one endpoint, two forms. Code in the request body runs as a
//! function without a deploy (docs/RUN_INLINE.md, below); `cmd` runs on a Linux machine of the
//! account at Uno (docs/RUN_LINUX.md, [`Core::run_linux`]). The body says which: `code`/`code_hash`
//! or `cmd`/`script`, never both.
//!
//! Inside it is a hidden deploy: the code is built by the same builder (on the shared runtime
//! when that is on) under the name `_run-<account>-<hash>`, kept per account by the sha256 of
//! `<lang>\n<code>`, and then called like any app. The same code again is an ordinary call of what
//! is already built. Such an app is not listed, has no address (`<name>.<domain>` answers 404), is
//! not one of the account's apps (`apps_limit`), has no variables or secrets, and its `env.KV` is
//! the account's namespace `_run`. An account keeps `SPARK_RUN_CACHE_MAX` codes built; the least
//! recently run one goes (out of the gateway, the cell system and the disk) when a new one comes.

use super::{Answer, App, BUILD_WAIT, Core, Req, Resp, next_seq};
use crate::access::TokenEntry;
use crate::builder::{BuildError, BuildRequest};
use crate::store::{AppEnv, AppMeta, Lang, Version};
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// The KV namespace of all inline code of an account (its `env.KV`).
pub const KV_SPACE: &str = "_run";
/// What the usage counters call all inline code of an account.
pub const USAGE_APP: &str = "_run";

/// Where code goes that `/v1/run` does not take.
const DEPLOY: &str = "use the regular deploy, PUT /v1/apps/<name>";
const DEPLOY_WASM: &str = "regular Go and large modules — use the regular deploy, PUT /v1/apps/<name>";

const HOW: &str = r#"send JSON {"lang": "js" | "python" | "wasm", "code": "<source; wasm: the binary in base64>", "request": {"method": "GET", "path": "/", "headers": {}, "body": ""}}; or "code_hash": "sha256:<hex>" instead of "code" for code this account already ran; or {"cmd": "<shell command>", "image"?: <image id> | "base", "size"?: "micro", "ttl"?: 300, "backend"?: "cell" | "machine"} for a Linux command (docs/RUN_LINUX.md)"#;

/// Keys that make a body the Linux form (any of them, and none of the function's).
const LINUX_KEYS: &[&str] = &["cmd", "script", "image", "size", "ttl", "timeout", "machine", "env", "backend", "wait_s", "instance_key", "expires_in_s", "timeout_s", "idempotency_key", "recreate", "shutdown"];
/// Keys that make a body the function form.
const FUNCTION_KEYS: &[&str] = &["code", "code_hash", "lang", "type", "request"];
/// Short names of the Linux form for what the Uno API calls otherwise.
const LINUX_ALIASES: &[(&str, &str)] = &[("ttl", "expires_in_s"), ("timeout", "timeout_s"), ("machine", "instance_key")];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunIn {
    #[serde(alias = "type")]
    lang: Option<String>,
    code: Option<String>,
    code_hash: Option<String>,
    #[serde(default)]
    request: RunRequest,
    /// Clean exit IP of this run's `fetch` (`DE`): docs/EXIT_IP.md.
    exit_ip: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RunRequest {
    method: Option<String>,
    path: Option<String>,
    #[serde(default)]
    headers: Headers,
    body: Option<String>,
    body_base64: Option<String>,
}

/// `{"name": "value"}` or `[["name", "value"], …]` (for repeated names).
#[derive(Deserialize)]
#[serde(untagged)]
enum Headers {
    Map(BTreeMap<String, String>),
    List(Vec<(String, String)>),
}

impl Default for Headers {
    fn default() -> Headers {
        Headers::List(Vec::new())
    }
}

/// sha256 (hex) of `<lang>\n<code>`: `(printf 'js\n'; cat app.js) | sha256sum`.
pub fn code_hash(lang: Lang, code: &[u8]) -> String {
    let mut b = Vec::with_capacity(code.len() + 8);
    b.extend_from_slice(lang.as_str().as_bytes());
    b.push(b'\n');
    b.extend_from_slice(code);
    crate::access::sha256_hex(&b)
}

/// The gateway's name of an account's inline code: not a valid app name (`_`), so never an
/// address or a deploy; 96 bits of the hash (the whole hash is in its meta and compared).
fn run_name(account: u64, hash: &str) -> String {
    format!("_run-{account}-{}", &hash[..24])
}

/// `sha256:<64 hex>` (or the bare hex), lowercased.
fn parse_hash(h: &str) -> Option<String> {
    let h = h.trim();
    let h = h.strip_prefix("sha256:").unwrap_or(h).to_ascii_lowercase();
    (h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).then_some(h)
}

pub(super) fn b64(s: &str) -> Option<Vec<u8>> {
    let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    base64::engine::general_purpose::STANDARD.decode(&s).ok()
}

/// The answer of a run carries whether the code was built now and its hash (never the guest's
/// own headers of these names).
fn tagged(mut a: Answer, cache: &str, hash: &str, build_ms: Option<u64>) -> Answer {
    a.resp.headers.retain(|(k, _)| !k.to_ascii_lowercase().starts_with("x-spark-run-") && !k.eq_ignore_ascii_case("x-spark-code-hash"));
    a.resp.headers.push(("x-spark-run-kind".into(), "function".into()));
    a.resp.headers.push(("x-spark-run-cache".into(), cache.into()));
    a.resp.headers.push(("x-spark-code-hash".into(), format!("sha256:{hash}")));
    if let Some(ms) = build_ms {
        a.resp.headers.push(("x-spark-run-build-ms".into(), ms.to_string()));
    }
    a
}

impl Core {
    pub(super) fn run(&self, who: &TokenEntry, r: &Req) -> Answer {
        let account = who.account;
        match run_form(&r.body) {
            Ok(Some(linux)) => return self.run_linux(who, r, linux),
            Ok(None) => {}
            Err(e) => return e.into(),
        }
        let input: RunIn = match serde_json::from_slice(&r.body) {
            Ok(v) => v,
            Err(e) => return Resp::error(400, "bad_json", format!("{HOW} ({e})")).into(),
        };
        let lang = match input.lang.as_deref() {
            None => None,
            Some(l) => match Lang::parse(l) {
                Some(l) => Some(l),
                None => return Resp::error(400, "bad_type", format!("lang {l:?}: use js, python or wasm")).into(),
            },
        };
        let sent = match input.code_hash.as_deref() {
            None => None,
            Some(h) => match parse_hash(h) {
                Some(h) => Some(h),
                None => return Resp::error(400, "bad_hash", "code_hash: \"sha256:\" and 64 hex digits, as in the x-spark-code-hash header of an earlier run").into(),
            },
        };
        let code = match (input.code.as_deref(), lang) {
            (None, _) => None,
            (Some(_), None) => return Resp::error(400, "bad_type", format!("say the code's lang: {HOW}")).into(),
            (Some(c), Some(l)) => match self.run_code(l, c) {
                Ok(b) => Some((l, b)),
                Err(e) => return e.into(),
            },
        };
        let hash = match (&code, sent) {
            (Some((l, b)), sent) => {
                let h = code_hash(*l, b);
                if sent.as_ref().is_some_and(|s| *s != h) {
                    return Resp::error(400, "hash_mismatch", format!("code_hash is not the hash of this code (sha256 of \"{}\\n\" and the code: sha256:{h})", l.as_str())).into();
                }
                h
            }
            (None, Some(h)) => h,
            (None, None) => return Resp::error(400, "no_code", HOW).into(),
        };
        let exit = match input.exit_ip.as_deref().map(spark_gw::exit_ip::parse_country).transpose() {
            Ok(c) => c.flatten(),
            Err(e) => return Resp::error(400, "bad_exit_ip", e).into(),
        };
        if exit.is_some() && self.exit.is_none() {
            return Resp::error(403, "exit_ip_off", "Clean exit IP is not on this Spark server yet; run without exit_ip").into();
        }
        let req = match run_request(r, input.request) {
            Ok(q) => q,
            Err(e) => return tagged(e.into(), "miss", &hash, None),
        };
        let name = run_name(account, &hash);
        let built = |a: &App| a.meta.account == account && a.meta.run.as_deref() == Some(hash.as_str()) && a.error.is_none();
        let mut build_ms = None;
        if !self.apps.read().unwrap().get(&name).is_some_and(built) {
            let Some((lang, code)) = code else {
                let e = Resp::error(404, "unknown_code", "this account has no code with this hash (never run here, or dropped from the cache of recent codes): send it again with \"lang\" and \"code\"");
                return tagged(e.into(), "miss", &hash, None);
            };
            match self.run_build(account, &name, &hash, lang, &code) {
                Ok(ms) => build_ms = ms,
                Err(e) => return tagged(e.into(), "miss", &hash, None),
            }
        }
        self.run_used.lock().unwrap().insert(name.clone(), crate::util::now_ms());
        let a = self.call_exit(&name, USAGE_APP, account, true, req, exit);
        tagged(a, if build_ms.is_some() { "miss" } else { "hit" }, &hash, build_ms)
    }

    /// The code as sent, within the limits of `/v1/run`.
    fn run_code(&self, lang: Lang, code: &str) -> Result<Vec<u8>, Resp> {
        let bytes = match lang {
            Lang::Wasm => b64(code).ok_or_else(|| Resp::error(400, "bad_code", "wasm: send the binary in base64 (standard alphabet)"))?,
            Lang::Js | Lang::Python => code.as_bytes().to_vec(),
        };
        if bytes.is_empty() {
            return Err(Resp::error(400, "empty", "the code is empty"));
        }
        let max = match lang {
            Lang::Wasm => self.cfg.run_wasm_max,
            Lang::Js | Lang::Python => (self.cfg.shared_max_app_kb << 10) as usize,
        };
        if bytes.len() > max {
            let (what, advice) = match lang {
                Lang::Wasm => (format!("{} MB", max >> 20), DEPLOY_WASM),
                _ => (format!("{} KB", max >> 10), DEPLOY),
            };
            return Err(Resp::error(413, "too_large", format!("the {} code is {} bytes, /v1/run takes up to {what}: {advice}", lang.as_str(), bytes.len())));
        }
        if bytes.starts_with(&[0x1f, 0x8b]) {
            return Err(Resp::error(400, "bad_code", "an archive is not run inline: deploy it with PUT /v1/apps/<name>"));
        }
        Ok(bytes)
    }

    /// Build new code and put it in the gateway under `name`. `Ok(None)`: another request built
    /// the same code meanwhile; `Ok(Some(ms))`: built now.
    fn run_build(&self, account: u64, name: &str, hash: &str, lang: Lang, code: &[u8]) -> Result<Option<u64>, Resp> {
        if !self.builder.langs().contains(&lang) {
            let langs = self.builder.langs().iter().map(|l| l.as_str()).collect::<Vec<_>>().join(", ");
            return Err(Resp::error(400, "unsupported_type", format!("{} code cannot be built on this server (it builds: {langs})", lang.as_str())));
        }
        if self.cells_down() && self.spare_on().is_none() {
            return Err(self.cells_unavailable(None));
        }
        if let Some(e) = self.link_seen.lock().unwrap().1.clone() {
            eprintln!("[spark-serve] run of new code (account {account}) refused: {e}");
            return Err(Resp::error(503, "unavailable", "new code cannot be built on this server for now; tell the organisers").retry_after(60));
        }
        if self.state_bytes() >= self.cfg.state_max {
            return Err(Resp::error(507, "server_full", "Uno Spark has no room for new code right now; try again later"));
        }
        // The same code from two requests at once: one builds, the other is told to come back.
        let _claim = self.claim(name, account).map_err(|_| Resp::error(409, "busy", "this code is being built by another request right now; send it again in a few seconds").retry_after(2))?;
        let prev = self.apps.read().unwrap().get(name).cloned();
        if prev.as_ref().is_some_and(|a| a.meta.run.as_deref() == Some(hash) && a.error.is_none()) {
            return Ok(None);
        }
        if let Err(wait) = self.run_builds.take(account, self.cfg.run_builds_per_min) {
            return Err(Resp::error(
                429,
                "rate_limited",
                format!("more than {} new codes a minute for this account (code it already ran, the same hash, is no build)", self.cfg.run_builds_per_min),
            )
            .retry_after(wait));
        }
        let Some(slot) = self.builds.take(BUILD_WAIT) else {
            return Err(Resp::error(503, "builder_busy", "all builders are busy, try again in a minute").retry_after(30));
        };
        let seq = next_seq(prev.as_ref().map_or(0, |a| a.meta.seq));
        let t = Instant::now();
        let built = self.builder.build_quick(&BuildRequest { account, app: name, seq, lang, source: code, entry: None }, self.cfg.run_compile_max);
        drop(slot);
        let ms = t.elapsed().as_millis() as u64;
        // Every build is counted, a failed one too: it held the builder as long.
        self.usage.run_build(account, USAGE_APP);
        self.gw.meter().charge_calls(account, self.cfg.run_build_weight);
        let built = match built {
            Ok(b) => b,
            Err(BuildError::User(e)) => return Err(Resp::error(400, "build_failed", e)),
            Err(BuildError::Unsupported(e)) => return Err(Resp::error(400, "unsupported_type", e)),
            // Compiling ran past SPARK_RUN_COMPILE_MAX_S, or JS/Python too large for the shared
            // engine: stopped there, the builder is free again.
            Err(BuildError::Heavy(e)) => {
                let advice = if lang == Lang::Wasm { DEPLOY_WASM } else { DEPLOY };
                return Err(Resp::error(422, "too_heavy", format!("{e} — more than /v1/run builds at once: {advice}")));
            }
            Err(BuildError::Busy(e)) => return Err(Resp::error(503, "builder_busy", e).retry_after(30)),
            Err(BuildError::Internal(e)) => {
                eprintln!("[spark-serve] build of run code {name} (account {account}): {e}");
                return Err(Resp::error(500, "build_error", "the build failed on our side; try again, and tell the organisers if it repeats"));
            }
        };
        if built.own_engine {
            return Err(Resp::error(
                413,
                "too_large",
                format!("this code is too large for the shared engine after bundling (more than {} KB): {DEPLOY}", self.cfg.shared_max_app_kb),
            ));
        }
        let now = crate::util::now_iso();
        let meta = AppMeta {
            name: name.to_string(),
            account,
            lang,
            seq,
            created: now.clone(),
            updated: now,
            source_sha256: crate::access::sha256_hex(code),
            source_bytes: code.len() as u64,
            code_bytes: built.cwasm.len() as u64,
            bundle_bytes: built.bundle.as_ref().map_or(0, |b| b.len() as u64),
            shared_code: built.shared_code,
            own_engine: false,
            entry: None,
            run: Some(hash.to_string()),
            ticket: None,
        };
        let new = if meta.shared_code { 0 } else { meta.code_bytes } + meta.source_bytes + meta.bundle_bytes;
        if self.state_bytes() + new > self.cfg.state_max {
            return Err(Resp::error(507, "server_full", "Uno Spark has no room for new code right now; try again later"));
        }
        let version = Version { envelope: built.envelope, cwasm: built.cwasm, bundle: built.bundle };
        self.install(meta, AppEnv::default(), code, version, prev.is_none())?;
        self.logs.note(name, &format!("built ({}, {} bytes of code) in {ms} ms", lang.as_str(), code.len()));
        self.run_used.lock().unwrap().insert(name.to_string(), crate::util::now_ms());
        self.run_evict(account, name);
        Ok(Some(ms))
    }

    /// Keep at most `SPARK_RUN_CACHE_MAX` codes of the account: the least recently run go, as a
    /// deleted app goes (out of the gateway and the cell system, off the disk).
    fn run_evict(&self, account: u64, keep: &str) {
        let mut mine: Vec<(u64, String, String)> = {
            let used = self.run_used.lock().unwrap();
            let apps = self.apps.read().unwrap();
            // After a restart nothing has run yet: the oldest build goes first.
            apps.values()
                .filter(|a| a.hidden() && a.meta.account == account && a.meta.name != keep && !super::linux::is_linux_app(&a.meta))
                .map(|a| (used.get(&a.meta.name).copied().unwrap_or(0), a.meta.updated.clone(), a.meta.name.clone()))
                .collect()
        };
        let over = (mine.len() + 1).saturating_sub(self.cfg.run_cache_max);
        if over == 0 {
            return;
        }
        mine.sort();
        for (_, _, n) in mine.into_iter().take(over) {
            // One being built again right now keeps its place.
            let Ok(_claim) = self.claim(&n, account) else { continue };
            self.remove_app(&n);
            self.run_used.lock().unwrap().remove(&n);
        }
    }
}

/// The request the code gets: from the JSON, never from the API call's own head (its token
/// stays with the API).
/// Which form the body is: `Some(body)` — the Linux form with the API's names (aliases
/// resolved), `None` — the function form (or nothing recognisable: the function form says how).
/// Both at once is a refusal.
fn run_form(body: &[u8]) -> Result<Option<Vec<u8>>, Resp> {
    let Ok(serde_json::Value::Object(mut o)) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Ok(None);
    };
    let linux = o.keys().any(|k| LINUX_KEYS.contains(&k.as_str()));
    let function = o.keys().any(|k| FUNCTION_KEYS.contains(&k.as_str()));
    if linux && function {
        return Err(Resp::error(400, "one_form", "run is a function (lang, code or code_hash) or a Linux command (cmd), not both in one request"));
    }
    if !linux {
        return Ok(None);
    }
    for (short, long) in LINUX_ALIASES {
        if let Some(v) = o.remove(*short) {
            if o.contains_key(*long) {
                return Err(Resp::error(400, "bad_request", format!("run: {short} and {long} are the same thing, send one")));
            }
            o.insert((*long).to_string(), v);
        }
    }
    Ok(Some(serde_json::to_vec(&serde_json::Value::Object(o)).unwrap_or_default()))
}

impl Core {
    /// The Linux form (docs/RUN_LINUX.md): the command goes to a machine of the account at Uno
    /// through the gateway's `UnoMachines` (the same ceilings and key as an app's `env.UNO`, the
    /// API caller's rules: the account's own images allowed, the run polled when it outlives the
    /// API's wait). The answer is the API's, with `exit` next to `exit_code` for short.
    fn run_linux(&self, who: &TokenEntry, r: &Req, body: Vec<u8>) -> Answer {
        let account = who.account;
        let mut o: Map<String, Value> = serde_json::from_slice(&body).unwrap_or_default();
        if o.contains_key("exit_ip") {
            return Resp::error(400, "exit_ip_linux", "exit_ip is for code (lang and code); a Linux command goes online from its machine: give the machine a Clean exit IP with PUT https://console.uno.place/api/v1/boxes/{id}/exit-ip").into();
        }
        let backend = match o.remove("backend") {
            None => None,
            Some(Value::String(s)) if s == "cell" || s == "machine" => Some(s),
            Some(_) => return Resp::error(400, "bad_request", "run: backend is \"cell\" (the base image in a cell of this gateway) or \"machine\" (a machine of the account at Uno)").into(),
        };
        // Where it goes (docs/RUN_LINUX.md §7): the cell when it is on for the account and the
        // request asks nothing only a machine has, unless the request or the gateway says machine.
        let cell = self.linux_cell_for(account);
        let misfit = super::linux::misfit(&o, &self.cfg);
        let machines_on = self.machines.allows(account);
        let in_cell = match backend.as_deref() {
            Some("cell") => {
                if let Err(e) = cell {
                    return e.into();
                }
                if let Some(why) = misfit {
                    return Resp::error(400, "bad_request", format!("run: {why}: send backend \"machine\", or leave backend out")).into();
                }
                true
            }
            Some(_) => false,
            None => cell.is_ok() && misfit.is_none() && (self.cfg.linux_cell_default || !machines_on),
        };
        if in_cell {
            return self.run_linux_cell(who, r, &o);
        }
        if !machines_on {
            // The cell is the account's only way and is just not ready (the image not installed
            // yet): its passing error, not "machines are off".
            if let Err(e) = &cell {
                if e.status == 503 {
                    return cell.unwrap_err().into();
                }
            }
            let hint = match (&cell, &misfit) {
                (Ok(()), Some(why)) => format!("; the cell of this gateway takes a plain command, but {why}"),
                (Ok(()), None) => "; the cell of this gateway takes it: leave backend out, or say \"cell\"".to_string(),
                _ => String::new(),
            };
            return Resp::error(403, "off", format!("run: Linux machines are not enabled for Spark on this account yet (the function form, lang and code, works){hint}")).into();
        }
        let body = serde_json::to_vec(&Value::Object(o)).unwrap_or_default();
        let Some(_slot) = self.linux_runs.take(Duration::from_secs(2)) else {
            self.usage.reject(account, USAGE_APP);
            return Resp::error(503, "busy", "run: too many Linux runs are waited for at once, retry in a few seconds").retry_after(5).into();
        };
        let (status, mut v) = self.machines.handle_api(account, "POST", "/v1/run", &body, self.cfg.run_linux_max);
        if (200..300).contains(&status) || status == 202 {
            self.usage.machine_run(account, USAGE_APP);
            self.gw.meter().charge_calls(account, 1);
            if let Some(o) = v.as_object_mut() {
                if let Some(code) = o.get("exit_code").cloned() {
                    o.insert("exit".into(), code);
                }
                o.insert("backend".into(), json!("machine"));
            }
        }
        let mut resp = Resp::json(status, v);
        resp.headers.push(("x-spark-run-kind".into(), "linux".into()));
        resp.headers.push(("x-spark-run-backend".into(), "machine".into()));
        resp.into()
    }

    /// `GET /v1/machines/{id}`, `GET /v1/machines/{id}/runs/{run}`, `DELETE /v1/machines/{id}`:
    /// a machine the account's Linux runs started, its run that outlived the wait, stopping it.
    pub(super) fn run_linux_machines(&self, who: &TokenEntry, method: &str, path: &str) -> Answer {
        if !self.machines.allows(who.account) {
            return Resp::error(403, "off", "run: Linux machines are not enabled for Spark on this account").into();
        }
        let (status, v) = self.machines.handle_api(who.account, method, path, b"", Duration::from_secs(15));
        let mut resp = Resp::json(status, v);
        resp.headers.push(("x-spark-run-kind".into(), "linux".into()));
        resp.into()
    }

    /// What `whoami` says of the Linux form for this account.
    pub(super) fn run_linux_limits(&self, account: u64) -> serde_json::Value {
        use spark_gw::uno_machines::SIZES;
        let c = self.machines.caps();
        let cell = self.linux_cell_for(account).is_ok();
        let machine = self.machines.allows(account);
        let mut backends = Vec::new();
        if cell {
            backends.push("cell");
        }
        if machine {
            backends.push("machine");
        }
        let default = match (cell, machine) {
            (true, true) => json!(if self.cfg.linux_cell_default { "cell" } else { "machine" }),
            (true, false) => json!("cell"),
            (false, true) => json!("machine"),
            (false, false) => Value::Null,
        };
        json!({
            "enabled": cell || machine,
            "backends": backends,
            "default_backend": default,
            "has_key": self.machine_keys.get(account).is_some(),
            "max_size": SIZES[c.max_size],
            "max_ttl_s": c.max_ttl_s,
            "default_ttl_s": c.default_ttl_s,
            "runs_per_minute": c.runs_per_min,
            "request_max_s": self.cfg.run_linux_max.as_secs(),
            "cell": self.cfg.linux_cell.as_ref().map(|_| json!({
                "ready": self.linux_ready(),
                "image": "base",
                "size": "micro",
                "timeout_s": self.cfg.linux_cell_timeout.as_secs(),
                "max_timeout_s": self.cfg.linux_cell_max_timeout.as_secs(),
                "cpu_ms": self.cfg.linux_cell_cpu_ms,
            })),
        })
    }
}

fn run_request(r: &Req, q: RunRequest) -> Result<Req, Resp> {
    let body = match (q.body, q.body_base64) {
        (Some(_), Some(_)) => return Err(Resp::error(400, "bad_request", "request: body or body_base64, not both")),
        (Some(b), None) => b.into_bytes(),
        (None, Some(b)) => b64(&b).ok_or_else(|| Resp::error(400, "bad_request", "request.body_base64 is not base64"))?,
        (None, None) => Vec::new(),
    };
    let method = q.method.unwrap_or_else(|| if body.is_empty() { "GET".into() } else { "POST".into() }).to_ascii_uppercase();
    if method.is_empty() || method.len() > 16 || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(Resp::error(400, "bad_request", "request.method: an HTTP method such as GET or POST"));
    }
    let path = q.path.unwrap_or_else(|| "/".into());
    if !path.starts_with('/') || path.len() > 8192 || path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(Resp::error(400, "bad_request", "request.path: starts with '/', no spaces, up to 8192 characters (the query after '?')"));
    }
    let (path, query) = path.split_once('?').unwrap_or((path.as_str(), ""));
    let headers: Vec<(String, String)> = match q.headers {
        Headers::Map(m) => m.into_iter().collect(),
        Headers::List(l) => l,
    };
    let bytes: usize = headers.iter().map(|(k, v)| k.len() + v.len()).sum();
    if headers.len() > 100 || bytes > 64 << 10 {
        return Err(Resp::error(400, "bad_request", "request.headers: up to 100 headers and 64 KiB"));
    }
    Ok(Req { method, host: r.host.clone(), path: path.to_string(), query: query.to_string(), scheme: r.scheme.clone(), headers, body })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_names() {
        // sha256 of "js\nx" — `printf 'js\nx' | sha256sum`.
        let h = code_hash(Lang::Js, b"x");
        assert_eq!(h, crate::access::sha256_hex(b"js\nx"));
        assert_ne!(h, code_hash(Lang::Python, b"x"), "the language is part of the hash");
        assert_eq!(parse_hash(&format!("sha256:{}", h.to_uppercase())), Some(h.clone()));
        assert_eq!(parse_hash(&h), Some(h.clone()));
        assert_eq!(parse_hash("sha256:abc"), None);
        let n = run_name(7, &h);
        assert!(n.starts_with("_run-7-") && n.len() <= 63 && crate::core::check_name(&n).is_err(), "{n}");
    }
}
