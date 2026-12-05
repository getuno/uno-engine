// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The Linux form of `POST /v1/run` answered from a cell (docs/LINUX_CELL.md §2, docs/RUN_LINUX.md
//! §7): a busybox Linux (an rv32 emulator in a WebAssembly module, a snapshot taken at the shell
//! prompt) runs the command and answers in milliseconds, with nothing to start at Uno and nothing
//! for the account to pay. A machine at Uno (`uno_machines`) stays for everything the cell cannot
//! do: an image of the account, a larger size, a named machine that lives on, a command that
//! outlives the call.
//!
//! The image is the gateway's own app: `SPARK_LINUX_CELL` names its module (`rv32fn.snap.wasm`),
//! built by the same builder as the customers' code under [`LINUX_APP`] of account 0, kept in the
//! store like any version (a restart finds it, a reconnect loads it again, the spare cells of this
//! host run it when the cell system is away), hidden from every list and address as the code of
//! `/v1/run` is. The contract with the image is the `uno-linux/1` frame in the request body and the
//! `x-linux-*` answer headers; the client gets the machine's answer shape with `backend: "cell"`.

use super::{Answer, BUILD_WAIT, Core, Req, Resp, next_seq, run::USAGE_APP};
use crate::access::TokenEntry;
use crate::builder::{BuildError, BuildRequest};
use crate::config::Config;
use crate::store::{AppEnv, AppMeta, Lang, Version};
use base64::Engine as _;
use serde_json::{Map, Value, json};
use spark_gw::exec::Spark;
use spark_gw::plan::Plan;
use std::time::{Duration, Instant};

/// The gateway's app that is the Linux image (not a valid customer name: `_`).
pub const LINUX_APP: &str = "_linux-base";
/// Its account: nobody's (Uno accounts and organisers' start at 1).
pub const LINUX_ACCOUNT: u64 = 0;
/// `AppMeta::run` of the image: hidden like inline code, told apart by the name.
const RUN_TAG: &str = "linux-base";
const FRAME: &str = "uno-linux/1";
/// The image reads the command in one go: at most this (LINUX_CELL.md §2).
const CMD_MAX: usize = 16 << 10;
const ENV_VALUE_MAX: usize = 4 << 10;
const ENV_MAX: usize = 64;
/// A failed build or install is tried again no sooner than this (a reconnect tries at once).
const RETRY: Duration = Duration::from_secs(60);
/// Options of the Linux form only a machine can honour.
const MACHINE_ONLY: &[&str] = &["instance_key", "expires_in_s", "wait_s", "idempotency_key", "recreate", "shutdown"];

pub fn is_linux_app(m: &AppMeta) -> bool {
    m.name == LINUX_APP && m.account == LINUX_ACCOUNT
}

/// The cell's limits for the image: the plan's are for customers' apps. Memory and wall come with
/// the largest plan (the snapshot peaks at 18 MB; the wall is the server's `SPARK_WALL_MAX_S` at
/// most), the CPU budget is the gateway's (`SPARK_LINUX_CELL_CPU_MS`): the rv32 emulator spends
/// host CPU for guest time, and the command's own limit is a deadline inside the guest.
pub fn tune(spark: &mut Spark, cfg: &Config) {
    spark.plan = Plan::Max;
    spark.dev_cpu_ms = Some(cfg.linux_cell_cpu_ms);
    spark.kv = Vec::new();
    spark.kv_space = None;
    spark.ai = false;
}

/// Why the cell cannot take this request (the Linux form with aliases resolved), if it cannot.
pub fn misfit(o: &Map<String, Value>, cfg: &Config) -> Option<String> {
    if let Some(k) = MACHINE_ONLY.iter().find(|k| o.contains_key(**k)) {
        return Some(format!("{k} is for a machine"));
    }
    match o.get("image") {
        None => {}
        Some(v) if v.as_str() == Some("base") => {}
        Some(_) => return Some("an image of the account runs on a machine".into()),
    }
    match o.get("size").and_then(|s| s.as_str()) {
        None | Some("micro") => {}
        Some(s) => return Some(format!("size {s} is a machine's; the cell is micro")),
    }
    if let Some(t) = o.get("timeout_s") {
        let max = cfg.linux_cell_max_timeout.as_secs();
        if !t.as_u64().is_some_and(|t| (1..=max).contains(&t)) {
            return Some(format!("timeout in the cell is 1…{max} s"));
        }
    }
    None
}

fn env_name_ok(k: &str) -> bool {
    let mut b = k.bytes();
    b.next().is_some_and(|c| c.is_ascii_alphabetic() || c == b'_') && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// The `uno-linux/1` frame (LINUX_CELL.md §2) for the request, or the refusal.
pub fn frame(o: &Map<String, Value>, cfg: &Config) -> Result<Vec<u8>, Resp> {
    let bad = |m: String| Resp::error(400, "bad_request", format!("run: {m}"));
    let cmd = match (o.get("cmd"), o.get("script")) {
        (Some(c), None) | (None, Some(c)) => c.as_str().ok_or_else(|| bad("cmd (or script) must be a string".into()))?,
        (Some(_), Some(_)) => return Err(bad("cmd or script, not both".into())),
        (None, None) => return Err(bad("give cmd (a shell command) or script".into())),
    };
    if cmd.trim().is_empty() {
        return Err(bad("the command is empty".into()));
    }
    if cmd.len() > CMD_MAX {
        return Err(bad(format!("the command is {} bytes, the cell takes up to {} KiB", cmd.len(), CMD_MAX >> 10)));
    }
    let timeout_ms = o.get("timeout_s").and_then(|t| t.as_u64()).map_or(cfg.linux_cell_timeout, Duration::from_secs).min(cfg.linux_cell_max_timeout).as_millis();
    let mut f = format!("{FRAME}\ntimeout_ms={timeout_ms}\n");
    if let Some(env) = o.get("env") {
        let Some(env) = env.as_object() else { return Err(bad("env must be an object of strings".into())) };
        if env.len() > ENV_MAX {
            return Err(bad(format!("env: up to {ENV_MAX} variables")));
        }
        for (k, v) in env {
            let Some(v) = v.as_str() else { return Err(bad(format!("env {k}: the value must be a string"))) };
            if !env_name_ok(k) {
                return Err(bad(format!("env {k:?}: a name is letters, digits and _, not starting with a digit")));
            }
            if v.len() > ENV_VALUE_MAX {
                return Err(bad(format!("env {k}: the value is {} bytes, up to {} KiB", v.len(), ENV_VALUE_MAX >> 10)));
            }
            f += &format!("env={k}={}\n", base64::engine::general_purpose::STANDARD.encode(v));
        }
    }
    f.push('\n');
    f += cmd;
    Ok(f.into_bytes())
}

fn header<'a>(r: &'a Resp, name: &str) -> Option<&'a str> {
    r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn text_of(bytes: &[u8]) -> (String, bool) {
    match std::str::from_utf8(bytes) {
        Ok(s) => (s.to_string(), true),
        Err(_) => (String::from_utf8_lossy(bytes).into_owned(), false),
    }
}

/// The command was ended by the cell (its CPU budget, the wall, memory): to the client a killed
/// command, as `timeout` on a machine.
fn killed(why: &str) -> Value {
    json!({"status": "finished", "backend": "cell", "image": "base", "exit": 137, "exit_code": 137, "stdout": "", "stderr": format!("killed: {why}"), "killed": why, "duration_ms": 0})
}

/// The image's answer (LINUX_CELL.md §2) as the client's.
pub fn answer(r: Resp) -> Resp {
    let err = header(&r, "x-uno-spark-error").map(str::to_string);
    match (r.status, err.as_deref()) {
        (200, None) => {
            let num = |k: &str| header(&r, k).and_then(|v| v.parse::<u64>().ok());
            let exit = num("x-linux-exit");
            let stderr = header(&r, "x-linux-stderr").and_then(|v| base64::engine::general_purpose::STANDARD.decode(v).ok()).unwrap_or_default();
            let (stdout, utf8) = text_of(&r.body);
            let mut o = Map::new();
            o.insert("status".into(), json!("finished"));
            o.insert("backend".into(), json!("cell"));
            o.insert("image".into(), json!("base"));
            o.insert("exit".into(), json!(exit.unwrap_or(137)));
            o.insert("exit_code".into(), json!(exit.unwrap_or(137)));
            o.insert("stdout".into(), json!(stdout));
            if !utf8 {
                o.insert("stdout_base64".into(), json!(base64::engine::general_purpose::STANDARD.encode(&r.body)));
            }
            o.insert("stderr".into(), json!(String::from_utf8_lossy(&stderr)));
            o.insert("duration_ms".into(), json!(num("x-linux-duration-ms").unwrap_or(0)));
            if let Some(n) = num("x-linux-stdout-bytes") {
                o.insert("stdout_bytes".into(), json!(n));
                if n as usize > r.body.len() {
                    o.insert("stdout_truncated".into(), json!(true));
                }
            }
            if let Some(n) = num("x-linux-stderr-bytes") {
                o.insert("stderr_bytes".into(), json!(n));
                if n as usize > stderr.len() {
                    o.insert("stderr_truncated".into(), json!(true));
                }
            }
            match header(&r, "x-linux-killed") {
                Some(k) if !k.is_empty() => {
                    o.insert("killed".into(), json!(k));
                }
                _ => {}
            }
            if exit.is_none() {
                o.insert("killed".into(), json!("fault"));
            }
            Resp::json(200, Value::Object(o))
        }
        (400, None) => Resp::error(400, "bad_request", format!("run: the Linux image refused the command: {}", String::from_utf8_lossy(&r.body).trim())),
        (500, None) => Resp::error(503, "unavailable", "run: Linux did not start in the cell; try again in a few seconds").retry_after(5),
        (_, Some(why @ ("cpu_limit" | "wall_limit" | "oom"))) => Resp::json(200, killed(why)),
        // The gateway's own refusals (unavailable, busy, rate limits) pass as they are.
        _ => r,
    }
}

impl Core {
    /// Whether the Linux cell takes commands of `account`: the image is configured and installed,
    /// the account is on its list (`SPARK_LINUX_CELL_ACCOUNTS`, or the machines' accounts).
    pub(super) fn linux_cell_for(&self, account: u64) -> Result<(), Resp> {
        if self.cfg.linux_cell.is_none() {
            return Err(Resp::error(403, "off", "run: Linux in a cell is not on at this gateway"));
        }
        let allowed = match &self.cfg.linux_cell_accounts {
            Some(a) => a.allows(account),
            None => self.cfg.uno_machines.allows(account),
        };
        if !allowed {
            return Err(Resp::error(403, "off", "run: Linux in a cell is not enabled for this account"));
        }
        if !self.linux_ready() {
            return Err(Resp::error(503, "unavailable", "run: the Linux image is not ready on this server yet; try again in a minute").retry_after(30));
        }
        Ok(())
    }

    /// Is the image installed (built for these cells, no error)?
    pub fn linux_ready(&self) -> bool {
        self.apps.read().unwrap().get(LINUX_APP).is_some_and(|a| is_linux_app(&a.meta) && a.error.is_none())
    }

    /// Build and install the image of `SPARK_LINUX_CELL` unless the installed one is of the same
    /// bytes. `force` (the start, the cell system link coming (back)): the file is read and compared
    /// with what is installed. Otherwise (every keeper turn): nothing while the image is ready, and
    /// [`RETRY`] between attempts — the way in when the system was away at the start and the spare
    /// cells took over, or a build failed. Nothing is built while the cells are away and the spare
    /// cells are not on: the install would fail as transient anyway.
    pub fn linux_image_tick(&self, force: bool) -> bool {
        let Some(path) = &self.cfg.linux_cell else { return false };
        if !force {
            if self.linux_ready() {
                return true;
            }
            if self.linux_retry.lock().unwrap().is_some_and(|t| t.elapsed() < RETRY) {
                return false;
            }
        }
        if self.cfg.cell.is_some() && self.cells_down() && self.spare_on().is_none() {
            return false;
        }
        let source = match std::fs::read(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[spark-serve] SPARK_LINUX_CELL={}: {e}", path.display());
                return false;
            }
        };
        let hash = crate::access::sha256_hex(&source);
        let prev = self.apps.read().unwrap().get(LINUX_APP).cloned();
        if prev.as_ref().is_some_and(|a| a.meta.source_sha256 == hash && a.error.is_none()) {
            return true;
        }
        *self.linux_retry.lock().unwrap() = Some(Instant::now());
        let lang = match path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).as_deref() {
            Some("wasm" | "wat") => Lang::Wasm,
            Some("js" | "mjs") => Lang::Js,
            Some("py") => Lang::Python,
            _ => {
                eprintln!("[spark-serve] SPARK_LINUX_CELL={}: a .wasm module (or .js/.py for a stand-in)", path.display());
                return false;
            }
        };
        let Ok(_claim) = self.claim(LINUX_APP, LINUX_ACCOUNT) else { return false };
        let Some(slot) = self.builds.take(BUILD_WAIT) else {
            eprintln!("[spark-serve] Linux image: all builders are busy; later");
            return false;
        };
        let seq = next_seq(prev.as_ref().map_or(0, |a| a.meta.seq));
        let t = Instant::now();
        let built = self.builder.build(&BuildRequest { account: LINUX_ACCOUNT, app: LINUX_APP, seq, lang, source: &source, entry: None });
        drop(slot);
        let built = match built {
            Ok(b) => b,
            Err(BuildError::Busy(e)) => {
                eprintln!("[spark-serve] Linux image: {e}; later");
                return false;
            }
            Err(e) => {
                eprintln!("[spark-serve] Linux image {}: not built: {e:?}", path.display());
                return false;
            }
        };
        let now = crate::util::now_iso();
        let meta = AppMeta {
            name: LINUX_APP.to_string(),
            account: LINUX_ACCOUNT,
            lang,
            seq,
            created: prev.as_ref().map_or(now.clone(), |a| a.meta.created.clone()),
            updated: now,
            source_sha256: hash,
            source_bytes: source.len() as u64,
            code_bytes: built.cwasm.len() as u64,
            bundle_bytes: built.bundle.as_ref().map_or(0, |b| b.len() as u64),
            shared_code: built.shared_code,
            own_engine: built.own_engine,
            entry: None,
            run: Some(RUN_TAG.to_string()),
            ticket: None,
        };
        let version = Version { envelope: built.envelope, cwasm: built.cwasm, bundle: built.bundle };
        match self.install(meta, AppEnv::default(), &source, version, prev.is_none()) {
            Ok(()) => {
                eprintln!("[spark-serve] Linux image {} installed as the cell behind run ({} KB of code) in {} ms", path.display(), source.len() >> 10, t.elapsed().as_millis());
                true
            }
            Err(r) => {
                let why = serde_json::from_slice::<Value>(&r.body).ok().and_then(|v| v.get("message").and_then(|m| m.as_str()).map(str::to_string)).unwrap_or_default();
                eprintln!("[spark-serve] Linux image {}: not installed ({}): {why}", path.display(), r.status);
                false
            }
        }
    }

    /// The command in the cell: the image is called as any app under the caller's account's
    /// limits and counters (one call of the month on its `_run`), the frame in, the answer mapped.
    pub(super) fn run_linux_cell(&self, who: &TokenEntry, r: &Req, o: &Map<String, Value>) -> Answer {
        let body = match frame(o, &self.cfg) {
            Ok(f) => f,
            Err(e) => return tag(e.into()),
        };
        let live = self.apps.read().unwrap().get(LINUX_APP).is_some_and(|a| a.error.is_none());
        let req = Req { method: "POST".into(), host: r.host.clone(), path: "/_linux/run".into(), query: String::new(), scheme: r.scheme.clone(), headers: Vec::new(), body };
        let a = self.call(LINUX_APP, USAGE_APP, who.account, live, req);
        tag(answer(a.resp).into())
    }
}

fn tag(mut a: Answer) -> Answer {
    a.resp.headers.retain(|(k, _)| !k.to_ascii_lowercase().starts_with("x-linux-") && !k.to_ascii_lowercase().starts_with("x-spark-run-"));
    a.resp.headers.push(("x-spark-run-kind".into(), "linux".into()));
    a.resp.headers.push(("x-spark-run-backend".into(), "cell".into()));
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config::for_tests(std::path::Path::new("/nonexistent"))
    }

    #[test]
    fn the_frame_carries_timeout_env_and_the_command() {
        let o: Map<String, Value> = serde_json::from_str(r#"{"cmd":"echo hi","timeout_s":3,"env":{"A":"b c","_X":""}}"#).unwrap();
        assert_eq!(String::from_utf8(frame(&o, &cfg()).unwrap()).unwrap(), "uno-linux/1\ntimeout_ms=3000\nenv=A=YiBj\nenv=_X=\n\necho hi");
        let o: Map<String, Value> = serde_json::from_str(r#"{"script":"a\nb"}"#).unwrap();
        assert_eq!(String::from_utf8(frame(&o, &cfg()).unwrap()).unwrap(), format!("uno-linux/1\ntimeout_ms={}\n\na\nb", cfg().linux_cell_timeout.as_millis()));
        for bad in [r#"{"cmd":"x","env":{"1x":"v"}}"#, r#"{"cmd":"x","env":{"A":1}}"#, r#"{"cmd":"  "}"#, r#"{"cmd":"x","script":"y"}"#, r#"{"env":{}}"#] {
            let o: Map<String, Value> = serde_json::from_str(bad).unwrap();
            assert_eq!(frame(&o, &cfg()).unwrap_err().status, 400, "{bad}");
        }
        let o: Map<String, Value> = serde_json::from_str(&format!(r#"{{"cmd":"{}"}}"#, "x".repeat(CMD_MAX + 1))).unwrap();
        assert_eq!(frame(&o, &cfg()).unwrap_err().status, 400);
    }

    #[test]
    fn what_fits_the_cell() {
        let fits = |s: &str| misfit(&serde_json::from_str(s).unwrap(), &cfg());
        assert_eq!(fits(r#"{"cmd":"x"}"#), None);
        assert_eq!(fits(r#"{"cmd":"x","image":"base","size":"micro","timeout_s":2,"env":{}}"#), None);
        assert!(fits(r#"{"cmd":"x","size":"small"}"#).is_some());
        assert!(fits(r#"{"cmd":"x","image":17}"#).is_some());
        assert!(fits(r#"{"cmd":"x","instance_key":"m"}"#).is_some());
        assert!(fits(r#"{"cmd":"x","expires_in_s":60}"#).is_some());
        assert!(fits(r#"{"cmd":"x","wait_s":0}"#).is_some());
        assert!(fits(r#"{"cmd":"x","timeout_s":100000}"#).is_some());
    }

    #[test]
    fn the_images_answer_becomes_the_clients() {
        let r = Resp { status: 200, headers: vec![("x-linux-exit".into(), "3".into()), ("x-linux-stderr".into(), "Ym9v".into()), ("x-linux-stdout-bytes".into(), "10".into()), ("x-linux-duration-ms".into(), "7".into()), ("x-linux-killed".into(), "".into())], body: b"out".to_vec() };
        let v: Value = serde_json::from_slice(&answer(r).body).unwrap();
        assert_eq!((v["exit"].as_u64(), v["stderr"].as_str(), v["stdout"].as_str(), v["stdout_truncated"].as_bool(), v["duration_ms"].as_u64(), v.get("killed")), (Some(3), Some("boo"), Some("out"), Some(true), Some(7), None));
        let r = Resp { status: 200, headers: vec![("x-linux-exit".into(), "137".into()), ("x-linux-killed".into(), "timeout".into())], body: vec![0xff, 0xfe] };
        let v: Value = serde_json::from_slice(&answer(r).body).unwrap();
        assert_eq!((v["exit_code"].as_u64(), v["killed"].as_str(), v["stdout_base64"].as_str()), (Some(137), Some("timeout"), Some("//4=")));
        let r = Resp::error(503, "cpu_limit", "");
        let v: Value = serde_json::from_slice(&answer(r).body).unwrap();
        assert_eq!((v["exit"].as_u64(), v["killed"].as_str(), v["stderr"].as_str()), (Some(137), Some("cpu_limit"), Some("killed: cpu_limit")));
        assert_eq!(answer(Resp { status: 400, headers: vec![], body: b"frame: bad variable name".to_vec() }).status, 400);
        assert_eq!(answer(Resp { status: 500, headers: vec![], body: vec![] }).status, 503);
        let pass = answer(Resp::error(429, "rate_limited", "x"));
        assert_eq!((pass.status, header(&pass, "x-uno-spark-error")), (429, Some("rate_limited")));
    }
}
