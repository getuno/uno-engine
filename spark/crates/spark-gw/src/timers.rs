// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `env.TIMERS`: an app asks the gateway to call it later — once at a moment, or on a schedule
//! (cron) — and the gateway sends the request itself, so nothing has to keep a loop running.
//!
//! Transport as `env.UNO` (`uno_machines`): the SDKs send an ordinary `fetch` to the reserved
//! origin [`HOST`] (`.invalid` never resolves); the gateway answers it here, nothing goes to the
//! network, and so it needs no new host call, WIT import or cell image. The timers themselves
//! are kept and fired by the front that owns the apps (`spark-serve`, `timers.rs`), behind
//! [`Timers`].
//!
//! Routes (path of the reserved origin), every answer JSON:
//! - `POST /v1/timers` — `{at | in_s | cron, path?, method?, body?, id?}`: set (or replace by `id`);
//! - `GET /v1/timers` — this app's timers and its limits;
//! - `GET /v1/timers/{id}`, `DELETE /v1/timers/{id}`.

use serde_json::Value;

/// The reserved origin the SDKs call (`https://timers.uno.invalid/...`).
pub const HOST: &str = "timers.uno.invalid";

/// The path of a request to [`HOST`], if it is one.
pub fn binding_path(url: &str) -> Option<String> {
    crate::uno_machines::origin_path(url, HOST)
}

/// Who keeps the timers. `free`: the app's account is on the Free plan (its ceilings).
pub trait Timers: Send + Sync {
    fn handle(&self, account: u64, app: &str, free: bool, method: &str, path: &str, body: &[u8]) -> (u16, Value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_reserved_origin_is_the_binding() {
        assert_eq!(binding_path("https://timers.uno.invalid/v1/timers").as_deref(), Some("/v1/timers"));
        assert_eq!(binding_path("http://TIMERS.uno.invalid/v1/timers/a?x=1").as_deref(), Some("/v1/timers/a?x=1"));
        for u in ["https://timers.uno.invalid:8443/v1/timers", "https://u@timers.uno.invalid/v1/timers", "https://timers.uno.invalid.example.com/v1/timers", "https://machines.uno.invalid/v1/timers", "ftp://timers.uno.invalid/v1/timers"] {
            assert_eq!(binding_path(u), None, "{u}");
        }
    }
}
