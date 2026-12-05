// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The code names no infrastructure addresses: a production front (`SPARK_AUTH=uno`, fetch on)
//! learns them from `SPARK_FETCH_DENY` and refuses to start without the list, with an error that
//! says what to set. Runs the real binary with a clean environment.

use std::process::Command;

fn start(fetch_deny: Option<&str>, fetch: Option<&str>) -> (bool, String) {
    let dir = std::env::temp_dir().join(format!("spark-serve-fetch-deny-{}-{}", std::process::id(), fetch_deny.is_some()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_spark-serve"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &dir)
        .env("SPARK_DOMAIN", "example.com")
        .env("SPARK_AUTH", "uno")
        .env("SPARK_UNO_CONSOLE", "https://console.example.com")
        .env("SPARK_STATE_DIR", dir.join("state"))
        .env("SPARK_ACCESS_FILE", dir.join("access.conf"))
        .env("SPARK_LISTEN", "127.0.0.1:0");
    if let Some(d) = fetch_deny {
        cmd.env("SPARK_FETCH_DENY", d);
    }
    if let Some(f) = fetch {
        cmd.env("SPARK_FETCH", f);
    }
    // Every start here ends at the configuration: no signing key is given, so even an accepted
    // deny list stops at the next check, and nothing listens.
    let out = cmd.output().expect("spark-serve runs");
    let _ = std::fs::remove_dir_all(&dir);
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn a_production_front_does_not_start_without_the_fetch_deny_list() {
    let (ok, err) = start(None, None);
    assert!(!ok, "a production front without SPARK_FETCH_DENY must not start: {err}");
    assert!(err.contains("SPARK_FETCH_DENY is empty on a production front"), "the error names the variable: {err}");

    // With the list the deny check passes (the start then stops at the missing signing key).
    let (_, err) = start(Some("198.51.100.10, 203.0.113.0/24"), None);
    assert!(!err.contains("SPARK_FETCH_DENY"), "a non-empty list is accepted: {err}");

    // A front whose apps may not fetch has nothing to deny.
    let (_, err) = start(None, Some("off"));
    assert!(!err.contains("SPARK_FETCH_DENY"), "fetch off needs no list: {err}");
}
