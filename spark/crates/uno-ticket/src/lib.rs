// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Tickets for Uno Foundation (strategy/foundation/M1_SPEC.md §4): root keys, issuing,
//! attenuation without the root key, inspection. The `uno-ticket` binary is a thin CLI over it.

use std::io::Write;
use std::path::Path;

use serde_json::{Value, json};
use uno_policy::biscuit_auth::{BlockBuilder, KeyPair, UnverifiedBiscuit};
use uno_policy::ticket;

pub use uno_policy::ticket::{parse_private_key, parse_public_key, rfc3339};

/// Creates a root key pair, writes the private key (hex) to `path` with mode 0600 (refusing to
/// overwrite) and returns the public key (hex).
pub fn keygen(path: &Path) -> Result<String, String> {
    let k = KeyPair::new();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // Prefixed, so a private key pasted where the guardian's public key goes is refused
    // (`parse_public_key`), not read as a public key of the same length.
    f.write_all(format!("ed25519-private/{}\n", k.private().to_bytes_hex()).as_bytes()).map_err(|e| e.to_string())?;
    Ok(k.public().to_bytes_hex())
}

/// Reads a private key file written by [`keygen`].
pub fn load_key(path: &Path) -> Result<KeyPair, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_private_key(&s)
}

/// Issues a ticket (see [`uno_policy::ticket::issue`]).
pub fn issue(key: &KeyPair, user: &str, app: &str, spaces: &[&str], rights: &[&str], expires: &str) -> Result<String, String> {
    for r in rights {
        if !["read", "op", "admin"].contains(r) {
            return Err(format!("unknown right {r:?}: read, op, admin"));
        }
    }
    if spaces.is_empty() {
        return Err("give at least one --space (or --space '*')".into());
    }
    ticket::issue(key, user, app, spaces, rights, expires)
}

/// Appends a block to a ticket without knowing the root key: `check if operation("read")` if
/// `read_only`, and an expiry at `until` (Unix seconds).
pub fn attenuate(b64: &str, read_only: bool, until: Option<u64>) -> Result<String, String> {
    let e = |e: uno_policy::biscuit_auth::error::Token| e.to_string();
    let t = UnverifiedBiscuit::from_base64(b64.trim()).map_err(e)?;
    let mut blk = BlockBuilder::new();
    if read_only {
        blk = blk.check("check if operation(\"read\")").map_err(e)?;
    }
    if let Some(u) = until {
        blk = blk.check(format!("check if time($t), $t <= {}", rfc3339(u)).as_str()).map_err(e)?;
    }
    t.append(blk).map_err(e)?.to_base64().map_err(e)
}

/// The blocks of a ticket as Datalog source; with `root` also the verified identity.
pub fn inspect(b64: &str, root: Option<&str>) -> Result<Value, String> {
    let t = UnverifiedBiscuit::from_base64(b64.trim()).map_err(|e| e.to_string())?;
    let blocks: Vec<String> = (0..t.block_count()).map(|i| t.print_block_source(i).unwrap_or_default()).collect();
    let mut out = json!({"blocks": blocks});
    if let Some(r) = root {
        let pk = parse_public_key(r)?;
        match ticket::inspect(b64, &pk) {
            Ok((_, id)) => {
                out["verified"] = json!(true);
                out["user"] = json!(id.user);
                out["app"] = json!(id.app);
                out["spaces"] = json!(id.spaces);
                out["rights"] = json!(id.rights);
            }
            Err(e) => {
                out["verified"] = json!(false);
                out["error"] = json!(e.message());
            }
        }
    }
    Ok(out)
}

/// Now in Unix seconds.
pub fn now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uno_policy::ticket::{TicketError, authorize};

    #[test]
    fn keygen_issue_attenuate_inspect() {
        let dir = std::env::temp_dir().join(format!("uno-ticket-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        let public = keygen(&dir).unwrap();
        assert!(keygen(&dir).is_err(), "no overwrite");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let k = load_key(&dir).unwrap();
        std::fs::remove_file(&dir).unwrap();
        assert_eq!(k.public().to_bytes_hex(), public);
        let pk = parse_public_key(&public).unwrap();
        let t = issue(&k, "alice", "tracker", &["tracker:acme"], &["read", "op"], "2099-01-01T00:00:00Z").unwrap();
        assert!(issue(&k, "alice", "tracker", &["tracker:acme"], &["write"], "2099-01-01T00:00:00Z").is_err());
        let now = now_s();
        assert!(authorize(&t, &pk, now, "op", Some("tracker:acme")).is_ok());
        let ro = attenuate(&t, true, Some(now + 60)).unwrap();
        assert!(authorize(&ro, &pk, now, "read", Some("tracker:acme")).is_ok());
        assert_eq!(authorize(&ro, &pk, now, "op", Some("tracker:acme")).unwrap_err().code(), "ticket_invalid");
        assert_eq!(authorize(&ro, &pk, now + 61, "read", Some("tracker:acme")).unwrap_err(), TicketError::Expired);
        let i = inspect(&ro, Some(&public)).unwrap();
        assert_eq!(i["verified"], true);
        assert_eq!(i["user"], "alice");
        assert_eq!(i["blocks"].as_array().unwrap().len(), 2);
        assert!(i["blocks"][1].as_str().unwrap().contains("operation(\"read\")"));
    }
}
