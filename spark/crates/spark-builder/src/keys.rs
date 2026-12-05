// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The preview's signing key: a production-class ed25519 key (`spark_signer::PROD_KEY_TAG`, the
//! format `BuildSigner::load` reads), made on the node, kept in a 0600 file there and nowhere
//! else. Its public half is the line the gateway's build trusts (`SPARK_SIGN_PUBKEYS`, built with
//! `SPARK_SIGN_PROD=1`; docs/ARTIFACT_SIGNING.md §3). `spark-signer keygen` makes TEST keys only;
//! this is the one place that makes the other kind, and never inside the repository.
use spark_signer::{BuildSigner, PROD_KEY_TAG};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const KEY_FILE: &str = "signing.key";
pub const KEYSET_FILE: &str = "trusted.keys";

pub struct Made {
    pub key: PathBuf,
    pub keyset: PathBuf,
    pub public: [u8; 32],
    pub key_id: [u8; 8],
}

/// Makes `<dir>/signing.key` (0600; refuses to overwrite) and `<dir>/trusted.keys` (the gateway's
/// keyset: this key, class `prod`). `label` names the key in the keyset (`preview-node1`).
pub fn keygen(dir: &Path, label: &str) -> Result<Made, String> {
    if label.is_empty() || !label.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        return Err(format!("{label:?}: a label is letters, digits, `-`, `_`, `.`"));
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if let Some(top) = ancestors_git(dir) {
        return Err(format!("{} is inside a git checkout ({}): the signing key does not belong in a repository", dir.display(), top.display()));
    }
    let key = dir.join(KEY_FILE);
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut seed)).map_err(|e| format!("/dev/urandom: {e}"))?;
    let text = format!(
        "{PROD_KEY_TAG} {}\n# Uno Spark preview signing key ({label}). Made on this node by `spark-builder keygen`; never copy it off, never commit it.\n",
        spark_manifest::hex(&seed)
    );
    seed.fill(0);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| format!("{}: {e} (an existing key is never overwritten)", key.display()))?;
    let signer = BuildSigner::load(&key)?;
    let (public, key_id) = (signer.public(), signer.key_id());
    let keyset = dir.join(KEYSET_FILE);
    let set = format!(
        "# Keys a Spark gateway built with SPARK_SIGN_PUBKEYS=<this file> SPARK_SIGN_PROD=1 trusts (docs/ARTIFACT_SIGNING.md §3).\n\
         ed25519 {} prod {label}-{}\nmin-epoch 0\ncpu-features 0\n",
        spark_manifest::hex(&public),
        spark_manifest::hex(&key_id)
    );
    std::fs::write(&keyset, set).map_err(|e| format!("{}: {e}", keyset.display()))?;
    Ok(Made { key, keyset, public, key_id })
}

fn ancestors_git(dir: &Path) -> Option<PathBuf> {
    let dir = dir.canonicalize().ok()?;
    dir.ancestors().find(|a| a.join(".git").exists()).map(Path::to_path_buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_makes_a_production_key_the_build_signer_loads_and_never_overwrites() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("sb-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let m = keygen(&d, "preview-test").unwrap();
        let s = BuildSigner::load(&m.key).unwrap();
        assert!(!s.is_test());
        assert_eq!(s.public(), m.public);
        assert_eq!(std::fs::metadata(&m.key).unwrap().permissions().mode() & 0o777, 0o600);
        let set = std::fs::read_to_string(&m.keyset).unwrap();
        assert!(set.contains(&format!("ed25519 {} prod preview-test-", spark_manifest::hex(&m.public))), "{set}");
        assert!(keygen(&d, "preview-test").is_err(), "an existing key is overwritten");
        // The TEST-only signer refuses this key: it signs only through the build path.
        assert!(spark_signer::TestSigner::load(&m.key).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
