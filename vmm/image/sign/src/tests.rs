// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn tmp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("uno-image-sign-test-{}-{tag}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_string()).collect()
}

fn p(d: &Path, name: &str) -> String {
    d.join(name).to_str().unwrap().to_string()
}

#[test]
fn arg_parsing_and_formatting_helpers() {
    let (flags, pos) = parse(&s(&["--target", "x86", "--version", "7", "img.bin"]), &["target", "version"]).unwrap();
    assert_eq!(need(&flags, "target").unwrap(), "x86");
    assert_eq!(num::<u64>(&flags, "version", None).unwrap(), 7);
    assert_eq!(num::<u32>(&flags, "epoch", Some(3)).unwrap(), 3);
    assert_eq!(pos, s(&["img.bin"]));

    assert!(parse(&s(&["--bogus", "1"]), &["target"]).unwrap_err().contains("unknown flag"));
    assert!(parse(&s(&["--target"]), &["target"]).unwrap_err().contains("needs a value"));
    assert!(parse(&s(&["--target", "a", "--target", "b"]), &["target"]).unwrap_err().contains("given twice"));
    assert!(need(&flags, "missing").unwrap_err().contains("is required"));
    let (bad_num, _) = parse(&s(&["--version", "abc"]), &["version"]).unwrap();
    assert!(num::<u64>(&bad_num, "version", None).unwrap_err().contains("not a number"));
    assert!(dispatch("nope", &[]).unwrap_err().contains("unknown command"));
}

#[test]
fn parse_keys_and_test_key_validation() {
    let sk = SigningKey::from_bytes(&[0x11; 32]);
    let pub_hex = hex(&sk.verifying_key().to_bytes());
    let text = format!(
        "# comment\n\ned25519 {pub_hex} test my-test # inline\ned25519 {pub_hex} prod main\nmin-epoch 5\n"
    );
    let (keys, epoch) = parse_keys_text("t.keys", &text).unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys[0].test);
    assert!(!keys[1].test);
    assert_eq!(epoch, 5);

    assert!(parse_keys_text("t.keys", "ed25519 deadbeef test\n").unwrap_err().contains("expected 64 hex"));
    assert!(parse_keys_text("t.keys", &format!("ed25519 {pub_hex} staging\n")).unwrap_err().contains("class must be test or prod"));
    assert!(parse_keys_text("t.keys", "min-epoch nope\n").unwrap_err().contains("min-epoch"));
    assert!(parse_keys_text("t.keys", "garbage line\n").unwrap_err().contains("unknown line"));

    // Test key parser refuses non-TEST marker and bad hex
    let good_key = format!("{TEST_MARK}\n{}\n", hex(&[0x22; 32]));
    assert!(parse_test_key_text("k", &good_key).is_ok());
    assert!(parse_test_key_text("k", "uno-vmm-image-key-v1\n00\n").unwrap_err().contains("TEST image key"));
    assert!(parse_test_key_text("k", &format!("{TEST_MARK}\nzz\n")).is_err());
    assert!(parse_test_key_text("k", "").is_err());
}

#[test]
fn roundtrip_keygen_pack_sign_verify_show_and_gate_attach() {
    let dir = tmp_dir("roundtrip");
    let _c = Cleanup(dir.clone());
    let kdir = p(&dir, "keys");
    let kern = p(&dir, "kernel.elf");
    let sys = p(&dir, "system.img");
    let data = p(&dir, "data.bin");
    let kx2 = p(&dir, "kernel-x2.elf");
    let unsigned = p(&dir, "u.img");
    let signed = p(&dir, "s.img");
    let hdr_out = p(&dir, "h.bin");
    let sig_out = p(&dir, "sig.bin");
    let attached = p(&dir, "a.img");

    fs::write(&kern, vec![0x41u8; 5000]).unwrap();
    fs::write(&sys, vec![0x42u8; 9000]).unwrap();
    fs::write(&data, b"payload").unwrap();
    fs::write(&kx2, vec![0x43u8; 4200]).unwrap();

    // keygen-test: rejects bad labels, writes 0600 key, refuses overwrite
    assert!(keygen_test(&s(&[&kdir, "--label", "bad label"])).is_err());
    assert!(keygen_test(&s(&[&kdir, "--label", "bad#label"])).is_err());
    keygen_test(&s(&[&kdir, "--label", "unit-test"])).unwrap();
    let mode = fs::metadata(dir.join("keys/test-image.key")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(keygen_test(&s(&[&kdir])).unwrap_err().contains("exists"));

    // pack -> show (unsigned) -> verify fails (unknown key)
    pack(&s(&[
        "--target", "x86_64-uefi-laptop",
        "--version", "7",
        "--epoch", "2",
        "--build", "unit-build",
        "--kernel", &kern,
        "--system", &sys,
        "--data", &data,
        "--kernel-x2apic", &kx2,
        "--out", &unsigned,
    ]))
    .unwrap();
    let (u_bytes, u_hdr) = load_image(&unsigned).unwrap();
    assert_eq!(format_show_status(&u_bytes), "envelope empty: unsigned");
    let formatted = format_header(&u_hdr);
    assert!(formatted.contains("target x86_64-uefi-laptop, version 7, epoch 2"));
    assert!(formatted.contains("kernel-x2apic"));
    show(&s(&[&unsigned])).unwrap();
    assert!(verify(&s(&["--keys", &p(&dir, "keys/trusted.keys"), "--target", "x86_64-uefi-laptop", &unsigned]))
        .unwrap_err()
        .contains("unknown key"));

    // sign-test -> show (UNVERIFIED) -> verify OK
    sign_test(&s(&["--key", &p(&dir, "keys/test-image.key"), "--in", &unsigned, "--out", &signed])).unwrap();
    let (s_bytes, _) = load_image(&signed).unwrap();
    assert!(format_show_status(&s_bytes).contains("UNVERIFIED"));
    verify(&s(&[
        "--keys", &p(&dir, "keys/trusted.keys"),
        "--target", "x86_64-uefi-laptop",
        "--min-version", "7",
        "--min-epoch", "2",
        &signed,
    ]))
    .unwrap();
    let (keys, _) = load_keys(&p(&dir, "keys/trusted.keys")).unwrap();
    let v = verify_image(&s_bytes, &Policy { keys: &keys, min_epoch: 2, target: b"x86_64-uefi-laptop", min_version: 7 }).unwrap();
    let ok_line = format_verify_ok(&v, "x86_64-uefi-laptop");
    assert!(ok_line.contains("(TEST)") && ok_line.contains("version 7"));

    // Gate path: header -> attach produces identical bytes to sign-test
    header(&s(&["--in", &unsigned, "--out", &hdr_out])).unwrap();
    assert_eq!(fs::read(&hdr_out).unwrap().len(), HEADER_LEN);
    fs::write(&sig_out, &s_bytes[KEY_ID_LEN..ENVELOPE_LEN]).unwrap();
    let pub_hex = hex(&keys[0].key);
    attach(&s(&["--in", &unsigned, "--pubkey", &pub_hex, "--sig", &sig_out, "--out", &attached])).unwrap();
    assert_eq!(fs::read(&attached).unwrap(), s_bytes);
}

#[test]
fn resigning_wrong_key_and_empty_or_corrupt_inputs() {
    let dir = tmp_dir("neg");
    let _c = Cleanup(dir.clone());
    let k1_dir = p(&dir, "k1");
    let k2_dir = p(&dir, "k2");
    keygen_test(&s(&[&k1_dir, "--label", "k1"])).unwrap();
    keygen_test(&s(&[&k2_dir, "--label", "k2"])).unwrap();

    let kern = p(&dir, "k.elf");
    let sys = p(&dir, "s.img");
    let empty = p(&dir, "empty.bin");
    let u = p(&dir, "u.img");
    let s1 = p(&dir, "s1.img");
    let s2 = p(&dir, "s2.img");
    fs::write(&kern, b"kernel-bytes").unwrap();
    fs::write(&sys, b"system-bytes").unwrap();
    fs::write(&empty, b"").unwrap();

    // Empty component rejected by pack
    assert!(pack(&s(&["--target", "t", "--version", "1", "--kernel", &kern, "--system", &empty, "--out", &u])).is_err());

    pack(&s(&["--target", "t", "--version", "5", "--epoch", "1", "--kernel", &kern, "--system", &sys, "--out", &u])).unwrap();
    sign_test(&s(&["--key", &p(&dir, "k1/test-image.key"), "--in", &u, "--out", &s1])).unwrap();

    // Wrong key set fails verification
    assert!(verify(&s(&["--keys", &p(&dir, "k2/trusted.keys"), "--target", "t", &s1]))
        .unwrap_err()
        .contains("unknown key"));

    // Re-signing an already-signed image with key 2 switches trust cleanly from k1 to k2
    sign_test(&s(&["--key", &p(&dir, "k2/test-image.key"), "--in", &s1, "--out", &s2])).unwrap();
    verify(&s(&["--keys", &p(&dir, "k2/trusted.keys"), "--target", "t", &s2])).unwrap();
    assert!(verify(&s(&["--keys", &p(&dir, "k1/trusted.keys"), "--target", "t", &s2]))
        .unwrap_err()
        .contains("unknown key"));

    // attach refuses bad signature length, wrong pubkey, and corrupted signature without writing output
    let bad_sig_len = p(&dir, "short.sig");
    fs::write(&bad_sig_len, [0u8; 63]).unwrap();
    let (k1_keys, _) = load_keys(&p(&dir, "k1/trusted.keys")).unwrap();
    let (k2_keys, _) = load_keys(&p(&dir, "k2/trusted.keys")).unwrap();
    let out_bad = p(&dir, "should-not-exist.img");
    assert!(attach(&s(&["--in", &u, "--pubkey", &hex(&k1_keys[0].key), "--sig", &bad_sig_len, "--out", &out_bad]))
        .unwrap_err()
        .contains("want 64 raw bytes"));
    let s1_bytes = fs::read(&s1).unwrap();
    let s1_sig = p(&dir, "s1.sig");
    fs::write(&s1_sig, &s1_bytes[KEY_ID_LEN..ENVELOPE_LEN]).unwrap();
    assert!(attach(&s(&["--in", &u, "--pubkey", &hex(&k2_keys[0].key), "--sig", &s1_sig, "--out", &out_bad]))
        .unwrap_err()
        .contains("does not verify"));
    assert!(!Path::new(&out_bad).exists());

    // Empty and corrupted image inputs refused by load_image / sign-test / show / verify
    assert!(load_image(&empty).unwrap_err().contains("shorter than the header"));
    assert!(sign_test(&s(&["--key", &p(&dir, "k1/test-image.key"), "--in", &empty, "--out", &out_bad])).is_err());
    assert!(show(&s(&[&empty])).is_err());
    assert!(verify(&s(&["--keys", &p(&dir, "k1/trusted.keys"), "--target", "t", &empty]))
        .unwrap_err()
        .contains("shorter than its header"));

    // Corrupted component body refused by sign-test (refuses to sign corrupt image) and verify
    let corrupt = p(&dir, "corrupt.img");
    let mut bad_comp = s1_bytes.clone();
    bad_comp[ALIGN as usize] ^= 0xff;
    fs::write(&corrupt, &bad_comp).unwrap();
    assert!(sign_test(&s(&["--key", &p(&dir, "k1/test-image.key"), "--in", &corrupt, "--out", &out_bad]))
        .unwrap_err()
        .contains("hash mismatch"));
    assert!(verify(&s(&["--keys", &p(&dir, "k1/trusted.keys"), "--target", "t", &corrupt]))
        .unwrap_err()
        .contains("hash mismatch"));

    // Truncated image refused
    let trunc = p(&dir, "trunc.img");
    fs::write(&trunc, &s1_bytes[..s1_bytes.len() - 1]).unwrap();
    assert!(load_image(&trunc).unwrap_err().contains("file length"));
    assert!(verify(&s(&["--keys", &p(&dir, "k1/trusted.keys"), "--target", "t", &trunc]))
        .unwrap_err()
        .contains("file length"));
}
