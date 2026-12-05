// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use uno_abstate::{begin_stage, commit_stage, healthy, SlotInfo};
use uno_image::{key_id, Component, Header, ALIGN, ENVELOPE_LEN, KEY_ID_LEN};

fn tmp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("uno-abtool-test-{}-{tag}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_string()).collect()
}

/// Encode a canonical GUID string ("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx") into GPT mixed-endian bytes.
fn guid_bytes(text: &str) -> [u8; 16] {
    let hex_only: String = text.chars().filter(|&c| c != '-').collect();
    assert_eq!(hex_only.len(), 32);
    let raw: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&hex_only[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let mut out = [0u8; 16];
    // Data1 (4B LE), Data2 (2B LE), Data3 (2B LE), Data4 (8B BE)
    out[0..4].copy_from_slice(&[raw[3], raw[2], raw[1], raw[0]]);
    out[4..6].copy_from_slice(&[raw[5], raw[4]]);
    out[6..8].copy_from_slice(&[raw[7], raw[6]]);
    out[8..16].copy_from_slice(&raw[8..16]);
    out
}

/// Build a synthetic raw GPT disk with uno-state (64 KiB), uno-slot-a (64 KiB), uno-slot-b (64 KiB),
/// and uno-data (32 KiB).
fn make_disk(path: &Path) {
    let total_sectors: u64 = 1024; // 512 KiB
    let mut disk = vec![0u8; (total_sectors * SECTOR) as usize];

    // LBA 1: GPT header
    let hdr = &mut disk[SECTOR as usize..2 * SECTOR as usize];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[72..80].copy_from_slice(&2u64.to_le_bytes()); // entries LBA = 2
    hdr[80..84].copy_from_slice(&8u32.to_le_bytes()); // 8 entries
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes()); // 128 bytes/entry

    let defs: [(&str, &str, u64, u64); 4] = [
        ("uno-state", TYPE_STATE, 34, 34 + 128 - 1),   // 64 KiB
        ("uno-slot-a", TYPE_SLOT, 200, 200 + 128 - 1), // 64 KiB
        ("uno-slot-b", TYPE_SLOT, 400, 400 + 128 - 1), // 64 KiB
        ("uno-data", TYPE_DATA, 600, 600 + 64 - 1),    // 32 KiB
    ];
    for (idx, (name, tguid, first, last)) in defs.iter().enumerate() {
        let base = (2 * SECTOR as usize) + idx * 128;
        let e = &mut disk[base..base + 128];
        e[0..16].copy_from_slice(&guid_bytes(tguid));
        e[32..40].copy_from_slice(&first.to_le_bytes());
        e[40..48].copy_from_slice(&last.to_le_bytes());
        for (i, ch) in name.encode_utf16().enumerate() {
            e[56 + 2 * i..56 + 2 * i + 2].copy_from_slice(&ch.to_le_bytes());
        }
    }
    std::fs::write(path, disk).unwrap();
}

fn build_signed_image(sk: &SigningKey, version: u64, epoch: u32, target: &[u8], kernel: &[u8], system: &[u8]) -> Vec<u8> {
    let k_off = ALIGN;
    let s_off = (k_off + kernel.len() as u64).div_ceil(ALIGN) * ALIGN;
    let comps = [
        Component { kind: Kind::Kernel, offset: k_off, len: kernel.len() as u64, sha256: Sha256::digest(kernel).into() },
        Component { kind: Kind::System, offset: s_off, len: system.len() as u64, sha256: Sha256::digest(system).into() },
    ];
    let h = Header::new(version, epoch, target, b"abtool-test", &comps).unwrap();
    let hb = h.encode().unwrap();
    let mut img = vec![0u8; h.file_len() as usize];
    img[..KEY_ID_LEN].copy_from_slice(&key_id(&sk.verifying_key().to_bytes()));
    img[KEY_ID_LEN..ENVELOPE_LEN].copy_from_slice(&sk.sign(&hb).to_bytes());
    img[ENVELOPE_LEN..PREFIX_LEN].copy_from_slice(&hb);
    img[k_off as usize..k_off as usize + kernel.len()].copy_from_slice(kernel);
    img[s_off as usize..s_off as usize + system.len()].copy_from_slice(system);
    img
}

fn write_slot(disk: &Path, slot: Slot, data: &[u8]) {
    let mut f = open_disk(disk.to_str().unwrap(), true).unwrap();
    let ps = parts(&mut f).unwrap();
    let sp = slot_part(&ps, slot).unwrap();
    write_at(&mut f, sp.off, data).unwrap();
}

fn write_state(disk: &Path, rec: &Record) {
    let mut f = open_disk(disk.to_str().unwrap(), true).unwrap();
    let ps = parts(&mut f).unwrap();
    let st = find(&ps, TYPE_STATE, None).unwrap();
    put_record(&mut f, st, rec).unwrap();
}

fn read_state(disk: &Path) -> Record {
    let mut f = open_disk(disk.to_str().unwrap(), false).unwrap();
    let ps = parts(&mut f).unwrap();
    let st = find(&ps, TYPE_STATE, None).unwrap();
    let c = copies(&mut f, st).unwrap();
    pick(&c[0], &c[1]).unwrap()
}

fn write_keys_file(path: &Path, sk: &SigningKey, test: bool, min_epoch: u32) {
    let pub_hex: String = sk.verifying_key().to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let cls = if test { "test" } else { "prod" };
    let text = format!("ed25519 {pub_hex} {cls} unit\nmin-epoch {min_epoch}\n");
    std::fs::write(path, text).unwrap();
}

#[test]
fn cli_parsing_guid_and_formatting() {
    assert_eq!(parse_cli(&s(&["parts", "d.img"])).unwrap(), Command::Parts("d.img"));
    assert_eq!(parse_cli(&s(&["state", "d.img"])).unwrap(), Command::State("d.img"));
    assert_eq!(parse_cli(&s(&["mailbox", "d.img"])).unwrap(), Command::Mailbox("d.img"));
    assert_eq!(
        parse_cli(&s(&["offer", "d.img", "u.img"])).unwrap(),
        Command::Offer { disk: "d.img", image: "u.img" }
    );
    assert_eq!(
        parse_cli(&s(&["decide", "d.img", "--keys", "k", "--target", "t", "--out", "o"])).unwrap(),
        Command::Decide { disk: "d.img", keys: "k", target: "t", out: "o" }
    );

    assert!(parse_cli(&s(&[])).is_err());
    assert!(parse_cli(&s(&["bogus", "d.img"])).unwrap_err().contains("unknown command"));
    assert!(parse_cli(&s(&["offer", "d.img"])).unwrap_err().contains("offer DISK IMAGE"));
    assert!(parse_cli(&s(&["decide", "d.img", "--target", "t", "--out", "o"])).unwrap_err().contains("--keys"));
    assert!(parse_cli(&s(&["decide", "d.img", "--keys", "k", "--out", "o"])).unwrap_err().contains("--target"));
    assert!(parse_cli(&s(&["decide", "d.img", "--keys", "k", "--target", "t"])).unwrap_err().contains("--out"));

    // GUID mixed-endian roundtrip matches our constants
    for g in [TYPE_ESP, TYPE_SLOT, TYPE_STATE, TYPE_DATA] {
        assert_eq!(guid_text(&guid_bytes(g)), g);
    }

    let rec = healthy(&Record::install(10), Slot::A).unwrap();
    let txt = format_record(&rec);
    assert!(txt.contains("record: seq 2, preferred A, highest_ok 10"));
    assert!(txt.contains("slot A: v10 good"));
    assert!(txt.contains("slot B: v0 empty"));

    let p = Part { name: "uno-state".into(), type_guid: TYPE_STATE.into(), off: 17408, len: 65536 };
    assert!(format_part(&p).contains("uno-state"));
}

#[test]
fn keys_parser_and_gpt_errors() {
    let sk = SigningKey::from_bytes(&[7; 32]);
    let pub_hex: String = sk.verifying_key().to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let (keys, ep) = parse_keys_text("k", &format!("# hi\ned25519 {pub_hex} prod main\nmin-epoch 4\n")).unwrap();
    assert_eq!(keys.len(), 1);
    assert!(!keys[0].test);
    assert_eq!(ep, 4);
    assert!(parse_keys_text("k", "ed25519 badhex prod\n").unwrap_err().contains("64 hex"));
    assert!(parse_keys_text("k", &format!("ed25519 {pub_hex} other\n")).unwrap_err().contains("key class"));
    assert!(parse_keys_text("k", "min-epoch x\n").unwrap_err().contains("min-epoch"));
    assert!(parse_keys_text("k", "junk\n").unwrap_err().contains("unknown line"));

    // Disk without GPT signature is refused
    let dir = tmp_dir("nogpt");
    let _c = Cleanup(dir.clone());
    let bad = dir.join("nogpt.img");
    std::fs::write(&bad, vec![0u8; 4096]).unwrap();
    assert!(cmd_parts(bad.to_str().unwrap()).unwrap_err().contains("no GPT header"));

    // Odd GPT entry table refused
    let odd = dir.join("odd.img");
    let mut b = vec![0u8; 4096];
    b[512..520].copy_from_slice(b"EFI PART");
    b[512 + 84..512 + 88].copy_from_slice(&64u32.to_le_bytes()); // esz < 128
    std::fs::write(&odd, b).unwrap();
    assert!(cmd_parts(odd.to_str().unwrap()).unwrap_err().contains("odd GPT"));
}

#[test]
fn offer_and_mailbox_roundtrip_and_overflow() {
    let dir = tmp_dir("mailbox");
    let _c = Cleanup(dir.clone());
    let disk = dir.join("disk.img");
    make_disk(&disk);

    cmd_parts(disk.to_str().unwrap()).unwrap();
    cmd_mailbox(disk.to_str().unwrap()).unwrap();

    // Offer fits inside 32 KiB uno-data (4 KiB header + payload)
    let small = dir.join("small.img");
    std::fs::write(&small, vec![0xab; 8192]).unwrap();
    cmd_offer(disk.to_str().unwrap(), small.to_str().unwrap()).unwrap();
    cmd_mailbox(disk.to_str().unwrap()).unwrap();

    // Oversized offer (> 32 KiB - 4 KiB) is refused
    let big = dir.join("big.img");
    std::fs::write(&big, vec![0u8; 32 * 1024]).unwrap();
    assert!(cmd_offer(disk.to_str().unwrap(), big.to_str().unwrap())
        .unwrap_err()
        .contains("does not fit uno-data"));
}

#[test]
fn ab_decide_happy_path_and_all_failure_fallbacks() {
    let dir = tmp_dir("ab");
    let _c = Cleanup(dir.clone());
    let disk = dir.join("disk.img");
    let keys_file = dir.join("trusted.keys");
    let out_dir = dir.join("extracted");
    let sk = SigningKey::from_bytes(&[0x33; 32]);
    let other_sk = SigningKey::from_bytes(&[0x44; 32]);
    write_keys_file(&keys_file, &sk, true, 2);

    let img_a_v10 = build_signed_image(&sk, 10, 2, b"x86_64-uefi-laptop", b"KERNEL_V10", b"SYSTEM_V10");
    let img_b_v11 = build_signed_image(&sk, 11, 2, b"x86_64-uefi-laptop", b"KERNEL_V11", b"SYSTEM_V11");

    // Helper: set up disk with slot A = Good v10, slot B = Pending b_ver (preferred B), custom B bytes.
    let setup_ab = |b_bytes: &[u8], b_ver: u64| {
        make_disk(&disk);
        let r0 = healthy(&Record::install(10), Slot::A).unwrap();
        let rec = if b_ver >= 10 {
            let (target_slot, r1) = begin_stage(&r0, Slot::A, b_ver).unwrap();
            assert_eq!(target_slot, Slot::B);
            commit_stage(&r1, Slot::B, b_ver).unwrap()
        } else {
            // Hostile on-disk state where slot B was staged below highest_ok (tests loader rollback gate)
            Record {
                seq: 3,
                preferred: Slot::B,
                highest_ok: 10,
                slots: [
                    *r0.slot(Slot::A),
                    SlotInfo { version: b_ver, state: State::Pending, tries_left: 3, ok_once: false, boots: 0, last_fail: 0 },
                ],
            }
        };
        write_state(&disk, &rec);
        write_slot(&disk, Slot::A, &img_a_v10);
        write_slot(&disk, Slot::B, b_bytes);
    };

    // 1. Happy path: preferred pending B v11 boots, extracts kernel & system, decrements tries_left
    setup_ab(&img_b_v11, 11);
    let res = run_decide(
        disk.to_str().unwrap(),
        keys_file.to_str().unwrap(),
        "x86_64-uefi-laptop",
        out_dir.to_str().unwrap(),
    )
    .unwrap();
    assert_eq!(res, DecideOutcome::Booted { slot: Slot::B, version: 11, last_resort: false });
    assert_eq!(std::fs::read(out_dir.join("kernel.elf")).unwrap(), b"KERNEL_V11");
    assert_eq!(std::fs::read(out_dir.join("system.img")).unwrap(), b"SYSTEM_V11");
    let after = read_state(&disk);
    assert_eq!(after.slot(Slot::B).tries_left, 2);
    assert_eq!(after.slot(Slot::B).boots, 1);

    // 2. Every distinct image-failure mode in preferred slot B marks B bad with last_fail != 0 and falls back to Good slot A v10:
    // (a) garbage header (BadMagic)
    let bad_magic = vec![0xffu8; 4096];
    // (b) unknown signing key
    let bad_key = build_signed_image(&other_sk, 11, 2, b"x86_64-uefi-laptop", b"K", b"S");
    // (c) corrupted signature
    let mut bad_sig = img_b_v11.clone();
    bad_sig[KEY_ID_LEN] ^= 1;
    // (d) corrupted component byte (HashMismatch)
    let mut bad_hash = img_b_v11.clone();
    bad_hash[ALIGN as usize] ^= 1;
    // (e) wrong target
    let wrong_target = build_signed_image(&sk, 11, 2, b"aarch64-rpi4", b"K", b"S");
    // (f) revoked epoch (< min_epoch 2)
    let revoked_epoch = build_signed_image(&sk, 11, 1, b"x86_64-uefi-laptop", b"K", b"S");
    // (g) rollback version (image v9 when min_version is 10)
    let rollback_img = build_signed_image(&sk, 9, 2, b"x86_64-uefi-laptop", b"K", b"S");
    // (h) valid signed image v12 when slot B was staged as v11 (version mismatch)
    let wrong_staged_ver = build_signed_image(&sk, 12, 2, b"x86_64-uefi-laptop", b"K", b"S");
    // (i) header length exceeds 64 KiB slot
    let mut oversized_hdr = img_b_v11.clone();
    // Write a validly signed header whose system component sits at 64 KiB so file_len > 64 KiB
    let huge_comps = [
        Component { kind: Kind::Kernel, offset: ALIGN, len: 10, sha256: Sha256::digest(b"0123456789").into() },
        Component { kind: Kind::System, offset: 64 * 1024, len: 10, sha256: Sha256::digest(b"0123456789").into() },
    ];
    let huge_h = Header::new(11, 2, b"x86_64-uefi-laptop", b"too-big", &huge_comps).unwrap().encode().unwrap();
    oversized_hdr[..KEY_ID_LEN].copy_from_slice(&key_id(&sk.verifying_key().to_bytes()));
    oversized_hdr[KEY_ID_LEN..ENVELOPE_LEN].copy_from_slice(&sk.sign(&huge_h).to_bytes());
    oversized_hdr[ENVELOPE_LEN..PREFIX_LEN].copy_from_slice(&huge_h);

    let failure_cases: [(&str, &[u8], u64); 9] = [
        ("bad_magic", &bad_magic, 11),
        ("unknown_key", &bad_key, 11),
        ("bad_sig", &bad_sig, 11),
        ("bad_hash", &bad_hash, 11),
        ("wrong_target", &wrong_target, 11),
        ("revoked_epoch", &revoked_epoch, 11),
        ("rollback", &rollback_img, 9),
        ("wrong_staged_ver", &wrong_staged_ver, 11),
        ("exceeds_slot", &oversized_hdr, 11),
    ];

    for (label, bad_b, staged_ver) in failure_cases {
        setup_ab(bad_b, staged_ver);
        let res = run_decide(
            disk.to_str().unwrap(),
            keys_file.to_str().unwrap(),
            "x86_64-uefi-laptop",
            out_dir.to_str().unwrap(),
        )
        .unwrap();
        assert_eq!(
            res,
            DecideOutcome::Booted { slot: Slot::A, version: 10, last_resort: false },
            "case {label} should fall back to slot A"
        );
        let st = read_state(&disk);
        assert_eq!(st.slot(Slot::B).state, State::Bad, "case {label} must mark slot B Bad");
        assert!(st.slot(Slot::B).last_fail >= 0x1000, "case {label} must record failure code");
        assert_eq!(std::fs::read(out_dir.join("kernel.elf")).unwrap(), b"KERNEL_V10");
    }

    // 3. Both slots bad with no ok_once -> Boot::Nothing (exit code 3 in main)
    make_disk(&disk);
    let rec_both_bad = Record {
        seq: 1,
        preferred: Slot::A,
        highest_ok: 10,
        slots: [
            SlotInfo { version: 10, state: State::Pending, tries_left: 1, ok_once: false, boots: 0, last_fail: 0 },
            SlotInfo { version: 11, state: State::Pending, tries_left: 1, ok_once: false, boots: 0, last_fail: 0 },
        ],
    };
    write_state(&disk, &rec_both_bad);
    write_slot(&disk, Slot::A, &bad_magic);
    write_slot(&disk, Slot::B, &bad_magic);
    let res = run_decide(
        disk.to_str().unwrap(),
        keys_file.to_str().unwrap(),
        "x86_64-uefi-laptop",
        out_dir.to_str().unwrap(),
    )
    .unwrap();
    assert_eq!(res, DecideOutcome::Nothing);
    let st = read_state(&disk);
    assert_eq!(st.slot(Slot::A).state, State::Bad);
    assert_eq!(st.slot(Slot::B).state, State::Bad);

    // 4. Both slots Bad, but slot A has ok_once=true and a valid image -> last_resort boot!
    make_disk(&disk);
    let rec_last_resort = Record {
        seq: 1,
        preferred: Slot::B,
        highest_ok: 10,
        slots: [
            SlotInfo { version: 10, state: State::Bad, tries_left: 0, ok_once: true, boots: 1, last_fail: 1 },
            SlotInfo { version: 11, state: State::Bad, tries_left: 0, ok_once: false, boots: 0, last_fail: 2 },
        ],
    };
    write_state(&disk, &rec_last_resort);
    write_slot(&disk, Slot::A, &img_a_v10);
    let res = run_decide(
        disk.to_str().unwrap(),
        keys_file.to_str().unwrap(),
        "x86_64-uefi-laptop",
        out_dir.to_str().unwrap(),
    )
    .unwrap();
    assert_eq!(res, DecideOutcome::Booted { slot: Slot::A, version: 10, last_resort: true });

    // 5. Unreadable state partition (both copies blank/corrupt) -> clean error
    make_disk(&disk);
    cmd_state(disk.to_str().unwrap()).unwrap();
    assert!(run_decide(
        disk.to_str().unwrap(),
        keys_file.to_str().unwrap(),
        "x86_64-uefi-laptop",
        out_dir.to_str().unwrap(),
    )
    .unwrap_err()
    .contains("slot state unreadable"));
}
