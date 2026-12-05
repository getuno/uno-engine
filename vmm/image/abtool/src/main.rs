// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-abtool: the host's part of the A/B stand (docs/AB_STAND.md). Pure I/O around `uno-abstate` and `uno-image`:
//!
//!   parts   DISK                                   the GPT partitions (name, byte offset, size)
//!   state   DISK                                   both copies of the record and the one `pick` takes
//!   decide  DISK --keys K --target T --out DIR     the loader's power-on (docs/AB_SLOTS.md §3): `decide`, the record
//!                                                  written (copy of its seq) and fsynced, the slot's image read and
//!                                                  verified (uno_image, keys from K, min_version from the decision),
//!                                                  its version checked, kernel and system written to DIR/kernel.elf and
//!                                                  DIR/system.img; prints `uno.slot=A uno.version=N`. A failed image:
//!                                                  `image_failed`, written, decided again (twice at most). Exit 3:
//!                                                  `Boot::Nothing` (both slots shown).
//!   offer   DISK IMAGE                             the gateway's part on the stand: IMAGE into the mailbox on uno-data
//!   mailbox DISK                                   the mailbox: an offer's length, or none
//!
//! The disk is a raw image with 512-byte sectors (QEMU's). No partition is ever created or moved here.
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::process::exit;

use uno_abstate::{copy_offset, decide, image_failed, pick, Boot, Record, Slot, State, RECORD_LEN};
use uno_image::{verify_image, Kind, Policy, TrustedKey, PREFIX_LEN};

type R<T> = Result<T, String>;

const SECTOR: u64 = 512;
const TYPE_ESP: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
const TYPE_SLOT: &str = "7a3b1b2c-5e4d-4f60-9a1e-6e766d650001";
const TYPE_STATE: &str = "1bd03938-4bd2-4a47-a3a0-7c4e1564e01e";
const TYPE_DATA: &str = "7a3b1b2c-5e4d-4f60-9a1e-6e766d650002";
const MAILBOX_MAGIC: &[u8; 8] = b"UNOUPDT1";
const MAILBOX_IMAGE_AT: u64 = 4096;

struct Part {
    name: String,
    type_guid: String,
    off: u64,
    len: u64,
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// A GUID's on-disk bytes (mixed endian) as its text.
fn guid_text(b: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}",
        u32_at(b, 0),
        u16_at(b, 4),
        u16_at(b, 6),
        b[8],
        b[9],
        b[10..16].iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

fn read_at(f: &mut File, off: u64, len: usize) -> R<Vec<u8>> {
    let mut v = vec![0u8; len];
    f.seek(SeekFrom::Start(off)).map_err(|e| e.to_string())?;
    f.read_exact(&mut v).map_err(|e| format!("read at {off}: {e}"))?;
    Ok(v)
}

fn write_at(f: &mut File, off: u64, bytes: &[u8]) -> R<()> {
    f.seek(SeekFrom::Start(off)).map_err(|e| e.to_string())?;
    f.write_all(bytes).map_err(|e| format!("write at {off}: {e}"))?;
    f.sync_data().map_err(|e| e.to_string())
}

fn parts(f: &mut File) -> R<Vec<Part>> {
    let h = read_at(f, SECTOR, SECTOR as usize)?;
    if &h[..8] != b"EFI PART" {
        return Err("no GPT header at LBA 1".into());
    }
    let entries_lba = u64_at(&h, 72);
    let n = u32_at(&h, 80) as usize;
    let esz = u32_at(&h, 84) as usize;
    if esz < 128 || n > 1024 {
        return Err("odd GPT entry table".into());
    }
    let table = read_at(f, entries_lba * SECTOR, n * esz)?;
    let mut out = Vec::new();
    for e in table.chunks(esz) {
        if e[..16].iter().all(|&x| x == 0) {
            continue;
        }
        let first = u64_at(e, 32);
        let last = u64_at(e, 40);
        let name: String = (0..36).map(|i| u16_at(e, 56 + 2 * i)).take_while(|&c| c != 0).map(|c| char::from_u32(c as u32).unwrap_or('?')).collect();
        out.push(Part { name, type_guid: guid_text(&e[..16]), off: first * SECTOR, len: (last - first + 1) * SECTOR });
    }
    Ok(out)
}

fn find<'a>(ps: &'a [Part], type_guid: &str, name: Option<&str>) -> R<&'a Part> {
    ps.iter()
        .find(|p| p.type_guid == type_guid && name.is_none_or(|n| p.name == n))
        .ok_or_else(|| format!("no partition of type {type_guid}{}", name.map(|n| format!(" named {n}")).unwrap_or_default()))
}

fn slot_part<'a>(ps: &'a [Part], s: Slot) -> R<&'a Part> {
    find(ps, TYPE_SLOT, Some(if s == Slot::A { "uno-slot-a" } else { "uno-slot-b" }))
}

fn copies(f: &mut File, state: &Part) -> R<[[u8; RECORD_LEN]; 2]> {
    let mut out = [[0u8; RECORD_LEN]; 2];
    for (i, c) in out.iter_mut().enumerate() {
        c.copy_from_slice(&read_at(f, state.off + copy_offset(i as u64), RECORD_LEN)?);
    }
    Ok(out)
}

fn state_name(s: State) -> &'static str {
    match s {
        State::Empty => "empty",
        State::Pending => "pending",
        State::Good => "good",
        State::Bad => "bad",
    }
}

fn format_record(r: &Record) -> String {
    let mut out = format!("record: seq {}, preferred {}, highest_ok {}\n", r.seq, r.preferred.letter(), r.highest_ok);
    for s in [Slot::A, Slot::B] {
        let i = r.slot(s);
        out.push_str(&format!(
            "  slot {}: v{} {} tries_left {} ok_once {} boots {} last_fail {}\n",
            s.letter(),
            i.version,
            state_name(i.state),
            i.tries_left,
            i.ok_once,
            i.boots,
            i.last_fail
        ));
    }
    out
}

fn show_record(r: &Record) {
    print!("{}", format_record(r));
}

fn put_record(f: &mut File, state: &Part, r: &Record) -> R<()> {
    let mut block = [0u8; 4096];
    block[..RECORD_LEN].copy_from_slice(&r.encode());
    write_at(f, state.off + copy_offset(r.seq), &block)?;
    let c = copies(f, state)?;
    if pick(&c[0], &c[1]) != Some(*r) {
        return Err("the record read back is not the one written".into());
    }
    Ok(())
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(std::str::from_utf8(&b[2 * i..2 * i + 2]).ok()?, 16).ok()?;
    }
    Some(out)
}

/// trusted.keys as image/verify/build.rs and uno-image-sign read it.
fn parse_keys_text(p: &str, text: &str) -> R<(Vec<TrustedKey>, u32)> {
    let (mut keys, mut min_epoch) = (Vec::new(), 0u32);
    for (n, line) in text.lines().enumerate() {
        let f: Vec<&str> = line.split('#').next().unwrap().split_whitespace().collect();
        match f.as_slice() {
            [] => {}
            ["ed25519", k, class, ..] => {
                let key = hex32(k).ok_or_else(|| format!("{p}:{}: not 64 hex digits", n + 1))?;
                let test = match *class {
                    "test" => true,
                    "prod" => false,
                    _ => return Err(format!("{p}:{}: key class", n + 1)),
                };
                keys.push(TrustedKey { key, test });
            }
            ["min-epoch", v] => min_epoch = v.parse().map_err(|_| format!("{p}:{}: min-epoch", n + 1))?,
            _ => return Err(format!("{p}:{}: unknown line", n + 1)),
        }
    }
    Ok((keys, min_epoch))
}

fn load_keys(p: &str) -> R<(Vec<TrustedKey>, u32)> {
    let text = std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?;
    parse_keys_text(p, &text)
}

fn opt<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(|s| s.as_str())
}

#[derive(Debug, PartialEq, Eq)]
enum Command<'a> {
    Parts(&'a str),
    State(&'a str),
    Decide { disk: &'a str, keys: &'a str, target: &'a str, out: &'a str },
    Offer { disk: &'a str, image: &'a str },
    Mailbox(&'a str),
}

fn parse_cli(args: &[String]) -> R<Command<'_>> {
    match args {
        [c, disk, rest @ ..] => match c.as_str() {
            "parts" => Ok(Command::Parts(disk)),
            "state" => Ok(Command::State(disk)),
            "decide" => Ok(Command::Decide {
                disk,
                keys: opt(rest, "--keys").ok_or("--keys trusted.keys")?,
                target: opt(rest, "--target").ok_or("--target T")?,
                out: opt(rest, "--out").ok_or("--out DIR")?,
            }),
            "offer" => match rest {
                [image] => Ok(Command::Offer { disk, image }),
                _ => Err("offer DISK IMAGE".into()),
            },
            "mailbox" => Ok(Command::Mailbox(disk)),
            _ => Err(format!("unknown command {c}")),
        },
        _ => Err("usage: uno-abtool parts|state|decide|offer|mailbox DISK … (docs/AB_STAND.md)".into()),
    }
}

fn format_part(p: &Part) -> String {
    format!("{:<22} type {} offset {:>12} size {:>12}", p.name, p.type_guid, p.off, p.len)
}

fn format_boot_lines(rec: &Record, slot: Slot, version: u64, last_resort: bool, v: &uno_image::Verified) -> String {
    format!(
        "UNO: booting slot {} v{} ({}, {} tries left, boot {}){}; key {}{}\nuno.slot={} uno.version={}\n",
        slot.letter(),
        version,
        state_name(rec.slot(slot).state),
        rec.slot(slot).tries_left,
        rec.slot(slot).boots,
        if last_resort { ", last resort" } else { "" },
        v.key_id.iter().map(|x| format!("{x:02x}")).collect::<String>(),
        if v.test_key { " (TEST)" } else { "" },
        slot.letter(),
        version
    )
}

#[derive(Debug, PartialEq, Eq)]
enum DecideOutcome {
    Booted { slot: Slot, version: u64, last_resort: bool },
    Nothing,
}

fn open_disk(p: &str, write: bool) -> R<File> {
    OpenOptions::new().read(true).write(write).open(p).map_err(|e| format!("{p}: {e}"))
}

fn cmd_parts(disk: &str) -> R<()> {
    let mut f = open_disk(disk, false)?;
    for p in parts(&mut f)? {
        println!("{}", format_part(&p));
    }
    Ok(())
}

fn cmd_state(disk: &str) -> R<()> {
    let mut f = open_disk(disk, false)?;
    let ps = parts(&mut f)?;
    let st = find(&ps, TYPE_STATE, None)?;
    let c = copies(&mut f, st)?;
    for (i, c) in c.iter().enumerate() {
        match Record::decode(c) {
            Some(r) => println!("copy {i}: valid, seq {}", r.seq),
            None => println!("copy {i}: not valid"),
        }
    }
    match pick(&c[0], &c[1]) {
        Some(r) => show_record(&r),
        None => println!("neither copy is valid"),
    }
    Ok(())
}

/// The loader's power-on on the host: `decide`, the record written first, the slot's image verified and extracted.
fn run_decide(disk: &str, keys_path: &str, target: &str, out: &str) -> R<DecideOutcome> {
    let (keys, min_epoch) = load_keys(keys_path)?;
    let mut f = open_disk(disk, true)?;
    let ps = parts(&mut f)?;
    let st = find(&ps, TYPE_STATE, None)?;
    let c = copies(&mut f, st)?;
    let mut rec = pick(&c[0], &c[1]).ok_or("UNO: slot state unreadable")?;
    for _attempt in 0..3 {
        match decide(&rec) {
            Boot::Nothing => {
                println!("UNO: nothing to boot");
                show_record(&rec);
                return Ok(DecideOutcome::Nothing);
            }
            Boot::Slot { slot, record, version, min_version, last_resort } => {
                // 1. the attempt is counted before anything can hang
                put_record(&mut f, st, &record)?;
                rec = record;
                if last_resort {
                    println!("UNO: both slots failed — starting the last image that worked ({}, v{})", slot.letter(), version);
                }
                // 2.–4. the slot's image, verified, its version the staged one
                let sp = slot_part(&ps, slot)?;
                let prefix: [u8; PREFIX_LEN] = read_at(&mut f, sp.off, PREFIX_LEN)?.try_into().unwrap();
                let policy = Policy { keys: &keys, min_epoch, target: target.as_bytes(), min_version };
                // the header names the file's length; then the whole image is read and verified, as the loader does
                let checked = uno_image::Header::decode(uno_image::signed_part(&prefix)).map_err(uno_image::Error::as_str).and_then(|h| {
                    let len = h.file_len();
                    if len > sp.len {
                        return Err("the header's length exceeds the slot");
                    }
                    let img = read_at(&mut f, sp.off, len as usize).map_err(|_| "slot read failed")?;
                    let v = verify_image(&img, &policy).map_err(uno_image::Error::as_str)?;
                    if v.header.version != version {
                        return Err("the image's version is not the staged one");
                    }
                    Ok((v, img))
                });
                match checked {
                    Ok((v, img)) => {
                        std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
                        for (kind, name) in [(Kind::Kernel, "kernel.elf"), (Kind::System, "system.img")] {
                            let c = v.header.component(kind).ok_or("no such component")?;
                            std::fs::write(format!("{out}/{name}"), &img[c.offset as usize..(c.offset + c.len) as usize]).map_err(|e| e.to_string())?;
                        }
                        print!("{}", format_boot_lines(&rec, slot, version, last_resort, &v));
                        return Ok(DecideOutcome::Booted { slot, version, last_resort });
                    }
                    Err(why) => {
                        let code = 0x1000 + why.len() as u32; // a reason code for the record; the text goes to the log
                        println!("UNO: slot {} v{}: image failed: {} (code {code:#x})", slot.letter(), version, why);
                        rec = image_failed(&rec, slot, code);
                        put_record(&mut f, st, &rec)?;
                    }
                }
            }
        }
    }
    Err("three decisions in a row failed".into())
}

fn cmd_offer(disk: &str, image: &str) -> R<()> {
    let img = std::fs::read(image).map_err(|e| format!("{image}: {e}"))?;
    let mut f = open_disk(disk, true)?;
    let ps = parts(&mut f)?;
    let data = find(&ps, TYPE_DATA, None)?;
    if (img.len() as u64) + MAILBOX_IMAGE_AT > data.len {
        return Err("the image does not fit uno-data".into());
    }
    write_at(&mut f, data.off + MAILBOX_IMAGE_AT, &img)?;
    let mut head = [0u8; 4096];
    head[..8].copy_from_slice(MAILBOX_MAGIC);
    head[8..16].copy_from_slice(&(img.len() as u64).to_le_bytes());
    write_at(&mut f, data.off, &head)?;
    println!("offered: {} bytes in the mailbox of {}", img.len(), data.name);
    Ok(())
}

fn cmd_mailbox(disk: &str) -> R<()> {
    let mut f = open_disk(disk, false)?;
    let ps = parts(&mut f)?;
    let data = find(&ps, TYPE_DATA, None)?;
    let head = read_at(&mut f, data.off, 16)?;
    if &head[..8] == MAILBOX_MAGIC {
        println!("mailbox: an offer of {} bytes", u64_at(&head, 8));
    } else {
        println!("mailbox: empty");
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r: R<()> = match parse_cli(&args) {
        Ok(Command::Parts(disk)) => cmd_parts(disk),
        Ok(Command::State(disk)) => cmd_state(disk),
        Ok(Command::Decide { disk, keys, target, out }) => match run_decide(disk, keys, target, out) {
            Ok(DecideOutcome::Booted { .. }) => Ok(()),
            Ok(DecideOutcome::Nothing) => exit(3),
            Err(e) => Err(e),
        },
        Ok(Command::Offer { disk, image }) => cmd_offer(disk, image),
        Ok(Command::Mailbox(disk)) => cmd_mailbox(disk),
        Err(e) => Err(e),
    };
    if let Err(e) = r {
        eprintln!("uno-abtool: {e}");
        exit(1);
    }
    let _ = TYPE_ESP;
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
