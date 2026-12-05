// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-image-sign — builder side of the uno-vmm signed image (docs/IMAGE_SIGNING.md §3).
//!
//!   keygen-test <dir> [--label L]          TEST key (QEMU only): <dir>/test-image.key (600) + trusted.keys line
//!   pack --target T --version N [--epoch E] [--build S] --kernel F --system F [--data F] [--kernel-x2apic F] --out U
//!                                          unsigned image (envelope zero)
//!   sign-test --key K --in U --out S       sign with a TEST key; a key file not marked TEST is refused
//!   header --in U --out H                  the 384 signed bytes, for the gate / HSM
//!   attach --in U --pubkey HEX --sig F --out S
//!                                          put a 64-byte signature made elsewhere into the envelope
//!                                          (checked against the public key before anything is written)
//!   verify --keys trusted.keys --target T [--min-version N] [--min-epoch E] <image>
//!   show <image>                           header without trust (prints UNVERIFIED)
//!
//! The production key never passes through this tool: production images are signed at the gate
//! (`header` → signature → `attach`).
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use uno_image::*;

const TEST_MARK: &str = "uno-vmm-TEST-image-key-v1";

type R<T> = Result<T, String>;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex<const N: usize>(s: &str) -> R<[u8; N]> {
    let s = s.trim();
    if s.len() != 2 * N {
        return Err(format!("expected {} hex digits", 2 * N));
    }
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| "not hex".to_string())?;
    }
    Ok(out)
}

/// `--flag value` pairs and positional arguments; every flag must be in `allowed`.
fn parse(args: &[String], allowed: &[&str]) -> R<(HashMap<String, String>, Vec<String>)> {
    let (mut flags, mut pos) = (HashMap::new(), Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some(name) = a.strip_prefix("--") {
            if !allowed.contains(&name) {
                return Err(format!("unknown flag --{name}"));
            }
            let v = it.next().ok_or(format!("--{name} needs a value"))?;
            if flags.insert(name.to_string(), v.clone()).is_some() {
                return Err(format!("--{name} given twice"));
            }
        } else {
            pos.push(a.clone());
        }
    }
    Ok((flags, pos))
}

fn need<'a>(f: &'a HashMap<String, String>, k: &str) -> R<&'a str> {
    f.get(k).map(|s| s.as_str()).ok_or(format!("--{k} is required"))
}

fn num<T: std::str::FromStr>(f: &HashMap<String, String>, k: &str, default: Option<T>) -> R<T> {
    match f.get(k) {
        Some(v) => v.parse().map_err(|_| format!("--{k}: not a number")),
        None => default.ok_or(format!("--{k} is required")),
    }
}

fn read(p: &str) -> R<Vec<u8>> {
    fs::read(p).map_err(|e| format!("{p}: {e}"))
}

/// Write via a temporary file and rename, so a half-written image never has the final name.
fn write(p: &str, data: &[u8], mode: u32) -> R<()> {
    let tmp = format!("{p}.tmp-{}", std::process::id());
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp).map_err(|e| format!("{tmp}: {e}"))?;
    f.write_all(data).and_then(|_| f.sync_all()).map_err(|e| format!("{tmp}: {e}"))?;
    fs::rename(&tmp, p).map_err(|e| format!("{p}: {e}"))
}

fn err_str(e: Error) -> String {
    e.as_str().to_string()
}

fn keygen_test(args: &[String]) -> R<()> {
    let (f, pos) = parse(args, &["label"])?;
    let [dir] = pos.as_slice() else { return Err("keygen-test <dir>".into()) };
    let label = f.get("label").map(|s| s.as_str()).unwrap_or("test-image-key");
    if label.chars().any(|c| c.is_whitespace() || c == '#') {
        return Err("--label: no spaces or #".into());
    }
    fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
    let key_path = Path::new(dir).join("test-image.key");
    if key_path.exists() {
        return Err(format!("{} exists; not overwriting a key", key_path.display()));
    }
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom").and_then(|mut r| r.read_exact(&mut seed)).map_err(|e| format!("/dev/urandom: {e}"))?;
    let sk = SigningKey::from_bytes(&seed);
    let public = sk.verifying_key().to_bytes();
    write(key_path.to_str().unwrap(), format!("{TEST_MARK}\n{}\n", hex(&seed)).as_bytes(), 0o600)?;
    seed.fill(0);
    let keys = Path::new(dir).join("trusted.keys");
    let mut kf = fs::OpenOptions::new().append(true).create(true).mode(0o644).open(&keys).map_err(|e| format!("{}: {e}", keys.display()))?;
    writeln!(kf, "ed25519 {} test {label}", hex(&public)).map_err(|e| e.to_string())?;
    println!("TEST key {} (id {}) → {}, public key appended to {}", label, hex(&key_id(&public)), key_path.display(), keys.display());
    println!("QEMU only: never sign anything for real hardware with it");
    Ok(())
}

fn parse_test_key_text(p: &str, text: &str) -> R<SigningKey> {
    let mut lines = text.lines();
    if lines.next() != Some(TEST_MARK) {
        return Err(format!("{p}: not a uno-vmm TEST image key (sign-test loads test keys only)"));
    }
    let seed: [u8; 32] = unhex(lines.next().unwrap_or("")).map_err(|e| format!("{p}: {e}"))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn load_test_key(p: &str) -> R<SigningKey> {
    let text = fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?;
    parse_test_key_text(p, &text)
}

fn pack(args: &[String]) -> R<()> {
    let (f, pos) = parse(args, &["target", "version", "epoch", "build", "kernel", "system", "data", "kernel-x2apic", "out"])?;
    if !pos.is_empty() {
        return Err(format!("unexpected argument {}", pos[0]));
    }
    let mut parts = vec![(Kind::Kernel, read(need(&f, "kernel")?)?), (Kind::System, read(need(&f, "system")?)?)];
    if let Some(d) = f.get("data") {
        parts.push((Kind::Data, read(d)?));
    }
    if let Some(k) = f.get("kernel-x2apic") {
        parts.push((Kind::KernelX2apic, read(k)?));
    }
    let mut at = ALIGN;
    let mut comps = Vec::new();
    for (kind, b) in &parts {
        comps.push(Component { kind: *kind, offset: at, len: b.len() as u64, sha256: Sha256::digest(b).into() });
        at = (at + b.len() as u64).div_ceil(ALIGN) * ALIGN;
    }
    let build = f.get("build").map(|s| s.as_str()).unwrap_or("");
    let h = Header::new(num(&f, "version", None)?, num(&f, "epoch", Some(0))?, need(&f, "target")?.as_bytes(), build.as_bytes(), &comps)
        .map_err(err_str)?;
    let mut img = vec![0u8; h.file_len() as usize];
    img[ENVELOPE_LEN..PREFIX_LEN].copy_from_slice(&h.encode().map_err(err_str)?);
    for ((_, b), c) in parts.iter().zip(&comps) {
        img[c.offset as usize..c.offset as usize + b.len()].copy_from_slice(b);
    }
    write(need(&f, "out")?, &img, 0o644)?;
    print_header(&h);
    println!("unsigned; sign with sign-test (QEMU) or header → gate → attach");
    Ok(())
}

/// An unsigned (or signed) image whose header parses and whose length matches it.
fn load_image(p: &str) -> R<(Vec<u8>, Header)> {
    let img = read(p)?;
    let prefix: &[u8; PREFIX_LEN] = img.get(..PREFIX_LEN).ok_or(format!("{p}: shorter than the header"))?.try_into().unwrap();
    let h = Header::decode(signed_part(prefix)).map_err(|e| format!("{p}: {}", e.as_str()))?;
    if h.file_len() != img.len() as u64 {
        return Err(format!("{p}: {}", Error::FileLength.as_str()));
    }
    for c in h.components() {
        let mut hs = ComponentHasher::new(c);
        hs.update(&img[c.offset as usize..(c.offset + c.len) as usize]).map_err(err_str)?;
        hs.finish().map_err(|e| format!("{p}: {} {}", c.kind.name(), e.as_str()))?;
    }
    Ok((img, h))
}

fn put_envelope(img: &mut [u8], public: &[u8; 32], sig: &[u8; SIG_LEN]) -> R<()> {
    let key = VerifyingKey::from_bytes(public).map_err(|_| "bad public key".to_string())?;
    let msg = &img[ENVELOPE_LEN..PREFIX_LEN];
    key.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig)).map_err(|_| "signature does not verify with this public key".to_string())?;
    img[..KEY_ID_LEN].copy_from_slice(&key_id(public));
    img[KEY_ID_LEN..ENVELOPE_LEN].copy_from_slice(sig);
    Ok(())
}

fn sign_test(args: &[String]) -> R<()> {
    let (f, _) = parse(args, &["key", "in", "out"])?;
    let sk = load_test_key(need(&f, "key")?)?;
    let (mut img, _) = load_image(need(&f, "in")?)?;
    let sig = sk.sign(&img[ENVELOPE_LEN..PREFIX_LEN]).to_bytes();
    let public = sk.verifying_key().to_bytes();
    put_envelope(&mut img, &public, &sig)?;
    write(need(&f, "out")?, &img, 0o644)?;
    println!("signed with TEST key {} (QEMU only)", hex(&key_id(&public)));
    Ok(())
}

fn header(args: &[String]) -> R<()> {
    let (f, _) = parse(args, &["in", "out"])?;
    let (img, h) = load_image(need(&f, "in")?)?;
    write(need(&f, "out")?, &img[ENVELOPE_LEN..PREFIX_LEN], 0o644)?;
    print_header(&h);
    println!("384 bytes to sign, sha256 {}", hex(&Sha256::digest(&img[ENVELOPE_LEN..PREFIX_LEN])));
    Ok(())
}

fn attach(args: &[String]) -> R<()> {
    let (f, _) = parse(args, &["in", "pubkey", "sig", "out"])?;
    let (mut img, _) = load_image(need(&f, "in")?)?;
    let public: [u8; 32] = unhex(need(&f, "pubkey")?).map_err(|e| format!("--pubkey: {e}"))?;
    let raw = read(need(&f, "sig")?)?;
    let sig: [u8; SIG_LEN] = raw.as_slice().try_into().map_err(|_| format!("--sig: {} bytes, want 64 raw bytes", raw.len()))?;
    put_envelope(&mut img, &public, &sig)?;
    write(need(&f, "out")?, &img, 0o644)?;
    println!("signature attached, key id {}", hex(&key_id(&public)));
    Ok(())
}

/// Same lines as verify/build.rs reads.
fn parse_keys_text(p: &str, text: &str) -> R<(Vec<TrustedKey>, u32)> {
    let (mut keys, mut min_epoch) = (Vec::new(), 0u32);
    for (n, line) in text.lines().enumerate() {
        let f: Vec<&str> = line.split('#').next().unwrap().split_whitespace().collect();
        let bad = |w: &str| format!("{p}:{}: {w}", n + 1);
        match f.as_slice() {
            [] => {}
            ["ed25519", k, class, ..] => {
                let key = unhex::<32>(k).map_err(|e| bad(&e))?;
                let test = match *class {
                    "test" => true,
                    "prod" => false,
                    _ => return Err(bad("class must be test or prod")),
                };
                keys.push(TrustedKey { key, test });
            }
            ["min-epoch", v] => min_epoch = v.parse().map_err(|_| bad("min-epoch"))?,
            _ => return Err(bad("unknown line")),
        }
    }
    Ok((keys, min_epoch))
}

fn load_keys(p: &str) -> R<(Vec<TrustedKey>, u32)> {
    let text = fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?;
    parse_keys_text(p, &text)
}

fn format_verify_ok(v: &Verified, target: &str) -> String {
    format!(
        "OK: key {} ({}), target {}, version {}",
        hex(&v.key_id),
        if v.test_key { "TEST" } else { "prod" },
        target,
        v.header.version
    )
}

fn verify(args: &[String]) -> R<()> {
    let (f, pos) = parse(args, &["keys", "target", "min-version", "min-epoch"])?;
    let [p] = pos.as_slice() else { return Err("verify … <image>".into()) };
    let (keys, file_epoch) = load_keys(need(&f, "keys")?)?;
    let target = need(&f, "target")?;
    let policy = Policy { keys: &keys, min_epoch: num(&f, "min-epoch", Some(file_epoch))?, target: target.as_bytes(), min_version: num(&f, "min-version", Some(0))? };
    let img = read(p)?;
    let v = verify_image(&img, &policy).map_err(|e| format!("{p}: REFUSED: {}", e.as_str()))?;
    print_header(&v.header);
    println!("{}", format_verify_ok(&v, target));
    Ok(())
}

fn format_show_status(img: &[u8]) -> String {
    let id = &img[..KEY_ID_LEN];
    if id.iter().all(|&b| b == 0) {
        "envelope empty: unsigned".to_string()
    } else {
        format!("key id {} — UNVERIFIED (use verify)", hex(id))
    }
}

fn show(args: &[String]) -> R<()> {
    let [p] = args else { return Err("show <image>".into()) };
    let (img, h) = load_image(p)?;
    print_header(&h);
    println!("{}", format_show_status(&img));
    Ok(())
}

fn format_header(h: &Header) -> String {
    let mut out = format!(
        "image: target {}, version {}, epoch {}, build \"{}\", {} bytes\n",
        h.target_str(),
        h.version,
        h.epoch,
        h.build_str(),
        h.file_len()
    );
    for c in h.components() {
        out.push_str(&format!(
            "  {:<6} at {:>10}  {:>10} bytes  sha256 {}\n",
            c.kind.name(),
            c.offset,
            c.len,
            hex(&c.sha256)
        ));
    }
    out
}

fn print_header(h: &Header) {
    print!("{}", format_header(h));
}

fn dispatch(cmd: &str, rest: &[String]) -> R<()> {
    match cmd {
        "keygen-test" => keygen_test(rest),
        "pack" => pack(rest),
        "sign-test" => sign_test(rest),
        "header" => header(rest),
        "attach" => attach(rest),
        "verify" => verify(rest),
        "show" => show(rest),
        _ => Err(format!("unknown command {cmd}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("usage: uno-image-sign keygen-test|pack|sign-test|header|attach|verify|show … (docs/IMAGE_SIGNING.md)");
        return ExitCode::from(2);
    };
    match dispatch(cmd.as_str(), rest) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("uno-image-sign: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
