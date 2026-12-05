// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `uno-ticket` — root keys and tickets for Uno Foundation.
//!
//! ```text
//! uno-ticket keygen <private-key-file>            # writes the key (0600), prints the public key
//! uno-ticket pubkey --key <file>                  # prints the public key of a private key file
//! uno-ticket issue --key <file> --user alice --app tracker --space tracker:acme \
//!            --right read --right op [--right admin] --expires 2026-10-31T00:00:00Z
//! uno-ticket attenuate <ticket|-> [--read-only] [--ttl <seconds>]
//! uno-ticket inspect <ticket|-> [--pubkey <hex>]
//! ```

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage:
  uno-ticket keygen <private-key-file>
  uno-ticket pubkey --key <file>
  uno-ticket issue --key <file> --user <u> --app <a> --space <s> [--space <s>…] --right read|op|admin [--right …] --expires <YYYY-MM-DDTHH:MM:SSZ>
  uno-ticket attenuate <ticket|-> [--read-only] [--ttl <seconds>]
  uno-ticket inspect <ticket|-> [--pubkey <hex>]";

struct Args {
    positional: Vec<String>,
    opts: Vec<(String, Option<String>)>,
}

impl Args {
    fn parse(raw: &[String]) -> Result<Args, String> {
        const FLAGS: [&str; 1] = ["--read-only"];
        let mut a = Args { positional: vec![], opts: vec![] };
        let mut it = raw.iter();
        while let Some(s) = it.next() {
            if FLAGS.contains(&s.as_str()) {
                a.opts.push((s.clone(), None));
            } else if s.starts_with("--") {
                let v = it.next().ok_or_else(|| format!("{s} needs a value"))?;
                a.opts.push((s.clone(), Some(v.clone())));
            } else {
                a.positional.push(s.clone());
            }
        }
        Ok(a)
    }
    fn all(&self, k: &str) -> Vec<&str> {
        self.opts.iter().filter(|(n, _)| n == k).filter_map(|(_, v)| v.as_deref()).collect()
    }
    fn one(&self, k: &str) -> Result<&str, String> {
        self.all(k).last().copied().ok_or_else(|| format!("{k} is required"))
    }
    fn flag(&self, k: &str) -> bool {
        self.opts.iter().any(|(n, _)| n == k)
    }
    fn ticket(&self) -> Result<String, String> {
        match self.positional.first().map(String::as_str) {
            None | Some("-") => {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(|e| e.to_string())?;
                Ok(s.trim().to_string())
            }
            Some(t) => Ok(t.to_string()),
        }
    }
}

fn run(cmd: &str, a: &Args) -> Result<String, String> {
    match cmd {
        "keygen" => {
            let path = a.positional.first().map(String::as_str).or(a.all("--out").last().copied()).ok_or("give the private key file")?;
            uno_ticket::keygen(&PathBuf::from(path))
        }
        "pubkey" => Ok(uno_ticket::load_key(&PathBuf::from(a.one("--key")?))?.public().to_bytes_hex()),
        "issue" => {
            let key = uno_ticket::load_key(&PathBuf::from(a.one("--key")?))?;
            uno_ticket::issue(&key, a.one("--user")?, a.one("--app")?, &a.all("--space"), &a.all("--right"), a.one("--expires")?)
        }
        "attenuate" => {
            let until = match a.all("--ttl").last() {
                Some(t) => Some(uno_ticket::now_s() + t.parse::<u64>().map_err(|_| "--ttl wants seconds")?),
                None => None,
            };
            if until.is_none() && !a.flag("--read-only") {
                return Err("nothing to narrow: give --read-only and/or --ttl".into());
            }
            uno_ticket::attenuate(&a.ticket()?, a.flag("--read-only"), until)
        }
        "inspect" => {
            let v = uno_ticket::inspect(&a.ticket()?, a.all("--pubkey").last().copied())?;
            Ok(serde_json::to_string_pretty(&v).unwrap_or_default())
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = raw.first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let result = Args::parse(&raw[1..]).and_then(|a| run(cmd, &a));
    match result {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("uno-ticket: {e}");
            ExitCode::FAILURE
        }
    }
}
