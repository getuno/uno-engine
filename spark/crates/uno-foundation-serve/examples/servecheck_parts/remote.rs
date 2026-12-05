// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Stage B4 "the node over the network" (network servecheck and
//! load): servecheck against a node that is not netcheck's QEMU on this
//! host — the seL4 server at its public address, from a test gateway on another machine.
//!
//!   servecheck --remote HOST[:LINK]        or   SERVECHECK_NODE=HOST[:LINK]
//!
//! LINK (default 41500) is the broker's link port; the data link is LINK+1 (`SERVECHECK_DATA=HOST:PORT`
//! overrides, then `SPARK_CELL_DATA`), the node's entry HOST:443 (`SERVECHECK_EDGE=IP[:PORT]`, port 443 if
//! left out, overrides, then `SPARK_EDGE_ADDR`; `SERVECHECK_EDGE=none`: no edge parts). Without either
//! servecheck is what it was: netcheck's `--cell remote link:127.0.0.1:…`, `SPARK_CELL_DATA`, `SPARK_EDGE_ADDR`.
//!
//! What netcheck gives a local run, a remote one is given by the caller (scripts/stand/serve-remote.sh):
//! the link keys (`SPARK_LINK_KEY` and/or `SPARK_LINK_STATIC` + `SPARK_LINK_NODE_PUB`), the tickets,
//! `FND_OPRUN_*`, `SPARK_WASMTIME_CLI`; `SPARK_REPL_LOCAL` only for a node with a copy (its keeper on this
//! host: the copy goes through the data link's tunnel); `SERVECHECK_SERIAL`, a file the node's console is
//! written to (`hw/netlog.py … --follow > FILE`), for the stand steps that read the guardian's heap;
//! `CELLCHECK_DOMAIN` (the node's `SPARK_EDGE_DOMAIN`, if not spark.test) and `CELLCHECK_CA` (its certificate's
//! CA) for the edge client. `SERVECHECK_LABEL` (bare-metal, KVM, emulator) is required: every figure carries it.
//! First, TCP to each port (5 s): a closed firewall or a node that is not up says so at once, and the
//! connect time is the round trip to the node.
use super::die;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

pub struct Node {
    /// `link:HOST:PORT` — the invocation link (`SPARK_CELL`)
    pub cell: String,
    /// `link:HOST:PORT` — the data link (`SPARK_CELL_DATA`)
    pub data: String,
    /// `HOST:PORT` of the node's entry (HTTPS), if it has one
    pub edge: Option<String>,
}

fn var(k: &str) -> Option<String> {
    std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// `HOST[:PORT]` → (host, port or `default`); `[v6]:port` and a bare v6 address too.
fn split(hp: &str, default: u16) -> (String, u16) {
    if let Some(rest) = hp.strip_prefix('[') {
        if let Some((h, p)) = rest.split_once(']') {
            let port = p.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(default);
            return (format!("[{h}]"), port);
        }
    }
    match hp.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => match p.parse() {
            Ok(port) => (h.to_string(), port),
            Err(_) => die(format!("{hp:?}: want HOST[:PORT]")),
        },
        _ if hp.contains(':') => (format!("[{hp}]"), default),
        _ => (hp.to_string(), default),
    }
}

/// The node named by `--remote HOST[:LINK]` or `SERVECHECK_NODE`; `None`: the local mode (netcheck).
pub fn resolve(args: &[String]) -> Option<Node> {
    let named = args.iter().position(|a| a == "--remote").map(|i| args.get(i + 1).cloned().unwrap_or_else(|| die("--remote HOST[:LINK]"))).or_else(|| var("SERVECHECK_NODE"))?;
    let (host, link) = split(&named, 41500);
    let data = match var("SERVECHECK_DATA").or_else(|| var("SPARK_CELL_DATA")) {
        Some(d) => format!("link:{}", d.strip_prefix("link:").unwrap_or(&d)),
        None => format!("link:{host}:{}", link.checked_add(1).unwrap_or_else(|| die("the link port + 1 is the data link's"))),
    };
    let edge = match var("SERVECHECK_EDGE") {
        Some(e) if e == "none" => None,
        Some(e) => {
            let (h, p) = split(&e, 443);
            Some(format!("{h}:{p}"))
        }
        None => Some(var("SPARK_EDGE_ADDR").unwrap_or_else(|| format!("{host}:443"))),
    };
    Some(Node { cell: format!("link:{host}:{link}"), data, edge })
}

/// TCP to `hp` within 5 s: the connect time, or why not.
fn reach(hp: &str) -> Result<Duration, String> {
    let addrs: Vec<_> = hp.to_socket_addrs().map_err(|e| format!("{hp}: {e}"))?.collect();
    let mut last = format!("{hp}: no address");
    for a in addrs {
        let t = Instant::now();
        match TcpStream::connect_timeout(&a, Duration::from_secs(5)) {
            Ok(s) => {
                let took = t.elapsed();
                drop(s);
                return Ok(took);
            }
            Err(e) => last = format!("{a}: {e}"),
        }
    }
    Err(last)
}

/// What a remote run cannot go without, checked before the seed: the label, the link's keys, the ports.
pub fn preflight(n: &Node) {
    let Some(label) = var("SERVECHECK_LABEL") else {
        die("SERVECHECK_LABEL is required with a remote node: bare-metal, KVM or emulator — it labels every figure")
    };
    let file = |k: &str| var(k).filter(|f| std::path::Path::new(f).is_file());
    let shared = file("SPARK_LINK_KEY");
    let kk = file("SPARK_LINK_STATIC").zip(file("SPARK_LINK_NODE_PUB"));
    if shared.is_none() && kk.is_none() {
        die("a remote node needs the link's keys: SPARK_LINK_KEY=<shared key file> and/or SPARK_LINK_STATIC=<the gateway's KK key file> SPARK_LINK_NODE_PUB=<link-node.pub> (build/hw-nodisk/LINK)");
    }
    println!(
        "[servecheck] remote node ({label}): link {}, data {}, entry {}; keys: {}{}; keeper {}; console {}",
        n.cell,
        n.data,
        n.edge.as_deref().unwrap_or("none"),
        if kk.is_some() { "KK" } else { "" },
        if shared.is_some() { if kk.is_some() { " + shared" } else { "shared" } } else { "" },
        var("SPARK_REPL_LOCAL").unwrap_or_else(|| "none (a node without a copy)".into()),
        var("SERVECHECK_SERIAL").unwrap_or_else(|| "none".into()),
    );
    let mut ports = vec![("link", n.cell.trim_start_matches("link:").to_string()), ("data link", n.data.trim_start_matches("link:").to_string())];
    if let Some(e) = &n.edge {
        ports.push(("entry (HTTPS)", e.clone()));
    }
    for (what, hp) in ports {
        match reach(&hp) {
            Ok(t) => println!("[servecheck] remote node: {what} {hp} reachable, TCP connect {:.1} ms ({label})", t.as_secs_f64() * 1000.0),
            Err(e) => die(format!(
                "remote node: the {what} {hp} does not answer TCP in 5 s ({e}). Is the node up (console: «broker: listening»), \
                 and does its firewall let this host in (41500/41501 only from SPARK_HW_LINK_PEER, 443 from anywhere)?"
            )),
        }
    }
}
