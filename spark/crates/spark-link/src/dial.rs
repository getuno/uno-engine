// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The initiator's keys and how a connection is made with them (`std` only; the gateway's side of
//! docs/CONTROL_CHANNEL.md §3.4–3.5).
//!
//! A gateway holds the control channel's keys — its own static key and the node's public key —
//! or the old shared key, or both while the node may still run an image from before the keys.
//! [`Dial::connect`] tries them in that order, each on a connection of its own (a node that does
//! not know the handshake closes without a byte, so the next one needs a new connection): `KK`
//! with each node key it was given, then `NNpsk0`. Every new connection starts with `KK` again,
//! so a node that comes back with a newer image is spoken to with the keys at once.
//!
//! The shared key is the way in for a node whose image has no keys yet, and for nothing else:
//!
//! - it is tried only when `KK` got no answer at all (the node closed, reset or stayed silent —
//!   what an image without the keys does). An answer that is there and does not authenticate is
//!   not what such an image sends: someone answers in the node's place, and the shared key —
//!   which that someone may hold — is not offered to them;
//! - once a `KK` session was made, this [`Dial`] takes nothing less from then on: the node has
//!   the keys, so silence to `KK` now means it is away or the path is cut, not an old image.
//! - the same across the gateway's lines and runs, with a [`KkSeen`] ([`Dial::remembering`]):
//!   the node keys that have answered `KK` — shared by the control line and the data line, kept
//!   in a file between runs of the gateway. A node key in it is never followed by the shared key
//!   (review 11.11: someone who floods the node's `KK` budget right after its boot made the
//!   line's `KK` fall silent, and a line or a gateway process that had not spoken `KK` yet went
//!   over to `NNpsk0`). A node put back onto an image from before the keys is reached again with
//!   the shared key once that file is removed (without a file: once the gateway is started anew).
//!
//! What is left while the shared key is configured: someone on the path who holds it and cuts
//! every `KK` attempt from the gateway's first start on (before the node has once answered `KK`
//! to it) gets the `NNpsk0` session — no worse than the link was before the keys. Every `NNpsk0` session is said aloud ([`Dial::warning`]); the
//! last step of the rollout takes the shared key away on both sides.
//!
//! Also here: the key files (64 hex digits, readable by their owner only) and the making of a new
//! key.

extern crate std;
use std::format;
use std::io::{self, Read, Write};
use std::string::{String, ToString};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::vec::Vec;

use crate::accept::{Hello2, hello2_parse};
use crate::kk::{self, StaticKey};
use crate::{Error, HELLO_LEN, Initiator, KEY_LEN, MSG2_LEN, Session};
use zeroize::Zeroize;

/// The gateway's own key file (64 hex digits, mode 600): made with `linkkey new`, never leaves
/// the gateway's machine.
pub const ENV_STATIC: &str = "SPARK_LINK_STATIC";
/// The node's public key (not a secret): 64 hex digits or a file with them; two, separated by a
/// comma, while the node's key is being changed.
pub const ENV_NODE_PUB: &str = "SPARK_LINK_NODE_PUB";
/// The old shared key's file. With the two above: the fallback for a node whose image has no keys
/// yet. Alone: the link as it was.
pub const ENV_SHARED: &str = "SPARK_LINK_KEY";

fn bad(e: Error) -> io::Error {
    let what = match e {
        Error::Auth => "the answer to the handshake does not authenticate (not the node whose key we hold)",
        Error::Format => "the answer to the handshake is not of this protocol",
        Error::Exhausted => "the link used up its record counter",
    };
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn invalid(m: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, m)
}

/// What one handshake is made with.
pub enum Auth<'a> {
    /// `NNpsk0` with the shared key.
    Shared(&'a [u8; KEY_LEN]),
    /// `KK`: our static key, the node's public key, the line dialled ([`kk::LINE_CONTROL`],
    /// [`kk::LINE_DATA`]).
    Keys { local: &'a StaticKey, node: &'a [u8; 32], line: u8 },
}

/// Both handshake messages over a blocking stream (which should have a read timeout). `raw`: 32
/// bytes from the OS generator, used once. Returns the session and the responder's hello. I/O
/// errors come back as they are: a responder that does not know the key closes without a byte
/// (`UnexpectedEof`) or lets the read time out.
pub fn handshake<S: Read + Write>(stream: &mut S, auth: &Auth, raw: [u8; 32], features: u8) -> io::Result<(Session, [u8; HELLO_LEN])> {
    let mut msg2 = [0u8; MSG2_LEN];
    match auth {
        Auth::Shared(psk) => {
            let (init, msg1) = Initiator::with_features(psk, raw, features).map_err(bad)?;
            stream.write_all(&msg1)?;
            stream.read_exact(&mut msg2)?;
            init.finish(&msg2).map_err(bad)
        }
        Auth::Keys { local, node, line } => {
            let (init, msg1) = kk::Initiator::new(local, node, local.mix_ephemeral(&raw), &kk::hello1(features, *line)).map_err(bad)?;
            stream.write_all(&msg1)?;
            stream.read_exact(&mut msg2)?;
            init.finish(&msg2).map_err(bad)
        }
    }
}

/// Which handshake made the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// The control channel's keys; `node`: which of the node keys we hold answered.
    Kk { node: usize },
    /// The old shared key.
    Nnpsk0,
}

impl core::fmt::Display for Via {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Via::Kk { node } => write!(f, "KK, node key {node}"),
            Via::Nnpsk0 => f.write_str("NNpsk0 (shared key)"),
        }
    }
}

/// A connection whose handshake is done. The first record is still to be sent (it is what makes
/// the node take the session): [`crate::client::Client::over`], [`crate::duplex::over`].
pub struct Dialled<S> {
    pub stream: S,
    pub session: Session,
    /// The responder's hello as it came (its boot id first).
    pub hello: [u8; HELLO_LEN],
    /// The same, read: the features the session uses, the gateway key the node matched.
    pub info: Hello2,
    pub via: Via,
}

/// The keys a gateway dials a node with.
pub struct Dial {
    keys: Option<(StaticKey, Vec<[u8; 32]>)>,
    shared: Option<[u8; KEY_LEN]>,
    /// The node key that answered last: tried first on the next connection.
    last: AtomicUsize,
    /// A `KK` session was made through this `Dial`: the node's image has the keys, and the shared
    /// key is not tried for it again.
    keyed: AtomicBool,
    /// The node keys that answered `KK` to any line of this gateway, in this run or before.
    seen: Option<Arc<KkSeen>>,
}

/// The node keys that have answered `KK` to this gateway (see the module's text): shared by its
/// [`Dial`]s, and — with a file — kept between its runs. The file holds the public keys, 64 hex
/// digits a line, written whole and renamed in place when a key is added.
pub struct KkSeen {
    file: Option<PathBuf>,
    keys: Mutex<Vec<[u8; 32]>>,
    /// The file was there and did not read: every key counts as seen (the shared key is not
    /// tried) until it is removed or a key is written into it anew.
    all: AtomicBool,
    warning: Option<String>,
}

impl KkSeen {
    /// Kept in this process only.
    pub fn in_memory() -> KkSeen {
        KkSeen { file: None, keys: Mutex::new(Vec::new()), all: AtomicBool::new(false), warning: None }
    }

    /// Kept in `file` (it need not be there yet). A file that does not read is not a reason to
    /// stop: every key counts as seen then, and [`KkSeen::warning`] says so.
    pub fn open(file: PathBuf) -> KkSeen {
        let (keys, warning) = match std::fs::read_to_string(&file) {
            Ok(text) => {
                let keys: Option<Vec<[u8; 32]>> = text.lines().map(str::trim).filter(|l| !l.is_empty()).map(crate::parse_key).collect();
                match keys {
                    Some(k) => (k, None),
                    None => (Vec::new(), Some(format!("{}: a line that is not a public key — the shared key (NNpsk0) is tried for no node until the file is removed", file.display()))),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (Vec::new(), None),
            Err(e) => (Vec::new(), Some(format!("{}: {e} — the shared key (NNpsk0) is tried for no node until it reads", file.display()))),
        };
        KkSeen { all: AtomicBool::new(warning.is_some()), file: Some(file), keys: Mutex::new(keys), warning }
    }

    /// What is wrong with the file, for the log at start.
    pub fn warning(&self) -> Option<&str> {
        self.warning.as_deref()
    }

    /// Has one of `nodes` answered `KK`?
    pub fn knows_any(&self, nodes: &[[u8; 32]]) -> bool {
        self.all.load(Ordering::Acquire) || self.keys.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|k| nodes.contains(k))
    }

    /// `node` answered `KK`. Kept in memory whatever becomes of the file; a file that cannot be
    /// written is said in the log (the next run of the gateway would not know).
    fn note(&self, node: &[u8; 32]) {
        let mut keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        if keys.contains(node) {
            return;
        }
        keys.push(*node);
        let Some(file) = &self.file else { return };
        let text: String = keys.iter().map(|k| format!("{}\n", hex(k))).collect();
        let tmp = file.with_extension("tmp");
        let r = (|| {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, file)
        })();
        match r {
            Ok(()) => self.all.store(false, Ordering::Release),
            Err(e) => std::eprintln!("[spark-link] {}: {e} — that the node answered KK is not kept for the next run of the gateway", file.display()),
        }
    }
}

impl Drop for Dial {
    fn drop(&mut self) {
        if let Some(k) = self.shared.as_mut() {
            k.zeroize();
        }
    }
}

impl Dial {
    /// The link as it was: the shared key only.
    pub fn shared(key: [u8; KEY_LEN]) -> Dial {
        Dial { keys: None, shared: Some(key), last: AtomicUsize::new(0), keyed: AtomicBool::new(false), seen: None }
    }

    /// The control channel's keys: ours and the node's public key(s) (at most [`kk::MAX_PEERS`]
    /// are used); `shared`: the old key as a fallback, while the node's image may have no keys.
    pub fn keys(local: StaticKey, nodes: Vec<[u8; 32]>, shared: Option<[u8; KEY_LEN]>) -> Dial {
        Dial { keys: Some((local, nodes)), shared, last: AtomicUsize::new(0), keyed: AtomicBool::new(false), seen: None }
    }

    /// From the process environment: [`ENV_STATIC`] with [`ENV_NODE_PUB`], and/or [`ENV_SHARED`].
    pub fn from_env() -> io::Result<Dial> {
        Dial::from_vars(|name| std::env::var(name).ok().filter(|v| !v.is_empty()))
    }

    /// [`Dial::from_env`] with the variables given by `var`.
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> io::Result<Dial> {
        let shared = match var(ENV_SHARED) {
            Some(path) => Some(read_key_file(&path, "link key")?),
            None => None,
        };
        let keys = match (var(ENV_STATIC), var(ENV_NODE_PUB)) {
            (Some(path), Some(pubs)) => {
                let local = StaticKey::from_secret(read_key_file(&path, "the gateway's link key")?);
                let nodes = parse_pubs(&pubs)?;
                if nodes.contains(local.public()) {
                    return Err(invalid(format!("{ENV_NODE_PUB} holds the gateway's own public key: it must be the node's")));
                }
                // The shared key is what every machine of the installation holds; the gateway's
                // own key is what makes it this gateway and no other. One secret in both places
                // (the same file named twice, or a copy) would give every holder of the shared
                // key the gateway's identity. The node's image is refused the same at its build
                // (`netlog/netcfg.py`). Compared as keys, not as bytes: X25519 clamps a secret,
                // so files that differ in the clamped bits are still one key.
                if shared.is_some_and(|k| StaticKey::from_secret(k).public() == local.public()) {
                    return Err(invalid(format!("{ENV_STATIC} and {ENV_SHARED} hold the same key: the gateway's own key and the shared link key must be different files with different keys")));
                }
                Some((local, nodes))
            }
            (None, None) => None,
            (Some(_), None) => return Err(invalid(format!("{ENV_STATIC} needs {ENV_NODE_PUB}=<the node's public key>"))),
            (None, Some(_)) => return Err(invalid(format!("{ENV_NODE_PUB} needs {ENV_STATIC}=<the gateway's key file>"))),
        };
        if keys.is_none() && shared.is_none() {
            return Err(invalid(format!("a link: cell system needs {ENV_SHARED}=<key file>, or {ENV_STATIC}=<key file> with {ENV_NODE_PUB}=<the node's public key>")));
        }
        Ok(Dial { keys, shared, last: AtomicUsize::new(0), keyed: AtomicBool::new(false), seen: None })
    }

    /// Remember with `seen` which node keys answered `KK`, and take it into account (see the
    /// module's text): one [`KkSeen`] for all lines of a gateway.
    pub fn remembering(mut self, seen: Arc<KkSeen>) -> Dial {
        self.seen = Some(seen);
        self
    }

    /// Our public key, when we have keys: what the node's image must be built with.
    pub fn public(&self) -> Option<&[u8; 32]> {
        self.keys.as_ref().map(|(k, _)| k.public())
    }

    /// For the log line at start: what will be tried, in order.
    pub fn describe(&self) -> String {
        match (&self.keys, &self.shared) {
            (Some((_, nodes)), Some(_)) => format!("KK ({} node key{}), then NNpsk0 with the shared key", nodes.len().min(kk::MAX_PEERS), if nodes.len() == 1 { "" } else { "s" }),
            (Some((_, nodes)), None) => format!("KK only ({} node key{})", nodes.len().min(kk::MAX_PEERS), if nodes.len() == 1 { "" } else { "s" }),
            (None, _) => "NNpsk0 with the shared key".to_string(),
        }
    }

    /// What to say aloud about a session made over `via` (`None`: nothing — it was made with the
    /// keys). Every session over the shared key is worth a line in the log: with the keys held
    /// it is the fallback, which is either a node on an old image or somebody's doing.
    pub fn warning(&self, via: Via) -> Option<String> {
        match (via, &self.keys) {
            (Via::Kk { .. }, _) => None,
            (Via::Nnpsk0, Some(_)) => Some(format!(
                "WARNING: this session is over the shared key (NNpsk0) although the gateway holds the link's keys — the node did not answer KK: its image has no keys yet, or {ENV_NODE_PUB} is not its key"
            )),
            (Via::Nnpsk0, None) => Some(format!("WARNING: this session is over the shared key (NNpsk0): the link's keys are not configured ({ENV_STATIC}, {ENV_NODE_PUB})")),
        }
    }

    /// Connect and shake hands. `open` makes a connection to the node (with a read timeout for
    /// the handshake); it is called once per attempt. A `KK` attempt that fails is followed by
    /// the next node key. The shared key is tried after them only if no `KK` attempt was answered
    /// at all (closed, reset, silent) and no `KK` session was ever made through this `Dial` (see
    /// the module's text). A connection that cannot be opened ends the call (the node is not
    /// there: nothing to try). `line`, `features`: as in [`kk::hello1`].
    pub fn connect<S: Read + Write>(&self, mut open: impl FnMut() -> io::Result<S>, line: u8, features: u8) -> io::Result<Dialled<S>> {
        let silent = |e: &io::Error| matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe);
        let mut failed: Vec<(Via, io::Error)> = Vec::new();
        if let Some((local, nodes)) = &self.keys {
            let n = nodes.len().min(kk::MAX_PEERS);
            let first = self.last.load(Ordering::Relaxed);
            for node in (0..n).map(|i| (first + i) % n) {
                let mut stream = open()?;
                let raw = crate::duplex::random32()?;
                match handshake(&mut stream, &Auth::Keys { local, node: &nodes[node], line }, raw, features) {
                    Ok((session, hello)) => {
                        self.last.store(node, Ordering::Relaxed);
                        self.keyed.store(true, Ordering::Release);
                        if let Some(seen) = &self.seen {
                            seen.note(&nodes[node]);
                        }
                        return Ok(Dialled { stream, session, hello, info: hello2_parse(&hello, features), via: Via::Kk { node } });
                    }
                    Err(e) => failed.push((Via::Kk { node }, e)),
                }
            }
        }
        // Why the shared key is not tried although it is there.
        let barred = match &self.shared {
            None => None,
            Some(_) if failed.iter().any(|(_, e)| !silent(e)) => Some("; the shared key is not tried: KK was answered, and not by the node whose key we hold"),
            Some(_) if self.keyed.load(Ordering::Acquire) => Some("; the shared key is not tried: this node has answered KK before"),
            Some(_) if self.seen_before() => Some(
                "; the shared key is not tried: this node has answered KK before (to another line or run of this gateway; a node put back onto an image without the keys: remove the gateway's link-kk-seen file)",
            ),
            Some(_) => None,
        };
        if let Some(psk) = self.shared.as_ref().filter(|_| barred.is_none()) {
            let mut stream = open()?;
            let raw = crate::duplex::random32()?;
            match handshake(&mut stream, &Auth::Shared(psk), raw, features) {
                Ok((session, hello)) => return Ok(Dialled { stream, session, hello, info: hello2_parse(&hello, features), via: Via::Nnpsk0 }),
                Err(e) => failed.push((Via::Nnpsk0, e)),
            }
        }
        let kind = failed.last().map_or(io::ErrorKind::InvalidInput, |(_, e)| e.kind());
        let all_silent = failed.iter().all(|(_, e)| silent(e));
        let tried: Vec<String> = failed.iter().map(|(via, e)| if silent(e) { format!("{via}: no answer") } else { format!("{via}: {e}") }).collect();
        let hint = match (&self.keys, &self.shared) {
            _ if !all_silent => "",
            (None, _) => " (wrong link key, or not a cell system)",
            (Some(_), Some(_)) if barred.is_some() => " (the node is away, or the path to it is cut)",
            (Some(_), None) => " (the node does not hold this gateway's public key, or its image has no keys yet, or it is not a cell system)",
            (Some(_), Some(_)) => " (the node holds neither this gateway's public key nor the shared key, or it is not a cell system)",
        };
        Err(io::Error::new(kind, format!("the cell system did not answer the handshake{hint} [{}]{}", tried.join("; "), barred.unwrap_or(""))))
    }
}

impl Dial {
    /// One of our node keys is in the [`KkSeen`].
    fn seen_before(&self) -> bool {
        match (&self.keys, &self.seen) {
            (Some((_, nodes)), Some(seen)) => seen.knows_any(&nodes[..nodes.len().min(kk::MAX_PEERS)]),
            _ => false,
        }
    }
}

/// A key file: 64 hex digits, not readable by group or others. `what` names it in the error.
pub fn read_key_file(path: &str, what: &str) -> io::Result<[u8; KEY_LEN]> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| invalid(format!("{what} {path}: {e}")))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(invalid(format!("{what} {path} must not be readable by group or others (chmod 600)")));
    }
    let mut text = std::fs::read_to_string(path).map_err(|e| invalid(format!("{what} {path}: {e}")))?;
    let key = crate::parse_key(&text).ok_or_else(|| invalid(format!("{what} {path}: not 64 hex digits")));
    text.zeroize();
    key
}

/// Public keys as [`ENV_NODE_PUB`] gives them: items separated by commas, each 64 hex digits or
/// the path of a file that holds them (one key a line).
pub fn parse_pubs(text: &str) -> io::Result<Vec<[u8; 32]>> {
    let mut keys = Vec::new();
    for item in text.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        if let Some(k) = crate::parse_key(item) {
            keys.push(k);
            continue;
        }
        let file = std::fs::read_to_string(item).map_err(|e| invalid(format!("public key {item}: neither 64 hex digits nor a file ({e})")))?;
        let before = keys.len();
        for line in file.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            keys.push(crate::parse_key(line).ok_or_else(|| invalid(format!("public key file {item}: a line that is not 64 hex digits")))?);
        }
        if keys.len() == before {
            return Err(invalid(format!("public key file {item}: no key in it")));
        }
    }
    if keys.is_empty() {
        return Err(invalid("no public key given".to_string()));
    }
    if keys.len() > kk::MAX_PEERS {
        return Err(invalid(format!("{} public keys given: at most {} (the one in use and the next)", keys.len(), kk::MAX_PEERS)));
    }
    Ok(keys)
}

/// 64 hex digits.
pub fn hex(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

/// `linkkey new`: a new static key in a new file (mode 600; an existing file is never
/// overwritten). Returns the public key — the half to give to the other side.
pub fn new_key_file(path: &str) -> io::Result<[u8; 32]> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut secret = crate::duplex::random32()?;
    let key = StaticKey::from_secret(secret);
    let mut text = hex(&secret);
    secret.zeroize();
    text.push('\n');
    let made = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).and_then(|mut f| f.write_all(text.as_bytes()));
    text.zeroize();
    made.map_err(|e| io::Error::new(e.kind(), format!("link key {path}: {e}")))?;
    Ok(*key.public())
}

/// `linkkey pub`: the public key of a key file.
pub fn public_of(path: &str) -> io::Result<[u8; 32]> {
    Ok(*StaticKey::from_secret(read_key_file(path, "link key")?).public())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accept::{Accept, Proto, accept};
    use crate::client::Client;
    use crate::{FEAT_MUX, MSG1_LEN, REC_DATA, REC_PING, REC_PONG, RecordBuf};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::AtomicU32;
    use std::time::Duration;
    use std::vec;

    const BOOT: [u8; 8] = *b"boot0042";

    /// What a node's image holds.
    #[derive(Clone)]
    struct Image {
        node: Option<[u8; 32]>,
        gateways: Vec<[u8; 32]>,
        shared: Option<[u8; KEY_LEN]>,
    }

    /// A node as the broker is: 64 bytes in; a handshake it has no key for is closed without a
    /// byte; then records — pings answered, data echoed. Returns its address, the connections it
    /// took and the handshakes it answered (as `Proto`s, in order).
    fn node(image: Image, line: u8) -> (String, Arc<AtomicU32>, Arc<std::sync::Mutex<Vec<Proto>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let conns = Arc::new(AtomicU32::new(0));
        let answered = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (c2, a2) = (conns.clone(), answered.clone());
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                c2.fetch_add(1, Ordering::Relaxed);
                let (image, a2) = (image.clone(), a2.clone());
                std::thread::spawn(move || {
                    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut msg1 = [0u8; MSG1_LEN];
                    if s.read_exact(&mut msg1).is_err() {
                        return;
                    }
                    let key = image.node.map(StaticKey::from_secret);
                    let cfg = Accept { kk: key.as_ref().map(|k| (k, &image.gateways[..])), psk: image.shared.as_ref(), line, features: 0, boot_id: BOOT };
                    let Ok(a) = accept(&cfg, &msg1, &crate::duplex::random32().unwrap(), || true) else { return };
                    a2.lock().unwrap().push(a.proto);
                    s.write_all(&a.msg2).unwrap();
                    let (mut sess, mut rec, mut tmp, mut out) = (a.session, RecordBuf::new(), [0u8; 4096], Vec::new());
                    loop {
                        while rec.want() > 0 {
                            let want = rec.want().min(tmp.len());
                            match s.read(&mut tmp[..want]) {
                                Ok(n) if n > 0 => {
                                    rec.push(&tmp[..n]).unwrap();
                                }
                                _ => return,
                            }
                        }
                        let Ok((kind, data)) = sess.open(rec.body().unwrap()) else { return };
                        out.clear();
                        match kind {
                            REC_PING => sess.seal(REC_PONG, data, &mut out).unwrap(),
                            REC_DATA => sess.seal(REC_DATA, data, &mut out).unwrap(),
                            _ => {}
                        }
                        rec.clear();
                        if s.write_all(&out).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, conns, answered)
    }

    fn open(addr: &str) -> impl FnMut() -> io::Result<TcpStream> + '_ {
        move || {
            let s = TcpStream::connect(addr)?;
            s.set_read_timeout(Some(Duration::from_secs(5)))?;
            Ok(s)
        }
    }

    fn secret(n: u8) -> [u8; 32] {
        core::array::from_fn(|i| n.wrapping_mul(31).wrapping_add(i as u8))
    }

    fn public(n: u8) -> [u8; 32] {
        *StaticKey::from_secret(secret(n)).public()
    }

    const GW: u8 = 1;
    const NODE: u8 = 2;
    const SHARED: [u8; KEY_LEN] = [0x33; KEY_LEN];

    fn gateway(nodes: &[u8], shared: bool) -> Dial {
        Dial::keys(StaticKey::from_secret(secret(GW)), nodes.iter().map(|n| public(*n)).collect(), shared.then_some(SHARED))
    }

    /// The rollout, step by step (CONTROL_CHANNEL §3.4): every pair of old and new that is meant
    /// to work does, and says which handshake it used.
    #[test]
    fn old_and_new_gateways_and_images_meet_as_the_rollout_needs() {
        let old_image = Image { node: None, gateways: vec![], shared: Some(SHARED) };
        let both_image = Image { node: Some(secret(NODE)), gateways: vec![public(GW)], shared: Some(SHARED) };
        let keys_image = Image { node: Some(secret(NODE)), gateways: vec![public(GW)], shared: None };

        // Today: old gateway, old image.
        let (addr, conns, _) = node(old_image.clone(), kk::LINE_CONTROL);
        let d = Dial::shared(SHARED).connect(open(&addr), kk::LINE_CONTROL, 0).unwrap();
        assert_eq!((d.via, d.info.boot_id, conns.load(Ordering::Relaxed)), (Via::Nnpsk0, BOOT, 1));

        // Step 1: the node gets the image with the keys and the shared key. The old gateway goes on.
        let (addr, conns, answered) = node(both_image, kk::LINE_CONTROL);
        let d = Dial::shared(SHARED).connect(open(&addr), kk::LINE_CONTROL, 0).unwrap();
        assert_eq!(d.via, Via::Nnpsk0);
        // Step 2: the gateway gets its keys (and still has the shared one): KK, at the first attempt.
        let d = gateway(&[NODE], true).connect(open(&addr), kk::LINE_CONTROL, 0).unwrap();
        assert_eq!((d.via, d.info.boot_id, d.info.key_slot), (Via::Kk { node: 0 }, BOOT, 0));
        assert_eq!(conns.load(Ordering::Relaxed), 2);
        assert_eq!(*answered.lock().unwrap(), [Proto::Nnpsk0, Proto::Kk { key: 0 }]);

        // A gateway released before its node's image: KK gets no answer, the shared key does —
        // one more connection, no waiting.
        let (addr, conns, _) = node(old_image, kk::LINE_CONTROL);
        let t = std::time::Instant::now();
        let d = gateway(&[NODE], true).connect(open(&addr), kk::LINE_CONTROL, 0).unwrap();
        assert_eq!((d.via, conns.load(Ordering::Relaxed)), (Via::Nnpsk0, 2));
        assert!(t.elapsed() < Duration::from_secs(3), "the node closes at once: no timeout to sit out");

        // Step 3: the shared key is gone from both. An old gateway gets nothing.
        let (addr, _, answered) = node(keys_image, kk::LINE_CONTROL);
        let d = gateway(&[NODE], false).connect(open(&addr), kk::LINE_CONTROL, 0).unwrap();
        assert_eq!(d.via, Via::Kk { node: 0 });
        let e = Dial::shared(SHARED).connect(open(&addr), kk::LINE_CONTROL, 0).err().unwrap();
        assert!(e.to_string().contains("did not answer the handshake (wrong link key, or not a cell system)"), "{e}");
        assert_eq!(*answered.lock().unwrap(), [Proto::Kk { key: 0 }]);
    }

    #[test]
    fn a_gateway_the_node_does_not_know_and_a_node_the_gateway_does_not_know_get_nowhere() {
        let image = Image { node: Some(secret(NODE)), gateways: vec![public(GW)], shared: None };
        let (addr, conns, answered) = node(image, kk::LINE_CONTROL);
        // Another gateway's key: the node says nothing.
        let stranger = Dial::keys(StaticKey::from_secret(secret(9)), vec![public(NODE)], None);
        let e = stranger.connect(open(&addr), kk::LINE_CONTROL, 0).err().unwrap();
        assert!(e.to_string().contains("does not hold this gateway's public key"), "{e}");
        assert!(e.to_string().contains("KK, node key 0: no answer"), "{e}");
        // The right gateway dialling what it believes is another node (a wrong public key): the
        // node cannot open message 1 either — silence.
        let e = gateway(&[7], false).connect(open(&addr), kk::LINE_CONTROL, 0).err().unwrap();
        assert!(e.to_string().contains("no answer"), "{e}");
        // The right keys on the wrong line (the data link's handshake on the control port).
        let e = gateway(&[NODE], false).connect(open(&addr), kk::LINE_DATA, 0).err().unwrap();
        assert!(e.to_string().contains("no answer"), "{e}");
        assert!(answered.lock().unwrap().is_empty());
        assert_eq!(conns.load(Ordering::Relaxed), 3);

        // Someone who answers in the node's place without its key: the gateway does not take it.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let fake = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                let mut msg1 = [0u8; MSG1_LEN];
                s.read_exact(&mut msg1).unwrap();
                // a full KK answer — made with a key that is not the node's
                let impostor = StaticKey::from_secret(secret(66));
                let made = kk::Initiator::new(&impostor, &public(GW), secret(67), &[0; HELLO_LEN]).unwrap().1;
                s.write_all(&made).unwrap();
            }
        });
        let e = gateway(&[NODE], false).connect(open(&fake), kk::LINE_CONTROL, 0).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("does not authenticate (not the node whose key we hold)"), "{e}");
    }

    /// The shared key next to the keys is for a node whose image has none, and for nobody else.
    /// Someone on the path who holds the (stolen) shared key and answers `KK` with anything at
    /// all is not offered it; and a gateway that has once spoken `KK` with its node does not go
    /// back to the shared key when `KK` falls silent.
    #[test]
    fn the_shared_key_is_not_a_way_around_the_keys() {
        // In the node's place: an answer to the first message that is not the node's, and — for
        // whoever comes back with the shared key — a session over it.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let fake = l.local_addr().unwrap().to_string();
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let g2 = got.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                let mut msg1 = [0u8; MSG1_LEN];
                s.read_exact(&mut msg1).unwrap();
                let cfg = Accept { kk: None, psk: Some(&SHARED), line: kk::LINE_CONTROL, features: 0, boot_id: BOOT };
                match crate::accept::accept(&cfg, &msg1, &secret(70), || true) {
                    Ok(a) => {
                        g2.lock().unwrap().push("a session over the shared key");
                        s.write_all(&a.msg2).unwrap();
                    }
                    Err(_) => {
                        g2.lock().unwrap().push("KK, answered with something");
                        s.write_all(&[0x5a; MSG2_LEN]).unwrap();
                    }
                }
            }
        });
        let e = gateway(&[NODE], true).connect(open(&fake), kk::LINE_CONTROL, 0).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("the shared key is not tried: KK was answered"), "{e}");
        assert_eq!(*got.lock().unwrap(), ["KK, answered with something"]);
        // The shared key alone is what it always was (and is what the fake wanted).
        assert_eq!(Dial::shared(SHARED).connect(open(&fake), kk::LINE_CONTROL, 0).unwrap().via, Via::Nnpsk0);

        // A gateway that made a KK session, then finds only silence to KK where its node was
        // (here: an image without the keys at another address, which closes at once).
        let both_image = Image { node: Some(secret(NODE)), gateways: vec![public(GW)], shared: Some(SHARED) };
        let old_image = Image { node: None, gateways: vec![], shared: Some(SHARED) };
        let (keyed, _, _) = node(both_image, kk::LINE_CONTROL);
        let (old, conns, answered) = node(old_image, kk::LINE_CONTROL);
        let gw = gateway(&[NODE], true);
        assert_eq!(gw.warning(Via::Nnpsk0).is_some(), gw.warning(Via::Kk { node: 0 }).is_none());
        assert_eq!(gw.connect(open(&keyed), kk::LINE_CONTROL, 0).unwrap().via, Via::Kk { node: 0 });
        let e = gw.connect(open(&old), kk::LINE_CONTROL, 0).err().unwrap();
        assert!(e.to_string().contains("the shared key is not tried: this node has answered KK before"), "{e}");
        assert!(e.to_string().contains("the node is away, or the path to it is cut"), "{e}");
        assert_eq!((conns.load(Ordering::Relaxed), answered.lock().unwrap().len()), (1, 0));
        // A gateway started anew takes the old image as the rollout needs.
        assert_eq!(gateway(&[NODE], true).connect(open(&old), kk::LINE_CONTROL, 0).unwrap().via, Via::Nnpsk0);
    }

    /// Review 11.11 (LOW-4): the node's `KK` budget flooded right after its boot made `KK` fall
    /// silent for a line that had not spoken `KK` yet (the data line has a `Dial` of its own), or
    /// for a gateway started anew — and that line went over to the shared key. With one
    /// [`KkSeen`] for the lines, kept in a file, a node that has once answered `KK` is never
    /// offered the shared key again; a node that never did (an image from before the keys) is.
    #[test]
    fn a_node_that_answered_kk_once_is_not_offered_the_shared_key_by_another_line_or_run() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("spark-link-seen-{}-{:x}", std::process::id(), u64::from_le_bytes(crate::duplex::random32().unwrap()[..8].try_into().unwrap())));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("link-kk-seen");
        let both_image = Image { node: Some(secret(NODE)), gateways: vec![public(GW)], shared: Some(SHARED) };
        let old_image = Image { node: None, gateways: vec![], shared: Some(SHARED) };
        let (keyed, _, _) = node(both_image, kk::LINE_CONTROL);
        // «KK silent» where the node is: what the flood makes of it (here an image without the keys).
        let (silent, _, answered) = node(old_image.clone(), kk::LINE_DATA);

        // An image from before the keys is reached with the shared key, and nothing is written.
        let seen = Arc::new(KkSeen::open(file.clone()));
        let data = gateway(&[NODE], true).remembering(seen.clone());
        assert_eq!(data.connect(open(&silent), kk::LINE_DATA, 0).unwrap().via, Via::Nnpsk0);
        assert!(!file.exists());

        // The control line makes a KK session: the data line of the same gateway (a Dial that has
        // made none) no longer falls back.
        let control = gateway(&[NODE], true).remembering(seen.clone());
        assert_eq!(control.connect(open(&keyed), kk::LINE_CONTROL, 0).unwrap().via, Via::Kk { node: 0 });
        let data = gateway(&[NODE], true).remembering(seen.clone());
        let e = data.connect(open(&silent), kk::LINE_DATA, 0).err().unwrap();
        assert!(e.to_string().contains("the shared key is not tried: this node has answered KK before (to another line or run"), "{e}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("{}\n", hex(&public(NODE))));
        assert!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o077 == 0);

        // A gateway started anew with the file: neither line falls back.
        let seen = Arc::new(KkSeen::open(file.clone()));
        assert!(seen.warning().is_none());
        for line in [kk::LINE_CONTROL, kk::LINE_DATA] {
            let (silent, _, _) = node(old_image.clone(), line);
            assert!(gateway(&[NODE], true).remembering(seen.clone()).connect(open(&silent), line, 0).is_err());
        }
        // Another node key (another node) is not barred by it; nor is a gateway without the file.
        assert_eq!(gateway(&[7], true).remembering(seen.clone()).connect(open(&silent), kk::LINE_DATA, 0).unwrap().via, Via::Nnpsk0);
        assert_eq!(gateway(&[NODE], true).remembering(Arc::new(KkSeen::in_memory())).connect(open(&silent), kk::LINE_DATA, 0).unwrap().via, Via::Nnpsk0);
        // The node put back onto an old image on purpose: the file removed, the shared key again.
        std::fs::remove_file(&file).unwrap();
        assert_eq!(gateway(&[NODE], true).remembering(Arc::new(KkSeen::open(file.clone()))).connect(open(&silent), kk::LINE_DATA, 0).unwrap().via, Via::Nnpsk0);

        // A file that does not read: said, and the shared key is tried for nobody.
        std::fs::write(&file, "not a key\n").unwrap();
        let bad = Arc::new(KkSeen::open(file.clone()));
        assert!(bad.warning().is_some_and(|w| w.contains("not a public key")));
        assert!(gateway(&[NODE], true).remembering(bad.clone()).connect(open(&silent), kk::LINE_DATA, 0).is_err());
        // ... until a KK session writes it anew.
        assert_eq!(gateway(&[NODE], true).remembering(bad.clone()).connect(open(&keyed), kk::LINE_CONTROL, 0).unwrap().via, Via::Kk { node: 0 });
        assert!(Arc::new(KkSeen::open(file.clone())).warning().is_none());
        assert!(answered.lock().unwrap().iter().all(|p| *p == Proto::Nnpsk0));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The node's key is changed with a new image: the gateway is given the new public key next
    /// to the old one beforehand, finds the one that answers, and tries it first from then on.
    #[test]
    fn a_new_node_key_is_found_and_remembered() {
        const NEW_NODE: u8 = 5;
        let image = Image { node: Some(secret(NEW_NODE)), gateways: vec![public(GW)], shared: None };
        let (addr, conns, _) = node(image, kk::LINE_CONTROL);
        let gw = gateway(&[NODE, NEW_NODE], false);
        let d = gw.connect(open(&addr), kk::LINE_CONTROL, 0).unwrap();
        assert_eq!((d.via, conns.load(Ordering::Relaxed)), (Via::Kk { node: 1 }, 2));
        let d = gw.connect(open(&addr), kk::LINE_CONTROL, 0).unwrap();
        assert_eq!((d.via, conns.load(Ordering::Relaxed)), (Via::Kk { node: 1 }, 3), "the key that answered goes first");

        // The gateway's key is changed the other way round: the image holds the one in use and
        // the next; the node says which one a session was made with.
        const NEXT_GW: u8 = 6;
        let image = Image { node: Some(secret(NODE)), gateways: vec![public(GW), public(NEXT_GW)], shared: None };
        let (addr, _, answered) = node(image, kk::LINE_CONTROL);
        let d = gateway(&[NODE], false).connect(open(&addr), kk::LINE_CONTROL, 0).unwrap();
        assert_eq!(d.info.key_slot, 0);
        let next = Dial::keys(StaticKey::from_secret(secret(NEXT_GW)), vec![public(NODE)], None);
        let d = next.connect(open(&addr), kk::LINE_CONTROL, 0).unwrap();
        assert_eq!(d.info.key_slot, 1);
        assert_eq!(*answered.lock().unwrap(), [Proto::Kk { key: 0 }, Proto::Kk { key: 1 }]);
    }

    #[test]
    fn a_node_that_is_not_there_is_dialled_once() {
        let mut calls = 0;
        let e = gateway(&[NODE, 5], true)
            .connect(
                || -> io::Result<TcpStream> {
                    calls += 1;
                    Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
                },
                kk::LINE_CONTROL,
                0,
            )
            .err()
            .unwrap();
        assert_eq!((e.kind(), calls), (io::ErrorKind::ConnectionRefused, 1));
    }

    /// After the handshake the link is the one the gateway always had: the same client, the same
    /// records — whichever handshake made the session, on either line.
    #[test]
    fn the_client_and_the_two_halves_work_over_a_session_made_with_the_keys() {
        let image = Image { node: Some(secret(NODE)), gateways: vec![public(GW)], shared: Some(SHARED) };
        let (addr, _, _) = node(image.clone(), kk::LINE_CONTROL);
        for gw in [gateway(&[NODE], false), Dial::shared(SHARED)] {
            let d = gw.connect(open(&addr), kk::LINE_CONTROL, FEAT_MUX).unwrap();
            assert_eq!(d.info.features, 0, "this node offers no streams yet: none are used");
            let mut c = Client::over(d.stream, d.session, &d.hello).unwrap();
            assert_eq!(c.boot_id, BOOT);
            c.write_all(b"a frame, as before").unwrap();
            let mut back = [0u8; 18];
            c.read_exact(&mut back).unwrap();
            assert_eq!(&back, b"a frame, as before");
            c.probe(Duration::from_secs(2)).unwrap();
        }

        let (addr, _, _) = node(image, kk::LINE_DATA);
        let d = gateway(&[NODE], false).connect(open(&addr), kk::LINE_DATA, 0).unwrap();
        let (mut tx, mut rx) = crate::duplex::over(d.stream, d.session).unwrap();
        tx.write_all(b"GuardianReq").unwrap();
        let mut back = [0u8; 11];
        rx.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"GuardianReq");
    }

    /// The model's side: `duplex::accept_any` is a listener for both handshakes.
    #[test]
    fn the_two_halves_accept_either_handshake() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let srv = std::thread::spawn(move || {
            let key = StaticKey::from_secret(secret(NODE));
            let gws = [public(GW)];
            let cfg = Accept { kk: Some((&key, &gws)), psk: Some(&SHARED), line: kk::LINE_DATA, features: 0, boot_id: BOOT };
            let mut seen = Vec::new();
            for s in l.incoming().take(3) {
                let s = s.unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let Ok((mut tx, mut rx, proto)) = crate::duplex::accept_any(s, &cfg) else {
                    seen.push(None);
                    continue;
                };
                seen.push(Some(proto));
                let mut b = [0u8; 2];
                rx.read_exact(&mut b).unwrap();
                tx.write_all(&b).unwrap();
            }
            seen
        });
        for gw in [gateway(&[NODE], false), Dial::shared(SHARED)] {
            let d = gw.connect(open(&addr), kk::LINE_DATA, 0).unwrap();
            let (mut tx, mut rx) = crate::duplex::over(d.stream, d.session).unwrap();
            tx.write_all(b"hi").unwrap();
            let mut b = [0u8; 2];
            rx.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"hi");
        }
        assert!(Dial::shared([1; KEY_LEN]).connect(open(&addr), kk::LINE_DATA, 0).is_err());
        assert_eq!(srv.join().unwrap(), [Some(Proto::Kk { key: 0 }), Some(Proto::Nnpsk0), None]);
    }

    #[test]
    fn key_files_are_private_and_the_environment_is_read_strictly() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("spark-link-dial-{}-{:x}", std::process::id(), u64::from_le_bytes(crate::duplex::random32().unwrap()[..8].try_into().unwrap())));
        std::fs::create_dir(&dir).unwrap();
        let path = |n: &str| dir.join(n).to_str().unwrap().to_string();

        // linkkey new / pub
        let gw_pub = new_key_file(&path("gw.key")).unwrap();
        assert_eq!(std::fs::metadata(path("gw.key")).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(public_of(&path("gw.key")).unwrap(), gw_pub);
        assert_eq!(new_key_file(&path("gw.key")).err().unwrap().kind(), io::ErrorKind::AlreadyExists, "a key is never overwritten");
        let node_pub = new_key_file(&path("node.key")).unwrap();
        assert_ne!(gw_pub, node_pub);
        assert_eq!(hex(&gw_pub).len(), 64);
        assert_eq!(crate::parse_key(&hex(&gw_pub)), Some(gw_pub));

        // The image's build computes public keys in Python (`netlog/netcfg.py pub`): the same
        // secret must give the same key there — this is what that script prints for bytes 0..31.
        let counted = StaticKey::from_secret(core::array::from_fn(|i| i as u8));
        assert_eq!(hex(counted.public()), "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f");

        let vars = |v: &[(&str, String)]| {
            let v: Vec<(String, String)> = v.iter().map(|(k, x)| (k.to_string(), x.clone())).collect();
            Dial::from_vars(move |name| v.iter().find(|(k, _)| k == name).map(|(_, x)| x.clone()))
        };
        // The keys, the node's public key as hex or as a file; the shared key next to them or not.
        let d = vars(&[(ENV_STATIC, path("gw.key")), (ENV_NODE_PUB, hex(&node_pub))]).unwrap();
        assert_eq!((d.public(), d.describe().as_str()), (Some(&gw_pub), "KK only (1 node key)"));
        std::fs::write(path("node.pub"), format!("# the node's\n{}\n{}\n", hex(&node_pub), hex(&public(7)))).unwrap();
        std::fs::write(path("shared.key"), "33".repeat(32)).unwrap();
        std::fs::set_permissions(path("shared.key"), std::fs::Permissions::from_mode(0o600)).unwrap();
        let d = vars(&[(ENV_STATIC, path("gw.key")), (ENV_NODE_PUB, path("node.pub")), (ENV_SHARED, path("shared.key"))]).unwrap();
        assert_eq!(d.describe(), "KK (2 node keys), then NNpsk0 with the shared key");
        let d = vars(&[(ENV_SHARED, path("shared.key"))]).unwrap();
        assert_eq!((d.public(), d.describe().as_str()), (None, "NNpsk0 with the shared key"));

        // What is refused, and how it is said.
        let err = |v: &[(&str, String)]| vars(v).err().unwrap().to_string();
        assert!(err(&[]).contains("needs SPARK_LINK_KEY=<key file>, or SPARK_LINK_STATIC"));
        assert!(err(&[(ENV_STATIC, path("gw.key"))]).contains("SPARK_LINK_STATIC needs SPARK_LINK_NODE_PUB"));
        assert!(err(&[(ENV_NODE_PUB, hex(&node_pub))]).contains("SPARK_LINK_NODE_PUB needs SPARK_LINK_STATIC"));
        assert!(err(&[(ENV_STATIC, path("gw.key")), (ENV_NODE_PUB, hex(&gw_pub))]).contains("the gateway's own public key"));
        assert!(err(&[(ENV_STATIC, path("gw.key")), (ENV_NODE_PUB, "zz".into())]).contains("neither 64 hex digits nor a file"));
        // The gateway's own key is not the shared key: neither the same file named twice, nor
        // a copy, nor the same key written with other bits where X25519 does not look.
        let same = err(&[(ENV_STATIC, path("gw.key")), (ENV_NODE_PUB, hex(&node_pub)), (ENV_SHARED, path("gw.key"))]);
        assert!(same.contains("SPARK_LINK_STATIC and SPARK_LINK_KEY hold the same key") && same.contains("different files with different keys"), "{same}");
        let mut secret = crate::parse_key(std::fs::read_to_string(path("gw.key")).unwrap().trim()).unwrap();
        secret[0] ^= 1; // one of the three low bits X25519 clears
        std::fs::write(path("copy.key"), hex(&secret)).unwrap();
        std::fs::set_permissions(path("copy.key"), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(err(&[(ENV_STATIC, path("gw.key")), (ENV_NODE_PUB, hex(&node_pub)), (ENV_SHARED, path("copy.key"))]).contains("hold the same key"));
        let three = format!("{},{},{}", hex(&node_pub), hex(&public(7)), hex(&public(8)));
        assert!(err(&[(ENV_STATIC, path("gw.key")), (ENV_NODE_PUB, three)]).contains("at most 2"));
        std::fs::set_permissions(path("gw.key"), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(err(&[(ENV_STATIC, path("gw.key")), (ENV_NODE_PUB, hex(&node_pub))]).contains("must not be readable by group or others"));
        std::fs::write(path("short.key"), "abcd").unwrap();
        std::fs::set_permissions(path("short.key"), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(err(&[(ENV_SHARED, path("short.key"))]).contains("not 64 hex digits"));
        assert!(err(&[(ENV_SHARED, path("missing.key"))]).contains("missing.key"));

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
