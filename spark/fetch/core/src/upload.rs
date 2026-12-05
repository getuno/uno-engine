// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A cell's request whose body comes in parts (large bodies): the
//! manager passes the parts on as the cell sends them, the fetch PD hands each to the request's
//! connection and asks for the next only when it has sent nearly all of the last
//! ([`Fetcher::up_want`]) — a large body is never whole anywhere on the node.
//!
//! The call's secrets change the body's length, and `Content-Length` goes before the body. So a
//! request of a deploy with secrets is sent twice by the cell: the first time the PD only reads it
//! ([`BodyScan`]) — every placeholder of this call in it is checked as the gateway checks the whole
//! body before anything is sent (`NotFound`, `Denied`: refused, nothing went out) and its value's
//! length counted — then it asks for it all again ([`Want::Again`]) and sends it with the values in
//! place. A second time that differs from the first in length is cut off (`Why::BodyChanged`).
//! A deploy without secrets sends its body once: a placeholder of the call in it is refused all
//! the same (`NotFound`, as the gateway), but only when it comes — what went before is cut off.

use alloc::string::String;
use alloc::vec::Vec;
use spark_proto::{ErrCode, ReqHead};
use zeroize::Zeroize;

use crate::fetch::{Fetcher, Opts, Why};
use crate::secrets::{BodyScan, NONCE_LEN, Seg, Store, nonce_hex};

/// What a request body in parts needs from the manager now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want {
    /// the next part
    Next,
    /// the whole body again from its start (its placeholders are counted)
    Again,
    /// nothing yet (the request sends what it has)
    Wait,
    /// nothing more: the request is over, refused or redirected, or it has the whole body
    Stop,
}

enum Pass {
    /// the first time, with the call's secrets: read, checked and counted, not sent
    Count,
    /// counted: waiting for the body's start again
    Counted,
    /// the request is started and its body goes out as it comes
    Send,
}

struct Sec {
    deploy: u64,
    nonce: String,
    host: String,
    /// the head with this call's placeholders in place
    head: ReqHead,
    head_used: usize,
    scan: BodyScan,
    /// the body's bytes with the values in place, and the placeholders, as counted
    wire: usize,
    hits: usize,
    /// what went the second time
    sent: usize,
}

impl Drop for Sec {
    fn drop(&mut self) {
        if self.head_used > 0 {
            self.head.url.zeroize();
            for (_, v) in &mut self.head.headers {
                v.zeroize();
            }
        }
    }
}

/// One request body in parts in the fetch PD.
pub struct Upload {
    id: u64,
    raw_total: usize,
    /// the body's bytes of this pass so far
    got: usize,
    pass: Pass,
    timeout_ms: u64,
    opts: Opts,
    sec: Option<Sec>,
}

impl Upload {
    /// The start of request `id`: its head, the body's length (`raw_total`, as the cell sent it)
    /// and its first bytes. `sec`: the deploy and the call's nonce — the call's placeholders go in.
    /// A refusal is the request's answer (nothing was sent).
    #[allow(clippy::too_many_arguments)]
    pub fn begin(f: &mut Fetcher, store: &mut Store, id: u64, sec: Option<(u64, [u8; NONCE_LEN])>, head: &ReqHead, raw_total: usize, body0: &[u8], timeout_ms: u64, opts: Opts) -> Result<Upload, ErrCode> {
        if body0.len() > raw_total {
            return Err(ErrCode::BadArg);
        }
        let max_body = opts.max_body.unwrap_or(f.max_body());
        let mut up = Upload { id, raw_total, got: 0, pass: Pass::Send, timeout_ms, opts, sec: None };
        match sec {
            None => {
                f.start_up(id, head, body0, raw_total, raw_total, timeout_ms, &up.opts)?;
                up.got = body0.len();
            }
            Some((deploy, nonce)) => {
                // the URL, the headers, the body's length — refused before a byte of the body is read
                let p = store.prepare_head(deploy, &nonce, head, raw_total, max_body)?;
                f.precheck(&p.head, raw_total, timeout_ms, &up.opts)?;
                let host = url::Url::parse(&p.head.url).ok().and_then(|u| u.host_str().map(String::from)).unwrap_or_default();
                let n = nonce_hex(&nonce);
                let (h, used) = (p.head.clone(), p.used);
                drop(p);
                let none = store.of(deploy).is_empty();
                up.sec = Some(Sec { deploy, scan: BodyScan::new(&host, &n), nonce: n, host, head: h, head_used: used, wire: 0, hits: 0, sent: 0 });
                if none {
                    // a deploy without secrets: nothing to count, the body goes once — a
                    // placeholder of the call in it can only be refused (`NotFound`), and then
                    // the request is cut off where it is (`Why::NoSecret`)
                    let s = up.sec.as_mut().ok_or(ErrCode::Internal)?;
                    s.wire = raw_total;
                    f.start_up(id, &s.head, &[], raw_total, raw_total, timeout_ms, &up.opts)?;
                    up.pass = Pass::Send;
                } else {
                    up.pass = Pass::Count;
                }
                up.part(f, store, body0)?;
            }
        }
        Ok(up)
    }

    /// The request's number.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The next bytes of the body in this pass. `Err`: the request is refused (the first pass:
    /// a placeholder the gateway refuses) or cut off (the second: the body is not what was
    /// counted) — the caller ends it.
    pub fn part(&mut self, f: &mut Fetcher, store: &mut Store, data: &[u8]) -> Result<(), ErrCode> {
        if self.got + data.len() > self.raw_total {
            return Err(ErrCode::BadArg);
        }
        self.got += data.len();
        let last = self.got == self.raw_total;
        match self.pass {
            Pass::Counted => Err(ErrCode::BadArg),
            Pass::Count => {
                let s = self.sec.as_mut().ok_or(ErrCode::Internal)?;
                let (mut wire, mut hits) = (s.wire, s.hits);
                s.scan.step(store.of(s.deploy), data, last, &mut |seg| match seg {
                    Seg::Text(t) => wire += t.len(),
                    Seg::Secret(_, v) => {
                        wire += v.value.len();
                        hits += 1;
                    }
                })?;
                s.wire = wire;
                s.hits = hits;
                if last {
                    self.pass = Pass::Counted;
                }
                Ok(())
            }
            Pass::Send => {
                let Some(s) = self.sec.as_mut() else {
                    // gone (answered early, redirected): the rest is not wanted, nothing to do
                    f.feed(self.id, data);
                    return Ok(());
                };
                let mut out = Vec::with_capacity(data.len() + 128);
                let r = s.scan.step(store.of(s.deploy), data, last, &mut |seg| match seg {
                    Seg::Text(t) => out.extend_from_slice(t),
                    Seg::Secret(_, v) => out.extend_from_slice(&v.value),
                });
                let over = s.sent + out.len() > s.wire || (last && s.sent + out.len() != s.wire);
                s.sent += out.len();
                let fed = r.is_ok() && !over && (out.is_empty() || f.feed(self.id, &out));
                out.zeroize();
                // a placeholder it may not carry (the gateway's `NotFound`), or other than counted
                let bad = match r {
                    Err(ErrCode::NotFound) => Some((Why::NoSecret, ErrCode::NotFound)),
                    Err(_) => Some((Why::BodyChanged, ErrCode::Internal)),
                    Ok(()) if over => Some((Why::BodyChanged, ErrCode::Internal)),
                    Ok(()) => None,
                };
                if let Some((why, code)) = bad {
                    f.abort(self.id, why);
                    return Err(code);
                }
                let _ = fed; // a request that is over takes no more: `want` says stop
                Ok(())
            }
        }
    }

    /// The body's start again, after [`Want::Again`]: the request starts now, with
    /// `Content-Length` as counted, and its first bytes go.
    pub fn restart(&mut self, f: &mut Fetcher, store: &mut Store, body0: &[u8]) -> Result<(), ErrCode> {
        if !matches!(self.pass, Pass::Counted) {
            return Err(ErrCode::BadArg);
        }
        let s = self.sec.as_mut().ok_or(ErrCode::Internal)?;
        // a request that carries a secret follows no redirect (the gateway's rule)
        if s.head_used + s.hits > 0 {
            self.opts.no_redirects = true;
            store.stats.substituted += 1;
        }
        f.start_up(self.id, &s.head, &[], s.wire, self.raw_total, self.timeout_ms, &self.opts)?;
        s.scan = BodyScan::new(&s.host, &s.nonce);
        self.pass = Pass::Send;
        self.got = 0;
        self.part(f, store, body0)
    }

    /// What it needs now; `part`: the size of a part (the room asked of the budget).
    pub fn want(&self, f: &Fetcher, part: usize) -> Want {
        match self.pass {
            Pass::Count => Want::Next,
            Pass::Counted => Want::Again,
            Pass::Send => match f.up_want(self.id, part) {
                None => Want::Stop,
                Some(true) => Want::Next,
                Some(false) => Want::Wait,
            },
        }
    }

    /// The first pass is under way (the request is not started yet).
    pub fn counting(&self) -> bool {
        !matches!(self.pass, Pass::Send)
    }
}
