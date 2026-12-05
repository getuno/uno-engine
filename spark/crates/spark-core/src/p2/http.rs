// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `wasi:http/types` and `wasi:http/outgoing-handler`, buffered.
//!
//! - The incoming request is built from the gateway's typed head ([`ReqHead`]) and body.
//! - `response-outparam.set` records the response; its body is complete at `outgoing-body.finish`.
//!   The answer goes to the gateway when `handle` returns (an unfinished body is a crash, as an
//!   aborted stream would be).
//! - An outgoing request starts when both `outgoing-handler.handle` was called and its body is
//!   finished (or was never asked for): one [`HostCall::FetchStart`] through the gateway's fetch
//!   path, which checks it and sends it without waiting (docs/PARALLEL_FETCH_PLAN.md, option C).
//!   Its `future-incoming-response` is pending until `poll`/`block` collects the answer with
//!   [`HostCall::FetchWait`], so several requests (and other host calls) overlap. A gateway that
//!   does not know `FetchStart` answers `internal`: then this and every later request of the
//!   invocation runs at once as one [`HostCall::HttpFetch`] and is ready from then on, as before.
//!   A request that asks for a streamed answer (`x-uno-spark-stream`) always runs that way.
//!   Waiting for a response whose body is never finished cannot end: `poll` reports that as a
//!   guest bug instead of hanging.
//! - Fields follow Wasmtime's rules (token names stored lowercase, forbidden hop-by-hop names,
//!   immutable copies from `headers()`), plus: values must be UTF-8 (the gateway relays text) and
//!   one `fields` holds at most [`MAX_FIELD_ENTRIES`] entries / [`MAX_FIELDS_BYTES`] bytes.

use super::held::{Charge, Held};
use super::io::{InputStream, IoError, Pollable};
use super::wasi::http::{outgoing_handler, types as ht};
use super::{MAX_FIELD_ENTRIES, MAX_FIELDS_BYTES, tbl, trap};
use crate::host::Invocation;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use ht::{ErrorCode, HeaderError, Method, Scheme};
use spark_proto::{ErrCode, HostCall, HostReply, ReqHead, RespHead, head_from_bytes, head_to_bytes};
use wasmtime::component::Resource;

/// Hop-by-hop and proxy fields a guest may neither set nor see (Wasmtime's default list).
const FORBIDDEN: &[&str] =
    &["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "transfer-encoding", "upgrade", "host", "http2-settings"];

/// Methods the gateway's fetch accepts; others are refused before leaving the cell.
const FETCH_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// Host memory one field costs: its bytes plus the bookkeeping around them.
const FIELD_OVERHEAD: usize = 64;

/// The content of a `fields`.
#[derive(Clone, Default)]
struct FieldList {
    entries: Vec<(String, Vec<u8>)>,
    bytes: usize,
    mutable: bool,
}

/// `wasi:http/types.fields` (also `headers` and `trailers`): a field list charged to the
/// invocation's memory limit for as long as it exists (every copy is charged on its own).
pub struct Fields {
    list: FieldList,
    charge: Charge,
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= MAX_FIELDS_BYTES && n.bytes().all(is_tchar)
}

/// RFC 9110 field-value octets (as the `http` crate checks them), and UTF-8.
fn valid_value(v: &[u8]) -> bool {
    v.iter().all(|&b| b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80) && core::str::from_utf8(v).is_ok()
}

impl FieldList {
    fn cost(&self) -> usize {
        self.bytes + self.entries.len() * FIELD_OVERHEAD
    }

    fn check(name: &str, value: Option<&[u8]>) -> Result<String, HeaderError> {
        if !valid_name(name) || value.is_some_and(|v| !valid_value(v)) {
            return Err(HeaderError::InvalidSyntax);
        }
        let lower = name.to_ascii_lowercase();
        if FORBIDDEN.contains(&lower.as_str()) {
            return Err(HeaderError::Forbidden);
        }
        Ok(lower)
    }

    fn add(&mut self, name: String, value: Vec<u8>) -> Result<(), HeaderError> {
        let size = name.len() + value.len();
        if self.entries.len() >= MAX_FIELD_ENTRIES || self.bytes + size > MAX_FIELDS_BYTES {
            return Err(HeaderError::InvalidSyntax); // 0.2's header-error has no "too big"
        }
        self.bytes += size;
        self.entries.push((name, value));
        Ok(())
    }

    fn remove(&mut self, name: &str) {
        let mut bytes = self.bytes;
        self.entries.retain(|(n, v)| {
            let keep = n != name;
            if !keep {
                bytes -= n.len() + v.len();
            }
            keep
        });
        self.bytes = bytes;
    }

    /// From the gateway (incoming request, fetch response): forbidden and malformed fields are
    /// dropped, never shown to the guest; past the limits the rest is dropped too.
    fn from_host(list: Vec<(String, String)>) -> FieldList {
        let mut f = FieldList::default();
        for (n, v) in list {
            if let Ok(n) = FieldList::check(&n, Some(v.as_bytes()))
                && f.add(n, v.into_bytes()).is_err()
            {
                break;
            }
        }
        f
    }

    /// For the gateway: values were checked to be UTF-8 on the way in.
    fn to_host(&self) -> Vec<(String, String)> {
        self.entries.iter().map(|(n, v)| (n.clone(), String::from_utf8_lossy(v).into_owned())).collect()
    }

    fn frozen(mut self) -> FieldList {
        self.mutable = false;
        self
    }

    /// `content-length`: `Ok(None)` if absent; `Err` if repeated with different values or not a
    /// number (Wasmtime then refuses to hand out a body).
    fn content_length(&self) -> Result<Option<u64>, ()> {
        let mut found: Option<u64> = None;
        for (n, v) in &self.entries {
            if n == "content-length" {
                let x = core::str::from_utf8(v).ok().and_then(|s| s.trim().parse::<u64>().ok()).ok_or(())?;
                if found.is_some_and(|f| f != x) {
                    return Err(());
                }
                found = Some(x);
            }
        }
        Ok(found)
    }
}

/// Where the bytes of an `outgoing-body` go when it is finished.
#[derive(Clone, Copy)]
enum Owner {
    Request(u32),
    Response(u32),
    /// The request was handed to `outgoing-handler.handle`: run it on finish.
    Fetch(u32),
    /// The response was given to `response-outparam.set`.
    Answer,
    /// Its request/response was dropped.
    Orphan,
}

/// State of the body of an outgoing request or response.
pub(crate) enum Link {
    /// `body()` never called: empty.
    None,
    /// Being written (table rep of the `outgoing-body`).
    Open(u32),
    Done(Held),
    /// Dropped without `finish`: the message is incomplete.
    Dropped,
}

pub struct IncomingRequest {
    method: Method,
    scheme: Option<Scheme>,
    authority: Option<String>,
    path_with_query: Option<String>,
    headers: Fields,
    body: Option<Held>,
}

pub struct IncomingBody {
    data: Option<Held>,
}

pub struct FutureTrailers {
    taken: bool,
}

pub struct IncomingResponse {
    status: u16,
    headers: Fields,
    body: Option<Held>,
}

pub struct OutgoingRequest {
    method: Method,
    scheme: Option<Scheme>,
    authority: Option<String>,
    path_with_query: Option<String>,
    headers: Fields,
    body: Link,
}

pub struct OutgoingResponse {
    status: u16,
    headers: Fields,
    body: Link,
}

pub struct OutgoingBody {
    pub(crate) buf: Held,
    pub(crate) content_length: Option<u64>,
    stream_taken: bool,
    request: bool,
    owner: Owner,
}

impl OutgoingBody {
    pub(crate) fn size_error(&self, size: u64) -> ErrorCode {
        if self.request { ErrorCode::HttpRequestBodySize(Some(size)) } else { ErrorCode::HttpResponseBodySize(Some(size)) }
    }
}

#[derive(Clone, Copy, Default)]
pub struct RequestOptions {
    connect: Option<u64>,
    first_byte: Option<u64>,
    between: Option<u64>,
}

pub struct ResponseOutparam;

pub struct FutureIncomingResponse {
    state: Fut,
}

enum Fut {
    /// Body still being written (rep of the `outgoing-body`).
    Waiting { head: ReqHead, timeout_ms: Option<u64>, body: u32 },
    /// Started in the gateway ([`HostCall::FetchStart`]), answer not collected yet.
    Pending { id: u32 },
    Ready(Result<IncomingResponse, ErrorCode>),
    Consumed,
}

/// Request header that asks the gateway for a streamed answer (docs/STREAMING.md). Such a request
/// is run at once ([`HostCall::HttpFetch`]): the stream slot is per call and synchronous.
const STREAM_HEADER: &str = "x-uno-spark-stream";

/// Whether the gateway takes [`HostCall::FetchStart`] (one per invocation, learnt on first use).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) enum Async {
    /// Not tried yet: the first start keeps a copy of the body to fall back with.
    #[default]
    Unknown,
    Yes,
    /// An old gateway: every request runs at once ([`HostCall::HttpFetch`]).
    No,
}

/// What `response-outparam.set` got.
pub(crate) enum Answer {
    Response { head: RespHead, body: Link },
    Error(String),
}

fn method_from(s: &str) -> Method {
    match s {
        "GET" => Method::Get,
        "HEAD" => Method::Head,
        "POST" => Method::Post,
        "PUT" => Method::Put,
        "DELETE" => Method::Delete,
        "CONNECT" => Method::Connect,
        "OPTIONS" => Method::Options,
        "TRACE" => Method::Trace,
        "PATCH" => Method::Patch,
        other => Method::Other(other.to_string()),
    }
}

fn method_str(m: &Method) -> &str {
    match m {
        Method::Get => "GET",
        Method::Head => "HEAD",
        Method::Post => "POST",
        Method::Put => "PUT",
        Method::Delete => "DELETE",
        Method::Connect => "CONNECT",
        Method::Options => "OPTIONS",
        Method::Trace => "TRACE",
        Method::Patch => "PATCH",
        Method::Other(s) => s,
    }
}

fn scheme_from(s: &str) -> Scheme {
    match s {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        other => Scheme::Other(other.to_string()),
    }
}

/// `host[:port]` without userinfo, path or anything that could change the URL's meaning.
fn valid_authority(a: &str) -> bool {
    !a.is_empty() && a.len() <= 255 && a.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~:[]%!$&'()*+,;=".contains(&b))
}

/// Origin-form target: starts with `/` (or `?`, meaning `/` + query); no fragment, no spaces or
/// controls.
fn valid_path(p: &str) -> bool {
    p.len() <= 8192 && (p.starts_with('/') || p.starts_with('?')) && p.bytes().all(|b| b > 0x20 && b != 0x7f && b != b'#')
}

/// `scheme://authority/path?query` from the gateway (trusted, but split defensively).
fn split_url(url: &str) -> (Option<Scheme>, Option<String>, Option<String>) {
    let Some((scheme, rest)) = url.split_once("://") else { return (None, None, Some(url.to_string())) };
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(cut);
    let path = match path {
        "" => "/".to_string(),
        p if p.starts_with('?') => format!("/{p}"),
        p => p.to_string(),
    };
    (Some(scheme_from(scheme)), Some(authority.to_string()), Some(path))
}

/// Gateway refusal → the closest `wasi:http` error code.
fn fetch_error(e: ErrCode) -> ErrorCode {
    match e {
        ErrCode::Denied => ErrorCode::HttpRequestDenied,
        ErrCode::Timeout => ErrorCode::HttpResponseTimeout,
        ErrCode::Unavailable => ErrorCode::DestinationUnavailable,
        ErrCode::TooLarge => ErrorCode::HttpResponseBodySize(None),
        ErrCode::BadArg => ErrorCode::HttpRequestUriInvalid,
        // `spark: limit` starts the text on purpose: the Python SDK turns it into the code `limit`.
        ErrCode::Limit => ErrorCode::InternalError(Some("spark: limit of the plan reached (subrequests per call, or requests at once)".to_string())),
        other => ErrorCode::InternalError(Some(format!("spark: {other:?}"))),
    }
}

/// Host memory for fields ran out: the invocation ends (`oom`). Header fields are bounded per
/// `fields`, so only a guest piling up thousands of copies gets here.
fn fields_oom() -> wasmtime::Error {
    trap("the plan's memory limit is reached (header fields held by the host count with the instance's memory)")
}

impl Invocation {
    /// Charge a field list to the invocation; `None` past the memory limit.
    fn fields(&mut self, list: FieldList) -> Option<Fields> {
        if !self.reserve(list.cost()) {
            return None;
        }
        let mut charge = Charge::new(&self.p2.meter);
        charge.add(list.cost());
        Some(Fields { list, charge })
    }

    /// A charged copy of the fields of resource `f` (`headers()` hands out copies).
    fn copy_fields(&mut self, list: FieldList) -> wasmtime::Result<Resource<Fields>> {
        let f = self.fields(list).ok_or_else(fields_oom)?;
        self.push(f)
    }

    /// Replace the content of a mutable `fields`, charging the difference.
    fn update_fields(&mut self, f: &Resource<Fields>, change: impl FnOnce(&mut FieldList) -> Result<(), HeaderError>) -> wasmtime::Result<Result<(), HeaderError>> {
        let cur = self.get(f)?;
        if !cur.list.mutable {
            return Ok(Err(HeaderError::Immutable));
        }
        let mut next = cur.list.clone();
        if let Err(e) = change(&mut next) {
            return Ok(Err(e));
        }
        let (old, new) = (cur.list.cost(), next.cost());
        if new > old && !self.reserve(new - old) {
            return Err(fields_oom());
        }
        let cur = self.get_mut(f)?;
        if new > old {
            cur.charge.add(new - old);
        } else {
            cur.charge.sub(old - new);
        }
        cur.list = next;
        Ok(Ok(()))
    }

    /// The incoming request and its response slot, from the gateway's head and body.
    pub(crate) fn incoming(&mut self) -> wasmtime::Result<(Resource<IncomingRequest>, Resource<ResponseOutparam>)> {
        let head: ReqHead = head_from_bytes(&self.req.head).ok_or_else(|| trap("malformed request head from the gateway"))?;
        let body = core::mem::take(&mut self.req.body);
        let (scheme, authority, path_with_query) = split_url(&head.url);
        let headers = self.fields(FieldList::from_host(head.headers).frozen()).ok_or_else(fields_oom)?;
        let body = self.hold(body).ok_or_else(|| trap("the request body does not fit the plan's memory limit"))?;
        let req = IncomingRequest { method: method_from(&head.method), scheme, authority, path_with_query, headers, body: Some(body) };
        Ok((self.push(req)?, self.push(ResponseOutparam)?))
    }

    /// After `handle`: `Ok(true)` with `self.response` set, `Ok(false)` if never answered,
    /// `Err` for an answer that cannot be sent.
    pub(crate) fn finish_answer(&mut self) -> Result<bool, String> {
        match self.p2.answer.take() {
            None => Ok(false),
            Some(Answer::Error(e)) => Err(format!("the handler answered with error-code {e}")),
            Some(Answer::Response { head, body }) => {
                let body = match body {
                    Link::None => Vec::new(),
                    Link::Done(b) => b.into_vec(),
                    Link::Open(_) => return Err("response body not finished (outgoing-body.finish was not called)".to_string()),
                    Link::Dropped => return Err("response body dropped before outgoing-body.finish".to_string()),
                };
                self.response = Some((head_to_bytes(&head), body));
                Ok(true)
            }
        }
    }

    pub(crate) fn response_ready(&mut self, rep: u32) -> wasmtime::Result<bool> {
        Ok(!matches!(self.get(&Resource::<FutureIncomingResponse>::new_borrow(rep))?.state, Fut::Waiting { .. } | Fut::Pending { .. }))
    }

    /// The gateway's id of a started request whose answer is not collected yet.
    pub(crate) fn response_pending(&mut self, rep: u32) -> wasmtime::Result<Option<u32>> {
        Ok(match self.get(&Resource::<FutureIncomingResponse>::new_borrow(rep))?.state {
            Fut::Pending { id } => Some(id),
            _ => None,
        })
    }

    /// The answer of started request `rep` arrived ([`HostReply::FetchDone`]): it is ready now.
    pub(crate) fn response_done(&mut self, rep: u32, result: Result<(RespHead, Vec<u8>), ErrCode>) -> wasmtime::Result<()> {
        let r = match result {
            Ok((head, body)) => self.response(head, body),
            Err(e) => Err(fetch_error(e)),
        };
        self.get_mut(&Resource::<FutureIncomingResponse>::new_borrow(rep))?.state = Fut::Ready(r);
        Ok(())
    }

    /// A gateway answer for the guest. It stays here until the guest reads it: charged like
    /// everything else.
    fn response(&mut self, head: RespHead, body: Vec<u8>) -> Result<IncomingResponse, ErrorCode> {
        let oom = || ErrorCode::InternalError(Some("spark: the response does not fit the plan's memory limit".to_string()));
        let headers = self.fields(FieldList::from_host(head.headers).frozen()).ok_or_else(oom)?;
        let body = self.hold(body).ok_or_else(oom)?;
        Ok(IncomingResponse { status: head.status, headers, body: Some(body) })
    }

    fn fetch_now(&mut self, head: ReqHead, body: Vec<u8>, timeout_ms: Option<u64>) -> Result<IncomingResponse, ErrorCode> {
        match self.call(HostCall::HttpFetch { head, body, timeout_ms }) {
            Ok(HostReply::HttpResp { head, body }) => self.response(head, body),
            Ok(_) => Err(ErrorCode::InternalError(Some("spark: unexpected reply to fetch".to_string()))),
            Err(e) => Err(fetch_error(e)),
        }
    }

    /// Send a request whose body is complete. Started in the gateway and collected later by
    /// `poll`/`block` when the gateway can ([`Fut::Pending`]); run at once otherwise.
    fn fetch_start(&mut self, head: ReqHead, body: Held, timeout_ms: Option<u64>) -> Fut {
        let body = body.into_vec();
        let streamed = head.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(STREAM_HEADER));
        if streamed || self.p2.fetch_async == Async::No {
            return Fut::Ready(self.fetch_now(head, body, timeout_ms));
        }
        // Until the gateway has shown it takes `FetchStart`, keep what a fallback needs.
        let spare = (self.p2.fetch_async == Async::Unknown).then(|| (head.clone(), body.clone()));
        match self.call(HostCall::FetchStart { head, body, timeout_ms }) {
            Ok(HostReply::Int(id)) if (0..=u32::MAX as i64).contains(&id) => {
                self.p2.fetch_async = Async::Yes;
                Fut::Pending { id: id as u32 }
            }
            // A gateway that does not know the call (an old one) answers `internal`: run this
            // request and every later one the old way.
            Err(ErrCode::Internal) | Ok(_) if spare.is_some() => {
                self.p2.fetch_async = Async::No;
                let (head, body) = spare.expect("checked by the guard");
                Fut::Ready(self.fetch_now(head, body, timeout_ms))
            }
            Ok(_) => Fut::Ready(Err(ErrorCode::InternalError(Some("spark: unexpected reply to fetch".to_string())))),
            // A refusal (SSRF guard, the plan's limits, a bad URL): the guest's error.
            Err(e) => Fut::Ready(Err(fetch_error(e))),
        }
    }

    fn set_link(&mut self, owner: Owner, link: Link) -> wasmtime::Result<()> {
        match owner {
            Owner::Request(rep) => self.get_mut(&Resource::<OutgoingRequest>::new_borrow(rep))?.body = link,
            Owner::Response(rep) => self.get_mut(&Resource::<OutgoingResponse>::new_borrow(rep))?.body = link,
            Owner::Answer => {
                if let Some(Answer::Response { body, .. }) = &mut self.p2.answer {
                    *body = link;
                }
            }
            Owner::Fetch(rep) => {
                let fut = Resource::<FutureIncomingResponse>::new_borrow(rep);
                let state = core::mem::replace(&mut self.get_mut(&fut)?.state, Fut::Consumed);
                let new = match (state, link) {
                    (Fut::Waiting { head, timeout_ms, .. }, Link::Done(b)) => self.fetch_start(head, b, timeout_ms),
                    (Fut::Waiting { .. }, _) => {
                        Fut::Ready(Err(ErrorCode::InternalError(Some("request body dropped before outgoing-body.finish".to_string()))))
                    }
                    (other, _) => other,
                };
                self.get_mut(&fut)?.state = new;
            }
            Owner::Orphan => {}
        }
        Ok(())
    }

    fn set_owner(&mut self, body: u32, owner: Owner) -> wasmtime::Result<()> {
        self.get_mut(&Resource::<OutgoingBody>::new_borrow(body))?.owner = owner;
        Ok(())
    }

    fn new_body(&mut self, content_length: Result<Option<u64>, ()>, request: bool, owner: Owner) -> wasmtime::Result<Result<Resource<OutgoingBody>, ()>> {
        let Ok(content_length) = content_length else { return Ok(Err(())) };
        let buf = Held::new(&self.p2.meter, Vec::new());
        let b = OutgoingBody { buf, content_length, stream_taken: false, request, owner };
        Ok(Ok(self.push(b)?))
    }
}

impl ht::Host for Invocation {
    fn http_error_code(&mut self, e: Resource<IoError>) -> wasmtime::Result<Option<ErrorCode>> {
        Ok(self.get(&e)?.http.clone())
    }
}

impl ht::HostFields for Invocation {
    fn new(&mut self) -> wasmtime::Result<Resource<Fields>> {
        self.copy_fields(FieldList { mutable: true, ..FieldList::default() })
    }

    fn from_list(&mut self, entries: Vec<(String, Vec<u8>)>) -> wasmtime::Result<Result<Resource<Fields>, HeaderError>> {
        let mut f = FieldList { mutable: true, ..FieldList::default() };
        for (n, v) in entries {
            let n = match FieldList::check(&n, Some(&v)) {
                Ok(n) => n,
                Err(e) => return Ok(Err(e)),
            };
            if let Err(e) = f.add(n, v) {
                return Ok(Err(e));
            }
        }
        Ok(Ok(self.copy_fields(f)?))
    }

    fn get(&mut self, f: Resource<Fields>, name: String) -> wasmtime::Result<Vec<Vec<u8>>> {
        let name = name.to_ascii_lowercase();
        Ok(self.get(&f)?.list.entries.iter().filter(|(n, _)| *n == name).map(|(_, v)| v.clone()).collect())
    }

    fn has(&mut self, f: Resource<Fields>, name: String) -> wasmtime::Result<bool> {
        let name = name.to_ascii_lowercase();
        Ok(self.get(&f)?.list.entries.iter().any(|(n, _)| *n == name))
    }

    fn set(&mut self, f: Resource<Fields>, name: String, values: Vec<Vec<u8>>) -> wasmtime::Result<Result<(), HeaderError>> {
        self.update_fields(&f, |list| {
            let n = FieldList::check(&name, None)?;
            if values.iter().any(|v| !valid_value(v)) {
                return Err(HeaderError::InvalidSyntax);
            }
            list.remove(&n);
            for v in values {
                list.add(n.clone(), v)?;
            }
            Ok(())
        })
    }

    fn delete(&mut self, f: Resource<Fields>, name: String) -> wasmtime::Result<Result<(), HeaderError>> {
        self.update_fields(&f, |list| {
            let n = FieldList::check(&name, None)?;
            list.remove(&n);
            Ok(())
        })
    }

    fn append(&mut self, f: Resource<Fields>, name: String, value: Vec<u8>) -> wasmtime::Result<Result<(), HeaderError>> {
        self.update_fields(&f, |list| {
            let n = FieldList::check(&name, Some(&value))?;
            list.add(n, value)
        })
    }

    fn entries(&mut self, f: Resource<Fields>) -> wasmtime::Result<Vec<(String, Vec<u8>)>> {
        Ok(self.get(&f)?.list.entries.clone())
    }

    fn clone(&mut self, f: Resource<Fields>) -> wasmtime::Result<Resource<Fields>> {
        let mut c = self.get(&f)?.list.clone();
        c.mutable = true;
        self.copy_fields(c)
    }

    fn drop(&mut self, f: Resource<Fields>) -> wasmtime::Result<()> {
        self.delete(f).map(|_| ())
    }
}

impl ht::HostIncomingRequest for Invocation {
    fn method(&mut self, r: Resource<IncomingRequest>) -> wasmtime::Result<Method> {
        Ok(self.get(&r)?.method.clone())
    }

    fn path_with_query(&mut self, r: Resource<IncomingRequest>) -> wasmtime::Result<Option<String>> {
        Ok(self.get(&r)?.path_with_query.clone())
    }

    fn scheme(&mut self, r: Resource<IncomingRequest>) -> wasmtime::Result<Option<Scheme>> {
        Ok(self.get(&r)?.scheme.clone())
    }

    fn authority(&mut self, r: Resource<IncomingRequest>) -> wasmtime::Result<Option<String>> {
        Ok(self.get(&r)?.authority.clone())
    }

    fn headers(&mut self, r: Resource<IncomingRequest>) -> wasmtime::Result<Resource<Fields>> {
        let h = self.get(&r)?.headers.list.clone();
        self.copy_fields(h)
    }

    fn consume(&mut self, r: Resource<IncomingRequest>) -> wasmtime::Result<Result<Resource<IncomingBody>, ()>> {
        match self.get_mut(&r)?.body.take() {
            Some(data) => Ok(Ok(self.push(IncomingBody { data: Some(data) })?)),
            None => Ok(Err(())),
        }
    }

    fn drop(&mut self, r: Resource<IncomingRequest>) -> wasmtime::Result<()> {
        self.delete(r).map(|_| ())
    }
}

impl ht::HostIncomingBody for Invocation {
    fn stream(&mut self, b: Resource<IncomingBody>) -> wasmtime::Result<Result<Resource<InputStream>, ()>> {
        match self.get_mut(&b)?.data.take() {
            Some(data) => Ok(Ok(tbl(self.table().push_child(InputStream::owned(data), &b))?)),
            None => Ok(Err(())),
        }
    }

    fn finish(&mut self, b: Resource<IncomingBody>) -> wasmtime::Result<Resource<FutureTrailers>> {
        self.delete(b)?; // fails (trap) while its stream is alive, as in Wasmtime
        self.push(FutureTrailers { taken: false })
    }

    fn drop(&mut self, b: Resource<IncomingBody>) -> wasmtime::Result<()> {
        self.delete(b).map(|_| ())
    }
}

impl ht::HostFutureTrailers for Invocation {
    fn subscribe(&mut self, t: Resource<FutureTrailers>) -> wasmtime::Result<Resource<Pollable>> {
        tbl(self.table().push_child(Pollable::Ready, &t))
    }

    /// Bodies here never carry trailers.
    #[allow(clippy::type_complexity)]
    fn get(&mut self, t: Resource<FutureTrailers>) -> wasmtime::Result<Option<Result<Result<Option<Resource<Fields>>, ErrorCode>, ()>>> {
        let ft = self.get_mut(&t)?;
        if ft.taken {
            return Ok(Some(Err(())));
        }
        ft.taken = true;
        Ok(Some(Ok(Ok(None))))
    }

    fn drop(&mut self, t: Resource<FutureTrailers>) -> wasmtime::Result<()> {
        self.delete(t).map(|_| ())
    }
}

impl ht::HostIncomingResponse for Invocation {
    fn status(&mut self, r: Resource<IncomingResponse>) -> wasmtime::Result<u16> {
        Ok(self.get(&r)?.status)
    }

    fn headers(&mut self, r: Resource<IncomingResponse>) -> wasmtime::Result<Resource<Fields>> {
        let h = self.get(&r)?.headers.list.clone();
        self.copy_fields(h)
    }

    fn consume(&mut self, r: Resource<IncomingResponse>) -> wasmtime::Result<Result<Resource<IncomingBody>, ()>> {
        match self.get_mut(&r)?.body.take() {
            Some(data) => Ok(Ok(self.push(IncomingBody { data: Some(data) })?)),
            None => Ok(Err(())),
        }
    }

    fn drop(&mut self, r: Resource<IncomingResponse>) -> wasmtime::Result<()> {
        self.delete(r).map(|_| ())
    }
}

impl ht::HostOutgoingRequest for Invocation {
    fn new(&mut self, headers: Resource<Fields>) -> wasmtime::Result<Resource<OutgoingRequest>> {
        let mut headers = self.delete(headers)?;
        headers.list.mutable = false;
        self.push(OutgoingRequest { method: Method::Get, scheme: None, authority: None, path_with_query: None, headers, body: Link::None })
    }

    fn body(&mut self, r: Resource<OutgoingRequest>) -> wasmtime::Result<Result<Resource<OutgoingBody>, ()>> {
        let req = self.get(&r)?;
        if !matches!(req.body, Link::None) {
            return Ok(Err(()));
        }
        let cl = req.headers.list.content_length();
        let body = self.new_body(cl, true, Owner::Request(r.rep()))?;
        if let Ok(b) = &body {
            self.get_mut(&r)?.body = Link::Open(b.rep());
        }
        Ok(body)
    }

    fn method(&mut self, r: Resource<OutgoingRequest>) -> wasmtime::Result<Method> {
        Ok(self.get(&r)?.method.clone())
    }

    fn set_method(&mut self, r: Resource<OutgoingRequest>, m: Method) -> wasmtime::Result<Result<(), ()>> {
        if let Method::Other(s) = &m
            && (s.is_empty() || !s.bytes().all(is_tchar))
        {
            return Ok(Err(()));
        }
        self.get_mut(&r)?.method = m;
        Ok(Ok(()))
    }

    fn path_with_query(&mut self, r: Resource<OutgoingRequest>) -> wasmtime::Result<Option<String>> {
        Ok(self.get(&r)?.path_with_query.clone())
    }

    fn set_path_with_query(&mut self, r: Resource<OutgoingRequest>, p: Option<String>) -> wasmtime::Result<Result<(), ()>> {
        if p.as_deref().is_some_and(|p| !valid_path(p)) {
            return Ok(Err(()));
        }
        self.get_mut(&r)?.path_with_query = p;
        Ok(Ok(()))
    }

    fn scheme(&mut self, r: Resource<OutgoingRequest>) -> wasmtime::Result<Option<Scheme>> {
        Ok(self.get(&r)?.scheme.clone())
    }

    fn set_scheme(&mut self, r: Resource<OutgoingRequest>, s: Option<Scheme>) -> wasmtime::Result<Result<(), ()>> {
        if let Some(Scheme::Other(o)) = &s
            && !(o.bytes().next().is_some_and(|b| b.is_ascii_alphabetic()) && o.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)))
        {
            return Ok(Err(()));
        }
        self.get_mut(&r)?.scheme = s;
        Ok(Ok(()))
    }

    fn authority(&mut self, r: Resource<OutgoingRequest>) -> wasmtime::Result<Option<String>> {
        Ok(self.get(&r)?.authority.clone())
    }

    fn set_authority(&mut self, r: Resource<OutgoingRequest>, a: Option<String>) -> wasmtime::Result<Result<(), ()>> {
        if a.as_deref().is_some_and(|a| !valid_authority(a)) {
            return Ok(Err(()));
        }
        self.get_mut(&r)?.authority = a;
        Ok(Ok(()))
    }

    fn headers(&mut self, r: Resource<OutgoingRequest>) -> wasmtime::Result<Resource<Fields>> {
        let h = self.get(&r)?.headers.list.clone();
        self.copy_fields(h)
    }

    fn drop(&mut self, r: Resource<OutgoingRequest>) -> wasmtime::Result<()> {
        if let Link::Open(b) = self.delete(r)?.body {
            self.set_owner(b, Owner::Orphan)?;
        }
        Ok(())
    }
}

impl ht::HostRequestOptions for Invocation {
    fn new(&mut self) -> wasmtime::Result<Resource<RequestOptions>> {
        self.push(RequestOptions::default())
    }

    fn connect_timeout(&mut self, o: Resource<RequestOptions>) -> wasmtime::Result<Option<u64>> {
        Ok(self.get(&o)?.connect)
    }

    fn set_connect_timeout(&mut self, o: Resource<RequestOptions>, d: Option<u64>) -> wasmtime::Result<Result<(), ()>> {
        self.get_mut(&o)?.connect = d;
        Ok(Ok(()))
    }

    fn first_byte_timeout(&mut self, o: Resource<RequestOptions>) -> wasmtime::Result<Option<u64>> {
        Ok(self.get(&o)?.first_byte)
    }

    fn set_first_byte_timeout(&mut self, o: Resource<RequestOptions>, d: Option<u64>) -> wasmtime::Result<Result<(), ()>> {
        self.get_mut(&o)?.first_byte = d;
        Ok(Ok(()))
    }

    fn between_bytes_timeout(&mut self, o: Resource<RequestOptions>) -> wasmtime::Result<Option<u64>> {
        Ok(self.get(&o)?.between)
    }

    fn set_between_bytes_timeout(&mut self, o: Resource<RequestOptions>, d: Option<u64>) -> wasmtime::Result<Result<(), ()>> {
        self.get_mut(&o)?.between = d;
        Ok(Ok(()))
    }

    fn drop(&mut self, o: Resource<RequestOptions>) -> wasmtime::Result<()> {
        self.delete(o).map(|_| ())
    }
}

impl ht::HostResponseOutparam for Invocation {
    fn send_informational(&mut self, p: Resource<ResponseOutparam>, _status: u16, h: Resource<Fields>) -> wasmtime::Result<Result<(), ErrorCode>> {
        self.get(&p)?;
        self.delete(h)?;
        Ok(Err(ErrorCode::InternalError(Some("informational (1xx) responses are not supported".to_string()))))
    }

    fn set(&mut self, p: Resource<ResponseOutparam>, response: Result<Resource<OutgoingResponse>, ErrorCode>) -> wasmtime::Result<()> {
        self.delete(p)?;
        let answer = match response {
            Ok(r) => {
                let r = self.delete(r)?;
                if let Link::Open(b) = r.body {
                    self.set_owner(b, Owner::Answer)?;
                }
                Answer::Response { head: RespHead { status: r.status, headers: r.headers.list.to_host() }, body: r.body }
            }
            Err(e) => Answer::Error(format!("{e:?}")),
        };
        self.p2.answer = Some(answer);
        Ok(())
    }

    fn drop(&mut self, p: Resource<ResponseOutparam>) -> wasmtime::Result<()> {
        self.delete(p).map(|_| ())
    }
}

impl ht::HostOutgoingResponse for Invocation {
    fn new(&mut self, headers: Resource<Fields>) -> wasmtime::Result<Resource<OutgoingResponse>> {
        let mut headers = self.delete(headers)?;
        headers.list.mutable = false;
        self.push(OutgoingResponse { status: 200, headers, body: Link::None })
    }

    fn status_code(&mut self, r: Resource<OutgoingResponse>) -> wasmtime::Result<u16> {
        Ok(self.get(&r)?.status)
    }

    /// 100–599: what the gateway can relay.
    fn set_status_code(&mut self, r: Resource<OutgoingResponse>, status: u16) -> wasmtime::Result<Result<(), ()>> {
        if !(100..=599).contains(&status) {
            return Ok(Err(()));
        }
        self.get_mut(&r)?.status = status;
        Ok(Ok(()))
    }

    fn headers(&mut self, r: Resource<OutgoingResponse>) -> wasmtime::Result<Resource<Fields>> {
        let h = self.get(&r)?.headers.list.clone();
        self.copy_fields(h)
    }

    fn body(&mut self, r: Resource<OutgoingResponse>) -> wasmtime::Result<Result<Resource<OutgoingBody>, ()>> {
        let resp = self.get(&r)?;
        if !matches!(resp.body, Link::None) {
            return Ok(Err(()));
        }
        let cl = resp.headers.list.content_length();
        let body = self.new_body(cl, false, Owner::Response(r.rep()))?;
        if let Ok(b) = &body {
            self.get_mut(&r)?.body = Link::Open(b.rep());
        }
        Ok(body)
    }

    fn drop(&mut self, r: Resource<OutgoingResponse>) -> wasmtime::Result<()> {
        if let Link::Open(b) = self.delete(r)?.body {
            self.set_owner(b, Owner::Orphan)?;
        }
        Ok(())
    }
}

impl ht::HostOutgoingBody for Invocation {
    fn write(&mut self, b: Resource<OutgoingBody>) -> wasmtime::Result<Result<Resource<super::OutputStream>, ()>> {
        let body = self.get_mut(&b)?;
        if body.stream_taken {
            return Ok(Err(()));
        }
        body.stream_taken = true;
        let s = super::OutputStream::Body { body: b.rep(), closed: false };
        Ok(Ok(tbl(self.table().push_child(s, &b))?))
    }

    fn finish(&mut self, b: Resource<OutgoingBody>, trailers: Option<Resource<Fields>>) -> wasmtime::Result<Result<(), ErrorCode>> {
        let body = self.delete(b)?; // traps while its output stream is alive, as in Wasmtime
        let failure = if let Some(t) = trailers {
            self.delete(t)?;
            Some(ErrorCode::InternalError(Some("trailers are not supported".to_string())))
        } else {
            match body.content_length {
                Some(n) if n != body.buf.len() as u64 => Some(body.size_error(body.buf.len() as u64)),
                _ => None,
            }
        };
        match failure {
            Some(code) => {
                self.set_link(body.owner, Link::Dropped)?;
                Ok(Err(code))
            }
            None => {
                self.set_link(body.owner, Link::Done(body.buf))?;
                Ok(Ok(()))
            }
        }
    }

    fn drop(&mut self, b: Resource<OutgoingBody>) -> wasmtime::Result<()> {
        let body = self.delete(b)?;
        self.set_link(body.owner, Link::Dropped)
    }
}

impl ht::HostFutureIncomingResponse for Invocation {
    fn subscribe(&mut self, f: Resource<FutureIncomingResponse>) -> wasmtime::Result<Resource<Pollable>> {
        let p = Pollable::Response(f.rep());
        tbl(self.table().push_child(p, &f))
    }

    #[allow(clippy::type_complexity)]
    fn get(&mut self, f: Resource<FutureIncomingResponse>) -> wasmtime::Result<Option<Result<Result<Resource<IncomingResponse>, ErrorCode>, ()>>> {
        let fut = self.get_mut(&f)?;
        match &fut.state {
            Fut::Waiting { .. } | Fut::Pending { .. } => return Ok(None),
            Fut::Consumed => return Ok(Some(Err(()))),
            Fut::Ready(_) => {}
        }
        let Fut::Ready(r) = core::mem::replace(&mut fut.state, Fut::Consumed) else { unreachable!("checked above") };
        Ok(Some(Ok(match r {
            Ok(resp) => Ok(self.push(resp)?),
            Err(e) => Err(e),
        })))
    }

    fn drop(&mut self, f: Resource<FutureIncomingResponse>) -> wasmtime::Result<()> {
        match self.delete(f)?.state {
            Fut::Waiting { body, .. } => self.set_owner(body, Owner::Orphan)?,
            // Nobody will collect the answer: the gateway may forget it (whatever it answers).
            Fut::Pending { id } => {
                let _ = self.call(HostCall::FetchDrop { id });
            }
            _ => {}
        }
        Ok(())
    }
}

impl outgoing_handler::Host for Invocation {
    fn handle(
        &mut self,
        r: Resource<OutgoingRequest>,
        options: Option<Resource<RequestOptions>>,
    ) -> wasmtime::Result<Result<Resource<FutureIncomingResponse>, ErrorCode>> {
        let opts = match options {
            Some(o) => self.delete(o)?,
            None => RequestOptions::default(),
        };
        let req = self.delete(r)?;
        // A body still being written must not keep pointing at the request it no longer has.
        let orphan = |inv: &mut Invocation, link: &Link| match link {
            Link::Open(b) => inv.set_owner(*b, Owner::Orphan),
            _ => Ok(()),
        };
        let method = method_str(&req.method).to_string();
        if !FETCH_METHODS.contains(&method.as_str()) {
            orphan(self, &req.body)?;
            return Ok(Err(ErrorCode::HttpRequestMethodInvalid));
        }
        let scheme = match &req.scheme {
            None | Some(Scheme::Https) => "https",
            Some(Scheme::Http) => "http",
            Some(Scheme::Other(_)) => {
                orphan(self, &req.body)?;
                return Ok(Err(ErrorCode::HttpProtocolError));
            }
        };
        let Some(authority) = req.authority.as_deref().filter(|a| valid_authority(a)) else {
            orphan(self, &req.body)?;
            return Ok(Err(ErrorCode::HttpRequestUriInvalid));
        };
        let path = match req.path_with_query.as_deref() {
            None => "/".to_string(),
            Some(p) if p.starts_with('?') => format!("/{p}"),
            Some(p) => p.to_string(),
        };
        let head = ReqHead { method, url: format!("{scheme}://{authority}{path}"), headers: req.headers.list.to_host() };
        // connect + first byte bound the whole buffered exchange only when both are given.
        let timeout_ms = match (opts.connect, opts.first_byte) {
            (Some(c), Some(f)) => Some(c.saturating_add(f) / 1_000_000),
            _ => None,
        };
        let state = match req.body {
            Link::None => self.fetch_start(head, Held::new(&self.p2.meter, Vec::new()), timeout_ms),
            Link::Done(b) => self.fetch_start(head, b, timeout_ms),
            Link::Dropped => Fut::Ready(Err(ErrorCode::InternalError(Some("request body dropped before outgoing-body.finish".to_string())))),
            Link::Open(body) => Fut::Waiting { head, timeout_ms, body },
        };
        let waiting_body = match &state {
            Fut::Waiting { body, .. } => Some(*body),
            _ => None,
        };
        let fut = self.push(FutureIncomingResponse { state })?;
        if let Some(b) = waiting_body {
            self.set_owner(b, Owner::Fetch(fut.rep()))?;
        }
        Ok(Ok(fut))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_split() {
        let (s, a, p) = split_url("https://bot.spark.local/hook?x=1");
        assert!(matches!(s, Some(Scheme::Https)));
        assert_eq!(a.as_deref(), Some("bot.spark.local"));
        assert_eq!(p.as_deref(), Some("/hook?x=1"));
        let (_, a, p) = split_url("http://h:8080?q");
        assert_eq!((a.as_deref(), p.as_deref()), (Some("h:8080"), Some("/?q")));
        let (_, _, p) = split_url("http://h");
        assert_eq!(p.as_deref(), Some("/"));
    }

    #[test]
    fn fields_rules() {
        assert_eq!(FieldList::check("Content-Type", Some(b"text/plain")).ok().as_deref(), Some("content-type"));
        assert!(matches!(FieldList::check("bad name", Some(b"x")), Err(HeaderError::InvalidSyntax)));
        assert!(matches!(FieldList::check("x", Some(b"a\r\nb")), Err(HeaderError::InvalidSyntax)));
        assert!(matches!(FieldList::check("x", Some(&[0xff])), Err(HeaderError::InvalidSyntax)));
        assert!(matches!(FieldList::check("Host", Some(b"evil")), Err(HeaderError::Forbidden)));
        assert!(matches!(FieldList::check("Transfer-Encoding", None), Err(HeaderError::Forbidden)));
        let mut f = FieldList::default();
        for i in 0..MAX_FIELD_ENTRIES {
            assert!(f.add(format!("x-{i}"), b"v".to_vec()).is_ok());
        }
        assert!(f.add("one-more".to_string(), Vec::new()).is_err());
        let mut g = FieldList::default();
        assert!(g.add("big".to_string(), alloc::vec![b'a'; MAX_FIELDS_BYTES]).is_err());
        let h = FieldList::from_host(alloc::vec![("Host".into(), "a".into()), ("X-Ok".into(), "1".into()), ("bad\n".into(), "2".into())]);
        assert_eq!(h.entries, alloc::vec![("x-ok".to_string(), b"1".to_vec())]);
    }

    #[test]
    fn content_length() {
        let mut f = FieldList::default();
        assert_eq!(f.content_length(), Ok(None));
        f.add("content-length".into(), b"12".to_vec()).unwrap();
        assert_eq!(f.content_length(), Ok(Some(12)));
        f.add("content-length".into(), b"13".to_vec()).unwrap();
        assert_eq!(f.content_length(), Err(()));
    }

    #[test]
    fn authority_and_path() {
        assert!(valid_authority("api.telegram.org"));
        assert!(valid_authority("127.0.0.1:8080"));
        assert!(!valid_authority("user@host"));
        assert!(!valid_authority("host/x"));
        assert!(!valid_authority(""));
        assert!(valid_path("/a?b=c"));
        assert!(!valid_path("/a b"));
        assert!(!valid_path("a"));
        assert!(!valid_path("/a#frag"));
    }
}
