// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! WebAssembly components on Spark: a WASI 0.2 host (`wasi:http/proxy` and what the JS and Python
//! toolchains link against) plus the Uno APIs `uno:spark/*` (docs/COMPONENTS.md, `wit/`).
//!
//! Same rules as the core-module path ([`crate::host`], [`crate::wasi`]), the same `no_std` code
//! for the native gateway and the seL4 PD:
//! - every outside effect is a [`HostCall`] executed by the gateway (`HostIo`); waiting there, in
//!   a sleep or in `poll` is I/O, not CPU; CPU, wall and memory limits are those of the core path;
//! - clocks, random and environment come from the invocation (gateway time quantized to 1 ms,
//!   ChaCha20 from the seed, public variables only); files are the read-only bundle;
//! - the incoming request is `wasi:http/incoming-handler.handle`, outgoing HTTP is
//!   `wasi:http/outgoing-handler` → [`HostCall::HttpFetch`] (SSRF guard, secret placeholders and
//!   subrequest limits in the gateway, exactly like `spark.fetch`);
//! - sockets and terminals are defined only to refuse (the toolchains import them
//!   unconditionally, as preview 1 did with `sock_*`); any other import is refused at deploy;
//! - everything a guest can make the host allocate is bounded: resources per invocation, body
//!   sizes, header counts and bytes, bytes per read, pollables per `poll`.
//!
//! Bodies are buffered: an outgoing request runs when its body is finished, the response is
//! handed to the gateway when `handle` returns (streaming: S2, as for core modules).

#[cfg(test)]
mod fetch_tests;
mod fs;
pub(crate) mod held;
mod http;
mod io;
mod net;
mod uno;

use crate::host::{Invocation, ended};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use spark_proto::{ErrCode, HostCall, HostReply, HostResult, Outcome};
use wasmtime::component::types::ComponentItem;
use wasmtime::component::{Component, HasSelf, Linker, Resource, ResourceTable};
use wasmtime::{Engine, Store};

pub use fs::{Descriptor, DirStream};
pub use http::{
    Fields, FutureIncomingResponse, FutureTrailers, IncomingBody, IncomingRequest, IncomingResponse, OutgoingBody, OutgoingRequest,
    OutgoingResponse, RequestOptions, ResponseOutparam,
};
pub use io::{InputStream, IoError, OutputStream, Pollable, Terminal};
pub use net::Network;

#[allow(clippy::all, missing_docs)]
pub mod bindings {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "uno:spark/host",
        imports: { default: trappable },
        with: {
            "wasi:io/error.error": super::IoError,
            "wasi:io/poll.pollable": super::Pollable,
            "wasi:io/streams.input-stream": super::InputStream,
            "wasi:io/streams.output-stream": super::OutputStream,
            "wasi:cli/terminal-input.terminal-input": super::Terminal,
            "wasi:cli/terminal-output.terminal-output": super::Terminal,
            "wasi:filesystem/types.descriptor": super::Descriptor,
            "wasi:filesystem/types.directory-entry-stream": super::DirStream,
            "wasi:sockets/network.network": super::Network,
            "wasi:sockets/tcp.tcp-socket": super::net::TcpSocket,
            "wasi:sockets/udp.udp-socket": super::net::UdpSocket,
            "wasi:sockets/udp.incoming-datagram-stream": super::net::IncomingDatagrams,
            "wasi:sockets/udp.outgoing-datagram-stream": super::net::OutgoingDatagrams,
            "wasi:sockets/ip-name-lookup.resolve-address-stream": super::net::ResolveStream,
            "wasi:http/types.fields": super::Fields,
            "wasi:http/types.incoming-request": super::IncomingRequest,
            "wasi:http/types.outgoing-request": super::OutgoingRequest,
            "wasi:http/types.request-options": super::RequestOptions,
            "wasi:http/types.response-outparam": super::ResponseOutparam,
            "wasi:http/types.incoming-response": super::IncomingResponse,
            "wasi:http/types.incoming-body": super::IncomingBody,
            "wasi:http/types.future-trailers": super::FutureTrailers,
            "wasi:http/types.outgoing-response": super::OutgoingResponse,
            "wasi:http/types.outgoing-body": super::OutgoingBody,
            "wasi:http/types.future-incoming-response": super::FutureIncomingResponse,
        },
    });
}

/// The WIT tree holds WASI 0.2.10 too (the guest world; StarlingMonkey exports 0.2.10), so the
/// generated modules carry versions. The host implements 0.2.12, which serves 0.2.0–0.2.12.
pub(crate) mod wasi {
    pub use super::bindings::wasi::{
        cli0_2_12 as cli, clocks0_2_12 as clocks, filesystem0_2_12 as filesystem, http0_2_12 as http, io0_2_12 as io,
        random0_2_12 as random, sockets0_2_12 as sockets,
    };
}

/// Resources one invocation may hold at once (streams, fields, descriptors, pollables...).
pub const MAX_RESOURCES: usize = 4096;
/// Outgoing request or response body (the tariff limit, 10 MB today, is checked by the gateway).
pub const MAX_BODY: usize = crate::host::MAX_ARG_BYTES;
/// Bytes one `read`/`blocking-read`/`read` of a file returns at most (a short read is legal).
pub const MAX_READ_CHUNK: u64 = 1 << 20;
/// What `check-write` permits per call.
pub const WRITE_BUDGET: u64 = 1 << 20;
/// Pollables per `poll` call.
pub const MAX_POLL: usize = 1024;
/// Entries and bytes (names + values) of one `fields`. The entries are the protocol's limit on a
/// list of pairs: a head with more headers is one no decoder takes (`spark_proto::MAX_PAIRS`).
pub const MAX_FIELD_ENTRIES: usize = spark_proto::MAX_PAIRS;
pub const MAX_FIELDS_BYTES: usize = 64 << 10;
/// `get-random-bytes` and friends per call.
pub const MAX_RANDOM: u64 = crate::host::MAX_ARG_BYTES as u64;

/// The export every Spark component provides (matched by semver: 0.2.0–0.2.12).
pub const HANDLER: &str = "wasi:http/incoming-handler@0.2.12";

/// Interfaces a component may import (any 0.2.x of WASI; `uno:spark` 0.1.x). Kept equal to the
/// `host` world in `wit/uno-spark.wit`; anything else is refused at deploy.
const PROVIDED: &[&str] = &[
    "wasi:io/error",
    "wasi:io/poll",
    "wasi:io/streams",
    "wasi:clocks/monotonic-clock",
    "wasi:clocks/wall-clock",
    "wasi:random/random",
    "wasi:random/insecure",
    "wasi:random/insecure-seed",
    "wasi:cli/environment",
    "wasi:cli/exit",
    "wasi:cli/stdin",
    "wasi:cli/stdout",
    "wasi:cli/stderr",
    "wasi:cli/terminal-input",
    "wasi:cli/terminal-output",
    "wasi:cli/terminal-stdin",
    "wasi:cli/terminal-stdout",
    "wasi:cli/terminal-stderr",
    "wasi:filesystem/types",
    "wasi:filesystem/preopens",
    "wasi:sockets/network",
    "wasi:sockets/instance-network",
    "wasi:sockets/tcp",
    "wasi:sockets/tcp-create-socket",
    "wasi:sockets/udp",
    "wasi:sockets/udp-create-socket",
    "wasi:sockets/ip-name-lookup",
    "wasi:http/types",
    "wasi:http/outgoing-handler",
    "uno:spark/types",
    "uno:spark/kv",
    "uno:spark/storage",
    "uno:spark/db",
    "uno:spark/ai",
    "uno:spark/space",
    "uno:spark/env",
    "uno:spark/secrets",
    "uno:spark/log",
];

/// Component state of one invocation (part of [`Invocation`]).
pub struct State {
    pub(crate) table: ResourceTable,
    /// What the guest gave `response-outparam.set`.
    pub(crate) answer: Option<http::Answer>,
    /// Bytes held for the guest outside linear memory (bodies, fields).
    pub(crate) meter: held::Meter,
    /// Whether the gateway starts requests without waiting ([`spark_proto::HostCall::FetchStart`]).
    pub(crate) fetch_async: http::Async,
}

impl State {
    pub(crate) fn new() -> State {
        let mut table = ResourceTable::new();
        table.set_max_capacity(MAX_RESOURCES);
        State { table, answer: None, meter: held::Meter::default(), fetch_async: http::Async::Unknown }
    }
}

/// A trap for the guest (the invocation ends with `Trap` and this text in the customer's log).
pub(crate) fn trap(msg: impl Into<String>) -> wasmtime::Error {
    wasmtime::format_err!("{}", msg.into())
}

/// Resource-table errors are guest bugs (stale or foreign handle, table full): trap, as Wasmtime's
/// own WASI does.
pub(crate) fn tbl<T>(r: Result<T, wasmtime::component::ResourceTableError>) -> wasmtime::Result<T> {
    r.map_err(|e| trap(format!("resource table: {e}")))
}

impl Invocation {
    pub(crate) fn table(&mut self) -> &mut ResourceTable {
        &mut self.p2.table
    }

    pub(crate) fn push<T: Send + 'static>(&mut self, v: T) -> wasmtime::Result<Resource<T>> {
        tbl(self.p2.table.push(v))
    }

    pub(crate) fn get<T: Send + 'static>(&mut self, r: &Resource<T>) -> wasmtime::Result<&T> {
        tbl(self.p2.table.get(r))
    }

    pub(crate) fn get_mut<T: Send + 'static>(&mut self, r: &Resource<T>) -> wasmtime::Result<&mut T> {
        tbl(self.p2.table.get_mut(r))
    }

    pub(crate) fn delete<T: Send + 'static>(&mut self, r: Resource<T>) -> wasmtime::Result<T> {
        tbl(self.p2.table.delete(r))
    }

    /// Room for `n` more host-held bytes within the tariff's memory limit (shared with the
    /// linear memories)? On refusal the invocation is marked as having hit the limit (`oom` if
    /// it then fails).
    pub(crate) fn reserve(&mut self, n: usize) -> bool {
        let total = self.mem_total.saturating_add(self.p2.meter.held()).saturating_add(n);
        if total as u64 > self.limits.mem_bytes {
            self.mem_denied = true;
            return false;
        }
        self.mem_peak = self.mem_peak.max(total);
        true
    }

    /// Take `data` into the host's keeping, or `None` past the memory limit.
    pub(crate) fn hold(&mut self, data: Vec<u8>) -> Option<held::Held> {
        if !self.reserve(data.len()) {
            return None;
        }
        Some(held::Held::new(&self.p2.meter, data))
    }

    /// A gateway call from component code: same accounting as ABI v1 (waiting is not CPU).
    pub(crate) fn call(&mut self, call: HostCall) -> HostResult {
        self.hostcall(call)
    }
}

/// `true` for an `Ok(Bytes)` reply that is valid UTF-8: the gateway's JSON is always UTF-8; if it
/// ever is not, the guest gets `internal` rather than a trap.
pub(crate) fn utf8(r: HostResult) -> Result<String, ErrCode> {
    match r? {
        HostReply::Bytes(b) => String::from_utf8(b).map_err(|_| ErrCode::Internal),
        _ => Err(ErrCode::Internal),
    }
}

/// Link every interface of the `host` world into `l` (once per engine).
pub(crate) fn define(l: &mut Linker<Invocation>) -> wasmtime::Result<()> {
    bindings::Host_::add_to_linker::<Invocation, HasSelf<Invocation>>(l, &Default::default(), |x| x)?;
    Ok(())
}

/// Split `ns:pkg/iface@ver` into (`ns:pkg/iface`, `ver`).
fn split_version(name: &str) -> (&str, Option<&str>) {
    match name.rsplit_once('@') {
        Some((n, v)) => (n, Some(v)),
        None => (name, None),
    }
}

/// `0.2.x` for WASI, `0.1.x` for `uno:spark`.
fn version_ok(iface: &str, ver: Option<&str>) -> bool {
    let want = if iface.starts_with("uno:spark/") { "0.1." } else { "0.2." };
    ver.and_then(|v| v.strip_prefix(want)).is_some_and(|patch| !patch.is_empty() && patch.bytes().all(|b| b.is_ascii_digit()))
}

/// Why an import cannot be satisfied, for the deploy error.
pub(crate) fn explain_import(name: &str) -> String {
    let (iface, _) = split_version(name);
    if PROVIDED.contains(&iface) {
        let want = if iface.starts_with("uno:spark/") { "0.1.x" } else { "0.2.x (0.2.0–0.2.12)" };
        return format!("imports `{name}`: Spark provides `{iface}` only as {want}");
    }
    let hint = match iface.split('/').next().unwrap_or("") {
        "wasi:sockets" => "no raw sockets in Spark: use fetch (wasi:http/outgoing-handler)",
        "wasi:keyvalue" | "wasi:blobstore" | "wasi:config" => "use the Uno APIs instead (uno:spark/kv, uno:spark/storage, uno:spark/env)",
        "wasi:clocks" | "wasi:random" | "wasi:cli" | "wasi:io" | "wasi:filesystem" | "wasi:http" => {
            "this WASI interface is not part of the Spark subset (docs/COMPONENTS.md)"
        }
        _ => "unknown interface (Spark provides WASI 0.2 for wasi:http/proxy and uno:spark, docs/COMPONENTS.md)",
    };
    format!("imports `{name}`: {hint}")
}

/// Deploy-time check of a component (the build service runs the same): every import must be an
/// interface Spark provides, and `wasi:http/incoming-handler` must be exported. Returns every
/// problem at once; signature mismatches are found by `instantiate_pre` afterwards.
pub(crate) fn check(engine: &Engine, c: &Component) -> Vec<String> {
    let mut problems = Vec::new();
    let ty = c.component_type();
    for (name, item) in ty.imports(engine) {
        match item.ty {
            ComponentItem::ComponentInstance(_) => {
                let (iface, ver) = split_version(name);
                if !(PROVIDED.contains(&iface) && version_ok(iface, ver)) {
                    problems.push(explain_import(name));
                }
            }
            ComponentItem::Resource(_) | ComponentItem::Type(_) => {
                problems.push(format!("imports type `{name}` at the top level: Spark provides interfaces only"))
            }
            _ => problems.push(format!("imports `{name}` directly (not through an interface): not provided by Spark")),
        }
    }
    if c.get_export_index(None, HANDLER).is_none() {
        problems.push(
            "does not export `wasi:http/incoming-handler@0.2.x` (the request handler): build against the world \
             `uno:spark/spark` (wit/uno-spark.wit)"
                .to_string(),
        );
    }
    problems
}

/// A component checked and linked at deploy.
pub struct Prepared {
    pub(crate) pre: bindings::Host_Pre<Invocation>,
    /// `uno:spark/loader.load` of a shared runtime (docs/SHARED_RUNTIME.md), if exported.
    loader: Option<wasmtime::component::ComponentExportIndex>,
}

/// The shared runtimes' loader interface (`wit/uno-spark.wit`): any 0.1.x.
const LOADER: &str = "uno:spark/loader@0.1.0";

/// `load: func()` of the loader interface, if the component exports it with that type.
fn loader_index(c: &Component) -> Result<Option<wasmtime::component::ComponentExportIndex>, String> {
    let Some((ComponentItem::ComponentInstance(_), iface)) = c.get_export(None, LOADER) else {
        return Ok(None);
    };
    match c.get_export(Some(&iface), "load") {
        Some((ComponentItem::ComponentFunc(f), idx)) if f.params().len() == 0 && f.results().len() == 0 => Ok(Some(idx)),
        _ => Err(format!("exports `{LOADER}` without `load: func()`")),
    }
}

pub(crate) fn prepare(engine: &Engine, linker: &Linker<Invocation>, c: &Component) -> Result<Prepared, String> {
    let problems = check(engine, c);
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    let pre = linker.instantiate_pre(c).map_err(|e| format!("{e:#}"))?;
    let pre = bindings::Host_Pre::new(pre).map_err(|e| format!("{e:#}"))?;
    let loader = loader_index(c)?;
    Ok(Prepared { pre, loader })
}

impl Prepared {
    /// A shared runtime (exports `uno:spark/loader`): the app's code comes from the bundle.
    pub fn is_shared_runtime(&self) -> bool {
        self.loader.is_some()
    }
}

/// Run one invocation of a prepared component: instantiate (not billed; under the start allowance,
/// not the tariff CPU limit), call
/// `wasi:http/incoming-handler.handle`, collect the answer. Returns the outcome and the
/// instantiation time; `error` gets the text for the customer's log.
///
/// A shared runtime's `uno:spark/loader.load` (the app's code read from the bundle and evaluated)
/// is part of the start-up: it runs before guest time begins, under the start allowance, and a
/// failure there is the app's crash (its error is in the log).
pub(crate) fn run(store: &mut Store<Invocation>, p: &Prepared, error: &mut Option<String>) -> (Outcome, u64) {
    let started = p.pre.instance_pre().instantiate(&mut *store).and_then(|i| {
        if let Some(idx) = &p.loader {
            let f = i.get_typed_func::<(), ()>(&mut *store, idx)?;
            f.call(&mut *store, ())?;
        }
        bindings::Host_::new(&mut *store, &i)
    });
    let host = match started {
        Ok(h) => h,
        Err(e) => {
            let what = if p.loader.is_some() { "load" } else { "instantiate" };
            let o = ended(store.data(), error, format!("{what}: {e:?}"));
            return (o, store.data_mut().begin_guest());
        }
    };
    let instantiate_us = store.data_mut().begin_guest();
    if store.data().probe_only {
        return (Outcome::NoResponse, instantiate_us);
    }
    let handles = store.data_mut().incoming();
    let r = match handles {
        Ok((req, out)) => host.wasi_http0_2_12_incoming_handler().call_handle(&mut *store, req, out),
        Err(e) => Err(e),
    };
    let inv = store.data_mut();
    let answered = inv.finish_answer();
    let outcome = match (r, answered) {
        (Ok(()), Ok(true)) => Outcome::Ok,
        (Ok(()), Ok(false)) => Outcome::NoResponse,
        (Ok(()), Err(msg)) => {
            *error = Some(msg);
            Outcome::Trap
        }
        (Err(e), _) => ended(store.data(), error, format!("{e:?}")),
    };
    (outcome, instantiate_us)
}
