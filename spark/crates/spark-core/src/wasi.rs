// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! WASI preview 1 for Spark modules (docs/S1_DESIGN.md §4): what the standard libraries of Rust,
//! C (wasi-libc) and Go (wasip1) need to start and serve a request.
//!
//! - stdout/stderr → the Spark's log, one line = one entry (level 1 / 3), inside the per-invocation
//!   log budget; stdin is empty.
//! - Clocks come from the platform, never from the host OS: realtime = the gateway's wall clock at
//!   `INVOKE` + the cell's monotonic time since; both are quantized to [`CLOCK_RES_NS`] (§11).
//! - `random_get` = ChaCha20 keyed with the invocation seed ([`crate::chacha`]).
//! - Environment = the Spark's public variables (secrets never: they exist only behind
//!   `spark.env_get`); no arguments.
//! - Files = the deploy bundle ([`crate::vfs`]), read-only, preopened as `/` (fd 3). Anything that
//!   would create or modify a file → `EROFS`.
//! - `poll_oneoff` sleeps through [`crate::host::HostIo::wait`]: counted as waiting, not CPU, and never past
//!   the wall budget.
//! - Sockets → `ENOTSUP`, `proc_raise` → `ENOSYS`; `proc_exit` ends the invocation.
//!
//! Every function of `wasi_snapshot_preview1` is defined, so whatever a standard toolchain imports
//! links. Imports outside `wasi_snapshot_preview1` and `spark` are rejected at deploy by
//! `Runner::prepare`, with a message, instead of failing at the first request.

use crate::chacha::ChaCha20;
use crate::host::{Invocation, MAX_ARG_BYTES, MAX_LOG_BYTES};
use crate::vfs::{Bundle, FsError, MAX_PATH, NodeId, ROOT};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use spark_proto::Outcome;
use wasmtime::{Caller, Extern, Linker, Memory};

pub const MODULE: &str = "wasi_snapshot_preview1";

/// Granularity of both clocks. Coarse on purpose: without threads a guest cannot build a finer
/// timer, which takes the edge off Spectre-style probing between tenants of one runtime PD.
pub const CLOCK_RES_NS: u64 = 1_000_000;
/// Monotonic clock origin: never 0 (Go's runtime refuses a zero `nanotime`), and says nothing
/// about the machine's uptime.
pub(crate) const MONOTONIC_ORIGIN_NS: u64 = 1_000_000_000;
/// Open descriptors per invocation, stdio and the preopen included.
pub const MAX_FDS: usize = 128;
/// `iovec`s per read/write call (POSIX IOV_MAX).
const IOV_MAX: u32 = 1024;
/// Bytes per `fd_read`/`fd_pread` (a short read is legal) and per `random_get`.
const MAX_READ: usize = MAX_ARG_BYTES;
/// Subscriptions per `poll_oneoff`.
const MAX_SUBS: u32 = 1024;
/// A stdout/stderr line longer than this is logged in pieces.
pub const LINE_MAX: usize = 8 << 10;
/// Public environment of one invocation ("K=V\0" bytes).
pub const MAX_ENV_BYTES: usize = 64 << 10;

type Errno = u16;
const E_BADF: Errno = 8;
const E_EXIST: Errno = 20;
const E_FAULT: Errno = 21;
const E_ILSEQ: Errno = 25;
const E_INVAL: Errno = 28;
const E_ISDIR: Errno = 31;
const E_MFILE: Errno = 33;
const E_NAMETOOLONG: Errno = 37;
const E_NOENT: Errno = 44;
const E_NOSYS: Errno = 52;
const E_NOTDIR: Errno = 54;
const E_NOTSUP: Errno = 58;
const E_ROFS: Errno = 69;
const E_SPIPE: Errno = 70;
const E_NOTCAPABLE: Errno = 76;

const FT_CHAR_DEVICE: u8 = 2;
const FT_DIRECTORY: u8 = 3;
const FT_REGULAR: u8 = 4;

const R_FD_DATASYNC: u64 = 1 << 0;
const R_FD_READ: u64 = 1 << 1;
const R_FD_SEEK: u64 = 1 << 2;
const R_FD_SYNC: u64 = 1 << 4;
const R_FD_TELL: u64 = 1 << 5;
const R_FD_WRITE: u64 = 1 << 6;
const R_FD_ADVISE: u64 = 1 << 7;
const R_FD_ALLOCATE: u64 = 1 << 8;
const R_PATH_OPEN: u64 = 1 << 13;
const R_FD_READDIR: u64 = 1 << 14;
const R_PATH_READLINK: u64 = 1 << 15;
const R_PATH_FILESTAT_GET: u64 = 1 << 18;
const R_FD_FILESTAT_GET: u64 = 1 << 21;
const R_POLL_FD_READWRITE: u64 = 1 << 27;
const R_ALL: u64 = (1 << 30) - 1;
const RIGHTS_FILE: u64 = R_FD_READ | R_FD_SEEK | R_FD_TELL | R_FD_ADVISE | R_FD_FILESTAT_GET | R_FD_SYNC | R_FD_DATASYNC | R_POLL_FD_READWRITE;
const RIGHTS_DIR: u64 = R_PATH_OPEN | R_FD_READDIR | R_PATH_READLINK | R_PATH_FILESTAT_GET | R_FD_FILESTAT_GET;
/// Rights in `path_open` that mean "I want to write". Everything else a libc asks for "just in
/// case" (wasi-libc and Go request e.g. FD_FILESTAT_SET_TIMES even for O_RDONLY) is ignored.
const R_WRITE_INTENT: u64 = R_FD_WRITE | R_FD_ALLOCATE;

const O_CREAT: u32 = 1;
const O_DIRECTORY: u32 = 2;
const O_EXCL: u32 = 4;
const O_TRUNC: u32 = 8;
const FDFLAG_APPEND: u32 = 1;
const FDFLAG_NONBLOCK: u32 = 4;

pub(crate) const CLOCK_REALTIME: u32 = 0;
pub(crate) const CLOCK_MONOTONIC: u32 = 1;

enum Fd {
    Stdin,
    /// 0 = stdout, 1 = stderr.
    Out(usize),
    Dir { node: NodeId, preopen: bool },
    File { data: crate::vfs::FileData, node: NodeId, pos: u64 },
}

/// WASI state of one invocation (part of [`Invocation`]).
pub struct WasiState {
    pub(crate) bundle: Arc<Bundle>,
    fds: Vec<Option<Fd>>,
    pub(crate) rng: ChaCha20,
    /// "K=V\0" for every public variable.
    environ: Vec<u8>,
    environ_count: u32,
    realtime_ns: u64,
    /// Partial stdout / stderr lines.
    lines: [Vec<u8>; 2],
    /// Set by `proc_exit`.
    pub(crate) exit: Option<i32>,
}

impl WasiState {
    /// `env` must already be checked by the gateway; names with `=` or NUL, values with NUL and
    /// anything beyond [`MAX_ENV_BYTES`] are dropped here as a last line of defence.
    pub(crate) fn new(bundle: Arc<Bundle>, seed: &[u8; 32], realtime_ns: u64, env: &[(String, String)]) -> WasiState {
        let mut environ = Vec::new();
        let mut environ_count = 0;
        for (k, v) in env {
            let ok = !k.is_empty() && !k.contains(['=', '\0']) && !v.contains('\0');
            if ok && environ.len() + k.len() + v.len() + 2 <= MAX_ENV_BYTES {
                environ.extend_from_slice(k.as_bytes());
                environ.push(b'=');
                environ.extend_from_slice(v.as_bytes());
                environ.push(0);
                environ_count += 1;
            }
        }
        WasiState {
            bundle,
            fds: alloc::vec![Some(Fd::Stdin), Some(Fd::Out(0)), Some(Fd::Out(1)), Some(Fd::Dir { node: ROOT, preopen: true })],
            rng: ChaCha20::new(seed),
            environ,
            environ_count,
            realtime_ns,
            lines: [Vec::new(), Vec::new()],
            exit: None,
        }
    }

    /// The public variables as (name, value) pairs, in order (WASI 0.2 `get-environment`).
    #[cfg_attr(not(feature = "component"), allow(dead_code))]
    pub(crate) fn environment(&self) -> Vec<(String, String)> {
        self.environ
            .split(|&b| b == 0)
            .filter(|kv| !kv.is_empty())
            .filter_map(|kv| {
                let s = core::str::from_utf8(kv).ok()?;
                let (k, v) = s.split_once('=')?;
                Some((String::from(k), String::from(v)))
            })
            .collect()
    }

    fn fd(&self, fd: u32) -> Result<&Fd, Errno> {
        self.fds.get(fd as usize).and_then(|f| f.as_ref()).ok_or(E_BADF)
    }

    fn fd_mut(&mut self, fd: u32) -> Result<&mut Fd, Errno> {
        self.fds.get_mut(fd as usize).and_then(|f| f.as_mut()).ok_or(E_BADF)
    }

    fn dir(&self, fd: u32) -> Result<NodeId, Errno> {
        match self.fd(fd)? {
            Fd::Dir { node, .. } => Ok(*node),
            _ => Err(E_NOTDIR),
        }
    }

    fn resolve(&self, dirfd: u32, path: &[u8]) -> Result<NodeId, Errno> {
        let dir = self.dir(dirfd)?;
        self.bundle.resolve(dir, path).map_err(fs_errno)
    }
}

fn fs_errno(e: FsError) -> Errno {
    match e {
        FsError::NoEnt => E_NOENT,
        FsError::NotDir => E_NOTDIR,
        FsError::NotCapable => E_NOTCAPABLE,
        FsError::NameTooLong => E_NAMETOOLONG,
        FsError::Inval => E_INVAL,
        FsError::IlSeq => E_ILSEQ,
    }
}

impl Invocation {
    /// Append guest output to the stdout (0) or stderr (1) line buffer; every complete line
    /// becomes one log entry. Over the log budget the output is dropped (the guest still sees a
    /// successful write: losing logs must not change program behaviour).
    pub(crate) fn write_stdio(&mut self, s: usize, mut data: &[u8]) {
        while !data.is_empty() {
            if self.log_bytes >= MAX_LOG_BYTES {
                self.wasi.lines[s].clear();
                return;
            }
            let take = data.len().min(LINE_MAX - self.wasi.lines[s].len());
            match data[..take].iter().position(|&b| b == b'\n') {
                Some(i) => {
                    self.wasi.lines[s].extend_from_slice(&data[..i]);
                    self.flush_line(s);
                    data = &data[i + 1..];
                }
                None => {
                    self.wasi.lines[s].extend_from_slice(&data[..take]);
                    data = &data[take..];
                    if self.wasi.lines[s].len() >= LINE_MAX {
                        self.flush_line(s);
                    }
                }
            }
        }
    }

    fn flush_line(&mut self, s: usize) {
        let mut line = core::mem::take(&mut self.wasi.lines[s]);
        let text = line.strip_suffix(b"\r").unwrap_or(&line);
        if !text.is_empty() {
            self.log(if s == 0 { 1 } else { 3 }, text);
        }
        line.clear();
        self.wasi.lines[s] = line;
    }

    /// Log what is left in the line buffers (end of invocation, whatever the outcome).
    pub(crate) fn flush_stdio(&mut self) {
        for s in 0..2 {
            if !self.wasi.lines[s].is_empty() {
                self.flush_line(s);
            }
        }
    }

    /// Clock value as the guest sees it.
    pub(crate) fn clock_ns(&self, id: u32) -> Result<u64, Errno> {
        let elapsed = self.clock.ns((self.clock.now)().saturating_sub(self.t_begin));
        let t = match id {
            CLOCK_REALTIME => self.wasi.realtime_ns.saturating_add(elapsed),
            CLOCK_MONOTONIC => MONOTONIC_ORIGIN_NS.saturating_add(elapsed),
            _ => return Err(E_INVAL),
        };
        Ok(t - t % CLOCK_RES_NS)
    }

    /// Wall budget left for guest code, in ns.
    pub(crate) fn wall_left_ns(&self) -> u64 {
        let ran = self.clock.ns((self.clock.now)().saturating_sub(self.t_start));
        self.limits.wall_us.saturating_mul(1000).saturating_sub(ran)
    }

    /// Sleep without using CPU; the time is accounted as waiting.
    pub(crate) fn sleep(&mut self, ns: u64) {
        let t0 = (self.clock.now)();
        self.io.wait(ns.div_ceil(1000));
        self.io_ticks += (self.clock.now)().saturating_sub(t0);
    }
}

// ------------------------------------------------------------------------- memory access

type C<'a> = Caller<'a, Invocation>;

fn mem(c: &mut C<'_>) -> Result<Memory, Errno> {
    match c.get_export("memory") {
        Some(Extern::Memory(m)) => Ok(m),
        _ => Err(E_FAULT),
    }
}

fn range(ptr: u32, len: usize) -> Result<core::ops::Range<usize>, Errno> {
    let start = ptr as usize;
    Ok(start..start.checked_add(len).ok_or(E_FAULT)?)
}

fn slice(data: &[u8], ptr: u32, len: usize) -> Result<&[u8], Errno> {
    data.get(range(ptr, len)?).ok_or(E_FAULT)
}

fn slice_mut(data: &mut [u8], ptr: u32, len: usize) -> Result<&mut [u8], Errno> {
    data.get_mut(range(ptr, len)?).ok_or(E_FAULT)
}

fn put(c: &mut C<'_>, ptr: u32, bytes: &[u8]) -> Result<(), Errno> {
    let m = mem(c)?;
    slice_mut(m.data_mut(&mut *c), ptr, bytes.len())?.copy_from_slice(bytes);
    Ok(())
}

fn put_u32(c: &mut C<'_>, ptr: u32, v: u32) -> Result<(), Errno> {
    put(c, ptr, &v.to_le_bytes())
}

fn put_u64(c: &mut C<'_>, ptr: u32, v: u64) -> Result<(), Errno> {
    put(c, ptr, &v.to_le_bytes())
}

fn get(c: &mut C<'_>, ptr: u32, len: u32) -> Result<Vec<u8>, Errno> {
    let m = mem(c)?;
    slice(m.data(&*c), ptr, len as usize).map(|s| s.to_vec())
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(x)
}

/// Read a guest path argument (bounded before it is copied).
fn path(c: &mut C<'_>, ptr: u32, len: u32) -> Result<Vec<u8>, Errno> {
    if len as usize > MAX_PATH {
        return Err(E_NAMETOOLONG);
    }
    get(c, ptr, len)
}

/// `iovec` / `ciovec` array → (ptr, len) pairs, each checked against memory.
fn iovecs(data: &[u8], ptr: u32, n: u32) -> Result<Vec<(u32, u32)>, Errno> {
    if n > IOV_MAX {
        return Err(E_INVAL);
    }
    let raw = slice(data, ptr, n as usize * 8)?;
    let list: Vec<(u32, u32)> = raw.as_chunks::<8>().0.iter().map(|b| (u32_at(b, 0), u32_at(b, 4))).collect();
    for &(p, l) in &list {
        slice(data, p, l as usize)?;
    }
    Ok(list)
}

/// Copy `file[pos..]` into the iovecs; returns bytes copied (≤ [`MAX_READ`]).
fn read_into(data: &mut [u8], list: &[(u32, u32)], file: &[u8], pos: u64) -> Result<usize, Errno> {
    let mut off = pos.min(file.len() as u64) as usize;
    let start = off;
    for &(p, l) in list {
        let room = (file.len() - off).min(MAX_READ - (off - start));
        if room == 0 {
            break;
        }
        let k = (l as usize).min(room);
        slice_mut(data, p, k)?.copy_from_slice(&file[off..off + k]);
        off += k;
    }
    Ok(off - start)
}

fn errno(r: Result<(), Errno>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => e as i32,
    }
}

// ------------------------------------------------------------------------- args, env, clocks, random

fn args_sizes_get(c: &mut C<'_>, argc: u32, size: u32) -> Result<(), Errno> {
    put_u32(c, argc, 0)?;
    put_u32(c, size, 0)
}

fn args_get(_c: &mut C<'_>, _argv: u32, _buf: u32) -> Result<(), Errno> {
    Ok(())
}

fn environ_sizes_get(c: &mut C<'_>, count: u32, size: u32) -> Result<(), Errno> {
    let (n, len) = (c.data().wasi.environ_count, c.data().wasi.environ.len() as u32);
    put_u32(c, count, n)?;
    put_u32(c, size, len)
}

fn environ_get(c: &mut C<'_>, environ: u32, buf: u32) -> Result<(), Errno> {
    let m = mem(c)?;
    let (data, inv) = m.data_and_store_mut(&mut *c);
    let env = &inv.wasi.environ;
    slice_mut(data, buf, env.len())?.copy_from_slice(env);
    let ptrs = slice_mut(data, environ, inv.wasi.environ_count as usize * 4)?;
    let mut off = 0u32;
    for (i, var) in env.split_inclusive(|&b| b == 0).enumerate() {
        ptrs[i * 4..i * 4 + 4].copy_from_slice(&(buf + off).to_le_bytes()); // in range: buf+len checked above
        off += var.len() as u32;
    }
    Ok(())
}

fn clock_res_get(c: &mut C<'_>, id: u32, out: u32) -> Result<(), Errno> {
    match id {
        CLOCK_REALTIME | CLOCK_MONOTONIC => put_u64(c, out, CLOCK_RES_NS),
        _ => Err(E_INVAL),
    }
}

fn clock_time_get(c: &mut C<'_>, id: u32, _precision: u64, out: u32) -> Result<(), Errno> {
    let t = c.data().clock_ns(id)?;
    put_u64(c, out, t)
}

fn random_get(c: &mut C<'_>, buf: u32, len: u32) -> Result<(), Errno> {
    if len as usize > MAX_READ {
        return Err(E_INVAL);
    }
    let m = mem(c)?;
    let (data, inv) = m.data_and_store_mut(&mut *c);
    inv.wasi.rng.fill(slice_mut(data, buf, len as usize)?);
    Ok(())
}

fn sched_yield(_c: &mut C<'_>) -> Result<(), Errno> {
    Ok(())
}

fn proc_raise(_c: &mut C<'_>, _sig: u32) -> Result<(), Errno> {
    Err(E_NOSYS)
}

// ------------------------------------------------------------------------- descriptors

fn fd_write(c: &mut C<'_>, fd: u32, iovs: u32, n: u32, out: u32) -> Result<(), Errno> {
    let m = mem(c)?;
    let (data, inv) = m.data_and_store_mut(&mut *c);
    let stream = match inv.wasi.fd(fd)? {
        Fd::Out(s) => *s,
        Fd::File { .. } => return Err(E_ROFS),
        Fd::Dir { .. } => return Err(E_ISDIR),
        Fd::Stdin => return Err(E_BADF),
    };
    let list = iovecs(data, iovs, n)?;
    let total: u64 = list.iter().map(|&(_, l)| l as u64).sum();
    if total > u32::MAX as u64 {
        return Err(E_INVAL);
    }
    for &(p, l) in &list {
        inv.write_stdio(stream, slice(data, p, l as usize)?);
    }
    slice_mut(data, out, 4)?.copy_from_slice(&(total as u32).to_le_bytes());
    Ok(())
}

fn fd_pwrite(c: &mut C<'_>, fd: u32, _iovs: u32, _n: u32, _offset: u64, _out: u32) -> Result<(), Errno> {
    match c.data().wasi.fd(fd)? {
        Fd::Out(_) | Fd::Stdin => Err(E_SPIPE),
        Fd::File { .. } => Err(E_ROFS),
        Fd::Dir { .. } => Err(E_ISDIR),
    }
}

fn fd_read(c: &mut C<'_>, fd: u32, iovs: u32, n: u32, out: u32) -> Result<(), Errno> {
    let m = mem(c)?;
    let (data, inv) = m.data_and_store_mut(&mut *c);
    let list = iovecs(data, iovs, n)?;
    let nread = match inv.wasi.fd_mut(fd)? {
        Fd::Stdin => 0,
        Fd::File { data: file, pos, .. } => {
            let k = read_into(data, &list, file, *pos)?;
            *pos += k as u64; // past EOF k is 0 and the position stays, as in POSIX
            k
        }
        Fd::Dir { .. } => return Err(E_ISDIR),
        Fd::Out(_) => return Err(E_BADF),
    };
    slice_mut(data, out, 4)?.copy_from_slice(&(nread as u32).to_le_bytes());
    Ok(())
}

fn fd_pread(c: &mut C<'_>, fd: u32, iovs: u32, n: u32, offset: u64, out: u32) -> Result<(), Errno> {
    let m = mem(c)?;
    let (data, inv) = m.data_and_store_mut(&mut *c);
    let list = iovecs(data, iovs, n)?;
    let nread = match inv.wasi.fd(fd)? {
        Fd::File { data: file, .. } => read_into(data, &list, file, offset)?,
        Fd::Dir { .. } => return Err(E_ISDIR),
        Fd::Stdin | Fd::Out(_) => return Err(E_SPIPE),
    };
    slice_mut(data, out, 4)?.copy_from_slice(&(nread as u32).to_le_bytes());
    Ok(())
}

fn fd_seek(c: &mut C<'_>, fd: u32, offset: i64, whence: u32, out: u32) -> Result<(), Errno> {
    let new = match c.data_mut().wasi.fd_mut(fd)? {
        Fd::File { data, pos, .. } => {
            let base = match whence {
                0 => 0,
                1 => *pos,
                2 => data.len() as u64,
                _ => return Err(E_INVAL),
            };
            let new = base as i128 + offset as i128;
            if !(0..=i64::MAX as i128).contains(&new) {
                return Err(E_INVAL);
            }
            *pos = new as u64;
            *pos
        }
        Fd::Dir { .. } => return Err(E_ISDIR),
        Fd::Stdin | Fd::Out(_) => return Err(E_SPIPE),
    };
    put_u64(c, out, new)
}

fn fd_tell(c: &mut C<'_>, fd: u32, out: u32) -> Result<(), Errno> {
    let pos = match c.data().wasi.fd(fd)? {
        Fd::File { pos, .. } => *pos,
        Fd::Dir { .. } => return Err(E_ISDIR),
        Fd::Stdin | Fd::Out(_) => return Err(E_SPIPE),
    };
    put_u64(c, out, pos)
}

fn fd_close(c: &mut C<'_>, fd: u32) -> Result<(), Errno> {
    let slot = c.data_mut().wasi.fds.get_mut(fd as usize).ok_or(E_BADF)?;
    slot.take().map(|_| ()).ok_or(E_BADF)
}

fn fd_renumber(c: &mut C<'_>, from: u32, to: u32) -> Result<(), Errno> {
    let w = &mut c.data_mut().wasi;
    w.fd(from)?;
    w.fd(to)?;
    if from != to {
        w.fds[to as usize] = w.fds[from as usize].take();
    }
    Ok(())
}

fn fd_fdstat_get(c: &mut C<'_>, fd: u32, out: u32) -> Result<(), Errno> {
    // Stdio is a character device without seek/tell: wasi-libc's isatty() says yes, so C stdout
    // is line buffered and every printf line reaches the log as it is printed.
    let (ft, base, inheriting) = match c.data().wasi.fd(fd)? {
        Fd::Stdin => (FT_CHAR_DEVICE, R_FD_READ | R_POLL_FD_READWRITE, 0),
        Fd::Out(_) => (FT_CHAR_DEVICE, R_FD_WRITE | R_POLL_FD_READWRITE, 0),
        // Inheriting = all rights: wasi-libc masks what it asks for in path_open with this, and we
        // want to see a write request (to answer EROFS) rather than have it silently dropped.
        Fd::Dir { .. } => (FT_DIRECTORY, RIGHTS_DIR, R_ALL),
        Fd::File { .. } => (FT_REGULAR, RIGHTS_FILE, 0),
    };
    let mut b = [0u8; 24];
    b[0] = ft;
    b[8..16].copy_from_slice(&base.to_le_bytes());
    b[16..24].copy_from_slice(&inheriting.to_le_bytes());
    put(c, out, &b)
}

fn fd_fdstat_set_flags(c: &mut C<'_>, fd: u32, flags: u32) -> Result<(), Errno> {
    match c.data().wasi.fd(fd)? {
        Fd::Out(_) => Ok(()),
        _ if flags & !FDFLAG_NONBLOCK == 0 => Ok(()), // nothing here ever blocks
        _ => Err(E_NOTSUP),
    }
}

fn fd_fdstat_set_rights(c: &mut C<'_>, fd: u32, _base: u64, _inheriting: u64) -> Result<(), Errno> {
    c.data().wasi.fd(fd)?;
    Err(E_NOTSUP)
}

fn filestat(w: &WasiState, node: Option<NodeId>) -> [u8; 64] {
    let mut b = [0u8; 64];
    match node {
        None => b[16] = FT_CHAR_DEVICE,
        Some(n) => {
            let t = w.bundle.mtime_ns();
            b[0..8].copy_from_slice(&1u64.to_le_bytes()); // dev
            b[8..16].copy_from_slice(&Bundle::ino(n).to_le_bytes());
            b[16] = if w.bundle.is_dir(n) { FT_DIRECTORY } else { FT_REGULAR };
            b[32..40].copy_from_slice(&w.bundle.size(n).to_le_bytes());
            for off in [40, 48, 56] {
                b[off..off + 8].copy_from_slice(&t.to_le_bytes());
            }
        }
    }
    b[24..32].copy_from_slice(&1u64.to_le_bytes()); // nlink
    b
}

fn fd_filestat_get(c: &mut C<'_>, fd: u32, out: u32) -> Result<(), Errno> {
    let w = &c.data().wasi;
    let node = match w.fd(fd)? {
        Fd::Stdin | Fd::Out(_) => None,
        Fd::Dir { node, .. } | Fd::File { node, .. } => Some(*node),
    };
    let b = filestat(w, node);
    put(c, out, &b)
}

/// Writes through a descriptor: the bundle is read-only, stdio has no such operation.
fn fd_modify(c: &mut C<'_>, fd: u32) -> Result<(), Errno> {
    match c.data().wasi.fd(fd)? {
        Fd::File { .. } | Fd::Dir { .. } => Err(E_ROFS),
        Fd::Stdin | Fd::Out(_) => Err(E_INVAL),
    }
}

fn fd_filestat_set_size(c: &mut C<'_>, fd: u32, _size: u64) -> Result<(), Errno> {
    fd_modify(c, fd)
}

fn fd_filestat_set_times(c: &mut C<'_>, fd: u32, _atim: u64, _mtim: u64, _flags: u32) -> Result<(), Errno> {
    fd_modify(c, fd)
}

fn fd_allocate(c: &mut C<'_>, fd: u32, _offset: u64, _len: u64) -> Result<(), Errno> {
    fd_modify(c, fd)
}

fn fd_advise(c: &mut C<'_>, fd: u32, _offset: u64, _len: u64, advice: u32) -> Result<(), Errno> {
    match c.data().wasi.fd(fd)? {
        Fd::File { .. } if advice <= 5 => Ok(()),
        Fd::File { .. } => Err(E_INVAL),
        Fd::Dir { .. } => Err(E_BADF),
        Fd::Stdin | Fd::Out(_) => Err(E_SPIPE),
    }
}

fn fd_sync(c: &mut C<'_>, fd: u32) -> Result<(), Errno> {
    c.data().wasi.fd(fd).map(|_| ()) // nothing is ever dirty
}

fn fd_datasync(c: &mut C<'_>, fd: u32) -> Result<(), Errno> {
    fd_sync(c, fd)
}

fn fd_prestat_get(c: &mut C<'_>, fd: u32, out: u32) -> Result<(), Errno> {
    match c.data().wasi.fd(fd)? {
        // tag 0 = directory, name "/" (1 byte)
        Fd::Dir { preopen: true, .. } => put(c, out, &[0, 0, 0, 0, 1, 0, 0, 0]),
        _ => Err(E_BADF),
    }
}

fn fd_prestat_dir_name(c: &mut C<'_>, fd: u32, buf: u32, len: u32) -> Result<(), Errno> {
    match c.data().wasi.fd(fd)? {
        Fd::Dir { preopen: true, .. } if len >= 1 => put(c, buf, b"/"),
        Fd::Dir { preopen: true, .. } => Err(E_NAMETOOLONG),
        _ => Err(E_BADF),
    }
}

fn fd_readdir(c: &mut C<'_>, fd: u32, buf: u32, buf_len: u32, cookie: u64, out: u32) -> Result<(), Errno> {
    let m = mem(c)?;
    let (data, inv) = m.data_and_store_mut(&mut *c);
    let dst = slice_mut(data, buf, buf_len as usize)?;
    let node = match inv.wasi.fd(fd)? {
        Fd::Dir { node, .. } => *node,
        _ => return Err(E_NOTDIR),
    };
    let b = &inv.wasi.bundle;
    let kids = b.children(node);
    // Entries: ".", "..", then children by name. d_next of entry i is i + 1.
    let mut ents = Vec::new();
    let mut i = cookie;
    while i < kids.len() as u64 + 2 && ents.len() < dst.len() {
        let (ino, ft, name) = match i {
            0 => (Bundle::ino(node), FT_DIRECTORY, "."),
            1 => (Bundle::ino(b.parent(node)), FT_DIRECTORY, ".."),
            k => {
                let n = kids[k as usize - 2];
                (Bundle::ino(n), if b.is_dir(n) { FT_DIRECTORY } else { FT_REGULAR }, b.name(n))
            }
        };
        ents.extend_from_slice(&(i + 1).to_le_bytes());
        ents.extend_from_slice(&ino.to_le_bytes());
        ents.extend_from_slice(&(name.len() as u32).to_le_bytes());
        ents.extend_from_slice(&[ft, 0, 0, 0]);
        ents.extend_from_slice(name.as_bytes());
        i += 1;
    }
    // A full buffer tells the caller to come back with the last cookie it saw.
    let used = ents.len().min(dst.len());
    dst[..used].copy_from_slice(&ents[..used]);
    slice_mut(data, out, 4)?.copy_from_slice(&(used as u32).to_le_bytes());
    Ok(())
}

// ------------------------------------------------------------------------- paths

#[allow(clippy::too_many_arguments)]
fn path_open(
    c: &mut C<'_>,
    dirfd: u32,
    _dirflags: u32,
    pp: u32,
    pl: u32,
    oflags: u32,
    rights: u64,
    _inheriting: u64,
    fdflags: u32,
    out: u32,
) -> Result<(), Errno> {
    let p = path(c, pp, pl)?;
    let w = &mut c.data_mut().wasi;
    let node = match w.resolve(dirfd, &p) {
        Ok(n) => n,
        Err(E_NOENT) if oflags & O_CREAT != 0 => return Err(E_ROFS),
        Err(e) => return Err(e),
    };
    let is_dir = w.bundle.is_dir(node);
    if oflags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL {
        return Err(E_EXIST);
    }
    // O_CREAT alone on an existing file is a plain open, as on a read-only Linux mount.
    if rights & R_WRITE_INTENT != 0 || fdflags & FDFLAG_APPEND != 0 || oflags & O_TRUNC != 0 {
        return Err(if is_dir { E_ISDIR } else { E_ROFS });
    }
    if oflags & O_DIRECTORY != 0 && !is_dir {
        return Err(E_NOTDIR);
    }
    let entry = match w.bundle.file(node) {
        Some(data) => Fd::File { data: data.clone(), node, pos: 0 },
        None => Fd::Dir { node, preopen: false },
    };
    let fd = match w.fds.iter().position(|f| f.is_none()) {
        Some(i) => i,
        None if w.fds.len() < MAX_FDS => {
            w.fds.push(None);
            w.fds.len() - 1
        }
        None => return Err(E_MFILE),
    };
    w.fds[fd] = Some(entry);
    if let Err(e) = put_u32(c, out, fd as u32) {
        c.data_mut().wasi.fds[fd] = None;
        return Err(e);
    }
    Ok(())
}

fn path_filestat_get(c: &mut C<'_>, dirfd: u32, _flags: u32, pp: u32, pl: u32, out: u32) -> Result<(), Errno> {
    let p = path(c, pp, pl)?;
    let w = &c.data().wasi;
    let node = w.resolve(dirfd, &p)?;
    let b = filestat(w, Some(node));
    put(c, out, &b)
}

fn path_readlink(c: &mut C<'_>, dirfd: u32, pp: u32, pl: u32, _buf: u32, _len: u32, _out: u32) -> Result<(), Errno> {
    let p = path(c, pp, pl)?;
    c.data().wasi.resolve(dirfd, &p)?;
    Err(E_INVAL) // exists, and is not a symlink: the bundle has none
}

/// Anything that would change the tree. The directory descriptor is still checked so a bad fd
/// gets the more precise error.
fn path_modify(c: &mut C<'_>, dirfd: u32) -> Result<(), Errno> {
    c.data().wasi.dir(dirfd)?;
    Err(E_ROFS)
}

fn path_create_directory(c: &mut C<'_>, dirfd: u32, _pp: u32, _pl: u32) -> Result<(), Errno> {
    path_modify(c, dirfd)
}

fn path_remove_directory(c: &mut C<'_>, dirfd: u32, _pp: u32, _pl: u32) -> Result<(), Errno> {
    path_modify(c, dirfd)
}

fn path_unlink_file(c: &mut C<'_>, dirfd: u32, _pp: u32, _pl: u32) -> Result<(), Errno> {
    path_modify(c, dirfd)
}

fn path_rename(c: &mut C<'_>, dirfd: u32, _op: u32, _ol: u32, new_dirfd: u32, _np: u32, _nl: u32) -> Result<(), Errno> {
    path_modify(c, dirfd)?;
    path_modify(c, new_dirfd)
}

#[allow(clippy::too_many_arguments)]
fn path_link(c: &mut C<'_>, dirfd: u32, _flags: u32, _op: u32, _ol: u32, new_dirfd: u32, _np: u32, _nl: u32) -> Result<(), Errno> {
    path_modify(c, dirfd)?;
    path_modify(c, new_dirfd)
}

fn path_symlink(c: &mut C<'_>, _op: u32, _ol: u32, dirfd: u32, _np: u32, _nl: u32) -> Result<(), Errno> {
    path_modify(c, dirfd)
}

#[allow(clippy::too_many_arguments)]
fn path_filestat_set_times(c: &mut C<'_>, dirfd: u32, _flags: u32, _pp: u32, _pl: u32, _atim: u64, _mtim: u64, _fst: u32) -> Result<(), Errno> {
    path_modify(c, dirfd)
}

// ------------------------------------------------------------------------- sockets (none)

fn sock_accept(_c: &mut C<'_>, _fd: u32, _flags: u32, _out: u32) -> Result<(), Errno> {
    Err(E_NOTSUP)
}

fn sock_recv(_c: &mut C<'_>, _fd: u32, _ri: u32, _ril: u32, _flags: u32, _out_len: u32, _out_flags: u32) -> Result<(), Errno> {
    Err(E_NOTSUP)
}

fn sock_send(_c: &mut C<'_>, _fd: u32, _si: u32, _sil: u32, _flags: u32, _out_len: u32) -> Result<(), Errno> {
    Err(E_NOTSUP)
}

fn sock_shutdown(_c: &mut C<'_>, _fd: u32, _how: u32) -> Result<(), Errno> {
    Err(E_NOTSUP)
}

// ------------------------------------------------------------------------- poll_oneoff

const SUB_SIZE: usize = 48;
const EVENT_SIZE: usize = 32;

fn event(userdata: u64, err: Errno, kind: u8, nbytes: u64, hangup: bool) -> [u8; EVENT_SIZE] {
    let mut e = [0u8; EVENT_SIZE];
    e[0..8].copy_from_slice(&userdata.to_le_bytes());
    e[8..10].copy_from_slice(&err.to_le_bytes());
    e[10] = kind;
    e[16..24].copy_from_slice(&nbytes.to_le_bytes());
    e[24..26].copy_from_slice(&(hangup as u16).to_le_bytes());
    e
}

/// Descriptor subscriptions are always ready (nothing here blocks), so the call sleeps only when
/// every subscription is a clock, until the earliest one. Sleeping past the wall budget ends the
/// invocation with `WallLimit` instead of oversleeping.
fn poll_oneoff(c: &mut C<'_>, sin: u32, sout: u32, n: u32, nevents: u32) -> wasmtime::Result<i32> {
    if n == 0 || n > MAX_SUBS {
        return Ok(E_INVAL as i32);
    }
    let subs = match get(c, sin, n * SUB_SIZE as u32) {
        Ok(s) => s,
        Err(e) => return Ok(e as i32),
    };
    let inv = c.data();
    let mut events: Vec<[u8; EVENT_SIZE]> = Vec::new();
    let mut clocks: Vec<(u64, u64)> = Vec::new(); // (userdata, ns to wait)
    for s in subs.as_chunks::<SUB_SIZE>().0 {
        let userdata = u64_at(s, 0);
        match s[8] {
            0 => {
                let (id, timeout, abs) = (u32_at(s, 16), u64_at(s, 24), u16::from_le_bytes([s[40], s[41]]) & 1 != 0);
                match inv.clock_ns(id) {
                    Ok(now) => {
                        let wait = if abs { timeout.saturating_sub(now) } else { timeout };
                        if wait == 0 {
                            events.push(event(userdata, 0, 0, 0, false));
                        } else {
                            clocks.push((userdata, wait));
                        }
                    }
                    Err(e) => events.push(event(userdata, e, 0, 0, false)),
                }
            }
            kind @ (1 | 2) => {
                let fd = u32_at(s, 16);
                let ev = match (kind, inv.wasi.fd(fd)) {
                    (1, Ok(Fd::Stdin)) => event(userdata, 0, 1, 0, true),
                    (1, Ok(Fd::File { data, pos, .. })) => event(userdata, 0, 1, (data.len() as u64).saturating_sub(*pos), false),
                    (2, Ok(Fd::Out(_))) => event(userdata, 0, 2, LINE_MAX as u64, false),
                    (_, Err(e)) => event(userdata, e, kind, 0, false),
                    _ => event(userdata, E_BADF, kind, 0, false),
                };
                events.push(ev);
            }
            _ => return Ok(E_INVAL as i32),
        }
    }
    if events.is_empty() {
        let wait = clocks.iter().map(|&(_, w)| w).min().unwrap_or(0);
        let left = c.data().wall_left_ns();
        if wait > left {
            c.data_mut().sleep(left);
            c.data_mut().stop = Some(Outcome::WallLimit);
            return Err(wasmtime::format_err!("wall time limit reached while sleeping"));
        }
        c.data_mut().sleep(wait);
        for &(userdata, w) in &clocks {
            if w <= wait {
                events.push(event(userdata, 0, 0, 0, false));
            }
        }
    }
    let mut out = Vec::with_capacity(events.len() * EVENT_SIZE);
    for e in &events {
        out.extend_from_slice(e);
    }
    Ok(errno(put(c, sout, &out).and_then(|_| put_u32(c, nevents, events.len() as u32))))
}

// ------------------------------------------------------------------------- linker

macro_rules! wasi_fn {
    ($l:ident, $name:ident ( $($a:ident : $t:ty),* )) => {
        $l.func_wrap(MODULE, stringify!($name), |mut c: C<'_>, $($a: $t),*| -> i32 { errno($name(&mut c, $($a),*)) })?;
    };
}

pub(crate) fn define(l: &mut Linker<Invocation>) -> wasmtime::Result<()> {
    wasi_fn!(l, args_get(argv: u32, buf: u32));
    wasi_fn!(l, args_sizes_get(argc: u32, size: u32));
    wasi_fn!(l, environ_get(environ: u32, buf: u32));
    wasi_fn!(l, environ_sizes_get(count: u32, size: u32));
    wasi_fn!(l, clock_res_get(id: u32, out: u32));
    wasi_fn!(l, clock_time_get(id: u32, precision: u64, out: u32));
    wasi_fn!(l, random_get(buf: u32, len: u32));
    wasi_fn!(l, sched_yield());
    wasi_fn!(l, proc_raise(sig: u32));
    l.func_wrap(MODULE, "proc_exit", |mut c: C<'_>, code: i32| -> wasmtime::Result<()> {
        c.data_mut().wasi.exit = Some(code);
        Err(wasmtime::format_err!("proc_exit({code})"))
    })?;
    l.func_wrap(MODULE, "poll_oneoff", |mut c: C<'_>, sin: u32, sout: u32, n: u32, nevents: u32| poll_oneoff(&mut c, sin, sout, n, nevents))?;

    wasi_fn!(l, fd_write(fd: u32, iovs: u32, n: u32, out: u32));
    wasi_fn!(l, fd_pwrite(fd: u32, iovs: u32, n: u32, offset: u64, out: u32));
    wasi_fn!(l, fd_read(fd: u32, iovs: u32, n: u32, out: u32));
    wasi_fn!(l, fd_pread(fd: u32, iovs: u32, n: u32, offset: u64, out: u32));
    wasi_fn!(l, fd_seek(fd: u32, offset: i64, whence: u32, out: u32));
    wasi_fn!(l, fd_tell(fd: u32, out: u32));
    wasi_fn!(l, fd_close(fd: u32));
    wasi_fn!(l, fd_renumber(from: u32, to: u32));
    wasi_fn!(l, fd_fdstat_get(fd: u32, out: u32));
    wasi_fn!(l, fd_fdstat_set_flags(fd: u32, flags: u32));
    wasi_fn!(l, fd_fdstat_set_rights(fd: u32, base: u64, inheriting: u64));
    wasi_fn!(l, fd_filestat_get(fd: u32, out: u32));
    wasi_fn!(l, fd_filestat_set_size(fd: u32, size: u64));
    wasi_fn!(l, fd_filestat_set_times(fd: u32, atim: u64, mtim: u64, flags: u32));
    wasi_fn!(l, fd_allocate(fd: u32, offset: u64, len: u64));
    wasi_fn!(l, fd_advise(fd: u32, offset: u64, len: u64, advice: u32));
    wasi_fn!(l, fd_sync(fd: u32));
    wasi_fn!(l, fd_datasync(fd: u32));
    wasi_fn!(l, fd_prestat_get(fd: u32, out: u32));
    wasi_fn!(l, fd_prestat_dir_name(fd: u32, buf: u32, len: u32));
    wasi_fn!(l, fd_readdir(fd: u32, buf: u32, buf_len: u32, cookie: u64, out: u32));

    wasi_fn!(l, path_open(dirfd: u32, dirflags: u32, pp: u32, pl: u32, oflags: u32, rights: u64, inheriting: u64, fdflags: u32, out: u32));
    wasi_fn!(l, path_filestat_get(dirfd: u32, flags: u32, pp: u32, pl: u32, out: u32));
    wasi_fn!(l, path_readlink(dirfd: u32, pp: u32, pl: u32, buf: u32, len: u32, out: u32));
    wasi_fn!(l, path_create_directory(dirfd: u32, pp: u32, pl: u32));
    wasi_fn!(l, path_remove_directory(dirfd: u32, pp: u32, pl: u32));
    wasi_fn!(l, path_unlink_file(dirfd: u32, pp: u32, pl: u32));
    wasi_fn!(l, path_rename(dirfd: u32, op: u32, ol: u32, new_dirfd: u32, np: u32, nl: u32));
    wasi_fn!(l, path_link(dirfd: u32, flags: u32, op: u32, ol: u32, new_dirfd: u32, np: u32, nl: u32));
    wasi_fn!(l, path_symlink(op: u32, ol: u32, dirfd: u32, np: u32, nl: u32));
    wasi_fn!(l, path_filestat_set_times(dirfd: u32, flags: u32, pp: u32, pl: u32, atim: u64, mtim: u64, fst: u32));

    wasi_fn!(l, sock_accept(fd: u32, flags: u32, out: u32));
    wasi_fn!(l, sock_recv(fd: u32, ri: u32, ril: u32, flags: u32, out_len: u32, out_flags: u32));
    wasi_fn!(l, sock_send(fd: u32, si: u32, sil: u32, flags: u32, out_len: u32));
    wasi_fn!(l, sock_shutdown(fd: u32, how: u32));
    Ok(())
}

/// Why an import cannot be satisfied, for the deploy error.
pub(crate) fn explain_import(module: &str, name: &str) -> String {
    match module {
        "wasi_unstable" => alloc::format!("`wasi_unstable::{name}`: WASI preview 0 is not supported, rebuild for wasm32-wasip1"),
        "gojs" => alloc::format!("`gojs::{name}`: built with GOOS=js, rebuild with GOOS=wasip1 GOARCH=wasm -buildmode=c-shared"),
        "env" => alloc::format!("`env::{name}`: unresolved symbol left by the linker (missing library, or linked with --allow-undefined)"),
        m if m.starts_with("wasi:") => {
            alloc::format!("`{m}#{name}`: component-model import inside a core module: deploy it as a component (docs/COMPONENTS.md) or build for wasm32-wasip1")
        }
        MODULE | "spark" => alloc::format!("`{module}::{name}`: not provided by Spark (ABI spark v1 + WASI preview 1, docs/S1_DESIGN.md §4)"),
        m => alloc::format!("`{m}::{name}`: unknown import module"),
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::host::{Clock, HostIo, Request};
    use alloc::boxed::Box;
    use alloc::string::ToString;
    use spark_proto::{HostCall, HostResult, InvokeLimits};
    use std::sync::{Arc as SArc, Mutex};

    type Logs = SArc<Mutex<Vec<(u8, String)>>>;
    struct Sink(Logs);
    impl HostIo for Sink {
        fn call(&mut self, _call: HostCall, _wall_left_us: u64) -> HostResult {
            Err(spark_proto::ErrCode::Internal)
        }
        fn log(&mut self, level: u8, text: &[u8]) {
            self.0.lock().unwrap().push((level, String::from_utf8_lossy(text).into_owned()));
        }
        fn wait(&mut self, _us: u64) {}
    }

    fn zero() -> u64 {
        0
    }

    fn inv() -> (Invocation, Logs) {
        let logs = SArc::new(Mutex::new(Vec::new()));
        let req = Request { head: Vec::new(), body: Vec::new(), seed: [0; 32], realtime_ns: 0, env: Vec::new() };
        let lim = InvokeLimits { cpu_us: 1, wall_us: 1, mem_bytes: 1 };
        let clock = Clock { now: zero, ticks_per_sec: 1_000_000_000 };
        (Invocation::new(Box::new(Sink(logs.clone())), clock, lim, req, Arc::new(Bundle::empty())), logs)
    }

    #[test]
    fn stdout_lines_become_log_entries() {
        let (mut i, logs) = inv();
        i.write_stdio(0, b"hello ");
        i.write_stdio(0, b"world\nsecond\r\n\nthird");
        i.write_stdio(1, b"oops\n");
        assert_eq!(logs.lock().unwrap().len(), 3); // "third" still buffered, empty line skipped
        i.flush_stdio();
        let got: Vec<(u8, String)> = logs.lock().unwrap().clone();
        let want: Vec<(u8, String)> =
            [(1, "hello world"), (1, "second"), (3, "oops"), (1, "third")].iter().map(|(l, s)| (*l, s.to_string())).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn long_lines_split_and_budget_holds() {
        let (mut i, logs) = inv();
        let big = alloc::vec![b'x'; LINE_MAX * 2 + 10];
        i.write_stdio(0, &big);
        i.flush_stdio();
        let sizes: Vec<usize> = logs.lock().unwrap().iter().map(|(_, s)| s.len()).collect();
        assert_eq!(sizes, [LINE_MAX, LINE_MAX, 10]);
        for _ in 0..40 {
            i.write_stdio(1, &big);
        }
        i.flush_stdio();
        let total: usize = logs.lock().unwrap().iter().map(|(_, s)| s.len()).sum();
        assert_eq!(total, MAX_LOG_BYTES as usize);
        assert_eq!(i.log_bytes, MAX_LOG_BYTES);
    }

    #[test]
    fn environ_drops_what_cannot_be_represented() {
        let env: Vec<(String, String)> = [("A", "1"), ("B=C", "2"), ("", "3"), ("D", "x\0y"), ("E", "")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let w = WasiState::new(Arc::new(Bundle::empty()), &[0; 32], 0, &env);
        assert_eq!(w.environ, b"A=1\0E=\0");
        assert_eq!(w.environ_count, 2);
        assert_eq!(w.environment(), [("A".to_string(), "1".to_string()), ("E".to_string(), String::new())]);
    }

    #[test]
    fn explain_is_specific() {
        assert!(explain_import("wasi_unstable", "fd_write").contains("preview 0"));
        assert!(explain_import("gojs", "runtime.wasmExit").contains("GOOS=wasip1"));
        assert!(explain_import(MODULE, "fd_frobnicate").contains("not provided"));
    }
}
