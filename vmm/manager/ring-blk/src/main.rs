// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The disk backend of a VM in the service VM (docs/RING_CONTRACT_1110.md §4, §5 R3).
//!
//! `uno-ring-blk DEVICE WINDOW DISKFILE [--ro] [--depth N] [--ready FILE] [--quiesced FILE] [--stats FILE] [--async-writes]`
//!   maps ring window WINDOW from DEVICE (`/dev/uno-ring<WINDOW>`), publishes the disk's
//!   `blk_storage_info` (read-only with `--ro`: the VM's virtio-blk then says so to the guest, and
//!   every write is refused here too), touches the `--ready` file, and serves the VM's sDDF block
//!   queues from DISKFILE with io_uring, up to N requests at once (default and most 128), until the
//!   window is taken away (the VM was destroyed; the ring board says so): exit 0. While the VMM has
//!   plugged the queues (PAUSE) and the disk is still, the `--quiesced` file exists (the fence on
//!   pause; removed at RESUME); it holds `drained N waiting M`: the requests that were in flight or
//!   queued when the VMM plugged, and the responses the plugged VMM has not taken yet (the guest's
//!   requests still in flight across the pause). `--stats`: when the window goes, FILE gets the
//!   counters as `served S answered A reads R writes W flushes F refused X errors E max M ooo O
//!   quiesces Q` (O: answered while one taken before was still in flight). `--async-writes` (the
//!   stand's R3 load): writes go through the kernel's io-wq workers (IOSQE_ASYNC) while reads finish
//!   inline, so answers can come out of order. Writes go to DISKFILE from a private copy of their data taken with the request
//!   (F-SINK), reads go straight into the window.
//! `uno-ring-blk clone BASE NEW`
//!   NEW (which must not exist) becomes a copy of BASE: a reflink (FICLONE) where the file system
//!   shares blocks, otherwise a plain copy (tmpfs in the stand). One line says which.
//! `uno-ring-blk touch DEVICE`
//!   the stand's check that a window without a VM cannot hurt the service VM: maps it and copies all
//!   4 MiB out and back in with the C library's `memcpy` (`rep movs`/vector moves), then has the kernel
//!   do the same (`pwrite` from it, `pread` into it).
//!
//! Exit 2: bad arguments, or the window has no VM on the ring board (F-SINK, gap 8.1: page 4 of the
//! uno-ctl device, mapped read-only from DEVICE at offset 4 MiB; nothing in the window can say it is a
//! VM's) or no disk header for WINDOW (refused before anything is written into it). Exit 1: an I/O error on the device or the disk file at start, or the device's
//! wait failing while the window is still there.
//!
//! A hostile queue index stops serving the window (one line on stdout), but the process stays and
//! waits for the window to go, so the controller sees the same end in every case.
//!
//! Why io_uring: the service VM's kernel has it (CONFIG_IO_URING=y, build/d1/linux/config), and one
//! thread then keeps all of a VM's requests in flight; the kernel copies straight between the page
//! cache and the window. No external crates (the workspace has none): the few system calls are
//! declared here. The only `unsafe` of the program is in the modules `mapping` and `uring`.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::process::ExitCode;

use uno_ring::{BLK_QUEUE_CAP, BLOCK, DATA_OFF, DATA_SIZE};
use uno_ring_blk::{publish_info, Fence, Server, Stop, MAX_DEPTH};

mod mapping;
mod sys;

mod uring {
    //! A minimal io_uring (Linux 5.1+ ABI, include/uapi/linux/io_uring.h): one submission and one
    //! completion ring, READ/WRITE/FSYNC on one file, an eventfd that becomes readable on every
    //! completion (so one `poll` waits for the doorbell and the disk together).
    use std::io;
    use std::ptr;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::sys;

    const SYS_IO_URING_SETUP: i64 = 425;
    const SYS_IO_URING_ENTER: i64 = 426;
    const SYS_IO_URING_REGISTER: i64 = 427;
    const IORING_OFF_SQ_RING: i64 = 0;
    const IORING_OFF_CQ_RING: i64 = 0x800_0000;
    const IORING_OFF_SQES: i64 = 0x1000_0000;
    const IORING_FEAT_SINGLE_MMAP: u32 = 1;
    const IORING_REGISTER_EVENTFD: u64 = 4;
    const IORING_OP_FSYNC: u8 = 3;
    const IORING_OP_READ: u8 = 22;
    const IORING_OP_WRITE: u8 = 23;
    const IORING_FSYNC_DATASYNC: u32 = 1;
    const IOSQE_ASYNC: u8 = 1 << 4;
    const SQE_SIZE: usize = 64;
    const CQE_SIZE: usize = 16;

    /// `struct io_sqring_offsets` / `struct io_cqring_offsets` (10 x u32: the last two are a u64).
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct RingOffsets {
        head: u32,
        tail: u32,
        ring_mask: u32,
        ring_entries: u32,
        flags_or_overflow: u32,
        dropped_or_cqes: u32,
        array_or_flags: u32,
        resv1: u32,
        user_addr: u64,
    }

    /// `struct io_uring_params` (120 bytes).
    #[repr(C)]
    #[derive(Default)]
    struct Params {
        sq_entries: u32,
        cq_entries: u32,
        flags: u32,
        sq_thread_cpu: u32,
        sq_thread_idle: u32,
        features: u32,
        wq_fd: u32,
        resv: [u32; 3],
        sq_off: RingOffsets,
        cq_off: RingOffsets,
    }
    const _: () = assert!(core::mem::size_of::<Params>() == 120);

    pub struct Uring {
        fd: i32,
        event: i32,
        file: i32,
        sq_ring: *mut u8,
        cq_ring: *mut u8,
        sqes: *mut u8,
        sq_off: RingOffsets,
        cq_off: RingOffsets,
        sq_entries: u32,
        cq_entries: u32,
        /// SQEs filled since the last `submit`.
        pending: u32,
        /// Writes go to the kernel's workers (IOSQE_ASYNC).
        pub async_writes: bool,
    }

    fn err(r: i64) -> io::Result<i64> {
        if r < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(r)
        }
    }

    impl Uring {
        /// A ring of `entries` submissions for I/O on `file` (a raw descriptor that outlives the ring).
        pub fn new(entries: u32, file: i32) -> io::Result<Uring> {
            let mut p = Params::default();
            // SAFETY: io_uring_setup writes `p` (120 bytes, the kernel's layout) and returns a descriptor.
            let fd = err(unsafe { sys::syscall(SYS_IO_URING_SETUP, entries as i64, &mut p as *mut Params) })? as i32;
            let sq_size = p.sq_off.array_or_flags as usize + p.sq_entries as usize * 4;
            let cq_size = p.cq_off.dropped_or_cqes as usize + p.cq_entries as usize * CQE_SIZE;
            let map = |len: usize, off: i64| -> io::Result<*mut u8> {
                // SAFETY: a fresh shared mapping of the ring's own memory; nothing aliases it.
                let m = unsafe {
                    sys::mmap(ptr::null_mut(), len, sys::PROT_READ | sys::PROT_WRITE, sys::MAP_SHARED | sys::MAP_POPULATE, fd, off)
                };
                if m as isize == -1 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(m.cast())
                }
            };
            let (sq_ring, cq_ring) = if p.features & IORING_FEAT_SINGLE_MMAP != 0 {
                let m = map(sq_size.max(cq_size), IORING_OFF_SQ_RING)?;
                (m, m)
            } else {
                (map(sq_size, IORING_OFF_SQ_RING)?, map(cq_size, IORING_OFF_CQ_RING)?)
            };
            let sqes = map(p.sq_entries as usize * SQE_SIZE, IORING_OFF_SQES)?;
            // SAFETY: plain system calls on descriptors this function owns.
            let event = unsafe { sys::eventfd(0, sys::EFD_CLOEXEC | sys::EFD_NONBLOCK) };
            if event < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut efd = event;
            // SAFETY: IORING_REGISTER_EVENTFD reads one int.
            err(unsafe { sys::syscall(SYS_IO_URING_REGISTER, fd as i64, IORING_REGISTER_EVENTFD, &mut efd as *mut i32, 1i64) })?;
            Ok(Uring {
                fd,
                event,
                file,
                sq_ring,
                cq_ring,
                sqes,
                sq_off: p.sq_off,
                cq_off: p.cq_off,
                sq_entries: p.sq_entries,
                cq_entries: p.cq_entries,
                pending: 0,
                async_writes: false,
            })
        }

        /// The eventfd that becomes readable when completions arrive.
        pub fn event_fd(&self) -> i32 {
            self.event
        }

        pub fn entries(&self) -> u32 {
            self.sq_entries
        }

        fn word(base: *mut u8, off: u32) -> &'static AtomicU32 {
            // SAFETY: `off` is an offset the kernel gave for this ring's mapping (4-aligned u32 words
            // the kernel and this process share; atomics are the only way they are touched here).
            unsafe { &*(base.add(off as usize) as *const AtomicU32) }
        }

        /// Fill one SQE; false when the submission ring is full.
        fn push(&mut self, opcode: u8, flags: u8, off: u64, addr: u64, len: u32, op_flags: u32, user_data: u64) -> bool {
            let head = Self::word(self.sq_ring, self.sq_off.head).load(Ordering::Acquire);
            let tail_w = Self::word(self.sq_ring, self.sq_off.tail);
            let tail = tail_w.load(Ordering::Relaxed);
            if tail.wrapping_sub(head) >= self.sq_entries {
                return false;
            }
            let mask = Self::word(self.sq_ring, self.sq_off.ring_mask).load(Ordering::Relaxed);
            let i = tail & mask;
            let mut sqe = [0u8; SQE_SIZE];
            sqe[0] = opcode;
            sqe[1] = flags;
            sqe[4..8].copy_from_slice(&self.file.to_le_bytes());
            sqe[8..16].copy_from_slice(&off.to_le_bytes());
            sqe[16..24].copy_from_slice(&addr.to_le_bytes());
            sqe[24..28].copy_from_slice(&len.to_le_bytes());
            sqe[28..32].copy_from_slice(&op_flags.to_le_bytes());
            sqe[32..40].copy_from_slice(&user_data.to_le_bytes());
            // SAFETY: entry i < sq_entries of the SQE array (mask = entries - 1); the kernel reads it
            // only after the tail store below.
            unsafe {
                ptr::copy_nonoverlapping(sqe.as_ptr(), self.sqes.add(i as usize * SQE_SIZE), SQE_SIZE);
            }
            Self::word(self.sq_ring, self.sq_off.array_or_flags + 4 * i).store(i, Ordering::Relaxed);
            tail_w.store(tail.wrapping_add(1), Ordering::Release);
            self.pending += 1;
            true
        }

        /// Queue a read of `len` file bytes at `off` into memory at `addr`.
        pub fn read(&mut self, off: u64, addr: u64, len: u32, tag: u32) -> bool {
            self.push(IORING_OP_READ, 0, off, addr, len, 0, u64::from(tag))
        }

        pub fn write(&mut self, off: u64, addr: u64, len: u32, tag: u32) -> bool {
            self.push(IORING_OP_WRITE, if self.async_writes { IOSQE_ASYNC } else { 0 }, off, addr, len, 0, u64::from(tag))
        }

        pub fn fdatasync(&mut self, tag: u32) -> bool {
            self.push(IORING_OP_FSYNC, 0, 0, 0, 0, IORING_FSYNC_DATASYNC, u64::from(tag))
        }

        /// Hand the queued SQEs to the kernel (no waiting).
        pub fn submit(&mut self) -> io::Result<()> {
            while self.pending > 0 {
                // SAFETY: io_uring_enter on this ring's descriptor, no signal mask.
                let r = unsafe { sys::syscall(SYS_IO_URING_ENTER, self.fd as i64, self.pending as i64, 0i64, 0i64, 0i64, 0i64) };
                if r < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(e);
                }
                self.pending -= (r as u32).min(self.pending);
            }
            Ok(())
        }

        /// Take every completion there is: `(tag, result)`.
        pub fn reap(&mut self, mut f: impl FnMut(u32, i32)) -> u32 {
            let head_w = Self::word(self.cq_ring, self.cq_off.head);
            let mut head = head_w.load(Ordering::Relaxed);
            let tail = Self::word(self.cq_ring, self.cq_off.tail).load(Ordering::Acquire);
            let mask = Self::word(self.cq_ring, self.cq_off.ring_mask).load(Ordering::Relaxed);
            let mut n = 0;
            while head != tail {
                let at = self.cq_off.dropped_or_cqes as usize + (head & mask) as usize * CQE_SIZE;
                let mut cqe = [0u8; CQE_SIZE];
                // SAFETY: entry (head & mask) < cq_entries of the CQE array, published by the tail.
                unsafe { ptr::copy_nonoverlapping(self.cq_ring.add(at), cqe.as_mut_ptr(), CQE_SIZE) };
                let tag = u64::from_le_bytes(cqe[0..8].try_into().unwrap());
                let res = i32::from_le_bytes(cqe[8..12].try_into().unwrap());
                f(tag as u32, res);
                head = head.wrapping_add(1);
                n += 1;
            }
            head_w.store(head, Ordering::Release);
            let _ = self.cq_entries;
            n
        }
    }
}

/// The server's [`uno_ring_blk::Io`] over io_uring: window offsets become addresses in the mapping.
/// Reads go into the window; writes go out of the server's private copy (F-SINK).
struct Engine<'a> {
    ring: &'a mut uring::Uring,
    win: mapping::Place,
    copy: CopyPlace,
}

/// Where the server's write copy ([`Server::write_copy`]) is: its heap buffer, which never moves while
/// the server lives (the server outlives every I/O: the program ends with it).
#[derive(Clone, Copy)]
struct CopyPlace(u64);

impl CopyPlace {
    fn of(s: &Server) -> Self {
        assert_eq!(s.write_copy().len() as u64, DATA_SIZE);
        CopyPlace(s.write_copy().as_ptr() as u64)
    }
    /// The address of the copy of window range `win..win + len`, after checking that it lies inside
    /// the data area (the copy covers exactly that).
    fn addr(self, win: u64, len: u64) -> u64 {
        assert!(win >= DATA_OFF && len <= DATA_SIZE && win - DATA_OFF <= DATA_SIZE - len, "write copy range {win:#x}+{len:#x}");
        self.0 + (win - DATA_OFF)
    }
}

impl uno_ring_blk::Io for Engine<'_> {
    fn start(&mut self, tag: u32, op: uno_ring_blk::IoOp) -> bool {
        match op {
            uno_ring_blk::IoOp::Read { disk, win, len } => self.ring.read(disk, self.win.addr(win, u64::from(len)), len, tag),
            uno_ring_blk::IoOp::Write { disk, win, len } => self.ring.write(disk, self.copy.addr(win, u64::from(len)), len, tag),
            uno_ring_blk::IoOp::Flush => self.ring.fdatasync(tag),
        }
    }
}

struct Args {
    device: String,
    window: u32,
    disk: String,
    read_only: bool,
    depth: u32,
    ready: Option<String>,
    quiesced: Option<String>,
    stats: Option<String>,
    async_writes: bool,
}

const USAGE: &str = "usage: uno-ring-blk DEVICE WINDOW DISKFILE [--ro] [--depth N] [--ready FILE] [--quiesced FILE] \
                     [--stats FILE] [--async-writes]\n       \
                     uno-ring-blk clone BASE NEW\n       uno-ring-blk touch DEVICE";

fn parse_args(args: Vec<String>) -> Result<Args, String> {
    let mut pos = Vec::new();
    let (mut read_only, mut ready, mut quiesced, mut depth) = (false, None, None, MAX_DEPTH);
    let (mut stats, mut async_writes) = (None, false);
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--ro" => read_only = true,
            "--ready" => ready = Some(it.next().ok_or("--ready needs a file")?),
            "--quiesced" => quiesced = Some(it.next().ok_or("--quiesced needs a file")?),
            "--stats" => stats = Some(it.next().ok_or("--stats needs a file")?),
            "--async-writes" => async_writes = true,
            "--depth" => {
                let n = it.next().ok_or("--depth needs a number")?;
                depth = n.parse().ok().filter(|d| (1..=MAX_DEPTH).contains(d)).ok_or(format!("--depth: 1..{MAX_DEPTH}, not {n:?}"))?;
            }
            _ if a.starts_with("--") => return Err(format!("unknown option {a}\n{USAGE}")),
            _ => pos.push(a),
        }
    }
    let [device, window, disk] = <[String; 3]>::try_from(pos).map_err(|_| USAGE.to_string())?;
    let window = window.parse().map_err(|_| format!("WINDOW must be a number, not {window:?}"))?;
    Ok(Args { device, window, disk, read_only, depth, ready, quiesced, stats, async_writes })
}

/// How the program ends: the message, and the exit status.
struct Fail(u8, String);

fn fail<E: std::fmt::Display>(code: u8, what: impl std::fmt::Display) -> impl FnOnce(E) -> Fail {
    move |e| Fail(code, format!("{what}: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("clone") if args.len() == 3 => clone(&args[1], &args[2]),
        Some("touch") if args.len() == 2 => touch(&args[1]),
        Some("clone" | "touch") => Err(Fail(2, USAGE.to_string())),
        _ => parse_args(args).map_err(|m| Fail(2, m)).and_then(serve),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail(code, msg)) => {
            eprintln!("UCTL|FAIL: uno-ring-blk: {msg}");
            ExitCode::from(code)
        }
    }
}

/// How long a quiet wait lasts before the window and the plug are looked at again: the window going
/// away and a plug without a doorbell are noticed within this.
const IDLE_MS: i32 = 200;

fn serve(a: Args) -> Result<(), Fail> {
    let w = a.window;
    let file = OpenOptions::new().read(true).write(!a.read_only).open(&a.disk).map_err(fail(1, &a.disk))?;
    let size = file.metadata().map_err(fail(1, &a.disk))?.len();
    if size == 0 || size % BLOCK != 0 {
        return Err(Fail(2, format!("{}: size {size} is not a positive multiple of {BLOCK}", a.disk)));
    }
    let blocks = size / BLOCK;
    let mut dev = OpenOptions::new().read(true).write(true).open(&a.device).map_err(fail(1, &a.device))?;
    let mut win = mapping::Mapped::map(&dev).map_err(fail(1, format!("{}: mmap", a.device)))?;
    win.map_board(&dev, w).map_err(fail(1, format!("{}: mmap of the ring board", a.device)))?;
    let mut ring = uring::Uring::new(a.depth.next_power_of_two(), file.as_raw_fd()).map_err(fail(1, "io_uring_setup"))?;
    let depth = a.depth.min(ring.entries());
    ring.async_writes = a.async_writes;

    let Some(mut server) = Server::attach(&win, w, blocks, a.read_only, depth) else {
        return Err(Fail(
            2,
            format!(
                "{}: window {w} has no VM on the ring board, or no disk header for it (magic, version, kind or number differ): \
                 not serving it",
                a.device
            ),
        ));
    };
    let vm = server.vm();
    let copy = CopyPlace::of(&server);
    publish_info(&mut win, w, a.read_only, blocks, depth);
    println!(
        "UCTL|INFO: uno-ring-blk: window {w} of vm {} (incarnation {}): {blocks} blocks of {BLOCK} bytes, read-only {}, \
         io_uring, up to {depth} requests at once, ready",
        vm.0,
        vm.1,
        if a.read_only { "yes" } else { "no" }
    );
    if let Some(f) = &a.ready {
        File::create(f).map_err(fail(1, f))?;
    }

    let mut log = Log::default();
    loop {
        let place = win.place();
        let mut engine = Engine { ring: &mut ring, win: place, copy };
        // finished I/O first (its responses go out in this pass), then the queue
        let mut done = Vec::new();
        engine.ring.reap(|tag, res| done.push((tag, res)));
        for (tag, res) in done {
            server.complete(&mut engine, tag, res);
        }
        let pass = server.serve(&mut win, &mut Engine { ring: &mut ring, win: place, copy });
        if let Err(e) = ring.submit() {
            return Err(Fail(1, format!("io_uring_enter: {e}")));
        }
        if pass.responses > 0 {
            if let Err(e) = dev.write(&[1]) {
                log.doorbell(w, &e);
            }
        }
        log.pass(w, &server, &win, &pass, a.quiesced.as_deref());
        if pass.stop == Some(Stop::Gone) {
            let c = server.counters();
            println!(
                "UCTL|INFO: uno-ring-blk: window {w} is gone (the VM was destroyed): {} requests served ({} reads, {} writes, \
                 {} flushes, {} refused, {} I/O errors), at most {} at once, {} quiesces",
                c.served, c.reads, c.writes, c.flushes, c.refused, c.io_errors, c.max_in_flight, c.quiesces
            );
            if let Some(f) = &a.stats {
                let line = format!(
                    "served {} answered {} reads {} writes {} flushes {} refused {} errors {} max {} ooo {} quiesces {}\n",
                    c.served, c.answered, c.reads, c.writes, c.flushes, c.refused, c.io_errors, c.max_in_flight,
                    c.out_of_order, c.quiesces
                );
                if std::fs::write(f, line).is_err() {
                    println!("UCTL|INFO: uno-ring-blk: window {w}: could not write the --stats file {f}");
                }
            }
            if let Some(f) = &a.quiesced {
                let _ = std::fs::remove_file(f);
            }
            return Ok(());
        }
        if pass.more {
            continue;
        }
        // Wait for a doorbell of the cell or a finished I/O. A wake may be spurious (the doorbell
        // counter is per group of 16 windows) but none is lost: the queue is looked at after every
        // one, and at least every IDLE_MS (the window going away, a plug).
        if let Err(e) = wait(&mut dev, ring.event_fd()) {
            if !server.still_there(&win) {
                continue; // the window went while we waited: the gone line above
            }
            return Err(Fail(1, format!("{}: waiting for the doorbell: {e}", a.device)));
        }
    }
}

/// Block until the cell rang (the device returns a u64 counter), the disk finished something (the
/// eventfd), or IDLE_MS passed; consume what woke us.
fn wait(dev: &mut File, event: i32) -> io::Result<()> {
    let mut fds = [
        sys::PollFd { fd: dev.as_raw_fd(), events: sys::POLLIN, revents: 0 },
        sys::PollFd { fd: event, events: sys::POLLIN, revents: 0 },
    ];
    // SAFETY: two valid pollfd entries.
    let r = unsafe { sys::poll(fds.as_mut_ptr(), 2, IDLE_MS) };
    if r < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::Interrupted { Ok(()) } else { Err(e) };
    }
    let mut b = [0u8; 8];
    if fds[0].revents & sys::POLLIN != 0 {
        match dev.read(&mut b) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "end of file")),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if fds[1].revents & sys::POLLIN != 0 {
        // SAFETY: an 8-byte read of the eventfd into `b` (non-blocking; EAGAIN is fine).
        let _ = unsafe { sys::syscall(0, i64::from(event), b.as_mut_ptr(), 8i64) };
    }
    Ok(())
}

/// Lines about trouble, each kind once (or rarely), so a broken VMM or disk cannot flood the log;
/// and the fence: the `--quiesced` file and one line per change.
#[derive(Default)]
struct Log {
    stopped: bool,
    doorbell: bool,
    io_errors: u64,
}

impl Log {
    fn pass(&mut self, w: u32, server: &Server, win: &mapping::Mapped, pass: &uno_ring_blk::Pass, quiesced: Option<&str>) {
        let what = match pass.stop {
            Some(Stop::HostileReqTail(t)) => Some(format!("request tail {t} (behind the head or more than {BLK_QUEUE_CAP} ahead)")),
            Some(Stop::HostileRespHead(h)) => Some(format!("response head {h} (ahead of the responses written)")),
            Some(Stop::Gone) | None => None,
        };
        if let (Some(what), false) = (what, self.stopped) {
            self.stopped = true;
            println!("UCTL|INFO: uno-ring-blk: window {w}: the VMM wrote {what}: the window is not served any more");
        }
        match pass.fence {
            Some(Fence::Quiesced { drained }) => {
                // the file first, then the line: whoever sees the line finds the file; it says how
                // many requests were in flight or queued when the VMM plugged
                let waiting = server.unconsumed(win);
                // written aside and renamed in: whoever polls for the file never opens it empty (the
                // stand's R3 read `drained -1` once, between the create and the write)
                let made = quiesced.map(|f| {
                    let tmp = format!("{f}.tmp");
                    File::create(&tmp)
                        .and_then(|mut t| writeln!(t, "drained {drained} waiting {waiting}"))
                        .and_then(|()| std::fs::rename(&tmp, f))
                        .is_ok()
                });
                println!(
                    "UCTL|INFO: uno-ring-blk: window {w}: quiesced (the VMM plugged; {drained} request(s) in flight or queued \
                     then, all answered, {waiting} not taken by the VMM yet; nothing is taken until it unplugs){}",
                    if made == Some(false) { " (could not create the --quiesced file)" } else { "" }
                );
            }
            Some(Fence::Unplugged) => {
                if let Some(f) = quiesced {
                    let _ = std::fs::remove_file(f);
                }
                println!("UCTL|INFO: uno-ring-blk: window {w}: unplugged, serving again");
            }
            None => {}
        }
        // the first error, then each time the count has doubled
        let n = server.counters().io_errors;
        if n > 0 && n >= 2 * self.io_errors {
            self.io_errors = n;
            eprintln!("UCTL|INFO: uno-ring-blk: window {w}: {n} disk I/O errors so far (answered BLK_RESP_ERR_IO)");
        }
    }

    fn doorbell(&mut self, w: u32, e: &io::Error) {
        if !self.doorbell {
            self.doorbell = true;
            eprintln!("UCTL|INFO: uno-ring-blk: window {w}: doorbell write failed: {e}");
        }
    }
}

/// `clone BASE NEW`: a reflink if the file system can, otherwise a copy; NEW must not exist, and is
/// removed again if the copy fails.
fn clone(base: &str, new: &str) -> Result<(), Fail> {
    let src = File::open(base).map_err(fail(1, base))?;
    let size = src.metadata().map_err(fail(1, base))?.len();
    let mut dst = OpenOptions::new().write(true).create_new(true).open(new).map_err(fail(1, new))?;
    // SAFETY: FICLONE takes the source descriptor as its argument.
    let how = if unsafe { sys::ioctl(dst.as_raw_fd(), sys::FICLONE, src.as_raw_fd()) } == 0 {
        "reflink".to_string()
    } else {
        // EOPNOTSUPP (tmpfs, ext4), EXDEV (another file system), EINVAL: copy the bytes
        let why = io::Error::last_os_error();
        let copied = io::copy(&mut &src, &mut dst).and_then(|n| {
            if n == size {
                Ok(())
            } else {
                Err(io::Error::other(format!("copied {n} of {size} bytes")))
            }
        });
        if let Err(e) = copied.and_then(|()| dst.sync_all()) {
            drop(dst);
            let _ = std::fs::remove_file(new);
            return Err(Fail(1, format!("{new}: copy of {base}: {e}")));
        }
        format!("copy (no reflink here: {why})")
    };
    println!("UCTL|INFO: uno-ring-blk: {new} is a {how} of {base}, {size} bytes");
    Ok(())
}

/// `touch DEVICE`: the window is accessed the ways that a plain fault handler cannot emulate.
fn touch(device: &str) -> Result<(), Fail> {
    let dev = OpenOptions::new().read(true).write(true).open(device).map_err(fail(1, device))?;
    let win = mapping::Mapped::map(&dev).map_err(fail(1, format!("{device}: mmap")))?;
    win.memcpy_round_trip();
    let tmp = std::env::temp_dir().join(format!("uno-ring-touch-{}", std::process::id()));
    let f = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&tmp).map_err(fail(1, tmp.display()))?;
    let (p, len) = win.raw();
    // SAFETY: pwrite reads `len` bytes of the mapping, pread writes them; the kernel does the copies
    // (copy_from_user / copy_to_user), no Rust reference to the window is formed.
    let (w, r) = unsafe {
        let w = sys::syscall(18, i64::from(f.as_raw_fd()), p, len as i64, 0i64);
        let r = sys::syscall(17, i64::from(f.as_raw_fd()), p, len as i64, 0i64);
        (w, r)
    };
    let _ = std::fs::remove_file(&tmp);
    if w != len as i64 || r != len as i64 {
        return Err(Fail(1, format!("{device}: pwrite {w} / pread {r} of {len} bytes: {}", io::Error::last_os_error())));
    }
    // SAFETY: the mapping is not used after this.
    unsafe { sys::munmap(p.cast(), len) };
    println!("UCTL|INFO: uno-ring-blk: {device}: 4 MiB copied out and back by memcpy and by the kernel (pwrite/pread)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::uring::Uring;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::fd::AsRawFd;

    /// The hand-written io_uring against the kernel of the machine the tests run on: writes from a
    /// buffer, an fdatasync, reads into another, all in flight together, answered by tag.
    #[test]
    fn uring_reads_writes_and_syncs() {
        let path = std::env::temp_dir().join(format!("uno-ring-blk-uring-{}", std::process::id()));
        let mut f = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
        f.write_all(&vec![0u8; 64 * 4096]).unwrap();
        let mut ring = match Uring::new(16, f.as_raw_fd()) {
            Ok(r) => r,
            // a sandbox without io_uring (seccomp): the stand tests it in the service VM
            Err(e) if e.raw_os_error() == Some(38) || e.raw_os_error() == Some(1) => {
                let _ = std::fs::remove_file(&path);
                eprintln!("no io_uring here: {e}");
                return;
            }
            Err(e) => panic!("io_uring_setup: {e}"),
        };
        let src: Vec<u8> = (0..8 * 4096u32).map(|i| (i * 7 + 3) as u8).collect();
        for k in 0..8u32 {
            assert!(ring.write(u64::from(k) * 8192, src.as_ptr() as u64 + u64::from(k) * 4096, 4096, k));
        }
        ring.submit().unwrap();
        let mut got = std::collections::BTreeMap::new();
        while got.len() < 8 {
            ring.reap(|t, r| {
                got.insert(t, r);
            });
        }
        assert!(got.values().all(|&r| r == 4096), "{got:?}");
        assert!(ring.fdatasync(100));
        ring.submit().unwrap();
        let mut sync = None;
        while sync.is_none() {
            ring.reap(|t, r| sync = Some((t, r)));
        }
        assert_eq!(sync, Some((100, 0)));
        let mut dst = vec![0u8; 8 * 4096];
        for k in 0..8u32 {
            assert!(ring.read(u64::from(k) * 8192, dst.as_mut_ptr() as u64 + u64::from(k) * 4096, 4096, 10 + k));
        }
        ring.submit().unwrap();
        got.clear();
        while got.len() < 8 {
            ring.reap(|t, r| {
                got.insert(t, r);
            });
        }
        assert!(got.iter().all(|(&t, &r)| (10..18).contains(&t) && r == 4096), "{got:?}");
        assert_eq!(src, dst);
        let mut whole = Vec::new();
        f.seek(SeekFrom::Start(8192)).unwrap();
        f.read_to_end(&mut whole).unwrap();
        assert_eq!(&whole[..4096], &src[4096..8192]);
        let _ = std::fs::remove_file(&path);
    }
}
