// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The network backend of a VM in the service VM (docs/RING_CONTRACT_1110.md §2, §4, §5 R4).
//!
//! `uno-ring-net DEVICE WINDOW TAP --guest MAC IP [--bridge BR] [--ready FILE] [--stats FILE] [--mmds FD MAC IP]`
//!   maps ring window WINDOW from DEVICE (`/dev/uno-ring<WINDOW>`), makes tap device TAP (and, with
//!   `--bridge`, bridge BR if it is not there yet, with TAP in it; both up), publishes the network's
//!   info, touches the `--ready` file, and moves frames between the VM's sDDF net queues and TAP until
//!   the window is taken away (the VM was destroyed): exit 0. MAC/IP are the guest's (CREATE's
//!   guest_mac/guest_ip4): what the guest sends must come from them (the VMM's V13 filter already
//!   drops the rest; a frame in the window that does not is counted as foreign and not sent on), and
//!   only frames for MAC (or broadcast/multicast) are given to it. While the VMM has plugged the queues
//!   (PAUSE) nothing is read from TAP. The `--stats` file holds one line of counters (rewritten as they
//!   change, at most every 100 ms, and at the end).
//!   `--mmds FD MAC IP` (gap 2.4, docs/B1_MMDS.md §5): FD is an open tap device of this VM's MMDS (its
//!   uno-backend made it in a network namespace of its own, the MMDS server on IP:80 there, MAC its
//!   address): the guest's IPv4 to IP (its destination MAC made MAC) and its ARP for IP go to FD
//!   instead of TAP (`uno_ring_blk::net::mmds_divert`), and FD's frames are given to the guest as TAP's
//!   are. No other VM's frames reach FD: it is this window's.
//! `uno-ring-net http PORT BODY [--log FILE] [--hold-at BYTES --mark FILE --go FILE]`
//!   the stand's HTTP server (the service VM's busybox has none): GET /body answers BODY (with
//!   `--hold-at`: after BYTES of it the `--mark` file is made and the rest waits for the `--go` file),
//!   any other path is appended to the `--log` file and answered "ok".
//!
//! Exit 2: bad arguments, or the window has no VM on the ring board (F-SINK, gap 8.1) or no network
//! header for WINDOW (refused before anything is written into it). Exit 1: an I/O error at start (device, tap, bridge), or the device's wait failing
//! while the window is still there. A hostile queue index stops serving the window (one line), the
//! process waits for the window to go as `uno-ring-blk` does.
//!
//! The logic over the window is the safe `uno_ring_blk::net` (every index, descriptor and frame
//! through `uno-ring`'s checked functions); the only `unsafe` is in `mapping`, and here the ioctls
//! and `poll` (system calls on descriptors this program owns).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use uno_ring::NET_BUF;
use uno_ring_blk::net::{mmds_divert, Guest, NetHostile, NetServer};

mod mapping;
mod sys;

const USAGE: &str = "usage: uno-ring-net DEVICE WINDOW TAP --guest MAC IP [--bridge BR] [--ready FILE] [--stats FILE] \
                     [--mmds FD MAC IP]\n       \
                     uno-ring-net http PORT BODY [--log FILE] [--hold-at BYTES --mark FILE --go FILE]";

/// How the program ends: the message, and the exit status.
struct Fail(u8, String);

fn fail<E: std::fmt::Display>(code: u8, what: impl std::fmt::Display) -> impl FnOnce(E) -> Fail {
    move |e| Fail(code, format!("{what}: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("http") => parse_http(&args[1..]).map_err(|m| Fail(2, m)).and_then(http),
        _ => parse_args(args).map_err(|m| Fail(2, m)).and_then(serve),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail(code, msg)) => {
            eprintln!("UCTL|FAIL: uno-ring-net: {msg}");
            ExitCode::from(code)
        }
    }
}

struct Args {
    device: String,
    window: u32,
    tap: String,
    bridge: Option<String>,
    guest: Guest,
    ready: Option<String>,
    stats: Option<String>,
    mmds: Option<Mmds>,
}

/// `--mmds FD MAC IP`: the VM's MMDS tap (an inherited descriptor), its MAC, the service's address.
struct Mmds {
    fd: i32,
    mac: [u8; 6],
    ip4: [u8; 4],
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let v: Vec<u8> = s.split(':').map(|b| u8::from_str_radix(b, 16)).collect::<Result<_, _>>().ok()?;
    <[u8; 6]>::try_from(v).ok()
}

fn parse_ip4(s: &str) -> Option<[u8; 4]> {
    s.parse::<std::net::Ipv4Addr>().ok().map(|a| a.octets())
}

fn parse_args(args: Vec<String>) -> Result<Args, String> {
    let mut pos = Vec::new();
    let (mut bridge, mut guest, mut ready, mut stats, mut mmds) = (None, None, None, None, None);
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--bridge" => bridge = Some(it.next().ok_or("--bridge needs a name")?),
            "--ready" => ready = Some(it.next().ok_or("--ready needs a file")?),
            "--stats" => stats = Some(it.next().ok_or("--stats needs a file")?),
            "--guest" => {
                let (m, i) = (it.next().unwrap_or_default(), it.next().unwrap_or_default());
                let mac = parse_mac(&m).ok_or(format!("--guest: MAC as aa:bb:cc:dd:ee:ff, not {m:?}"))?;
                let ip4 = parse_ip4(&i).ok_or(format!("--guest: IPv4 address, not {i:?}"))?;
                guest = Some(Guest { mac, ip4 });
            }
            "--mmds" => {
                let (f, m, i) = (it.next().unwrap_or_default(), it.next().unwrap_or_default(), it.next().unwrap_or_default());
                let fd = f.parse::<i32>().ok().filter(|&fd| fd > 2).ok_or(format!("--mmds: FD is an open descriptor > 2, not {f:?}"))?;
                let mac = parse_mac(&m).ok_or(format!("--mmds: MAC as aa:bb:cc:dd:ee:ff, not {m:?}"))?;
                let ip4 = parse_ip4(&i).ok_or(format!("--mmds: IPv4 address, not {i:?}"))?;
                mmds = Some(Mmds { fd, mac, ip4 });
            }
            _ if a.starts_with("--") => return Err(format!("unknown option {a}\n{USAGE}")),
            _ => pos.push(a),
        }
    }
    let [device, window, tap] = <[String; 3]>::try_from(pos).map_err(|_| USAGE.to_string())?;
    let window = window.parse().map_err(|_| format!("WINDOW must be a number, not {window:?}"))?;
    let guest = guest.ok_or(format!("--guest MAC IP is needed\n{USAGE}"))?;
    for n in [Some(&tap), bridge.as_ref()].into_iter().flatten() {
        if n.is_empty() || n.len() >= sys::IFNAMSIZ {
            return Err(format!("interface name {n:?}: 1..15 bytes"));
        }
    }
    Ok(Args { device, window, tap, bridge, guest, ready, stats, mmds })
}

/// How long a quiet wait lasts before the window, the plug and rx active are looked at again.
const IDLE_MS: i32 = 200;
/// Frames moved per direction in one pass at most (then the other direction, the doorbell).
const BATCH: usize = 128;

fn serve(a: Args) -> Result<(), Fail> {
    let w = a.window;
    let mut dev = OpenOptions::new().read(true).write(true).open(&a.device).map_err(fail(1, &a.device))?;
    let mut win = mapping::Mapped::map(&dev).map_err(fail(1, format!("{}: mmap", a.device)))?;
    win.map_board(&dev, w).map_err(fail(1, format!("{}: mmap of the ring board", a.device)))?;
    let Some(mut server) = NetServer::attach(&win, w, a.guest) else {
        return Err(Fail(
            2,
            format!(
                "{}: window {w} has no VM on the ring board, or no network header for it (magic, version, kind or number \
                 differ): not serving it",
                a.device
            ),
        ));
    };
    let mut tap = net::tap(&a.tap).map_err(fail(1, format!("tap {}", a.tap)))?;
    if let Some(br) = &a.bridge {
        net::bridge(br, &a.tap).map_err(fail(1, format!("bridge {br} with {}", a.tap)))?;
    }
    net::up(&a.tap).map_err(fail(1, format!("{} up", a.tap)))?;
    let mut mmds = match &a.mmds {
        Some(m) => Some((net::inherited(m.fd).map_err(fail(1, format!("--mmds descriptor {}", m.fd)))?, m.mac, m.ip4)),
        None => None,
    };
    // this end's MAC (informational for the VMM): locally administered, of the window
    let own = [0x02, 0x75, 0x6e, 0x6f, (w >> 8) as u8, w as u8];
    server.publish_info(&mut win, own);
    let vm = server.vm();
    let g = a.guest;
    println!(
        "UCTL|INFO: uno-ring-net: window {w} of vm {} (incarnation {}): tap {}{}, guest {} {}, MTU {}{}, ready",
        vm.0,
        vm.1,
        a.tap,
        a.bridge.as_deref().map(|b| format!(" in bridge {b}")).unwrap_or_default(),
        g.mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"),
        std::net::Ipv4Addr::from(g.ip4),
        uno_ring::NET_MTU,
        a.mmds.as_ref().map(|m| format!(", MMDS {}", std::net::Ipv4Addr::from(m.ip4))).unwrap_or_default()
    );
    if let Some(f) = &a.ready {
        File::create(f).map_err(fail(1, f))?;
    }

    let mut frame = [0u8; NET_BUF as usize];
    let mut stats = Stats::new(a.stats.clone());
    let mut wk = Wake::default();
    let (mut plugged, mut plugs, mut stopped_said) = (false, 0u64, false);
    loop {
        if !server.still_there(&win) {
            let c = server.counters();
            stats.write(&server, &win, plugged, plugs, true);
            println!(
                "UCTL|INFO: uno-ring-net: window {w} is gone (the VM was destroyed): {} frames to the guest ({} bytes), {} \
                 from it ({} bytes), {} foreign, {} not for it, {} without a buffer, {} descriptors refused, {} plugs, MMDS {} \
                 frames from the guest and {} to it",
                c.rx_frames,
                c.rx_bytes,
                c.tx_frames,
                c.tx_bytes,
                c.tx_foreign,
                c.rx_not_for,
                c.rx_no_buffer,
                c.refused_offset + c.refused_len,
                plugs,
                stats.mmds_tx,
                stats.mmds_rx
            );
            return Ok(());
        }
        let p = server.plugged(&win);
        if p != plugged {
            plugged = p;
            plugs += u64::from(p);
            if p && wk.unplug == 0 {
                wk.plug = now_us(); // the RESTORE's plug: its VMM has loaded the snapshot
                wk.changed = true;
            }
            if !p && wk.unplug == 0 {
                wk.unplug = now_us();
                wk.changed = true;
            }
            println!(
                "UCTL|INFO: uno-ring-net: window {w}: {}",
                if p { "plugged (PAUSE): nothing is read from the tap" } else { "unplugged, serving again" }
            );
            stats.write(&server, &win, plugged, plugs, true);
        }
        let mut busy = false;
        // the guest's frames out to the tap (also while plugged: what it queued before)
        for _ in 0..BATCH {
            let Some(n) = server.tx_next(&mut win, &mut frame) else { break };
            busy = true;
            wk.tx(&frame[..n]);
            // a full tap queue (ENOBUFS, EAGAIN) drops the frame, as a wire would
            match &mut mmds {
                Some((m, mac, ip)) if mmds_divert(&mut frame[..n], *ip, *mac) => {
                    stats.mmds_tx += 1;
                    let _ = m.write(&frame[..n]);
                }
                _ => {
                    let _ = tap.write(&frame[..n]);
                }
            }
        }
        // the tap's frames in to the guest, as long as the VMM has free buffers
        let mut rx_room = false;
        if !plugged {
            for _ in 0..BATCH {
                let Some(b) = server.rx_take(&mut win) else { break };
                rx_room = true;
                // the MMDS's answers first (a few small frames), then the tap's
                let from_mmds = match &mut mmds {
                    Some((m, _, _)) => m.read(&mut frame).ok(),
                    None => None,
                };
                if let Some(n) = from_mmds {
                    busy = true;
                    stats.mmds_rx += 1;
                    server.rx_give(&mut win, b, &frame[..n]);
                    continue;
                }
                match tap.read(&mut frame) {
                    Ok(n) => {
                        busy = true;
                        wk.rx();
                        server.rx_give(&mut win, b, &frame[..n]);
                    }
                    Err(_) => {
                        // WouldBlock: nothing waiting (the buffer is kept for the next frame)
                        server.rx_keep(b);
                        rx_room = true;
                        break;
                    }
                }
            }
        }
        server.poke(&mut win);
        if server.take_signal() {
            let _ = dev.write(&[1]);
        }
        if let (Some(h), false) = (server.stopped(), stopped_said) {
            stopped_said = true;
            let what = match h {
                NetHostile::RxFreeTail(t) => format!("rx free tail {t}"),
                NetHostile::RxActiveHead(t) => format!("rx active head {t}"),
                NetHostile::TxActiveTail(t) => format!("tx active tail {t}"),
                NetHostile::TxFreeHead(t) => format!("tx free head {t}"),
            };
            println!("UCTL|INFO: uno-ring-net: window {w}: the VMM wrote {what} (cannot be right): the window is not served any more");
        }
        if std::mem::take(&mut wk.changed) {
            stats.wake = wk.line();
        }
        stats.write(&server, &win, plugged, plugs, false);
        if busy {
            continue;
        }
        // Wait for a doorbell of the cell or a frame on the tap (only when there is a buffer for it and
        // the queues are not plugged), at most IDLE_MS.
        let wake = rx_room && !plugged;
        let m = mmds.as_ref().map(|(m, _, _)| m.as_raw_fd());
        match wait(&mut dev, wake.then_some(tap.as_raw_fd()), m.filter(|_| wake)) {
            Ok(timed_out) => wk.waited(timed_out, wake),
            Err(e) => {
                if !server.still_there(&win) {
                    continue;
                }
                return Err(Fail(1, format!("{}: waiting for the doorbell: {e}", a.device)));
            }
        }
    }
}

/// CLOCK_MONOTONIC in microseconds (unoctl's now_us in the same service VM).
fn now_us() -> i64 {
    let mut t = sys::Timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes the struct timespec it is given.
    unsafe { sys::clock_gettime(sys::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec * 1_000_000 + t.tv_nsec / 1000
}

/// docs/X1_G1_HW.md day 2: the wake of the VM as this backend sees it, from the first unplug (RESUME) to the
/// guest's first ICMP echo reply: when it first had a frame for the guest (from the tap), the guest's first frame
/// and its kind, the echo reply, how many frames went to the guest before it, and how this loop waited meanwhile
/// (on a doorbell or a frame, or IDLE_MS ran out). In the `--stats` line as `w_*` (us of CLOCK_MONOTONIC; 0 = not yet).
#[derive(Default)]
struct Wake {
    plug: i64,
    unplug: i64,
    rx1: i64,
    tx1: i64,
    echo: i64,
    tx1_kind: u32,
    /// The guest's first frame if it is ARP: op << 24 | broadcast << 16 | target IPv4's last byte << 8 | sender's.
    tx1_arp: u32,
    rx_before: u64,
    waits: u64,
    idle_outs: u64,
    deaf_waits: u64,
    /// Something above moved since `line` was last taken.
    changed: bool,
}

impl Wake {
    fn open(&self) -> bool {
        self.unplug != 0 && self.echo == 0
    }

    fn rx(&mut self) {
        if self.open() {
            self.rx_before += 1;
            self.changed = true;
            if self.rx1 == 0 {
                self.rx1 = now_us();
            }
        }
    }

    /// A frame of the guest: kind = ethertype << 16 | IPv4 protocol << 8 | ICMP type (0xff: not ICMP).
    fn tx(&mut self, f: &[u8]) {
        if !self.open() || f.len() < 14 {
            return;
        }
        let t = now_us();
        self.changed = true;
        let ty = u32::from(f[12]) << 8 | u32::from(f[13]);
        let ihl = if f.len() > 14 { usize::from(f[14] & 15) * 4 } else { 0 };
        let proto = if ty == 0x0800 && f.len() >= 34 { f[23] } else { 0 };
        let icmp = if proto == 1 && f.len() > 14 + ihl { f[14 + ihl] } else { 0xff };
        if self.tx1 == 0 {
            self.tx1 = t;
            self.tx1_kind = ty << 16 | u32::from(proto) << 8 | u32::from(icmp);
            if ty == 0x0806 && f.len() >= 42 {
                let bcast = f[..6].iter().all(|&b| b == 0xff);
                self.tx1_arp = u32::from(f[21]) << 24 | u32::from(bcast) << 16 | u32::from(f[41]) << 8 | u32::from(f[31]);
            }
        }
        if proto == 1 && icmp == 0 {
            self.echo = t;
        }
    }

    /// `timed_out`: poll ran out (IDLE_MS); `tap`: it was waiting for the tap too.
    fn waited(&mut self, timed_out: bool, tap: bool) {
        if self.open() {
            self.waits += 1;
            self.changed = true;
            self.idle_outs += u64::from(timed_out);
            self.deaf_waits += u64::from(!tap);
        }
    }

    fn line(&self) -> String {
        format!(
            " w_plug {} w_unplug {} w_rx1 {} w_tx1 {} w_tx1_kind {} w_tx1_arp {} w_echo {} w_rx_before {} w_waits {} w_idle_outs {} w_deaf_waits {}",
            self.plug,
            self.unplug,
            self.rx1,
            self.tx1,
            self.tx1_kind,
            self.tx1_arp,
            self.echo,
            self.rx_before,
            self.waits,
            self.idle_outs,
            self.deaf_waits
        )
    }
}

/// Block until the cell rang, the tap or the MMDS tap has a frame (`tap`, `mmds`), or IDLE_MS passed
/// (`Ok(true)`); consume the doorbell.
fn wait(dev: &mut File, tap: Option<i32>, mmds: Option<i32>) -> io::Result<bool> {
    let mut fds = [
        sys::PollFd { fd: dev.as_raw_fd(), events: sys::POLLIN, revents: 0 },
        sys::PollFd { fd: tap.unwrap_or(-1), events: sys::POLLIN, revents: 0 },
        sys::PollFd { fd: mmds.unwrap_or(-1), events: sys::POLLIN, revents: 0 },
    ];
    // SAFETY: three valid pollfd entries (a negative fd is ignored by poll).
    let r = unsafe { sys::poll(fds.as_mut_ptr(), 3, IDLE_MS) };
    if r < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::Interrupted { Ok(false) } else { Err(e) };
    }
    if fds[0].revents & sys::POLLIN != 0 {
        let mut b = [0u8; 8];
        match dev.read(&mut b) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "end of file")),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(r == 0)
}

/// The `--stats` file: one line, rewritten (to a temporary file, then renamed) when the counters
/// changed, at most every 100 ms unless `now`.
struct Stats {
    path: Option<String>,
    last: String,
    at: Instant,
    /// Frames of the guest diverted to the MMDS tap, frames from it given to the guest.
    mmds_tx: u64,
    mmds_rx: u64,
    /// The wake's marks (`Wake::line`), at the end of the line.
    wake: String,
}

impl Stats {
    fn new(path: Option<String>) -> Self {
        Stats {
            path,
            last: String::new(),
            at: Instant::now() - Duration::from_secs(1),
            mmds_tx: 0,
            mmds_rx: 0,
            wake: String::new(),
        }
    }

    fn write(&mut self, s: &NetServer, win: &mapping::Mapped, plugged: bool, plugs: u64, now: bool) {
        let Some(path) = &self.path else { return };
        if !now && self.at.elapsed() < Duration::from_millis(100) {
            return;
        }
        let c = s.counters();
        let d = s.vmm_drops(win);
        let line = format!(
            "rx {} rx_bytes {} tx {} tx_bytes {} foreign {} not_for {} no_buffer {} refused {} vmm_dropped {} vmm_mac {} \
             vmm_ip {} plugged {} plugs {} stopped {} mmds_tx {} mmds_rx {}{}\n",
            c.rx_frames,
            c.rx_bytes,
            c.tx_frames,
            c.tx_bytes,
            c.tx_foreign,
            c.rx_not_for,
            c.rx_no_buffer,
            c.refused_offset + c.refused_len,
            d.dropped,
            d.mac,
            d.ip,
            u8::from(plugged),
            plugs,
            u8::from(s.stopped().is_some()),
            self.mmds_tx,
            self.mmds_rx,
            self.wake
        );
        if line == self.last {
            return;
        }
        self.at = Instant::now();
        let tmp = format!("{path}.tmp");
        if std::fs::write(&tmp, &line).and_then(|()| std::fs::rename(&tmp, path)).is_ok() {
            self.last = line;
        }
    }
}

mod net {
    //! The tap device and the bridge, through the kernel's ioctls (no `ip`/`brctl` needed).
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    use crate::sys;

    const O_NONBLOCK: i32 = 0o4000;

    fn ifreq(name: &str) -> sys::IfReq {
        let mut r = sys::IfReq { name: [0; sys::IFNAMSIZ], data: [0; 24] };
        r.name[..name.len()].copy_from_slice(name.as_bytes());
        r
    }

    fn check(r: i32) -> io::Result<()> {
        if r < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// A socket for the interface ioctls, closed on drop.
    struct Sock(i32);

    impl Sock {
        fn new() -> io::Result<Sock> {
            // SAFETY: a plain system call.
            let fd = unsafe { sys::socket(sys::AF_INET, sys::SOCK_DGRAM | sys::SOCK_CLOEXEC, 0) };
            check(fd).map(|()| Sock(fd))
        }

        fn ioctl(&self, req: u64, r: &mut sys::IfReq) -> io::Result<()> {
            // SAFETY: `r` is a 40-byte struct ifreq the kernel reads and writes.
            check(unsafe { sys::ioctl(self.0, req, r as *mut sys::IfReq) })
        }
    }

    impl Drop for Sock {
        fn drop(&mut self) {
            // SAFETY: closes the descriptor this value owns.
            unsafe { sys::close(self.0) };
        }
    }

    /// The tap device `name` (made, or attached to if it exists), non-blocking, no packet info header.
    pub fn tap(name: &str) -> io::Result<File> {
        let f = OpenOptions::new().read(true).write(true).custom_flags(O_NONBLOCK).open("/dev/net/tun")?;
        let mut r = ifreq(name);
        r.data[0..2].copy_from_slice(&(sys::IFF_TAP | sys::IFF_NO_PI).to_ne_bytes());
        // SAFETY: TUNSETIFF reads the struct ifreq.
        check(unsafe { sys::ioctl(f.as_raw_fd(), sys::TUNSETIFF, &mut r as *mut sys::IfReq) })?;
        Ok(f)
    }

    /// Bridge `br` (made unless it exists), `port` in it, the bridge up.
    pub fn bridge(br: &str, port: &str) -> io::Result<()> {
        let s = Sock::new()?;
        let name = std::ffi::CString::new(br).map_err(io::Error::other)?;
        // SAFETY: SIOCBRADDBR reads a NUL-terminated name.
        let r = unsafe { sys::ioctl(s.0, sys::SIOCBRADDBR, name.as_ptr()) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(17) {
                return Err(e); // not EEXIST: a second VM on the same segment finds it there
            }
        }
        let mut p = ifreq(port);
        s.ioctl(sys::SIOCGIFINDEX, &mut p)?;
        let mut b = ifreq(br);
        b.data[0..4].copy_from_slice(&p.data[0..4]);
        s.ioctl(sys::SIOCBRADDIF, &mut b)?;
        up(br)
    }

    /// The descriptor `fd` this process was given (`--mmds`): an open tap device, made non-blocking
    /// here (the flag belongs to the open file, which the parent never reads).
    pub fn inherited(fd: i32) -> io::Result<File> {
        // SAFETY: plain system calls on a descriptor number; F_GETFL fails (EBADF) if it is not open.
        let fl = unsafe { sys::fcntl(fd, sys::F_GETFL) };
        check(fl)?;
        check(unsafe { sys::fcntl(fd, sys::F_SETFL, fl | O_NONBLOCK) })?;
        check(unsafe { sys::fcntl(fd, sys::F_SETFD, sys::FD_CLOEXEC) })?;
        // SAFETY: the descriptor is open (above) and owned by this program from here on: nothing else
        // in it uses the number.
        Ok(unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(fd) })
    }

    /// Interface `name` up.
    pub fn up(name: &str) -> io::Result<()> {
        let s = Sock::new()?;
        let mut r = ifreq(name);
        s.ioctl(sys::SIOCGIFFLAGS, &mut r)?;
        let flags = i16::from_ne_bytes([r.data[0], r.data[1]]) | sys::IFF_UP;
        r.data[0..2].copy_from_slice(&flags.to_ne_bytes());
        s.ioctl(sys::SIOCSIFFLAGS, &mut r)
    }
}

// ---- the stand's HTTP server ----

struct Http {
    port: u16,
    body: String,
    log: Option<String>,
    hold: Option<(u64, String, String)>,
}

fn parse_http(args: &[String]) -> Result<Http, String> {
    let mut pos = Vec::new();
    let (mut log, mut hold_at, mut mark, mut go) = (None, None, None, None);
    let mut it = args.iter().cloned();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--log" => log = Some(it.next().ok_or("--log needs a file")?),
            "--mark" => mark = Some(it.next().ok_or("--mark needs a file")?),
            "--go" => go = Some(it.next().ok_or("--go needs a file")?),
            "--hold-at" => {
                let n = it.next().ok_or("--hold-at needs a number")?;
                hold_at = Some(n.parse::<u64>().map_err(|_| format!("--hold-at: bytes, not {n:?}"))?);
            }
            _ if a.starts_with("--") => return Err(format!("unknown option {a}\n{USAGE}")),
            _ => pos.push(a),
        }
    }
    let [port, body] = <[String; 2]>::try_from(pos).map_err(|_| USAGE.to_string())?;
    let port = port.parse().map_err(|_| format!("PORT must be a number, not {port:?}"))?;
    let hold = match (hold_at, mark, go) {
        (Some(n), Some(m), Some(g)) => Some((n, m, g)),
        (None, None, None) => None,
        _ => return Err("--hold-at, --mark and --go go together".to_string()),
    };
    Ok(Http { port, body, log, hold })
}

fn http(h: Http) -> Result<(), Fail> {
    let l = TcpListener::bind(("0.0.0.0", h.port)).map_err(fail(1, format!("port {}", h.port)))?;
    println!("UCTL|INFO: uno-ring-net http: serving {} as /body on port {}", h.body, h.port);
    for s in l.incoming() {
        let Ok(s) = s else { continue };
        if let Err(e) = http_one(&h, s) {
            println!("UCTL|INFO: uno-ring-net http: a request failed: {e}");
        }
    }
    Ok(())
}

fn http_one(h: &Http, mut s: TcpStream) -> io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    let mut req = Vec::new();
    let mut b = [0u8; 1024];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 8192 {
        let n = s.read(&mut b)?;
        if n == 0 {
            break;
        }
        req.extend_from_slice(&b[..n]);
    }
    let line = String::from_utf8_lossy(&req);
    let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
    if path == "/body" {
        let mut f = File::open(&h.body)?;
        let size = f.metadata()?.len();
        s.write_all(format!("HTTP/1.0 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n").as_bytes())?;
        let t0 = Instant::now();
        let mut sent = 0u64;
        let mut chunk = vec![0u8; 16384];
        loop {
            if let Some((at, mark, go)) = &h.hold {
                if sent >= *at && sent - (chunk.len() as u64) < *at {
                    // the first BYTES are out: say so, and wait for the go
                    File::create(mark)?;
                    println!("UCTL|INFO: uno-ring-net http: {sent} bytes of /body sent, holding for {go}");
                    let end = Instant::now() + Duration::from_secs(900);
                    while std::fs::metadata(go).is_err() && Instant::now() < end {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
            }
            let n = f.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            s.write_all(&chunk[..n])?;
            sent += n as u64;
        }
        println!("UCTL|INFO: uno-ring-net http: /body: {sent} bytes sent in {} ms", t0.elapsed().as_millis());
    } else {
        if let Some(log) = &h.log {
            let mut f = OpenOptions::new().create(true).append(true).open(log)?;
            writeln!(f, "{path}")?;
        }
        s.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n")?;
    }
    Ok(())
}
