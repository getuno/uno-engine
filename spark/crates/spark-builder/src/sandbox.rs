// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A build subprocess under limits: its own session and process group (killed as a whole), a
//! wall-clock timeout, rlimits (CPU, data, file size, no core dumps, open files), a watchdog on
//! the resident memory of the whole group, lower priority, and — if asked — no network (a fresh
//! user + network namespace: only a loopback that is down). Killed with the builder
//! (`PR_SET_PDEATHSIG`).
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct Jail {
    pub wall: Duration,
    pub cpu_secs: u64,
    pub data_bytes: u64,
    /// Resident memory of the process group together; 0: not watched.
    pub rss_bytes: u64,
    pub fsize_bytes: u64,
    pub deny_network: bool,
    /// Paths the build must not read (the signing key): covered in its own mount namespace.
    pub hide: Vec<Hidden>,
    pub nice: i32,
}

/// Why the jail killed the process group itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Killed {
    Wall,
    Memory,
}

#[derive(Debug)]
pub struct Ran {
    /// Exit code, if it exited.
    pub code: Option<i32>,
    /// Signal that ended it, if one did (`SIGXCPU`: CPU limit, `SIGXFSZ`: file size limit).
    pub signal: Option<i32>,
    pub killed: Option<Killed>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// User + system CPU of the process and the children it waited for.
    pub cpu: Duration,
    pub wall: Duration,
    /// Highest resident memory of the group the watchdog saw.
    pub peak_rss: u64,
}

impl Ran {
    pub fn ok(&self) -> bool {
        self.code == Some(0) && self.killed.is_none()
    }
}

/// Output kept per stream; the rest is read and dropped.
const KEEP: usize = 256 << 10;

fn rlimit(res: libc::__rlimit_resource_t, soft: u64, hard: u64) -> std::io::Result<()> {
    let r = libc::rlimit { rlim_cur: soft as libc::rlim_t, rlim_max: hard as libc::rlim_t };
    if unsafe { libc::setrlimit(res, &r) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// A path to cover in the child's own mount namespace: a folder with an empty read-only tmpfs, a
/// file with `/dev/null`. Prepared before the fork (no allocation in the child).
#[derive(Clone, Debug)]
pub struct Hidden {
    pub path: std::ffi::CString,
    pub dir: bool,
}

impl Hidden {
    pub fn new(p: &std::path::Path) -> std::io::Result<Hidden> {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::fs::metadata(p)?.is_dir();
        Ok(Hidden { path: std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(std::io::Error::other)?, dir })
    }
}

/// A fresh user namespace (with a mount namespace, and a network namespace if `net`). `uid_map`
/// maps the builder's own uid to itself, so the toolchain still is "us" for `getpwuid` (wizer,
/// started by componentize-js with an empty environment, finds its cache directory that way) —
/// without it the child would be `nobody` with home `/nonexistent`. Then every `hide` path is
/// covered: the signing key (and whatever else the operator lists) is not readable by the build
/// even though it runs as the same uid. A mount namespace owned by a new user namespace gets
/// slave copies of the mounts, so nothing done here propagates back.
fn enter_namespaces(uid_map: &[u8], net: bool, hide: &[Hidden]) -> std::io::Result<()> {
    let flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | if net { libc::CLONE_NEWNET } else { 0 };
    if unsafe { libc::unshare(flags) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = unsafe { libc::open(c"/proc/self/uid_map".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let n = unsafe { libc::write(fd, uid_map.as_ptr().cast(), uid_map.len()) };
    unsafe { libc::close(fd) };
    if n != uid_map.len() as isize {
        return Err(std::io::Error::last_os_error());
    }
    for h in hide {
        let r = unsafe {
            if h.dir {
                libc::mount(c"none".as_ptr(), h.path.as_ptr(), c"tmpfs".as_ptr(), libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, c"size=4k,mode=0555".as_ptr().cast())
            } else {
                libc::mount(c"/dev/null".as_ptr(), h.path.as_ptr(), std::ptr::null(), libc::MS_BIND, std::ptr::null())
            }
        };
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn uid_map() -> Vec<u8> {
    let uid = unsafe { libc::getuid() };
    format!("{uid} {uid} 1\n").into_bytes()
}

/// Whether a child can be cut off the network here (unprivileged user namespaces allowed).
pub fn probe_network_isolation() -> Result<(), String> {
    let mut c = Command::new("/bin/true");
    let map = uid_map();
    unsafe {
        c.pre_exec(move || enter_namespaces(&map, true, &[]));
    }
    match c.status() {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("cannot run a build without network: probe exited with {s}")),
        Err(e) => Err(format!(
            "cannot run a build without network ({e}): unprivileged user namespaces are off on this machine \
             (kernel.unprivileged_userns_clone / kernel.apparmor_restrict_unprivileged_userns); \
             allow them, or run with SPARK_BUILD_NETWORK=allow (deny_network = false) knowingly"
        )),
    }
}

fn drain(mut r: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let (mut keep, mut buf) = (Vec::new(), [0u8; 16384]);
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = KEEP.saturating_sub(keep.len());
                    keep.extend_from_slice(&buf[..n.min(room)]);
                }
            }
        }
        keep
    })
}

/// Resident bytes of every process whose process group is `pgid`.
pub fn group_rss(pgid: i32) -> u64 {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
    let Ok(dir) = std::fs::read_dir("/proc") else { return 0 };
    let mut total = 0;
    for e in dir.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().filter(|n| n.bytes().all(|b| b.is_ascii_digit())) else { continue };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
        // pid (comm) state ppid pgrp … rss is field 24; comm may hold spaces and parentheses.
        let Some(rest) = stat.rfind(')').map(|i| &stat[i + 1..]) else { continue };
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.get(2).and_then(|g| g.parse::<i32>().ok()) == Some(pgid) {
            total += f.get(21).and_then(|r| r.parse::<u64>().ok()).unwrap_or(0) * page;
        }
    }
    total
}

/// Runs `cmd` in the jail to the end (or until killed). stdin is empty; stdout and stderr are
/// kept up to 256 KiB each.
pub fn run(mut cmd: Command, jail: &Jail) -> std::io::Result<Ran> {
    let j = jail.clone();
    let map = uid_map();
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(move || {
            // Own session and process group: the whole tree is killed together.
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong);
            libc::setpriority(libc::PRIO_PROCESS, 0, j.nice);
            // Soft limit: SIGXCPU; the hard one 5 s later: SIGKILL.
            rlimit(libc::RLIMIT_CPU, j.cpu_secs, j.cpu_secs + 5)?;
            rlimit(libc::RLIMIT_DATA, j.data_bytes, j.data_bytes)?;
            rlimit(libc::RLIMIT_FSIZE, j.fsize_bytes, j.fsize_bytes)?;
            rlimit(libc::RLIMIT_CORE, 0, 0)?;
            rlimit(libc::RLIMIT_NOFILE, 4096, 4096)?;
            if j.deny_network || !j.hide.is_empty() {
                enter_namespaces(&map, j.deny_network, &j.hide)?;
            }
            Ok(())
        });
    }
    let start = Instant::now();
    let mut child = cmd.spawn()?;
    let pid = child.id() as i32;
    let out = drain(child.stdout.take().expect("piped"));
    let err = drain(child.stderr.take().expect("piped"));
    let (mut status, mut usage): (libc::c_int, libc::rusage) = (0, unsafe { std::mem::zeroed() });
    let (mut killed, mut peak, mut last_watch) = (None, 0u64, Instant::now() - Duration::from_secs(1));
    loop {
        let r = unsafe { libc::wait4(pid, &mut status, libc::WNOHANG, &mut usage) };
        if r == pid {
            break;
        }
        if r < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                unsafe { libc::kill(-pid, libc::SIGKILL) };
                return Err(e);
            }
        }
        if killed.is_none() {
            if start.elapsed() > jail.wall {
                killed = Some(Killed::Wall);
            } else if jail.rss_bytes > 0 && last_watch.elapsed() >= Duration::from_millis(100) {
                last_watch = Instant::now();
                let rss = group_rss(pid);
                peak = peak.max(rss);
                if rss > jail.rss_bytes {
                    killed = Some(Killed::Memory);
                }
            }
            if killed.is_some() {
                unsafe { libc::kill(-pid, libc::SIGKILL) };
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let wall = start.elapsed();
    // Whatever the main process left running in its group goes with it (and releases the pipes).
    unsafe { libc::kill(-pid, libc::SIGKILL) };
    drop(child);
    let tv = |t: libc::timeval| Duration::from_secs(t.tv_sec as u64) + Duration::from_micros(t.tv_usec as u64);
    let (code, signal) = if libc::WIFEXITED(status) { (Some(libc::WEXITSTATUS(status)), None) } else { (None, libc::WIFSIGNALED(status).then(|| libc::WTERMSIG(status))) };
    Ok(Ran {
        code,
        signal,
        killed,
        stdout: out.join().unwrap_or_default(),
        stderr: err.join().unwrap_or_default(),
        cpu: tv(usage.ru_utime) + tv(usage.ru_stime),
        wall,
        peak_rss: peak,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jail() -> Jail {
        Jail { wall: Duration::from_secs(10), cpu_secs: 10, data_bytes: 1 << 30, rss_bytes: 1 << 30, fsize_bytes: 1 << 20, deny_network: false, hide: vec![], nice: 10 }
    }

    fn sh(script: &str, j: &Jail) -> Ran {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", script]);
        run(c, j).unwrap()
    }

    #[test]
    fn output_and_exit_code() {
        let r = sh("echo out; echo err >&2; exit 3", &jail());
        assert_eq!((r.code, r.signal, r.killed), (Some(3), None, None));
        assert_eq!(r.stdout, b"out\n");
        assert_eq!(r.stderr, b"err\n");
    }

    #[test]
    fn wall_clock_kills_the_whole_group() {
        let j = Jail { wall: Duration::from_millis(300), ..jail() };
        let marker = std::env::temp_dir().join(format!("sb-wall-{}", std::process::id()));
        let _ = std::fs::remove_file(&marker);
        // A grandchild that would outlive its parent: it must die with the group.
        let r = sh(&format!("(sleep 2; touch {}) & sleep 30", marker.display()), &j);
        assert_eq!(r.killed, Some(Killed::Wall));
        assert!(r.wall < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(2300));
        assert!(!marker.exists(), "a process of the group survived the kill");
    }

    #[test]
    fn cpu_limit_ends_a_spinning_process() {
        let j = Jail { cpu_secs: 1, ..jail() };
        let r = sh("while :; do :; done", &j);
        assert_eq!(r.signal, Some(libc::SIGXCPU));
        assert!(r.cpu >= Duration::from_millis(900), "{:?}", r.cpu);
    }

    #[test]
    fn file_size_limit_stops_a_writer() {
        let p = std::env::temp_dir().join(format!("sb-fsize-{}", std::process::id()));
        let r = sh(&format!("head -c 3000000 /dev/zero > {}", p.display()), &jail());
        let len = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        let _ = std::fs::remove_file(&p);
        assert!(!r.ok());
        assert!(len <= 1 << 20, "{len}");
    }

    #[test]
    fn memory_watchdog_kills_a_group_over_its_rss() {
        let j = Jail { rss_bytes: 64 << 20, data_bytes: 4 << 30, ..jail() };
        // ~200 MB resident in a shell variable's worth of memory: use a tool that keeps it.
        let r = sh("head -c 200000000 /dev/zero | tail -c 200000000 > /dev/null", &j);
        assert_eq!(r.killed, Some(Killed::Memory), "{r:?}");
    }

    #[test]
    fn no_network_when_denied() {
        if probe_network_isolation().is_err() {
            eprintln!("skipped: no unprivileged user namespaces here");
            return;
        }
        let j = Jail { deny_network: true, ..jail() };
        let r = sh("cat /proc/net/dev | tail -n +3 | wc -l; id -u", &j);
        // Only `lo` in a fresh network namespace, and still our own uid.
        let uid = unsafe { libc::getuid() };
        assert_eq!(String::from_utf8_lossy(&r.stdout), format!("1\n{uid}\n"), "{r:?}");
    }

    #[test]
    fn hidden_files_and_folders_are_not_readable_by_the_build() {
        if probe_network_isolation().is_err() {
            eprintln!("skipped: no unprivileged user namespaces here");
            return;
        }
        let d = std::env::temp_dir().join(format!("sb-hide-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("keys")).unwrap();
        std::fs::write(d.join("keys/signing.key"), "SECRET-A").unwrap();
        std::fs::write(d.join("other.key"), "SECRET-B").unwrap();
        let j = Jail { hide: vec![Hidden::new(&d.join("keys")).unwrap(), Hidden::new(&d.join("other.key")).unwrap()], ..jail() };
        let r = sh(&format!("cat {0}/keys/signing.key {0}/other.key; ls {0}/keys | wc -l; echo x > {0}/keys/new", d.display()), &j);
        let out = String::from_utf8_lossy(&r.stdout);
        assert!(!out.contains("SECRET"), "{r:?}");
        assert_eq!(out.trim(), "0", "{r:?}");
        assert!(!d.join("keys/new").exists());
        // Outside the jail nothing changed.
        assert_eq!(std::fs::read_to_string(d.join("keys/signing.key")).unwrap(), "SECRET-A");
        let _ = std::fs::remove_dir_all(&d);
    }
}
