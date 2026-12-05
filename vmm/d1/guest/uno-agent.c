/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: MIT
 */

/*
 * uno-vmm D1: the guest's exec agent (stand-in for the future guest agent). Listens on vsock port
 * 5000 (any CID: the VMM is the host, CID 2). One connection = one command:
 *
 *   request (VMM -> agent):  struct uxec_req, then cmd_len bytes of a shell command line
 *   answer  (agent -> VMM):  frames {u8 type, u8[3] 0, u32 len} + len bytes:
 *                            1 stdout, 2 stderr (any number, in the order produced),
 *                            3 exit (once, last): {i32 kind (0 exited, 1 killed by a signal,
 *                              2 timed out and killed), i32 code (exit code / signal), u64 run time us}
 *   then the agent closes the connection.
 *
 * The command runs as `/bin/sh -c <cmd>` in its own process group, stdin /dev/null. On timeout
 * (timeout_ms, 0 = none) the whole group gets SIGKILL. If the VMM closes the connection (or resets
 * it) before the end, the group is killed too. Every connection is served by its own child process;
 * the listener keeps nothing per connection (no fd, no memory) once that child has exited.
 *
 * I1 (docs/CLONE_IDENTITY.md §6.2–6.3): on the same port a request that starts with "UXI1" instead of "UXR1"
 * asks for a new identity — struct uxid_req {magic, mask, mac[6], reserved[2], timeout_ms} (20 bytes). The
 * agent applies the mask's bits in the order machine-id (1), SSH host keys (3), DHCP (2), MAC (0), each as a
 * /bin/sh -c step whose output goes back as stderr frames (the agent's log), then one exit frame
 * {kind 0, code = the bits that succeeded, run_us}; a malformed request gets {kind 4, code 0}. The order puts
 * the network last so that the log reaches the VMM over vsock, which does not depend on the MAC.
 *
 * UXI2 (CLONE_IDENTITY §6.4, 19.11: FORK in seL4 cells): "UXI2" = the UXI1 request + {ip4[4], prefix,
 * reserved[3]} (28 bytes). Mask bit 4 = a static IPv4 address: after the MAC (bit 0) the agent replaces the
 * interface's IPv4 addresses with ip4/prefix (routes through the interface put back), then sends a gratuitous ARP
 * (a raw frame from here: arping is not in every guest). An agent without UXI2 (the UXI1 one, the pre-I1 one)
 * closes the connection without a frame: UNO_ID DONE code=2, as for UXI1 in §6.2.
 *
 * Built statically on the stand host (gcc -static), put into the initrd as /root/uno-agent.
 * Little-endian, like the VMM (x86_64 on both sides).
 *
 * Status 21.10.2026: the UXI1 part was written without a stand (gcc -Wall syntax check only); the UXR1 part
 * ran on the D1 stand (QEMU) in 10.2026. 28.10: the UXI1 part ran on the U1 stand (scripts/u1/u1_check.py).
 * The same source with -DUNO_AGENT_PRE_I1 is the pre-I1 agent (U1 §7 item 6: UNO_ID DONE code=2 applied=0x1).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/vm_sockets.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include "../identity_args.h"

#define UXEC_PORT 5000
#define UXEC_MAGIC "UXR1"
#define UXEC_MAX_CMD 65536
#define UXID_MAGIC "UXI1"
#define UXID2_MAGIC "UXI2"

struct uxec_req {
    char magic[4];
    uint32_t timeout_ms;
    uint32_t cmd_len;
    uint32_t flags;
};

enum { FRAME_STDOUT = 1, FRAME_STDERR = 2, FRAME_EXIT = 3 };
struct uxec_frame {
    uint8_t type;
    uint8_t pad[3];
    uint32_t len;
};
struct uxec_exit {
    int32_t kind;
    int32_t code;
    uint64_t run_us;
};
struct uxid_req {
    char magic[4];
    uint32_t mask;
    uint8_t mac[6];
    uint8_t reserved[2];
    uint32_t timeout_ms;
};
_Static_assert(sizeof(struct uxid_req) == 20, "UXI1 request is 20 bytes");
/* UXI2 (CLONE_IDENTITY §6.4): UXI1's 20 bytes, then the IPv4 fields (zero without mask bit 4) */
struct uxid2_req {
    struct uxid_req v1; /* magic "UXI2" */
    uint8_t ip4[4];     /* network order: ip4[0] is the first octet */
    uint8_t prefix;
    uint8_t reserved[3];
};
_Static_assert(sizeof(struct uxid2_req) == 28, "UXI2 request is 28 bytes");

static uint64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static int read_full(int fd, void *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, (char *)buf + got, n - got);
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r <= 0) {
            return -1;
        }
        got += r;
    }
    return 0;
}

static int write_full(int fd, const void *buf, size_t n)
{
    size_t done = 0;
    while (done < n) {
        ssize_t r = write(fd, (const char *)buf + done, n - done);
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r <= 0) {
            return -1;
        }
        done += r;
    }
    return 0;
}

static int send_frame(int s, uint8_t type, const void *data, uint32_t len)
{
    struct uxec_frame f = { .type = type, .len = len };
    if (write_full(s, &f, sizeof(f)) < 0) {
        return -1;
    }
    return len ? write_full(s, data, len) : 0;
}

/* ---- I1: a new identity (UXI1) ---- */

#ifndef UNO_AGENT_PRE_I1 /* the UXI1 (identity) half: absent from the pre-I1 agent build */
static void agent_log(int s, const char *msg)
{
    send_frame(s, FRAME_STDERR, msg, (uint32_t)strlen(msg));
}

/* One step: /bin/sh -c cmd in its own process group, stdout and stderr to the VMM as stderr frames; SIGKILL
 * to the group at the deadline (0 = none). Returns the exit status (0 = done), -1 killed / timed out / not run.
 * A step that leaves a daemon behind (dhclient) must redirect that daemon's output itself, or the pipe never
 * closes: after the step's own exit the pipe is drained for 200 ms and then left alone, as serve() does. */
static int run_step(int s, const char *cmd, uint64_t deadline_us)
{
    int out[2];
    if (pipe2(out, O_CLOEXEC) < 0) {
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(out[0]);
        close(out[1]);
        return -1;
    }
    if (pid == 0) {
        setpgid(0, 0);
        int nul = open("/dev/null", O_RDONLY);
        dup2(nul, 0);
        dup2(out[1], 1);
        dup2(out[1], 2);
        signal(SIGPIPE, SIG_DFL);
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    setpgid(pid, pid);
    close(out[1]);
    int pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (pidfd < 0) {
        kill(-pid, SIGKILL);
        close(out[0]);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR);
        return -1;
    }
    struct pollfd p[2] = { { .fd = out[0], .events = POLLIN }, { .fd = pidfd, .events = POLLIN } };
    int exited = 0, timed_out = 0, pipe_open = 1;
    uint64_t drain_until = 0;
    static char buf[8192];
    while (pipe_open || !exited) {
        uint64_t t = now_us(), until = 0;
        if (!exited && deadline_us) {
            if (t >= deadline_us) {
                timed_out = 1;
                break;
            }
            until = deadline_us;
        }
        if (exited) {
            if (t >= drain_until) {
                break;
            }
            until = drain_until;
        }
        int wait_ms = until ? (int)((until - t + 999) / 1000) : -1;
        int n = poll(p, 2, wait_ms);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (pipe_open && (p[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(out[0], buf, sizeof(buf));
            if (r > 0) {
                send_frame(s, FRAME_STDERR, buf, (uint32_t)r); /* the VMM gone: the step still completes */
            } else if (r == 0 || errno != EINTR) {
                pipe_open = 0;
                p[0].fd = -1;
            }
        }
        if (!exited && (p[1].revents & POLLIN)) {
            exited = 1;
            p[1].fd = -1;
            drain_until = now_us() + 200000;
        }
    }
    close(pidfd);
    close(out[0]);
    if (timed_out) {
        kill(-pid, SIGKILL);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR);
    if (timed_out || !WIFEXITED(status)) {
        return -1;
    }
    return WEXITSTATUS(status);
}

/* The steps (CLONE_IDENTITY §6.3). The interface: the first of /sys/class/net driven by virtio_net, else eth0.
 * Commands that leave a daemon behind redirect its output (see run_step). */
#define STEP_IFACE \
    "ifc=; for d in /sys/class/net/*; do case \"$(readlink \"$d/device/driver\" 2>/dev/null)\" in *virtio_net) " \
    "ifc=${d##*/}; break;; esac; done; [ -n \"$ifc\" ] || ifc=eth0; "
#define STEP_MACHINE_ID \
    "set -e; rm -f /etc/machine-id /var/lib/dbus/machine-id; " \
    "if command -v systemd-machine-id-setup >/dev/null 2>&1; then systemd-machine-id-setup; " \
    "elif command -v dbus-uuidgen >/dev/null 2>&1; then dbus-uuidgen --ensure=/etc/machine-id; " \
    "else tr -d - </proc/sys/kernel/random/uuid >/etc/machine-id; fi; " \
    "if [ -d /var/lib/dbus ]; then ln -sf /etc/machine-id /var/lib/dbus/machine-id; fi; test -s /etc/machine-id"
#define STEP_SSH_HOST_KEYS \
    "set -e; rm -f /etc/ssh/ssh_host_*; ssh-keygen -A >/dev/null; " \
    "(systemctl try-restart ssh sshd 2>/dev/null || kill -HUP $(pidof sshd) 2>/dev/null || true) >/dev/null 2>&1"
#define STEP_DHCP \
    STEP_IFACE \
    "rm -f /var/lib/dhcp/*.leases /var/lib/dhclient/* /var/lib/dhcpcd/*duid* /var/lib/dhcpcd/*.lease " \
    "/run/systemd/netif/leases/* /var/lib/NetworkManager/*.lease 2>/dev/null; " \
    "if command -v networkctl >/dev/null 2>&1 && networkctl status \"$ifc\" >/dev/null 2>&1; then networkctl reconfigure \"$ifc\"; " \
    "elif command -v nmcli >/dev/null 2>&1; then nmcli dev reapply \"$ifc\"; " \
    "elif command -v dhclient >/dev/null 2>&1; then dhclient -r \"$ifc\" >/dev/null 2>&1; dhclient \"$ifc\" >/dev/null 2>&1; fi"
/* %s = the MAC. The live change first (virtio_net has IFF_LIVE_ADDR_CHANGE: routes and addresses stay), the
 * down / up way only if the driver refuses it. */
#define STEP_MAC \
    STEP_IFACE \
    "set -e; mac=%s; ip link set dev \"$ifc\" address \"$mac\" || " \
    "{ ip link set dev \"$ifc\" down; ip link set dev \"$ifc\" address \"$mac\"; ip link set dev \"$ifc\" up; }; " \
    "ip neigh flush dev \"$ifc\" >/dev/null 2>&1 || true; " \
    "[ \"$(cat /sys/class/net/$ifc/address)\" = \"$mac\" ]"

/* UXI2, bit 4 (%s = a.b.c.d/prefix): the interface's IPv4 addresses replaced by this one. Flushing the addresses
 * drops the routes through the interface; the ones that were not the kernel's own (gateway, host routes) are put
 * back (best effort: a route the new subnet cannot reach is left out). Then the new address must be there. */
#define STEP_IPV4 \
    STEP_IFACE \
    "set -e; cidr=%s; ip link set dev \"$ifc\" up; " \
    "routes=$(ip -4 route show dev \"$ifc\" 2>/dev/null | grep -v 'proto kernel' || true); " \
    "ip -4 addr flush dev \"$ifc\"; ip addr add \"$cidr\" dev \"$ifc\"; " \
    "echo \"$routes\" | while read -r r; do [ -n \"$r\" ] && ip route replace $r dev \"$ifc\" 2>/dev/null || true; done; " \
    "ip -4 addr show dev \"$ifc\" | grep -q \"inet $cidr \""

/* The interface STEP_IFACE picks, in C: the first in /sys/class/net driven by virtio_net, else eth0 */
static void iface_name(char out[IFNAMSIZ])
{
    snprintf(out, IFNAMSIZ, "eth0");
    static const char *const order[] = { "eth0", "eth1", "eth2", "eth3", "ens3", "ens4", "enp0s3", "enp0s4",
                                         "enp0s5", "enp0s6" };
    for (size_t i = 0; i < sizeof(order) / sizeof(order[0]); i++) {
        char path[96], link[256];
        snprintf(path, sizeof(path), "/sys/class/net/%s/device/driver", order[i]);
        ssize_t n = readlink(path, link, sizeof(link) - 1);
        if (n > 0) {
            link[n] = 0;
            size_t l = (size_t)n;
            if (l >= 10 && strcmp(link + l - 10, "virtio_net") == 0) {
                snprintf(out, IFNAMSIZ, "%s", order[i]);
                return;
            }
        }
    }
}

/* A gratuitous ARP for ip4 on the interface: an ARP request with sender = target = ip4 to the broadcast address,
 * twice 100 ms apart (what arping -U does), so that the network's caches (the service VM's) forget the old MAC.
 * Returns 0 when both frames went out. */
static int gratuitous_arp(const uint8_t ip4[4], char err[96])
{
    char ifc[IFNAMSIZ];
    iface_name(ifc);
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ARP));
    if (fd < 0) {
        snprintf(err, 96, "socket(AF_PACKET): %s", strerror(errno));
        return -1;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifc);
    if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) {
        snprintf(err, 96, "%s: SIOCGIFINDEX: %s", ifc, strerror(errno));
        close(fd);
        return -1;
    }
    int ifindex = ifr.ifr_ifindex;
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
        snprintf(err, 96, "%s: SIOCGIFHWADDR: %s", ifc, strerror(errno));
        close(fd);
        return -1;
    }
    uint8_t frame[42];
    uint8_t *mac = (uint8_t *)ifr.ifr_hwaddr.sa_data;
    memset(frame, 0xff, 6);              /* destination: broadcast */
    memcpy(frame + 6, mac, 6);           /* source */
    frame[12] = 0x08, frame[13] = 0x06;  /* ARP */
    frame[14] = 0x00, frame[15] = 0x01;  /* hardware: Ethernet */
    frame[16] = 0x08, frame[17] = 0x00;  /* protocol: IPv4 */
    frame[18] = 6, frame[19] = 4;
    frame[20] = 0x00, frame[21] = 0x01;  /* request */
    memcpy(frame + 22, mac, 6);          /* sender MAC */
    memcpy(frame + 28, ip4, 4);          /* sender IP */
    memset(frame + 32, 0, 6);            /* target MAC: unknown */
    memcpy(frame + 38, ip4, 4);          /* target IP = sender IP: gratuitous */
    struct sockaddr_ll to = { .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ARP), .sll_ifindex = ifindex,
                              .sll_halen = 6 };
    memset(to.sll_addr, 0xff, 6);
    int rc = 0;
    for (int i = 0; i < 2; i++) {
        if (i) {
            usleep(100000);
        }
        if (sendto(fd, frame, sizeof(frame), 0, (struct sockaddr *)&to, sizeof(to)) != (ssize_t)sizeof(frame)) {
            snprintf(err, 96, "%s: sendto: %s", ifc, strerror(errno));
            rc = -1;
            break;
        }
    }
    close(fd);
    return rc;
}

/* r: a UXI1 request (v2 false; ip4 / prefix / reserved zero) or a UXI2 one */
static void serve_identity(int s, const struct uxid2_req *r, bool v2)
{
    uint64_t t0 = now_us();
    struct uxec_exit e = { .kind = UNO_UXID_KIND_UNSUPPORTED, .code = 0 };
    const struct uxid_req *r1 = &r->v1;
    bool reserved = r1->reserved[0] || r1->reserved[1] || r->reserved[0] || r->reserved[1] || r->reserved[2];
    bool args = v2 ? uno_identity_args2_ok(r1->mask, r1->mac, r->ip4, r->prefix) : uno_identity_args_ok(r1->mask, r1->mac);
    if (reserved || !args) {
        agent_log(s, v2 ? "uno-agent: UXI2 refused: reserved bytes or mask/MAC/IPv4 against CLONE_IDENTITY §6.4\n"
                        : "uno-agent: UXI1 refused: reserved bytes or mask/MAC against UNO_CTL §5.5\n");
    } else {
        uint64_t deadline = r1->timeout_ms ? t0 + (uint64_t)r1->timeout_ms * 1000 : 0;
        char mac[18];
        uno_format_mac(mac, r1->mac);
        static char mac_cmd[sizeof(STEP_MAC) + sizeof(mac)];
        snprintf(mac_cmd, sizeof(mac_cmd), STEP_MAC, mac);
        char cidr[24];
        snprintf(cidr, sizeof(cidr), "%u.%u.%u.%u/%u", r->ip4[0], r->ip4[1], r->ip4[2], r->ip4[3], r->prefix);
        static char ip_cmd[sizeof(STEP_IPV4) + sizeof(cidr)];
        snprintf(ip_cmd, sizeof(ip_cmd), STEP_IPV4, cidr);
        const struct {
            uint32_t bit;
            const char *name;
            const char *cmd;
        } steps[] = {
            { UNO_IDENTITY_MACHINE_ID, "machine-id", STEP_MACHINE_ID },
            { UNO_IDENTITY_SSH_HOST_KEYS, "ssh-host-keys", STEP_SSH_HOST_KEYS },
            { UNO_IDENTITY_DHCP, "dhcp", STEP_DHCP },
            { UNO_IDENTITY_MAC, "mac", mac_cmd },
            { UNO_IDENTITY_IPV4, "ipv4", ip_cmd }, /* after the MAC: the gratuitous ARP carries the new one */
        };
        uint32_t applied = 0;
        for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
            if (!(r1->mask & steps[i].bit)) {
                continue;
            }
            char line[160];
            snprintf(line, sizeof(line), "uno-agent: identity: %s\n", steps[i].name);
            agent_log(s, line);
            int rc = run_step(s, steps[i].cmd, deadline);
            if (rc == 0 && steps[i].bit == UNO_IDENTITY_IPV4) {
                char err[96];
                if (gratuitous_arp(r->ip4, err) == 0) {
                    snprintf(line, sizeof(line), "uno-agent: identity: ipv4 %s, gratuitous ARP sent\n", cidr);
                } else {
                    /* the address is set; the network learns the new MAC with the first frame the guest sends */
                    snprintf(line, sizeof(line), "uno-agent: identity: ipv4 %s, gratuitous ARP failed: %.60s\n", cidr, err);
                }
                agent_log(s, line);
            }
            if (rc == 0) {
                applied |= steps[i].bit;
            } else {
                snprintf(line, sizeof(line), "uno-agent: identity: %s failed (%d)\n", steps[i].name, rc);
                agent_log(s, line);
                if (deadline && now_us() >= deadline) {
                    break; /* out of time: report what was done */
                }
            }
        }
        e.kind = UNO_UXID_KIND_DONE;
        e.code = (int32_t)applied;
    }
    e.run_us = now_us() - t0;
    send_frame(s, FRAME_EXIT, &e, sizeof(e));
    shutdown(s, SHUT_RDWR);
    close(s);
    _exit(0);
}
#endif

static void serve(int s)
{
    char magic[4];
    if (read_full(s, magic, sizeof(magic)) < 0) {
        _exit(1);
    }
#ifndef UNO_AGENT_PRE_I1 /* -DUNO_AGENT_PRE_I1: the agent as D1 shipped it before I1 (commit 8a029a5): UXI1 is an
                          * unknown magic, the child exits without a frame; built as /root/uno-agent-old for U1 §7 item 6 */
    if (memcmp(magic, UXID_MAGIC, 4) == 0 || memcmp(magic, UXID2_MAGIC, 4) == 0) {
        bool v2 = magic[3] == '2';
        struct uxid2_req r;
        memset(&r, 0, sizeof(r));
        memcpy(r.v1.magic, magic, 4);
        if (read_full(s, (char *)&r + 4, (v2 ? sizeof(r) : sizeof(r.v1)) - 4) < 0) {
            _exit(1);
        }
        serve_identity(s, &r, v2); /* does not return */
    }
#endif
    struct uxec_req req;
    memcpy(req.magic, magic, 4);
    if (memcmp(req.magic, UXEC_MAGIC, 4) != 0 || read_full(s, (char *)&req + 4, sizeof(req) - 4) < 0
        || req.cmd_len == 0 || req.cmd_len > UXEC_MAX_CMD) {
        _exit(1);
    }
    char *cmd = malloc(req.cmd_len + 1);
    if (!cmd || read_full(s, cmd, req.cmd_len) < 0) {
        _exit(1);
    }
    cmd[req.cmd_len] = 0;

    int out[2], err[2];
    if (pipe2(out, O_CLOEXEC) < 0 || pipe2(err, O_CLOEXEC) < 0) {
        _exit(1);
    }
    uint64_t t0 = now_us();
    pid_t pid = fork();
    if (pid < 0) {
        _exit(1);
    }
    if (pid == 0) {
        setpgid(0, 0);
        int nul = open("/dev/null", O_RDONLY);
        dup2(nul, 0);
        dup2(out[1], 1);
        dup2(err[1], 2);
        signal(SIGPIPE, SIG_DFL);
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    setpgid(pid, pid);
    close(out[1]);
    close(err[1]);

    /* the child's exit is a readable pidfd */
    int pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (pidfd < 0) {
        kill(-pid, SIGKILL);
        _exit(1);
    }
    struct pollfd p[4] = {
        { .fd = out[0], .events = POLLIN },
        { .fd = err[0], .events = POLLIN },
        { .fd = s, .events = POLLIN }, /* the VMM closing early: POLLIN with EOF, or POLLHUP */
        { .fd = pidfd, .events = POLLIN },
    };
    int open_pipes = 2, exited = 0, timed_out = 0, peer_gone = 0;
    uint64_t deadline = req.timeout_ms ? t0 + (uint64_t)req.timeout_ms * 1000 : 0;
    uint64_t drain_until = 0; /* after the exit: what is left in the pipes (background children may
                                 keep them open forever) */
    static char buf[16384];
    while (!peer_gone && (open_pipes > 0 || !exited)) {
        uint64_t t = now_us(), until = 0;
        if (!exited && deadline) {
            if (t >= deadline) {
                timed_out = 1;
                break;
            }
            until = deadline;
        }
        if (exited) {
            if (t >= drain_until) {
                break;
            }
            until = drain_until;
        }
        int wait_ms = until ? (int)((until - t + 999) / 1000) : -1;
        int n = poll(p, 4, wait_ms);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        for (int i = 0; i < 2; i++) {
            if (p[i].fd >= 0 && (p[i].revents & (POLLIN | POLLHUP | POLLERR))) {
                ssize_t r = read(p[i].fd, buf, sizeof(buf));
                if (r > 0) {
                    if (send_frame(s, i == 0 ? FRAME_STDOUT : FRAME_STDERR, buf, (uint32_t)r) < 0) {
                        peer_gone = 1;
                    }
                } else if (r == 0 || errno != EINTR) {
                    close(p[i].fd);
                    p[i].fd = -1;
                    open_pipes--;
                }
            }
        }
        if (p[2].revents & (POLLIN | POLLHUP | POLLERR)) {
            char c;
            if (recv(s, &c, 1, MSG_DONTWAIT) <= 0) {
                peer_gone = 1;
            }
        }
        if (!exited && (p[3].revents & POLLIN)) {
            exited = 1;
            p[3].fd = -1;
            drain_until = now_us() + 200000;
        }
    }
    if (timed_out || peer_gone) {
        kill(-pid, SIGKILL);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR);
    struct uxec_exit e = { .run_us = now_us() - t0 };
    if (timed_out) {
        e.kind = 2;
        e.code = SIGKILL;
    } else if (WIFSIGNALED(status)) {
        e.kind = 1;
        e.code = WTERMSIG(status);
    } else {
        e.kind = 0;
        e.code = WEXITSTATUS(status);
    }
    if (!peer_gone) {
        send_frame(s, FRAME_EXIT, &e, sizeof(e));
    }
    shutdown(s, SHUT_RDWR);
    close(s);
    _exit(0);
}

int main(int argc, char **argv)
{
    int ls = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (ls < 0) {
        perror("uno-agent: socket(AF_VSOCK)");
        return 1;
    }
    struct sockaddr_vm a = { .svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_ANY, .svm_port = UXEC_PORT };
    if (bind(ls, (struct sockaddr *)&a, sizeof(a)) < 0 || listen(ls, 16) < 0) {
        perror("uno-agent: bind/listen");
        return 1;
    }
    /* children are reaped by the kernel */
    struct sigaction sa = { .sa_handler = SIG_IGN, .sa_flags = SA_NOCLDWAIT };
    sigaction(SIGCHLD, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    fprintf(stderr, "uno-agent: listening on vsock port %d\n", UXEC_PORT);
    for (;;) {
        int s = accept4(ls, NULL, NULL, SOCK_CLOEXEC);
        if (s < 0) {
            if (errno == EINTR || errno == ECONNABORTED) {
                continue;
            }
            perror("uno-agent: accept");
            sleep(1);
            continue;
        }
        pid_t pid = fork();
        if (pid == 0) {
            close(ls);
            struct sigaction dfl = { .sa_handler = SIG_DFL };
            sigaction(SIGCHLD, &dfl, NULL);
            serve(s);
        }
        close(s);
    }
}
