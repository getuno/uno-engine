/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm D1: the D1 devices of the VMM and their console commands (see d1.h).
 *
 * virtio-vsock (PCI slot 6, IOAPIC pin 16, guest CID 3) and the exec client: the VMM opens a vsock
 * connection to the guest agent (d1/guest/uno-agent.c, port 5000), sends one request (command line
 * + timeout) and reads the answer frames (stdout, stderr, exit). Console commands (Ctrl-] + letter,
 * then a line):
 *   E <id> <timeout_ms> <command>   run a command in the guest; when it ends one line
 *       UNO_D1 EXEC id=<id> result=<exit|signal|timeout|reset|aborted|refused|vmm-timeout> code=<n>
 *            out_len=<n> out_fnv=<16 hex> err_len=<n> err_fnv=<16 hex> ms=<n> run_us=<n> head=<hex>
 *       (FNV-1a 64 of all stdout / stderr bytes; head: the first 48 bytes of stdout in hex)
 *   K <id>                          abort it: RST to the guest (the agent kills the command)
 *   V                               vsock and exec counters: UNO_D1 VSOCK ...
 *   I <mask> [<mac>]                (I1, docs/CLONE_IDENTITY.md §6) ask the guest agent for a new identity:
 *       mask bits 0 MAC (then <mac> = xx:xx:xx:xx:xx:xx), 1 machine-id, 2 DHCP, 3 SSH host keys (UNO_CTL §5.5);
 *       request UXI1 to the same agent and port; when it is over one line
 *       UNO_ID DONE code=<0|1|2> applied=0x<bits> ms=<n> result=<...> agent_kind=<k> agent_code=<c> out_len=<n> err_len=<n>
 *       (code as IDENTITY_DONE: 0 everything applied, 1 no agent answered, 2 the agent could not apply it all;
 *       result as EXEC's, plus no-vsock). On this stand the VMM applies nothing itself: the device's MAC is the
 *       S1 restore's job (s1_set_guest_mac), here the identity is the agent's alone.
 *
 * virtio-mem (PCI slot 7, IOAPIC pin 17): a region of 256 MiB at guest-physical 4 GiB in blocks of
 * 2 MiB (memplug.c maps and unmaps the frames in the NPT). Console command:
 *   M <MiB>                         the size the guest shall have plugged (0..256, even); when the
 *       guest has plugged exactly that: UNO_D1 MEM DONE requested=<bytes> plugged=<bytes> ms=<n>
 *   the counters: UNO_D1 MEM ... (with S)
 *
 * virtio-rng (PCI slot 8, IOAPIC pin 18): filled with RDRAND of the (host) CPU; its counters with S.
 *
 * Z: self-test of the snapshot state of both devices (libvmm d1/0004): save -> restore -> save gives
 *    the same bytes; damaged records are refused and change nothing; the vsock restore resets the
 *    connections and sends the guest TRANSPORT_RESET. One line: UNO_D1 STATE SELFTEST OK|FAIL ...
 *
 * -DD1_VSOCK_ONLY (19.11, the seL4 cell VMM with CELL_VSOCK, manager/sys/cell_vmm.c, CLONE_IDENTITY §6.4): only
 * virtio-vsock with the exec / identity sessions — no virtio-mem, no virtio-rng, no console commands, no self-test.
 * The cell starts identity sessions itself (d1_identity_start2: UXI2, MAC + IPv4 after a FORK).
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/arch/x86_64/guest_time.h>
#include <libvmm/arch/x86_64/snapshot.h>
#include <libvmm/virtio/vsock.h>
#ifndef D1_VSOCK_ONLY
#include <libvmm/virtio/mem.h>
#include <libvmm/virtio/rng.h>
#include <libvmm/arch/x86_64/linux.h>
#include "memplug.h"
#endif
#include "d1.h"
#include "identity_args.h"

#define VSOCK_PCI_DEVICE_SLOT 6
#define VSOCK_PCI_IOAPIC_PIN 16
#define D1_GUEST_CID 3

/* ---- exec over vsock ---- */

#define UXEC_PORT 5000
#define UXEC_MAX_SESSIONS 12
#define UXEC_CMD_MAX 400
#define UXEC_VMM_GRACE_MS 3000
#define UXEC_DEFAULT_MAX_MS 600000
#define HEAD_BYTES 48

struct uxec_req {
    char magic[4];
    uint32_t timeout_ms;
    uint32_t cmd_len;
    uint32_t flags;
} __attribute__((packed));

/* I1: the identity request (CLONE_IDENTITY §6.2), 20 bytes little-endian, same port, told apart by the magic */
#define UXID_TIMEOUT_MS 15000 /* ssh-keygen -A on a cold guest takes seconds; longer than this = the agent hangs */
#define UXID_RETRY_MS 1000    /* one more connect when the agent refused: its listener may still be coming up */
struct uxid_req {
    char magic[4]; /* "UXI1" */
    uint32_t mask;
    uint8_t mac[6];
    uint8_t reserved[2];
    uint32_t timeout_ms;
} __attribute__((packed));
_Static_assert(sizeof(struct uxid_req) == 20, "UXI1 request is 20 bytes");
/* UXI2 (CLONE_IDENTITY §6.4): UXI1's fields, then a static IPv4 address (mask bit 4), 28 bytes */
struct uxid2_req {
    char magic[4]; /* "UXI2" */
    uint32_t mask;
    uint8_t mac[6];
    uint8_t reserved[2];
    uint32_t timeout_ms;
    uint8_t ip4[4]; /* network order */
    uint8_t prefix;
    uint8_t reserved2[3];
} __attribute__((packed));
_Static_assert(sizeof(struct uxid2_req) == 28, "UXI2 request is 28 bytes");

enum { FRAME_STDOUT = 1, FRAME_STDERR = 2, FRAME_EXIT = 3 };
enum sess_role { ROLE_EXEC = 0, ROLE_IDENTITY = 1 }; /* one line: extract_uxr1.sh ends its range at "};" */

struct exec_sess {
    bool used;
    bool connected;
    uint32_t id;
    int conn;
    uint32_t timeout_ms;
    uint64_t t_start, deadline;
    uint32_t cmd_len;
    char cmd[UXEC_CMD_MAX];
    /* answer parser */
    uint8_t fhdr[8];
    uint32_t fhdr_got;
    uint8_t ftype;
    uint32_t flen, fgot;
    uint8_t exitbuf[16];
    bool have_exit;
    int32_t kind, code;
    uint64_t run_us;
    uint64_t out_len, err_len, out_fnv, err_fnv;
    uint8_t head[HEAD_BYTES];
    uint32_t head_len;
    bool bad_frames;
    /* I1: identity sessions (role == ROLE_IDENTITY): the request, and one retry after a refused connect */
    enum sess_role role;
    uint32_t id_mask, id_vmm_applied;
    uint8_t id_mac[6];
    bool retried;
    uint64_t retry_at; /* != 0: reconnect at this time (ms) */
};

static struct virtio_vsock_device vsock;
static struct exec_sess sess[UXEC_MAX_SESSIONS];
static struct {
    uint64_t started, finished, aborted, refused, vmm_timeouts, resets, busy, bad;
    uint64_t id_started, id_applied, id_no_agent, id_unsupported, id_retries; /* I1 */
} exec_stats;

#define FNV_OFFSET 0xcbf29ce484222325ull
#define FNV_PRIME 0x100000001b3ull

/* UXI2: the IPv4 fields of the identity session under way (one at a time), outside struct exec_sess on purpose —
 * the exec parser's types are extracted verbatim for CBMC (formal/cbmc/extract_uxr1.sh) and stay as proven */
static struct {
    bool on;
    uint8_t ip4[4];
    uint8_t prefix;
} id_v2;

static uint64_t fnv(uint64_t h, const uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        h = (h ^ p[i]) * FNV_PRIME;
    }
    return h;
}

static uint64_t now_ms(void)
{
    return guest_time_host_tsc_now() / (guest_time_tsc_hz() / 1000);
}

static struct exec_sess *sess_by_conn(int conn)
{
    for (int i = 0; i < UXEC_MAX_SESSIONS; i++) {
        if (sess[i].used && sess[i].conn == conn) {
            return &sess[i];
        }
    }
    return NULL;
}

#ifndef D1_VSOCK_ONLY
static struct exec_sess *sess_by_id(uint32_t id)
{
    for (int i = 0; i < UXEC_MAX_SESSIONS; i++) {
        if (sess[i].used && sess[i].id == id) {
            return &sess[i];
        }
    }
    return NULL;
}
#endif

void (*d1_identity_done)(uint16_t code, uint32_t applied);

/* I1: the end of an identity session (CLONE_IDENTITY §6.1 item 4) — the IDENTITY_DONE code and the applied bits
 * follow from how the agent answered (identity_args.h); one UNO_ID DONE line for the stand, then the VMM core's
 * d1_identity_done (the seL4 cell VMM: VMM_REPORT_IDENTITY_DONE to the manager, CLONE_IDENTITY §6.4). `result` as
 * sess_finish's: NULL = closed after an exit frame. */
static void identity_finish(struct exec_sess *s, const char *result)
{
    enum uno_agent_result how;
    if (!result) {
        how = UNO_AGENT_EXIT;
        result = "exit";
    } else if (!strcmp(result, "reset")) {
        how = UNO_AGENT_CLOSED; /* the old agent: _exit(1) on a magic it does not know, no frames */
    } else {
        how = UNO_AGENT_SILENT; /* refused, vmm-timeout, aborted, no-vsock */
    }
    uint32_t applied;
    uint16_t code = uno_identity_outcome(s->id_mask, s->id_vmm_applied, how, s->have_exit ? s->kind : -1,
                                         s->have_exit ? s->code : 0, &applied);
    LOG_VMM("UNO_ID DONE code=%u applied=0x%x ms=%lu result=%s agent_kind=%d agent_code=%d out_len=%lu err_len=%lu%s\n",
            code, applied, now_ms() - s->t_start, result, s->have_exit ? s->kind : -1, s->have_exit ? s->code : -1,
            s->out_len, s->err_len, s->bad_frames ? " bad_frames=1" : "");
    if (d1_identity_done) {
        d1_identity_done(code, applied);
    }
    if (code == UNO_IDENTITY_DONE_APPLIED) {
        exec_stats.id_applied++;
    } else if (code == UNO_IDENTITY_DONE_NO_AGENT) {
        exec_stats.id_no_agent++;
    } else {
        exec_stats.id_unsupported++;
    }
    s->used = false;
}

static void sess_finish(struct exec_sess *s, const char *result)
{
    if (s->role == ROLE_IDENTITY) {
        identity_finish(s, result);
        return;
    }
    char hex[2 * HEAD_BYTES + 1];
    for (uint32_t i = 0; i < s->head_len; i++) {
        static const char d[] = "0123456789abcdef";
        hex[2 * i] = d[s->head[i] >> 4];
        hex[2 * i + 1] = d[s->head[i] & 15];
    }
    hex[2 * s->head_len] = 0;
    if (!result) {
        result = s->kind == 0 ? "exit" : s->kind == 1 ? "signal" : "timeout";
    }
    LOG_VMM("UNO_D1 EXEC id=%u result=%s code=%d out_len=%lu out_fnv=%016lx err_len=%lu err_fnv=%016lx ms=%lu "
            "run_us=%lu head=%s%s\n", s->id, result, s->have_exit ? s->code : -1, s->out_len, s->out_fnv, s->err_len,
            s->err_fnv, now_ms() - s->t_start, s->run_us, hex[0] ? hex : "-", s->bad_frames ? " bad_frames=1" : "");
    exec_stats.finished++;
    s->used = false;
}

static void exec_data(struct virtio_vsock_device *vs, int conn, const uint8_t *buf, uint32_t len)
{
    struct exec_sess *s = sess_by_conn(conn);
    if (!s) {
        return;
    }
    while (len) {
        if (s->fhdr_got < sizeof(s->fhdr)) {
            uint32_t n = MIN(len, (uint32_t)sizeof(s->fhdr) - s->fhdr_got);
            memcpy(&s->fhdr[s->fhdr_got], buf, n);
            s->fhdr_got += n;
            buf += n;
            len -= n;
            if (s->fhdr_got == sizeof(s->fhdr)) {
                s->ftype = s->fhdr[0];
                memcpy(&s->flen, &s->fhdr[4], 4);
                s->fgot = 0;
                if (s->ftype < FRAME_STDOUT || s->ftype > FRAME_EXIT
                    || (s->ftype == FRAME_EXIT && s->flen != sizeof(s->exitbuf))) {
                    s->bad_frames = true;
                    exec_stats.bad++;
                    virtio_vsock_reset_conn(vs, conn);
                    sess_finish(s, "reset");
                    return;
                }
            }
            continue;
        }
        uint32_t n = MIN(len, s->flen - s->fgot);
        if (s->ftype == FRAME_STDOUT) {
            if (s->head_len < HEAD_BYTES) {
                uint32_t h = MIN(n, HEAD_BYTES - s->head_len);
                memcpy(&s->head[s->head_len], buf, h);
                s->head_len += h;
            }
            s->out_fnv = fnv(s->out_fnv, buf, n);
            s->out_len += n;
        } else if (s->ftype == FRAME_STDERR) {
            s->err_fnv = fnv(s->err_fnv, buf, n);
            s->err_len += n;
        } else {
            memcpy(&s->exitbuf[s->fgot], buf, n);
        }
        s->fgot += n;
        buf += n;
        len -= n;
        if (s->fgot == s->flen) {
            if (s->ftype == FRAME_EXIT) {
                memcpy(&s->kind, &s->exitbuf[0], 4);
                memcpy(&s->code, &s->exitbuf[4], 4);
                memcpy(&s->run_us, &s->exitbuf[8], 8);
                s->have_exit = true;
            }
            s->fhdr_got = 0;
        }
    }
}

static void exec_connected(struct virtio_vsock_device *vs, int conn, bool ok)
{
    struct exec_sess *s = sess_by_conn(conn);
    if (!s) {
        if (ok) {
            virtio_vsock_reset_conn(vs, conn);
        }
        return;
    }
    if (!ok) {
        if (s->role == ROLE_IDENTITY && !s->retried) {
            /* the agent's listener may not be up yet: once more in a second (exec_check_deadlines) */
            s->retried = true;
            s->conn = -1;
            s->retry_at = now_ms() + UXID_RETRY_MS;
            exec_stats.id_retries++;
            return;
        }
        exec_stats.refused++;
        sess_finish(s, "refused");
        return;
    }
    s->connected = true;
    if (s->role == ROLE_IDENTITY) {
        /* UXI1, or UXI2 when the session carries an IPv4 address (the first 20 bytes are the same) */
        struct uxid2_req q = { .magic = { 'U', 'X', 'I', id_v2.on ? '2' : '1' }, .mask = s->id_mask,
                               .timeout_ms = s->timeout_ms };
        memcpy(q.mac, s->id_mac, sizeof(q.mac));
        uint32_t len = sizeof(struct uxid_req);
        if (id_v2.on) {
            memcpy(q.ip4, id_v2.ip4, sizeof(q.ip4));
            q.prefix = id_v2.prefix;
            len = sizeof(q);
        }
        if (virtio_vsock_send_room(vs, conn) < len) {
            virtio_vsock_reset_conn(vs, conn);
            sess_finish(s, "reset");
            return;
        }
        virtio_vsock_send(vs, conn, &q, len);
        return;
    }
    struct uxec_req r = { .magic = { 'U', 'X', 'R', '1' }, .timeout_ms = s->timeout_ms, .cmd_len = s->cmd_len };
    if (virtio_vsock_send_room(vs, conn) < sizeof(r) + s->cmd_len) {
        virtio_vsock_reset_conn(vs, conn);
        sess_finish(s, "reset");
        return;
    }
    virtio_vsock_send(vs, conn, &r, sizeof(r));
    virtio_vsock_send(vs, conn, s->cmd, s->cmd_len);
}

static void exec_peer_done(struct virtio_vsock_device *vs, int conn)
{
    struct exec_sess *s = sess_by_conn(conn);
    if (s && s->have_exit) {
        /* all of the answer is here: our side is done too (the guest then resets the connection) */
        virtio_vsock_shutdown_send(vs, conn);
    }
}

static void exec_closed(struct virtio_vsock_device *vs, int conn, bool reset)
{
    struct exec_sess *s = sess_by_conn(conn);
    if (!s) {
        return;
    }
    if (s->have_exit) {
        sess_finish(s, NULL);
    } else {
        exec_stats.resets++;
        sess_finish(s, "reset");
    }
}

static const struct virtio_vsock_ops exec_ops = {
    .connected = exec_connected,
    .accept = NULL, /* the VMM listens on nothing */
    .data = exec_data,
    .peer_done = exec_peer_done,
    .closed = exec_closed,
};

#ifndef D1_VSOCK_ONLY /* the console commands E and K */
static void exec_start(char *line)
{
    char *p = line;
    uint32_t id = 0, timeout_ms = 0;
    while (*p == ' ') {
        p++;
    }
    while (*p >= '0' && *p <= '9') {
        id = id * 10 + (*p++ - '0');
    }
    while (*p == ' ') {
        p++;
    }
    while (*p >= '0' && *p <= '9') {
        timeout_ms = timeout_ms * 10 + (*p++ - '0');
    }
    while (*p == ' ') {
        p++;
    }
    size_t len = strlen(p);
    if (!len || len > UXEC_CMD_MAX) {
        LOG_VMM_ERR("UNO_D1 EXEC id=%u: empty or too long command\n", id);
        return;
    }
    if (sess_by_id(id)) {
        LOG_VMM("UNO_D1 EXEC id=%u result=busy (id in use)\n", id);
        exec_stats.busy++;
        return;
    }
    struct exec_sess *s = NULL;
    for (int i = 0; i < UXEC_MAX_SESSIONS; i++) {
        if (!sess[i].used) {
            s = &sess[i];
            break;
        }
    }
    int conn = s ? virtio_vsock_connect(&vsock, UXEC_PORT) : -1;
    if (conn < 0) {
        LOG_VMM("UNO_D1 EXEC id=%u result=busy (no session or connection free, or no driver)\n", id);
        exec_stats.busy++;
        return;
    }
    memset(s, 0, sizeof(*s));
    s->used = true;
    s->id = id;
    s->conn = conn;
    s->timeout_ms = timeout_ms;
    s->t_start = now_ms();
    s->deadline = s->t_start + (timeout_ms ? timeout_ms + UXEC_VMM_GRACE_MS : UXEC_DEFAULT_MAX_MS);
    s->cmd_len = len;
    memcpy(s->cmd, p, len);
    s->out_fnv = s->err_fnv = FNV_OFFSET;
    exec_stats.started++;
}

static void exec_abort(char *line)
{
    uint32_t id = 0;
    for (char *p = line; *p >= '0' && *p <= '9'; p++) {
        id = id * 10 + (*p - '0');
    }
    struct exec_sess *s = sess_by_id(id);
    if (!s) {
        LOG_VMM_ERR("UNO_D1 EXEC id=%u: no such command\n", id);
        return;
    }
    virtio_vsock_reset_conn(&vsock, s->conn);
    exec_stats.aborted++;
    sess_finish(s, "aborted");
}

#endif

static void exec_check_deadlines(void)
{
    uint64_t t = now_ms();
    for (int i = 0; i < UXEC_MAX_SESSIONS; i++) {
        if (!sess[i].used) {
            continue;
        }
        if (sess[i].retry_at && t >= sess[i].retry_at) {
            /* I1: the retry after a refused connect */
            sess[i].retry_at = 0;
            int conn = virtio_vsock_connect(&vsock, UXEC_PORT);
            if (conn < 0) {
                exec_stats.refused++;
                sess_finish(&sess[i], "refused");
                continue;
            }
            sess[i].conn = conn;
        }
        if (t > sess[i].deadline) {
            if (sess[i].conn >= 0) {
                virtio_vsock_reset_conn(&vsock, sess[i].conn);
            }
            exec_stats.vmm_timeouts++;
            sess_finish(&sess[i], "vmm-timeout");
        }
    }
}

/* I1: ask the guest agent for a new identity (d1.h). One identity session at a time. ip4 == NULL: UXI1. */
static bool identity_start(uint32_t mask, const uint8_t mac[6], const uint8_t *ip4, uint8_t prefix,
                           uint32_t vmm_applied)
{
    if (ip4 ? !uno_identity_args2_ok(mask, mac, ip4, prefix) : !uno_identity_args_ok(mask, mac)) {
        if (ip4) {
            LOG_VMM_ERR("UNO_ID: refused mask=0x%x ip4=%u.%u.%u.%u/%u (CLONE_IDENTITY §6.4: bits 0..4, bit 0 with a "
                        "unicast MAC, bit 4 with a host address)\n", mask, ip4[0], ip4[1], ip4[2], ip4[3], prefix);
        } else {
            LOG_VMM_ERR("UNO_ID: refused mask=0x%x (UNO_CTL §5.5: bits 0..3, bit 0 with a unicast MAC)\n", mask);
        }
        return false;
    }
    if ((mask & ~vmm_applied) == 0) {
        /* U1 (CLONE_IDENTITY §7 item 4): everything asked for the VMM did itself (the MAC in the device): done, the
         * agent is not asked */
        uint32_t applied;
        uint16_t code = uno_identity_outcome(mask, vmm_applied, UNO_AGENT_SILENT, -1, 0, &applied);
        LOG_VMM("UNO_ID DONE code=%u applied=0x%x ms=0 result=vmm-only agent_kind=-1 agent_code=-1 out_len=0 err_len=0\n",
                code, applied);
        if (d1_identity_done) {
            d1_identity_done(code, applied);
        }
        exec_stats.id_started++;
        exec_stats.id_applied++;
        return true;
    }
    struct exec_sess *s = NULL;
    for (int i = 0; i < UXEC_MAX_SESSIONS; i++) {
        if (sess[i].used && sess[i].role == ROLE_IDENTITY) {
            LOG_VMM("UNO_ID busy (an identity change is under way)\n");
            return false;
        }
        if (!sess[i].used && !s) {
            s = &sess[i];
        }
    }
    if (!s) {
        LOG_VMM("UNO_ID busy (no session free)\n");
        return false;
    }
    memset(s, 0, sizeof(*s));
    /* UXI2 only when there is an address to send: without bit 4 an agent that knows UXI1 alone can do the rest */
    id_v2.on = ip4 != NULL && (mask & UNO_IDENTITY_IPV4) != 0;
    if (id_v2.on) {
        memcpy(id_v2.ip4, ip4, sizeof(id_v2.ip4));
        id_v2.prefix = prefix;
    }
    s->used = true;
    s->role = ROLE_IDENTITY;
    s->id_mask = mask;
    s->id_vmm_applied = vmm_applied;
    memcpy(s->id_mac, mac, sizeof(s->id_mac));
    s->timeout_ms = UXID_TIMEOUT_MS;
    s->t_start = now_ms();
    s->deadline = s->t_start + UXID_TIMEOUT_MS + UXEC_VMM_GRACE_MS;
    s->out_fnv = s->err_fnv = FNV_OFFSET;
    exec_stats.id_started++;
    s->conn = virtio_vsock_connect(&vsock, UXEC_PORT);
    if (s->conn < 0) {
        /* no vsock driver in the guest (or no connection free): nobody to ask */
        sess_finish(s, "no-vsock");
    }
    return true;
}

bool d1_identity_start(uint32_t mask, const uint8_t mac[6], uint32_t vmm_applied)
{
    return identity_start(mask, mac, NULL, 0, vmm_applied);
}

bool d1_identity_start2(uint32_t mask, const uint8_t mac[6], const uint8_t ip4[4], uint8_t prefix,
                        uint32_t vmm_applied)
{
    return identity_start(mask, mac, ip4, prefix, vmm_applied);
}

#ifndef D1_VSOCK_ONLY
/* I <mask> [<mac>] */
static void identity_line(char *line)
{
    const char *p = line;
    while (*p == ' ') {
        p++;
    }
    uint32_t mask;
    size_t n = uno_parse_hex32(p, &mask);
    if (!n) {
        LOG_VMM_ERR("UNO_ID: I <mask-hex> [<mac>]\n");
        return;
    }
    p += n;
    while (*p == ' ') {
        p++;
    }
    uint8_t mac[6] = { 0 };
    if (*p && !uno_parse_mac(p, mac)) {
        LOG_VMM_ERR("UNO_ID: bad MAC (xx:xx:xx:xx:xx:xx)\n");
        return;
    }
    d1_identity_start(mask, mac, 0);
}

#endif

static uint32_t exec_open_sessions(void)
{
    uint32_t n = 0;
    for (int i = 0; i < UXEC_MAX_SESSIONS; i++) {
        n += sess[i].used;
    }
    return n;
}

static void vsock_print_stats(void)
{
    struct virtio_vsock_stats *v = &vsock.stats;
    LOG_VMM("UNO_D1 VSOCK conns=%u sessions=%u opened=%lu closed=%lu resets_rx=%lu resets_tx=%lu pkts_rx=%lu "
            "pkts_tx=%lu bytes_rx=%lu bytes_tx=%lu credit_tx=%lu dropped=%lu no_rx_buf=%lu transport_resets=%lu | exec started=%lu "
            "finished=%lu aborted=%lu refused=%lu vmm_timeouts=%lu resets=%lu busy=%lu bad=%lu | identity started=%lu "
            "applied=%lu no_agent=%lu unsupported=%lu retries=%lu\n",
            virtio_vsock_open_conns(&vsock), exec_open_sessions(), v->opened, v->closed, v->resets_rx, v->resets_tx,
            v->pkts_rx, v->pkts_tx, v->bytes_rx, v->bytes_tx, v->credit_updates_tx, v->dropped_rx, v->no_rx_buf,
            v->transport_resets,
            exec_stats.started, exec_stats.finished, exec_stats.aborted, exec_stats.refused, exec_stats.vmm_timeouts,
            exec_stats.resets, exec_stats.busy, exec_stats.bad, exec_stats.id_started, exec_stats.id_applied,
            exec_stats.id_no_agent, exec_stats.id_unsupported, exec_stats.id_retries);
}

#ifndef D1_VSOCK_ONLY /* virtio-mem, virtio-rng, the state self-test */
/* ---- virtio-mem ---- */

#define VMEM_PCI_DEVICE_SLOT 7
#define VMEM_PCI_IOAPIC_PIN 17

static struct virtio_mem_device vmem;
static bool vmem_waiting;   /* a requested size not reached yet */
static uint64_t vmem_req_at, vmem_last_plugged;

static bool vmem_plug(struct virtio_mem_device *vm, uint32_t block)
{
    return memplug_map(block);
}

static void vmem_unplug(struct virtio_mem_device *vm, uint32_t block)
{
    if (!memplug_unmap(block)) {
        LOG_VMM_ERR("UNO_D1 MEM FAILED: block %u stays mapped\n", block);
    }
}

static const struct virtio_mem_ops vmem_ops = { .plug = vmem_plug, .unplug = vmem_unplug };

static void vmem_print_stats(void)
{
    struct virtio_mem_stats *v = &vmem.stats;
    LOG_VMM("UNO_D1 MEM requested=%lu plugged=%lu mapped_blocks=%u pool_free_blocks=%lu plug_reqs=%lu unplug_reqs=%lu "
            "unplug_all=%lu state_reqs=%lu blocks_plugged=%lu blocks_unplugged=%lu nacks=%lu errors=%lu maps=%lu "
            "unmaps=%lu map_us=%lu unmap_us=%lu zero_us=%lu npt_tables=%lu\n", vmem.config.requested_size,
            vmem.config.plugged_size, memplug_nr_mapped(), MEMPLUG_NR_BLOCKS - memplug_nr_mapped(), v->plug_reqs,
            v->unplug_reqs, v->unplug_all_reqs, v->state_reqs, v->blocks_plugged, v->blocks_unplugged, v->nacks,
            v->errors, memplug_stats.maps, memplug_stats.unmaps, memplug_stats.map_us, memplug_stats.unmap_us,
            memplug_stats.zero_us, memplug_stats.tables);
}

static void vmem_request(char *line)
{
    uint64_t mib = 0;
    for (char *p = line; *p >= '0' && *p <= '9'; p++) {
        mib = mib * 10 + (*p - '0');
    }
    if (!virtio_mem_set_requested_size(&vmem, mib << 20)) {
        LOG_VMM_ERR("UNO_D1 MEM %lu MiB: not a multiple of 2 MiB or more than %lu MiB\n", mib, MEMPLUG_SIZE >> 20);
        return;
    }
    vmem_waiting = true;
    vmem_req_at = now_ms();
    LOG_VMM("UNO_D1 MEM REQUEST requested=%lu plugged=%lu\n", vmem.config.requested_size, vmem.config.plugged_size);
}

static void vmem_check_done(void)
{
    if (vmem.config.plugged_size != vmem_last_plugged) {
        vmem_last_plugged = vmem.config.plugged_size;
    }
    if (vmem_waiting && vmem.config.plugged_size == vmem.config.requested_size) {
        vmem_waiting = false;
        LOG_VMM("UNO_D1 MEM DONE requested=%lu plugged=%lu ms=%lu mapped_blocks=%u\n", vmem.config.requested_size,
                vmem.config.plugged_size, now_ms() - vmem_req_at, memplug_nr_mapped());
    }
}

/* ---- virtio-rng ---- */

#define RNG_PCI_DEVICE_SLOT 8
#define RNG_PCI_IOAPIC_PIN 18

static struct virtio_rng_device rng;

static bool rdrand64(uint64_t *v)
{
    for (int i = 0; i < 10; i++) {
        unsigned char ok;
        __asm__ volatile("rdrand %0; setc %1" : "=r"(*v), "=qm"(ok) : : "cc");
        if (ok) {
            return true;
        }
    }
    return false;
}

static bool rng_fill(void *buf, uint32_t len)
{
    uint8_t *p = buf;
    while (len) {
        uint64_t v;
        if (!rdrand64(&v)) {
            return false;
        }
        uint32_t n = len < 8 ? len : 8;
        memcpy(p, &v, n);
        p += n;
        len -= n;
    }
    return true;
}

/* ---- snapshot state self-test ---- */

static struct d1_vmem_state vst_a, vst_b, vst_bad;

static bool vmem_same_after(const char *what, bool expect_ok, const struct d1_vmem_state *rec)
{
    bool ok = virtio_mem_state_restore(&vmem, rec) == expect_ok;
    virtio_mem_state_save(&vmem, &vst_b);
    if (memcmp(&vst_a, &vst_b, sizeof(vst_a)) != 0) {
        LOG_VMM_ERR("UNO_D1 STATE SELFTEST: %s changed the device\n", what);
        ok = false;
    }
    if (!ok) {
        LOG_VMM_ERR("UNO_D1 STATE SELFTEST: %s\n", what);
    }
    return ok;
}

static void state_selftest(void)
{
    bool ok = true;
    virtio_mem_state_save(&vmem, &vst_a);
    ok &= vmem_same_after("vmem restore of its own state", true, &vst_a);
    vst_bad = vst_a;
    vst_bad.config.plugged_size += MEMPLUG_BLOCK;
    ok &= vmem_same_after("vmem: plugged size not matching the bitmap", false, &vst_bad);
    vst_bad = vst_a;
    vst_bad.plugged[MEMPLUG_NR_BLOCKS / 64] |= 1; /* block 128: outside the region */
    ok &= vmem_same_after("vmem: block outside the region", false, &vst_bad);
    vst_bad = vst_a;
    vst_bad.config.addr += MEMPLUG_BLOCK;
    ok &= vmem_same_after("vmem: another region", false, &vst_bad);
    vst_bad = vst_a;
    vst_bad.config.requested_size = MEMPLUG_SIZE + MEMPLUG_BLOCK;
    ok &= vmem_same_after("vmem: requested size beyond the region", false, &vst_bad);

    struct d1_vsock_state va, vb;
    virtio_vsock_state_save(&vsock, &va);
    vb = va;
    vb.guest_cid = va.guest_cid + 1;
    if (virtio_vsock_state_restore(&vsock, &vb)) {
        LOG_VMM_ERR("UNO_D1 STATE SELFTEST: vsock took another CID\n");
        ok = false;
    }
    ok &= virtio_vsock_state_restore(&vsock, &va);
    virtio_vsock_poll(&vsock);
    LOG_VMM("UNO_D1 STATE SELFTEST %s vmem_plugged=%lu vmem_blocks=%u vsock_cid=%lu vsock_conns_dropped=%u "
            "transport_resets=%lu\n", ok ? "OK" : "FAIL", vst_a.config.plugged_size, memplug_nr_mapped(), va.guest_cid,
            va.conns_at_save, vsock.stats.transport_resets);
}

#endif

/* ---- the D1 devices ---- */

bool d1_devices_init(void)
{
    if (!virtio_pci_vsock_init(&vsock, 0, VSOCK_PCI_DEVICE_SLOT, X86_IOAPIC_IRQ_ROUTE(0, VSOCK_PCI_IOAPIC_PIN),
                               D1_GUEST_CID, &exec_ops, NULL)) {
        LOG_VMM_ERR("Failed to initialise virtio-vsock\n");
        return false;
    }
#ifdef D1_VSOCK_ONLY
    return true;
#else
    /* The hot-plug region: the VMM reaches it like guest RAM (virtio buffers may be there), but it
     * is not in the guest's E820 map, now (the images are loaded) nor after a reset. */
    if (!guest_ram_add_region((struct guest_ram_region) {
            .gpa_start = MEMPLUG_GPA, .size = MEMPLUG_SIZE, .vmm_vaddr = (void *)MEMPLUG_VADDR })) {
        return false;
    }
    linux_e820_max_ram_regions = 1;
    if (!memplug_init()) {
        return false;
    }
    if (!virtio_pci_mem_init(&vmem, 0, VMEM_PCI_DEVICE_SLOT, X86_IOAPIC_IRQ_ROUTE(0, VMEM_PCI_IOAPIC_PIN),
                             MEMPLUG_GPA, MEMPLUG_SIZE, MEMPLUG_BLOCK, &vmem_ops, NULL)) {
        LOG_VMM_ERR("Failed to initialise virtio-mem\n");
        return false;
    }
    uint64_t probe;
    if (!rdrand64(&probe)) {
        LOG_VMM_ERR("no RDRAND: virtio-rng not offered\n");
        return true;
    }
    if (!virtio_pci_rng_init(&rng, 0, RNG_PCI_DEVICE_SLOT, X86_IOAPIC_IRQ_ROUTE(0, RNG_PCI_IOAPIC_PIN), rng_fill)) {
        LOG_VMM_ERR("Failed to initialise virtio-rng\n");
        return false;
    }
    return true;
#endif
}

/* TRANSPORT_RESET of a restore: the guest refills its event queue (a kick, stats.event_kicks) once it has
 * handled the event; until then a new connection would be reset together with the old ones */
static bool ev_wait;
static uint64_t ev_kicks_seen;

void d1_devices_reset(void)
{
    ev_wait = false;
    /* the connections' guest side is gone with the machine: drop sessions, reset the device */
    if (vsock.virtio_device.regs.status != 0) {
        vsock.virtio_device.funs->device_reset(&vsock.virtio_device);
    }
    vsock.virtio_device.features_happy = false;
    for (int i = 0; i < UXEC_MAX_SESSIONS; i++) {
        if (sess[i].used) {
            sess_finish(&sess[i], "reset");
        }
    }
#ifndef D1_VSOCK_ONLY
    /* the machine starts with no hot-plugged memory: every block back to the pool */
    if (vmem.virtio_device.regs.status != 0) {
        vmem.virtio_device.funs->device_reset(&vmem.virtio_device);
    }
    vmem.virtio_device.features_happy = false;
    virtio_mem_unplug_all(&vmem);
    vmem_waiting = false;
    if (rng.fill && rng.virtio_device.regs.status != 0) {
        rng.virtio_device.funs->device_reset(&rng.virtio_device);
    }
    rng.virtio_device.features_happy = false;
#endif
}

void d1_devices_print_stats(void)
{
    vsock_print_stats();
#ifndef D1_VSOCK_ONLY
    vmem_print_stats();
    LOG_VMM("UNO_D1 RNG offered=%d requests=%lu bytes=%lu failures=%lu\n", rng.fill != NULL, rng.requests, rng.bytes,
            rng.failures);
#endif
}

#ifndef D1_VSOCK_ONLY
/* ---- console commands ---- */

#define CMD_LINE_MAX 512
static char cmd_line[CMD_LINE_MAX];
static size_t cmd_len;
static char cmd_letter; /* the command waiting for its line, 0: none */

static void run_line(char letter, char *line)
{
    switch (letter) {
    case 'E':
        exec_start(line);
        break;
    case 'K':
        exec_abort(line);
        break;
    case 'M':
        vmem_request(line);
        break;
    case 'I':
        identity_line(line);
        break;
    default:
        LOG_VMM_ERR("UNO_D1 command '%c' has no line handler\n", letter);
    }
    virtio_vsock_poll(&vsock);
}

bool d1_command(char c)
{
    switch (c) {
    case 'E':
    case 'K':
    case 'M':
    case 'I':
        cmd_letter = c;
        cmd_len = 0;
        return true;
    case 'V':
        vsock_print_stats();
        return true;
    case 'Z':
        state_selftest();
        return true;
    default:
        return false;
    }
}

bool d1_command_line_active(void)
{
    return cmd_letter != 0;
}

void d1_command_line_char(char c)
{
    if (c == '\r') {
        return;
    }
    if (c != '\n') {
        if (cmd_len < CMD_LINE_MAX - 1) {
            cmd_line[cmd_len++] = c;
        }
        return;
    }
    cmd_line[cmd_len] = 0;
    char letter = cmd_letter;
    cmd_letter = 0;
    cmd_len = 0;
    run_line(letter, cmd_line);
}

bool d1_notified(microkit_channel ch)
{
    return false;
}
#endif

/* ---- uno-vmm U1: the D1 devices in a memory snapshot (d1.h) ---- */

int d1_virtio_devices(struct virtio_device **out, int max)
{
    int n = 0;
    if (n < max) {
        out[n++] = &vsock.virtio_device;
    }
#ifndef D1_VSOCK_ONLY
    if (n < max) {
        out[n++] = &vmem.virtio_device;
    }
    if (rng.fill && n < max) {
        out[n++] = &rng.virtio_device;
    }
#endif
    return n;
}

static struct d1_vsock_state snap_vsock_st;
#ifndef D1_VSOCK_ONLY
static struct d1_vmem_state snap_vmem_st;
#endif

static bool snap_vsock_save(void *buf)
{
    return virtio_vsock_state_save(&vsock, buf);
}

static bool snap_vsock_restore(const void *buf)
{
    /* drops the VMM's connections (the sessions end with result=reset through the closed callback) and queues
     * TRANSPORT_RESET for the guest */
    bool ok = virtio_vsock_state_restore(&vsock, buf);
    ev_wait = ok;
    ev_kicks_seen = vsock.stats.event_kicks;
    return ok;
}

#ifndef D1_VSOCK_ONLY
static bool snap_vmem_save(void *buf)
{
    return virtio_mem_state_save(&vmem, buf);
}

static bool snap_vmem_restore(const void *buf)
{
    vmem_waiting = false;
    return virtio_mem_state_restore(&vmem, buf);
}
#endif

int d1_snapshot_records(struct s1_ext_rec *out, int max)
{
    int n = 0;
    if (n < max) {
        out[n++] = (struct s1_ext_rec) { .type = S1_REC_VSOCK, .size = sizeof(snap_vsock_st), .buf = &snap_vsock_st,
                                         .save = snap_vsock_save, .restore = snap_vsock_restore };
    }
#ifndef D1_VSOCK_ONLY
    if (n < max) {
        out[n++] = (struct s1_ext_rec) { .type = S1_REC_VIRTIO_MEM, .size = sizeof(snap_vmem_st), .buf = &snap_vmem_st,
                                         .save = snap_vmem_save, .restore = snap_vmem_restore };
    }
#endif
    return n;
}

bool d1_vsock_quiet(void)
{
    if (vsock.event_pending) {
        /* not delivered yet: the kick that brings an event buffer delivers it (the device writes the event in that
         * notify); the guest's refill after handling it is the kick after that one */
        ev_kicks_seen = vsock.stats.event_kicks + 1;
        ev_wait = true;
        return false;
    }
    if (ev_wait) {
        if (vsock.stats.event_kicks <= ev_kicks_seen) {
            return false;
        }
        ev_wait = false;
    }
    return true;
}

#ifndef D1_VSOCK_ONLY
bool d1_hotplug_plugged(uint32_t block)
{
    return memplug_is_mapped(block);
}
#endif

void d1_after_event(void)
{
    exec_check_deadlines();
    virtio_vsock_poll(&vsock);
#ifndef D1_VSOCK_ONLY
    vmem_check_done();
#endif
}
