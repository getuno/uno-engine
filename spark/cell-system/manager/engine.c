/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark cell-system engine (docs/S1D_E2E.md §3, §7, §8): the seL4 capability operations of the
 * cell manager, in C over libsel4 (the proven approach from the cells spike, cells/manager/cellmgr.c).
 * The orchestration — spark-proto framing, the manager<->cell mailbox codec, the deploy registry —
 * is Rust (manager/src/lib.rs) and calls the functions below.
 *
 * Memory (S1-E, §8). All cell memory comes from one pool of 64 KiB untyped blocks carved from the
 * cells untyped at boot. A cell owns a chain of blocks, charged against its quota (the deploy's
 * per-cell memory ceiling): kernel objects (VSpace, TCB, SC, CNodes, page tables, IPC buffer) are
 * packed into "object" blocks, and every private read-write page (.data/.bss, mailbox, heap, stack)
 * is mapped on demand — a touch of an unmapped page faults to us and we map the 64 KiB cluster
 * around it from one fresh block (16 frames, one Retype, into slots fixed per block). Caps of a
 * cell's page tables, mailbox views and shared-code copies live in a two-level CNode tree of its
 * own (allocated from its blocks, so it is charged too). Destroying a
 * cell revokes its blocks and returns them to the pool. A frame is never handed out twice without
 * zeroing: frames only ever come from Retype, and seL4 clears an untyped block before it is
 * retyped again (resetUntypedCap); reused blocks are additionally audited (ZERO_AUDIT).
 *
 * CPU (S1-E, §7). A cell's MCS budget is the epoch tick: every expiry raises a timeout fault (the
 * cell is stopped), we add the kernel's consumed time to the invocation, write it into the cell's
 * mailbox meter, advance the Wasmtime epoch counter that lives in the same mailbox, and resume it.
 * The cell's epoch callback compares that kernel figure with the tariff limit and ends the request
 * with cpu_limit; the cell lives on. The budget is aligned so a tick lands right after the limit.
 * Our own count is the hard backstop (limit + grace, or the start-up allowance): over it, the cell
 * is destroyed. Waiting (host calls, sleeps) consumes no budget, hence no CPU and no ticks.
 *
 * Watchdog. A cell that stops answering without running (a broken runtime blocked on its own
 * notification) burns no budget, so no tick would ever come and seL4_Recv has no timeout: the
 * manager — the whole machine — would wait forever. A waker thread on its own scheduling context
 * (100 µs every 100 ms; seL4_Yield sleeps until the next period) sends us a badged message; a cell
 * silent for longer than its request's wall limit is destroyed. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <microkit.h>
#include <sel4/arch/mapping.h>
#include "arch.h"
#include "spark_cell_abi.h"

/* ---------------------------------------------------------------- CSpace names */
#define ROOT_SHIFT (seL4_WordBits - PD_ROOT_CAP_BITS)
#define ROOT(s) ((seL4_CPtr)(s) << ROOT_SHIFT)
#define CN_BITS 18
#define CN(i) (ROOT(1) | (seL4_Word)(i))
#define CN_SELF CN(0)
#define UT_CELLS ROOT(2)
#define UT_SYS ROOT(3)
#define ASID_POOL ROOT(4)
#define SCHED_CTRL ROOT(5)
#define SELF_TCB ROOT(6)
#define SELF_VSPACE 3

#define MAX_CELLS 256
#define S_EP 1
#define S_REPLY 2
#define S_SYS_FIRST 16
#define S_SYS_END 4096
#define S_FAULT(k) (4096 + (k))
#define S_DONE(k) (4352 + (k))
#define S_CELL(k) (8192 + (seL4_Word)(k) * 16)      /* fixed per-cell objects, see SL_* */
#define S_POOL(i) (16384 + (seL4_Word)(i))          /* pool blocks (untyped, 64 KiB) */
#define S_TMP(j) (32768 + (seL4_Word)(j))           /* scratch while mapping; always emptied */
#define S_FRAME(b, j) (131072 + (seL4_Word)(b) * 16 + (j))  /* the 16 frames of cluster block b */
#define T_VIEW(j) S_TMP(16 + (j))                   /* manager's copies of mailbox frames */
#define T_PT S_TMP(32)
#define T_ONE S_TMP(33)
#define N_TMP 34
#define FAULT_BIT (1ul << 62)
#define WAKE_BIT (1ul << 61)
#define BROKER_CH 60        /* our end of the channel to the broker PD (gen_system.py) */
#define BROKER_BIT (1ul << BROKER_CH) /* its notification arrives on our bound notification with this badge */
#define EDGE_CH 58          /* our end of the channel to the edge PD (docs/EDGE_CELLS.md), when there is one */
#define EDGE_BIT (1ul << EDGE_CH)
#define FETCH_CH 57         /* our end of the channel to the fetch PD (docs/FETCH_NODE.md), when there is one */
#define FETCH_BIT (1ul << FETCH_CH)
#define GUARDIAN_CH 59      /* our end of the channel to the guardian PD (gen_system.py guardian=1; DATA_LINK.md 5.2 (6)) */
#define GUARDIAN_BIT (1ul << GUARDIAN_CH) /* bits 60..62 are the broker, the waker and the faults */
#define S_WAKE_EP 4608      /* badged endpoint the waker sends on */
#define S_WAKE_TCB 4609
#define S_WAKE_SC 4610
#define WAKE_PERIOD_US 100000u
#define MGR_PRIO 200        /* cellmgr's priority in gen_system.py */
enum { SL_CNODE, SL_VSPACE, SL_TCB, SL_SC, SL_NTFN, SL_TREE };
#define SC_BITS 8
#define CELL_PRIO 100
#define MGR_LOAD_WIN  0x8000000000ul  /* temporary RW view while copying code */
#define MGR_MBOX_WIN  0x8100000000ul  /* manager's RW view of cell k's mailbox at + k*2 MiB */
#define MGR_AUDIT_WIN 0x8200000000ul  /* 64 KiB: zero audit of reused frames */

/* Pool of 64 KiB blocks. */
#define BLK_BITS 16
#define BLK (1ul << BLK_BITS)
#define POOL_MAX 8192
#define NONE 0xffffu
#define CLUSTER_PAGES (BLK >> seL4_PageBits)        /* 16 */

/* Cap tree of a cell: root CNode of 2^9 leaves, each leaf 2^9 caps: 262144 caps. */
#define TREE_ROOT_BITS 9
#define TREE_LEAF_BITS 9
#define TREE_DEPTH (TREE_ROOT_BITS + TREE_LEAF_BITS)
#define TREE_CAPS (1ul << TREE_DEPTH)

/* CPU (µs). Under QEMU TCG everything runs 30-100x slower than hardware: the start-up allowance
 * (runtime init + instantiation of the biggest guests) and the grace are sized for the emulator. */
#define TICK_US 1000u            /* budget = epoch tick: 1 ms of the cell's own CPU */
#define MIN_SLICE_US 100u        /* shortest aligned budget (kernel minimum is 2x WCET) */
#define PERIOD_SLACK_US 1u       /* period = budget + 1 µs: sporadic (timeout faults), ~100% share */
#define GRACE_US 20000u          /* guest CPU over limit + grace -> the kernel backstop kills */
/* Whole invocation over limit + this -> kill. The one start-up allowance of all executors,
 * spark_proto::START_ALLOWANCE_US (the runtime in the cell stops a start-up at the same figure by
 * itself, spark-core); exported by the Rust half of the manager (src/lib.rs). */
extern const uint64_t spark_start_allowance_us;
#define START_ALLOWANCE_US spark_start_allowance_us
#define CELL_HEAP_MIN (2ul << 20)     /* a quota leaving less heap than this cannot hold a cell */

#ifndef ZERO_AUDIT
#define ZERO_AUDIT 1             /* read back every reused frame before a cell sees it */
#endif

#ifndef SPARK_COM_PORT
#define SPARK_COM_PORT 0x3f8 /* x86: console/transport 16550 (cell-system/Makefile SPARK_COM_PORT) */
#endif

/* Hardware batch 1 (cells/manager/b1.h, docs/HW_BATCH_SPARK_1.md): SPARK_B1=1 builds the manager that drives
 * itself (manager/src/bench.rs, cargo feature "hwbench") instead of serving the gateway - the test server has
 * neither a serial line nor a network. The line stays a text console, everything is also drawn on the screen,
 * the answers go to report pages + the data block, and the watchdog PD resets the machine at the end. */
#ifndef SPARK_B1
#define SPARK_B1 0
#endif
#ifndef SPARK_B1_ROLE
#define SPARK_B1_ROLE 0   /* 2: second manager of the two-manager image - start on the spike's notification */
#endif
#if SPARK_B1
#include "serial16550.h"
#include "b1.h"
uintptr_t module_cwasm = 1, module_cwasm_size = 1;   /* the bench deploy's AOT artifact (prefilled region) */
#endif

/* SPARK_NET=1 (the gateway is on the network, docs/NET_PHASE2.md): the manager is the console owner of the
 * netlog PD - its text goes to the COM port and into the ring netlog serves over UDP, and the status lines
 * of netlog and of the broker are copied into it (netlog/logring.h). */
#ifndef SPARK_NET
#define SPARK_NET 0
#endif
#if SPARK_NET
#if !SPARK_B1
#include "serial16550.h"
#endif
#include "logring.h"
uintptr_t nl_ring_base = 1, nl_diag_base = 1, bk_diag_base = 1, eg_diag_base = 1, ft_diag_base = 1;
/* the guardian's and the Storage PD's console lines (foundation/nvme/fnd_storage_shim.c, GAPS D6) */
uintptr_t gd_diag_base = 1, st_diag_base = 1;
static uint64_t nl_diag_pos, bk_diag_pos, eg_diag_pos, ft_diag_pos, gd_diag_pos, st_diag_pos;
#if !SPARK_B1
#include "x86hw.h"
#define SPARK_BROKER_WATCH 1
#ifdef SPARK_FB
/* hardware images (cells/scripts/hw-artifacts.sh link): the console is also drawn on the screen */
#include "fbcon.h"
#define SPARK_NET_FB 1
#endif
#endif
#endif
#ifndef SPARK_NET_FB
#define SPARK_NET_FB 0
#endif
#ifndef SPARK_BROKER_WATCH
#define SPARK_BROKER_WATCH 0
#endif

static bool console_on = true;
uintptr_t uart_base = 1;      /* PL011: only where the manager has a console of its own (not in gateway builds) */
/* The two message rings shared with the broker PD (docs/NET_PHASE2.md §4, crates/spark-bmsg): the transport
 * and everything parsed from outside is the broker's; the manager has no line of its own in gateway builds. */
uintptr_t bk_in_base = 1, bk_out_base = 1;
/* The edge PD's pair (docs/EDGE_CELLS.md), the same ring code: requests from the internet that the edge has
 * taken apart, answers back. Mapped only in images with an edge; 1 = not mapped. */
uintptr_t eg_in_base = 1, eg_out_base = 1;
/* The fetch PD's pair (docs/FETCH_NODE.md): the apps' outgoing requests of the entry's invocations and their
 * answers. Mapped only in images with a fetch PD; 1 = not mapped. */
uintptr_t ft_in_base = 1, ft_out_base = 1;
/* guardian <-> manager rings (gen_system.py guardian=1, DATA_LINK.md 5.2 (6)); 1 = not in this image */
uintptr_t gm_in_base = 1, gm_out_base = 1;
#define BK_RING_CAP (2ul << 20)   /* data bytes of each ring; gen_system.py maps 4 KiB of header before them */
uintptr_t tsc_info_base = 1;  /* x86: bootinfo TSC freq */
uintptr_t cell_elf = 1, cell_elf_size = 1;
uintptr_t mgr_heap_base = 1, mgr_heap_size = 1;   /* heap for the Rust manager's allocator */
void eng_heap(uintptr_t *base, uintptr_t *size) { *base = mgr_heap_base; *size = mgr_heap_size; }

/* ---------------------------------------------------------------- console */
/* Gateway builds on the serial line: the line belongs to the broker PD (it is the binary transport), the
 * manager has no console and says nothing. Gateway builds on the network (SPARK_NET): COM port + the ring of
 * the network console. Batch builds (SPARK_B1): screen + COM port, as before. */
#include "linkstat.h" /* netlog: link diagnostics */
/* Link diagnostics, the manager's part: how long this PD (priority above the broker's) keeps the CPU
 * between two waits, the waker's punctuality, the cells' tick lengths and the longest kernel work of
 * each kind. In TSC microseconds. `*_max` are window maxima: eng_diag_reset starts them again. */
enum { OP_NONE = 0, OP_DESTROY, OP_CREATE, OP_MAP, OP_STAGE, OP_REGION_FREE, OP_RS_HASH, OP_RS_VERIFY, OP_CONSOLE, OP_N };
static struct {
    uint64_t con_bytes;                          /* characters written to the console (COM port, screen, netlog ring) */
    uint64_t busy_max, busy_us, busy_n, busy_op; /* stretch between two Recv: window max, sum, count > 5 ms, op code of the max */
    uint64_t wake_max, wake_n, wake_last;        /* between two waker ticks: window max, count > 150 ms (nominal 100 ms) */
    uint64_t tick_max, tick_over;                /* a cell's timeout fault: window max us consumed, count > 2 * TICK_US */
    uint64_t op_max[OP_N], op_us[OP_N], op_n[OP_N], op_t0[OP_N];
    uint64_t str_op, str_op_us;                  /* the longest op so far in the current stretch, and its length */
    uint64_t recv_t;                             /* when the last Recv returned (the stretch started) */
    uint64_t epoch;
} dg;
static inline uint64_t dg_us(uint64_t ticks) { uint64_t m = freq() / 1000000; return m ? ticks / m : 0; }
static inline uint64_t dg_now_us(void) { return dg_us(now()); }
void eng_diag_op(int op, int begin)
{
    if (op <= 0 || op >= OP_N) return;
    if (begin) { dg.op_t0[op] = now(); return; }
    uint64_t d = dg_us(now() - dg.op_t0[op]);
    dg.op_us[op] += d;
    dg.op_n[op]++;
    if (d > dg.op_max[op]) dg.op_max[op] = d;
    if (d >= dg.str_op_us) { dg.str_op_us = d; dg.str_op = (uint64_t)op; }
}
/* Every seL4_Recv of the main thread goes through here: the time from the previous return to this call
 * is a stretch in which nothing below MGR_PRIO (the broker) could run, except at kernel preemption points. */
static seL4_MessageInfo_t dg_recv(seL4_Word *badge)
{
    uint64_t t = dg_now_us();
    if (dg.recv_t) {
        uint64_t d = t - dg.recv_t;
        dg.busy_us += d;
        if (d > 5000) dg.busy_n++;
        if (d > dg.busy_max) { dg.busy_max = d; dg.busy_op = dg.str_op; }
    }
    dg.str_op = dg.str_op_us = 0;
    seL4_MessageInfo_t tag = seL4_Recv(CN(S_EP), badge, CN(S_REPLY));
    dg.recv_t = dg_now_us();
    if (*badge & WAKE_BIT) {
        if (dg.wake_last) {
            uint64_t d = dg.recv_t - dg.wake_last;
            if (d > dg.wake_max) dg.wake_max = d;
            if (d > 150000) dg.wake_n++;
        }
        dg.wake_last = dg.recv_t;
    }
    return tag;
}
#define DG_OP(op, stmt) do { eng_diag_op(op, 1); stmt; eng_diag_op(op, 0); } while (0)

static void put_c(char c)
{
    dg.con_bytes++;
#if SPARK_B1
    fb_putc(c);
    if (c == '\n') com_putc('\r');
    com_putc(c);
#elif SPARK_NET
#if SPARK_NET_FB
    fb_putc(c);
#endif
    if (c == '\n') com_putc('\r');
    com_putc(c);
    nl_ring_putc(nl_ring_base, c);
#else
    (void)c;
#endif
}
static void put_s(const char *s) { while (*s) put_c(*s++); }

/* The node's watchdog (Makefile SPARK_WDOG, wdog/ = uno-vmm node/tco-watchdog, docs/DEMO_NODE.md §2.5). The PD wdog
 * reloads the chipset's TCO timer on each notification from us; without one for 90 s (300 s before the first) the
 * chipset resets the machine. Alive: the edge's status lines (one every 5 s, with or without visitors) reached its
 * diag page and we copied them - so the edge runs its rounds and we run our loop; at most one a second. The first
 * alive and every one after it follow the rules below (wdog_tick). Healthy, once
 * a boot, when all of: the boot pack went in without a refusal (eng_wdog_pack_ok, from manager/src/lib.rs); the edge
 * has been talking for a while; the edge has done at least one TLS handshake with a client outside (the word at
 * EG_DIAG_HANDSHAKES_OFF of its diag page: the NIC, its BAR, the address and the route work - its status lines alone
 * come with a dead network too); wdog's STATUS says ARMED (VERIFIED is not asked: this build has no 0xCF8). Then
 * GRUB's CMOS marker (we own 0x70, wdog does not) and MARK_HEALTHY. Without them no marker: GRUB rolls back to
 * Ubuntu after its tries, which is what a node that cannot serve should get. */
#ifndef SPARK_WDOG
#define SPARK_WDOG 0
#endif
static bool wdog_pack_ok;
void eng_wdog_pack_ok(void) { wdog_pack_ok = true; }
#if SPARK_WDOG && SPARK_NET && defined(__x86_64__)
#include "../wdog/wdog_if.h"
#include "../wdog/wdog_config.h"
#define WDOG_CH 56           /* our end of the channel to wdog (Makefile: wdog_cfg.py --client-id 56) */
#define WDOG_CMOS_INDEX 0x6c /* GRUB's marker byte (uno-vmm hw/demo-node/cmos-index) */
#define WDOG_RTC_IOPORT 3    /* 0x70/0x71, the clock's (gen_system.py ioport id 3) */
#define EG_DIAG_HANDSHAKES_OFF NL_DIAG_WORD_OFF /* the edge's diag word: TLS handshakes done (edge/pd/rs/src/lib.rs
                                                * writes it with each status line) */
#define EG_DIAG_MAINTENANCE_OFF 24u /* the edge's next word: EG_DIAG_MAINTENANCE_ASKED once the admin asked */
#define EG_DIAG_MAINTENANCE_ASKED 0x4d41494e54215a5aull /* edge/pd/rs/src/lib.rs DIAG_MAINTENANCE_ASKED */
/* Maintenance (a cutover review finding): the admin's POST /admin/maintenance reached the edge. GRUB's
 * marker byte gets WDOG_CMOS_MAINTENANCE (we own 0x70, wdog does not) and is read back; only then wdog's RESET_NOW:
 * the next boot is Ubuntu, for the deploy (uno-vmm docs/DEMO_NODE_BOOT.md). A marker that does not read back: a log
 * line and nothing else - a reset then would come back to seL4 and the admin would not know why. Returns true once the marker holds (wdog_tick then stops: see below). */
static bool wdog_maintenance(void)
{
    /* stopping: the marker reads back as maintenance - from then on nothing else in wdog_tick runs this boot: no
     * alive, and above all no healthy marker over ours (a review finding: asked before healthy, the
     * first handshake made the same tick write 0xa5 over 0x5a and GRUB booted seL4 again). A marker that does not
     * read back is tried again on the next status line (P1: one miss no longer turns maintenance off). */
    static bool stopping, said_miss;
    if (stopping) return true;
    if (*(volatile uint64_t *)(eg_diag_base + EG_DIAG_MAINTENANCE_OFF) != EG_DIAG_MAINTENANCE_ASKED) return false;
    microkit_x86_ioport_write_8(WDOG_RTC_IOPORT, 0x70, WDOG_CMOS_INDEX);   /* bit 7 clear: NMIs stay enabled */
    microkit_x86_ioport_write_8(WDOG_RTC_IOPORT, 0x71, WDOG_CMOS_MAINTENANCE);
    microkit_x86_ioport_write_8(WDOG_RTC_IOPORT, 0x70, WDOG_CMOS_INDEX);
    if (microkit_x86_ioport_read_8(WDOG_RTC_IOPORT, 0x71) != WDOG_CMOS_MAINTENANCE) {
        if (!said_miss) put_s("cellmgr: maintenance: WARN GRUB's CMOS marker did not read back: no reset yet, tried again with each status line\n");
        said_miss = true;
        return false;
    }
    stopping = true;
    put_s("cellmgr: maintenance: GRUB's CMOS marker = maintenance, wdog resets the node: the next boot is Ubuntu\n");
    microkit_mr_set(0, WDOG_RESET_MAGIC);
    microkit_mr_set(1, 0);   /* the marker is ours already: wdog has no CMOS ports here */
    seL4_Word r = microkit_msginfo_get_label(microkit_ppcall(WDOG_CH, microkit_msginfo_new(WDOG_CMD_RESET_NOW, 2)));
    if (r != WDOG_R_OK) put_s("cellmgr: maintenance: WARN wdog refused the reset (timer not armed): reset the node by hand, Ubuntu boots next\n");
    return true;
}
/* When we feed wdog (a cutover review finding): a node that cannot serve must not be fed,
 * so the TCO resets it and GRUB, after its tries, rolls back to Ubuntu (90 s after the last alive; 300 s with none).
 *   (a) the boot pack was refused (!wdog_pack_ok): never - the site would be 404 for everyone;
 *   (b) before healthy: only while the NIC's link is up NOW (netlog's NL_DIAG_LINK_UP, read on every tick: the PHY
 *       alone, so a wrong gateway, MAC or route still shows it) and for at most WDOG_UNPROVEN_FEED_S after the first
 *       alive - healthy needs a TLS handshake from outside, which a node without a route never gets;
 *   (c) after healthy: while the link has not been down for more than WDOG_LINK_DOWN_MAX_S and the edge's handshake
 *       count grew in the last WDOG_QUIET_MAX_S (the outside monitor, docs/DEMO_NODE.md §2.8, makes one a minute).
 * The numbers live here only; SPARK_WDOG_TEST=1 (the emulator's reset checks, never the hardware) makes them short. */
#ifndef SPARK_WDOG_TEST
#define SPARK_WDOG_TEST 0
#endif
#if SPARK_WDOG_TEST
#define WDOG_UNPROVEN_FEED_S 60u
#define WDOG_LINK_DOWN_MAX_S 20u
#define WDOG_QUIET_MAX_S 120u
#else
#define WDOG_UNPROVEN_FEED_S 600u   /* 10 min: boot to healthy is seconds with a visitor; the monitor brings one a minute */
#define WDOG_LINK_DOWN_MAX_S 180u   /* 3 min: a switch's restart or a cable moved, not a dead uplink */
#define WDOG_QUIET_MAX_S 1800u      /* 30 min without a single handshake: the outside cannot reach us */
#endif
static void wdog_tick(bool edge_spoke)
{
    static uint64_t last, alives, first_alive, link_down_at, hs_seen, hs_at;
    static bool healthy, said_net, said_armed, said_link, said_pack, said_unproven, said_down, said_quiet;
    if (!edge_spoke) return;
    if (wdog_maintenance()) return;   /* maintenance under way: no alive, no healthy marker */
    uint64_t t = now(), f = freq();
    if (!wdog_pack_ok) {                                                          /* (a) */
        if (!said_pack) put_s("cellmgr: watchdog: no alive: the boot pack was refused (the boot timeout resets)\n");
        said_pack = true;
        return;
    }
    bool link = ((volatile struct nl_diag_hdr *)nl_diag_base)->word == NL_DIAG_LINK_UP;
    if (link) link_down_at = 0, said_down = false;
    else if (!link_down_at) link_down_at = t;
    uint64_t hs = *(volatile uint64_t *)(eg_diag_base + EG_DIAG_HANDSHAKES_OFF);
    if (!healthy) {                                                               /* (b) */
        if (!link) {
            if (!said_link) put_s("cellmgr: watchdog: no alive while the NIC's link is down (not healthy yet)\n");
            said_link = true;
            return;
        }
        if (first_alive && (t - first_alive) / f >= WDOG_UNPROVEN_FEED_S) {
            if (!said_unproven) put_s("cellmgr: watchdog: no alive: no TLS handshake from outside since the first alive (the network is unproven)\n");
            said_unproven = true;
            return;
        }
    } else {                                                                      /* (c) */
        if (hs != hs_seen) hs_seen = hs, hs_at = t, said_quiet = false;
        if (link_down_at && (t - link_down_at) / f > WDOG_LINK_DOWN_MAX_S) {
            if (!said_down) put_s("cellmgr: watchdog: no alive: the NIC's link has been down too long\n");
            said_down = true;
            return;
        }
        if ((t - hs_at) / f > WDOG_QUIET_MAX_S) {
            if (!said_quiet) put_s("cellmgr: watchdog: no alive: no TLS handshake from outside for too long\n");
            said_quiet = true;
            return;
        }
    }
    if (alives && t - last < f) return;
    last = t;
    alives++;
    microkit_notify(WDOG_CH);
    if (alives == 1) first_alive = t, put_s("cellmgr: watchdog: first alive (the edge talks)\n");
    if (healthy || alives < 3) return;
    if (hs == 0) {
        if (!said_net) put_s("cellmgr: watchdog: not healthy yet: no TLS handshake from outside (the network is unproven)\n");
        said_net = true;
        return;
    }
    microkit_msginfo st = microkit_ppcall(WDOG_CH, microkit_msginfo_new(WDOG_CMD_STATUS, 0));
    if (microkit_msginfo_get_label(st) != WDOG_R_OK || !(microkit_mr_get(0) & WDOG_ST_ARMED) || (microkit_mr_get(0) & WDOG_ST_RESETTING)) {
        if (!said_armed) put_s("cellmgr: watchdog: not healthy yet: wdog says the timer is not armed\n");
        said_armed = true;
        return;
    }
    healthy = true;
    hs_seen = hs, hs_at = t;
    microkit_x86_ioport_write_8(WDOG_RTC_IOPORT, 0x70, WDOG_CMOS_INDEX);   /* bit 7 clear: NMIs stay enabled */
    microkit_x86_ioport_write_8(WDOG_RTC_IOPORT, 0x71, WDOG_CMOS_HEALTHY);
    microkit_x86_ioport_write_8(WDOG_RTC_IOPORT, 0x70, WDOG_CMOS_INDEX);
    bool marked = microkit_x86_ioport_read_8(WDOG_RTC_IOPORT, 0x71) == WDOG_CMOS_HEALTHY;
    microkit_mr_set(0, WDOG_HEALTHY_MAGIC);
    seL4_Word r = microkit_msginfo_get_label(microkit_ppcall(WDOG_CH, microkit_msginfo_new(WDOG_CMD_MARK_HEALTHY, 1)));
    put_s(r == WDOG_R_OK || r == WDOG_R_NO_CMOS ? "cellmgr: watchdog: healthy" : "cellmgr: watchdog: WARN healthy refused by wdog");
    put_s(marked ? ", GRUB's CMOS marker set\n" : ", WARN GRUB's CMOS marker did not read back\n");
}
#endif

/* Copy the new status lines of netlog and of the broker to the console (called on the waker's tick). */
static void console_poll(void)
{
#if SPARK_NET
    eng_diag_op(OP_CONSOLE, 1);
    nl_diag_pump(nl_diag_base, &nl_diag_pos, put_c);
    nl_diag_pump(bk_diag_base, &bk_diag_pos, put_c);
    if (eg_diag_base != 1) {
#if SPARK_WDOG && SPARK_NET && defined(__x86_64__)
        uint64_t was = eg_diag_pos;
        nl_diag_pump(eg_diag_base, &eg_diag_pos, put_c);
        wdog_tick(eg_diag_pos != was);
#else
        nl_diag_pump(eg_diag_base, &eg_diag_pos, put_c);
#endif
    }
    if (ft_diag_base != 1) nl_diag_pump(ft_diag_base, &ft_diag_pos, put_c);
    if (gd_diag_base != 1) nl_diag_pump(gd_diag_base, &gd_diag_pos, put_c);
    if (st_diag_base != 1) nl_diag_pump(st_diag_base, &st_diag_pos, put_c);
    eng_diag_op(OP_CONSOLE, 0);
#endif
}
void tp_write(const uint8_t *p, uint64_t n)
{
    eng_diag_op(OP_CONSOLE, 1);
    for (uint64_t i = 0; i < n; i++) put_c((char)p[i]);
    eng_diag_op(OP_CONSOLE, 0);
}

/* ---------------------------------------------------------------- the broker PD */
void eng_broker_rings(uintptr_t *from_broker, uintptr_t *to_broker, uintptr_t *cap)
{
    *from_broker = bk_in_base;
    *to_broker = bk_out_base;
    *cap = BK_RING_CAP;
}

void eng_broker_notify(void)
{
#if !SPARK_B1
    /* link diagnostics: when we signalled; the broker measures how long until it runs (linkstat.h) */
    volatile uint64_t *stamp = (volatile uint64_t *)(bk_out_base + LS_STAMP_OFF);
    if (*stamp == 0) *stamp = dg_now_us();
    microkit_notify(BROKER_CH);
#endif
}

/* ---------------------------------------------------------------- the edge PD */
/* 1 and the two rings if this image has an edge, else 0. */
int eng_edge_rings(uintptr_t *from_edge, uintptr_t *to_edge, uintptr_t *cap)
{
    if (eg_in_base == 1 || eg_out_base == 1) return 0;
    *from_edge = eg_in_base;
    *to_edge = eg_out_base;
    *cap = BK_RING_CAP;
    return 1;
}

void eng_edge_notify(void)
{
#if !SPARK_B1
    if (eg_in_base != 1) microkit_notify(EDGE_CH);
#endif
}

/* ---------------------------------------------------------------- the fetch PD (docs/FETCH_NODE.md) */
/* 1 and the two rings if this image has a fetch PD, else 0. */
int eng_fetch_rings(uintptr_t *to_fetch, uintptr_t *from_fetch, uintptr_t *cap)
{
    if (ft_in_base == 1 || ft_out_base == 1) return 0;
    *to_fetch = ft_out_base;
    *from_fetch = ft_in_base;
    *cap = BK_RING_CAP;
    return 1;
}

void eng_fetch_notify(void)
{
#if !SPARK_B1
    if (ft_out_base != 1) microkit_notify(FETCH_CH);
#endif
}

/* ---------------------------------------------------------------- the guardian PD (DATA_LINK.md 5.2 (6))
 * The second ring pair, guardian -> manager (gm_in) and back (gm_out): the data service's ops run in a cell
 * here. Returns 0 in an image without the guardian: the Rust half then has no such link. The guardian is
 * never restarted by the manager (it holds the data service's state); a broken ring stays broken. */
int eng_guardian_rings(uintptr_t *from_guardian, uintptr_t *to_guardian, uintptr_t *cap)
{
    if (gm_in_base <= 1 || gm_out_base <= 1) return 0;
    *from_guardian = gm_in_base;
    *to_guardian = gm_out_base;
    *cap = BK_RING_CAP;
    return 1;
}

void eng_guardian_notify(void)
{
#if !SPARK_B1
    if (gm_out_base > 1) microkit_notify(GUARDIAN_CH);
#endif
}

/* Restarting the broker (network builds). The broker parses everything that comes from outside, so it
 * is the PD most likely to die - of a bug, or of an attack that got as far as a fault. It holds no
 * rights that matter, so its death costs the session and nothing else: the manager notices that the
 * broker's heartbeat (a word in its ring's header page, bumped on every 10 ms tick it gets from netlog)
 * has stopped, suspends the thread, empties both rings and puts the thread back at its entry point
 * with the registers it had before it first ran. The broker's own start-up brings its memory back to
 * the first start's (broker/broker.c first_state). The gateway reconnects and deploys again.
 *
 * The manager needs one more capability for this, and only this one: the broker's TCB (slot 7 of the
 * root cspace, gen_system.py). */
#define RING_AUX 192        /* crates/spark-bmsg OFF_AUX */
#if SPARK_BROKER_WATCH
#define BROKER_TCB ROOT(7)
#define BK_STALE_TICKS 50   /* waker ticks (100 ms) without a heartbeat: 5 s */
static seL4_UserContext bk_ctx0;   /* the registers Microkit gave the broker */
static bool bk_ctx0_ok, bk_armed, bk_down;
static uint64_t bk_beat_last, bk_restarts;
static unsigned bk_stale;
static void put_s(const char *s);

/* First thing at start-up, before the manager ever blocks: the broker (lower priority, one core) has
 * not run yet, so what we read are its initial registers. Also publish our boot id for the gateway. */
static void broker_watch_init(void)
{
    *(volatile uint64_t *)(bk_out_base + RING_AUX) = hw_boot_id(hw_rdtsc()) | 1;
    bk_ctx0_ok = seL4_TCB_ReadRegisters(BROKER_TCB, false, 0, sizeof bk_ctx0 / sizeof(seL4_Word), &bk_ctx0) == seL4_NoError;
}

static void broker_stop(const char *why)
{
    if (!bk_ctx0_ok || bk_down) return;
    seL4_TCB_Suspend(BROKER_TCB);
    bk_down = true;
    bk_stale = 0;
    put_s("cellmgr: stopping the broker (");
    put_s(why);
    put_s("): it starts again from scratch, the gateway has to reconnect\n");
}

/* On every waker tick. True: the broker has just been stopped. */
static bool broker_watch_tick(void)
{
    if (!bk_ctx0_ok || bk_down) return false;
    uint64_t b = *(volatile uint64_t *)(bk_in_base + RING_AUX);
    if (b != bk_beat_last) {
        bk_beat_last = b;
        bk_stale = 0;
        bk_armed = true; /* it has been seen alive: from now on silence counts */
        return false;
    }
    if (!bk_armed || ++bk_stale < BK_STALE_TICKS) return false;
    broker_stop("no heartbeat for 5 s");
    return true;
}
#endif
/* The Rust half: is the broker stopped and waiting for eng_broker_restart()? */
int eng_broker_down(void)
{
#if SPARK_BROKER_WATCH
    return bk_down;
#else
    return 0;
#endif
}
/* The Rust half found the broker's side of a ring impossible: stop it (it is restarted like a dead one). */
void eng_broker_stop(void)
{
#if SPARK_BROKER_WATCH
    broker_stop("it wrote impossible ring positions");
#endif
}
/* The Rust half emptied both rings: run the broker again from its entry point. */
void eng_broker_restart(void)
{
#if SPARK_BROKER_WATCH
    if (!bk_down) return;
    bk_down = false;
    bk_armed = false;
    bk_restarts++;
    if (seL4_TCB_WriteRegisters(BROKER_TCB, true, 0, sizeof bk_ctx0 / sizeof(seL4_Word), &bk_ctx0) != seL4_NoError)
        put_s("cellmgr: the broker could not be restarted\n");
#endif
}
uint64_t eng_broker_restarts(void)
{
#if SPARK_BROKER_WATCH
    return bk_restarts;
#else
    return 0;
#endif
}
/* Human-readable line to the console (used for bring-up; off when the transport owns the line). */
void eng_debug(const uint8_t *p, uint64_t n)
{
    if (console_on) tp_write(p, n);
}
void eng_console(bool on) { console_on = on; }
/* The gateway has a session: from here on the screen stays as it is. Drawing a character is hundreds
 * of uncached writes to the display's memory, done by this PD at priority 200 - while it draws, the
 * broker (190) and the cells wait; a status line can hold the link for tens of ms. The same lines
 * still reach the COM port and the network console. */
void eng_screen_quiet(void)
{
#if SPARK_NET_FB
    if (!fb.on) return;
    put_s("cellmgr: the gateway is connected: the screen is no longer updated (status on COM2 and the network console)\n");
    fb.on = false;
#endif
}

/* (eng_broker_wait is below, with the endpoint it waits on) */

uint64_t eng_now(void) { return now(); }
uint64_t eng_freq(void) { return freq(); }

/* The node's clock (GAPS D5, manager/src/lib.rs `clock`): the CMOS RTC on I/O ports 0x70/0x71
 * (gen_system.py: ioport id 3, x86 only) and the time page the manager publishes for the guardian
 * and the edge. An image without them leaves clock_page_base at 1: no RTC, the gateway's time. */
uintptr_t clock_page_base = 1;
uintptr_t eng_clock_page(void) { return clock_page_base; }
#if defined(__x86_64__)
#define RTC_IOPORT 3
uint8_t eng_cmos(uint8_t reg)
{
    microkit_x86_ioport_write_8(RTC_IOPORT, 0x70, reg & 0x7f);   /* bit 7 clear: NMIs stay enabled */
    return microkit_x86_ioport_read_8(RTC_IOPORT, 0x71);
}
#endif

/* A failing seL4 call while building something unwinds to the operation that set `unwind` (cell
 * creation, demand mapping, staging), which cleans up and reports; anything else is fatal. Once
 * the line is the binary transport (console off) a fatal error is silent: text there would desync
 * the gateway's framing. */
static uint64_t *unwind;
static int fail_code;    /* why the last unwind happened (DEATH_*) */
int eng_setjmp(uint64_t *buf) __attribute__((returns_twice));
__attribute__((noreturn)) void eng_longjmp(uint64_t *buf);
#if SPARK_B1
static void b1_log(const char *s) { while (*s) put_c(*s++); }
/* As in cells/manager/cellmgr.c: with the network console, its client reads the verdict before the reset. */
static void b1_net_tail(uint64_t hz)
{
#if SPARK_NET
    nl_ring_request_reset(nl_ring_base);
    hw_delay_us(hz, 4000000);
#else
    (void)hz;
#endif
}
#endif
static __attribute__((noreturn)) void die(const char *what)
{
    if (unwind) eng_longjmp(unwind);
#if SPARK_B1
    {
        struct fb_str b = { .n = 0 };
        fs_s(&b, "FATAL (S1-E engine): "); fs_s(&b, what);
        b1_log("ENGINE FATAL: "); b1_log(what); b1_log("\n");
        b1_verdict(0, b.s);
        b1_set(B1_fatal, 1);
        b1_show(SPARK_VARIANT);
    }
#endif
    if (console_on) {
        const char *s = "ENGINE FATAL: ";
        while (*s) put_c(*s++);
        while (*what) put_c(*what++);
        put_c('\n');
    }
    for (;;) seL4_Yield();
}
#define CHECK(expr, what) do { if ((expr) != seL4_NoError) die(what); } while (0)

void *memcpy(void *d, const void *s, size_t n) { char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }
void *memset(void *d, int c, size_t n) { char *a = d; while (n--) *a++ = (char)c; return d; }

/* Why a cell was stopped (eng_cell_death). */
enum { DEATH_NONE, DEATH_CPU, DEATH_VM_DATA, DEATH_VM_IFETCH, DEATH_FAULT, DEATH_MEMLIMIT, DEATH_NOMEM, DEATH_WALL };

/* ---------------------------------------------------------------- manager's own objects (sys) */
struct alloc { seL4_CPtr ut; seL4_Word next, end; uint64_t wm; };
#define PAGE (1ul << seL4_PageBits)
#define LARGE (1ul << seL4_LargePageBits)

static seL4_Word alloc_at(struct alloc *a, seL4_Word slot, seL4_Word type, seL4_Word param, seL4_Word mem_bits)
{
    CHECK(seL4_Untyped_Retype(a->ut, type, param, CN_SELF, 0, 0, slot, 1), "retype");
    a->wm = ((a->wm + (1ull << mem_bits) - 1) & ~((1ull << mem_bits) - 1)) + (1ull << mem_bits);
    return slot;
}
static seL4_Word alloc_new(struct alloc *a, seL4_Word type, seL4_Word param, seL4_Word mem_bits)
{
    if (a->next >= a->end) die("out of CN slots");
    return alloc_at(a, a->next++, type, param, mem_bits);
}
static seL4_Error cn_copy(seL4_Word dst, seL4_Word src, seL4_CapRights_t r)
{
    return seL4_CNode_Copy(CN_SELF, dst, CN_BITS, CN_SELF, src, CN_BITS, r);
}
static struct alloc sys;
/* Map a frame into the manager's own VSpace; missing tables come from sys (they stay: the windows
 * are reused). */
static void map_own(seL4_Word frame_slot, seL4_Word va, seL4_CapRights_t r)
{
    for (int i = 0; i < 4; i++) {
        seL4_Error e = arch_page_map(CN(frame_slot), SELF_VSPACE, va, r, 0);
        if (e == seL4_NoError) return;
        if (e != seL4_FailedLookup) die("page map");
        seL4_Word missing = seL4_MappingFailedLookupLevel();
        seL4_Word pt = alloc_new(&sys, arch_pt_type(missing), 0, seL4_PageTableBits);
        CHECK(arch_pt_map(CN(pt), missing, SELF_VSPACE, va), "pt map");
    }
    die("page map: too many levels");
}
static seL4_Error page_unmap(seL4_Word frame_slot)
{
#if defined(CONFIG_ARCH_AARCH64)
    return seL4_ARM_Page_Unmap(CN(frame_slot));
#else
    return seL4_X86_Page_Unmap(CN(frame_slot));
#endif
}

/* ---------------------------------------------------------------- shared code/data regions */
struct elf64_ehdr { uint8_t ident[16]; uint16_t type, machine; uint32_t version; uint64_t entry, phoff, shoff;
                    uint32_t flags; uint16_t ehsize, phentsize, phnum, shentsize, shnum, shstrndx; };
struct elf64_phdr { uint32_t type, flags; uint64_t offset, vaddr, paddr, filesz, memsz, align; };

/* Shared read-only (and optionally executable) frames holding `len` bytes, filled through a
 * temporary manager mapping that is removed afterwards (nobody keeps write access to code).
 * Bookkeeping in region.h: a freed region keeps its frames for the next artifact that fits. */
#include "region.h"
#define MAX_REGIONS RGN_MAX
static struct region regions[MAX_REGIONS];
/* The storage untyped is `sys` (slot 3): 2^SYS_UT_BITS bytes (gen_system.py store=, Makefile
 * STORE_BITS), shared with the manager's own few objects; STORE_MARGIN of it stays for those that
 * come later (page tables of its windows: cell mailboxes, the staging window). */
#ifndef SYS_UT_BITS
#define SYS_UT_BITS 28
#endif
#define STORE_MARGIN (4ul << 20)
/* CN slots: the frames of regions (consecutive per region), and the staging window's write copies
 * (emptied at the end of every staging). The window MGR_LOAD_WIN..MGR_MBOX_WIN is 4 GiB. */
#define S_RGN(i) (40960 + (seL4_Word)(i))
#define N_RGN 65536
#define S_STAGE(i) (34816 + (seL4_Word)(i))
#define N_STAGE 2048
static seL4_Word rgn_next;
static uint64_t rgn_freed;

/* Streaming staging of an artifact (module, component or bundle) without buffering it anywhere:
 * eng_stage_begin takes the frames — a freed region's (best fit) or fresh ones to be made — and
 * eng_stage_ready maps them read-write at MGR_LOAD_WIN (zeroed) page by page as the chunks need
 * them; the caller copies chunks there and checks the hash over the staged bytes; eng_stage_end
 * makes the code visible to instruction fetch (if exec) and removes the write mapping — after that
 * nobody has write access to the artifact. One staging at a time.
 *
 * Page by page because this PD runs above the broker: making (the kernel zeroes 2 MiB), mapping and
 * clearing one large page is a fraction of a millisecond, doing it for a whole artifact at once held
 * the CPU for several; the chunks are 256 KiB, so at most one page
 * per chunk. Returns a region id; -1: busy, too large, or no room — the Rust half frees an unused
 * artifact (eng_region_free) and asks again. */
static int staging = -1;
static seL4_Word stage_n;        /* pages the artifact takes */
static seL4_Word stage_mapped;   /* of them, mapped at MGR_LOAD_WIN so far (always the first ones) */
static bool stage_fresh;         /* the frames are made as the pages are needed (regions[staging].held grows) */
static void stage_unmap(seL4_Word n)
{
    for (seL4_Word i = 0; i < n; i++) seL4_CNode_Delete(CN_SELF, S_STAGE(i), CN_BITS);   /* unmaps */
}
static int stage_begin(uint64_t len, int exec);
int eng_stage_begin(uint64_t len, int exec)
{
    int r;
    DG_OP(OP_STAGE, r = stage_begin(len, exec));
    return r;
}
static int stage_begin(uint64_t len, int exec)
{
    (void)exec;
    if (staging >= 0) return -1;
    seL4_Word n = rgn_frames(len, LARGE);
    if (n > N_STAGE) return -1;
    bool fresh;
    int r = rgn_pick(regions, MAX_REGIONS, n, &fresh);
    if (r < 0) return -1;
    /* room for every page now, so that the upload cannot run out of frames half-way (nothing else
     * takes frames from the storage untyped while a staging is on) */
    if (fresh && (rgn_next + n > N_RGN || !rgn_fresh_fits(sys.wm, n, LARGE, SYS_UT_BITS, STORE_MARGIN))) return -1;
    struct region *g = &regions[r];
    if (fresh) *g = (struct region){ .first = S_RGN(rgn_next), .held = 0 };
    g->state = RGN_STAGING;
    g->n_large = n;
    g->size = len;
    stage_n = n;
    stage_mapped = 0;
    stage_fresh = fresh;
    staging = r;
    return r;
}
/* The staging is over without its artifact (a kernel call failed, a bad hash, a broken upload):
 * whatever frames exist stay as a freed region. */
static void stage_drop(void)
{
    struct region *g = &regions[staging];
    stage_unmap(stage_mapped < stage_n ? stage_mapped + 1 : stage_n);  /* + the page half-done, if any */
    g->state = g->held ? RGN_DEAD : RGN_EMPTY;
    staging = -1;
}
/* Before a chunk ending at byte `end` is copied: the pages up to there are mapped (and zeroed, a
 * reused region held another artifact). 0: ready; -1: a kernel call failed, the staging is over. */
static int stage_ready(uint64_t end)
{
    if (staging < 0 || end > regions[staging].size) return -1;
    seL4_Word need = (end + LARGE - 1) / LARGE;
    if (need <= stage_mapped) return 0;
    struct region *g = &regions[staging];
    uint64_t jb[24];
    if (eng_setjmp(jb)) {
        unwind = NULL;
        stage_drop();
        return -1;
    }
    unwind = jb;
    for (; stage_mapped < need; stage_mapped++) {
        seL4_Word i = stage_mapped;
        if (stage_fresh && i >= g->held) {
            alloc_at(&sys, S_RGN(rgn_next), OBJ_LARGE, 0, seL4_LargePageBits);
            rgn_next++;
            g->held++;
        }
        CHECK(cn_copy(S_STAGE(i), g->first + i, seL4_AllRights), "copy frame");
        map_own(S_STAGE(i), MGR_LOAD_WIN + i * LARGE, seL4_ReadWrite);
        memset((void *)(MGR_LOAD_WIN + i * LARGE), 0, LARGE);
    }
    unwind = NULL;
    return 0;
}
int eng_stage_ready(uint64_t end)
{
    int r;
    DG_OP(OP_STAGE, r = stage_ready(end));
    return r;
}
uint8_t *eng_stage_buf(void) { return (uint8_t *)MGR_LOAD_WIN; }
/* keep = 1: publish the region (every page is mapped: the artifact is complete); 0: drop it (bad
 * hash, broken upload): its frames wait for the next artifact (a freed region). */
void eng_stage_end(int r, int exec, int keep)
{
    if (r < 0 || r != staging) return;
    eng_diag_op(OP_STAGE, 1);
    struct region *g = &regions[r];
    if (keep && stage_mapped == stage_n) {
        if (exec)
            for (seL4_Word i = 0; i < g->n_large; i++)
                arch_sync_code(SELF_VSPACE, MGR_LOAD_WIN + i * LARGE, MGR_LOAD_WIN + (i + 1) * LARGE);
        stage_unmap(stage_n);
        g->state = RGN_LIVE;
        staging = -1;
    } else {
        stage_drop();
    }
    eng_diag_op(OP_STAGE, 0);
}
static bool region_in_use(int r);
/* The Rust half no longer needs region r (no deploy references its artifact): its frames go to
 * the next artifact that fits. 0: freed; -1: not a stored region, or a cell still maps it. */
int eng_region_free(int r)
{
    if (r < 0 || r >= MAX_REGIONS || regions[r].state != RGN_LIVE || region_in_use(r)) return -1;
    eng_diag_op(OP_REGION_FREE, 1);
    regions[r].state = RGN_DEAD;
    rgn_freed++;
    eng_diag_op(OP_REGION_FREE, 0);
    return 0;
}
/* Frames region r owns (what freeing it makes available). */
uint64_t eng_region_held(int r) { return r >= 0 && r < MAX_REGIONS ? regions[r].held : 0; }
/* Storage not holding an artifact, in bytes (fresh + freed frames), and regions freed so far. */
uint64_t eng_store_free_bytes(void) { return rgn_free_frames(regions, MAX_REGIONS, sys.wm, LARGE, SYS_UT_BITS, STORE_MARGIN) * LARGE; }
uint64_t eng_regions_freed(void) { return rgn_freed; }

/* The cell program (spark-core runtime ELF): its text/rodata + .data load image. */
static struct { seL4_Word text_slot, n_text, data_bytes, entry; } prog;
static void load_prog(uintptr_t img, uintptr_t img_size)
{
    const struct elf64_ehdr *eh = (const void *)img;
    if (img_size < sizeof(*eh) || eh->ident[0] != 0x7f || eh->ident[1] != 'E') die("bad cell ELF");
    seL4_Word text_end = CELL_VA_TEXT, data_end = CELL_VA_DATA;
    for (int i = 0; i < eh->phnum; i++) {
        const struct elf64_phdr *ph = (const void *)(img + eh->phoff + i * eh->phentsize);
        if (ph->type != 1) continue;
        if (ph->vaddr < CELL_VA_DATA) { if (ph->vaddr + ph->memsz > text_end) text_end = ph->vaddr + ph->memsz; }
        else { if (ph->vaddr + ph->memsz > data_end) data_end = ph->vaddr + ph->memsz;
               if (ph->paddr + ph->filesz > text_end) text_end = ph->paddr + ph->filesz; }
    }
    prog.entry = eh->entry;
    prog.n_text = (text_end - CELL_VA_TEXT + LARGE - 1) / LARGE;
    prog.data_bytes = (data_end - CELL_VA_DATA + BLK - 1) & ~(BLK - 1);   /* whole clusters */
    if (prog.n_text * LARGE > CELL_VA_DATA - CELL_VA_TEXT || prog.data_bytes > CELL_VA_MAILBOX - CELL_VA_DATA)
        die("cell ELF does not fit its windows");
    /* Fill text frames from the ELF program headers (text at vaddr, .data image at its LMA). */
    seL4_Word first = sys.next;
    for (seL4_Word i = 0; i < prog.n_text; i++) alloc_new(&sys, OBJ_LARGE, 0, seL4_LargePageBits);
    seL4_Word tmp = sys.next; sys.next += prog.n_text;
    for (seL4_Word i = 0; i < prog.n_text; i++) {
        CHECK(cn_copy(tmp + i, first + i, seL4_AllRights), "copy text");
        map_own(tmp + i, MGR_LOAD_WIN + i * LARGE, seL4_ReadWrite);
    }
    memset((void *)MGR_LOAD_WIN, 0, prog.n_text * LARGE);
    for (int i = 0; i < eh->phnum; i++) {
        const struct elf64_phdr *ph = (const void *)(img + eh->phoff + i * eh->phentsize);
        if (ph->type != 1 || !ph->filesz) continue;
        seL4_Word at = ph->vaddr < CELL_VA_DATA ? ph->vaddr : ph->paddr;
        memcpy((char *)MGR_LOAD_WIN + (at - CELL_VA_TEXT), (const char *)img + ph->offset, ph->filesz);
    }
    for (seL4_Word i = 0; i < prog.n_text; i++)
        CHECK(arch_sync_code(SELF_VSPACE, MGR_LOAD_WIN + i * LARGE, MGR_LOAD_WIN + (i + 1) * LARGE), "cache sync");
    for (seL4_Word i = 0; i < prog.n_text; i++) CHECK(seL4_CNode_Delete(CN_SELF, tmp + i, CN_BITS), "unmap text");
    prog.text_slot = first;
}

/* ---------------------------------------------------------------- the block pool */
static uint16_t pool_free[POOL_MAX];   /* stack of free blocks (LIFO: a freed block is reused first) */
static unsigned pool_nfree, pool_total;
static uint16_t blk_next[POOL_MAX];    /* per-cell chains of owned blocks */
static uint8_t blk_used[POOL_MAX];     /* the block held objects before (its reuse is audited) */
static struct {
    uint64_t faults, clusters, reused, audit_frames, audit_dirty, ticks, marks, kills_cpu, kills_mem, created, destroyed;
    uint64_t map_ticks, audit_ticks;   /* counter ticks spent mapping clusters, and of it auditing */
    uint64_t wakes, kills_wall;
    uint64_t faults_waiting;   /* cell faults taken while waiting for the rings (eng_broker_wait_until) */
    uint64_t tick_us;   /* CPU consumed per tick, summed: the effective tick length of the platform */
} st;

/* ---------------------------------------------------------------- cells */
struct cell {
    bool live;
    uint16_t blk_head;           /* owned blocks (chain through blk_next) */
    uint32_t nblk, quota_blk;
    uint16_t obj_blk;            /* current block for kernel objects, and its watermark */
    uint32_t obj_wm;
    uint32_t tnext;              /* next free index in the cap tree */
    uint64_t heap_end;           /* end of the heap window */
    uint64_t heap_map[(CELL_HEAP_MAX >> BLK_BITS) / 64];   /* mapped clusters, one bit each */
    uint64_t data_map[((CELL_VA_MAILBOX - CELL_VA_DATA) >> BLK_BITS) / 64];
    uint64_t mbox_map[1], stack_map[1];   /* 16 / 32 clusters */
    volatile struct cell_ctrl *ctrl;   /* manager's RW view of the mailbox (valid once cluster 0 is mapped) */
    /* CPU of the current invocation (µs, kernel figures) */
    uint64_t cpu_us, limit_us, wall_us, mark_begin, mark_guest;
    uint64_t over_at;            /* guest CPU at the first tick past the limit: where the cell's own check stops the guest */
    bool has_begin, has_guest;
    uint32_t budget_us;
    uint64_t ticks;
    /* why the kernel or we stopped it */
    int death;
    seL4_Word last_addr;
    uint64_t serial;             /* which cell this is: slots are reused, serials are not (eviction) */
    int code_rg, bundle_rg;      /* the regions it maps (a region a cell maps is not freed) */
};
static struct cell cells[MAX_CELLS];
static bool region_in_use(int r)
{
    for (int k = 0; k < MAX_CELLS; k++)
        if (cells[k].live && (cells[k].code_rg == r || cells[k].bundle_rg == r)) return true;
    return false;
}
static seL4_Word cs(const struct cell *c, seL4_Word i) { return S_CELL(c - cells) + i; }

/* Eviction under pressure (docs/EVICTION.md): the Rust half, which knows whose cell has been idle
 * for how long, destroys one idle warm cell (never `for_cell`, never the one serving a request) and
 * returns 1, or returns 0 if there is none it may take. `for_cell` < 0: a slot is needed, not memory. */
int spark_reclaim(int for_cell);
static uint64_t cell_serials;
uint64_t eng_cell_serial(int k) { return k >= 0 && k < MAX_CELLS ? cells[k].serial : 0; }

/* One more block for cell c (quota, then pool — taking idle cells' memory if the pool is empty), or
 * unwind with the reason. */
static uint16_t blk_take(struct cell *c)
{
    if (c->nblk >= c->quota_blk) { fail_code = DEATH_MEMLIMIT; die("cell memory quota"); }
    while (!pool_nfree && spark_reclaim((int)(c - cells))) {}
    if (!pool_nfree) { fail_code = DEATH_NOMEM; die("pool empty"); }
    uint16_t b = pool_free[--pool_nfree];
    blk_next[b] = c->blk_head;
    c->blk_head = b;
    c->nblk++;
    return b;
}

/* A kernel object for cell c from its object block, retyped into `slot` of CNode `root`. */
static void obj_new(struct cell *c, seL4_CPtr root, seL4_Word slot, seL4_Word type, seL4_Word param, unsigned bits)
{
    uint64_t need = 1ull << bits;
    uint64_t wm = (c->obj_wm + need - 1) & ~(need - 1);
    if (c->obj_blk == NONE || wm + need > BLK) {
        c->obj_blk = blk_take(c);
        wm = 0;
    }
    CHECK(seL4_Untyped_Retype(CN(S_POOL(c->obj_blk)), type, param, root, 0, 0, slot, 1), "retype");
    c->obj_wm = (uint32_t)(wm + need);
}

/* Park the cap in manager slot `slot` in the cell's tree (its lifetime is the cell's). Caps in the
 * tree are never invoked again; Revoke of the cell's blocks deletes them. */
static void tree_put(struct cell *c, seL4_Word slot)
{
    if (c->tnext >= TREE_CAPS) die("cap tree full");
    seL4_Word leaf = c->tnext >> TREE_LEAF_BITS;
    if ((c->tnext & ((1ul << TREE_LEAF_BITS) - 1)) == 0)
        obj_new(c, CN(cs(c, SL_TREE)), leaf, seL4_CapTableObject, TREE_LEAF_BITS, TREE_LEAF_BITS + seL4_SlotBits);
    CHECK(seL4_CNode_Move(CN(cs(c, SL_TREE)), c->tnext, TREE_DEPTH, CN_SELF, slot, CN_BITS), "tree move");
    c->tnext++;
}

/* Map the frame in manager slot `slot` into cell c; missing tables come from the cell's own blocks
 * and are parked in its tree. The frame cap stays in `slot`. */
static void cell_map_only(struct cell *c, seL4_Word slot, seL4_Word va, seL4_CapRights_t r, int exec)
{
    seL4_CPtr vs = CN(cs(c, SL_VSPACE));
    for (int i = 0; i < 4; i++) {
        seL4_Error e = arch_page_map(CN(slot), vs, va, r, exec);
        if (e == seL4_NoError) return;
        if (e != seL4_FailedLookup) die("page map");
        seL4_Word missing = seL4_MappingFailedLookupLevel();
        obj_new(c, CN_SELF, T_PT, arch_pt_type(missing), 0, seL4_PageTableBits);
        CHECK(arch_pt_map(CN(T_PT), missing, vs, va), "pt map");
        tree_put(c, T_PT);
    }
    die("page map: too many levels");
}
/* ... and park the frame cap in the tree. */
static void cell_map(struct cell *c, seL4_Word slot, seL4_Word va, seL4_CapRights_t r, int exec)
{
    cell_map_only(c, slot, va, r, exec);
    tree_put(c, slot);
}

/* Every page of a block that held another cell's data must read back as zero before it is mapped
 * (seL4 resets a block on its first Retype after Revoke; this checks the invariant at run time). */
static void audit_zero(uint16_t b)
{
    uint64_t t0 = now();
    for (unsigned j = 0; j < CLUSTER_PAGES; j++) map_own(S_FRAME(b, j), MGR_AUDIT_WIN + j * PAGE, seL4_ReadWrite);
    const volatile uint64_t *w = (const volatile uint64_t *)MGR_AUDIT_WIN;
    for (unsigned j = 0; j < CLUSTER_PAGES; j++) {
        uint64_t acc = 0;
        for (unsigned i = 0; i < PAGE / 8; i++) acc |= w[j * (PAGE / 8) + i];
        st.audit_frames++;
        if (acc) st.audit_dirty++;
    }
    for (unsigned j = 0; j < CLUSTER_PAGES; j++) CHECK(page_unmap(S_FRAME(b, j)), "audit unmap");
    st.audit_ticks += now() - t0;
}

enum { RG_NONE, RG_DATA, RG_MBOX, RG_HEAP, RG_STACK };
/* Which on-demand window `va` is in, its cluster bitmap and bit; RG_NONE outside all of them. */
static int region_of(struct cell *c, seL4_Word va, uint64_t **map, unsigned *bit)
{
    if (va >= CELL_VA_DATA && va < CELL_VA_DATA + prog.data_bytes) {
        *bit = (va - CELL_VA_DATA) >> BLK_BITS; *map = c->data_map; return RG_DATA;
    }
    if (va >= CELL_VA_MAILBOX && va < CELL_VA_MAILBOX + CELL_MAILBOX_BYTES) {
        *bit = (va - CELL_VA_MAILBOX) >> BLK_BITS; *map = c->mbox_map; return RG_MBOX;
    }
    if (va >= CELL_VA_HEAP && va < c->heap_end) {
        *bit = (va - CELL_VA_HEAP) >> BLK_BITS; *map = c->heap_map; return RG_HEAP;
    }
    if (va >= CELL_VA_STACK_TOP - CELL_STACK_BYTES && va < CELL_VA_STACK_TOP) {
        *bit = (va - (CELL_VA_STACK_TOP - CELL_STACK_BYTES)) >> BLK_BITS; *map = c->stack_map; return RG_STACK;
    }
    return RG_NONE;
}
static bool bit_get(const uint64_t *m, unsigned b) { return (m[b / 64] >> (b % 64)) & 1; }

/* Map the 64 KiB cluster `bit` of region `rg` into cell k: one fresh block, 16 zeroed frames,
 * read-write, never executable. Mailbox frames are mapped into the manager's window too. */
static void map_cluster(int k, int rg, uint64_t *map, unsigned bit)
{
    struct cell *c = &cells[k];
    seL4_Word base = rg == RG_DATA ? CELL_VA_DATA : rg == RG_MBOX ? CELL_VA_MAILBOX : rg == RG_HEAP ? CELL_VA_HEAP
                   : CELL_VA_STACK_TOP - CELL_STACK_BYTES;
    seL4_Word va = base + ((seL4_Word)bit << BLK_BITS);
    uint64_t t0 = now();
    uint16_t b = blk_take(c);
    /* the whole block becomes the cluster's frames, in the block's own slots: nothing else is ever
     * allocated from it, and Revoke of the block deletes (unmaps) them */
    CHECK(seL4_Untyped_Retype(CN(S_POOL(b)), OBJ_PAGE, 0, CN_SELF, 0, 0, S_FRAME(b, 0), CLUSTER_PAGES), "retype frames");
    if (blk_used[b]) {
        st.reused++;
        if (ZERO_AUDIT) audit_zero(b);
    }
    blk_used[b] = 1;
    for (unsigned j = 0; j < CLUSTER_PAGES; j++) {
        if (rg == RG_MBOX) {
            CHECK(cn_copy(T_VIEW(j), S_FRAME(b, j), seL4_ReadWrite), "mbox view");
            map_own(T_VIEW(j), MGR_MBOX_WIN + (seL4_Word)k * LARGE + (va - CELL_VA_MAILBOX) + j * PAGE, seL4_ReadWrite);
            tree_put(c, T_VIEW(j));
        }
        cell_map_only(c, S_FRAME(b, j), va + j * PAGE, seL4_ReadWrite, 0);
    }
    map[bit / 64] |= 1ull << (bit % 64);
    if (rg == RG_MBOX && bit == 0) c->ctrl = (volatile struct cell_ctrl *)(MGR_MBOX_WIN + (seL4_Word)k * LARGE);
    st.clusters++;
    st.map_ticks += now() - t0;
}

/* After an unwind: empty the scratch slots (caps not yet parked in a tree; a shared-code copy
 * there does not derive from the cell's blocks and would outlive it). The caller then destroys the
 * cell, whose blocks hold everything else. */
static void clear_tmp(void)
{
    for (unsigned j = 0; j < N_TMP; j++) seL4_CNode_Delete(CN_SELF, S_TMP(j), CN_BITS);
}

static void cell_destroy(int k);
void eng_cell_destroy(int k)
{
    if (!cells[k].live) return;
    DG_OP(OP_DESTROY, cell_destroy(k));
}
static void cell_destroy(int k)
{
    struct cell *c = &cells[k];
    seL4_TCB_Suspend(CN(cs(c, SL_TCB)));
    /* Everything of the cell — objects, tables, frames, the tree (and the shared-code copies parked
     * in it), the manager's mailbox view — derives from or lives in its blocks. */
    for (uint16_t b = c->blk_head; b != NONE;) {
        uint16_t next = blk_next[b];
        seL4_CNode_Revoke(CN_SELF, S_POOL(b), CN_BITS);
        blk_used[b] = 1;
        pool_free[pool_nfree++] = b;
        b = next;
    }
    c->live = false;
    c->ctrl = NULL;
    c->blk_head = NONE;
    c->nblk = 0;
    st.destroyed++;
}

/* Create a cell for a deploy: program + module (RX) + bundle (RO) mapped shared, everything private
 * on demand within `mem_bytes` (all of the cell's memory, kernel objects included). Returns the cell
 * id, -1 if no slot or the code is gone, -2 if the machine is out of cell memory, -3 if the quota
 * cannot even hold a cell. */
static int cell_create(int code_region, int bundle_region, uint64_t mem_bytes);
int eng_cell_create(int code_region, int bundle_region, uint64_t mem_bytes)
{
    int k;
    DG_OP(OP_CREATE, k = cell_create(code_region, bundle_region, mem_bytes));
    return k;
}
static int cell_create(int code_region, int bundle_region, uint64_t mem_bytes)
{
    int k = -1;
    for (int i = 0; i < MAX_CELLS && k < 0; i++) if (!cells[i].live) k = i;
    if (k < 0 && spark_reclaim(-1)) /* every slot holds a cell: an idle one goes (eviction) */
        for (int i = 0; i < MAX_CELLS && k < 0; i++) if (!cells[i].live) k = i;
    if (k < 0) return -1;
    if (code_region < 0 || code_region >= MAX_REGIONS || regions[code_region].state != RGN_LIVE) return -1;
    struct region *mod = &regions[code_region];
    struct region *bun = bundle_region >= 0 && bundle_region < MAX_REGIONS && regions[bundle_region].state == RGN_LIVE ? &regions[bundle_region] : NULL;
    struct cell *c = &cells[k];
    memset(c, 0, sizeof(*c));
    c->code_rg = code_region;
    c->bundle_rg = bun ? bundle_region : -1;
    c->serial = ++cell_serials;
    c->blk_head = NONE;
    c->obj_blk = NONE;
    c->quota_blk = (uint32_t)(mem_bytes >> BLK_BITS);
    /* The heap window leaves room in the quota for everything else a cell can hold: its stack and
     * mailbox windows, .data, objects, and ~1.6% for tables and the cap tree. The runtime's
     * allocator stops at the window's end (graceful oom); the quota is the hard limit. */
    uint64_t reserve = CELL_STACK_BYTES + CELL_MAILBOX_BYTES + prog.data_bytes + (512ull << 10) + (mem_bytes >> 6);
    uint64_t heap = mem_bytes > reserve ? (mem_bytes - reserve) & ~(BLK - 1) : 0;
    if (heap > CELL_HEAP_MAX) heap = CELL_HEAP_MAX;
    if (heap < CELL_HEAP_MIN) { c->live = false; return -3; }
    c->heap_end = CELL_VA_HEAP + heap;
    uint64_t jb[24];
    if (eng_setjmp(jb)) {
        /* a seL4 call failed half-way (quota, pool, slots, ...): undo and report */
        unwind = NULL;
        clear_tmp();
        eng_cell_destroy(k);
        return fail_code == DEATH_NOMEM ? -2 : -3;
    }
    unwind = jb;
    fail_code = DEATH_FAULT;
    c->live = true;
    st.created++;
    obj_new(c, CN_SELF, cs(c, SL_VSPACE), OBJ_VSPACE, 0, seL4_VSpaceBits);
    CHECK(arch_asid_assign(ASID_POOL, CN(cs(c, SL_VSPACE))), "asid");
    obj_new(c, CN_SELF, cs(c, SL_TREE), seL4_CapTableObject, TREE_ROOT_BITS, TREE_ROOT_BITS + seL4_SlotBits);
    obj_new(c, CN_SELF, cs(c, SL_TCB), seL4_TCBObject, 0, seL4_TCBBits);
    obj_new(c, CN_SELF, cs(c, SL_CNODE), seL4_CapTableObject, CELL_CNODE_BITS, CELL_CNODE_BITS + seL4_SlotBits);
    obj_new(c, CN_SELF, cs(c, SL_SC), seL4_SchedContextObject, SC_BITS, SC_BITS);
    obj_new(c, CN_SELF, cs(c, SL_NTFN), seL4_NotificationObject, 0, seL4_NotificationBits);
    /* cell CSpace: wait on its notification, send "ready" to us */
    CHECK(seL4_CNode_Copy(CN(cs(c, SL_CNODE)), CELL_CAP_NTFN, CELL_CNODE_BITS, CN_SELF, cs(c, SL_NTFN), CN_BITS, seL4_CanRead), "cell ntfn");
    CHECK(seL4_CNode_Copy(CN(cs(c, SL_CNODE)), CELL_CAP_MGR, CELL_CNODE_BITS, CN_SELF, S_DONE(k), CN_BITS, seL4_CanWrite), "cell mgr");
    /* IPC buffer: the only private page mapped up front (TCB_Configure takes its cap) */
    seL4_CPtr tcb = CN(cs(c, SL_TCB));
    obj_new(c, CN_SELF, T_ONE, OBJ_PAGE, 0, seL4_PageBits);
    cell_map_only(c, T_ONE, CELL_VA_IPCBUF, seL4_ReadWrite, 0);
    CHECK(seL4_TCB_Configure(tcb, CN(cs(c, SL_CNODE)), seL4_CNode_CapData_new(0, seL4_WordBits - CELL_CNODE_BITS).words[0],
                             CN(cs(c, SL_VSPACE)), 0, CELL_VA_IPCBUF, CN(T_ONE)), "tcb");
    tree_put(c, T_ONE);
    /* shared code: program text (RX), module (RX), bundle (RO) — read-only copies of our frames */
    for (seL4_Word i = 0; i < prog.n_text; i++) {
        CHECK(cn_copy(T_ONE, prog.text_slot + i, seL4_CanRead), "copy prog");
        cell_map(c, T_ONE, CELL_VA_TEXT + i * LARGE, seL4_CanRead, 1);
    }
    for (seL4_Word i = 0; i < mod->n_large; i++) {
        CHECK(cn_copy(T_ONE, mod->first + i, seL4_CanRead), "copy module");
        cell_map(c, T_ONE, CELL_VA_MODULE + i * LARGE, seL4_CanRead, 1);
    }
    if (bun) for (seL4_Word i = 0; i < bun->n_large; i++) {
        CHECK(cn_copy(T_ONE, bun->first + i, seL4_CanRead), "copy bundle");
        cell_map(c, T_ONE, CELL_VA_BUNDLE + i * LARGE, seL4_CanRead, 0);
    }
    c->budget_us = TICK_US;
    CHECK(seL4_SchedControl_ConfigureFlags(SCHED_CTRL, CN(cs(c, SL_SC)), TICK_US, TICK_US + PERIOD_SLACK_US, 0, (seL4_Word)k, 0), "sched");
    CHECK(seL4_TCB_SetSchedParams(tcb, SELF_TCB, 0, CELL_PRIO, CN(cs(c, SL_SC)), CN(S_FAULT(k))), "schedparams");
    CHECK(seL4_TCB_SetTimeoutEndpoint(tcb, CN(S_FAULT(k))), "timeout ep");
    seL4_UserContext ctx = {0};
    /* arg3: counter frequency (CNTFRQ / TSC Hz) — a cell cannot read the x86 bootinfo itself */
    seL4_Word args[4] = { heap, mod->size, bun ? bun->size : 0, freq() };
    arch_set_entry(&ctx, prog.entry, CELL_VA_STACK_TOP, args);
    CHECK(seL4_TCB_WriteRegisters(tcb, true, 0, ARCH_ENTRY_REGS, &ctx), "write regs");
    unwind = NULL;
    return k;
}

static void kill(int from, int why)
{
    if (why == DEATH_CPU) st.kills_cpu++;
    if (why == DEATH_MEMLIMIT || why == DEATH_NOMEM) st.kills_mem++;
    if (why == DEATH_WALL) st.kills_wall++;
    cells[from].death = why;
    eng_cell_destroy(from);
}

bool eng_cell_live(int k) { return k >= 0 && k < MAX_CELLS && cells[k].live; }
/* Manager's view of the mailbox, or NULL if it is not mapped yet. */
volatile void *eng_mailbox(int k) { return cells[k].live ? (volatile void *)cells[k].ctrl : NULL; }

/* Make sure the first `bytes` of cell k's mailbox are mapped (in the cell and in our view) before
 * we write or read a message there. Untouched clusters are mapped fresh (zero), charged to the
 * cell. 0 = ok, else DEATH_* (the cell has been destroyed). */
int eng_mbox_ensure(int k, uint64_t bytes)
{
    struct cell *c = &cells[k];
    if (!c->live) return DEATH_FAULT;
    if (bytes > CELL_MAILBOX_BYTES) bytes = CELL_MAILBOX_BYTES;
    unsigned need = (unsigned)((bytes + BLK - 1) >> BLK_BITS);
    if (need == 0) need = 1;
    uint64_t jb[24];
    if (eng_setjmp(jb)) {
        unwind = NULL;
        int why = fail_code;
        clear_tmp();
        kill(k, why);
        return why;
    }
    unwind = jb;
    fail_code = DEATH_FAULT;
    for (unsigned b = 0; b < need; b++) if (!bit_get(c->mbox_map, b)) map_cluster(k, RG_MBOX, c->mbox_map, b);
    unwind = NULL;
    return 0;
}

/* Collect what the cell's scheduling context consumed since the last timeout fault or query (the
 * kernel resets the counter on each read). */
static void collect(struct cell *c)
{
    if (!c->live) return;
    seL4_SchedContext_Consumed_t r = seL4_SchedContext_Consumed(CN(cs(c, SL_SC)));
    if (r.error == seL4_NoError) c->cpu_us += r.consumed;
}
/* Next budget: one tick, or exactly what is left to the limit (counted from the guest start) so the
 * tick that ends the request lands right after the limit. Before the guest start the tariff limit
 * does not apply (the start-up has its own allowance): plain ticks. */
static void retarget(struct cell *c)
{
    uint32_t b = TICK_US;
    if (c->limit_us && c->has_guest) {
        uint64_t used = c->cpu_us - c->mark_guest;
        if (used <= c->limit_us) {
            uint64_t left = c->limit_us - used + 1;
            b = left < MIN_SLICE_US ? MIN_SLICE_US : left > TICK_US ? TICK_US : (uint32_t)left;
        }
    }
    if (b == c->budget_us) return;
    int k = (int)(c - cells);
    if (seL4_SchedControl_ConfigureFlags(SCHED_CTRL, CN(cs(c, SL_SC)), b, b + PERIOD_SLACK_US, 0, (seL4_Word)k, 0) == seL4_NoError)
        c->budget_us = b;
}
/* Refresh the meter the cell's epoch callback reads. */
static void meter(struct cell *c)
{
    if (c->ctrl) { c->ctrl->cpu_us = c->cpu_us; c->ctrl->ticks = c->ticks; }
}

uint64_t eng_cell_cpu_us(int k) { collect(&cells[k]); return cells[k].cpu_us; }
/* Guest CPU of the invocation by the kernel: since the guest-start mark. A cell that never marked
 * is billed for everything it ran (the mark is its own claim; missing it cannot lower the bill). */
uint64_t eng_cell_guest_cpu_us(int k)
{
    struct cell *c = &cells[k];
    collect(c);
    return c->has_guest ? c->cpu_us - c->mark_guest : c->cpu_us;
}
/* Untyped bytes cell k holds: all of its blocks (objects, tables, tree, private pages). */
uint64_t eng_cell_mem(int k) { return cells[k].live ? (uint64_t)cells[k].nblk << BLK_BITS : 0; }
/* Start of an invocation: drop what the idle cell consumed in between, reset the accounting and
 * arm the CPU limit (µs of guest CPU; the hard backstop is derived from it). */
void eng_cell_begin(int k, uint64_t limit_us, uint64_t wall_us)
{
    struct cell *c = &cells[k];
    collect(c);
    c->cpu_us = 0; c->limit_us = limit_us; c->wall_us = wall_us; c->has_begin = c->has_guest = false; c->mark_begin = c->mark_guest = 0;
    c->ticks = 0; c->death = DEATH_NONE; c->last_addr = 0; c->over_at = 0;
    retarget(c);
    meter(c);
}
/* Why cell k was stopped: 1 = CPU backstop, 2 = memory fault (data), 3 = memory fault (instruction
 * fetch), 4 = other fault, 5 = its memory quota, 6 = the machine is out of cell memory, 7 = silent
 * past its request's wall limit (watchdog). */
int eng_cell_death(int k, uint64_t *addr) { *addr = cells[k].last_addr; return cells[k].death; }
/* The cell flagged its runtime as broken (panic): it is destroyed after its Done. */
bool eng_cell_fatal(int k)
{
    struct cell *c = &cells[k];
    return c->live && c->ctrl && (c->ctrl->flags & CELL_FATAL);
}
/* The hard backstop, on our own count (the cell cannot influence it): guest CPU past the limit
 * plus the grace, or the whole invocation past the limit plus the start-up allowance. */
static bool over_backstop(const struct cell *f)
{
    bool guest_over = f->has_guest && f->cpu_us - f->mark_guest > f->limit_us + GRACE_US;
    return guest_over || f->cpu_us > f->limit_us + START_ALLOWANCE_US;
}

/* The manager stops cell k itself (a malformed message, a fatal runtime): DEATH_* reason. */
void eng_cell_kill(int k, int why) { if (cells[k].live) kill(k, why); }


/* A fault of live cell `from`, its message in hand (the answer goes to S_REPLY): a budget expiry
 * (its CPU tick) is counted and the cell resumed; a touch of an unmapped page of its windows is
 * mapped and the cell resumed; anything else, or the CPU backstop, stops it. True if it lives on.
 * Wherever the manager waits it must come here: a fault left unanswered leaves the cell stopped for
 * good, and its next request then hangs to its wall limit with the manager in eng_cell_run. */
static bool cell_fault(int from, seL4_MessageInfo_t tag)
{
    struct cell *f = &cells[from];
    seL4_Word l = seL4_MessageInfo_get_label(tag);
    if (l == seL4_Fault_Timeout) {
        seL4_Word used = seL4_GetMR(seL4_Timeout_Consumed);
        f->cpu_us += used;
        f->ticks++; st.ticks++; st.tick_us += used;
        if (used > dg.tick_max) dg.tick_max = used;
        if (used > 2 * TICK_US) dg.tick_over++;
        if (f->has_guest && !f->over_at && f->cpu_us - f->mark_guest > f->limit_us) f->over_at = f->cpu_us - f->mark_guest;
        if (over_backstop(f)) {
            kill(from, DEATH_CPU);
            return false;
        }
        meter(f);
        if (f->ctrl) f->ctrl->epoch = f->ctrl->epoch + 1;  /* the cell is stopped: no race */
        retarget(f);
        seL4_Send(CN(S_REPLY), seL4_MessageInfo_new(0, 0, 0, 0));
        return true;
    }
    if (l == seL4_Fault_VMFault) {
        seL4_Word addr = seL4_GetMR(seL4_VMFault_Addr);
        bool ifetch = seL4_GetMR(seL4_VMFault_PrefetchFault);
        uint64_t *map; unsigned bit;
        int rg = region_of(f, addr, &map, &bit);
        f->last_addr = addr;
        /* Fault-heavy work (a huge fill page by page) runs mostly in and around the kernel,
         * where budget expiries are postponed rather than faulted: check the backstop here
         * too, so it does not depend on ticks. */
        collect(f);
        if (over_backstop(f)) {
            kill(from, DEATH_CPU);
            return false;
        }
        if (!ifetch && rg != RG_NONE && !bit_get(map, bit)) {
            uint64_t jb[24];
            if (eng_setjmp(jb)) {
                unwind = NULL;
                int why = fail_code;
                clear_tmp();
                kill(from, why);
                return false;
            }
            unwind = jb;
            fail_code = DEATH_FAULT;
            DG_OP(OP_MAP, map_cluster(from, rg, map, bit));
            unwind = NULL;
            st.faults++;
            seL4_Send(CN(S_REPLY), seL4_MessageInfo_new(0, 0, 0, 0));
            return true;
        }
        /* outside its windows, a write to code, executing data, or a mapped page: fatal */
        kill(from, ifetch ? DEATH_VM_IFETCH : DEATH_VM_DATA);
        return false;
    }
    kill(from, DEATH_FAULT);
    return false;
}

/* Signal the cell and wait until it signals back (CellOut ready) or dies. Handled inline, the cell
 * never noticing: page faults in its windows (demand paging), budget expiries (CPU ticks, epoch,
 * backstop), CPU marks. Returns 0 if the cell answered, -1 if it was stopped. */
int eng_cell_run(int k)
{
    struct cell *c = &cells[k];
    if (!c->live) return -1;
    uint64_t t0 = now(), wall = c->wall_us * freq() / 1000000;
    seL4_Signal(CN(cs(c, SL_NTFN)));
    for (;;) {
        seL4_Word badge;
        seL4_MessageInfo_t tag = dg_recv(&badge);
        if (badge & (BROKER_BIT | EDGE_BIT | GUARDIAN_BIT | FETCH_BIT)) continue; /* the broker's, the edge's, the guardian's or the fetch PD's notification: its message waits in the ring until the cell answers */
        if (badge & WAKE_BIT) {
            st.wakes++;
            console_poll();
#if SPARK_BROKER_WATCH
            (void)broker_watch_tick(); /* the Rust half sees it at its next use of the rings */
#endif
            if (wall && now() - t0 > wall) {
                kill(k, DEATH_WALL);
                return -1;
            }
            continue;
        }
        int from = (int)(badge & 0xffff);
        if (from >= MAX_CELLS) continue;
        struct cell *f = &cells[from];
        if (!f->live) continue;  /* a message queued by a cell destroyed since */
        if (badge & FAULT_BIT) {
            if (!cell_fault(from, tag) && from == k) return -1;
            continue;
        }
        if (from != k) continue;  /* a stray signal from another cell: ignore (one cell at a time) */
        /* Exact CPU reading on the cell's request (invocation start, guest start): it is stopped in
         * its wait, the kernel's figure is current. */
        if (c->ctrl && c->ctrl->status == CELL_MARK) {
            uint64_t kind = c->ctrl->len;
            collect(c);
            if (kind == CELL_MARK_BEGIN && !c->has_begin) { c->has_begin = true; c->mark_begin = c->cpu_us; }
            if (kind == CELL_MARK_GUEST && !c->has_guest) { c->has_guest = true; c->mark_guest = c->cpu_us; }
            st.marks++;
            meter(c);
            retarget(c);
            seL4_Signal(CN(cs(c, SL_NTFN)));
            continue;
        }
        return 0;
    }
}

/* Block until the broker PD, the edge PD or the guardian PD signals (a message in its ring, or room in ours): returns 0. The notification is
 * bound to our TCB, so it arrives through the same Recv as everything else: the waker, whose ticks are
 * dropped — except that the first tick at or after `deadline` (a counter value, eng_now) returns 1: an idle
 * time has run out and nobody sent anything (eviction) — and the faults of a cell that is still on its way
 * from its last message to us into its wait (answered: cell_fault). The caller looks at the rings before
 * every call, so a signal taken elsewhere (eng_cell_run) is never missed. */
int eng_broker_wait_until(uint64_t deadline)
{
    for (;;) {
        seL4_Word badge;
        seL4_MessageInfo_t tag = dg_recv(&badge);
        if (badge & (BROKER_BIT | EDGE_BIT | GUARDIAN_BIT | FETCH_BIT)) return 0;
        if (badge & WAKE_BIT) {
            st.wakes++;
            console_poll();
#if SPARK_BROKER_WATCH
            if (broker_watch_tick()) return 0;
#endif
            if (now() >= deadline) return 1;
        } else if (badge & FAULT_BIT) {
            /* A cell runs on after its message to us until it waits again (it is below us), and
             * that is while we wait here: its budget can run out (or a page be missing) in between.
             * Answered as in eng_cell_run — dropped, it stayed stopped for good (GAPS D4, 11.11). */
            int from = (int)(badge & 0xffff);
            if (from < MAX_CELLS && cells[from].live) {
                st.faults_waiting++;
                (void)cell_fault(from, tag);
            }
        }
    }
}
void eng_broker_wait(void) { (void)eng_broker_wait_until(~0ull); }

/* Guest CPU (us) at the tick that first found the invocation past its limit, 0 if none did. */
uint64_t eng_cell_over_us(int k) { return cells[k].over_at; }
uint64_t eng_const(int i) { return i == 0 ? TICK_US : i == 1 ? GRACE_US : i == 2 ? START_ALLOWANCE_US : i == 3 ? MAX_CELLS : 0; }

#if SPARK_B1
/* ---- what the self-driving bench (manager/src/bench.rs) needs from C */
/* Stage the bench artifact from its prefilled region as a deploy's code: region id, -1 on failure. */
int eng_b1_stage_module(void)
{
    if (module_cwasm <= 1 || !module_cwasm_size) return -1;
    int r = eng_stage_begin(module_cwasm_size, 1);
    if (r < 0) return -1;
    memcpy(eng_stage_buf(), (const void *)module_cwasm, module_cwasm_size);
    eng_stage_end(r, 1, 1);
    return r;
}
static const char *const b1_names[] = {
#define B1F(n) #n,
#include "b1_fields.def"
#undef B1F
};
static void b1_text(char *d, const uint8_t *p, uint64_t n, unsigned max)
{
    unsigned i = 0;
    for (; i < n && i < max - 1; i++) d[i] = (char)p[i];
    d[i] = 0;
}
/* Set a field by its name in b1_fields.def (the Rust side has no copy of the list). */
void eng_b1_set(const uint8_t *name, uint64_t n, uint64_t v)
{
    for (unsigned f = 0; f < B1_NFIELDS; f++) {
        const char *a = b1_names[f];
        unsigned i = 0;
        while (i < n && a[i] && a[i] == (char)name[i]) i++;
        if (i == n && !a[i]) { b1_set((enum b1_field)f, v); return; }
    }
    die("bench: unknown b1 field");
}
void eng_b1_page(const uint8_t *p, uint64_t n) { char t[64]; b1_text(t, p, n, sizeof(t)); b1_page(t); }
void eng_b1_row(const uint8_t *p, uint64_t n) { char t[B1_COLS + 1]; b1_text(t, p, n, sizeof(t)); b1_row(t); }
void eng_b1_verdict(int ok, const uint8_t *p, uint64_t n) { char t[B1_COLS + 1]; b1_text(t, p, n, sizeof(t)); b1_verdict(ok, t); }
void eng_b1_phase(const uint8_t *p, uint64_t n, uint64_t seconds) { char t[56]; b1_text(t, p, n, sizeof(t)); b1_phase(t, (unsigned)seconds); }
__attribute__((noreturn)) void eng_b1_show(void) { b1_show(SPARK_VARIANT); }
#endif

/* Counters for Stats. */
uint64_t eng_stat(int i)
{
    switch (i) {
    case 0: return (uint64_t)pool_total << BLK_BITS;
    case 1: return (uint64_t)pool_nfree << BLK_BITS;
    case 2: { uint64_t n = 0; for (int k = 0; k < MAX_CELLS; k++) n += cells[k].live; return n; }
    case 3: return st.created;
    case 4: return st.destroyed;
    case 5: return st.faults;
    case 6: return st.clusters;
    case 7: return st.reused;
    case 8: return st.audit_frames;
    case 9: return st.audit_dirty;
    case 10: return st.ticks;
    case 11: return st.marks;
    case 12: return st.kills_cpu;
    case 13: return st.kills_mem;
    case 14: return st.map_ticks * 1000000 / freq();
    case 15: return st.audit_ticks * 1000000 / freq();
    case 16: return st.wakes;
    case 17: return st.kills_wall;
    case 18: return st.ticks ? st.tick_us / st.ticks : 0;
    case 19: return st.map_ticks / freq() * 1000000000ull + st.map_ticks % freq() * 1000000000ull / freq();     /* ns */
    case 20: return st.audit_ticks / freq() * 1000000000ull + st.audit_ticks % freq() * 1000000000ull / freq(); /* ns */
    case 21: return st.faults_waiting;
    default: return 0;
    }
}

/* Link diagnostics for Stats (src/lib.rs DIAG): 0..63 ours, 64 + i the broker's table (linkstat.h BK_*),
 * 96 + i netlog's (NL_*); a table whose magic is not there reads as zeros. */
static const volatile uint64_t *dg_table(int which)
{
#if !SPARK_B1
    if (which == 1) return (const volatile uint64_t *)(bk_in_base + LS_STAT_OFF);
#endif
#if SPARK_NET
    if (which == 2) return (const volatile uint64_t *)(nl_diag_base + LS_STAT_OFF);
#endif
    (void)which;
    return NULL;
}
uint64_t eng_diag(int i)
{
    if (i >= 64) {
        const volatile uint64_t *t = dg_table(i / 32 - 1);
        if (!t || t[0] != LS_MAGIC || (unsigned)(i % 32) >= LS_STAT_WORDS) return 0;
        return t[i % 32];
    }
    switch (i) {
    case 0: return dg.busy_max;
    case 1: return dg.busy_us;
    case 2: return dg.busy_n;
    case 3: return dg.busy_op;
    case 4: return dg.wake_max;
    case 5: return dg.wake_n;
    case 6: return dg.tick_max;
    case 7: return dg.tick_over;
    case 8: return dg.epoch;
    case 9: return dg.con_bytes;
    default:
        if (i >= 10 && i < 10 + 3 * OP_N) {
            int op = (i - 10) / 3 + 1, what = (i - 10) % 3;
            if (op >= OP_N) return 0;
            return what == 0 ? dg.op_max[op] : what == 1 ? dg.op_us[op] : dg.op_n[op];
        }
        return 0;
    }
}
/* After a Stats answer: window maxima start again here, and (through the epoch words) in the broker
 * and in netlog. */
void eng_diag_reset(void)
{
    dg.busy_max = dg.busy_op = dg.wake_max = dg.tick_max = 0;
    for (int op = 0; op < OP_N; op++) dg.op_max[op] = 0;
    dg.epoch++;
#if !SPARK_B1
    *(volatile uint64_t *)(bk_out_base + LS_EPOCH_OFF) = dg.epoch;
#endif
#if SPARK_NET
    *(volatile uint64_t *)(nl_ring_base + LS_EPOCH_OFF) = dg.epoch;
#endif
}

/* ---------------------------------------------------------------- watchdog */
static uint64_t waker_stack[1024] __attribute__((aligned(16)));
/* The waker: our VSpace, our CNode (as its root, slot numbers as cptrs), no IPC buffer (it sends
 * nothing but the badge). seL4_Yield gives up the rest of its budget: it sleeps until the next
 * period. Its Send waits while we are busy elsewhere; it is only received inside eng_cell_run. */
static void waker_main(void)
{
    for (;;) {
        seL4_Send(S_WAKE_EP, seL4_MessageInfo_new(0, 0, 0, 0));
        seL4_Yield();
    }
}
static void start_waker(void)
{
    CHECK(seL4_CNode_Mint(CN_SELF, S_WAKE_EP, CN_BITS, CN_SELF, S_EP, CN_BITS, seL4_CanWrite, WAKE_BIT), "mint wake");
    alloc_at(&sys, S_WAKE_TCB, seL4_TCBObject, 0, seL4_TCBBits);
    alloc_at(&sys, S_WAKE_SC, seL4_SchedContextObject, SC_BITS, SC_BITS);
    CHECK(seL4_TCB_Configure(CN(S_WAKE_TCB), CN_SELF, seL4_CNode_CapData_new(0, seL4_WordBits - CN_BITS).words[0],
                             SELF_VSPACE, 0, 0, seL4_CapNull), "waker tcb");
    CHECK(seL4_SchedControl_ConfigureFlags(SCHED_CTRL, CN(S_WAKE_SC), MIN_SLICE_US, WAKE_PERIOD_US, 0, 0, 0), "waker sc");
    CHECK(seL4_TCB_SetSchedParams(CN(S_WAKE_TCB), SELF_TCB, 0, MGR_PRIO, CN(S_WAKE_SC), seL4_CapNull), "waker sched");
    seL4_UserContext ctx = {0};
    seL4_Word sp = (seL4_Word)&waker_stack[1024];
#if defined(CONFIG_ARCH_X86_64)
    sp -= 8;  /* as if `call` had pushed a return address: the SysV ABI's entry alignment */
#endif
    seL4_Word args[4] = {0, 0, 0, 0};
    arch_set_entry(&ctx, (seL4_Word)waker_main, sp, args);
    CHECK(seL4_TCB_WriteRegisters(CN(S_WAKE_TCB), true, 0, ARCH_ENTRY_REGS, &ctx), "waker regs");
}

/* ---------------------------------------------------------------- IOMMU gate */
#if SPARK_NET && !SPARK_B1
#include "iommu_status.h"
uintptr_t iommu_status_base = 1;   /* the capDL initialiser's record (gen_system.py; netlog/iommu_status.h) */
#ifndef SPARK_ALLOW_NO_IOMMU
#define SPARK_ALLOW_NO_IOMMU 0     /* development only (cell-system/Makefile); hardware images cannot set it */
#endif
static void put_u(uint64_t v)
{
    char t[24];
    int i = 0;
    do { t[i++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (i) put_c(t[--i]);
}
/* This image gives a PCI device to a protection domain. seL4 drops the IOMMU silently when the machine's
 * DMAR table has something it does not handle; nothing then confines the device's DMA. So the manager looks
 * for itself (it does not take netlog's word) and does not start without an IOMMU: no cells are created,
 * nothing is read from the gateway. It stays up only to keep the console going - the screen, COM port and
 * netlog's own lines, its dead-man reset among them (docs/IOMMU_GATE.md). */
static void iommu_gate(void)
{
    struct iommu_status s = iommu_status_read(iommu_status_base);
    if (iommu_status_on(&s)) {
        put_s("cellmgr: IOMMU on: "); put_u(s.levels); put_s("-level VT-d tables, "); put_u(s.spaces);
        put_s(" device address space(s)\n");
        return;
    }
    put_s("cellmgr: IOMMU IS OFF: the kernel runs without VT-d (it found no DMAR table it can use, or disable_iommu)\n");
    put_s("cellmgr: this image gives a PCI device to a protection domain; without an IOMMU nothing confines its DMA\n");
#if SPARK_ALLOW_NO_IOMMU
    put_s("cellmgr: built with SPARK_ALLOW_NO_IOMMU=1 (DEVELOPMENT ONLY): starting anyway; netlog leaves the NIC off\n");
#else
    put_s("cellmgr: NOT STARTING: no cells, no gateway link. Boot a debug-kernel image to see why the kernel dropped the IOMMU\n");
    for (uint64_t next = 0;;) {
        if (now() >= next) { console_poll(); next = now() + freq() / 10; }
        seL4_Yield();
    }
#endif
}
#endif

/* ---------------------------------------------------------------- boot */
void manager_main(void);  /* Rust */

static void s1e_start(void);
void init(void)
{
#if SPARK_B1_ROLE == 2
    return; /* the cells spike runs first (cells/system/gen_b1_all.py); notified() starts us */
#endif
    s1e_start();
}

static void s1e_start(void)
{
#if SPARK_NET && !SPARK_B1
    broker_watch_init(); /* before anything can block: see there */
    com_init();
    nl_ring_init(nl_ring_base);
#if SPARK_NET_FB
    fb_init(SPARK_VARIANT, hw_boot_id(now()), freq());
    fb_page_hold_ms = 0; /* a full page is cleared at once: the manager never waits for the screen */
#endif
    put_s("cellmgr: Uno Spark cell system, the gateway link is TCP through the broker PD\n");
#if SPARK_NET_FB
    { /* which screen (or why none): the line also reaches COM2 and the network console */
        struct fb_str b = { .n = 0 };
        fs_s(&b, fb.on ? "cellmgr: screen " : "cellmgr: screen OFF: ");
        if (fb.on) { fs_mode(&b, SPARK_FB); fs_s(&b, fb.from_grub ? " (from GRUB)" : " (build-time)"); }
        else { fs_s(&b, fb.why_off); if (fb.from_grub) { fs_s(&b, " (GRUB "); fs_mode(&b, fb.grub_addr); fs_c(&b, ')'); } }
        fs_c(&b, '\n');
        put_s(b.s);
    }
#endif
    iommu_gate(); /* does not return without an IOMMU */
#endif
#if SPARK_B1
    com_init();
    fb_init(SPARK_VARIANT, hw_boot_id(now()), freq());
    fb_page_hold_ms = 0;
    b1_begin(SPARK_B1_ROLE != 2, freq(), fb.boot_id);
    if (SPARK_B1_ROLE != 2) { b1_set(B1_variant, B1_V_S1E); b1_set(B1_tsc_mhz, freq() / 1000000); }
    else fb.boot_id = b1()->boot_id;
    b1_phase("S1-E manager setup", 60);
    b1_log("S1E-BENCH: Uno Spark cell system (S1-E engine), self-driving bench for hardware batch 1\n");
#endif
    sys = (struct alloc){ .ut = UT_SYS, .next = S_SYS_FIRST, .end = S_SYS_END, .wm = 0 };
    alloc_at(&sys, S_EP, seL4_EndpointObject, 0, seL4_EndpointBits);
    alloc_at(&sys, S_REPLY, seL4_ReplyObject, 0, seL4_ReplyBits);
    for (int k = 0; k < MAX_CELLS; k++) {
        CHECK(seL4_CNode_Mint(CN_SELF, S_FAULT(k), CN_BITS, CN_SELF, S_EP, CN_BITS, seL4_AllRights, FAULT_BIT | (seL4_Word)k), "mint fault");
        CHECK(seL4_CNode_Mint(CN_SELF, S_DONE(k), CN_BITS, CN_SELF, S_EP, CN_BITS, seL4_CanWrite, (seL4_Word)k), "mint done");
    }
    /* The pool: the whole cells untyped as 64 KiB blocks (the kernel clears it on this first retype). */
    for (unsigned i = 0; i < POOL_MAX; i += CONFIG_RETYPE_FAN_OUT_LIMIT) {
        if (seL4_Untyped_Retype(UT_CELLS, seL4_UntypedObject, BLK_BITS, CN_SELF, 0, 0, S_POOL(i), CONFIG_RETYPE_FAN_OUT_LIMIT) != seL4_NoError)
            break;
        pool_total = i + CONFIG_RETYPE_FAN_OUT_LIMIT;
    }
    for (unsigned i = 0; i < pool_total; i++) pool_free[i] = (uint16_t)(pool_total - 1 - i);
    pool_nfree = pool_total;
    load_prog(cell_elf, cell_elf_size);
    start_waker();
    manager_main();
    die("manager_main returned");
}

void notified(microkit_channel ch)
{
    (void)ch;
#if SPARK_B1_ROLE == 2
    static bool started;
    if (!started) { started = true; s1e_start(); }
#endif
}
