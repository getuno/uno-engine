/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * CBMC harness for the UXR1 answer parser of d1/devices.c — exec_data() and what it calls (fnv, sess_by_conn,
 * sess_finish). devices.c cannot be compiled outside the VMM (microkit.h, libvmm, virtio devices), so
 * extract_uxr1.sh copies those functions and their types *verbatim at run time* into build/ and this file
 * includes them behind stubs for the three libvmm things they touch: MIN, LOG_VMM, virtio_vsock_reset_conn,
 * and now_ms (the guest-time clock). What is verified is therefore the current source text.
 *
 * Part 1, inductive step: the twelve sessions hold nondeterministic states that satisfy the parser's invariant
 * (header bytes received <= 8; when the header is complete the frame type is 1..3, the body offset is within
 * the body, an EXIT body is 16 bytes; stdout head <= 48; byte counters below 2^40), one call exec_data() with a
 * nondeterministic connection and a nondeterministic chunk of 0..UX_MAX_LEN bytes; afterwards the invariant
 * holds again for every session, a session that got closed had a malformed header and was reset exactly once,
 * nothing else was reset, counters grew by at most the chunk, the exit record is final.
 * Part 2, stream-split independence: the same bytes fed whole or in two chunks split at a nondeterministic
 * point leave an identical parser state (header, body, hashes, head, exit record).
 * Part 3, decoding: an EXIT frame yields kind / code / run_us little-endian from the body; a bad type or a bad
 * EXIT length resets the connection and ends the session.
 * No OOB in fhdr[8], exitbuf[16], head[48], hex[97]; every loop bounded — from CBMC's own checks.
 *
 * Status (20.10.2026): run.sh runs part 3 only. Parts 1 and 2 feed chunks of nondeterministic length; CBMC 6.11
 * did not finish them in 5+ minutes at --unwind 34 (16-byte chunk), 18 (8-byte) or even 6 (2-byte): every
 * memcpy of a symbolic size into the session struct is bit-blasted over the whole struct. Left in for a machine
 * with more time, or for an SMT back end (--z3 / --smt2).
 *
 * The guest side (d1/guest/uno-agent.c serve()) is *not* harnessed: it is fork / pipe2 / poll / pidfd /
 * execl around a 4-line request check, nothing pure to model.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef UX_MAX_LEN
#define UX_MAX_LEN 16
#endif
#include "../../d1/identity_args.h" /* I1: identity_finish() (extracted) uses uno_identity_outcome() */

/* ---- stubs for what devices.c takes from libvmm / the VMM ---- */
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#define LOG_VMM(...) ((void)0)
static void (*d1_identity_done)(uint16_t code, uint32_t applied); /* the VMM core's hook (d1.h): none here */
struct virtio_vsock_device {
    int unused;
};
static unsigned resets;
static int reset_conn = -1;
static void virtio_vsock_reset_conn(struct virtio_vsock_device *vs, int conn)
{
    (void)vs;
    resets++;
    reset_conn = conn;
}
uint64_t nondet_uint64_t(void);
uint32_t nondet_uint32_t(void);
int nondet_int(void);
uint8_t nondet_uint8_t(void);
bool nondet_bool(void);
static uint64_t clock_floor; /* now_ms() never returns less than any session's t_start (host TSC is monotone) */
static uint64_t now_ms(void)
{
    uint64_t t = nondet_uint64_t();
    __CPROVER_assume(t >= clock_floor);
    return t;
}

#include "build/uxr1_types.c"
/* The session the connection belongs to (sess_by_conn of devices.c walks sess[]; see extract_uxr1.sh). */
static struct exec_sess *the_session;
static struct exec_sess *sess_by_conn(int conn)
{
    return the_session && the_session->used && the_session->conn == conn ? the_session : NULL;
}
#include "build/uxr1_funcs.c"

/* ---- the parser's invariant ---- */
static bool consistent(const struct exec_sess *s)
{
    if (s->fhdr_got > sizeof(s->fhdr) || s->head_len > HEAD_BYTES) {
        return false;
    }
    if (s->fhdr_got == sizeof(s->fhdr)) {
        if (s->ftype < FRAME_STDOUT || s->ftype > FRAME_EXIT || s->fgot > s->flen) {
            return false;
        }
        if (s->ftype == FRAME_EXIT && s->flen != sizeof(s->exitbuf)) {
            return false;
        }
    }
    return true;
}

static bool same_parse(const struct exec_sess *a, const struct exec_sess *b)
{
    return a->used == b->used && a->bad_frames == b->bad_frames && a->fhdr_got == b->fhdr_got
           && (a->fhdr_got < sizeof(a->fhdr) || (a->ftype == b->ftype && a->flen == b->flen && a->fgot == b->fgot))
           && a->have_exit == b->have_exit && a->kind == b->kind && a->code == b->code && a->run_us == b->run_us
           && a->out_len == b->out_len && a->err_len == b->err_len && a->out_fnv == b->out_fnv && a->err_fnv == b->err_fnv
           && a->head_len == b->head_len && memcmp(a->head, b->head, a->head_len) == 0;
}

struct exec_sess nondet_exec_sess(void);

static void inductive_step(void)
{
    struct virtio_vsock_device vs;
    memset(&exec_stats, 0, sizeof(exec_stats));
    clock_floor = 0;
    int conn = nondet_int();
    static struct exec_sess one; /* the session of this connection (the others are untouched by exec_data) */
    one = nondet_exec_sess();
    __CPROVER_assume(!one.used || consistent(&one));
    __CPROVER_assume(one.out_len < (1ull << 40) && one.err_len < (1ull << 40));
    clock_floor = one.t_start;
    the_session = &one;
    uint32_t len = nondet_uint32_t();
    __CPROVER_assume(len <= UX_MAX_LEN);
    uint8_t *buf = malloc(len);
    __CPROVER_assume(buf != NULL);

    struct exec_sess *s = sess_by_conn(conn);
    struct exec_sess before;
    if (s) {
        before = *s;
    }

    exec_data(&vs, conn, buf, len);

    __CPROVER_assert(!one.used || consistent(&one), "step: a live session satisfies the parser invariant afterwards");
    if (!s) {
        __CPROVER_assert(resets == 0, "step: no session for the connection => nothing reset");
        __CPROVER_assert(exec_stats.bad == 0 && exec_stats.finished == 0, "step: no session => no counters touched");
    } else {
        if (!s->used) {
            __CPROVER_assert(resets == 1 && reset_conn == conn, "step: a session closed here was reset exactly once, on its connection");
            __CPROVER_assert(s->bad_frames && exec_stats.bad == 1 && exec_stats.finished == 1, "step: ... because of a malformed frame header");
            __CPROVER_assert(!before.bad_frames, "step: a malformed header is detected the first time");
        } else {
            __CPROVER_assert(resets == 0, "step: a live session was not reset");
            __CPROVER_assert(s->bad_frames == before.bad_frames, "step: bad_frames only together with the reset");
            __CPROVER_assert(s->out_len >= before.out_len && s->out_len - before.out_len <= len, "step: stdout counter grows by at most the chunk");
            __CPROVER_assert(s->err_len >= before.err_len && s->err_len - before.err_len <= len, "step: stderr counter grows by at most the chunk");
            __CPROVER_assert((s->out_len - before.out_len) + (s->err_len - before.err_len) <= len, "step: both together by at most the chunk");
            __CPROVER_assert(s->head_len >= before.head_len && s->head_len <= HEAD_BYTES, "step: stdout head only grows, up to 48");
            __CPROVER_assert(s->head_len - before.head_len <= s->out_len - before.out_len, "step: head grows by no more than stdout");
            __CPROVER_assert(!before.have_exit || s->have_exit, "step: have_exit is sticky");
            __CPROVER_assert(memcmp(s->head, before.head, before.head_len) == 0, "step: the head already captured is never rewritten");
            __CPROVER_assert(s->id == before.id && s->conn == before.conn && s->cmd_len == before.cmd_len, "step: identity untouched");
        }
        __CPROVER_assert(len > 0 || (same_parse(s, &before) && s->used == before.used), "step: an empty chunk changes nothing");
    }
    free(buf);
}

static void fresh(struct exec_sess *s, int conn)
{
    memset(s, 0, sizeof(*s));
    s->used = true;
    s->conn = conn;
    s->out_fnv = s->err_fnv = FNV_OFFSET;
}

static void split_independence(void)
{
    struct virtio_vsock_device vs;
    static struct exec_sess whole, split;
    memset(&exec_stats, 0, sizeof(exec_stats));
    resets = 0;
    fresh(&whole, 1);
    fresh(&split, 2);
    uint32_t len = nondet_uint32_t();
    __CPROVER_assume(len <= UX_MAX_LEN);
    uint8_t *buf = malloc(len);
    __CPROVER_assume(buf != NULL);
    uint32_t k = nondet_uint32_t();
    __CPROVER_assume(k <= len);

    the_session = &whole;
    exec_data(&vs, 1, buf, len);
    unsigned resets_whole = resets;
    the_session = &split;
    exec_data(&vs, 2, buf, k);
    exec_data(&vs, 2, buf + k, len - k);
    __CPROVER_assert(same_parse(&whole, &split), "split: whole chunk and two chunks leave the same parser state");
    __CPROVER_assert(resets == 2 * resets_whole, "split: reset in both ways or in neither");
    free(buf);
}

static void decoding(void)
{
    struct virtio_vsock_device vs;
    static struct exec_sess a, b;
    memset(&exec_stats, 0, sizeof(exec_stats));
    resets = 0;
    fresh(&a, 7);
    the_session = &a;

    /* an EXIT frame: type 3, len 16, body kind / code / run_us little-endian */
    uint8_t m[8 + 16] = { FRAME_EXIT, 0, 0, 0, 16, 0, 0, 0 };
    for (int i = 8; i < 24; i++) {
        m[i] = nondet_uint8_t();
    }
    exec_data(&vs, 7, m, sizeof(m));
    __CPROVER_assert(a.used && resets == 0, "exit: well-formed, session stays");
    __CPROVER_assert(a.have_exit, "exit: recorded");
    __CPROVER_assert(a.fhdr_got == 0, "exit: parser back at a frame boundary");
    /* the agent writes struct uxec_exit { int32 kind; int32 code; uint64 run_us; } as it lies in memory */
    __CPROVER_assert(memcmp(&a.kind, m + 8, 4) == 0 && memcmp(&a.code, m + 12, 4) == 0 && memcmp(&a.run_us, m + 16, 8) == 0,
                     "exit: kind / code / run_us are body bytes 0..3, 4..7, 8..15");

    /* a stdout frame of 5 bytes: counted, hashed, kept in head */
    uint8_t o[8 + 5] = { FRAME_STDOUT, 0, 0, 0, 5, 0, 0, 0, 'h', 'e', 'l', 'l', 'o' };
    exec_data(&vs, 7, o, sizeof(o));
    __CPROVER_assert(a.out_len == 5 && a.head_len == 5 && memcmp(a.head, "hello", 5) == 0, "stdout: counted and kept in head");
    __CPROVER_assert(a.out_fnv == fnv(FNV_OFFSET, o + 8, 5) && a.err_fnv == FNV_OFFSET, "stdout: hashed, stderr untouched");
    __CPROVER_assert(a.have_exit, "stdout after exit: exit record kept");

    /* an EXIT frame with a wrong length: reset and finished */
    uint8_t bad[8] = { FRAME_EXIT, 0, 0, 0, 15, 0, 0, 0 };
    exec_data(&vs, 7, bad, sizeof(bad));
    __CPROVER_assert(!a.used && a.bad_frames && resets == 1 && reset_conn == 7, "bad exit length: connection reset, session ended");

    /* an unknown frame type on another session, header arriving one byte at a time */
    fresh(&b, 9);
    the_session = &b;
    uint8_t t0[8] = { 0, 0, 0, 0, 1, 0, 0, 0 };
    for (int i = 0; i < 7; i++) {
        exec_data(&vs, 9, &t0[i], 1);
        __CPROVER_assert(b.used && b.fhdr_got == (uint32_t)i + 1, "bad type: header still being collected");
    }
    exec_data(&vs, 9, &t0[7], 1);
    __CPROVER_assert(!b.used && resets == 2 && reset_conn == 9 && exec_stats.bad == 2, "bad type: reset on the eighth header byte");
}

#ifndef UX_PART
#define UX_PART 0 /* 0: all three parts; 1 / 2 / 3: one of them */
#endif
int main(void)
{
    if (UX_PART == 0 || UX_PART == 1) {
        inductive_step();
    }
    if (UX_PART == 0 || UX_PART == 2) {
        split_independence();
    }
    if (UX_PART == 0 || UX_PART == 3) {
        decoding();
    }
    return 0;
}
