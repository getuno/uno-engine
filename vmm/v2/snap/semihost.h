/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Arm semihosting from the VMM protection domain (EL0 under seL4) to files on the QEMU host.
 * Spike-only "disk": QEMU must run with -semihosting-config enable=on,target=native,userspace=on.
 * On hardware the snapshot store is NVMe behind sDDF or RAM of the node; see docs/V2_SNAPSHOT_SPIKE.md.
 */
#pragma once

#include <stdint.h>
#include <stddef.h>

#define SH_SYS_OPEN        0x01
#define SH_SYS_CLOSE       0x02
#define SH_SYS_WRITE       0x05
#define SH_SYS_READ        0x06
#define SH_SYS_SEEK        0x0a
#define SH_SYS_FLEN        0x0c
#define SH_SYS_GET_CMDLINE 0x15
#define SH_SYS_EXIT        0x18

#define SH_MODE_RB 1 /* "rb" */
#define SH_MODE_WB 5 /* "wb" */

#define SH_ADP_STOPPED_APPLICATION_EXIT 0x20026

static inline int64_t sh_call(uint64_t op, const void *arg)
{
    register uint64_t x0 __asm__("x0") = op;
    register uint64_t x1 __asm__("x1") = (uint64_t)arg;
    __asm__ volatile("hlt #0xf000" : "+r"(x0) : "r"(x1) : "memory");
    return (int64_t)x0;
}

static inline size_t sh_strlen(const char *s)
{
    size_t n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}

/* Returns a handle >= 0 or -1. */
static inline int64_t sh_open(const char *path, uint64_t mode)
{
    uint64_t a[3] = { (uint64_t)path, mode, sh_strlen(path) };
    return sh_call(SH_SYS_OPEN, a);
}

static inline int64_t sh_close(int64_t fd)
{
    uint64_t a[1] = { (uint64_t)fd };
    return sh_call(SH_SYS_CLOSE, a);
}

/* Returns 0 if everything was written. */
static inline int64_t sh_write(int64_t fd, const void *buf, uint64_t len)
{
    uint64_t a[3] = { (uint64_t)fd, (uint64_t)buf, len };
    return sh_call(SH_SYS_WRITE, a);
}

/* Returns the number of bytes NOT read (0 = all read). */
static inline int64_t sh_read(int64_t fd, void *buf, uint64_t len)
{
    uint64_t a[3] = { (uint64_t)fd, (uint64_t)buf, len };
    return sh_call(SH_SYS_READ, a);
}

static inline int64_t sh_seek(int64_t fd, uint64_t pos)
{
    uint64_t a[2] = { (uint64_t)fd, pos };
    return sh_call(SH_SYS_SEEK, a);
}

static inline int64_t sh_flen(int64_t fd)
{
    uint64_t a[1] = { (uint64_t)fd };
    return sh_call(SH_SYS_FLEN, a);
}

/* Command line given to QEMU with -semihosting-config ...,arg=a,arg=b ("a b"). */
static inline int64_t sh_get_cmdline(char *buf, uint64_t len)
{
    uint64_t a[2] = { (uint64_t)buf, len };
    int64_t r = sh_call(SH_SYS_GET_CMDLINE, a);
    return r == 0 ? (int64_t)a[1] : -1;
}

static inline void sh_exit(uint64_t code)
{
    uint64_t a[2] = { SH_ADP_STOPPED_APPLICATION_EXIT, code };
    sh_call(SH_SYS_EXIT, a);
}

/* Arm generic timer, readable at EL0 (seL4 KernelArmExportPCNTUser). */
static inline uint64_t cnt_pct(void)
{
    uint64_t v;
    __asm__ volatile("isb; mrs %0, cntpct_el0" : "=r"(v));
    return v;
}

static inline uint64_t cnt_frq(void)
{
    uint64_t v;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
    return v;
}
