/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * wdog_if.h — the contract of the PD `wdog` (the hardware watchdog, docs/DEMO_NODE_WATCHDOG.md §2). One Microkit
 * channel between the client (the manager) and wdog, with pp="true" on the client's end:
 *
 *   microkit_notify(ch)            "alive": wdog reloads the TCO timer. The machine resets alive_timeout_s after the
 *                                  last alive (rounded down to 1.2 s). Before the first alive the boot timeout holds.
 *                                  Send it from the serving loop every alive_timeout_s / 4 or more often, and only
 *                                  while the system really works (see §2 of the doc: the manager decides what alive
 *                                  means — the recommended rule includes "reachable from outside").
 *   microkit_ppcall(ch, msginfo)   a command, label = WDOG_CMD_*; the reply's label is WDOG_R_* (0 = done).
 *
 * wdog's priority must be above the client's (a Microkit protected call goes to a higher priority).
 */
#pragma once

#define WDOG_CMD_STATUS 1        /* reply: mr0 flags (WDOG_ST_*), mr1 ms from a reload to the reset, mr2 alives */
#define WDOG_CMD_RESET_NOW 2     /* mr0 = WDOG_RESET_MAGIC, mr1 = WDOG_RESET_* flags. Reset within ~5 s */
#define WDOG_CMD_MARK_HEALTHY 3  /* mr0 = WDOG_HEALTHY_MAGIC: the boot counts as good for GRUB (CMOS marker) */

#define WDOG_RESET_MAGIC 0x52535421u   /* "RST!" — a stray call never resets */
#define WDOG_HEALTHY_MAGIC 0x4f4b4f4bu /* "OKOK" */
#define WDOG_RESET_MAINTENANCE (1u << 0) /* the next boot goes to Ubuntu once (CMOS marker, docs/DEMO_NODE_BOOT.md) */

#define WDOG_R_OK 0
#define WDOG_R_BAD_CMD 1
#define WDOG_R_BAD_MAGIC 2
#define WDOG_R_NOT_ARMED 3   /* RESET_NOW without an armed timer: wdog tried 0xCF9 if it has it; still running */
#define WDOG_R_NO_CMOS 4     /* no CMOS port: MARK_HEALTHY holds the state, but the client writes GRUB's marker; no maintenance flag */

#define WDOG_ST_ARMED (1u << 0)        /* the timer runs with NO_REBOOT clear */
#define WDOG_ST_RUN_TIMEOUT (1u << 1)  /* the first alive came: alive timeout instead of the boot timeout */
#define WDOG_ST_PREV_BY_WDOG (1u << 2) /* the last reset came from this watchdog */
#define WDOG_ST_SMI_LOCKED (1u << 3)   /* SMI_EN.TCO_EN set and locked: firmware sees the first expiry */
#define WDOG_ST_HEALTHY (1u << 4)      /* MARK_HEALTHY done this boot */
#define WDOG_ST_RESETTING (1u << 5)    /* RESET_NOW accepted: alives are ignored */
#define WDOG_ST_VERIFIED (1u << 6)     /* the chipset's own PMBASE/RCBA matched the build (wdog had 0xCF8) */
