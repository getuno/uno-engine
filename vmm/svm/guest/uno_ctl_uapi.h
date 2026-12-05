/* SPDX-License-Identifier: (GPL-2.0-only WITH Linux-syscall-note) OR BSD-2-Clause */
/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * uno-vmm 2.2: the user ABI of /dev/uno-ctl (svm/guest/uno_ctl.c, docs/UNO_CTL_DRIVER.md §4).
 *
 * Two ways to use the window; one opener at a time (a second open() is EBUSY):
 *
 * 1. UNO_CTL_IOC_CALL: one request -> one response, UNO_CTL.md §2 and §11 done by the driver: it takes
 *    the next seq (the response slot's seq + 1 after a load, never 0), writes it into bytes 8..11 of the
 *    request, copies the request into the slot word by word with the seq word last, rings, waits for
 *    the interrupt and the response slot to carry that seq (rings again with the same seq after 20 ms,
 *    40, ... up to 1 s between rings: a silent manager is rung later, not more often), copies the
 *    256 bytes, checks magic "UCTR" and ver_major 1. 0 = a response is in rsp (whatever its status:
 *    E_RATE_LIMITED etc. are the caller's to handle, §11 p. 3); ETIMEDOUT, EPROTO (bad magic/version),
 *    EINTR.
 *
 * 2. The raw window, for a client that does §2 itself (b1/unoctl's Window): mmap() offset 0 = the
 *    request page (PROT_READ|PROT_WRITE), offset 4096 = the response page (PROT_READ only; a writable
 *    mapping of it is EPERM), write() of anything = ring the doorbell, read() of 8 bytes = wait for the
 *    manager's interrupt (returns the interrupt counter; O_NONBLOCK: EAGAIN if none since the last read),
 *    poll() POLLIN = an interrupt since the last read.
 */
#ifndef UNO_CTL_UAPI_H
#define UNO_CTL_UAPI_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define UNO_CTL_FRAME 256

struct uno_ctl_call {
	__u8 req[UNO_CTL_FRAME]; /* in: request; bytes 8..11 (seq) are the driver's */
	__u8 rsp[UNO_CTL_FRAME]; /* out: response */
	__u32 timeout_ms;        /* in: total wait, 0 = 5000 */
	__u32 seq;               /* out: the seq the request went with */
	__u32 rings;             /* out: doorbells rung for it (1 = answered after the first) */
	__u32 wait_us;           /* out: first ring -> response seen */
};

struct uno_ctl_info {
	__u32 dev_id;      /* UCTL_REG_ID */
	__u32 dev_version; /* UCTL_REG_VERSION */
	__u32 channel;     /* UCTL_REG_CHANNEL */
	__u32 status;      /* UCTL_REG_STATUS */
	__u32 signals;     /* UCTL_REG_SIGNALS: manager signals the VMM saw */
	__u32 rings;       /* UCTL_REG_RINGS: doorbells the VMM forwarded */
	__u32 last_seq;    /* the seq of the driver's last request (after a load: the response slot's) */
	__u32 irqs;        /* interrupts this driver instance took */
	__u64 window_phys; /* guest-physical address of the request page */
};

#define UNO_CTL_IOC_CALL _IOWR('U', 0x01, struct uno_ctl_call)
#define UNO_CTL_IOC_INFO _IOR('U', 0x02, struct uno_ctl_info)

#endif
