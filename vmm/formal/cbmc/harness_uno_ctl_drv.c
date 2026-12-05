/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * CBMC harness for the Linux driver svm/guest/uno_ctl.c (as is, gap 8.1): everything a process of the service VM
 * hands /dev/uno-ctl, /dev/uno-ring<N> and /dev/uno-snap<S> — ioctl numbers and their argument, read/write sizes
 * and bytes, mmap offsets, lengths and flags, the minor it opens — over a sequence of UC_STEPS nondet operations
 * (kstub.h: the kernel API; the register page, user memory, remap_pfn_range and waiting are modelled here). With
 * --pointer-check/--bounds-check every kernel access is in bounds; on top of that:
 *   M1 /dev/uno-ctl mmap: a mapping lies inside the two window pages; one that reaches the response page is
 *      neither writable nor can become so (VM_WRITE, VM_MAYWRITE clear). A refused mmap maps nothing.
 *   M2 /dev/uno-ring<N> mmap: a mapping lies inside window N (UCTL_RING_GPA + N * 4 MiB, 4 MiB), or is exactly the
 *      ring board page, read-only for good; /dev/uno-snap<S>: inside slot S. Never another window's frames.
 *   W1 write: a ring window rings only its own window (RING_BELL = N); a snapshot slot writes SNAP_DONE only with
 *      its own slot in the low 7 bits and only for a 4-byte write; no other register is written.
 *   R1 read and ioctl copies to/from user space stay within the size the caller gave (read: n; ioctl: the size the
 *      ioctl number declares); a read returns at most n.
 *   I1 UNO_CTL_IOC_CALL: a request goes out with a non-zero seq in bytes 8..11, the other 252 bytes as the caller
 *      gave them; the answer is returned only with that seq, the magic and major 1 (else -EPROTO/-ETIMEDOUT/-EINTR).
 *   O1 opens: a minor past the windows and slots is refused before anything; HOLD is written when a window's first
 *      file opens, FREE when its last one closes, with that window's number.
 *   L1 locks: never taken twice, always released when the call returns. No leak (--memory-leak-check).
 * UC_EXPECT_FAIL: reachability witnesses (REACH:) of the success paths the properties are about.
 */
#include "../../svm/guest/uno_ctl.c"

#ifndef UC_STEPS
#define UC_STEPS 2
#endif

bool nondet_bool(void);
int nondet_int(void);
long nondet_long(void);
unsigned int nondet_uint(void);
unsigned long nondet_ulong(void);
u64 nondet_u64(void);
size_t nondet_size_t(void);

/* the request and response slots: only their 256 bytes (the pointer checks then also prove that the driver
 * never touches the pages past the slot) */
static u64 req_page[UNO_CTL_FRAME / 8];
static u64 rsp_page[UNO_CTL_FRAME / 8];
static u8 regs_page[UCTL_DEV_PAGE];
static u8 snap_page[UCTL_DEV_PAGE];
static struct uno_ctl U;

/* ---- user memory: one buffer of the caller, user_len bytes long ---- */
#define USER_MAX 600
static u8 user_buf[USER_MAX];
static unsigned long user_len;
static u8 user_copy[sizeof(struct uno_ctl_call)]; /* what the last copy_from_user gave the driver */
static unsigned long user_copied;

unsigned long copy_from_user(void *to, const void __user *from, unsigned long n)
{
	__CPROVER_assert(from == user_buf && n <= user_len, "R1: copy_from_user within the caller's buffer");
	__CPROVER_assert(__CPROVER_w_ok(to, n), "R1: copy_from_user into a kernel object large enough");
	__CPROVER_havoc_slice(to, n);
	if (n <= sizeof(user_copy)) {
		memcpy(user_copy, to, n);
		user_copied = n;
	}
	if (nondet_bool())
		return 0;
	unsigned long left = nondet_ulong();
	__CPROVER_assume(left > 0 && left <= n);
	return left;
}

unsigned long copy_to_user(void __user *to, const void *from, unsigned long n)
{
	__CPROVER_assert(to == user_buf && n <= user_len, "R1: copy_to_user within the caller's buffer");
	__CPROVER_assert(__CPROVER_r_ok(from, n), "R1: copy_to_user from a kernel object large enough");
	if (nondet_bool())
		return 0;
	unsigned long left = nondet_ulong();
	__CPROVER_assume(left > 0 && left <= n);
	return left;
}

/* ---- the register page ---- */
static int reg_writes;
static unsigned long reg_off;
static u32 reg_val;

static unsigned long reg_offset(const volatile void *addr)
{
	unsigned long off = (unsigned long)((const volatile u8 *)addr - (const volatile u8 *)regs_page);
	__CPROVER_assert(__CPROVER_same_object(addr, regs_page) && off <= UCTL_DEV_PAGE - 4 && off % 4 == 0,
			 "register access inside the register page, aligned");
	return off;
}

u32 readl(const volatile void __iomem *addr)
{
	(void)reg_offset(addr);
	return nondet_uint();
}

void writel(u32 v, volatile void __iomem *addr)
{
	reg_off = reg_offset(addr);
	reg_val = v;
	reg_writes++;
}

/* ---- mmap ---- */
static int remaps;
static unsigned long remap_pfn, remap_size;

int remap_pfn_range(struct vm_area_struct *vma, unsigned long addr, unsigned long pfn, unsigned long size, pgprot_t prot)
{
	remaps++;
	remap_pfn = pfn;
	remap_size = size;
	__CPROVER_assert(addr == vma->vm_start && size == vma->vm_end - vma->vm_start, "remap covers the vma exactly");
	int r = nondet_int();
	__CPROVER_assume(r == 0 || r == -ENOMEM);
	return r;
}

/* ---- locks, waiting, time ---- */
void mutex_init(struct mutex *m) { m->held = 0; }
void mutex_lock(struct mutex *m)
{
	__CPROVER_assert(!m->held, "L1: a mutex taken twice");
	m->held = 1;
}
void mutex_unlock(struct mutex *m)
{
	__CPROVER_assert(m->held, "L1: a mutex released that is not held");
	m->held = 0;
}

int uno_wait(bool cond)
{
	if (nondet_bool())
		return -ERESTARTSYS;
	__CPROVER_assume(cond);
	return 0;
}

/* the manager writes the response page while the driver waits */
long uno_wait_timeout(bool cond)
{
	(void)cond;
	__CPROVER_havoc_object(rsp_page);
	long r = nondet_long();
	__CPROVER_assume(r >= -ERESTARTSYS);
	return r;
}

unsigned long msecs_to_jiffies(unsigned int ms) { return ms; }
static ktime_t clock_now;
ktime_t ktime_get(void)
{
	ktime_t t = nondet_long();
	__CPROVER_assume(t >= clock_now && t < ((s64)1 << 62)); /* monotonic */
	clock_now = t;
	return t;
}
/* time passes: the third look at the clock is past any deadline */
static int clock_looks;
bool ktime_after(ktime_t a, ktime_t b)
{
	(void)a;
	(void)b;
	return ++clock_looks >= 3 || nondet_bool();
}

void *kmalloc(size_t n, gfp_t f)
{
	(void)f;
	return nondet_bool() ? NULL : malloc(n);
}
void *kzalloc(size_t n, gfp_t f)
{
	(void)f;
	return nondet_bool() ? NULL : calloc(1, n);
}
void kfree(const void *p) { free((void *)p); }
int nonseekable_open(struct inode *inode, struct file *f) { (void)inode; (void)f; return 0; }

/* ---- the operations ---- */
static struct file ctl_file;
static struct file ring_file[2];
static bool ring_open[2];
static struct inode ring_inode;

static void before(void)
{
	reg_writes = 0;
	remaps = 0;
	clock_looks = 0;
}

static void after(void)
{
	__CPROVER_assert(!U.lock.held && !U.ring_lock.held, "L1: every lock released on return");
}

static void op_ctl_mmap(void)
{
	struct vm_area_struct vma;
	vma.vm_start = nondet_ulong();
	vma.vm_end = nondet_ulong();
	vma.vm_pgoff = nondet_ulong();
	vma.vm_flags = nondet_ulong();
	/* what mmap(2) guarantees: page-aligned, non-empty, pgoff + pages does not wrap */
	__CPROVER_assume(PAGE_ALIGNED(vma.vm_start) && PAGE_ALIGNED(vma.vm_end) && vma.vm_end > vma.vm_start);
	__CPROVER_assume(vma.vm_pgoff < (1UL << 52) && vma.vm_pgoff + ((vma.vm_end - vma.vm_start) >> PAGE_SHIFT) >= vma.vm_pgoff);
	/* a mapping that cannot be written cannot be made writable either (mmap sets MAYWRITE only with the file's
	 * FMODE_WRITE; here: any combination) */
	int r = uno_ctl_mmap(&ctl_file, &vma);
	if (r != 0) {
		__CPROVER_assert(remaps <= 1, "M1: at most one remap");
		return;
	}
	__CPROVER_assert(remaps == 1, "M1: a successful mmap maps");
	u64 lo = (u64)remap_pfn << PAGE_SHIFT, hi = lo + remap_size;
	__CPROVER_assert(lo >= U.phys && hi <= U.phys + 2 * UCTL_DEV_PAGE && hi > lo, "M1: inside the two window pages");
	if (hi > U.phys + UCTL_DEV_PAGE) {
		__CPROVER_assert(!(vma.vm_flags & (VM_WRITE | VM_MAYWRITE)), "M1: the response page is never writable");
#ifdef UC_EXPECT_FAIL
		__CPROVER_assert(0, "REACH: the response page mapped");
#endif
	}
}

static void op_ring_open(int k)
{
	if (ring_open[k])
		return;
	unsigned int minor = nondet_uint();
	ring_inode.i_cdev = &U.ring_cdev;
	ring_inode.i_rdev = U.ring_devt + minor;
	__CPROVER_assume(MINOR(U.ring_devt) + (u64)minor <= MINORMASK);
	unsigned int was = minor < UNO_MINORS ? U.ring_users[minor] : 0;
	ring_file[k].f_flags = nondet_uint();
	int r = uno_ring_open(&ring_inode, &ring_file[k]);
	if (minor >= UNO_MINORS) {
		__CPROVER_assert(r == -ENXIO && reg_writes == 0, "O1: a minor past the windows and slots refused");
		return;
	}
	if (r != 0) {
		__CPROVER_assert(reg_writes == 0 && U.ring_users[minor] == was, "O1: a failed open holds nothing");
		return;
	}
	ring_open[k] = true;
	struct uno_ring_file *rf = ring_file[k].private_data;
	__CPROVER_assert(rf->win == minor && U.ring_users[minor] == was + 1, "O1: the file is its minor's window");
	if (was == 0)
		__CPROVER_assert(reg_writes == 1 && reg_off == UCTL_REG_RING_HOLD && reg_val == minor, "O1: HOLD on the first open");
	else
		__CPROVER_assert(reg_writes == 0, "O1: no HOLD on a later open");
}

static void op_ring_release(int k)
{
	if (!ring_open[k])
		return;
	struct uno_ring_file *rf = ring_file[k].private_data;
	unsigned int win = rf->win;
	unsigned int was = U.ring_users[win];
	uno_ring_release(&ring_inode, &ring_file[k]);
	ring_open[k] = false;
	__CPROVER_assert(U.ring_users[win] == was - 1, "O1: a release lets go of one");
	if (was == 1)
		__CPROVER_assert(reg_writes == 1 && reg_off == UCTL_REG_RING_FREE && reg_val == win, "O1: FREE on the last release");
	else
		__CPROVER_assert(reg_writes == 0, "O1: no FREE while others hold it");
}

static void op_ring_mmap(int k)
{
	if (!ring_open[k])
		return;
	struct uno_ring_file *rf = ring_file[k].private_data;
	struct vm_area_struct vma;
	vma.vm_start = nondet_ulong();
	vma.vm_end = nondet_ulong();
	vma.vm_pgoff = nondet_ulong();
	vma.vm_flags = nondet_ulong();
	__CPROVER_assume(PAGE_ALIGNED(vma.vm_start) && PAGE_ALIGNED(vma.vm_end) && vma.vm_end > vma.vm_start);
	__CPROVER_assume(vma.vm_pgoff < (1UL << 52) && vma.vm_pgoff + ((vma.vm_end - vma.vm_start) >> PAGE_SHIFT) >= vma.vm_pgoff);
	int r = uno_ring_mmap(&ring_file[k], &vma);
	if (r != 0)
		return;
	__CPROVER_assert(remaps == 1, "M2: a successful mmap maps");
	u64 lo = (u64)remap_pfn << PAGE_SHIFT, hi = lo + remap_size;
	if (rf->win < UCTL_RING_WINDOWS) {
		u64 base = UCTL_RING_GPA + (u64)rf->win * UCTL_RING_WINDOW;
		bool in_window = lo >= base && hi <= base + UCTL_RING_WINDOW && hi > lo;
		bool board = lo == U.ring_board_phys && remap_size == PAGE_SIZE;
		__CPROVER_assert(in_window || board, "M2: inside the file's own window, or the board page");
		if (board) {
			__CPROVER_assert(!(vma.vm_flags & (VM_WRITE | VM_MAYWRITE)), "M2: the board is never writable");
#ifdef UC_EXPECT_FAIL
			__CPROVER_assert(0, "REACH: the ring board mapped");
#endif
		}
#ifdef UC_EXPECT_FAIL
		if (in_window)
			__CPROVER_assert(0, "REACH: a ring window mapped");
#endif
	} else {
		u64 base = UCTL_SNAP_GPA + (u64)(rf->win - UCTL_RING_WINDOWS) * UCTL_SNAP_STRIDE;
		__CPROVER_assert(lo >= base && hi <= base + SNAP_LEN && hi > lo, "M2: inside the file's own snapshot slot");
	}
}

static void op_ring_write(int k)
{
	if (!ring_open[k])
		return;
	struct uno_ring_file *rf = ring_file[k].private_data;
	size_t n = nondet_size_t();
	user_len = n < USER_MAX ? n : USER_MAX; /* a buffer of n bytes (past USER_MAX the driver copies nothing) */
	ssize_t r = uno_ring_write(&ring_file[k], (const char *)user_buf, n, NULL);
	__CPROVER_assert(r < 0 || (size_t)r == n, "W1: a write takes all of it or fails");
	__CPROVER_assert(reg_writes <= 1, "W1: one register write at most");
	if (reg_writes == 1) {
		if (rf->win < UCTL_RING_WINDOWS) {
			__CPROVER_assert(reg_off == UCTL_REG_RING_BELL && reg_val == rf->win && n > 0, "W1: rings only its own window");
		} else {
			__CPROVER_assert(reg_off == UCTL_REG_SNAP_DONE && (reg_val & 0x7f) == rf->win - UCTL_RING_WINDOWS && n == 4,
					 "W1: SNAP_DONE only for its own slot, a 4-byte word");
#ifdef UC_EXPECT_FAIL
			__CPROVER_assert(0, "REACH: SNAP_DONE written");
#endif
		}
	}
}

static void op_ring_read(int k)
{
	if (!ring_open[k])
		return;
	size_t n = nondet_size_t();
	__CPROVER_assume(n <= USER_MAX);
	user_len = n;
	ssize_t r = uno_ring_read(&ring_file[k], (char *)user_buf, n, NULL);
	__CPROVER_assert(r < 0 || (size_t)r <= n, "R1: a read returns at most n");
	__CPROVER_assert(reg_writes == 0, "R1: a read writes no register");
}

static void op_ctl_read_write(void)
{
	size_t n = nondet_size_t();
	__CPROVER_assume(n <= USER_MAX);
	user_len = n;
	ctl_file.f_flags = nondet_uint();
	if (nondet_bool()) {
		ssize_t r = uno_ctl_read(&ctl_file, (char *)user_buf, n, NULL);
		__CPROVER_assert(r < 0 || (size_t)r <= n, "R1: a read returns at most n");
	} else {
		ssize_t r = uno_ctl_write(&ctl_file, (const char *)user_buf, n, NULL);
		__CPROVER_assert(r == (ssize_t)n && reg_writes == 1 && reg_off == UCTL_REG_DOORBELL, "W1: a write rings the doorbell");
	}
}

static void op_ctl_ioctl(void)
{
	unsigned int cmd = nondet_uint();
	if (nondet_bool())
		cmd = nondet_bool() ? UNO_CTL_IOC_CALL : UNO_CTL_IOC_INFO;
	user_len = (cmd >> 16) & 0x3fff; /* _IOC_SIZE: what the number says the argument is */
	if (user_len > USER_MAX)
		user_len = USER_MAX; /* (no ioctl of ours is that large: such a number is refused without a copy) */
	user_copied = 0;
	u32 seq_before = U.seq;
	long r = uno_ctl_ioctl(&ctl_file, cmd, (unsigned long)user_buf);
	if (cmd != UNO_CTL_IOC_CALL && cmd != UNO_CTL_IOC_INFO) {
		__CPROVER_assert(r == -ENOTTY && reg_writes == 0, "I1: an unknown ioctl does nothing");
		return;
	}
	if (cmd == UNO_CTL_IOC_CALL && reg_writes > 0) {
		/* the request went out: seq is the next non-zero one, in bytes 8..11 of the request page */
		u32 seq = U.seq;
		__CPROVER_assert(seq != 0 && seq == (seq_before + 1 == 0 ? 1 : seq_before + 1), "I1: the next non-zero seq");
		__CPROVER_assert((u32)req_page[COMMIT_WORD] == seq, "I1: the seq in bytes 8..11");
		__CPROVER_assert(user_copied == sizeof(struct uno_ctl_call), "I1: the whole argument was copied in");
		const u8 *q = (const u8 *)req_page;
		for (int i = 0; i < UNO_CTL_FRAME; i++)
			if (i < 8 || i > 11)
				__CPROVER_assert(q[i] == user_copy[i], "I1: the request bytes as the caller gave them");
		if (r == 0) {
			const u8 *b = (const u8 *)rsp_page;
			__CPROVER_assert(get_unaligned_le32(b) == MAGIC_RSP && get_unaligned_le16(b + 4) == VER_MAJOR &&
					 get_unaligned_le32(b + 8) == seq, "I1: an answer only with our seq, magic, major");
#ifdef UC_EXPECT_FAIL
			__CPROVER_assert(0, "REACH: a CALL answered");
#endif
		}
	}
	__CPROVER_assert(r == 0 || r == -EFAULT || r == -ENOMEM || r == -EPROTO || r == -ETIMEDOUT || r == -EINTR,
			 "I1: the documented results");
}

int main(void)
{
	/* the device as probe leaves it */
	U.phys = nondet_u64();
	__CPROVER_assume(PAGE_ALIGNED(U.phys) && U.phys < (1ULL << 46));
	/* the device's pages are not inside the ring windows or the snapshot slots (uctl_dev.h: 0xFE000000; any other
	 * address the DSDT might give, as long as the guest-physical map keeps them apart) */
	__CPROVER_assume(U.phys + UCTL_DEV_SIZE <= UCTL_RING_GPA ||
			 U.phys >= UCTL_SNAP_GPA + (u64)UCTL_SNAP_SLOTS * UCTL_SNAP_STRIDE);
	U.ring_board_phys = U.phys + UCTL_RING_BOARD_OFF;
	U.req = req_page;
	U.rsp = rsp_page;
	U.regs = regs_page;
	U.snap_board = snap_page;
	U.seq = nondet_uint();
	U.ring_devt = nondet_uint();
	__CPROVER_assume(MINOR(U.ring_devt) + UNO_MINORS <= MINORMASK + 1); /* alloc_chrdev_region's range */
	mutex_init(&U.lock);
	mutex_init(&U.ring_lock);
	U.misc.fops = &uno_ctl_fops;
	ctl_file.private_data = &U.misc;
	for (int i = 0; i < UC_STEPS; i++) {
		int k = nondet_bool();
		before();
		switch (nondet_uint() % 8) {
		case 0: op_ctl_mmap(); break;
		case 1: op_ring_open(k); break;
		case 2: op_ring_release(k); break;
		case 3: op_ring_mmap(k); break;
		case 4: op_ring_write(k); break;
		case 5: op_ring_read(k); break;
		case 6: op_ctl_read_write(); break;
		default: op_ctl_ioctl(); break;
		}
		after();
	}
	for (int k = 0; k < 2; k++)
		if (ring_open[k]) {
			before();
			op_ring_release(k);
		}
	return 0;
}
