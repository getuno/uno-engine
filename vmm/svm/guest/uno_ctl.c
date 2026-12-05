// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * uno-vmm 2.2: /dev/uno-ctl, the service VM's end of the VM manager's control window
 * (docs/UNO_CTL.md §2, §11; device: svm/uctl_dev.h; user ABI: uno_ctl_uapi.h; design:
 * docs/UNO_CTL_DRIVER.md).
 *
 * The device is an ACPI platform device UNOC0001: a 20 KiB memory resource (request page, response page,
 * register page, R5: snapshot headers' page, F-SINK: ring board) and an edge interrupt. The two window pages are ordinary shared memory (mapped write-back);
 * the register page traps into the service VM's VMM. The driver trusts nothing it reads from the response
 * page beyond "is this my seq": the frame goes to user space as it is, after the magic/version check.
 *
 * R2 of gap 2.3 (docs/RING_CONTRACT_1110.md §2-§3): /dev/uno-ring<N>, N = 0..UCTL_RING_WINDOWS-1, the ring
 * window N of a VM for the backend: mmap() = the window (plain shared memory at UCTL_RING_GPA + N * 4 MiB,
 * mapped by the manager while the VM exists, the manager's sink otherwise, which can hold any bytes; the
 * driver does not know which), mmap() at offset UCTL_RING_WINDOW (one page, read-only) = the ring board (page 4
 * of the device, written only by the manager: whether a VM has window N is its word N, never the window's
 * bytes; finding F-SINK, crate uno-ring ring_owner/ring_live), write() = doorbell to the window's cell, read()/poll() =
 * wait for a doorbell of a cell of the window's group (N % UCTL_RING_GROUPS). The doorbells share the
 * device's interrupt with uno-ctl, told apart by ISR bit 1 (UCTL_ISR_RING).
 *
 * R5 of gap 2.3 (docs/RING_CONTRACT_1110.md §4): /dev/uno-snap<S>, S = 0..UCTL_SNAP_SLOTS-1, the minors after the
 * ring windows' in the same region: mmap() = snapshot slot S (UCTL_SNAP_GPA + S * UCTL_SNAP_STRIDE, the snapshot
 * window the manager put there, read-only for a save, writable for a restore, the manager's sink otherwise),
 * read() = a copy of the slot's header (page 3 of the device, written by the manager; checked by the backend,
 * crate uno-ring), write() of a 4-byte word = UCTL_REG_SNAP_DONE (the slot in the word must be S). Held from the
 * first open to the last release as ring window UCTL_RING_WINDOWS + S: the manager puts no new snapshot there.
 */
#include <linux/acpi.h>
#include <linux/bitops.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/fs.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/ktime.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/platform_device.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/wait.h>

#include "uctl_dev.h"
#include "uno_ctl_uapi.h"

#define WORDS (UNO_CTL_FRAME / 8)
/* the word holding seq (bytes 8..11): written last by both sides (UNO_CTL.md §2) */
#define COMMIT_WORD 1
#define MAGIC_RSP 0x52544355u /* "UCTR" */
#define VER_MAJOR 1
#define RING_FIRST_MS 20
#define RING_MAX_MS 1000
#define CALL_DEFAULT_MS 5000
/* R5: the minors: ring windows, then snapshot slots */
#define UNO_MINORS (UCTL_RING_WINDOWS + UCTL_SNAP_SLOTS)
#define SNAP_LEN ((u64)UCTL_SNAP_CHUNKS << 21)

struct uno_ctl {
	struct miscdevice misc;
	struct device *dev;
	phys_addr_t phys;    /* request page; the response page follows */
	u64 *req;            /* write-back mapping of the request page */
	const u64 *rsp;      /* and of the response page */
	void __iomem *regs;  /* the trapped register page */
	int irq;
	wait_queue_head_t wq;
	atomic_t irqs;       /* interrupts taken */
	int irqs_read;       /* the counter at the last read(): raw path */
	atomic_t open;
	struct mutex lock;   /* one request in flight (§2) */
	u32 seq;             /* the last seq sent (after probe: the response slot's) */
	/* R2: /dev/uno-ring<N> */
	dev_t ring_devt;     /* minor 0 = window 0 */
	struct cdev ring_cdev;
	struct class *ring_class;
	int ring_nodes;      /* device nodes made so far (what remove/failure undoes) */
	atomic64_t ring_events[UCTL_RING_GROUPS]; /* cell doorbells seen per group */
	wait_queue_head_t ring_wq[UCTL_RING_GROUPS];
	/* R3: open files of each window (a mapping and an io_uring keep their file, so the last release
	 * comes after the last access); the first open and the last release are told to the VMM */
	struct mutex ring_lock;
	unsigned int ring_users[UNO_MINORS];
	/* R5: write-back mapping of the headers' page (written by the manager, read-only here) */
	const u8 *snap_board;
	/* F-SINK: the ring board's page (written by the manager, mapped read-only to the backends) */
	phys_addr_t ring_board_phys;
};

/* one open /dev/uno-ring<N>: several may be open on the same window, each with its own "seen" */
struct uno_ring_file {
	struct uno_ctl *u;
	unsigned int win;
	u64 seen;            /* the group's counter at open / at the last read() */
};

static u32 rsp_seq(struct uno_ctl *u)
{
	return (u32)READ_ONCE(u->rsp[COMMIT_WORD]);
}

/* R2: cells rang; RING_GROUPS clears on read, so every group read here is counted once */
static void uno_ring_irq(struct uno_ctl *u)
{
	unsigned long g = readl(u->regs + UCTL_REG_RING_GROUPS) & GENMASK(UCTL_RING_GROUPS - 1, 0);
	unsigned int i;

	for_each_set_bit(i, &g, UCTL_RING_GROUPS) {
		atomic64_inc(&u->ring_events[i]);
		wake_up_interruptible_all(&u->ring_wq[i]);
	}
}

static irqreturn_t uno_ctl_irq(int irq, void *data)
{
	struct uno_ctl *u = data;
	/* reading ISR clears it; an edge without either bit is not ours */
	u32 isr = readl(u->regs + UCTL_REG_ISR);

	if (!(isr & (UCTL_ISR_SIGNAL | UCTL_ISR_RING)))
		return IRQ_NONE;
	if (isr & UCTL_ISR_RING)
		uno_ring_irq(u);
	if (isr & UCTL_ISR_SIGNAL) {
		atomic_inc(&u->irqs);
		wake_up_all(&u->wq);
	}
	return IRQ_HANDLED;
}

static void ring(struct uno_ctl *u)
{
	writel(1, u->regs + UCTL_REG_DOORBELL);
}

/* UNO_CTL.md §2 steps 1-2 and 7, §11 p. 1-2. */
static int do_call(struct uno_ctl *u, struct uno_ctl_call *c)
{
	u64 w[WORDS];
	u32 seq;
	unsigned int timeout_ms = c->timeout_ms ? c->timeout_ms : CALL_DEFAULT_MS;
	unsigned int gap = RING_FIRST_MS;
	ktime_t t0, deadline;
	int i;

	seq = u->seq + 1;
	if (seq == 0)
		seq = 1;
	c->req[8] = seq;
	c->req[9] = seq >> 8;
	c->req[10] = seq >> 16;
	c->req[11] = seq >> 24;
	memcpy(w, c->req, sizeof(w));
	for (i = 0; i < WORDS; i++)
		if (i != COMMIT_WORD)
			WRITE_ONCE(u->req[i], w[i]);
	wmb();
	WRITE_ONCE(u->req[COMMIT_WORD], w[COMMIT_WORD]);
	wmb();
	u->seq = seq;
	c->seq = seq;
	c->rings = 0;

	t0 = ktime_get();
	deadline = ktime_add_ms(t0, timeout_ms);
	for (;;) {
		long left;

		ring(u);
		c->rings++;
		left = wait_event_interruptible_timeout(u->wq, rsp_seq(u) == seq, msecs_to_jiffies(gap));
		if (left < 0)
			return -EINTR;
		if (rsp_seq(u) == seq)
			break;
		if (ktime_after(ktime_get(), deadline))
			return -ETIMEDOUT;
		/* the same seq again executes nothing (§2); a silent manager is rung later, not more often (§8) */
		gap = min(gap * 2, (unsigned int)RING_MAX_MS);
	}
	c->wait_us = ktime_to_us(ktime_sub(ktime_get(), t0));
	rmb();
	for (i = 0; i < WORDS; i++)
		w[i] = READ_ONCE(u->rsp[i]); /* x86: the slot is little-endian, as the CPU */
	memcpy(c->rsp, w, sizeof(w));
	if (get_unaligned_le32(c->rsp) != MAGIC_RSP || get_unaligned_le16(c->rsp + 4) != VER_MAJOR ||
	    get_unaligned_le32(c->rsp + 8) != seq)
		return -EPROTO;
	return 0;
}

static long uno_ctl_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
	struct uno_ctl *u = container_of(f->private_data, struct uno_ctl, misc);
	void __user *p = (void __user *)arg;

	switch (cmd) {
	case UNO_CTL_IOC_CALL: {
		struct uno_ctl_call *c;
		int r;

		c = kmalloc(sizeof(*c), GFP_KERNEL);
		if (!c)
			return -ENOMEM;
		if (copy_from_user(c, p, sizeof(*c))) {
			kfree(c);
			return -EFAULT;
		}
		mutex_lock(&u->lock);
		r = do_call(u, c);
		mutex_unlock(&u->lock);
		if (r == 0 || r == -EPROTO)
			if (copy_to_user(p, c, sizeof(*c)))
				r = -EFAULT;
		kfree(c);
		return r;
	}
	case UNO_CTL_IOC_INFO: {
		struct uno_ctl_info i = {
			.dev_id = readl(u->regs + UCTL_REG_ID),
			.dev_version = readl(u->regs + UCTL_REG_VERSION),
			.channel = readl(u->regs + UCTL_REG_CHANNEL),
			.status = readl(u->regs + UCTL_REG_STATUS),
			.signals = readl(u->regs + UCTL_REG_SIGNALS),
			.rings = readl(u->regs + UCTL_REG_RINGS),
			.last_seq = u->seq,
			.irqs = atomic_read(&u->irqs),
			.window_phys = u->phys,
		};
		return copy_to_user(p, &i, sizeof(i)) ? -EFAULT : 0;
	}
	default:
		return -ENOTTY;
	}
}

static int uno_ctl_open(struct inode *inode, struct file *f)
{
	struct uno_ctl *u = container_of(f->private_data, struct uno_ctl, misc);

	if (atomic_cmpxchg(&u->open, 0, 1) != 0)
		return -EBUSY;
	u->irqs_read = atomic_read(&u->irqs);
	return 0;
}

static int uno_ctl_release(struct inode *inode, struct file *f)
{
	struct uno_ctl *u = container_of(f->private_data, struct uno_ctl, misc);

	/* a raw client may have sent requests: the next CALL continues after the slot's seq */
	mutex_lock(&u->lock);
	if ((s32)(rsp_seq(u) - u->seq) > 0)
		u->seq = rsp_seq(u);
	mutex_unlock(&u->lock);
	atomic_set(&u->open, 0);
	return 0;
}

/* raw path: page 0 RW, page 1 RO only */
static int uno_ctl_mmap(struct file *f, struct vm_area_struct *vma)
{
	struct uno_ctl *u = container_of(f->private_data, struct uno_ctl, misc);
	unsigned long off = vma->vm_pgoff << PAGE_SHIFT;
	unsigned long len = vma->vm_end - vma->vm_start;

	if (off >= 2 * PAGE_SIZE || len > 2 * PAGE_SIZE - off)
		return -EINVAL;
	if (off + len > PAGE_SIZE) {
		if (vma->vm_flags & VM_WRITE)
			return -EPERM;
		vm_flags_clear(vma, VM_MAYWRITE);
	}
	vm_flags_set(vma, VM_IO | VM_DONTEXPAND | VM_DONTDUMP);
	return remap_pfn_range(vma, vma->vm_start, (u->phys + off) >> PAGE_SHIFT, len, vma->vm_page_prot);
}

static ssize_t uno_ctl_write(struct file *f, const char __user *buf, size_t n, loff_t *pos)
{
	struct uno_ctl *u = container_of(f->private_data, struct uno_ctl, misc);

	ring(u);
	return n;
}

static ssize_t uno_ctl_read(struct file *f, char __user *buf, size_t n, loff_t *pos)
{
	struct uno_ctl *u = container_of(f->private_data, struct uno_ctl, misc);
	u64 v;

	if (n < sizeof(v))
		return -EINVAL;
	if (atomic_read(&u->irqs) == u->irqs_read) {
		if (f->f_flags & O_NONBLOCK)
			return -EAGAIN;
		if (wait_event_interruptible(u->wq, atomic_read(&u->irqs) != u->irqs_read))
			return -EINTR;
	}
	u->irqs_read = atomic_read(&u->irqs);
	v = (u32)u->irqs_read;
	return copy_to_user(buf, &v, sizeof(v)) ? -EFAULT : sizeof(v);
}

static __poll_t uno_ctl_poll(struct file *f, poll_table *wait)
{
	struct uno_ctl *u = container_of(f->private_data, struct uno_ctl, misc);

	poll_wait(f, &u->wq, wait);
	return atomic_read(&u->irqs) != u->irqs_read ? EPOLLIN | EPOLLRDNORM : 0;
}

static const struct file_operations uno_ctl_fops = {
	.owner = THIS_MODULE,
	.open = uno_ctl_open,
	.release = uno_ctl_release,
	.unlocked_ioctl = uno_ctl_ioctl,
	.mmap = uno_ctl_mmap,
	.write = uno_ctl_write,
	.read = uno_ctl_read,
	.poll = uno_ctl_poll,
};

/* ---- R2: /dev/uno-ring<N> ---- */

static atomic64_t *ring_events(struct uno_ring_file *rf)
{
	return &rf->u->ring_events[rf->win % UCTL_RING_GROUPS];
}

static wait_queue_head_t *ring_wq(struct uno_ring_file *rf)
{
	return &rf->u->ring_wq[rf->win % UCTL_RING_GROUPS];
}

static bool ring_unseen(struct uno_ring_file *rf)
{
	return (u64)atomic64_read(ring_events(rf)) != READ_ONCE(rf->seen);
}

/*
 * "seen" starts at the group's counter now: a doorbell before open() is not reported, so a backend must
 * serve the window once after open() without waiting (its queues may already have work), then wait.
 * Wake-ups are per group: a doorbell of another window of the group wakes this file too (the backend
 * re-checks its queues); none is lost.
 */
static int uno_ring_open(struct inode *inode, struct file *f)
{
	struct uno_ctl *u = container_of(inode->i_cdev, struct uno_ctl, ring_cdev);
	unsigned int win = MINOR(inode->i_rdev) - MINOR(u->ring_devt);
	struct uno_ring_file *rf;

	if (win >= UNO_MINORS)
		return -ENXIO;
	rf = kzalloc(sizeof(*rf), GFP_KERNEL);
	if (!rf)
		return -ENOMEM;
	rf->u = u;
	rf->win = win;
	rf->seen = atomic64_read(ring_events(rf));
	f->private_data = rf;
	/* R3: held from the first open: the manager gives the window to no new VM until the last user is
	 * gone (E_RING_BUSY), so a backend of an old VM never serves a new VM's window */
	mutex_lock(&u->ring_lock);
	if (u->ring_users[win]++ == 0)
		writel(win, u->regs + UCTL_REG_RING_HOLD);
	mutex_unlock(&u->ring_lock);
	return nonseekable_open(inode, f);
}

static int uno_ring_release(struct inode *inode, struct file *f)
{
	struct uno_ring_file *rf = f->private_data;
	struct uno_ctl *u = rf->u;

	mutex_lock(&u->ring_lock);
	if (--u->ring_users[rf->win] == 0)
		writel(rf->win, u->regs + UCTL_REG_RING_FREE);
	mutex_unlock(&u->ring_lock);
	kfree(rf);
	return 0;
}

static bool is_snap(struct uno_ring_file *rf)
{
	return rf->win >= UCTL_RING_WINDOWS;
}

/* the whole window or a part of it, RW, write-back like the uno-ctl pages; offsets are window offsets.
 * F-SINK: offset UCTL_RING_WINDOW (just past the window), one page: the ring board, read-only (the EPT has it
 * read-only too: a write would be dropped by the VMM; refused here so that a backend's bug shows at once).
 * R5: the same for a snapshot slot (whether the guest may write it is the manager's mapping: a write to a
 * read-only slot is dropped by the VMM) */
static int uno_ring_mmap(struct file *f, struct vm_area_struct *vma)
{
	struct uno_ring_file *rf = f->private_data;
	unsigned long len = vma->vm_end - vma->vm_start;
	u64 size = is_snap(rf) ? SNAP_LEN : UCTL_RING_WINDOW;
	u64 base = is_snap(rf) ? UCTL_SNAP_GPA + (u64)(rf->win - UCTL_RING_WINDOWS) * UCTL_SNAP_STRIDE
			       : UCTL_RING_GPA + (u64)rf->win * UCTL_RING_WINDOW;
	u64 off;

	if (!is_snap(rf) && vma->vm_pgoff == UCTL_RING_WINDOW >> PAGE_SHIFT) {
		if (len != PAGE_SIZE)
			return -EINVAL;
		if (vma->vm_flags & VM_WRITE)
			return -EPERM;
		vm_flags_clear(vma, VM_MAYWRITE);
		vm_flags_set(vma, VM_IO | VM_DONTEXPAND | VM_DONTDUMP);
		return remap_pfn_range(vma, vma->vm_start, rf->u->ring_board_phys >> PAGE_SHIFT, len, vma->vm_page_prot);
	}
	if (vma->vm_pgoff >= size >> PAGE_SHIFT)
		return -EINVAL;
	off = (u64)vma->vm_pgoff << PAGE_SHIFT;
	if (len > size - off)
		return -EINVAL;
	vm_flags_set(vma, VM_IO | VM_DONTEXPAND | VM_DONTDUMP);
	return remap_pfn_range(vma, vma->vm_start, (base + off) >> PAGE_SHIFT, len, vma->vm_page_prot);
}

/* any bytes: one doorbell to the window's cell (none if the window has no VM: the VMM drops it).
 * R5, a snapshot slot: exactly a 4-byte word for UCTL_REG_SNAP_DONE, with this slot in it */
static ssize_t uno_ring_write(struct file *f, const char __user *buf, size_t n, loff_t *pos)
{
	struct uno_ring_file *rf = f->private_data;

	if (is_snap(rf)) {
		u32 w;

		if (n != sizeof(w))
			return -EINVAL;
		if (copy_from_user(&w, buf, sizeof(w)))
			return -EFAULT;
		if ((w & 0x7f) != rf->win - UCTL_RING_WINDOWS)
			return -EINVAL;
		writel(w, rf->u->regs + UCTL_REG_SNAP_DONE);
		return n;
	}
	if (!n)
		return 0;
	writel(rf->win, rf->u->regs + UCTL_REG_RING_BELL);
	return n;
}

/* R5: a copy of the slot's header as it is now (no waiting: the backend polls it) */
static ssize_t uno_snap_read(struct uno_ring_file *rf, char __user *buf, size_t n)
{
	u8 h[UCTL_SNAP_HDR_SIZE];

	if (n > sizeof(h))
		n = sizeof(h);
	memcpy(h, rf->u->snap_board + (rf->win - UCTL_RING_WINDOWS) * UCTL_SNAP_HDR_SIZE, n);
	return copy_to_user(buf, h, n) ? -EFAULT : n;
}

/* 8 bytes: wait for a cell doorbell of the window's group since the last read (or open); the group's counter */
static ssize_t uno_ring_read(struct file *f, char __user *buf, size_t n, loff_t *pos)
{
	struct uno_ring_file *rf = f->private_data;
	u64 v;

	if (is_snap(rf))
		return uno_snap_read(rf, buf, n);

	if (n < sizeof(v))
		return -EINVAL;
	if (!ring_unseen(rf)) {
		if (f->f_flags & O_NONBLOCK)
			return -EAGAIN;
		if (wait_event_interruptible(*ring_wq(rf), ring_unseen(rf)))
			return -ERESTARTSYS;
	}
	v = atomic64_read(ring_events(rf));
	WRITE_ONCE(rf->seen, v);
	return copy_to_user(buf, &v, sizeof(v)) ? -EFAULT : sizeof(v);
}

/* EPOLLIN: a doorbell since the last read; write() never blocks */
static __poll_t uno_ring_poll(struct file *f, poll_table *wait)
{
	struct uno_ring_file *rf = f->private_data;

	if (is_snap(rf))
		return EPOLLIN | EPOLLRDNORM | EPOLLOUT | EPOLLWRNORM;
	poll_wait(f, ring_wq(rf), wait);
	return (ring_unseen(rf) ? EPOLLIN | EPOLLRDNORM : 0) | EPOLLOUT | EPOLLWRNORM;
}

static const struct file_operations uno_ring_fops = {
	.owner = THIS_MODULE,
	.open = uno_ring_open,
	.release = uno_ring_release,
	.mmap = uno_ring_mmap,
	.write = uno_ring_write,
	.read = uno_ring_read,
	.poll = uno_ring_poll,
};

static char *uno_ring_devnode(const struct device *dev, umode_t *mode)
{
	if (mode)
		*mode = 0600;
	return NULL;
}

static void uno_ring_remove(struct uno_ctl *u)
{
	while (u->ring_nodes > 0) {
		u->ring_nodes--;
		device_destroy(u->ring_class, u->ring_devt + u->ring_nodes);
	}
	class_destroy(u->ring_class);
	cdev_del(&u->ring_cdev);
	unregister_chrdev_region(u->ring_devt, UNO_MINORS);
}

/* a char device region of UCTL_RING_WINDOWS + UCTL_SNAP_SLOTS minors, /dev/uno-ring<N> for each window and
 * /dev/uno-snap<S> for each snapshot slot (devtmpfs) */
static int uno_ring_probe(struct uno_ctl *u)
{
	struct device *d;
	int r;

	r = alloc_chrdev_region(&u->ring_devt, 0, UNO_MINORS, "uno-ring");
	if (r)
		return r;
	cdev_init(&u->ring_cdev, &uno_ring_fops);
	u->ring_cdev.owner = THIS_MODULE;
	r = cdev_add(&u->ring_cdev, u->ring_devt, UNO_MINORS);
	if (r)
		goto unregister;
	u->ring_class = class_create("uno-ring");
	if (IS_ERR(u->ring_class)) {
		r = PTR_ERR(u->ring_class);
		goto del;
	}
	u->ring_class->devnode = uno_ring_devnode;
	for (u->ring_nodes = 0; u->ring_nodes < UNO_MINORS; u->ring_nodes++) {
		if (u->ring_nodes < UCTL_RING_WINDOWS)
			d = device_create(u->ring_class, u->dev, u->ring_devt + u->ring_nodes, NULL, "uno-ring%d",
					  u->ring_nodes);
		else
			d = device_create(u->ring_class, u->dev, u->ring_devt + u->ring_nodes, NULL, "uno-snap%d",
					  u->ring_nodes - UCTL_RING_WINDOWS);
		if (IS_ERR(d)) {
			uno_ring_remove(u);
			return PTR_ERR(d);
		}
	}
	return 0;
del:
	cdev_del(&u->ring_cdev);
unregister:
	unregister_chrdev_region(u->ring_devt, UNO_MINORS);
	return r;
}

static int uno_ctl_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct uno_ctl *u;
	struct resource *res;
	u32 id, ver;
	int i, r;

	u = devm_kzalloc(dev, sizeof(*u), GFP_KERNEL);
	if (!u)
		return -ENOMEM;
	res = platform_get_resource(pdev, IORESOURCE_MEM, 0);
	if (!res || resource_size(res) < UCTL_DEV_SIZE || !PAGE_ALIGNED(res->start))
		return dev_err_probe(dev, -EINVAL, "no %#x-byte page-aligned memory resource\n", UCTL_DEV_SIZE);
	if (!devm_request_mem_region(dev, res->start, UCTL_DEV_SIZE, "uno-ctl"))
		return -EBUSY;
	u->phys = res->start + UCTL_DEV_REQ_OFF;
	u->ring_board_phys = res->start + UCTL_RING_BOARD_OFF;
	u->req = devm_memremap(dev, u->phys, 2 * UCTL_DEV_PAGE, MEMREMAP_WB);
	if (IS_ERR(u->req))
		return dev_err_probe(dev, PTR_ERR(u->req), "cannot map the window\n");
	u->rsp = u->req + UCTL_DEV_RSP_OFF / sizeof(u64);
	u->regs = devm_ioremap(dev, res->start + UCTL_DEV_REG_OFF, UCTL_DEV_PAGE);
	if (!u->regs)
		return -ENOMEM;
	u->snap_board = devm_memremap(dev, res->start + UCTL_SNAP_BOARD_OFF, UCTL_DEV_PAGE, MEMREMAP_WB);
	if (IS_ERR(u->snap_board))
		return dev_err_probe(dev, PTR_ERR(u->snap_board), "cannot map the snapshot headers\n");
	id = readl(u->regs + UCTL_REG_ID);
	ver = readl(u->regs + UCTL_REG_VERSION);
	if (id != UCTL_DEV_ID || ver != UCTL_DEV_VERSION)
		return dev_err_probe(dev, -ENODEV, "not a uno-ctl device (id %#x version %u)\n", id, ver);
	u->irq = platform_get_irq(pdev, 0);
	if (u->irq < 0)
		return u->irq;
	init_waitqueue_head(&u->wq);
	/* before the IRQ: its handler wakes these */
	for (i = 0; i < UCTL_RING_GROUPS; i++)
		init_waitqueue_head(&u->ring_wq[i]);
	mutex_init(&u->lock);
	mutex_init(&u->ring_lock);
	/* after a restart of the driver or the service VM: continue after the last accepted request (§2, §11 p. 5) */
	u->seq = rsp_seq(u);
	(void)readl(u->regs + UCTL_REG_ISR);
	/* cell doorbells from before the driver: nobody waits for them (a backend serves first after open) */
	(void)readl(u->regs + UCTL_REG_RING_GROUPS);
	r = devm_request_irq(dev, u->irq, uno_ctl_irq, 0, "uno-ctl", u);
	if (r)
		return dev_err_probe(dev, r, "cannot take IRQ %d\n", u->irq);
	u->dev = dev;
	u->misc.minor = MISC_DYNAMIC_MINOR;
	u->misc.name = "uno-ctl";
	u->misc.fops = &uno_ctl_fops;
	u->misc.mode = 0600;
	r = misc_register(&u->misc);
	if (r)
		return r;
	r = uno_ring_probe(u);
	if (r) {
		misc_deregister(&u->misc);
		return dev_err_probe(dev, r, "cannot make /dev/uno-ring*\n");
	}
	platform_set_drvdata(pdev, u);
	dev_info(dev, "uno-ctl channel %u: window at %pa, IRQ %d, manager %s, next seq %u\n",
		 readl(u->regs + UCTL_REG_CHANNEL), &u->phys, u->irq,
		 readl(u->regs + UCTL_REG_STATUS) & UCTL_STATUS_MGR_SEEN ? "has signalled" : "not heard yet",
		 u->seq + 1);
	dev_info(dev, "uno-ring: %d windows of %#x at %#llx, /dev/uno-ring0..%d (major %d)\n", UCTL_RING_WINDOWS,
		 UCTL_RING_WINDOW, (unsigned long long)UCTL_RING_GPA, UCTL_RING_WINDOWS - 1, MAJOR(u->ring_devt));
	dev_info(dev, "uno-snap: %d slots of %u chunks at %#llx (stride %#llx), /dev/uno-snap0..%d\n", UCTL_SNAP_SLOTS,
		 UCTL_SNAP_CHUNKS, (unsigned long long)UCTL_SNAP_GPA, (unsigned long long)UCTL_SNAP_STRIDE,
		 UCTL_SNAP_SLOTS - 1);
	return 0;
}

static void uno_ctl_remove(struct platform_device *pdev)
{
	struct uno_ctl *u = platform_get_drvdata(pdev);

	uno_ring_remove(u);
	misc_deregister(&u->misc);
}

static const struct acpi_device_id uno_ctl_acpi_ids[] = {
	{ "UNOC0001", 0 },
	{}
};
MODULE_DEVICE_TABLE(acpi, uno_ctl_acpi_ids);

static struct platform_driver uno_ctl_driver = {
	.probe = uno_ctl_probe,
	.remove = uno_ctl_remove,
	.driver = {
		.name = "uno-ctl",
		.acpi_match_table = uno_ctl_acpi_ids,
	},
};
module_platform_driver(uno_ctl_driver);

MODULE_DESCRIPTION("uno-vmm: control window of the VM manager (uno-ctl)");
MODULE_LICENSE("Dual BSD/GPL");
