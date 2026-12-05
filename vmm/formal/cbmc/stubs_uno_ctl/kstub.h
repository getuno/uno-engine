/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The slice of the Linux kernel API svm/guest/uno_ctl.c uses, for CBMC (harness_uno_ctl_drv.c). Every linux/*.h
 * of this directory includes this file. Types and macros as in Linux 6.x (x86-64); the functions that touch the
 * outside world (user memory, the register page, remap_pfn_range, waiting) are defined in the harness, which checks
 * every call against the driver's contract. Functions without a body here (probe/remove plumbing) are left to
 * CBMC's default: a nondet return value.
 */
#ifndef UNO_KSTUB_H
#define UNO_KSTUB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
typedef int64_t s64;
typedef u8 __u8;
typedef u16 __u16;
typedef u32 __u32;
typedef u64 __u64;
typedef long ssize_t;
typedef long long loff_t;
typedef unsigned short umode_t;
typedef u32 dev_t;
typedef u64 phys_addr_t;
typedef u64 resource_size_t;
typedef unsigned int __poll_t;
typedef unsigned int gfp_t;
typedef s64 ktime_t;
typedef struct { unsigned long pgprot; } pgprot_t;

#define __user
#define __iomem
#define __force
#define THIS_MODULE ((struct module *)0)
#define MODULE_DEVICE_TABLE(type, name)
#define MODULE_DESCRIPTION(x)
#define MODULE_LICENSE(x)
#define module_platform_driver(drv)

/* errno */
#define EINTR 4
#define ENXIO 6
#define EAGAIN 11
#define ENOMEM 12
#define EFAULT 14
#define EBUSY 16
#define ENODEV 19
#define EINVAL 22
#define ENOTTY 25
#define EPERM 1
#define EPROTO 71
#define ETIMEDOUT 110
#define ERESTARTSYS 512

#define O_NONBLOCK 04000
#define GFP_KERNEL 0u
#define PAGE_SHIFT 12
#define PAGE_SIZE (1UL << PAGE_SHIFT)
#define PAGE_ALIGNED(a) (((u64)(a) & (PAGE_SIZE - 1)) == 0)
#define MINORBITS 20
#define MINORMASK ((1U << MINORBITS) - 1)
#define MAJOR(dev) ((unsigned int)((dev) >> MINORBITS))
#define MINOR(dev) ((unsigned int)((dev) & MINORMASK))

#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define wmb() do { } while (0)
#define rmb() do { } while (0)
#define GENMASK(h, l) (((~0UL) << (l)) & (~0UL >> (63 - (h))))
#define BITS_PER_LONG 64
#define for_each_set_bit(bit, addr, size) \
	for ((bit) = 0; (bit) < (size); (bit)++) if (*(addr) & (1UL << (bit)))
#define min(a, b) ((a) < (b) ? (a) : (b))

/* ioctl numbers as asm-generic/ioctl.h */
#define _IOC(dir, type, nr, size) (((dir) << 30) | ((type) << 8) | (nr) | ((size) << 16))
#define _IOR(type, nr, T) _IOC(2U, (type), (nr), sizeof(T))
#define _IOWR(type, nr, T) _IOC(3U, (type), (nr), sizeof(T))

/* atomics: one thread in the harness */
typedef struct { int counter; } atomic_t;
typedef struct { s64 counter; } atomic64_t;
#define atomic_read(a) ((a)->counter)
#define atomic_set(a, v) ((a)->counter = (v))
#define atomic_inc(a) ((a)->counter++)
static inline int atomic_cmpxchg(atomic_t *a, int old, int new_)
{
	int cur = a->counter;
	if (cur == old)
		a->counter = new_;
	return cur;
}
#define atomic64_read(a) ((a)->counter)
#define atomic64_inc(a) ((a)->counter++)

/* errors in pointers */
#define MAX_ERRNO 4095
#define IS_ERR(p) ((unsigned long)(void *)(p) >= (unsigned long)-MAX_ERRNO)
#define PTR_ERR(p) ((long)(p))
#define ERR_PTR(e) ((void *)(long)(e))

/* locking and waiting: defined in the harness (lock discipline, a nondet world) */
struct mutex { int held; };
void mutex_init(struct mutex *m);
void mutex_lock(struct mutex *m);
void mutex_unlock(struct mutex *m);
typedef struct { int unused; } wait_queue_head_t;
#define init_waitqueue_head(q) ((void)(q))
#define wake_up_all(q) ((void)(q))
#define wake_up_interruptible_all(q) ((void)(q))
int uno_wait(bool cond);                 /* 0 when cond holds now, or -ERESTARTSYS (a signal) */
long uno_wait_timeout(bool cond);
#define wait_event_interruptible(wq, cond) uno_wait(cond)
#define wait_event_interruptible_timeout(wq, cond, t) uno_wait_timeout(cond)
unsigned long msecs_to_jiffies(unsigned int ms);
ktime_t ktime_get(void);
#define ktime_add_ms(t, ms) ((t) + (s64)(ms) * 1000000)
#define ktime_sub(a, b) ((a) - (b))
#define ktime_to_us(t) ((t) / 1000)
bool ktime_after(ktime_t a, ktime_t b);

/* memory (CBMC's own models; no libc headers: their dev_t is not the kernel's) */
void *memcpy(void *dst, const void *src, size_t n);
void *malloc(size_t n);
void *calloc(size_t n, size_t size);
void free(void *p);
void *kmalloc(size_t n, gfp_t f);
void *kzalloc(size_t n, gfp_t f);
void kfree(const void *p);
unsigned long copy_from_user(void *to, const void __user *from, unsigned long n);
unsigned long copy_to_user(void __user *to, const void *from, unsigned long n);
static inline u32 get_unaligned_le32(const void *p)
{
	const u8 *b = p;
	return b[0] | (u32)b[1] << 8 | (u32)b[2] << 16 | (u32)b[3] << 24;
}
static inline u16 get_unaligned_le16(const void *p)
{
	const u8 *b = p;
	return (u16)(b[0] | b[1] << 8);
}

/* the register page */
u32 readl(const volatile void __iomem *addr);
void writel(u32 v, volatile void __iomem *addr);

/* files */
struct module;
struct inode;
struct poll_table_struct;
typedef struct poll_table_struct poll_table;
#define poll_wait(f, q, p) ((void)(p))
#define EPOLLIN 0x1u
#define EPOLLRDNORM 0x40u
#define EPOLLOUT 0x4u
#define EPOLLWRNORM 0x100u
struct file {
	void *private_data;
	unsigned int f_flags;
};
#define VM_WRITE 0x2UL
#define VM_MAYWRITE 0x20UL
#define VM_IO 0x4000UL
#define VM_DONTEXPAND 0x40000UL
#define VM_DONTDUMP 0x4000000UL
struct vm_area_struct {
	unsigned long vm_start, vm_end, vm_pgoff, vm_flags;
	pgprot_t vm_page_prot;
};
#define vm_flags_set(vma, f) ((vma)->vm_flags |= (f))
#define vm_flags_clear(vma, f) ((vma)->vm_flags &= ~(f))
int remap_pfn_range(struct vm_area_struct *vma, unsigned long addr, unsigned long pfn, unsigned long size, pgprot_t prot);
struct file_operations {
	struct module *owner;
	int (*open)(struct inode *, struct file *);
	int (*release)(struct inode *, struct file *);
	long (*unlocked_ioctl)(struct file *, unsigned int, unsigned long);
	int (*mmap)(struct file *, struct vm_area_struct *);
	ssize_t (*write)(struct file *, const char __user *, size_t, loff_t *);
	ssize_t (*read)(struct file *, char __user *, size_t, loff_t *);
	__poll_t (*poll)(struct file *, poll_table *);
};
int nonseekable_open(struct inode *inode, struct file *f);
struct cdev {
	struct module *owner;
};
struct inode {
	struct cdev *i_cdev;
	dev_t i_rdev;
};

/* devices: plumbing of probe/remove (bodies left to CBMC) */
struct device { int unused; };
struct class {
	char *(*devnode)(const struct device *dev, umode_t *mode);
};
struct miscdevice {
	int minor;
	const char *name;
	const struct file_operations *fops;
	umode_t mode;
};
#define MISC_DYNAMIC_MINOR 255
struct resource {
	resource_size_t start, end;
};
#define resource_size(r) ((r)->end - (r)->start + 1)
#define IORESOURCE_MEM 0x200
struct platform_device {
	struct device dev;
};
struct acpi_device_id {
	char id[16];
	unsigned long driver_data;
};
struct device_driver {
	const char *name;
	const struct acpi_device_id *acpi_match_table;
};
struct platform_driver {
	int (*probe)(struct platform_device *);
	void (*remove)(struct platform_device *);
	struct device_driver driver;
};
typedef enum { IRQ_NONE = 0, IRQ_HANDLED = 1 } irqreturn_t;
typedef irqreturn_t (*irq_handler_t)(int, void *);
#define MEMREMAP_WB 1
int misc_register(struct miscdevice *m);
void misc_deregister(struct miscdevice *m);
int alloc_chrdev_region(dev_t *d, unsigned int first, unsigned int count, const char *name);
void unregister_chrdev_region(dev_t d, unsigned int count);
void cdev_init(struct cdev *c, const struct file_operations *f);
int cdev_add(struct cdev *c, dev_t d, unsigned int count);
void cdev_del(struct cdev *c);
struct class *class_create(const char *name);
void class_destroy(struct class *c);
struct device *device_create(struct class *c, struct device *parent, dev_t d, void *data, const char *fmt, ...);
void device_destroy(struct class *c, dev_t d);
void *devm_kzalloc(struct device *d, size_t n, gfp_t f);
struct resource *platform_get_resource(struct platform_device *p, unsigned int type, unsigned int n);
void *devm_request_mem_region(struct device *d, resource_size_t start, resource_size_t n, const char *name);
void *devm_memremap(struct device *d, resource_size_t off, size_t size, unsigned long flags);
void __iomem *devm_ioremap(struct device *d, resource_size_t off, resource_size_t size);
int dev_err_probe(const struct device *d, int err, const char *fmt, ...);
#define dev_info(dev, ...) ((void)(dev))
int platform_get_irq(struct platform_device *p, unsigned int n);
int devm_request_irq(struct device *d, unsigned int irq, irq_handler_t h, unsigned long flags, const char *name, void *data);
void platform_set_drvdata(struct platform_device *p, void *data);
void *platform_get_drvdata(const struct platform_device *p);

#endif
