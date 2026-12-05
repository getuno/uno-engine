/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm V2: memory snapshot / restore of a running Linux guest (see snapshot.h).
 *
 * File format (all little-endian, offsets 4 KiB aligned):
 *   header (4 KiB) | state (struct snap_state) | bitmap (1 bit per guest page, 1 = saved) |
 *   saved pages, in ascending guest-physical order (zero pages are not stored)
 */
#include <string.h>
#include "snapshot.h"
#include "semihost.h"
#include "stage2.h"
#include <libvmm/arch/aarch64/vgic/vgic.h>
#include <libvmm/arch/aarch64/vgic/vgic_v2.h>
#include <libvmm/arch/aarch64/vgic/virq.h>

extern vgic_t vgic;             /* libvmm vgic_v2.c */
extern struct gic_dist_map dist; /* libvmm vgic_v2.c: the emulated distributor registers */
extern guest_t guest;

#define SNAP_MAGIC      0x31504e53324d5655ull /* "UVM2SNP1" */
#define SNAP_VERSION    1
#define SNAP_MAX_RAM    (1ul << 30)
#define SNAP_MAX_PAGES  (SNAP_MAX_RAM / SNAP_PAGE_SIZE)
#define SNAP_MAX_VQS    2
#define SNAP_NUM_DEVS   3
#define SNAP_IO_CHUNK   (4ul << 20)
#define ALIGN_UP(x, a)  (((x) + (a) - 1) & ~((uint64_t)(a) - 1))

struct snap_vq {
    uint64_t desc, avail, used;
    uint32_t num;
    uint16_t last_idx;
    uint8_t ready, pad;
};

struct snap_vdev {
    virtio_device_regs_t regs;
    uint32_t features_happy, num_vqs;
    struct snap_vq vq[SNAP_MAX_VQS];
};

/* Everything about the guest that is not in its RAM. */
struct snap_state {
    /* vCPU, kept by the kernel */
    seL4_UserContext regs;               /* x0-x30, pc, sp_el0, spsr, tpidr_el0, tpidrro_el0 */
    uint64_t sysregs[seL4_VCPUReg_Num];  /* EL1 system registers, generic timer */
    seL4_ARM_FPUContext fpu;             /* Q0-Q31, FPSR, FPCR (kernel patch) */
    seL4_ARM_VGICContext vgic;           /* list registers, VMCR, APR, masked vPPI (kernel patch) */
    uint64_t guest_vcount;               /* guest virtual counter at capture: time stands still */
    uint64_t vcpu_on;
    /* VMM: virtual GIC distributor and the VMM's view of the list registers */
    struct gic_dist_map dist;
    int32_t lr_virq[NUM_LIST_REGS];
    uint32_t irq_queue_len;
    int32_t irq_queue[MAX_IRQ_QUEUE_LEN];
    /* VMM: virtio-mmio devices (console, blk, net) */
    struct snap_vdev vdev[SNAP_NUM_DEVS];
};

struct snap_header {
    uint64_t magic, version, header_size;
    uint64_t ram_gpa, ram_size, page_size, nr_pages, nr_saved;
    uint64_t state_off, state_size, bitmap_off, bitmap_size, pages_off, file_size;
    uint64_t cntfrq, state_sum;
    char note[64];
};

struct snap_stats snap_stats;
bool snap_wait_for_counter;

static struct snap_devices devs;
static uintptr_t ram_vaddr;
static uint64_t ram_gpa, ram_size, nr_pages;
static struct snap_state st;
static uint8_t header_page[SNAP_PAGE_SIZE] __attribute__((aligned(SNAP_PAGE_SIZE)));
static uint64_t bitmap[SNAP_MAX_PAGES / 64];
bool snap_lazy_active;
bool snap_debug_skip_fpu, snap_debug_skip_vgic; /* negative controls for the spike report only */
/* RAM store: the snapshot file as it is, in a VMM-only memory region */
static const uint8_t *store_pages;            /* first saved page in the store */
static uint32_t store_index[SNAP_MAX_PAGES];   /* page -> index among saved pages */
static bool store_valid;
static bool waiting_first_output;
static uint32_t tx_tail_at_resume;

static inline bool bit_get(uint64_t i)
{
    return (bitmap[i / 64] >> (i % 64)) & 1;
}

static uint64_t fnv1a(const void *p, size_t n)
{
    const uint8_t *b = p;
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) {
        h = (h ^ b[i]) * 0x100000001b3ull;
    }
    return h;
}

static uint64_t ms(uint64_t ticks)
{
    return ticks * 1000 / snap_stats.frq;
}

static uint64_t us(uint64_t ticks)
{
    return ticks * 1000000 / snap_stats.frq;
}

static struct virtio_device *dev_at(int i)
{
    switch (i) {
    case 0:
        return &devs.console->virtio_device;
    case 1:
        return &devs.blk->virtio_device;
    default:
        return &devs.net->virtio_device;
    }
}

void snap_init(const struct snap_devices *d, uintptr_t vaddr, uint64_t gpa, uint64_t size)
{
    devs = *d;
    ram_vaddr = vaddr;
    ram_gpa = gpa;
    ram_size = size;
    nr_pages = size / SNAP_PAGE_SIZE;
    snap_stats.frq = cnt_frq();
    assert(size <= SNAP_MAX_RAM && size % SNAP_PAGE_SIZE == 0);
}

bool snap_quiescent(void)
{
    /* Every sDDF request id free = no block request in flight. Console and net copy synchronously,
     * nothing of the guest is held on the sDDF side between exits. */
    return ialloc_num_free(&devs.blk->ialloc) == SDDF_MAX_QUEUE_CAPACITY;
}

/* ---------------------------------------------------------------- state capture / apply ------ */

static bool capture_state(struct snap_state *s)
{
    seL4_Error err = seL4_TCB_ReadRegisters(BASE_VM_TCB_CAP + GUEST_BOOT_VCPU_ID, false, 0, SEL4_USER_CONTEXT_SIZE,
                                            &s->regs);
    if (err) {
        LOG_VMM_ERR("snap: TCB_ReadRegisters %d\n", err);
        return false;
    }
    for (int r = 0; r < seL4_VCPUReg_Num; r++) {
        seL4_ARM_VCPU_ReadRegs_t rr = seL4_ARM_VCPU_ReadRegs(BASE_VCPU_CAP + GUEST_BOOT_VCPU_ID, r);
        if (rr.error) {
            LOG_VMM_ERR("snap: VCPU_ReadRegs(%d) %d\n", r, rr.error);
            return false;
        }
        s->sysregs[r] = rr.value;
    }
    err = seL4_TCB_ReadFPU(BASE_VM_TCB_CAP + GUEST_BOOT_VCPU_ID, &s->fpu);
    if (err) {
        LOG_VMM_ERR("snap: TCB_ReadFPU %d\n", err);
        return false;
    }
    err = seL4_ARM_VCPU_ReadVGIC(BASE_VCPU_CAP + GUEST_BOOT_VCPU_ID, &s->vgic);
    if (err) {
        LOG_VMM_ERR("snap: VCPU_ReadVGIC %d\n", err);
        return false;
    }
    s->guest_vcount = cnt_pct() - s->sysregs[seL4_VCPUReg_CNTVOFF];
    LOG_VMM("UNO_SNAP captured vCPU: pc 0x%lx spsr 0x%lx (EL%lu) x19 0x%lx | d8 0x%lx d9 0x%lx fpcr 0x%lx | "
            "%lu list registers, vppi_masked %lu\n", s->regs.pc, s->regs.spsr, (s->regs.spsr >> 2) & 3, s->regs.x19,
            s->fpu.vregs[16], s->fpu.vregs[18], s->fpu.fpcr, s->vgic.num_lr, s->vgic.vppi_masked);
    s->vcpu_on = vcpu_is_on(GUEST_BOOT_VCPU_ID);

    memcpy(&s->dist, &dist, sizeof(dist));
    vgic_vcpu_t *vv = get_vgic_vcpu(&vgic, GUEST_BOOT_VCPU_ID);
    for (int i = 0; i < NUM_LIST_REGS; i++) {
        s->lr_virq[i] = vv->lr_shadow[i].virq;
    }
    s->irq_queue_len = 0;
    for (uint64_t i = vv->irq_queue.head; i != vv->irq_queue.tail; i = IRQ_QUEUE_NEXT(i)) {
        s->irq_queue[s->irq_queue_len++] = vv->irq_queue.irqs[i]->virq;
    }

    for (int i = 0; i < SNAP_NUM_DEVS; i++) {
        struct virtio_device *dev = dev_at(i);
        struct snap_vdev *d = &s->vdev[i];
        assert(dev->num_vqs <= SNAP_MAX_VQS);
        d->regs = dev->regs;
        d->features_happy = dev->features_happy;
        d->num_vqs = dev->num_vqs;
        for (size_t q = 0; q < dev->num_vqs; q++) {
            virtio_queue_handler_t *vq = &dev->vqs[q];
            d->vq[q] = (struct snap_vq) {
                .desc = (uint64_t)vq->virtq.desc_gpa,
                .avail = (uint64_t)vq->virtq.avail_gpa,
                .used = (uint64_t)vq->virtq.used_gpa,
                .num = vq->virtq.num,
                .last_idx = vq->last_idx,
                .ready = vq->ready,
            };
        }
    }
    return true;
}

static struct virq_handle *find_virq(int virq)
{
    return virq_find_irq_data(&vgic, GUEST_BOOT_VCPU_ID, virq);
}

static bool apply_state(const struct snap_state *s)
{
    seL4_UserContext regs = s->regs;
    seL4_Error err = seL4_TCB_WriteRegisters(BASE_VM_TCB_CAP + GUEST_BOOT_VCPU_ID, false, 0, SEL4_USER_CONTEXT_SIZE,
                                             &regs);
    if (err) {
        LOG_VMM_ERR("snap: TCB_WriteRegisters %d\n", err);
        return false;
    }
    for (int r = 0; r < seL4_VCPUReg_Num; r++) {
        if (r == seL4_VCPUReg_CNTVOFF) {
            continue; /* last, see below */
        }
        err = seL4_ARM_VCPU_WriteRegs(BASE_VCPU_CAP + GUEST_BOOT_VCPU_ID, r, s->sysregs[r]);
        if (err) {
            LOG_VMM_ERR("snap: VCPU_WriteRegs(%d) %d\n", r, err);
            return false;
        }
    }
    seL4_ARM_FPUContext fpu = s->fpu;
    if (snap_debug_skip_fpu) {
        memset(&fpu, 0, sizeof(fpu)); /* what a VMM on stock seL4 could do: it cannot read the FPU */
    }
    err = seL4_TCB_WriteFPU(BASE_VM_TCB_CAP + GUEST_BOOT_VCPU_ID, &fpu);
    if (err) {
        LOG_VMM_ERR("snap: TCB_WriteFPU %d\n", err);
        return false;
    }
    seL4_ARM_VGICContext vg = s->vgic;
    if (snap_debug_skip_vgic) {
        memset(&vg, 0, sizeof(vg)); /* stock seL4: list registers, VMCR, APR cannot be read */
    }
    err = seL4_ARM_VCPU_WriteVGIC(BASE_VCPU_CAP + GUEST_BOOT_VCPU_ID, &vg);
    if (err) {
        LOG_VMM_ERR("snap: VCPU_WriteVGIC %d\n", err);
        return false;
    }

    memcpy(&dist, &s->dist, sizeof(dist));
    vgic_vcpu_t *vv = get_vgic_vcpu(&vgic, GUEST_BOOT_VCPU_ID);
    for (int i = 0; i < NUM_LIST_REGS; i++) {
        if (s->lr_virq[i] == VIRQ_INVALID) {
            vv->lr_shadow[i] = (struct virq_handle) { .virq = VIRQ_INVALID };
        } else {
            struct virq_handle *h = find_virq(s->lr_virq[i]);
            if (!h) {
                LOG_VMM_ERR("snap: vIRQ %d in LR %d is not registered\n", s->lr_virq[i], i);
                return false;
            }
            vv->lr_shadow[i] = *h;
        }
    }
    vv->irq_queue.head = vv->irq_queue.tail = 0;
    for (uint32_t i = 0; i < s->irq_queue_len; i++) {
        struct virq_handle *h = find_virq(s->irq_queue[i]);
        if (!h || !vgic_irq_enqueue(&vgic, GUEST_BOOT_VCPU_ID, h)) {
            LOG_VMM_ERR("snap: cannot requeue vIRQ %d\n", s->irq_queue[i]);
            return false;
        }
    }

    for (int i = 0; i < SNAP_NUM_DEVS; i++) {
        struct virtio_device *dev = dev_at(i);
        const struct snap_vdev *d = &s->vdev[i];
        if (d->num_vqs != dev->num_vqs || d->regs.device_id != dev->regs.device_id) {
            LOG_VMM_ERR("snap: virtio device %d does not match the snapshot\n", i);
            return false;
        }
        dev->regs = d->regs;
        dev->features_happy = d->features_happy;
        for (size_t q = 0; q < dev->num_vqs; q++) {
            virtio_queue_handler_t *vq = &dev->vqs[q];
            vq->virtq.desc_gpa = (struct virtq_desc *)d->vq[q].desc;
            vq->virtq.avail_gpa = (struct virtq_avail *)d->vq[q].avail;
            vq->virtq.used_gpa = (struct virtq_used *)d->vq[q].used;
            vq->virtq.num = d->vq[q].num;
            vq->last_idx = d->vq[q].last_idx;
            vq->ready = d->vq[q].ready;
        }
    }
    vcpu_set_on(GUEST_BOOT_VCPU_ID, s->vcpu_on);

    /* The guest's clock stood still while it slept: same virtual counter as at capture. */
    err = seL4_ARM_VCPU_WriteRegs(BASE_VCPU_CAP + GUEST_BOOT_VCPU_ID, seL4_VCPUReg_CNTVOFF,
                                  cnt_pct() - s->guest_vcount);
    if (err) {
        LOG_VMM_ERR("snap: VCPU_WriteRegs(CNTVOFF) %d\n", err);
        return false;
    }
    return true;
}

/* ---------------------------------------------------------------- file I/O -------------------- */

static bool write_all(int64_t fd, const void *buf, uint64_t len)
{
    const uint8_t *p = buf;
    while (len) {
        uint64_t n = len < SNAP_IO_CHUNK ? len : SNAP_IO_CHUNK;
        if (sh_write(fd, p, n) != 0) {
            return false;
        }
        p += n;
        len -= n;
        snap_stats.bytes_written += n;
    }
    return true;
}

static bool read_all(int64_t fd, void *buf, uint64_t len)
{
    uint8_t *p = buf;
    while (len) {
        uint64_t n = len < SNAP_IO_CHUNK ? len : SNAP_IO_CHUNK;
        if (sh_read(fd, p, n) != 0) {
            return false;
        }
        p += n;
        len -= n;
        snap_stats.bytes_read += n;
    }
    return true;
}

static bool page_is_zero(const uint64_t *p)
{
    uint64_t acc = 0;
    for (size_t i = 0; i < SNAP_PAGE_SIZE / 8; i += 8) {
        acc |= p[i] | p[i + 1] | p[i + 2] | p[i + 3] | p[i + 4] | p[i + 5] | p[i + 6] | p[i + 7];
        if (acc) {
            return false;
        }
    }
    return true;
}

static void layout(struct snap_header *h, uint64_t nr_saved)
{
    memset(h, 0, sizeof(*h));
    h->magic = SNAP_MAGIC;
    h->version = SNAP_VERSION;
    h->header_size = SNAP_PAGE_SIZE;
    h->ram_gpa = ram_gpa;
    h->ram_size = ram_size;
    h->page_size = SNAP_PAGE_SIZE;
    h->nr_pages = nr_pages;
    h->nr_saved = nr_saved;
    h->state_off = SNAP_PAGE_SIZE;
    h->state_size = sizeof(struct snap_state);
    h->bitmap_off = ALIGN_UP(h->state_off + h->state_size, SNAP_PAGE_SIZE);
    h->bitmap_size = ALIGN_UP(nr_pages, 64) / 8;
    h->pages_off = ALIGN_UP(h->bitmap_off + h->bitmap_size, SNAP_PAGE_SIZE);
    h->file_size = h->pages_off + nr_saved * SNAP_PAGE_SIZE;
    h->cntfrq = snap_stats.frq;
    memcpy(h->note, "uno-vmm V2 snapshot, aarch64, 1 vCPU, GICv2", 44);
}

static bool write_padding(int64_t fd, uint64_t cur, uint64_t target)
{
    static const uint8_t zeros[SNAP_PAGE_SIZE];
    while (cur < target) {
        uint64_t n = target - cur < SNAP_PAGE_SIZE ? target - cur : SNAP_PAGE_SIZE;
        if (!write_all(fd, zeros, n)) {
            return false;
        }
        cur += n;
    }
    return true;
}

bool snap_save(const char *path)
{
    if (snap_lazy_active) {
        snap_lazy_finish(); /* the frames of pages never touched hold no guest data yet */
    }
    snap_stats.bytes_written = 0;
    if (!capture_state(&st)) {
        return false;
    }
    snap_stats.t_captured = cnt_pct();

    uint64_t saved = 0;
    memset(bitmap, 0, sizeof(bitmap));
    for (uint64_t i = 0; i < nr_pages; i++) {
        if (!page_is_zero((const uint64_t *)(ram_vaddr + i * SNAP_PAGE_SIZE))) {
            bitmap[i / 64] |= 1ull << (i % 64);
            saved++;
        }
    }
    struct snap_header *h = (struct snap_header *)header_page;
    memset(header_page, 0, sizeof(header_page));
    layout(h, saved);
    h->state_sum = fnv1a(&st, sizeof(st));

    int64_t fd = sh_open(path, SH_MODE_WB);
    if (fd < 0) {
        LOG_VMM_ERR("snap: cannot create %s\n", path);
        return false;
    }
    bool ok = write_all(fd, header_page, SNAP_PAGE_SIZE) && write_all(fd, &st, sizeof(st))
           && write_padding(fd, h->state_off + sizeof(st), h->bitmap_off)
           && write_all(fd, bitmap, h->bitmap_size) && write_padding(fd, h->bitmap_off + h->bitmap_size, h->pages_off);
    /* runs of saved pages, one write per run */
    for (uint64_t i = 0; ok && i < nr_pages;) {
        if (!bit_get(i)) {
            i++;
            continue;
        }
        uint64_t j = i;
        while (j < nr_pages && bit_get(j)) {
            j++;
        }
        ok = write_all(fd, (const void *)(ram_vaddr + i * SNAP_PAGE_SIZE), (j - i) * SNAP_PAGE_SIZE);
        i = j;
    }
    sh_close(fd);
    if (!ok) {
        LOG_VMM_ERR("snap: write to %s failed\n", path);
        return false;
    }
    snap_stats.pages_total = nr_pages;
    snap_stats.pages_saved = saved;
    snap_stats.t_saved = cnt_pct();
    return true;
}

void snap_destroy(void)
{
    /* Guest RAM: a pattern, so that a page the restore forgets is visible, not silently zero. */
    uint64_t *p = (uint64_t *)ram_vaddr;
    for (uint64_t i = 0; i < ram_size / 8; i++) {
        p[i] = 0xdeadbeefdeadbeefull;
    }
    seL4_UserContext zero_regs = { 0 };
    seL4_TCB_WriteRegisters(BASE_VM_TCB_CAP + GUEST_BOOT_VCPU_ID, false, 0, SEL4_USER_CONTEXT_SIZE, &zero_regs);
    vcpu_reset(GUEST_BOOT_VCPU_ID);
    seL4_ARM_FPUContext zero_fpu = { 0 };
    seL4_TCB_WriteFPU(BASE_VM_TCB_CAP + GUEST_BOOT_VCPU_ID, &zero_fpu);
    seL4_ARM_VGICContext zero_vgic = { 0 };
    seL4_ARM_VCPU_WriteVGIC(BASE_VCPU_CAP + GUEST_BOOT_VCPU_ID, &zero_vgic);
    /* VMM-side guest-visible state: poisoned; registrations (ack functions, sDDF queues) stay,
     * they are VMM configuration that a freshly booted VMM sets up identically. */
    memset(&dist, 0xa5, sizeof(dist));
    vgic_vcpu_t *vv = get_vgic_vcpu(&vgic, GUEST_BOOT_VCPU_ID);
    for (int i = 0; i < NUM_LIST_REGS; i++) {
        vv->lr_shadow[i].virq = 1019;
    }
    vv->irq_queue.head = 7;
    vv->irq_queue.tail = 3;
    for (int i = 0; i < SNAP_NUM_DEVS; i++) {
        struct virtio_device *dev = dev_at(i);
        uint32_t id = dev->regs.device_id;
        memset(&dev->regs, 0xa5, sizeof(dev->regs));
        dev->regs.device_id = id; /* a VMM constant */
        dev->features_happy = 0;
        for (size_t q = 0; q < dev->num_vqs; q++) {
            memset(&dev->vqs[q], 0xa5, sizeof(dev->vqs[q]));
            dev->vqs[q].ready = false;
        }
    }
    vcpu_set_on(GUEST_BOOT_VCPU_ID, false);
    snap_stats.t_destroyed = cnt_pct();
}

static bool header_ok(const struct snap_header *h)
{
    return h->magic == SNAP_MAGIC && h->version == SNAP_VERSION && h->page_size == SNAP_PAGE_SIZE
        && h->ram_gpa == ram_gpa && h->ram_size == ram_size && h->state_size == sizeof(struct snap_state)
        && h->bitmap_size == ALIGN_UP(nr_pages, 64) / 8;
}

bool snap_store_load(const char *path)
{
    snap_stats.t_store_start = cnt_pct();
    store_valid = false;
    int64_t fd = sh_open(path, SH_MODE_RB);
    if (fd < 0) {
        LOG_VMM_ERR("snap: cannot open %s\n", path);
        return false;
    }
    int64_t len = sh_flen(fd);
    if (len < (int64_t)SNAP_PAGE_SIZE || (uint64_t)len > UNO_SNAP_STORE_SIZE) {
        LOG_VMM_ERR("snap: %s does not fit the store (%ld bytes)\n", path, len);
        sh_close(fd);
        return false;
    }
    uint64_t before = snap_stats.bytes_read;
    bool ok = read_all(fd, (void *)uno_snap_store_vaddr, len);
    sh_close(fd);
    const struct snap_header *h = (const struct snap_header *)uno_snap_store_vaddr;
    if (!ok || !header_ok(h) || h->file_size != (uint64_t)len) {
        LOG_VMM_ERR("snap: %s is not a snapshot of this VM\n", path);
        return false;
    }
    store_pages = (const uint8_t *)uno_snap_store_vaddr + h->pages_off;
    const uint64_t *bm = (const uint64_t *)(uno_snap_store_vaddr + h->bitmap_off);
    uint32_t n = 0;
    for (uint64_t i = 0; i < nr_pages; i++) {
        store_index[i] = n;
        n += (bm[i / 64] >> (i % 64)) & 1;
    }
    if (n != h->nr_saved) {
        LOG_VMM_ERR("snap: bitmap of %s does not match its page count\n", path);
        return false;
    }
    store_valid = true;
    snap_stats.store_bytes = snap_stats.bytes_read - before;
    snap_stats.t_store_loaded = cnt_pct();
    return true;
}

static void load_page(uint64_t page)
{
    void *dst = (void *)(ram_vaddr + page * SNAP_PAGE_SIZE);
    if (bit_get(page)) {
        memcpy(dst, store_pages + (uint64_t)store_index[page] * SNAP_PAGE_SIZE, SNAP_PAGE_SIZE);
    } else {
        memset(dst, 0, SNAP_PAGE_SIZE);
    }
}

bool snap_restore(const char *path, enum snap_restore_mode mode, bool ram_is_zero)
{
    snap_stats.t_restore_start = cnt_pct();
    snap_stats.bytes_read = 0;
    snap_stats.pages_faulted = snap_stats.pages_touched = 0;
    struct snap_header *h = (struct snap_header *)header_page;
    int64_t fd = -1;

    if (mode == SNAP_RESTORE_EAGER) {
        fd = sh_open(path, SH_MODE_RB);
        if (fd < 0) {
            LOG_VMM_ERR("snap: cannot open %s\n", path);
            return false;
        }
        bool ok = read_all(fd, header_page, SNAP_PAGE_SIZE) && header_ok(h);
        ok = ok && sh_seek(fd, h->state_off) == 0 && read_all(fd, &st, sizeof(st));
        ok = ok && sh_seek(fd, h->bitmap_off) == 0 && read_all(fd, bitmap, h->bitmap_size);
        if (!ok) {
            LOG_VMM_ERR("snap: %s is not a snapshot of this VM\n", path);
            sh_close(fd);
            return false;
        }
    } else {
        /* warm: the snapshot is in the RAM store already (snap_store_load) */
        if (!store_valid) {
            LOG_VMM_ERR("snap: the store holds no snapshot\n");
            return false;
        }
        memcpy(header_page, (const void *)uno_snap_store_vaddr, SNAP_PAGE_SIZE);
        memcpy(&st, (const void *)(uno_snap_store_vaddr + h->state_off), sizeof(st));
        memcpy(bitmap, (const void *)(uno_snap_store_vaddr + h->bitmap_off), h->bitmap_size);
    }
    if (fnv1a(&st, sizeof(st)) != h->state_sum) {
        LOG_VMM_ERR("snap: corrupt state in %s\n", path);
        if (fd >= 0) {
            sh_close(fd);
        }
        return false;
    }

    /* CNTVOFF = CNTPCT - guest count (mod 2^64) is set at the end of the restore. If this system's
     * counter is behind the guest's (a freshly started system restoring a guest that ran longer),
     * CNTVOFF is "negative": fine for the architecture and for KVM, but QEMU TCG then never fires
     * the virtual timer (CVAL + CNTVOFF overflowing 64 bits means "never" to it). Under QEMU we
     * wait for the counter to pass the guest's (+0.5 s) first; the wait is reported separately
     * and is not part of the wake time. */
    snap_stats.t_counter_wait = 0;
    if (snap_wait_for_counter && cnt_pct() < st.guest_vcount + snap_stats.frq / 2) {
        uint64_t t0 = cnt_pct();
        while (cnt_pct() < st.guest_vcount + snap_stats.frq / 2) {
        }
        snap_stats.t_counter_wait = cnt_pct() - t0;
        LOG_VMM("UNO_SNAP QEMU TCG workaround: waited %lu ms for the counter to pass the guest's "
                "(not counted in the wake time)\n", ms(snap_stats.t_counter_wait));
        snap_stats.t_restore_start += snap_stats.t_counter_wait;
    }
    snap_stats.t_state_loaded = cnt_pct();

    bool ok = true;
    if (mode == SNAP_RESTORE_EAGER) {
        ok = sh_seek(fd, h->pages_off) == 0;
        for (uint64_t i = 0; ok && i < nr_pages;) {
            if (!bit_get(i)) {
                if (!ram_is_zero) {
                    memset((void *)(ram_vaddr + i * SNAP_PAGE_SIZE), 0, SNAP_PAGE_SIZE);
                }
                i++;
                continue;
            }
            uint64_t j = i;
            while (j < nr_pages && bit_get(j)) {
                j++;
            }
            ok = read_all(fd, (void *)(ram_vaddr + i * SNAP_PAGE_SIZE), (j - i) * SNAP_PAGE_SIZE);
            i = j;
        }
        sh_close(fd);
    } else if (mode == SNAP_RESTORE_EAGER_WARM) {
        for (uint64_t i = 0; i < nr_pages; i++) {
            if (bit_get(i) || !ram_is_zero) {
                load_page(i);
            }
        }
        snap_stats.bytes_read = h->nr_saved * SNAP_PAGE_SIZE;
    } else {
        /* lazy: nothing to load now; every guest RAM page must be unmapped (snap_lazy_fault) */
        if (s2_nr_mapped() != 0) {
            LOG_VMM_ERR("snap: lazy restore with %lu guest pages still mapped\n", s2_nr_mapped());
            return false;
        }
        snap_lazy_active = true;
    }
    if (!ok) {
        LOG_VMM_ERR("snap: reading pages from %s failed\n", path);
        return false;
    }
    if (mode != SNAP_RESTORE_LAZY && s2_nr_mapped() != nr_pages) {
        LOG_VMM_ERR("snap: eager restore needs all guest RAM mapped (%lu of %lu)\n", s2_nr_mapped(), nr_pages);
        return false;
    }
    snap_stats.pages_saved = h->nr_saved;
    snap_stats.pages_total = nr_pages;
    snap_stats.t_ram_loaded = cnt_pct();

    return apply_state(&st);
}

void snap_resume(void)
{
    tx_tail_at_resume = devs.serial_tx->queue->tail;
    waiting_first_output = true;
    snap_stats.t_resumed = cnt_pct();
    seL4_TCB_Resume(BASE_VM_TCB_CAP + GUEST_BOOT_VCPU_ID);
}

void snap_after_exit(void)
{
    if (waiting_first_output && devs.serial_tx->queue->tail != tx_tail_at_resume) {
        waiting_first_output = false;
        snap_stats.t_first_output = cnt_pct();
        snap_stats.pages_faulted_at_first_output = snap_stats.pages_faulted;
        snap_stats.pages_touched_at_first_output = snap_stats.pages_touched;
        LOG_VMM("UNO_SNAP first guest output %lu us after resume, %lu us after restore start, "
                "%lu pages loaded on demand so far (%lu guest faults + %lu VMM accesses)\n",
                us(snap_stats.t_first_output - snap_stats.t_resumed),
                us(snap_stats.t_first_output - snap_stats.t_restore_start),
                snap_stats.pages_faulted + snap_stats.pages_touched, snap_stats.pages_faulted,
                snap_stats.pages_touched);
    }
}

static bool lazy_load(uint64_t page)
{
    load_page(page);
    if (!s2_map(page)) {
        LOG_VMM_ERR("snap: lazy: cannot map page %lu\n", page);
        return false;
    }
    if (s2_nr_mapped() == nr_pages) {
        snap_lazy_active = false;
        LOG_VMM("UNO_SNAP lazy: all %lu pages loaded\n", nr_pages);
    }
    return true;
}

bool snap_lazy_fault(uint64_t gpa)
{
    if (!snap_lazy_active || gpa < ram_gpa || gpa >= ram_gpa + ram_size) {
        return false;
    }
    uint64_t page = (gpa - ram_gpa) / SNAP_PAGE_SIZE;
    if (s2_is_mapped(page)) {
        return false; /* not ours: a real fault on a mapped page */
    }
    snap_stats.pages_faulted++;
    return lazy_load(page);
}

void snap_lazy_touch(uint64_t gpa, uint64_t size)
{
    if (size == 0 || gpa < ram_gpa) {
        return;
    }
    uint64_t first = (gpa - ram_gpa) / SNAP_PAGE_SIZE;
    uint64_t last = (gpa + size - 1 - ram_gpa) / SNAP_PAGE_SIZE;
    for (uint64_t p = first; p <= last && p < nr_pages && snap_lazy_active; p++) {
        if (!s2_is_mapped(p)) {
            snap_stats.pages_touched++;
            lazy_load(p);
        }
    }
}

void snap_lazy_finish(void)
{
    uint64_t n = 0;
    for (uint64_t p = 0; p < nr_pages && snap_lazy_active; p++) {
        if (!s2_is_mapped(p)) {
            n++;
            lazy_load(p);
        }
    }
    LOG_VMM("UNO_SNAP lazy: loaded the remaining %lu pages (%lu by guest faults, %lu by VMM accesses before)\n", n,
            snap_stats.pages_faulted, snap_stats.pages_touched);
}

void snap_print_stats(const char *what)
{
    struct snap_stats *s = &snap_stats;
    if (!strcmp(what, "save")) {
        LOG_VMM("UNO_SNAP saved: stop %lu us, capture %lu us, write %lu ms (%lu of %lu pages, %lu KiB)\n",
                us(s->t_stopped - s->t_request), us(s->t_captured - s->t_stopped), ms(s->t_saved - s->t_captured),
                s->pages_saved, s->pages_total, s->bytes_written / 1024);
    } else if (!strcmp(what, "destroy")) {
        LOG_VMM("UNO_SNAP guest destroyed (RAM poisoned, vCPU/FPU/vGIC zeroed, devices poisoned) in %lu ms\n",
                ms(s->t_destroyed - s->t_saved));
    } else if (!strcmp(what, "store")) {
        LOG_VMM("UNO_SNAP store: snapshot file read into RAM in %lu ms (%lu KiB)\n",
                ms(s->t_store_loaded - s->t_store_start), s->store_bytes / 1024);
    } else if (!strcmp(what, "unmap")) {
        LOG_VMM("UNO_SNAP guest RAM unmapped from stage-2 in %lu ms (%lu page tables kept)\n",
                ms(s->t_unmapped - s->t_unmap_start), s2_nr_page_tables());
    } else if (!strcmp(what, "restore")) {
        LOG_VMM("UNO_SNAP restored: header+state %lu us, RAM %lu ms (%lu pages, %lu KiB), vCPU+devices %lu us, "
                "total %lu ms\n",
                us(s->t_state_loaded - s->t_restore_start), ms(s->t_ram_loaded - s->t_state_loaded), s->pages_saved,
                s->bytes_read / 1024, us(s->t_resumed - s->t_ram_loaded), ms(s->t_resumed - s->t_restore_start));
    }
}
