/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm S3: memory snapshot and restore of a Linux guest with several VCPUs on Intel VT-x. S2's
 * s2/snapshot.c (one VCPU) for the X2 VMM (one VMM thread per VCPU, libvmm smp.h): the same format,
 * store, checks, lazy restore and statistics; per VCPU a VMX record (libvmm's vmx_vcpu_save() on the
 * VCPU's own thread), a local APIC record and an SMP record (started, halted, INIT/SIPI/NMI pending,
 * allowed). Saving and restoring a VCPU's registers happens on its own thread while every VCPU is
 * parked (vmm_smp_pause_all / vmm_smp_resume_all); everything else on whichever thread holds the
 * VMM lock then. See s3/snapshot.h and docs/S3_REPORT.md.
 */
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/guest.h>
#include <libvmm/arch/x86_64/vmcs.h>
#include <libvmm/arch/x86_64/cpuid.h>
#include <libvmm/arch/x86_64/guest_time.h>
#include <libvmm/arch/x86_64/snapshot.h>
#include <libvmm/arch/x86_64/smp.h>
#include <libvmm/arch/x86_64/vcpu.h>
#include <libvmm/virtio/virtio.h>
#include <libvmm/virtio/block.h>
#include <sddf/util/ialloc.h>
#include "snapshot.h"
#include "../s1/snapshot_profile.h"
#include "../s1/npt.h"

#define MAX_CHUNKS 512                 /* 1 GiB of guest RAM */
#define STATE_MAX (160 * 1024)         /* 8 VCPUs: 8 x (4 KiB local APIC + ~3.5 KiB VCPU) + devices */
#define ALIGN_UP(x, a) (((x) + (a) - 1) & ~((uint64_t)(a) - 1))

#if !defined(CONFIG_X86_VTX_SNAPSHOT)
#error "uno-vmm S3: needs a seL4 kernel with KernelX86VTXSnapshot (scripts/s3/make-sdk.sh)"
#endif

/* Mutants (docs/S3_REPORT.md, s3/snapshot.h): -DS3_MUTANT_<name> leaves one part of the guest's
 * state with several VCPUs out of the restore; the test must then fail. Never set in a normal
 * build. They hit the last VCPU (the boot VCPU 0 is the one S2 already tests):
 *   LOST_VCPU     its registers (VMX record) are not written back
 *   NO_LAPIC      its local APIC is not restored
 *   TSC_ONE       its TSC offset is not written (the other VCPUs' are)
 *   NO_SMP        the SMP state of the VCPUs (started, halted, allowed, INIT/SIPI) is not restored
 *   DL_NO_TSC_OFFSET  libvmm passes the guest's deadline without the TSC offset (as S2's) */
static size_t num_vcpus = 1;
/* uno-vmm S5: the TSC ratio each VCPU has (0: 1.0, the kernel's default) and the one s3_restore() chose */
static uint64_t tsc_ratio_cur[GUEST_MAX_NUM_VCPUS];
static uint64_t tsc_ratio_new;

void s3_set_num_vcpus(size_t n)
{
    num_vcpus = n;
}

/* The VCPU object of VCPU v: only its own thread may touch it (libvmm smp.h) */
static seL4_CPtr vcpu_cap(size_t v)
{
    assert(v == vmm_vcpu_self());
    return BASE_VCPU_CAP + v;
}

extern guest_t guest;

struct s1_stats s1_stats;
bool s1_lazy_active;
bool s1_dead;

static struct s1_vmm_devices devs;
static uintptr_t ram_vaddr, store_vaddr;
static uint64_t ram_gpa, ram_size, nr_pages, nr_chunks, store_size;
static struct s1_cpuid cpu_profile[S1_NUM_CPUID];
static uint8_t state_buf[STATE_MAX] __attribute__((aligned(8)));

/* lazy restore source */
static const uint8_t *lazy_snap;
static struct s1_chunk lazy_chunks[MAX_CHUNKS];
static uint8_t chunk_verified[MAX_CHUNKS];
static bool waiting_first_output;
static uint32_t tx_tail_at_resume;

static const uint32_t cpuid_leaves[S1_NUM_CPUID][2] = {
    { 0x0, 0 }, { 0x1, 0 }, { 0x7, 0 }, { 0xb, 0 }, { 0xd, 0 }, { 0xd, 1 },
    { 0x80000000, 0 }, { 0x80000001, 0 }, { 0x80000007, 0 }, { 0x80000008, 0 },
};

/* ---------------------------------------------------------------- helpers ------------------- */

uint64_t s1_hash(const void *p, size_t n, uint64_t seed)
{
    /* 64-bit words (n is a multiple of 8), murmur-style mixing: integrity, not authenticity */
    const uint64_t *w = p;
    uint64_t h = seed ^ 0x9e3779b97f4a7c15ull ^ (n * 0xff51afd7ed558ccdull);
    for (size_t i = 0; i < n / 8; i++) {
        uint64_t k = w[i] * 0x87c37b91114253d5ull;
        k = (k << 31) | (k >> 33);
        h ^= k * 0x4cf5ad432745937full;
        h = ((h << 27) | (h >> 37)) * 5 + 0x52dce729;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdull;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ull;
    h ^= h >> 33;
    return h;
}

static uint64_t tsc(void)
{
    return guest_time_host_tsc_now();
}

static uint64_t us(uint64_t ticks)
{
    return s1_stats.hz ? ticks * 1000000 / s1_stats.hz : 0;
}

static bool page_is_zero(const uint64_t *p)
{
    for (size_t i = 0; i < S1_PAGE_SIZE / 8; i += 8) {
        if (p[i] | p[i + 1] | p[i + 2] | p[i + 3] | p[i + 4] | p[i + 5] | p[i + 6] | p[i + 7]) {
            return false;
        }
    }
    return true;
}

static int popcount_before(const uint64_t *bitmap, uint32_t idx)
{
    int n = 0;
    for (uint32_t w = 0; w < idx / 64; w++) {
        n += __builtin_popcountll(bitmap[w]);
    }
    if (idx % 64) {
        n += __builtin_popcountll(bitmap[idx / 64] & ((1ull << (idx % 64)) - 1));
    }
    return n;
}

void s1_init(const struct s1_vmm_devices *d, uintptr_t ram_va, uint64_t gpa, uint64_t size, uintptr_t store_va,
             uint64_t store_sz)
{
    devs = *d;
    ram_vaddr = ram_va;
    ram_gpa = gpa;
    ram_size = size;
    nr_pages = size / S1_PAGE_SIZE;
    nr_chunks = (size + S1_CHUNK_SIZE - 1) / S1_CHUNK_SIZE;
    store_vaddr = store_va;
    store_size = store_sz;
    s1_stats.hz = guest_time_tsc_hz();
    assert(size % S1_CHUNK_SIZE == 0 && nr_chunks <= MAX_CHUNKS);
}

void s1_take_cpu_profile(void)
{
    for (int i = 0; i < S1_NUM_CPUID; i++) {
        seL4_VCPUContext v = { 0 };
        v.eax = cpuid_leaves[i][0];
        v.ecx = cpuid_leaves[i][1];
        emulate_cpuid(&v);
        cpu_profile[i] = (struct s1_cpuid) { .leaf = cpuid_leaves[i][0], .subleaf = cpuid_leaves[i][1],
                                             .eax = v.eax, .ebx = v.ebx, .ecx = v.ecx, .edx = v.edx };
    }
}

bool s1_quiescent(void)
{
    struct virtio_blk_device *blk = devs.blk;
    return ialloc_num_free(&blk->ialloc) == SDDF_MAX_QUEUE_CAPACITY;
}

/* ---------------------------------------------------------------- state records ------------- */

static bool rec_add(size_t *pos, uint32_t type, const void *data, uint32_t size)
{
    size_t need = sizeof(struct s1_rec) + ALIGN_UP(size, 8);
    if (*pos + need > sizeof(state_buf)) {
        LOG_VMM_ERR("S1: state buffer full (record %u)\n", type);
        return false;
    }
    struct s1_rec *r = (struct s1_rec *)(state_buf + *pos);
    uint8_t *dst = (uint8_t *)(r + 1);
    memset(dst, 0, ALIGN_UP(size, 8));
    memcpy(dst, data, size);
    *r = (struct s1_rec) { .type = type, .version = 1, .size = size, .hash = s1_hash(dst, ALIGN_UP(size, 8), type) };
    *pos += need;
    return true;
}

/* VCPU record: s2_vcpu_vmx_hdr, field ids (u16, padded to 8), VMCS values, GPRs, XSAVE image */
#define VCPU_GPR_WORDS (sizeof(seL4_VCPUContext) / 8)
#define VCPU_IDS_BYTES ALIGN_UP(VMX_SNAPSHOT_NUM_FIELDS * 2, 8)
#define VCPU_REC_SIZE (sizeof(struct s2_vcpu_vmx_hdr) + VCPU_IDS_BYTES + VMX_SNAPSHOT_NUM_FIELDS * 8 \
                       + VCPU_GPR_WORDS * 8 + VMX_SNAPSHOT_FPU_WORDS * 8)
static uint8_t vcpu_rec[VCPU_REC_SIZE] __attribute__((aligned(8)));

static bool vcpu_to_rec(uint32_t index, const struct vmx_vcpu_snapshot *v)
{
    struct s2_vcpu_vmx_hdr *h = (struct s2_vcpu_vmx_hdr *)vcpu_rec;
    memset(vcpu_rec, 0, sizeof(vcpu_rec));
    *h = (struct s2_vcpu_vmx_hdr) {
        .num_fields = VMX_SNAPSHOT_NUM_FIELDS, .gpr_words = VCPU_GPR_WORDS, .fpu_words = VMX_SNAPSHOT_FPU_WORDS,
        .reserved = index,
        .rip = v->rip, .ppvc = v->ppvc, .irq_info = v->irq_info, .xcr0 = v->xcr0, .cr2 = v->cr2,
        .kernel_gs_base = v->kernel_gs_base, .star = v->star, .lstar = v->lstar, .cstar = v->cstar,
        .sfmask = v->sfmask,
    };
    uint16_t *ids = (uint16_t *)(h + 1);
    uint64_t *vals = (uint64_t *)((uint8_t *)ids + VCPU_IDS_BYTES);
    for (int i = 0; i < VMX_SNAPSHOT_NUM_FIELDS; i++) {
        ids[i] = vmx_snapshot_fields[i];
        vals[i] = v->vmcs[i];
    }
    memcpy(vals + VMX_SNAPSHOT_NUM_FIELDS, &v->gprs, sizeof(v->gprs));
    memcpy(vals + VMX_SNAPSHOT_NUM_FIELDS + VCPU_GPR_WORDS, v->fpu, sizeof(v->fpu));
    return true;
}

static bool vcpu_from_rec(const uint8_t *data, uint32_t size, uint32_t *index, struct vmx_vcpu_snapshot *v)
{
    const struct s2_vcpu_vmx_hdr *h = (const struct s2_vcpu_vmx_hdr *)data;
    if (size < sizeof(*h)) {
        return false;
    }
    *index = h->reserved;
    uint64_t ids_bytes = ALIGN_UP((uint64_t)h->num_fields * 2, 8);
    uint64_t need = sizeof(*h) + ids_bytes + ((uint64_t)h->num_fields + h->gpr_words + h->fpu_words) * 8;
    if (h->num_fields > 256 || need != size || h->gpr_words != VCPU_GPR_WORDS || h->fpu_words != VMX_SNAPSHOT_FPU_WORDS) {
        LOG_VMM_ERR("S2: VCPU record shape (%u fields, %u GPR words, %u FPU words, %u bytes) not this VMM's\n",
                    h->num_fields, h->gpr_words, h->fpu_words, size);
        return false;
    }
    const uint16_t *ids = (const uint16_t *)(h + 1);
    const uint64_t *vals = (const uint64_t *)((const uint8_t *)ids + ids_bytes);
    memset(v, 0, sizeof(*v));
    /* every field this VMM restores must be in the record, and nothing it does not know */
    for (int i = 0; i < VMX_SNAPSHOT_NUM_FIELDS; i++) {
        int found = -1;
        for (uint32_t j = 0; j < h->num_fields; j++) {
            if (ids[j] == vmx_snapshot_fields[i]) {
                found = j;
            }
        }
        if (found < 0) {
            LOG_VMM_ERR("S2: VCPU record lacks VMCS field 0x%x\n", vmx_snapshot_fields[i]);
            return false;
        }
        v->vmcs[i] = vals[found];
    }
    if (h->num_fields != VMX_SNAPSHOT_NUM_FIELDS) {
        LOG_VMM_ERR("S2: VCPU record has %u VMCS fields, this VMM %d\n", h->num_fields, VMX_SNAPSHOT_NUM_FIELDS);
        return false;
    }
    memcpy(&v->gprs, vals + h->num_fields, sizeof(v->gprs));
    memcpy(v->fpu, vals + h->num_fields + h->gpr_words, sizeof(v->fpu));
    v->rip = h->rip;
    v->ppvc = h->ppvc;
    v->irq_info = h->irq_info;
    v->xcr0 = h->xcr0;
    v->cr2 = h->cr2;
    v->kernel_gs_base = h->kernel_gs_base;
    v->star = h->star;
    v->lstar = h->lstar;
    v->cstar = h->cstar;
    v->sfmask = h->sfmask;
    return true;
}

static void virtio_to_rec(int index, struct virtio_device *dev, struct s1_virtio *r)
{
    memset(r, 0, sizeof(*r));
    r->index = index;
    r->device_id = dev->regs.device_id;
    r->vendor_id = dev->regs.vendor_id;
    r->device_features_sel = dev->regs.device_features_sel;
    r->driver_features = dev->regs.driver_features;
    r->driver_features_sel = dev->regs.driver_features_sel;
    r->queue_sel = dev->regs.queue_sel;
    r->queue_notify = dev->regs.queue_notify;
    r->interrupt_status = dev->regs.interrupt_status;
    r->status = dev->regs.status;
    r->config_generation = dev->regs.config_generation;
    r->config_msix_vector = dev->regs.config_msix_vector;
    r->features_happy = dev->features_happy;
    r->num_vqs = dev->num_vqs;
    for (size_t q = 0; q < dev->num_vqs && q < S1_VIRTIO_MAX_VQS; q++) {
        virtio_queue_handler_t *vq = &dev->vqs[q];
        r->vq[q] = (struct s1_virtio_vq) {
            .desc = (uint64_t)vq->virtq.desc_gpa, .avail = (uint64_t)vq->virtq.avail_gpa,
            .used = (uint64_t)vq->virtq.used_gpa, .num = vq->virtq.num, .last_idx = vq->last_idx,
            .ready = vq->ready,
        };
    }
}

static bool virtio_check_rec(int index, struct virtio_device *dev, const struct s1_virtio *r)
{
    if (r->index != (uint32_t)index || r->device_id != dev->regs.device_id || r->vendor_id != dev->regs.vendor_id
        || r->num_vqs != dev->num_vqs || r->num_vqs > S1_VIRTIO_MAX_VQS) {
        LOG_VMM_ERR("S1: virtio device %d of the snapshot (id %u, %u queues) is not this VMM's\n", index,
                    r->device_id, r->num_vqs);
        return false;
    }
    for (uint32_t q = 0; q < r->num_vqs; q++) {
        const struct s1_virtio_vq *v = &r->vq[q];
        if (v->ready && (v->num == 0 || v->num > 32768 || (v->num & (v->num - 1)) || v->desc >= ram_gpa + ram_size
                         || v->avail >= ram_gpa + ram_size || v->used >= ram_gpa + ram_size)) {
            LOG_VMM_ERR("S1: virtio device %d queue %u is not valid\n", index, q);
            return false;
        }
    }
    return true;
}

static void virtio_from_rec(struct virtio_device *dev, const struct s1_virtio *r)
{
    dev->regs.device_features_sel = r->device_features_sel;
    dev->regs.driver_features = r->driver_features;
    dev->regs.driver_features_sel = r->driver_features_sel;
    dev->regs.queue_sel = r->queue_sel;
    dev->regs.queue_notify = r->queue_notify;
    dev->regs.interrupt_status = r->interrupt_status;
    dev->regs.status = r->status;
    dev->regs.config_generation = r->config_generation;
    dev->regs.config_msix_vector = r->config_msix_vector;
    dev->features_happy = r->features_happy;
    for (uint32_t q = 0; q < r->num_vqs; q++) {
        virtio_queue_handler_t *vq = &dev->vqs[q];
        vq->virtq.desc_gpa = (struct virtq_desc *)r->vq[q].desc;
        vq->virtq.avail_gpa = (struct virtq_avail *)r->vq[q].avail;
        vq->virtq.used_gpa = (struct virtq_used *)r->vq[q].used;
        vq->virtq.num = r->vq[q].num;
        vq->last_idx = r->vq[q].last_idx;
        vq->ready = r->vq[q].ready;
    }
}

/* per VCPU: registers (saved on its thread), local APIC, SMP state */
static struct vmx_vcpu_snapshot vcpu_snap[GUEST_MAX_NUM_VCPUS];
static bool vcpu_saved[GUEST_MAX_NUM_VCPUS];
static struct s3_lapic_rec lapic_st[GUEST_MAX_NUM_VCPUS];
static struct s3_vcpu_smp smp_st[GUEST_MAX_NUM_VCPUS];
static struct s1_ioapic_state ioapic_st;
static struct s1_hpet_state hpet_st;
static struct s1_cmos_state cmos_st;
static struct s1_acpi_pm_state acpi_st;
static struct s1_mtrr_state mtrr_st;
static struct s1_pci_state pci_st;
static struct s1_virtio virtio_st[3];
static struct s1_guest_time_state time_st;

/* ---------------------------------------------------------------- save, per VCPU ------------ */

bool s3_save_vcpu(size_t v)
{
    vcpu_saved[v] = false;
    if (v >= num_vcpus) {
        return false;
    }
    /* also a VCPU waiting for a SIPI: a SIPI sets its registers, segments and controls, but what
     * INIT leaves alone (MSRs such as SYSENTER_*, KERNEL_GS_BASE, the FPU, ...) is the guest's */
    if (!vmx_vcpu_save(&vcpu_snap[v])) {
        LOG_VMM_ERR("S3: VCPU %lu: the kernel refused its state\n", v);
        return false;
    }
    vcpu_saved[v] = true;
    return true;
}

static void smp_to_rec(size_t v, struct s3_vcpu_smp *r)
{
    struct x86_vcpu *c = &x86_vcpus[v];
    memset(r, 0, sizeof(*r));
    r->index = v;
    r->allowed = c->allowed;
    r->wait_sipi = c->wait_sipi;
    r->init_pending = c->init_pending;
    r->nmi_pending = c->nmi_pending;
    r->sipi_vector = c->sipi_vector;
    r->is_on = c->entry->is_on;
    r->halted = vmx_vcpu_is_halted_of(v);
    r->has_vmx = vcpu_saved[v];
}

/* guest_tsc: the guest's TSC when it stopped (the save may first spend time loading the rest of a
 * lazily restored guest; that is not the guest's time) */
static bool build_state(size_t *size, uint64_t guest_tsc)
{
    size_t pos = 0;
    bool ok = true;
    for (size_t v = 0; v < num_vcpus; v++) {
        smp_to_rec(v, &smp_st[v]);
        if (!vcpu_saved[v]) {
            LOG_VMM_ERR("S3: VCPU %lu was not saved on its thread\n", v);
            return false;
        }
        lapic_st[v].index = v;
        if (!lapic_state_save_of(v, &lapic_st[v].lapic)) {
            LOG_VMM_ERR("S3: local APIC %lu refused to save its state\n", v);
            return false;
        }
    }
    if (!ioapic_state_save(&ioapic_st) || !hpet_state_save(&hpet_st) || !cmos_state_save(&cmos_st)
        || !acpi_pm_state_save(&acpi_st) || !mtrr_state_save(&mtrr_st) || !pci_state_save(&pci_st)
        || !guest_time_state_save(&time_st)) {
        LOG_VMM_ERR("S1: a device model refused to save its state\n");
        return false;
    }
    time_st.guest_tsc = guest_tsc;
    for (int i = 0; i < 3; i++) {
        virtio_to_rec(i, devs.virtio[i], &virtio_st[i]);
    }
    for (size_t v = 0; ok && v < num_vcpus; v++) {
        if (smp_st[v].has_vmx) {
            ok = vcpu_to_rec(v, &vcpu_snap[v]) && rec_add(&pos, S3_REC_VCPU_VMX, vcpu_rec, sizeof(vcpu_rec));
        }
        ok = ok && rec_add(&pos, S3_REC_LAPIC, &lapic_st[v], sizeof(lapic_st[v]))
                && rec_add(&pos, S3_REC_VCPU_SMP, &smp_st[v], sizeof(smp_st[v]));
    }
    ok = ok && rec_add(&pos, S1_REC_IOAPIC, &ioapic_st, sizeof(ioapic_st))
           && rec_add(&pos, S1_REC_HPET, &hpet_st, sizeof(hpet_st))
           && rec_add(&pos, S1_REC_CMOS, &cmos_st, sizeof(cmos_st))
           && rec_add(&pos, S1_REC_ACPI_PM, &acpi_st, sizeof(acpi_st))
           && rec_add(&pos, S1_REC_MTRR, &mtrr_st, sizeof(mtrr_st))
           && rec_add(&pos, S1_REC_PCI, &pci_st, sizeof(pci_st));
    for (int i = 0; ok && i < 3; i++) {
        ok = rec_add(&pos, S1_REC_VIRTIO, &virtio_st[i], sizeof(virtio_st[i]));
    }
    ok = ok && rec_add(&pos, S1_REC_GUEST_TIME, &time_st, sizeof(time_st));
    *size = pos;
    return ok;
}

/* Parse and check every record; fills the *_st structures. Nothing is applied. */
static bool parse_state(const uint8_t *p, uint64_t size)
{
    uint32_t seen = 0, virtio_seen = 0;
    uint8_t vmx_seen[GUEST_MAX_NUM_VCPUS] = { 0 }, lapic_seen[GUEST_MAX_NUM_VCPUS] = { 0 };
    uint8_t smp_seen[GUEST_MAX_NUM_VCPUS] = { 0 };
    uint64_t pos = 0;
    while (pos < size) {
        if (size - pos < sizeof(struct s1_rec)) {
            return false;
        }
        const struct s1_rec *r = (const struct s1_rec *)(p + pos);
        const uint8_t *d = (const uint8_t *)(r + 1);
        uint64_t padded = ALIGN_UP((uint64_t)r->size, 8);
        if (padded > size - pos - sizeof(*r) || r->version != 1 || s1_hash(d, padded, r->type) != r->hash) {
            LOG_VMM_ERR("S1: state record %u (version %u, %u bytes) damaged or unknown version\n", r->type,
                        r->version, r->size);
            return false;
        }
        bool per_vcpu = r->type == S3_REC_VCPU_VMX || r->type == S3_REC_LAPIC || r->type == S3_REC_VCPU_SMP
                     || r->type == S1_REC_VIRTIO;
#define TAKE(T, var)                                                                                \
    case T:                                                                                         \
        if (r->size != sizeof(var)) {                                                               \
            LOG_VMM_ERR("S1: record %u is %u bytes, expected %lu\n", T, r->size, sizeof(var));     \
            return false;                                                                           \
        }                                                                                           \
        memcpy(&var, d, sizeof(var));                                                               \
        break;
        switch (r->type) {
        case S3_REC_VCPU_VMX: {
            uint32_t v;
            static struct vmx_vcpu_snapshot tmp;
            if (!vcpu_from_rec(d, r->size, &v, &tmp)) {
                return false;
            }
            if (v >= num_vcpus || vmx_seen[v]) {
                LOG_VMM_ERR("S3: VCPU record of VCPU %u (this guest has %lu VCPUs) or twice\n", v, num_vcpus);
                return false;
            }
            vcpu_snap[v] = tmp;
            vmx_seen[v] = 1;
            break;
        }
        case S3_REC_LAPIC: {
            struct s3_lapic_rec l;
            if (r->size != sizeof(l)) {
                return false;
            }
            memcpy(&l, d, sizeof(l));
            if (l.index >= num_vcpus || lapic_seen[l.index]) {
                LOG_VMM_ERR("S3: local APIC record of VCPU %u (this guest has %lu VCPUs) or twice\n", l.index,
                            num_vcpus);
                return false;
            }
            lapic_st[l.index] = l;
            lapic_seen[l.index] = 1;
            break;
        }
        case S3_REC_VCPU_SMP: {
            struct s3_vcpu_smp m;
            if (r->size != sizeof(m)) {
                return false;
            }
            memcpy(&m, d, sizeof(m));
            if (m.index >= num_vcpus || smp_seen[m.index] || m.sipi_vector < -1 || m.sipi_vector > 255
                || m.has_vmx > 1 || (!m.has_vmx && !m.wait_sipi) || (m.index == 0 && (m.wait_sipi || !m.allowed))) {
                LOG_VMM_ERR("S3: SMP record of VCPU %u not valid (this guest has %lu VCPUs)\n", m.index, num_vcpus);
                return false;
            }
            smp_st[m.index] = m;
            smp_seen[m.index] = 1;
            break;
        }
            TAKE(S1_REC_IOAPIC, ioapic_st)
            TAKE(S1_REC_HPET, hpet_st)
            TAKE(S1_REC_CMOS, cmos_st)
            TAKE(S1_REC_ACPI_PM, acpi_st)
            TAKE(S1_REC_MTRR, mtrr_st)
            TAKE(S1_REC_PCI, pci_st)
            TAKE(S1_REC_GUEST_TIME, time_st)
        case S1_REC_VIRTIO: {
            struct s1_virtio v;
            if (r->size != sizeof(v)) {
                return false;
            }
            memcpy(&v, d, sizeof(v));
            if (v.index >= 3 || (virtio_seen & (1u << v.index)) || !virtio_check_rec(v.index, devs.virtio[v.index], &v)) {
                return false;
            }
            virtio_st[v.index] = v;
            virtio_seen |= 1u << v.index;
            break;
        }
        default:
            /* also S1/S2's single-VCPU records (VCPU_SVM 1, LAPIC 2, VCPU_VMX 11) */
            LOG_VMM_ERR("S1: unknown state record type %u\n", r->type);
            return false;
        }
#undef TAKE
        if (!per_vcpu && (seen & (1u << r->type))) {
            LOG_VMM_ERR("S1: state record %u twice\n", r->type);
            return false;
        }
        seen |= 1u << r->type;
        pos += sizeof(*r) + padded;
    }
    uint32_t need = (1u << S3_REC_LAPIC) | (1u << S3_REC_VCPU_SMP) | (1u << S3_REC_VCPU_VMX);
    for (int t = S1_REC_IOAPIC; t <= S1_REC_GUEST_TIME; t++) {
        need |= 1u << t;
    }
    if (seen != need || virtio_seen != 7) {
        LOG_VMM_ERR("S1: state records missing (have 0x%x, need 0x%x; virtio 0x%x)\n", seen, need, virtio_seen);
        return false;
    }
    for (size_t v = 0; v < num_vcpus; v++) {
        if (!lapic_seen[v] || !smp_seen[v] || vmx_seen[v] != smp_st[v].has_vmx) {
            LOG_VMM_ERR("S3: VCPU %lu: records missing (local APIC %d, SMP %d, VMX %d of %d)\n", v, lapic_seen[v],
                        smp_seen[v], vmx_seen[v], smp_seen[v] ? smp_st[v].has_vmx : -1);
            return false;
        }
    }
    return true;
}

/* ---------------------------------------------------------------- save ---------------------- */

static uint64_t seq_counter;

bool s3_save(uint64_t off, uint64_t max_size, uint64_t seq)
{
    s1_stats.t_save_start = tsc();
    if (!vmm_smp_all_parked()) {
        LOG_VMM_ERR("S3: save with VCPUs running\n");
        return false;
    }
    uint64_t guest_tsc = guest_time_tsc_now(); /* the guest stopped here */
    if (s1_lazy_active) {
        s1_lazy_finish(); /* pages never touched are not in guest RAM yet */
    }
    if (off + max_size > store_size || (off % S1_PAGE_SIZE)) {
        return false;
    }
    uint8_t *snap = (uint8_t *)(store_vaddr + off);
    struct s1_header *h = (struct s1_header *)snap;
    memset(h, 0, S1_PAGE_SIZE); /* no valid header until everything else is written */

    size_t state_size;
    if (!build_state(&state_size, guest_tsc)) {
        return false;
    }
    s1_stats.t_state = tsc();
    uint64_t state_off = S1_PAGE_SIZE;
    uint64_t chunks_off = ALIGN_UP(state_off + state_size, S1_PAGE_SIZE);
    uint64_t chunks_size = nr_chunks * sizeof(struct s1_chunk);
    uint64_t data_off = ALIGN_UP(chunks_off + chunks_size, S1_PAGE_SIZE);
    if (data_off >= max_size) {
        return false;
    }
    memcpy(snap + state_off, state_buf, state_size);

    struct s1_chunk *ct = (struct s1_chunk *)(snap + chunks_off);
    uint64_t pos = data_off, stored = 0;
    for (uint64_t c = 0; c < nr_chunks; c++) {
        struct s1_chunk *e = &ct[c];
        memset(e, 0, sizeof(*e));
        e->data_off = pos;
        for (uint64_t i = 0; i < S1_PAGES_PER_CHUNK; i++) {
            const uint64_t *src = (const uint64_t *)(ram_vaddr + (c * S1_PAGES_PER_CHUNK + i) * S1_PAGE_SIZE);
            if (page_is_zero(src)) {
                continue;
            }
            if (pos + S1_PAGE_SIZE > max_size) {
                LOG_VMM_ERR("S1: snapshot does not fit the store (%lu bytes)\n", max_size);
                return false;
            }
            memcpy(snap + pos, src, S1_PAGE_SIZE);
            e->bitmap[i / 64] |= 1ull << (i % 64);
            e->nr_pages++;
            pos += S1_PAGE_SIZE;
        }
        e->flags = e->nr_pages ? 0 : S1_CHUNK_ZERO;
        e->hash = e->nr_pages ? s1_hash(snap + e->data_off, e->nr_pages * S1_PAGE_SIZE, c) : 0;
        stored += e->nr_pages;
    }
    s1_stats.t_pages = tsc();

    memcpy(h->magic, "UNOS1SNP", 8);
    h->version_major = S1_VERSION_MAJOR;
    h->version_minor = S1_VERSION_MINOR;
    h->header_size = S1_PAGE_SIZE;
    uint64_t id0 = tsc(), id1 = guest_tsc ^ (++seq_counter << 48) ^ (seq << 32);
    memcpy(h->snapshot_id, &id0, 8);
    memcpy(h->snapshot_id + 8, &id1, 8);
    memcpy(h->arch, S2_ARCH, sizeof(S2_ARCH) - 1);
    memcpy(h->vmm_abi, S3_VMM_ABI, sizeof(S3_VMM_ABI));
    h->num_vcpus = num_vcpus;
    h->dev_abi = S1_DEV_ABI_VERSION;
    memcpy(h->cpuid, cpu_profile, sizeof(h->cpuid));
    h->xcr0 = CONFIG_XSAVE_FEATURE_SET;
    h->xsave_bytes = VMX_SNAPSHOT_FPU_WORDS * 8;
    h->tsc_hz = time_st.tsc_hz;
    s1_header_put_profile(h); /* 1.1 */
    h->guest_tsc = guest_tsc;
    h->ram_gpa = ram_gpa;
    h->ram_size = ram_size;
    h->page_size = S1_PAGE_SIZE;
    h->chunk_size = S1_CHUNK_SIZE;
    h->num_chunks = nr_chunks;
    h->num_sections = 3;
    h->pages_stored = stored;
    h->total_size = pos;
    h->seq = seq;
    h->sections[0] = (struct s1_section) { .type = S1_SEC_STATE, .offset = state_off, .size = state_size,
                                           .hash = s1_hash(snap + state_off, state_size, S1_SEC_STATE) };
    h->sections[1] = (struct s1_section) { .type = S1_SEC_CHUNKS, .offset = chunks_off, .size = chunks_size,
                                           .hash = s1_hash(snap + chunks_off, chunks_size, S1_SEC_CHUNKS) };
    h->sections[2] = (struct s1_section) { .type = S1_SEC_DATA, .offset = data_off, .size = pos - data_off };
    h->header_hash = 0;
    h->header_hash = s1_hash(h, S1_PAGE_SIZE, 0);

    s1_stats.save_pages_stored = stored;
    s1_stats.save_bytes = pos;
    s1_stats.save_guest_tsc = guest_tsc;
    s1_stats.t_save_end = tsc();
    return true;
}

/* ---------------------------------------------------------------- restore ------------------- */

static bool check_header(const uint8_t *snap, uint64_t max_size, const struct s1_header **hp)
{
    const struct s1_header *h = (const struct s1_header *)snap;
    *hp = h;
    if (memcmp(h->magic, "UNOS1SNP", 8) || h->version_major != S1_VERSION_MAJOR || h->header_size != S1_PAGE_SIZE) {
        LOG_VMM_ERR("S1: no snapshot (magic/version/header size)\n");
        return false;
    }
    if (h->version_minor != S1_VERSION_MINOR) {
        LOG_VMM_ERR("S1: snapshot format 1.%u, this VMM reads 1.%u only\n", h->version_minor, S1_VERSION_MINOR);
        return false;
    }
    static uint8_t page[S1_PAGE_SIZE] __attribute__((aligned(8)));
    memcpy(page, h, S1_PAGE_SIZE);
    ((struct s1_header *)page)->header_hash = 0;
    if (s1_hash(page, S1_PAGE_SIZE, 0) != h->header_hash) {
        LOG_VMM_ERR("S1: header hash mismatch\n");
        return false;
    }
    if (memcmp(h->arch, S2_ARCH, sizeof(S2_ARCH)) || strncmp(h->vmm_abi, S3_VMM_ABI, sizeof(h->vmm_abi))
        || h->dev_abi != S1_DEV_ABI_VERSION) {
        LOG_VMM_ERR("S1: snapshot of another VMM (%.16s, %.32s, %u VCPUs, device ABI %u)\n", h->arch, h->vmm_abi,
                    h->num_vcpus, h->dev_abi);
        return false;
    }
    if (h->num_vcpus != num_vcpus) {
        LOG_VMM_ERR("S3: snapshot of a guest with %u VCPUs, this VM has %lu\n", h->num_vcpus, num_vcpus);
        return false;
    }
    /* uno-vmm S4: the guest's CPU profile; the fingerprint below then only catches a VMM whose virtual
     * CPU differs although the profile is the same */
    char why[CPU_PROFILE_WHY];
    if (!s1_header_check_profile(h, why)) {
        LOG_VMM_ERR("CPU_PROFILE_UNSUPPORTED: %s\n", why);
        return false;
    }
    if (memcmp(h->cpuid, cpu_profile, sizeof(cpu_profile))) {
        for (int i = 0; i < S1_NUM_CPUID; i++) {
            if (memcmp(&h->cpuid[i], &cpu_profile[i], sizeof(cpu_profile[i]))) {
                LOG_VMM_ERR("S1: CPUID 0x%x.%u differs: snapshot %08x %08x %08x %08x, here %08x %08x %08x %08x\n",
                            cpu_profile[i].leaf, cpu_profile[i].subleaf, h->cpuid[i].eax, h->cpuid[i].ebx,
                            h->cpuid[i].ecx, h->cpuid[i].edx, cpu_profile[i].eax, cpu_profile[i].ebx,
                            cpu_profile[i].ecx, cpu_profile[i].edx);
            }
        }
        return false;
    }
    if (h->xcr0 != CONFIG_XSAVE_FEATURE_SET || h->xsave_bytes != VMX_SNAPSHOT_FPU_WORDS * 8) {
        LOG_VMM_ERR("S1: XSAVE format differs (XCR0 0x%lx, %lu bytes)\n", h->xcr0, h->xsave_bytes);
        return false;
    }
    if (h->ram_gpa != ram_gpa || h->ram_size != ram_size || h->page_size != S1_PAGE_SIZE
        || h->chunk_size != S1_CHUNK_SIZE || h->num_chunks != nr_chunks) {
        LOG_VMM_ERR("S1: guest RAM of the snapshot (0x%lx + 0x%lx) is not this VM's\n", h->ram_gpa, h->ram_size);
        return false;
    }
    if (h->num_sections != 3 || h->total_size > max_size || h->tsc_hz == 0) {
        return false;
    }
    for (int i = 0; i < 3; i++) {
        const struct s1_section *s = &h->sections[i];
        if (s->type != (uint32_t)(i + 1) || s->offset < S1_PAGE_SIZE || s->offset % 8 || s->size > h->total_size
            || s->offset > h->total_size - s->size) {
            LOG_VMM_ERR("S1: section %d out of bounds\n", i);
            return false;
        }
    }
    if (h->sections[1].size != nr_chunks * sizeof(struct s1_chunk)) {
        return false;
    }
    for (int i = 0; i < 2; i++) {
        const struct s1_section *s = &h->sections[i];
        if (s->size % 8 || s1_hash(snap + s->offset, s->size, s->type) != s->hash) {
            LOG_VMM_ERR("S1: section %u hash mismatch\n", s->type);
            return false;
        }
    }
    /* chunk entries: inside DATA, bitmap matches the page count */
    const struct s1_chunk *ct = (const struct s1_chunk *)(snap + h->sections[1].offset);
    const struct s1_section *data = &h->sections[2];
    uint64_t total = 0;
    for (uint64_t c = 0; c < nr_chunks; c++) {
        const struct s1_chunk *e = &ct[c];
        int bits = 0;
        for (int w = 0; w < S1_PAGES_PER_CHUNK / 64; w++) {
            bits += __builtin_popcountll(e->bitmap[w]);
        }
        if (e->source != 0 || (e->flags & ~S1_CHUNK_ZERO) || bits != (int)e->nr_pages
            || (e->nr_pages && (e->data_off < data->offset || e->data_off % S1_PAGE_SIZE
                                || e->data_off + e->nr_pages * S1_PAGE_SIZE > data->offset + data->size))) {
            LOG_VMM_ERR("S1: chunk %lu entry not valid\n", c);
            return false;
        }
        total += e->nr_pages;
    }
    if (total != h->pages_stored) {
        return false;
    }
    return true;
}

static bool verify_chunk(const uint8_t *snap, const struct s1_chunk *e, uint64_t c)
{
    if (!e->nr_pages) {
        return true;
    }
    if (s1_hash(snap + e->data_off, e->nr_pages * S1_PAGE_SIZE, c) != e->hash) {
        LOG_VMM_ERR("S1: data of chunk %lu (GPA 0x%lx) is damaged\n", c, ram_gpa + c * S1_CHUNK_SIZE);
        return false;
    }
    s1_stats.chunks_verified++;
    return true;
}

static void load_page(const uint8_t *snap, const struct s1_chunk *e, uint64_t page, bool zero_fill)
{
    uint32_t idx = page % S1_PAGES_PER_CHUNK;
    void *dst = (void *)(ram_vaddr + page * S1_PAGE_SIZE);
    if ((e->bitmap[idx / 64] >> (idx % 64)) & 1) {
        memcpy(dst, snap + e->data_off + (uint64_t)popcount_before(e->bitmap, idx) * S1_PAGE_SIZE, S1_PAGE_SIZE);
    } else if (zero_fill) {
        memset(dst, 0, S1_PAGE_SIZE);
    }
}

bool s3_restore(uint64_t off, uint64_t max_size, enum s1_restore_mode mode, bool fresh, uint64_t *seq)
{
    s1_stats.t_restore_start = tsc();
    s1_dead = false;
    s1_stats.pages_loaded_eager = s1_stats.pages_faulted = s1_stats.pages_touched = s1_stats.chunks_verified = 0;
    s1_stats.prep_unmap_us = 0;
    s1_stats.t_first_output = 0;
    if (off + max_size > store_size) {
        return false;
    }
    const uint8_t *snap = (const uint8_t *)(store_vaddr + off);
    const struct s1_header *h;
    if (!check_header(snap, max_size, &h)) {
        return false;
    }
    /* TSC frequency: the guest was told h->tsc_hz. This host (its rate measured at boot, not guest.tsc_hz:
     * that is the guest's, the last snapshot's after a restore) ticks at that rate within 1 %, or the kernel
     * scales the guest's TSC (uno-vmm S5, snapshot_profile.h); otherwise the snapshot cannot run here */
    uint64_t tsc_ratio;
    char tsc_why[CPU_PROFILE_WHY];
    if (!s1_tsc_ratio_plan(guest_time_host_tsc_hz(), h->tsc_hz, BASE_VCPU_CAP, &tsc_ratio, &s1_stats.tsc_hz_diff_ppm, tsc_why)) {
        LOG_VMM_ERR("CPU_PROFILE_UNSUPPORTED: %s\n", tsc_why);
        return false;
    }
    if (!parse_state(snap + h->sections[0].offset, h->sections[0].size)) {
        return false;
    }
    if (time_st.guest_tsc != h->guest_tsc || time_st.tsc_hz != h->tsc_hz) {
        LOG_VMM_ERR("S1: guest time of the state section (TSC %lu Hz) is not the header's (%lu Hz)\n", time_st.tsc_hz,
                    h->tsc_hz);
        return false;
    }
    const struct s1_chunk *ct = (const struct s1_chunk *)(snap + h->sections[1].offset);
    s1_stats.t_checked = tsc();

    /* ---- memory ---- */
    if (s1_lazy_active) {
        s1_lazy_active = false; /* restore over a guest that was itself being restored lazily */
    }
    if (mode == S1_RESTORE_EAGER) {
        for (uint64_t c = 0; c < nr_chunks; c++) {
            const struct s1_chunk *e = &ct[c];
            if (!verify_chunk(snap, e, c)) {
                return false;
            }
            if (fresh && !e->nr_pages) {
                continue; /* a fresh VM's RAM is zero (frames are cleared when created) */
            }
            for (uint64_t i = 0; i < S1_PAGES_PER_CHUNK; i++) {
                load_page(snap, e, c * S1_PAGES_PER_CHUNK + i, !fresh);
            }
            s1_stats.pages_loaded_eager += e->nr_pages;
        }
        if (npt_nr_mapped() != nr_pages && !npt_map_all()) {
            return false;
        }
    } else {
        if (npt_nr_mapped()) {
            /* every VCPU is parked; the kernel invalidates the EPT on every core */
            uint64_t t0 = tsc();
            if (!npt_unmap_all()) {
                return false;
            }
            s1_stats.prep_unmap_us = us(tsc() - t0);
        }
        memcpy(lazy_chunks, ct, nr_chunks * sizeof(struct s1_chunk));
        memset(chunk_verified, 0, sizeof(chunk_verified));
        lazy_snap = snap;
        s1_lazy_active = true;
    }
    s1_stats.t_ram = tsc();

    /* ---- device models, local APICs, time, SMP state (the registers: s3_restore_vcpu) ---- */
    if (!pci_state_restore(&pci_st) || !ioapic_state_restore(&ioapic_st) || !hpet_state_restore(&hpet_st)
        || !cmos_state_restore(&cmos_st) || !acpi_pm_state_restore(&acpi_st) || !mtrr_state_restore(&mtrr_st)) {
        LOG_VMM_ERR("S1: a device model refused the snapshot state\n");
        return false;
    }
    for (size_t v = 0; v < num_vcpus; v++) {
#if defined(S3_MUTANT_NO_LAPIC)
        if (v == num_vcpus - 1) {
            LOG_VMM("UNO_S1 MUTANT: local APIC of VCPU %lu not restored\n", v);
            continue;
        }
#endif
        if (!lapic_state_restore_of(v, &lapic_st[v].lapic)) {
            LOG_VMM_ERR("S3: local APIC %lu refused the snapshot state\n", v);
            return false;
        }
    }
    for (int i = 0; i < 3; i++) {
        virtio_from_rec(devs.virtio[i], &virtio_st[i]);
    }
    LOG_VMM("UNO_S5 TSC guest %lu Hz, host %lu Hz: ratio 0x%lx / 2^%u%s\n", h->tsc_hz, guest_time_host_tsc_hz(),
            tsc_ratio ? tsc_ratio : 1ull << S1_TSC_RATIO_FRAC, S1_TSC_RATIO_FRAC, tsc_ratio ? " (TSC scaling)" : "");
    tsc_ratio_new = tsc_ratio;
    /* uno-vmm S5: guest TSC = scaled host TSC + offset from here on (the offset below is computed with it) */
    guest_time_set_tsc_ratio(tsc_ratio ? tsc_ratio : 1ull << S1_TSC_RATIO_FRAC, S1_TSC_RATIO_FRAC);
    if (!guest_time_state_restore(&time_st)) {
        return false;
    }
#if defined(S3_MUTANT_NO_SMP)
    LOG_VMM("UNO_S1 MUTANT: SMP state of the VCPUs not restored\n");
#else
    for (size_t v = 0; v < num_vcpus; v++) {
        struct x86_vcpu *c = &x86_vcpus[v];
        c->allowed = smp_st[v].allowed;
        c->wait_sipi = smp_st[v].wait_sipi;
        c->init_pending = smp_st[v].init_pending;
        c->nmi_pending = smp_st[v].nmi_pending;
        c->sipi_vector = smp_st[v].sipi_vector;
    }
#endif
    s1_stats.guest_tsc_at_restore = h->guest_tsc;
    s1_stats.t_devices = tsc();
    *seq = h->seq;
    return true;
}

bool s3_restore_vcpu(size_t v)
{
    if (v >= num_vcpus) {
        return false;
    }
    const struct s3_vcpu_smp *m = &smp_st[v];
#if defined(S3_MUTANT_NO_SMP)
    struct s3_vcpu_smp now = { .has_vmx = 1, .wait_sipi = x86_vcpus[v].wait_sipi, .is_on = !x86_vcpus[v].wait_sipi };
    m = &now;
#endif
    struct microkit_x86_vcpu_state *e = x86_vcpu_entry();
    if (m->has_vmx) {
#if defined(S3_MUTANT_LOST_VCPU)
        if (v == num_vcpus - 1) {
            LOG_VMM("UNO_S1 MUTANT: registers of VCPU %lu not restored\n", v);
            microkit_vcpu_x86_on();
        } else
#endif
        if (!vmx_vcpu_restore(&vcpu_snap[v])) {
            LOG_VMM_ERR("S3: VCPU %lu: the kernel refused its state\n", v);
            return false;
        }
        if (m->wait_sipi) {
            /* its state as INIT left it; the next SIPI starts it */
            vmx_vcpu_restore_halted(false);
            e->is_on = seL4_False;
            e->irq_info = 0;
        } else {
            vmx_vcpu_restore_halted(m->halted);
            if (!m->is_on) {
                e->is_on = seL4_False;
            }
        }
    } else {
        /* waits for a SIPI: vcpu_set_up_sipi_state() gives it its registers then */
        vmx_vcpu_restore_halted(false);
        e->is_on = seL4_False;
        e->irq_info = 0;
    }
    /* uno-vmm S5: the TSC ratio of this host for the snapshot's guest (s3_restore), on every VCPU */
#if defined(S5_MUTANT_NO_TSC_RATIO) /* test only (make s5-svm): the VMM scales, the kernel is not told */
    LOG_VMM("UNO_S1 MUTANT: TSC ratio not written into the VCPU\n");
#else
    if (!s1_tsc_ratio_write(vcpu_cap(v), tsc_ratio_new, &tsc_ratio_cur[v])) {
        return false;
    }
#endif
    /* the guest's TSC continues from the snapshot on every VCPU: the offset of this host (TSC
     * offsetting is on from the start, libvmm s2/0001); a VCPU started later by a SIPI keeps it */
#if defined(S3_MUTANT_TSC_ONE)
    if (v == num_vcpus - 1) {
        LOG_VMM("UNO_S1 MUTANT: TSC offset of VCPU %lu not written\n", v);
    } else
#endif
    {
        seL4_X86_VCPU_WriteVMCS_t w = seL4_X86_VCPU_WriteVMCS(vcpu_cap(v), VMX_CONTROL_TSC_OFFSET,
                                                              (uint64_t)guest_time_tsc_offset());
        if (w.error != seL4_NoError) {
            LOG_VMM_ERR("S3: the kernel refuses the TSC offset of VCPU %lu (%d): needs KernelX86VTXSnapshot\n", v,
                        (int)w.error);
            return false;
        }
    }
#if defined(S3_MUTANT_DL_NO_TSC_OFFSET)
    if (v == 0) {
        /* the change is in libvmm (LIBVMM_MUTANT_VMX_DEADLINE_NO_TSC_OFFSET) */
        LOG_VMM("UNO_S1 MUTANT: the deadline on VMEnter is the guest's TSC, not the host's\n");
    }
#endif
    /* the timer again from the guest's timeouts (the PIN and exit controls of the snapshot may say
     * "timer on" for a deadline of the old host); several VCPUs: the thread arms its own before
     * its next VMEnter */
    guest_time_maintenance();
    return true;
}

/* ---------------------------------------------------------------- lazy ---------------------- */

static uint64_t pages_raced; /* EPT violations on a page another VCPU loaded meanwhile (s1_lazy_npf) */

static bool lazy_load(uint64_t page)
{
    uint64_t c = page / S1_PAGES_PER_CHUNK;
    const struct s1_chunk *e = &lazy_chunks[c];
    if (!chunk_verified[c]) {
        if (!verify_chunk(lazy_snap, e, c)) {
            /* damaged snapshot data: the guest must not run on it */
            LOG_VMM_ERR("UNO_S1 RESTORE FAILED: the guest touched damaged chunk %lu, it is stopped\n", c);
            s1_dead = true;
            s1_lazy_active = false;
            /* every VCPU stops (with one VCPU: this one) */
            if (vmm_vcpu_self() < num_vcpus) {
                microkit_vcpu_x86_off();
            }
            if (num_vcpus > 1 && !vmm_smp_pausing()) {
                vmm_smp_pause_all(NULL, NULL);
            }
            return false;
        }
        chunk_verified[c] = 1;
    }
    load_page(lazy_snap, e, page, true);
    if (!npt_map(page)) {
        LOG_VMM_ERR("S1: lazy: cannot map page %lu\n", page);
        return false;
    }
    if (npt_nr_mapped() == nr_pages) {
        s1_lazy_active = false;
        LOG_VMM("UNO_S1 lazy: all %lu pages loaded (%lu by guest faults, %lu by VMM accesses; %lu faults of a VCPU "
                "on a page another one had just loaded)\n", nr_pages, s1_stats.pages_faulted, s1_stats.pages_touched,
                pages_raced);
    }
    return true;
}

bool s1_lazy_npf(uint64_t gpa, uint64_t exitinfo1)
{
    if (gpa < ram_gpa || gpa >= ram_gpa + ram_size) {
        return false;
    }
    uint64_t page = (gpa - ram_gpa) / S1_PAGE_SIZE;
    if (npt_is_mapped(page)) {
        /* S3, several VCPUs: another VCPU loaded and mapped this page (or the last one) between this
         * VCPU's EPT violation and its handling (they wait for the VMM lock in turn): enter the guest
         * again. A fault that repeats on a mapped page is a real one: not ours. */
        static uint64_t again_gpa[VMM_VCPU_SLOTS], again_n[VMM_VCPU_SLOTS];
        size_t self = vmm_vcpu_self();
        if (num_vcpus > 1 && self < VMM_VCPU_SLOTS) {
            again_n[self] = again_gpa[self] == (gpa & ~0xfffull) ? again_n[self] + 1 : 1;
            again_gpa[self] = gpa & ~0xfffull;
            if (again_n[self] <= 4) {
                pages_raced++;
                return true;
            }
        }
        return false;
    }
    if (!s1_lazy_active) {
        return false;
    }
    s1_stats.pages_faulted++;
    lazy_load(page);
    return true; /* loaded and mapped, or the guest is stopped (s1_dead): either way not MMIO */
}

void s1_lazy_touch(uint64_t gpa, uint64_t size)
{
    if (size == 0 || gpa < ram_gpa || !s1_lazy_active) {
        return;
    }
    uint64_t first = (gpa - ram_gpa) / S1_PAGE_SIZE;
    uint64_t last = (gpa + size - 1 - ram_gpa) / S1_PAGE_SIZE;
    for (uint64_t p = first; p <= last && p < nr_pages && s1_lazy_active; p++) {
        if (!npt_is_mapped(p)) {
            s1_stats.pages_touched++;
            lazy_load(p);
        }
    }
}

void s1_lazy_finish(void)
{
    uint64_t n = 0;
    uint64_t t0 = tsc();
    for (uint64_t p = 0; p < nr_pages && s1_lazy_active; p++) {
        if (!npt_is_mapped(p)) {
            n++;
            lazy_load(p);
        }
    }
    LOG_VMM("UNO_S1 lazy: loaded the remaining %lu pages in %lu us (%lu by guest faults, %lu by VMM accesses "
            "before)\n", n, us(tsc() - t0), s1_stats.pages_faulted, s1_stats.pages_touched);
}

/* ---------------------------------------------------------------- destroy (test) ------------ */

void s3_destroy(void)
{
    if (s1_lazy_active) {
        s1_lazy_active = false;
    }
    /* RAM: a pattern, so that a page the restore forgets is visible, not silently zero */
    uint64_t *p = (uint64_t *)ram_vaddr;
    for (uint64_t i = 0; i < ram_size / 8; i++) {
        p[i] = 0xdeadbeefdeadbeefull;
    }
    /* local APICs: register pages poisoned but for the APIC ID, no timer pending */
    for (size_t v = 0; v < num_vcpus; v++) {
        struct s1_lapic_state l;
        memset(&l, 0xa5, sizeof(l));
        *(uint32_t *)((char *)l.regs + 0x20) = (uint32_t)v << 24; /* REG_LAPIC_ID */
        l.timeout_valid = 0;
        lapic_state_restore_of(v, &l);
    }
    struct s1_ioapic_state io;
    memset(&io, 0xa5, sizeof(io));
    ioapic_state_restore(&io);
    for (int i = 0; i < 3; i++) {
        struct virtio_device *dev = devs.virtio[i];
        uint32_t id = dev->regs.device_id, vendor = dev->regs.vendor_id;
        memset(&dev->regs, 0xa5, sizeof(dev->regs));
        dev->regs.device_id = id;
        dev->regs.vendor_id = vendor;
        dev->features_happy = false;
        for (size_t q = 0; q < dev->num_vqs; q++) {
            dev->vqs[q].ready = false;
            dev->vqs[q].last_idx = 0xa5a5;
        }
    }
    struct s1_guest_time_state t;
    if (guest_time_state_save(&t)) {
        memset(t.timeouts, 0, sizeof(t.timeouts));
        t.guest_tsc ^= 0x123456789ull << 20;
        guest_time_state_restore(&t);
    }
    /* SMP state: the opposite of what it is (VCPU 0 always runs) */
    for (size_t v = 1; v < num_vcpus; v++) {
        struct x86_vcpu *c = &x86_vcpus[v];
        c->wait_sipi = !c->wait_sipi;
        c->allowed = !c->allowed;
        c->init_pending = false;
        c->sipi_vector = -1;
        c->nmi_pending = false;
    }
}

void s3_destroy_vcpu(size_t v)
{
    /* VCPU: every VMCS field of the snapshot, the GPRs, the FPU image, CR2, the MSRs and the VMEnter
     * state are overwritten (values need not be valid, the guest does not run before the restore;
     * what the kernel refuses stays as it was). The TSC offset is poisoned as well. */
    static struct vmx_vcpu_snapshot vs[GUEST_MAX_NUM_VCPUS];
    struct vmx_vcpu_snapshot *s = &vs[v];
    seL4_CPtr cap = vcpu_cap(v);
    if (vmx_vcpu_save(s)) {
        for (int i = 0; i < VMX_SNAPSHOT_NUM_FIELDS; i++) {
            seL4_X86_VCPU_WriteVMCS(cap, vmx_snapshot_fields[i], s->vmcs[i] ^ 0x5a5a5a5a5a5a5a5bull);
        }
        seL4_X86_VCPU_WriteVMCS(cap, VMX_CONTROL_TSC_OFFSET, 0x1234567890ull + v);
        seL4_VCPUContext junk;
        for (size_t i = 0; i < sizeof(junk) / 8; i++) {
            ((uint64_t *)&junk)[i] = ~((uint64_t *)&s->gprs)[i];
        }
        microkit_vcpu_x86_write_regs(v, &junk);
        for (int c = 0; c < VMX_SNAPSHOT_FPU_WORDS / VMX_SNAPSHOT_FPU_CHUNK_WORDS; c++) {
            uint64_t w[VMX_SNAPSHOT_FPU_CHUNK_WORDS];
            for (int i = 0; i < VMX_SNAPSHOT_FPU_CHUNK_WORDS; i++) {
                int idx = c * VMX_SNAPSHOT_FPU_CHUNK_WORDS + i;
                w[i] = s->fpu[idx];
                if (idx < 52 && idx != 3) {
                    w[i] = ~w[i];
                } else if (idx == 3) {
                    w[i] ^= 0xe000; /* MXCSR: flush-to-zero and the rounding mode */
                }
            }
            seL4_X86_VCPU_WriteFPU(cap, c, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
        }
        seL4_X86_VCPU_WriteCR2(cap, ~s->cr2);
        seL4_X86_VCPU_WriteMSR(cap, 0xc0000102, s->kernel_gs_base ^ 0x5a5a5a5a000ull);
        seL4_X86_VCPU_WriteMSR(cap, 0xc0000082, s->lstar ^ 0x5a5a5a5a000ull);
        struct microkit_x86_vcpu_state *e = x86_vcpu_entry();
        e->rip = ~s->rip;
        e->irq_info = 0;
    }
    vmx_vcpu_restore_halted(!vmx_vcpu_is_halted_of(v));
    microkit_vcpu_x86_off();
}

/* ---------------------------------------------------------------- wake timing --------------- */

static bool waiting_first_net;
static uint32_t net_tail_at_resume;

void s1_mark_resumed(uint32_t console_tx_tail, uint32_t net_tx_tail)
{
    s1_stats.t_resumed = tsc();
    tx_tail_at_resume = console_tx_tail;
    net_tail_at_resume = net_tx_tail;
    waiting_first_output = waiting_first_net = true;
}

void s1_after_event(uint32_t console_tx_tail, uint32_t net_tx_tail)
{
    if (waiting_first_output && console_tx_tail != tx_tail_at_resume) {
        waiting_first_output = false;
        s1_stats.t_first_output = tsc();
        s1_stats.pages_faulted_at_output = s1_stats.pages_faulted;
        s1_stats.pages_touched_at_output = s1_stats.pages_touched;
        LOG_VMM("UNO_S1 first guest output %lu us after resume, %lu us after the restore started; pages loaded on "
                "demand so far: %lu (%lu guest faults + %lu VMM accesses)\n",
                us(s1_stats.t_first_output - s1_stats.t_resumed), us(s1_stats.t_first_output - s1_stats.t_restore_start),
                s1_stats.pages_faulted + s1_stats.pages_touched, s1_stats.pages_faulted, s1_stats.pages_touched);
    }
    if (waiting_first_net && net_tx_tail != net_tail_at_resume) {
        waiting_first_net = false;
        s1_stats.t_first_net = tsc();
        s1_stats.pages_at_net = s1_stats.pages_faulted + s1_stats.pages_touched;
        LOG_VMM("UNO_S1 first guest network packet %lu us after resume, %lu us after the restore started; pages "
                "loaded on demand so far: %lu\n", us(s1_stats.t_first_net - s1_stats.t_resumed),
                us(s1_stats.t_first_net - s1_stats.t_restore_start), s1_stats.pages_at_net);
    }
}

void s1_print_stats(const char *what)
{
    struct s1_stats *s = &s1_stats;
    if (!strcmp(what, "save")) {
        LOG_VMM("UNO_S1 saved: state %lu us, pages %lu us (%lu of %lu stored, %lu KiB), total %lu us\n",
                us(s->t_state - s->t_save_start), us(s->t_pages - s->t_state), s->save_pages_stored, nr_pages,
                s->save_bytes / 1024, us(s->t_save_end - s->t_save_start));
    } else if (!strcmp(what, "restore")) {
        LOG_VMM("UNO_S1 restored: checks %lu us, RAM %lu us (%lu pages loaded now, %lu chunks verified), "
                "devices+VCPU %lu us, total %lu us; TSC here vs guest %ld ppm; unmap before lazy %lu us\n",
                us(s->t_checked - s->t_restore_start), us(s->t_ram - s->t_checked), s->pages_loaded_eager,
                s->chunks_verified, us(s->t_devices - s->t_ram), us(s->t_devices - s->t_restore_start),
                s->tsc_hz_diff_ppm, s->prep_unmap_us);
    }
}
