/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm S1: memory snapshots of a Linux guest on AMD SVM (docs/S1_X86_SNAPSHOT_DESIGN.md).
 *
 * File format 1.1 (little-endian, sections 4 KiB aligned; scripts/s1/s1fmt.py reads the same). 1.1 (uno-vmm
 * S4) adds the guest's CPU profile to the header (name, version, hash, XSAVE layout; s1/snapshot_profile.c,
 * docs/SNAPSHOT_CPU_PROFILE.md); 1.0 is neither written nor read any more:
 *   [header 4 KiB][STATE: records][CHUNKS: one entry per 2 MiB of guest RAM][DATA: stored pages]
 * A page is stored only if it is not all zero. The chunk entry says which pages of the chunk are
 * stored (bitmap), where their data starts and what it hashes to.
 */
#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define S1_PAGE_SIZE       0x1000ul
#define S1_CHUNK_SIZE      0x200000ul
#define S1_PAGES_PER_CHUNK (S1_CHUNK_SIZE / S1_PAGE_SIZE)
#define S1_VERSION_MAJOR   1
#define S1_VERSION_MINOR   1
/* uno-vmm U1 (docs/U1_UNIFIED_VMM.md, -DUNO_U1): another VMM ABI, its snapshots and S1's do not mix */
#if defined(UNO_U1) && !defined(S1_VMM_ABI)
#define S1_VMM_ABI         "uno-vmm u1 svm 1"
#endif
#ifndef S1_VMM_ABI
#define S1_VMM_ABI         "uno-vmm s1 v5a-svm 1"
#endif

enum s1_section_type { S1_SEC_STATE = 1, S1_SEC_CHUNKS = 2, S1_SEC_DATA = 3 };

struct s1_section {
    uint32_t type;
    uint32_t reserved;
    uint64_t offset; /* from the start of the snapshot */
    uint64_t size;
    uint64_t hash;   /* of the section bytes; DATA: 0 (each chunk carries its own hash) */
};

#define S1_NUM_CPUID 10
struct s1_cpuid {
    uint32_t leaf, subleaf;
    uint32_t eax, ebx, ecx, edx;
};

/* 1.1: one XSAVE state component of the guest (CPUID 0xD.<comp> of its profile; 0 and 1, x87 and SSE,
 * in the legacy area) */
#define S1_MAX_XSAVE 8
struct s1_xsave_comp {
    uint32_t comp, offset, size, reserved;
};

struct s1_header {
    char magic[8];                 /* "UNOS1SNP" */
    uint16_t version_major, version_minor;
    uint32_t header_size;          /* 4096 */
    uint64_t flags;                /* S1_FLAG_* (U1: hot-plug chunks after the RAM chunks) */
    uint8_t snapshot_id[16];
    uint8_t parent_id[16];         /* all zero: a full snapshot (deltas: later) */
    char arch[16];                 /* "x86_64-svm" */
    char vmm_abi[32];              /* S1_VMM_ABI */
    uint32_t num_vcpus;
    uint32_t dev_abi;              /* S1_DEV_ABI_VERSION of libvmm's device state */
    struct s1_cpuid cpuid[S1_NUM_CPUID]; /* what the guest's virtual CPU reports */
    uint64_t xcr0, xsave_bytes;
    uint64_t tsc_hz;               /* guest TSC frequency */
    uint64_t guest_tsc;            /* guest TSC at the snapshot */
    uint64_t ram_gpa, ram_size;
    uint32_t page_size, chunk_size;
    uint32_t num_chunks, num_sections;
    uint64_t pages_stored;
    uint64_t total_size;           /* header + all sections */
    uint64_t seq;                  /* how many snapshots this guest's lineage has taken */
    struct s1_section sections[4];
    /* 1.1: the guest's CPU profile (cpuprof/profiles; the restore refuses another one or a host that
     * does not cover it: CPU_PROFILE_UNSUPPORTED) */
    char cpu_profile[32];          /* name, NUL padded */
    uint32_t cpu_profile_version;
    uint32_t cpu_profile_vendor;   /* hosts it is for: 1 Intel, 2 AMD */
    uint64_t cpu_profile_hash;     /* cpu_profile_hash(): s1_hash of the profile's binary form */
    uint32_t num_xsave, reserved_xsave;
    struct s1_xsave_comp xsave_layout[S1_MAX_XSAVE];
    uint64_t header_hash;          /* of the 4 KiB header with this field zero */
};

/* header flags (uno-vmm U1): the chunk table has, after the num_chunks of RAM (ram_size / chunk_size), one chunk per
 * block of the hot-plug region (virtio-mem, d1/memplug.h: a block is one chunk of 2 MiB); a block that was not plugged
 * at the snapshot is a zero chunk. Which blocks are plugged is in the VIRTIO_MEM record. */
#define S1_FLAG_HOTPLUG_CHUNKS 0x1
/* uno-vmm gap 5.1 step 5 (docs/SNAP_CELL_51.md, FORK): the state alone, no RAM — every chunk is a zero chunk, and the RAM
 * is the source's, shared read-only with the VM restored from it (s1_save_state, S1_RESTORE_SHARED). A reader that does
 * not know the flag refuses the snapshot (check_header: flags must be what it expects), so the format stays 1.1. */
#define S1_FLAG_SHARED_RAM 0x2

/* chunk flags */
#define S1_CHUNK_ZERO        0x1   /* no stored page */
#define S1_CHUNK_FROM_PARENT 0x2   /* reserved for deltas: data is in the parent snapshot */

struct s1_chunk {
    uint32_t flags;
    uint32_t source;               /* 0: this snapshot (other values reserved) */
    uint32_t nr_pages;             /* stored pages */
    uint32_t reserved;
    uint64_t data_off;             /* from the start of the snapshot */
    uint64_t hash;                 /* of the stored pages, in order */
    uint64_t bitmap[S1_PAGES_PER_CHUNK / 64];
};

enum s1_rec_type {
    S1_REC_VCPU_SVM = 1,
    S1_REC_LAPIC = 2,
    S1_REC_IOAPIC = 3,
    S1_REC_HPET = 4,
    S1_REC_CMOS = 5,
    S1_REC_ACPI_PM = 6,
    S1_REC_MTRR = 7,
    S1_REC_PCI = 8,
    S1_REC_VIRTIO = 9,
    S1_REC_GUEST_TIME = 10,
    /* 11-14: S2/S3 (s2/snapshot.h, s3/snapshot.h; scripts/s1/s1fmt.py) */
    /* uno-vmm U1: records of the D1 devices (libvmm d1/0004: struct d1_vsock_state, struct d1_vmem_state), added
     * by the client as s1_ext_rec (d1_snapshot_records()) */
    S1_REC_VSOCK = 15,
    S1_REC_VIRTIO_MEM = 16,
};

struct s1_rec {
    uint32_t type;
    uint32_t version;
    uint32_t size;                 /* of the data after this header (padded to 8 in the file) */
    uint32_t reserved;
    uint64_t hash;                 /* of the data */
};

#define S1_VIRTIO_MAX_VQS 4
struct s1_virtio_vq {
    uint64_t desc, avail, used;
    uint32_t num;
    uint16_t last_idx;
    uint8_t ready;
    uint8_t reserved;
};
struct s1_virtio {
    uint32_t index;                /* 0 console, 1 blk, 2 net */
    uint32_t device_id, vendor_id;
    uint32_t device_features_sel, driver_features, driver_features_sel;
    uint32_t queue_sel, queue_notify, interrupt_status, status, config_generation;
    uint32_t config_msix_vector;
    uint32_t features_happy;
    uint32_t num_vqs;
    struct s1_virtio_vq vq[S1_VIRTIO_MAX_VQS];
};

/* VCPU record: counts, then field ids (u16, padded to 8 bytes), VMCB values, GPRs, the rest */
struct s1_vcpu_svm_hdr {
    uint32_t num_fields;           /* VMCB fields, (id, value) */
    uint32_t gpr_words;
    uint32_t fpu_words;            /* XSAVE image of the kernel, 64-bit words */
    uint32_t reserved;
    uint64_t rip, intercepts, eventinj, xcr0, int_ctl_vmm, halted;
    uint64_t dr[4];
};

uint64_t s1_hash(const void *p, size_t n, uint64_t seed);

/* ---- uno-vmm CELLALL (docs/CELL_VMM_ALL.md, -DS1_SMP): a guest with several VCPUs on AMD SVM (X2 tree) ----
 * Instead of records 1 and 2: per VCPU one record 12 (S1_REC_VCPU_SVM's layout; s1_vcpu_svm_hdr.reserved = the
 * VCPU's number; also a VCPU waiting for a SIPI), 13 (struct s1_lapic_rec) and 14 (struct s1_vcpu_smp) - the
 * numbers and the last two layouts as S3's VMX records (s3/snapshot.h), so scripts/s1/s1fmt.py walks them; the
 * header's num_vcpus = the guest's VCPUs ("possible"), the VMM ABI string of the build (S1_VMM_ABI). */
#define S1_REC_VCPU_SVM_SMP 12
#define S1_REC_LAPIC_SMP 13
#define S1_REC_VCPU_SMP 14
#ifndef S1_SMP_MAX_VCPUS
#define S1_SMP_MAX_VCPUS 8
#endif

/* record 13: u32 index, u32 reserved, then struct s1_lapic_state of libvmm (snapshot.c: struct s1_lapic_rec) */

struct s1_vcpu_smp {
    uint32_t index;
    uint8_t allowed;       /* the guest may start it (uno-ctl SET_VCPUS) */
    uint8_t wait_sipi;     /* after reset or INIT: only a SIPI starts it */
    uint8_t init_pending;  /* INIT / SIPI / NMI sent by another VCPU, not yet taken */
    uint8_t nmi_pending;
    int32_t sipi_vector;   /* -1: none */
    uint8_t is_on;         /* enters the guest (started and not halted) */
    uint8_t halted;        /* HLT exit: waits for an interrupt */
    uint8_t has_vcpu;      /* its record 12 is in the snapshot (0: dormant - not allowed, waiting for a SIPI, never run) */
    uint8_t reserved0;
    uint64_t reserved[2];
};

/* ---- VMM side (s1/snapshot.c) ---- */

/* S1_RESTORE_SHARED (gap 5.1 step 5): a state-only snapshot (S1_FLAG_SHARED_RAM) into a fresh VMM whose RAM is
 * already the source's, mapped read-only by the manager: nothing of RAM is loaded; any other mode refuses such a
 * snapshot, and this mode refuses any other. */
enum s1_restore_mode { S1_RESTORE_EAGER = 1, S1_RESTORE_LAZY = 2, S1_RESTORE_SHARED = 3 };

/* uno-vmm U1: a state record of the client's (the VMM's) own: `size` bytes at `buf` (scratch the client owns);
 * save() fills buf before the record is written, restore() applies buf after the virtio registers (and before
 * the hot-plug chunks are loaded); restore() false refuses the snapshot. Type: S1_REC_* >= 15. */
struct s1_ext_rec {
    uint32_t type;
    uint32_t size;
    void *buf;
    bool (*save)(void *buf);
    bool (*restore)(const void *buf);
};
#define S1_MAX_VIRTIO 8
#define S1_MAX_EXT 4

/* uno-vmm U1: the hot-plug region (virtio-mem, d1/memplug.h): blocks of S1_CHUNK_SIZE at gpa, reachable by the
 * VMM at vaddr; plugged(b) says whether block b is mapped into the guest right now (save: only plugged blocks are
 * stored; restore: the VIRTIO_MEM record's restore() plugs the blocks first, then their pages are loaded). */
struct s1_hotplug {
    uintptr_t vaddr;
    uint64_t gpa;
    uint32_t nr_blocks;              /* 0: no region */
    bool (*plugged)(uint32_t block);
};

struct s1_vmm_devices {
    struct virtio_device *virtio[S1_MAX_VIRTIO]; /* 0 console, 1 blk, 2 net, then (U1) vsock, mem, rng; NULL: end */
    void *blk;                       /* struct virtio_blk_device *, for the in-flight check */
    struct s1_ext_rec ext[S1_MAX_EXT];           /* type 0: end */
    struct s1_hotplug hotplug;
};

struct s1_stats {
    uint64_t hz;
    /* save */
    uint64_t t_save_start, t_state, t_pages, t_save_end;
    uint64_t save_pages_stored, save_bytes, save_guest_tsc;
    /* restore */
    uint64_t t_restore_start, t_checked, t_ram, t_devices, t_resumed, t_first_output, t_first_net;
    uint64_t pages_loaded_eager, pages_faulted, pages_touched, chunks_verified;
    uint64_t hotplug_pages_loaded;   /* U1: pages of hot-plug blocks loaded at this restore */
    uint64_t pages_faulted_at_output, pages_touched_at_output, pages_at_net;
    uint64_t prep_unmap_us;
    int64_t tsc_hz_diff_ppm;
    uint64_t guest_tsc_at_restore;
};
extern struct s1_stats s1_stats;
extern bool s1_lazy_active;
/* A lazily restored guest touched damaged snapshot data: it is stopped for good. */
extern bool s1_dead;

/* RAM of the guest as the VMM sees it (also mapped into the VM by npt.c), and the store. */
void s1_init(const struct s1_vmm_devices *devs, uintptr_t ram_vaddr, uint64_t ram_gpa, uint64_t ram_size,
             uintptr_t store_vaddr, uint64_t store_size);
/* CPU fingerprint of this VMM's virtual CPU: call once in init(), before the guest runs. */
void s1_take_cpu_profile(void);
/* No block request of the guest is in flight (the snapshot does not hold sDDF state). */
bool s1_quiescent(void);
/* Snapshot into the store at `off`. VCPU stopped, no exit being handled. */
bool s1_save(uint64_t off, uint64_t max_size, uint64_t seq);
/* gap 5.1 step 5: the same without RAM (S1_FLAG_SHARED_RAM): for a FORK, whose child gets the RAM shared. Refused
 * with plugged hot-plug blocks (their contents would be lost). */
bool s1_save_state(uint64_t off, uint64_t max_size, uint64_t seq);
/* Restore from the store at `off`: into a fresh VMM (fresh = true) or over the running guest. */
bool s1_restore(uint64_t off, uint64_t max_size, enum s1_restore_mode mode, bool fresh, uint64_t *seq);
#if defined(S1_SMP)
/* CELLALL, several VCPUs (x86_num_vcpus; one works the same, on the PD's thread). Save: on the thread of VCPU v,
 * parked (vmm_smp_pause_all's on_parked), lock held: its registers into the VMM's memory; s1_save() then needs every
 * VCPU saved since the last resume. Restore: s1_restore() puts back RAM, devices, local APICs, time and the SMP state
 * of every VCPU, every VCPU parked or not started yet; then each VCPU's thread calls s1_smp_restore_vcpu() (its
 * registers, halted state, TSC ratio and offset), e.g. through vmm_smp_each_parked(). */
bool s1_smp_save_vcpu(size_t v);
bool s1_smp_restore_vcpu(size_t v);
/* the guest ran since its VCPUs were saved: s1_save() refuses until they are saved again */
void s1_smp_forget_vcpus(void);
/* A dormant VCPU (vmm_vcpu_dormant(): offline, its thread gets no budget) is not saved on its thread: the snapshot
 * has no registers for it (has_vcpu 0), and its RESTORE leaves it as after INIT. Call on the thread of VCPU v right
 * before it enters the guest: the TSC offset after a SIPI, the TSC ratio of a VCPU restored dormant. */
void s1_smp_vcpu_enters(size_t v);
#endif
/* Destroy the guest (test): poison RAM, VCPU and device state. */
void s1_destroy(void);
/* I1: the restored guest's virtio-net gets a new MAC (after s1_restore, before the devices are kicked);
 * false: no network device. Written 21.10.2026 without a stand (CLONE_IDENTITY §9). */
bool s1_set_guest_mac(const uint8_t mac[6]);
/* Lazy restore: a guest nested page fault / a VMM access to guest RAM. */
bool s1_lazy_npf(uint64_t gpa, uint64_t exitinfo1);
void s1_lazy_touch(uint64_t gpa, uint64_t size);
void s1_lazy_finish(void);
/* U1: the lazily restored guest is reset (reboot/power-off) before every page came: the snapshot is no source any
 * more; RAM (zeroed by the caller) is mapped as it is. */
bool s1_lazy_abandon(void);
/* After every exit / notification: the guest's first console output and first network packet
 * after a resume (tails of the sDDF transmit queues). */
void s1_after_event(uint32_t console_tx_tail, uint32_t net_tx_tail);
void s1_mark_resumed(uint32_t console_tx_tail, uint32_t net_tx_tail);
void s1_print_stats(const char *what);
