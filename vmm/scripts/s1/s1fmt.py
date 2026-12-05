#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm S1: read and check a snapshot (format 1.1, s1/snapshot.h) from outside the VMM.

Usage: s1fmt.py <store file> [--offset 0x200000] [--data]   (stdlib only)
Checks the header hash, the STATE and CHUNKS section hashes, every record hash, every chunk entry;
with --data also the hash of every chunk's data (slow in pure Python: ~10 s per 100 MB).
Prints a summary; exit 1 if anything is wrong.
"""
import argparse
import struct
import sys

M = (1 << 64) - 1
PAGE = 4096
CHUNK_PAGES = 512
REC_NAMES = {1: "VCPU_SVM", 2: "LAPIC", 3: "IOAPIC", 4: "HPET", 5: "CMOS", 6: "ACPI_PM", 7: "MTRR",
             8: "PCI", 9: "VIRTIO", 10: "GUEST_TIME", 11: "VCPU_VMX",  # 11: S2 (s2/snapshot.h)
             12: "VCPU_VMX_N", 13: "LAPIC_N", 14: "VCPU_SMP",  # 12-14: S3, one per VCPU (s3/snapshot.h)
             15: "VSOCK", 16: "VIRTIO_MEM"}  # 15-16: U1, the D1 devices (d1/devices.c, libvmm d1/0004)
FLAG_HOTPLUG_CHUNKS = 0x1  # U1: chunks after the RAM ones are hot-plug blocks (s1/snapshot.h)


def s1_hash(b, seed):
    """Same as s1_hash() in s1/snapshot.c (len(b) % 8 == 0)."""
    n = len(b)
    h = (seed ^ 0x9e3779b97f4a7c15 ^ ((n * 0xff51afd7ed558ccd) & M)) & M
    for (w,) in struct.iter_unpack("<Q", b):
        k = (w * 0x87c37b91114253d5) & M
        k = ((k << 31) | (k >> 33)) & M
        h ^= (k * 0x4cf5ad432745937f) & M
        h = ((((h << 27) | (h >> 37)) & M) * 5 + 0x52dce729) & M
    h ^= h >> 33
    h = (h * 0xff51afd7ed558ccd) & M
    h ^= h >> 33
    h = (h * 0xc4ceb9fe1a85ec53) & M
    h ^= h >> 33
    return h


# struct s1_header (s1/snapshot.h), little-endian, natural alignment
# 1.1 (uno-vmm S4): + CPU profile name, version, vendor, hash, XSAVE layout (8 x comp/offset/size/reserved)
HDR = struct.Struct("<8sHHIQ16s16s16s32sII" + "6I" * 10 + "QQQQQQIIIIQQQ" + "IIQQQ" * 4 + "32sIIQII" + "4I" * 8 + "Q")
VERSION_MINOR = 1
PROFILE_OFF = 568  # struct s1_header.cpu_profile
CHUNK = struct.Struct("<IIIIQQ8Q")
REC = struct.Struct("<IIIIQ")


def parse(buf, off, check_data=False):
    """Returns (info dict, list of problems)."""
    bad = []
    h = HDR.unpack_from(buf, off)
    (magic, vmaj, vmin, hsize, flags, sid, pid, arch, abi, nvcpu, devabi) = h[:11]
    cpuid = [h[11 + 6 * i: 17 + 6 * i] for i in range(10)]
    rest = h[71:]
    (xcr0, xsave, tsc_hz, guest_tsc, ram_gpa, ram_size, page_size, chunk_size, nchunks, nsec,
     pages, total, seq) = rest[:13]
    secs = [rest[13 + 5 * i: 18 + 5 * i] for i in range(4)]
    (prof, prof_ver, prof_vendor, prof_hash, nxsave) = rest[33:38]
    xsave_layout = [rest[39 + 4 * i: 42 + 4 * i] for i in range(min(nxsave, 8))]
    header_hash = rest[71]
    info = dict(version="%d.%d" % (vmaj, vmin), arch=arch.rstrip(b"\0").decode(), vmm_abi=abi.rstrip(b"\0").decode(),
                num_vcpus=nvcpu, snapshot_id=sid.hex(), parent_id=pid.hex(), tsc_hz=tsc_hz, guest_tsc=guest_tsc, ram_size=ram_size,
                chunks=nchunks, pages_stored=pages, total_size=total, seq=seq, xcr0=xcr0, xsave_bytes=xsave,
                cpuid=["%x.%x" % (c[0], c[1]) for c in cpuid],
                cpu_profile="%s v%d" % (prof.rstrip(b"\0").decode(errors="replace"), prof_ver),
                cpu_profile_hash="%016x" % prof_hash, cpu_profile_vendor={1: "Intel", 2: "AMD"}.get(prof_vendor, prof_vendor),
                xsave_layout=["%d@%d+%d" % c for c in xsave_layout])
    if magic != b"UNOS1SNP" or vmaj != 1 or hsize != PAGE:
        return info, ["no snapshot header (magic %r, version %d, header %d)" % (magic, vmaj, hsize)]
    if vmin != VERSION_MINOR:
        return info, ["format 1.%d, this reads 1.%d only" % (vmin, VERSION_MINOR)]
    page = bytearray(buf[off:off + PAGE])
    struct.pack_into("<Q", page, HDR.size - 8, 0)
    if s1_hash(bytes(page), 0) != header_hash:
        bad.append("header hash")
    ram_chunks = ram_size // chunk_size if chunk_size else 0
    info["hotplug_chunks"] = nchunks - ram_chunks if flags & FLAG_HOTPLUG_CHUNKS else 0
    if page_size != PAGE or chunk_size != CHUNK_PAGES * PAGE or nsec != 3 or (flags & ~FLAG_HOTPLUG_CHUNKS) \
            or (nchunks != ram_chunks if not flags & FLAG_HOTPLUG_CHUNKS else nchunks < ram_chunks):
        bad.append("RAM shape")
    for i, (typ, _r, soff, size, sh) in enumerate(secs[:3]):
        if typ != i + 1 or soff + size > total:
            bad.append("section %d bounds" % i)
        elif typ != 3 and s1_hash(bytes(buf[off + soff:off + soff + size]), typ) != sh:
            bad.append("section %d hash" % typ)
    # records
    st_off, st_size = secs[0][2], secs[0][3]
    p, recs = 0, []
    while p < st_size:
        typ, ver, size, _r, rh = REC.unpack_from(buf, off + st_off + p)
        padded = (size + 7) & ~7
        d = bytes(buf[off + st_off + p + REC.size: off + st_off + p + REC.size + padded])
        if s1_hash(d, typ) != rh:
            bad.append("record %s hash" % REC_NAMES.get(typ, typ))
        recs.append("%s(%d)" % (REC_NAMES.get(typ, str(typ)), size))
        p += REC.size + padded
    info["records"] = recs
    # chunks
    ch_off = secs[1][2]
    data_off, data_size = secs[2][2], secs[2][3]
    total_pages, zero_chunks = 0, 0
    for c in range(nchunks):
        fl, src, npg, _r, doff, chh, *bm = CHUNK.unpack_from(buf, off + ch_off + c * CHUNK.size)
        if sum(bin(w).count("1") for w in bm) != npg or src != 0:
            bad.append("chunk %d bitmap/source" % c)
        if npg and (doff < data_off or doff + npg * PAGE > data_off + data_size):
            bad.append("chunk %d out of DATA" % c)
        if check_data and npg and s1_hash(bytes(buf[off + doff: off + doff + npg * PAGE]), c) != chh:
            bad.append("chunk %d data hash" % c)
        total_pages += npg
        zero_chunks += npg == 0
    if total_pages != pages:
        bad.append("page count %d != header %d" % (total_pages, pages))
    info["zero_chunks"] = zero_chunks
    info["data_checked"] = check_data
    return info, bad


def header_fields(buf, off):
    """Offsets (from the snapshot start) of a few header fields, for tests that alter them."""
    return dict(version_major=8, version_minor=10, arch=56, vmm_abi=72, num_vcpus=104, cpuid1_ecx=112 + 24 * 1 + 16,
                xsave_bytes=360, tsc_hz=368, cpu_profile=PROFILE_OFF, cpu_profile_version=PROFILE_OFF + 32,
                cpu_profile_vendor=PROFILE_OFF + 36, cpu_profile_hash=PROFILE_OFF + 40, num_xsave=PROFILE_OFF + 48,
                xsave_layout=PROFILE_OFF + 56, header_hash=HDR.size - 8)


def rehash_header(buf, off):
    """Recompute the header hash after a test changed a field (buf: bytearray / writable mmap)."""
    page = bytearray(buf[off:off + PAGE])
    struct.pack_into("<Q", page, HDR.size - 8, 0)
    struct.pack_into("<Q", buf, off + HDR.size - 8, s1_hash(bytes(page), 0))


def sections(buf, off):
    """[(type, offset, size)] of the snapshot at off, and the chunk entries [(nr_pages, data_off)]."""
    h = HDR.unpack_from(buf, off)
    rest = h[71:]
    secs = [(rest[13 + 5 * i], rest[15 + 5 * i], rest[16 + 5 * i]) for i in range(3)]
    nchunks = rest[8]
    ch_off = secs[1][1]
    chunks = [CHUNK.unpack_from(buf, off + ch_off + c * CHUNK.size)[2:5:2] for c in range(nchunks)]
    return secs, chunks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("store")
    ap.add_argument("--offset", type=lambda s: int(s, 0), default=0x200000)
    ap.add_argument("--data", action="store_true")
    a = ap.parse_args()
    with open(a.store, "rb") as f:
        import mmap
        buf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        info, bad = parse(buf, a.offset, a.data)
    for k, v in info.items():
        print("%-14s %s" % (k, v))
    print("PROBLEMS: " + ("; ".join(bad) if bad else "none"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
