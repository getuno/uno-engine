#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Gap 2.1 (docs/SVM_NODE.md §3): the service VM's base rootfs without libvmm's benchmark and ACPI tools.

    trim-rootfs.py IN.cpio.gz OUT.cpio.gz

libvmm's Buildroot rootfs carries stress-ng, fio, the ACPICA tools and the PCI/USB id databases (~19 MB, ~6 MB
gzipped); the service VM uses none of them. Its image is loaded into the manager's 2 MiB chunks, so every MB of it
is taken from the pool the VMs get (stand 64's MMDS step needs 274 chunks). Entries are copied as they are (newc),
the listed paths dropped; an entry with more than one link is never dropped. Output gzip with mtime 0: the same
input gives the same bytes.
"""
import gzip
import sys

DROP = {
    "usr/bin/stress-ng", "usr/bin/fio", "usr/bin/iasl", "usr/bin/acpiexec", "usr/bin/acpibin", "usr/bin/acpisrc",
    "usr/bin/acpixtract", "usr/bin/acpihelp", "usr/bin/acpiexamples",
    "usr/share/hwdata/pci.ids", "usr/share/hwdata/usb.ids", "usr/share/pci.ids.gz",
}


def pad4(n):
    return (4 - n % 4) % 4


def main():
    src, dst = sys.argv[1], sys.argv[2]
    data = gzip.open(src, "rb").read()
    out = bytearray()
    pos = 0
    dropped = []
    while True:
        hdr = data[pos:pos + 110]
        magic = hdr[:6]
        if magic not in (b"070701", b"070702"):
            raise SystemExit("trim-rootfs: not a newc cpio at offset %d" % pos)
        f = [int(hdr[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
        nlink, fsize, namesize = f[4], f[6], f[11]
        name_end = pos + 110 + namesize
        name = data[pos + 110:name_end - 1].decode()
        data_start = name_end + pad4(110 + namesize)
        end = data_start + fsize + pad4(fsize)
        key = name[2:] if name.startswith("./") else name
        if key in DROP and nlink <= 1:
            dropped.append((key, fsize))
        else:
            out += data[pos:end]
        pos = end
        if name == "TRAILER!!!":
            break
    missing = DROP - {k for k, _ in dropped}
    if missing:
        raise SystemExit("trim-rootfs: not in the rootfs (or linked): %s" % ", ".join(sorted(missing)))
    with open(dst, "wb") as fo:
        with gzip.GzipFile(fileobj=fo, mode="wb", mtime=0, filename="") as g:
            g.write(bytes(out))
    print("trim-rootfs: dropped %d files, %d bytes: %s" % (len(dropped), sum(s for _, s in dropped),
                                                          " ".join(k for k, _ in dropped)))


if __name__ == "__main__":
    main()
