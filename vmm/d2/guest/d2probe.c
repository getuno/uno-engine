/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm D2: guest-side probe of the VM generation ID (d2/vmgenid.h), in the guest's /root.
 * Static, no libraries but libc. Every result is one line with a D2... key (scripts/d2/d2_run.py).
 *
 *   d2probe addr          the ID's guest-physical address, as the DSDT's ADDR method reads it
 *                         (I/O ports 0x618/0x61C)              -> D2ADDR 0x<gpa>
 *   d2probe guid [gpa]    the 16 bytes at gpa (default: addr), read through /dev/mem
 *                                                              -> D2GUID <32 hex>
 *   d2probe rand [n]      n (default 32) bytes of /dev/urandom -> D2RAND <hex>
 *                         and, read from /dev/kmsg in this process just BEFORE the random bytes (no fork
 *                         in between), how many VM-fork reseeds the kernel had logged
 *                                                              -> D2RESEEDS_BEFORE <n>
 *   d2probe poke          the guest writes to the ADDR ports; the address must not change
 *                                                              -> D2POKE before=0x.. after=0x.. OK|MOVED
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/io.h>
#include <unistd.h>

#define PORT 0x618

static uint64_t read_addr(void)
{
    if (ioperm(PORT, 8, 1) != 0) {
        perror("ioperm");
        exit(2);
    }
    uint64_t lo = inl(PORT), hi = inl(PORT + 4);
    return lo | (hi << 32);
}

/* "crng reseeded due to virtual machine fork" lines in the kernel log so far (-1: no /dev/kmsg) */
static int vmfork_reseeds(void)
{
    int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        return -1;
    }
    static char rec[8192];
    int n = 0;
    for (;;) {
        ssize_t r = read(fd, rec, sizeof(rec) - 1);
        if (r < 0) {
            if (errno == EPIPE) { /* a record was overwritten: go on with the next */
                continue;
            }
            break; /* EAGAIN: the end */
        }
        rec[r] = 0;
        if (strstr(rec, "crng reseeded due to virtual machine fork")) {
            n++;
        }
    }
    close(fd);
    return n;
}

static void print_hex(const char *key, const uint8_t *b, size_t n)
{
    printf("%s ", key);
    for (size_t i = 0; i < n; i++) {
        printf("%02x", b[i]);
    }
    printf("\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: d2probe addr|guid [gpa]|rand [n]|poke\n");
        return 2;
    }
    if (!strcmp(argv[1], "addr")) {
        printf("D2ADDR 0x%llx\n", (unsigned long long)read_addr());
        return 0;
    }
    if (!strcmp(argv[1], "guid")) {
        uint64_t gpa = argc > 2 ? strtoull(argv[2], NULL, 0) : read_addr();
        uint8_t b[16];
        int fd = open("/dev/mem", O_RDONLY | O_SYNC);
        if (fd < 0 || pread(fd, b, sizeof(b), (off_t)gpa) != (ssize_t)sizeof(b)) {
            perror("/dev/mem");
            return 1;
        }
        close(fd);
        print_hex("D2GUID", b, sizeof(b));
        return 0;
    }
    if (!strcmp(argv[1], "rand")) {
        size_t n = argc > 2 ? strtoul(argv[2], NULL, 0) : 32;
        if (n == 0 || n > 4096) {
            return 2;
        }
        uint8_t b[4096];
        int before = vmfork_reseeds();
        int fd = open("/dev/urandom", O_RDONLY);
        if (fd < 0 || read(fd, b, n) != (ssize_t)n) {
            perror("/dev/urandom");
            return 1;
        }
        close(fd);
        print_hex("D2RAND", b, n);
        printf("D2RESEEDS_BEFORE %d\n", before);
        return 0;
    }
    if (!strcmp(argv[1], "poke")) {
        uint64_t before = read_addr();
        outl(0x12345000, PORT);
        outl(0x0, PORT + 4);
        outb(0xff, PORT + 1);
        uint64_t after = read_addr();
        printf("D2POKE before=0x%llx after=0x%llx %s\n", (unsigned long long)before, (unsigned long long)after,
               before == after ? "OK" : "MOVED");
        return before == after ? 0 : 1;
    }
    fprintf(stderr, "d2probe: unknown command %s\n", argv[1]);
    return 2;
}
