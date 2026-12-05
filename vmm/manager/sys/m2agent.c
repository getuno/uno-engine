/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm M2: a stand-in for the guest agent of a VM whose vCPUs the VM manager switches on and
 * off (uno-ctl SET_VCPUS). Runs inside the Linux guest (static binary in the initrd).
 *
 * The VMM tells it how many vCPUs the guest may run through an I/O port (CELL_VCPU_PORT, 0x5e3:
 * bits 6..0 = the target, bit 7 = "already reported to the manager"). On a new target it brings
 * CPUs 1..target-1 online or takes the CPUs above the target offline (from the top), checks that
 * the guest now runs exactly that many (nproc, /sys/devices/system/cpu/online), runs a load with
 * a checksum on every online CPU (x2load load, one worker pinned to each CPU), and writes the
 * target back to the port until the VMM has passed it on. In a product this is the guest agent
 * over vsock (stage D1); here a port of the VMM stands in for the channel.
 *
 * Everything it says goes to /dev/kmsg (the guest of this stand has no console device: kernel
 * messages reach the VMM through the early serial console). Lines start with UNO_M2.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define PORT_STATUS 0x5e0
#define PORT_VCPUS 0x5e3
#define MAX_CPUS 64
/* iterations of the checksum loop per worker: ~0.5 s per CPU in QEMU TCG */
#define LOAD_ITERS "3000000"

static int port_fd = -1, kmsg_fd = -1;

static void say(const char *fmt, ...)
{
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line + 3, sizeof(line) - 4, fmt, ap);
    va_end(ap);
    if (n < 0) {
        return;
    }
    memcpy(line, "<2>", 3);
    size_t len = strnlen(line, sizeof(line) - 2);
    if (kmsg_fd >= 0 && write(kmsg_fd, line, len) < 0) {
        /* nothing else to tell it to */
    }
}

static void outb(uint16_t port, uint8_t v)
{
    if (pwrite(port_fd, &v, 1, port) != 1) {
        say("UNO_M2 agent: port write failed: %s", strerror(errno));
    }
}

/* CELLALL (uno_all=1 on the command line): guest_init is this guest's init and tells the VMM "ready" itself; a
 * second 'R' from an agent would read as "the userland started again" to a VMM that took a snapshot meanwhile
 * (cell_vmm.c snap_guest_ready) */
static int cmdline_has(const char *word)
{
    char buf[1024] = { 0 };
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd < 0) {
        return 0;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    return n > 0 && strstr(buf, word) != NULL;
}

static uint8_t inb(uint16_t port)
{
    uint8_t v = 0;
    if (pread(port_fd, &v, 1, port) != 1) {
        say("UNO_M2 agent: port read failed: %s", strerror(errno));
    }
    return v;
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int cpu_online(int cpu)
{
    char path[96], c = '1';
    snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/online", cpu);
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return cpu == 0; /* CPU 0 has no switch */
    }
    if (read(fd, &c, 1) != 1) {
        c = '?';
    }
    close(fd);
    return c == '1';
}

static int set_online(int cpu, int on)
{
    char path[96];
    snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/online", cpu);
    for (int attempt = 0; attempt < 5; attempt++) {
        int fd = open(path, O_WRONLY);
        if (fd < 0) {
            return -errno;
        }
        ssize_t r = write(fd, on ? "1" : "0", 1);
        int e = errno;
        close(fd);
        if (r == 1) {
            return 0;
        }
        say("UNO_M2 agent: cpu%d/online=%d: %s (attempt %d)", cpu, on, strerror(e), attempt + 1);
        usleep(200 * 1000);
    }
    return -EIO;
}

static int count_online(void)
{
    int n = 0;
    for (int cpu = 0; cpu < MAX_CPUS; cpu++) {
        n += cpu_online(cpu);
    }
    return n;
}

static void read_file(const char *path, char *buf, size_t size)
{
    buf[0] = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return;
    }
    ssize_t n = read(fd, buf, size - 1);
    close(fd);
    if (n > 0) {
        buf[n] = 0;
        char *nl = strchr(buf, '\n');
        if (nl) {
            *nl = 0;
        }
    }
}

/* x2load load: every line to kmsg; the last one ("X2LOAD_OK cpus=.. mask=.." or X2LOAD_FAIL) back */
static void run_load(char *last, size_t size)
{
    snprintf(last, size, "X2LOAD_FAIL no output");
    FILE *p = popen("/root/x2load load " LOAD_ITERS " 2>&1", "r");
    if (!p) {
        return;
    }
    char line[400];
    while (fgets(line, sizeof(line), p)) {
        char *nl = strchr(line, '\n');
        if (nl) {
            *nl = 0;
        }
        if (strncmp(line, "X2LOAD_", 7) == 0) {
            snprintf(last, size, "%s", line);
        } else {
            say("UNO_M2 load: %s", line);
        }
    }
    pclose(p);
}

static int apply(int target, int *cur)
{
    uint64_t t0 = now_ms();
    int failed = 0;
    if (target > *cur) {
        for (int cpu = 1; cpu < target; cpu++) {
            if (!cpu_online(cpu) && set_online(cpu, 1) != 0) {
                failed++;
            }
        }
    } else {
        for (int cpu = MAX_CPUS - 1; cpu >= target; cpu--) {
            if (cpu > 0 && cpu_online(cpu) && set_online(cpu, 0) != 0) {
                failed++;
            }
        }
    }
    uint64_t t1 = now_ms();
    int nproc = (int)sysconf(_SC_NPROCESSORS_ONLN);
    int online = count_online();
    char online_list[64], load[400];
    read_file("/sys/devices/system/cpu/online", online_list, sizeof(online_list));
    run_load(load, sizeof(load));
    int ok = !failed && nproc == target && online == target && strncmp(load, "X2LOAD_OK", 9) == 0;
    /* the manager prints guest lines up to 200 characters: keep the verdict, drop the timings */
    char *cut = strstr(load, " iters=");
    if (cut) {
        *cut = 0;
    }
    say("UNO_M2 vcpus target=%d nproc=%d online=%s %s; cpu switch %llu ms (guest clock, TCG), load %llu ms; %s",
        target, nproc, online_list, ok ? "OK" : "FAIL", (unsigned long long)(t1 - t0),
        (unsigned long long)(now_ms() - t1), load);
    *cur = online;
    if (!ok) {
        return 0;
    }
    /* tell the VMM until it has passed it on (it waits for the stopped vCPUs' threads) */
    for (int i = 0; i < 400; i++) {
        outb(PORT_VCPUS, (uint8_t)target);
        uint8_t v = inb(PORT_VCPUS);
        if ((v & 0x7f) != target) {
            return 1; /* a newer target came meanwhile */
        }
        if (v & 0x80) {
            return 1;
        }
        usleep(20 * 1000);
    }
    say("UNO_M2 agent: the VMM did not take the answer for %d vCPUs", target);
    return 0;
}

int main(void)
{
    kmsg_fd = open("/dev/kmsg", O_WRONLY);
    port_fd = open("/dev/port", O_RDWR);
    if (port_fd < 0) {
        say("UNO_M2 agent: /dev/port: %s", strerror(errno));
        return 2;
    }
    char possible[64];
    read_file("/sys/devices/system/cpu/possible", possible, sizeof(possible));
    int cur = count_online();
    say("UNO_M2 agent up: %d CPUs online, possible %s, nproc %ld", cur, possible, sysconf(_SC_NPROCESSORS_ONLN));
    if (!cmdline_has("uno_all=1")) {
        outb(PORT_STATUS, 'R');
    }
    int given_up = 0; /* a target that could not be reached is not tried again until it changes */
    for (;;) {
        uint8_t v = inb(PORT_VCPUS);
        int target = v & 0x7f, reported = v & 0x80;
        if (target != given_up) {
            given_up = 0;
        }
        /* a new target, or one the VMM still waits to hear about (it came before the boot) */
        if (target >= 1 && (target != cur || !reported) && !given_up && !apply(target, &cur)) {
            given_up = target;
        }
        usleep(100 * 1000);
    }
}
