/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm V13: the guest's answer to the ACPI power button on the M1 stand (docs/V13_VMM_REPORT.md
 * §2.2, §3 question 3). Linux turns the button (PNP0C0C, notified through the GED) into KEY_POWER on an
 * input device and does nothing else: a userland must power off. In production that is the guest agent
 * (or acpid); here a static binary in the initrd: it opens every /dev/input/event*, waits for a KEY_POWER
 * press, says so on /dev/kmsg and powers off (sync, reboot(RB_POWER_OFF): the kernel enters \_S5, the
 * VMM reports GUEST_POWEROFF). Started by manager/sys/guest_init unless the kernel command line has
 * uno_deaf=1 (the stand's "guest that does not react": POWER ends by grace, code 8).
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/reboot.h>
#include <unistd.h>

#define MAX_DEVS 8

static void kmsg(const char *s)
{
    int fd = open("/dev/kmsg", O_WRONLY);
    if (fd >= 0) {
        if (write(fd, s, strlen(s)) < 0) {
            /* nothing to do: the kernel log is best effort */
        }
        close(fd);
    }
}

int main(void)
{
    struct pollfd fds[MAX_DEVS];
    int n = 0;
    for (int tries = 0; n == 0 && tries < 50; tries++) {
        DIR *d = opendir("/dev/input");
        struct dirent *e;
        while (d && n < MAX_DEVS && (e = readdir(d))) {
            if (strncmp(e->d_name, "event", 5)) {
                continue;
            }
            char path[sizeof("/dev/input/") + sizeof(e->d_name)];
            snprintf(path, sizeof(path), "/dev/input/%s", e->d_name);
            int fd = open(path, O_RDONLY | O_NONBLOCK);
            if (fd >= 0) {
                fds[n++] = (struct pollfd) { .fd = fd, .events = POLLIN };
            }
        }
        if (d) {
            closedir(d);
        }
        if (n == 0) {
            usleep(200000); /* devtmpfs may still be populating */
        }
    }
    if (n == 0) {
        kmsg("<2>UNO_GUEST pwrbtn: no /dev/input/event*, the power button cannot be heard\n");
        return 1;
    }
    char line[96];
    snprintf(line, sizeof(line), "<2>UNO_GUEST pwrbtn: listening on %d input device(s)\n", n);
    kmsg(line);
    for (;;) {
        if (poll(fds, n, -1) <= 0) {
            continue;
        }
        for (int i = 0; i < n; i++) {
            struct input_event ev;
            while ((fds[i].revents & POLLIN) && read(fds[i].fd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) {
                if (ev.type == EV_KEY && ev.code == KEY_POWER && ev.value == 1) {
                    kmsg("<2>UNO_GUEST pwrbtn: power button pressed, powering off\n");
                    sync();
                    reboot(RB_POWER_OFF);
                    return 0;
                }
            }
        }
    }
}
