/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* uno-vmm 8.1: libFuzzer + ASan/UBSan harness of the V13 frame filter (v13/frame_filter.c), the cell VMM's
 * check of every frame the guest sends. The frame is copied into a buffer of exactly its length, so any
 * read past it is an ASan report. Its verdicts are differential-tested against the backend's Rust rule in
 * manager/fuzz (target `ring`); here: memory safety, the counters, and what an armed filter lets pass.
 *   input: 6 bytes MAC, 4 bytes IPv4, then the frame
 * Build and run: ./run.sh (uno-fuzz:1 image). */
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "frame_filter.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 10)
        return 0;
    struct frame_filter f;
    memset(&f, 0xa5, sizeof(f));
    frame_filter_set(&f, data, data + 6);
    size_t len = size - 10;
    uint8_t *frame = malloc(len ? len : 1);
    memcpy(frame, data + 10, len);
    for (int i = 0; i < 2; i++) {
        uint64_t passed = f.passed, dropped = f.dropped, by[8];
        memcpy(by, f.dropped_by, sizeof(by));
        enum frame_filter_drop r = frame_filter_check(&f, frame, len);
        assert(r >= FF_PASS && r <= FF_NOT_MMDS);
        if (r == FF_PASS) {
            assert(f.passed == passed + 1 && f.dropped == dropped);
        } else {
            assert(f.passed == passed && f.dropped == dropped + 1 && f.dropped_by[r] == by[r] + 1);
        }
        if (r == FF_PASS && frame_filter_armed(&f)) {
            /* armed: only the guest's own well-formed ARP / IPv4 */
            assert(len >= 14 && memcmp(frame + 6, f.mac, 6) == 0);
            uint16_t ty = (uint16_t)(frame[12] << 8 | frame[13]);
            assert(ty == 0x0806 || ty == 0x0800);
            uint32_t src = 0;
            if (ty == 0x0800) {
                assert(len >= 34 && (frame[14] >> 4) == 4);
                src = (uint32_t)frame[26] << 24 | (uint32_t)frame[27] << 16 | (uint32_t)frame[28] << 8 | frame[29];
            } else {
                assert(len >= 42 && memcmp(frame + 22, f.mac, 6) == 0);
                src = (uint32_t)frame[28] << 24 | (uint32_t)frame[29] << 16 | (uint32_t)frame[30] << 8 | frame[31];
                if (src == 0)
                    src = f.ip4;
            }
            assert(src == f.ip4);
        }
        /* not armed yet: IPv4 only to MMDS */
        if (r == FF_PASS && !f.ip4_armed && len >= 14 && frame[12] == 0x08 && frame[13] == 0x00) {
            assert(len >= 34);
            uint32_t dst = (uint32_t)frame[30] << 24 | (uint32_t)frame[31] << 16 | (uint32_t)frame[32] << 8 | frame[33];
            assert(dst == FRAME_FILTER_MMDS_IP4);
        }
    }
    free(frame);
    return 0;
}
