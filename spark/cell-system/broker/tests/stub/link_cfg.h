/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Host test (broker/tests/test_net.c) stand-in for the generated link_cfg.h: QEMU's addresses and a
 * "key" that is no secret and protects nothing - the test never opens the channel. */
#pragma once
#define BK_CFG_HAS_KEY 1
#define BK_CFG_KEY { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31 }
/* no keys of the KK handshake (docs/CONTROL_CHANNEL.md): an image from before them */
#define BK_CFG_GW_KEYS 0
#define BK_CFG_IP { 10, 0, 2, 15 }
#define BK_CFG_GW { 10, 0, 2, 2 }
#define BK_CFG_PREFIX 24
#define BK_CFG_PORT 41500
