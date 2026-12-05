/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark broker: lwIP hooks (see lwipopts.h). */
#pragma once
#include "lwip/ip_addr.h"
u32_t bk_tcp_isn(const ip4_addr_t *local_ip, u16_t local_port, const ip4_addr_t *remote_ip, u16_t remote_port);
