/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* lwIP's netif_find() wants atoi(); nothing in the broker calls it, net.c has the definition. */
#pragma once
int atoi(const char *s);
