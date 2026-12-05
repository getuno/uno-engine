/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <stdio.h>
#define LOG_VMM(...) printf("vmm|INFO: " __VA_ARGS__)
#define LOG_VMM_ERR(...) printf("vmm|ERROR: " __VA_ARGS__)
