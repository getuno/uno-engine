/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usbnet_port.h — the two environments usbnet/ builds in: the host unit test (-DUSBNET_HOST_TEST, printf)
 * and an sDDF protection domain (sddf_dprintf).
 */
#pragma once

#ifdef USBNET_HOST_TEST
#include <stdio.h>
#define USBNET_LOG(...) printf("USBNET|" __VA_ARGS__)
#define USBNET_ERR(...) printf("USBNET|ERROR: " __VA_ARGS__)
#else
#include <sddf/util/printf.h>
#define USBNET_LOG(...) sddf_dprintf("USBNET|" __VA_ARGS__)
#define USBNET_ERR(...) sddf_dprintf("USBNET|ERROR: " __VA_ARGS__)
#endif
