/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The host tests' stand-in for sDDF's printf: usb/msc.c and usb/files.c log through sddf_printf; on the host it is stdio.
 */
#pragma once
#include <stdio.h>
#define sddf_printf printf
