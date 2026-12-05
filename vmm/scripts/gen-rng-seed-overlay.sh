#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Write a device-tree overlay with a fresh rng-seed (32 bytes) and kaslr-seed (8 bytes) from
# /dev/urandom. Linux credits a bootloader-provided rng-seed, so its CRNG is ready at boot.
# NOTE: this seed is baked into the image at build time, i.e. identical on every boot of the
# same loader.img. Good enough for the V0 test stand; in V1 the VMM must write a per-boot seed.
set -eu
out="$1"
words() { od -An -N"$1" -tx4 /dev/urandom | tr -s ' \n' ' ' | sed 's/^ //; s/ $//; s/\([0-9a-f]\{8\}\)/0x\1/g'; }
cat > "$out" <<DTS
/ {
	chosen {
		rng-seed = <$(words 32)>;
		kaslr-seed = <$(words 8)>;
	};
};
DTS
