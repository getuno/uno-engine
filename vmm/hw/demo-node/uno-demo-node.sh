#!/bin/sh
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
# The demo node's boot switch, run as root on the node's Ubuntu (docs/DEMO_NODE_BOOT.md §3):
#
#   uno-demo-node.sh install <sel4_32.elf> <loader.img>   put the image in /boot/uno-demo, the chipset's numbers in
#                                     /etc/uno-demo/boot.conf, 45_uno_demo in /etc/grub.d (44_uno_tco removed); update-grub;
#                                     seL4 next boot
#   uno-demo-node.sh deploy <sel4_32.elf> <loader.img>    a new image: copy it, reset the attempt counter and the CMOS
#                                     mark, seL4 next boot
#   uno-demo-node.sh sel4             seL4 from the next boot on, counter 0, CMOS mark 00 (after a fallback to Ubuntu)
#
# The image must come with a SHA256SUMS file next to <sel4_32.elf> naming both files (sha256sum format); /boot must
# have room for the new pair beside the old one plus 64 MiB. A one-time boot (grub-reboot) does nothing while
# 45_uno_demo is installed: every boot goes through its counter and watchdog.
#   uno-demo-node.sh off              Ubuntu from now on (seL4 entry stays in the menu, never default)
#   uno-demo-node.sh status           mode, counter, chipset numbers, CMOS mark byte
#   uno-demo-node.sh uninstall        remove the entry, update-grub; /boot/uno-demo is kept
#
# It changes only: /boot/uno-demo, /etc/uno-demo, /etc/grub.d/45_uno_demo, /etc/default/grub.d/45_uno_demo.cfg,
# /etc/grub.d/44_uno_tco (removed at install), the uno_* and next_entry variables in /boot/grub/grubenv, the CMOS
# mark byte, and /boot/grub/grub.cfg through update-grub.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
# UNO_DEMO_DIR, UNO_DEMO_CONF_DIR, UNO_DEMO_GRUBENV: for scripts/wdog/test_demo_node.sh only
DIR=${UNO_DEMO_DIR:-/boot/uno-demo}
CONF_DIR=${UNO_DEMO_CONF_DIR:-/etc/uno-demo}
CONF=$CONF_DIR/boot.conf
GEN=/etc/grub.d/45_uno_demo
DEF=/etc/default/grub.d/45_uno_demo.cfg
ENV=${UNO_DEMO_GRUBENV:-/boot/grub/grubenv}
CMOS_INDEX=$(cat "$HERE/cmos-index") # the one place for the marker byte: the wdog build reads it too

die() { echo "uno-demo-node: $*" >&2; exit 1; }
need_root() { [ "$(id -u)" = 0 ] || die "run as root"; }

lpc_dword() { # offset -> the LPC bridge's config dword as GRUB's inl prints it (lowercase hex, no 0x, no leading 0)
	v=$(setpci -s 00:1f.0 "$1.l") || die "setpci 00:1f.0 $1.l failed"
	printf '%x' "0x$v"
}

check_chipset() {
	id=$(setpci -s 00:1f.0 0.l) || die "no LPC bridge at 00:1f.0"
	case "$id" in
	8d448086) ;; # C610/X99 LPC (the demo server)
	29188086) echo "uno-demo-node: QEMU ICH9 LPC (test machine)" ;;
	*) die "LPC 00:1f.0 is $id, not the C610 (8d448086): the TCO numbers here are for C610 only" ;;
	esac
	PMBASE=$(lpc_dword 40)
	RCBA=$(lpc_dword f0)
	[ $((0x$PMBASE & 1)) = 1 ] && [ $((0x$PMBASE & 0xff80)) != 0 ] || die "PMBASE $PMBASE not set"
	[ $((0x$RCBA & 1)) = 1 ] || die "RCBA $RCBA not enabled"
	[ ${#RCBA} = 8 ] || die "RCBA $RCBA"
}

check_boot() {
	[ -d /sys/firmware/efi ] || die "not booted by UEFI"
	[ -f "$ENV" ] || grub-editenv "$ENV" create
	command -v update-grub >/dev/null || die "no update-grub"
	# save_env cannot write a grubenv on LVM, RAID or btrfs: GRUB would then always choose Ubuntu (safe, but no seL4)
	fs=$(stat -f -c %T /boot/grub)
	case "$fs" in ext2/ext3) ;; *) echo "uno-demo-node: WARNING /boot/grub is on $fs: GRUB may not write grubenv" >&2 ;; esac
	src=$(findmnt -n -o SOURCE --target /boot/grub)
	case "$src" in /dev/mapper/*|/dev/md*) die "/boot/grub on $src: GRUB's save_env refuses LVM/RAID" ;; esac
}

check_sums() { # <sel4_32.elf> <loader.img>: both listed in SHA256SUMS next to the elf, and matching
	sums=$(dirname "$1")/SHA256SUMS
	[ -f "$sums" ] || die "no $sums: the image must come with its checksums"
	for f in "$1" "$2"; do
		want=$(awk -v n="$(basename "$f")" '{ m = $2; sub(/^\*/, "", m); sub(/.*\//, "", m) } m == n { print $1 }' "$sums" | head -n 1)
		[ -n "$want" ] || die "$(basename "$f") is not in $sums"
		got=$(sha256sum "$f" | cut -d' ' -f1)
		[ "$got" = "$want" ] || die "$f: sha256 $got, $sums says $want"
	done
}

copy_image() {
	[ -f "$1" ] && [ -s "$1" ] && [ -f "$2" ] && [ -s "$2" ] || die "need <sel4_32.elf> <loader.img>"
	check_sums "$1" "$2"
	mkdir -p "$DIR"
	# room for the new pair beside the old one, and 64 MiB left for update-grub and apt
	need_k=$(( ($(stat -c %s "$1") + $(stat -c %s "$2")) / 1024 + 65536 ))
	free_k=$(df -Pk "$DIR" | awk 'NR == 2 { print $4 }')
	[ "$free_k" -ge "$need_k" ] || die "$DIR: $((free_k / 1024)) MiB free, need $((need_k / 1024)) MiB (remove old kernels: apt autoremove --purge)"
	trap 'rm -f "$DIR/sel4_32.elf.new" "$DIR/loader.img.new"' EXIT
	trap 'exit 1' INT TERM HUP
	install -m 0644 "$1" "$DIR/sel4_32.elf.new"
	install -m 0644 "$2" "$DIR/loader.img.new"
	sync
	# what landed on /boot is what was checked
	[ "$(sha256sum < "$DIR/sel4_32.elf.new")" = "$(sha256sum < "$1")" ] || die "copy of $1 differs"
	[ "$(sha256sum < "$DIR/loader.img.new")" = "$(sha256sum < "$2")" ] || die "copy of $2 differs"
	mv -f "$DIR/sel4_32.elf.new" "$DIR/sel4_32.elf"
	mv -f "$DIR/loader.img.new" "$DIR/loader.img"
	trap - EXIT INT TERM HUP
	sync
	sha256sum "$DIR/sel4_32.elf" "$DIR/loader.img"
}

ubuntu_entry() { # the id of the first Ubuntu menu entry update-grub made
	id=$(sed -n "s/^menuentry .* \\\$menuentry_id_option '\\([^']*\\)'.*/\\1/p" /boot/grub/grub.cfg | head -n 1)
	echo "${id:-0}"
}

write_conf() {
	mkdir -p "$CONF_DIR"
	cat > "$CONF.new" <<EOF
# uno demo node boot settings: read by /etc/grub.d/45_uno_demo at update-grub (docs/DEMO_NODE_BOOT.md)
UNO_DEMO_PMBASE=$PMBASE
UNO_DEMO_RCBA=$RCBA
UNO_DEMO_CMOS=$CMOS_INDEX
UNO_DEMO_GRUB_TIMEOUT_S=${UNO_DEMO_GRUB_TIMEOUT_S:-600}
UNO_DEMO_UBUNTU=$1
UNO_DEMO_TRIES=3
EOF
	mv -f "$CONF.new" "$CONF"
}

regen() {
	update-grub
	grub-script-check /boot/grub/grub.cfg || die "grub.cfg does not parse: run '$0 uninstall' at once"
	grep -q "^menuentry 'uno demo node: seL4'" /boot/grub/grub.cfg || die "no seL4 entry made (see update-grub's '45_uno_demo:' line)"
}

cmos_read() { # the mark byte, through /dev/port (index register 0x70, data 0x71)
	printf "\\$(printf '%03o' "$CMOS_INDEX")" | dd of=/dev/port bs=1 seek=112 count=1 status=none
	dd if=/dev/port bs=1 skip=113 count=1 status=none | od -An -tx1 | tr -d ' \n'
}

cmos_clear() { # mark byte -> 00, so an old a5/5a cannot steer the next boot (written on the demo server 4.12, no F1 halt)
	printf "\\$(printf '%03o' "$CMOS_INDEX")" | dd of=/dev/port bs=1 seek=112 count=1 status=none
	printf '\000' | dd of=/dev/port bs=1 seek=113 count=1 status=none
	[ "$(cmos_read)" = 00 ] || die "CMOS $CMOS_INDEX reads $(cmos_read) after writing 00"
}

drop_tco() { # 44_uno_tco's one-time boot would be overridden by 45_uno_demo anyway: remove it and its pending boot
	if [ -e /etc/grub.d/44_uno_tco ]; then
		rm -f /etc/grub.d/44_uno_tco
		echo "uno-demo-node: removed /etc/grub.d/44_uno_tco (its /etc/uno-demo/tco.conf is kept)"
	fi
	grub-editenv "$ENV" unset next_entry uno_tco_then
}

status() {
	grub-editenv "$ENV" list | grep '^uno_' || echo "(no uno_* in $ENV: GRUB boots Ubuntu)"
	[ -f "$CONF" ] && sed -n 's/^UNO_DEMO_/  /p' "$CONF"
	echo "CMOS $CMOS_INDEX: $(cmos_read) (a5 = last seL4 boot healthy, 5a = maintenance asked, else nothing)"
	check_chipset
	echo "chipset now: PMBASE $PMBASE RCBA $RCBA"
	[ -f "$CONF" ] && ! grep -qx "UNO_DEMO_PMBASE=$PMBASE" "$CONF" && echo "WARNING: PMBASE changed since install: run install again"
	return 0
}

cmd=${1:-}
case "$cmd" in
install)
	need_root
	check_chipset
	check_boot
	copy_image "${2:-}" "${3:-}"
	install -m 0755 "$HERE/45_uno_demo" "$GEN"
	mkdir -p /etc/default/grub.d
	# Ubuntu's recordfail would wait at the menu forever after a crash: there is no screen on this node
	printf '%s\n' 'GRUB_RECORDFAIL_TIMEOUT=5' > "$DEF"
	write_conf "$(ubuntu_entry)"
	drop_tco
	cmos_clear
	grub-editenv "$ENV" set uno_mode=sel4 uno_tries=0
	regen
	echo "uno-demo-node: installed; the next boot is seL4 (PMBASE $PMBASE RCBA $RCBA, Ubuntu entry $(ubuntu_entry))"
	;;
deploy)
	need_root
	[ -f "$CONF" ] || die "not installed"
	copy_image "${2:-}" "${3:-}"
	cmos_clear
	grub-editenv "$ENV" set uno_mode=sel4 uno_tries=0
	echo "uno-demo-node: next boot is seL4 (counter 0)"
	;;
sel4)
	need_root
	[ -f "$CONF" ] || die "not installed"
	cmos_clear
	grub-editenv "$ENV" set uno_mode=sel4 uno_tries=0
	echo "uno-demo-node: next boot is seL4 (counter 0)"
	;;
off)
	need_root
	grub-editenv "$ENV" set uno_mode=ubuntu
	echo "uno-demo-node: Ubuntu from now on"
	;;
status)
	need_root
	status
	;;
uninstall)
	need_root
	rm -f "$GEN" "$DEF"
	grub-editenv "$ENV" unset uno_mode uno_tries
	update-grub
	echo "uno-demo-node: removed; $DIR and $CONF_DIR kept"
	;;
*)
	sed -n '4,17p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac
