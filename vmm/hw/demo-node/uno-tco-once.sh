#!/bin/sh
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
# One seL4 boot on the demo server with the chipset watchdog armed by GRUB (docs/DEMO_NODE_BOOT.md §8). Run as root on Ubuntu.
#
#   uno-tco-once.sh install [arm_s]   /etc/uno-demo/tco.conf from the chipset, /etc/grub.d/44_uno_tco, update-grub
#   uno-tco-once.sh boot <entry-id>   the next boot only: arm, then <entry-id> (e.g. uno-vmm-m1-s64, spark-hello-net);
#                                     reset after arm_s; every later boot is Ubuntu. Does not reboot by itself.
#   uno-tco-once.sh test              the next boot only: arm (test_s), then Ubuntu that does not feed the timer
#   uno-tco-once.sh status            grubenv, the settings, the TCO registers now (read only)
#   uno-tco-once.sh cancel            forget a pending one-time boot
#   uno-tco-once.sh uninstall         remove 44_uno_tco and its settings, update-grub
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
CONF_DIR=/etc/uno-demo
CONF=$CONF_DIR/tco.conf
GEN=/etc/grub.d/44_uno_tco
CFG=/boot/grub/grub.cfg
ENV=/boot/grub/grubenv

die() { echo "uno-tco-once: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"

has_entry() { grep -q -- "--id '$1'" "$CFG"; }

port16() { # read-only: a 16-bit I/O port through /dev/port
	dd if=/dev/port bs=1 skip=$(($1)) count=2 status=none | od -An -tx2 | tr -d ' \n'
}

cmd=${1:-}
case "$cmd" in
install)
	arm_s=${2:-1200}
	[ "$(setpci -s 00:1f.0 0.l)" = 8d448086 ] || die "LPC 00:1f.0 is not the C610 (8086:8d44)"
	pm=$(printf %x "0x$(setpci -s 00:1f.0 40.l)")
	rc=$(printf %x "0x$(setpci -s 00:1f.0 f0.l)")
	ubuntu=$(sed -n "s/^menuentry .* \\\$menuentry_id_option '\\([^']*\\)'.*/\\1/p" "$CFG" | head -n 1)
	[ -n "$ubuntu" ] || die "no Ubuntu entry id in $CFG"
	mkdir -p "$CONF_DIR"
	cat > "$CONF.new" <<EOF
# uno TCO one-time boots: read by /etc/grub.d/44_uno_tco at update-grub (docs/DEMO_NODE_BOOT.md §8)
UNO_TCO_PMBASE=$pm
UNO_TCO_RCBA=$rc
UNO_TCO_ARM_S=$arm_s
UNO_TCO_TEST_S=180
UNO_TCO_UBUNTU=$ubuntu
EOF
	mv -f "$CONF.new" "$CONF"
	install -m 0755 "$HERE/44_uno_tco" "$GEN"
	update-grub
	grub-script-check "$CFG" || die "grub.cfg does not parse: run '$0 uninstall' now"
	has_entry uno-tco-arm && has_entry uno-tco-ubuntu-test || die "no uno-tco entries (see update-grub's '44_uno_tco:' line)"
	grep -q "modprobe.blacklist=iTCO_wdt" "$CFG" || die "the test entry has no blacklist"
	echo "uno-tco-once: installed (PMBASE $pm RCBA $rc, arm $arm_s s, Ubuntu $ubuntu); Ubuntu stays the default"
	;;
boot)
	t=${2:-}
	[ -n "$t" ] || die "boot <entry-id>"
	case "$t" in uno-tco-*) die "the target must be a seL4 entry, not $t" ;; esac
	has_entry "$t" || die "no entry --id '$t' in $CFG"
	has_entry uno-tco-arm || die "not installed"
	grub-editenv "$ENV" set uno_tco_then="$t"
	grub-reboot uno-tco-arm
	grub-editenv "$ENV" list | grep -E '^(next_entry|uno_tco_then|saved_entry)='
	echo "uno-tco-once: next boot: arm the watchdog ($(sed -n 's/^UNO_TCO_ARM_S=//p' "$CONF") s), then $t; then Ubuntu. Reboot when ready."
	;;
test)
	has_entry uno-tco-ubuntu-test || die "not installed"
	grub-editenv "$ENV" unset uno_tco_then
	grub-reboot uno-tco-ubuntu-test
	grub-editenv "$ENV" list | grep -E '^(next_entry|saved_entry)='
	echo "uno-tco-once: next boot: arm ($(sed -n 's/^UNO_TCO_TEST_S=//p' "$CONF") s), then Ubuntu with the watchdog drivers blacklisted: expect a reset"
	;;
status)
	grub-editenv "$ENV" list
	[ -f "$CONF" ] && cat "$CONF"
	echo "kernel command line: $(cat /proc/cmdline)"
	pm=$(( 0x$(setpci -s 00:1f.0 40.l) & 0xff80 ))
	tco=$(( pm + 0x60 ))
	echo "TCO_RLD (ticks left of 0.6 s) 0x$(port16 $tco)  TCO1_STS 0x$(port16 $((tco + 4)))  TCO2_STS 0x$(port16 $((tco + 6)))  TCO1_CNT 0x$(port16 $((tco + 8)))  TCO_TMR 0x$(port16 $((tco + 0x12)))"
	echo "  TCO1_CNT bit 11 (0x0800) set = halted; TCO2_STS bit 1 (0x0002) set = the last reset was the TCO's second timeout"
	;;
cancel)
	grub-editenv "$ENV" unset next_entry uno_tco_then
	grub-editenv "$ENV" list
	;;
uninstall)
	rm -f "$GEN"
	grub-editenv "$ENV" unset uno_tco_then
	update-grub
	echo "uno-tco-once: removed; $CONF kept"
	;;
*)
	sed -n '4,12p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac
