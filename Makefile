# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Try the engine with your own code, on any Linux x86-64 machine with Docker:
#   make up       build the engine in a container, boot it on seL4 in QEMU, deploy app/app.js, call it
#   make reload   deploy app/app.js again into the running engine and call it
#   make down     stop the engine
#   make logs     the last lines of each log (spark/build/up/)
# Details: quickstart/up.sh. The engine's own builds and checks: spark/SETUP.md, vmm/README.md.
.PHONY: up reload down logs
up reload down logs:
	@sh quickstart/up.sh $@
