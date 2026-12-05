# Contributing to Uno Engine

Thank you for your interest in contributing to Uno Engine (`github.com/getuno/uno-engine`).

## Pull Requests

- Open a pull request against `main` with a clear description of what changed and why.
- Keep changes focused and small where possible (`spark/` and `vmm/` build independently).

## Licences, CLA, and DCO

- **No CLA:** there is no contributor licence agreement and no transfer of copyright.
- **DCO is not required:** `Signed-off-by` commit trailers are optional.
- **Licence per file:** your changes stay under the licence of the file you edit. New files must carry an SPDX header (`SPDX-FileCopyrightText` and `SPDX-License-Identifier`) matching the directory's licence:
  - Engine core, cell manager, broker, network console, VMM core: `GPL-3.0-or-later`
  - SDK (`spark/sdk/`), examples (`spark/examples/`), demo apps (`spark/apps/`), `vmm/` client/guest interfaces: `MIT`
  - seL4 and Linux kernel patches (`spark/cells/patches/`, `vmm/kernel-patches/`): `GPL-2.0-only`
  - Files derived from `libvmm` or `sDDF`: `BSD-2-Clause`

Example header for a new Rust or C source file:

```c
// SPDX-FileCopyrightText: 2026 Your Name
// SPDX-License-Identifier: GPL-3.0-or-later
```

## Checks Before Opening a PR

- **For `spark/` changes:** run `make check-fast` inside `spark/` (see [`spark/SETUP.md`](spark/SETUP.md)) and confirm all suites pass.
- **For `vmm/` changes:** run the relevant host and QEMU checks inside `vmm/` (for example `make image-test`, `make x1-intel && make x1-intel-run`, or `make v5-amd && make v5-amd-run`; see [`vmm/README.md`](vmm/README.md)).
- Note in your PR description which checks you ran and where (QEMU TCG, QEMU KVM, or bare metal).

## How Releases Are Exported

This public repository is assembled from Uno's internal development trees. An accepted pull request is applied there and appears here in the next export; its commit message names the author.
