<!--
SPDX-FileCopyrightText: 2026 Uno
SPDX-License-Identifier: MIT
-->
## Summary
<!-- What changed and why? Keep spark/ and vmm/ changes focused where possible. -->

## Checks
<!-- Verification runs on Uno's own machines (no GitHub Actions). Note what you ran and where. -->
- [ ] `spark/`: ran `make check-fast` inside `spark/` (see `spark/SETUP.md`)
- [ ] `vmm/`: ran relevant checks inside `vmm/` (e.g. `make image-test`, `make x1-intel && make x1-intel-run`, `make v5-amd && make v5-amd-run`)
- Environment: <!-- QEMU TCG / QEMU KVM / bare metal -->

## Licence & SPDX
- [ ] Every new file carries `SPDX-FileCopyrightText` and `SPDX-License-Identifier` matching its directory's licence (see `CONTRIBUTING.md`)
- No CLA (and no DCO required): contributions stay under the licence of the file you edit.
