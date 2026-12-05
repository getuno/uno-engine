# Contributing

Thank you for looking at uno-vmm.

- **Licence of a contribution.** Your change is licensed under the licence of the file it changes (the
  SPDX header, or `REUSE.toml` for files without one); new files take the licence of the directory they
  go into, GPL-3.0-or-later by default. There is no contributor licence agreement and no transfer of
  rights.
- **Sign-off (optional).** You may add `Signed-off-by: Name <e-mail>` to your commits to certify the
  Developer Certificate of Origin (https://developercertificate.org).
- **Kernel patches** (`kernel-patches/`) are GPL-2.0-only, like the seL4 kernel.
- **Tests.** Say what you ran and where: emulator (QEMU TCG or KVM) or hardware.

This repository is exported from Uno's internal tree. Accepted changes are applied there and come back
here with the next export, so your commit may reappear as part of a larger one; we keep your name in the
commit message.
