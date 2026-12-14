# Design notes

Comments in this repository cite design notes as `docs/<NAME>.md`: the uno-ctl protocol (`UNO_CTL.md`),
the shared-ring contract (`RING_CONTRACT_1110.md`), snapshots and clones (`SNAP_CELL_51.md`,
`CLONE_IDENTITY.md`, `SNAPSHOT_CPU_PROFILE.md`), the hardware variants (`X1_G1_HW.md`, `PCI_WINDOW.md`,
`AB_SLOTS.md`, `USB_BOOT.md`) and others.

Most of these notes are internal working documents of the engine team and are not published yet.
Published here:

- `FORMAL_L4V_AARCH64.md`: our two AArch64 seL4 kernel patches (VM snapshot calls, stage-2 fault address),
  proven in the seL4 proofs (l4v); what is and is not covered, kernel behaviour changes, how to reproduce.

The names stay in the code as stable references: a note that is published later keeps its name and lands
in this directory. Until then the code, its comments, the tests and the formal checks under `formal/` are
the specification.
