# usbnet — USB Ethernet (CDC-ECM, RNDIS) class driver over the xHCI host

See `docs/USBNET.md` (an internal design note, not in the public release) for the design, the host interface proposal (`usbh.h`), the QEMU stand, the plan and the
risks. Host test: `make usbnet-test` (gcc, ASan/UBSan; no seL4, no QEMU) runs the driver over a model of QEMU's `usb-net`
and two more descriptor shapes (Android RNDIS phone, TP-Link UE300).
