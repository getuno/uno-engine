/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * xHCI register, TRB and context definitions (eXtensible Host Controller Interface 1.2).
 */
#pragma once

#include <stdint.h>

/* ---- capability registers (offsets from BAR0) ---------------------------------------------- */
#define XHCI_CAPLENGTH   0x00  /* u8 */
#define XHCI_HCIVERSION  0x02  /* u16 */
#define XHCI_HCSPARAMS1  0x04
#define XHCI_HCSPARAMS2  0x08
#define XHCI_HCSPARAMS3  0x0C
#define XHCI_HCCPARAMS1  0x10
#define XHCI_DBOFF       0x14
#define XHCI_RTSOFF      0x18
#define XHCI_HCCPARAMS2  0x1C

#define HCS1_MAX_SLOTS(x)  ((x) & 0xFF)
#define HCS1_MAX_INTRS(x)  (((x) >> 8) & 0x7FF)
#define HCS1_MAX_PORTS(x)  (((x) >> 24) & 0xFF)
#define HCS2_SPB_HI(x)     (((x) >> 21) & 0x1F)
#define HCS2_SPB_LO(x)     (((x) >> 27) & 0x1F)
#define HCS2_MAX_SCRATCHPAD(x) ((HCS2_SPB_HI(x) << 5) | HCS2_SPB_LO(x))
#define HCC1_AC64          (1u << 0)
#define HCC1_CSZ           (1u << 2)
#define HCC1_XECP(x)       (((x) >> 16) & 0xFFFF)   /* in dwords from BAR0 */

/* ---- operational registers (offsets from BAR0 + CAPLENGTH) --------------------------------- */
#define XHCI_USBCMD      0x00
#define XHCI_USBSTS      0x04
#define XHCI_PAGESIZE    0x08
#define XHCI_DNCTRL      0x14
#define XHCI_CRCR        0x18  /* u64 */
#define XHCI_DCBAAP      0x30  /* u64 */
#define XHCI_CONFIG      0x38
#define XHCI_PORTSC(p)   (0x400 + 0x10 * ((p) - 1))   /* p is 1-based */

#define USBCMD_RS        (1u << 0)
#define USBCMD_HCRST     (1u << 1)
#define USBCMD_INTE      (1u << 2)
#define USBCMD_HSEE      (1u << 3)
#define USBSTS_HCH       (1u << 0)
#define USBSTS_HSE       (1u << 2)
#define USBSTS_EINT      (1u << 3)
#define USBSTS_PCD       (1u << 4)
#define USBSTS_CNR       (1u << 11)
#define USBSTS_HCE       (1u << 12)
#define CRCR_RCS         (1u << 0)
#define CRCR_CS          (1u << 1)
#define CRCR_CA          (1u << 2)
#define CRCR_CRR         (1u << 3)

#define PORTSC_CCS       (1u << 0)
#define PORTSC_PED       (1u << 1)
#define PORTSC_OCA       (1u << 3)
#define PORTSC_PR        (1u << 4)
#define PORTSC_PLS(x)    (((x) >> 5) & 0xF)
#define PORTSC_PP        (1u << 9)
#define PORTSC_SPEED(x)  (((x) >> 10) & 0xF)
#define PORTSC_LWS       (1u << 16)
#define PORTSC_CSC       (1u << 17)
#define PORTSC_PEC       (1u << 18)
#define PORTSC_WRC       (1u << 19)
#define PORTSC_OCC       (1u << 20)
#define PORTSC_PRC       (1u << 21)
#define PORTSC_PLC       (1u << 22)
#define PORTSC_CEC       (1u << 23)
#define PORTSC_CHANGE_BITS (PORTSC_CSC | PORTSC_PEC | PORTSC_WRC | PORTSC_OCC | PORTSC_PRC | PORTSC_PLC | PORTSC_CEC)
/* bits of PORTSC that a read-modify-write must not write back as 1 (RW1S/RW1C or reserved) */
#define PORTSC_RW_MASK   (PORTSC_PP | (0xFu << 5) | PORTSC_LWS | (3u << 14) | (7u << 25))

/* ---- runtime registers (offsets from BAR0 + RTSOFF) ---------------------------------------- */
#define XHCI_MFINDEX     0x00
#define XHCI_IR(n)       (0x20 + 0x20 * (n))
#define IR_IMAN          0x00
#define IR_IMOD          0x04
#define IR_ERSTSZ        0x08
#define IR_ERSTBA        0x10  /* u64 */
#define IR_ERDP          0x18  /* u64 */
#define IMAN_IP          (1u << 0)
#define IMAN_IE          (1u << 1)
#define ERDP_EHB         (1ull << 3)

/* ---- extended capabilities --------------------------------------------------------------- */
#define XECP_ID(x)       ((x) & 0xFF)
#define XECP_NEXT(x)     (((x) >> 8) & 0xFF)   /* in dwords */
#define XECP_LEGACY      1
#define XECP_PROTOCOL    2
#define USBLEGSUP_BIOS_OWNED (1u << 16)
#define USBLEGSUP_OS_OWNED   (1u << 24)

/* ---- TRBs ------------------------------------------------------------------------------- */
typedef struct __attribute__((packed, aligned(16))) xhci_trb {
    uint64_t param;
    uint32_t status;
    uint32_t control;
} xhci_trb_t;
_Static_assert(sizeof(xhci_trb_t) == 16, "TRB");

#define TRB_CYCLE        (1u << 0)
#define TRB_ENT          (1u << 1)
#define TRB_ISP          (1u << 2)
#define TRB_NS           (1u << 3)
#define TRB_CH           (1u << 4)
#define TRB_IOC          (1u << 5)
#define TRB_IDT          (1u << 6)
#define TRB_BEI          (1u << 9)
#define TRB_TYPE(t)      ((uint32_t)(t) << 10)
#define TRB_GET_TYPE(c)  (((c) >> 10) & 0x3F)
#define TRB_DIR_IN       (1u << 16)          /* data / status stage */
#define TRB_TRT_NONE     (0u << 16)          /* setup stage */
#define TRB_TRT_OUT      (2u << 16)
#define TRB_TRT_IN       (3u << 16)
#define TRB_TC           (1u << 1)           /* link TRB: toggle cycle */
#define TRB_BSR          (1u << 9)           /* address device: block set address */
#define TRB_DC           (1u << 9)           /* configure endpoint: deconfigure */
#define TRB_SLOT(s)      ((uint32_t)(s) << 24)
#define TRB_GET_SLOT(c)  (((c) >> 24) & 0xFF)
#define TRB_EP(dci)      ((uint32_t)(dci) << 16)
#define TRB_GET_EP(c)    (((c) >> 16) & 0x1F)
#define TRB_TD_SIZE(n)   (((uint32_t)(n) & 0x1F) << 17)
#define TRB_LEN(n)       ((uint32_t)(n) & 0x1FFFF)
#define TRB_INTR(i)      (((uint32_t)(i) & 0x3FF) << 22)

/* TRB types */
#define TRB_NORMAL          1
#define TRB_SETUP           2
#define TRB_DATA            3
#define TRB_STATUS          4
#define TRB_ISOCH           5
#define TRB_LINK            6
#define TRB_EVENT_DATA      7
#define TRB_NOOP            8
#define TRB_ENABLE_SLOT     9
#define TRB_DISABLE_SLOT    10
#define TRB_ADDRESS_DEVICE  11
#define TRB_CONFIGURE_EP    12
#define TRB_EVALUATE_CTX    13
#define TRB_RESET_EP        14
#define TRB_STOP_EP         15
#define TRB_SET_TR_DEQUEUE  16
#define TRB_RESET_DEVICE    17
#define TRB_NOOP_CMD        23
#define TRB_EV_TRANSFER     32
#define TRB_EV_CMD_COMPLETE 33
#define TRB_EV_PORT_STATUS  34
#define TRB_EV_HOST_CTRL    37
#define TRB_EV_DEV_NOTIFY   38
#define TRB_EV_MFINDEX_WRAP 39

/* completion codes (event status bits 31:24) */
#define EV_CC(status)    (((status) >> 24) & 0xFF)
#define EV_RESIDUAL(status) ((status) & 0xFFFFFF)
#define CC_INVALID              0
#define CC_SUCCESS              1
#define CC_DATA_BUFFER_ERROR    2
#define CC_BABBLE               3
#define CC_USB_TRANSACTION_ERR  4
#define CC_TRB_ERROR            5
#define CC_STALL                6
#define CC_RESOURCE_ERROR       7
#define CC_BANDWIDTH_ERROR      8
#define CC_NO_SLOTS             9
#define CC_SHORT_PACKET         13
#define CC_RING_UNDERRUN        14
#define CC_RING_OVERRUN         15
#define CC_PARAMETER_ERROR      17
#define CC_CONTEXT_STATE_ERROR  19
#define CC_EP_NOT_ENABLED       22
#define CC_MISSED_SERVICE       23
#define CC_CMD_RING_STOPPED     24
#define CC_CMD_ABORTED          25
#define CC_STOPPED              26
#define CC_STOPPED_LENGTH_INVALID 27

/* event ring segment table entry */
typedef struct __attribute__((packed, aligned(16))) xhci_erst_entry {
    uint64_t base;
    uint32_t size;
    uint32_t rsvd;
} xhci_erst_entry_t;

/* ---- contexts (32 bytes, or 64 with HCCPARAMS1.CSZ; we store dwords and step by ctx_size) ---- */
/* slot context */
#define SLOT_ROUTE(r)        ((uint32_t)(r) & 0xFFFFF)
#define SLOT_SPEED(s)        ((uint32_t)(s) << 20)
#define SLOT_MTT             (1u << 25)
#define SLOT_HUB             (1u << 26)
#define SLOT_CTX_ENTRIES(n)  ((uint32_t)(n) << 27)
#define SLOT_ROOT_PORT(p)    ((uint32_t)(p) << 16)   /* dword 1 */
#define SLOT_NUM_PORTS(n)    ((uint32_t)(n) << 24)   /* dword 1 */
#define SLOT_TT_SLOT(s)      ((uint32_t)(s))         /* dword 2 */
#define SLOT_TT_PORT(p)      ((uint32_t)(p) << 8)    /* dword 2 */
#define SLOT_TTT(t)          ((uint32_t)(t) << 16)   /* dword 2 */
#define SLOT_INTR_TARGET(i)  ((uint32_t)(i) << 22)   /* dword 2 */
#define SLOT_GET_ADDR(d3)    ((d3) & 0xFF)
#define SLOT_GET_STATE(d3)   (((d3) >> 27) & 0x1F)
/* endpoint context */
#define EP_GET_STATE(d0)     ((d0) & 7)
#define EP_STATE_DISABLED    0
#define EP_STATE_RUNNING     1
#define EP_STATE_HALTED      2
#define EP_STATE_STOPPED     3
#define EP_STATE_ERROR       4
#define EP_MULT(m)           ((uint32_t)(m) << 8)
#define EP_INTERVAL(i)       ((uint32_t)(i) << 16)
#define EP_CERR(c)           ((uint32_t)(c) << 1)    /* dword 1 */
#define EP_TYPE(t)           ((uint32_t)(t) << 3)    /* dword 1 */
#define EP_MAX_BURST(b)      ((uint32_t)(b) << 8)    /* dword 1 */
#define EP_MAX_PACKET(p)     ((uint32_t)(p) << 16)   /* dword 1 */
#define EP_AVG_TRB_LEN(l)    ((uint32_t)(l))         /* dword 4 */
#define EP_MAX_ESIT_LO(e)    ((uint32_t)(e) << 16)   /* dword 4 */
#define EP_TYPE_ISOCH_OUT 1
#define EP_TYPE_BULK_OUT  2
#define EP_TYPE_INTR_OUT  3
#define EP_TYPE_CONTROL   4
#define EP_TYPE_ISOCH_IN  5
#define EP_TYPE_BULK_IN   6
#define EP_TYPE_INTR_IN   7

/* port speed ids (PORTSC.speed, slot context speed) */
#define XHCI_SPEED_FULL  1
#define XHCI_SPEED_LOW   2
#define XHCI_SPEED_HIGH  3
#define XHCI_SPEED_SUPER 4

/* ---- USB chapter 9 structures the driver parses ------------------------------------------- */
typedef struct __attribute__((packed)) usb_device_descriptor {
    uint8_t bLength, bDescriptorType;
    uint16_t bcdUSB;
    uint8_t bDeviceClass, bDeviceSubClass, bDeviceProtocol, bMaxPacketSize0;
    uint16_t idVendor, idProduct, bcdDevice;
    uint8_t iManufacturer, iProduct, iSerialNumber, bNumConfigurations;
} usb_device_descriptor_t;
_Static_assert(sizeof(usb_device_descriptor_t) == 18, "device descriptor");

typedef struct __attribute__((packed)) usb_config_descriptor {
    uint8_t bLength, bDescriptorType;
    uint16_t wTotalLength;
    uint8_t bNumInterfaces, bConfigurationValue, iConfiguration, bmAttributes, bMaxPower;
} usb_config_descriptor_t;

typedef struct __attribute__((packed)) usb_interface_descriptor {
    uint8_t bLength, bDescriptorType, bInterfaceNumber, bAlternateSetting, bNumEndpoints;
    uint8_t bInterfaceClass, bInterfaceSubClass, bInterfaceProtocol, iInterface;
} usb_interface_descriptor_t;

typedef struct __attribute__((packed)) usb_endpoint_descriptor {
    uint8_t bLength, bDescriptorType, bEndpointAddress, bmAttributes;
    uint16_t wMaxPacketSize;
    uint8_t bInterval;
} usb_endpoint_descriptor_t;

typedef struct __attribute__((packed)) usb_ss_ep_companion {
    uint8_t bLength, bDescriptorType, bMaxBurst, bmAttributes;
    uint16_t wBytesPerInterval;
} usb_ss_ep_companion_t;
#define USB_DT_SS_EP_COMPANION 48

typedef struct __attribute__((packed)) usb_hub_descriptor {
    uint8_t bLength, bDescriptorType, bNbrPorts;
    uint16_t wHubCharacteristics;
    uint8_t bPwrOn2PwrGood, bHubContrCurrent;
    uint8_t rest[8];
} usb_hub_descriptor_t;
#define USB_CLASS_HUB 9
#define USB_DT_HUB 0x29
#define USB_DT_SS_HUB 0x2A

/* setup packet */
/* usb_setup_t: usbh.h */
#define USB_REQ_SET_ADDRESS 5
/* hub class */
#define HUB_FEATURE_PORT_RESET 4
#define HUB_FEATURE_PORT_POWER 8
#define HUB_FEATURE_C_PORT_CONNECTION 16
#define HUB_FEATURE_C_PORT_RESET 20
#define HUB_PORT_STATUS_CONNECTION (1u << 0)
#define HUB_PORT_STATUS_ENABLE (1u << 1)
#define HUB_PORT_STATUS_RESET (1u << 4)
#define HUB_PORT_STATUS_LOW_SPEED (1u << 9)
#define HUB_PORT_STATUS_HIGH_SPEED (1u << 10)
#define HUB_PORT_CHANGE_CONNECTION (1u << 16)
#define HUB_PORT_CHANGE_RESET (1u << 20)
