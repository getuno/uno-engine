/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Host stand-ins for the seL4/Microkit names engine.c uses: enough to compile it with the host's
 * gcc (`make -C cell-system engine-check`, -fsyntax-only) where no Microkit SDK is installed. Types
 * and arities are loose on purpose; the image build with the real SDK is the real check. */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#define CONFIG_ARCH_X86_64 1
typedef unsigned long seL4_Word;
typedef seL4_Word seL4_CPtr;
typedef int seL4_Error;
typedef struct { seL4_Word words[1]; } seL4_CapRights_t;
typedef struct { seL4_Word words[1]; } seL4_MessageInfo_t;
typedef struct { seL4_Word words[1]; } seL4_CNode_CapData_t;
typedef struct { int error; seL4_Word consumed; } seL4_SchedContext_Consumed_t;
typedef struct { seL4_Word rip, rsp, rflags, rax, rbx, rcx, rdx, rsi, rdi, rbp, r8, r9, r10, r11, r12, r13, r14, r15, fs_base, gs_base; } seL4_UserContext;
typedef unsigned microkit_channel;
enum { seL4_NoError = 0, seL4_FailedLookup = 6 };
enum { seL4_UntypedObject, seL4_TCBObject, seL4_EndpointObject, seL4_NotificationObject, seL4_CapTableObject,
       seL4_SchedContextObject, seL4_ReplyObject, seL4_X64_PML4Object, seL4_X86_4K, seL4_X86_LargePageObject,
       seL4_X86_PDPTObject, seL4_X86_PageDirectoryObject, seL4_X86_PageTableObject };
#define seL4_WordBits 64
#define seL4_PageBits 12
#define seL4_LargePageBits 21
#define seL4_PageTableBits 12
#define seL4_SlotBits 5
#define seL4_TCBBits 11
#define seL4_EndpointBits 4
#define seL4_NotificationBits 6
#define seL4_ReplyBits 5
#define seL4_VSpaceBits 12
#define seL4_CapNull 0
#define seL4_Fault_VMFault 5
#define seL4_Fault_Timeout 6
#define seL4_VMFault_IP 0
#define seL4_VMFault_Addr 1
#define seL4_VMFault_PrefetchFault 2
#define seL4_Timeout_Consumed 1
#define seL4_X86_Default_VMAttributes 0
#define seL4_X86_ExecuteNever 0
#define SEL4_MAPPING_LOOKUP_NO_PDPT 1
#define SEL4_MAPPING_LOOKUP_NO_PD 2
#define PD_ROOT_CAP_BITS 1
#define CONFIG_RETYPE_FAN_OUT_LIMIT 256
extern const seL4_CapRights_t seL4_AllRights, seL4_CanRead, seL4_CanWrite, seL4_ReadWrite;
seL4_Error seL4_Untyped_Retype(seL4_CPtr, seL4_Word, seL4_Word, seL4_CPtr, seL4_Word, seL4_Word, seL4_Word, seL4_Word);
seL4_Error seL4_CNode_Copy(seL4_CPtr, seL4_Word, uint8_t, seL4_CPtr, seL4_Word, uint8_t, seL4_CapRights_t);
seL4_Error seL4_CNode_Mint(seL4_CPtr, seL4_Word, uint8_t, seL4_CPtr, seL4_Word, uint8_t, seL4_CapRights_t, seL4_Word);
seL4_Error seL4_CNode_Move(seL4_CPtr, seL4_Word, uint8_t, seL4_CPtr, seL4_Word, uint8_t);
seL4_Error seL4_CNode_Delete(seL4_CPtr, seL4_Word, uint8_t);
seL4_Error seL4_CNode_Revoke(seL4_CPtr, seL4_Word, uint8_t);
seL4_CNode_CapData_t seL4_CNode_CapData_new(seL4_Word, seL4_Word);
seL4_Error seL4_X86_Page_Map(seL4_CPtr, seL4_CPtr, seL4_Word, seL4_CapRights_t, seL4_Word);
seL4_Error seL4_X86_Page_Unmap(seL4_CPtr);
seL4_Error seL4_ARM_Page_Unmap(seL4_CPtr);
seL4_Error seL4_X86_PDPT_Map(seL4_CPtr, seL4_CPtr, seL4_Word, seL4_Word);
seL4_Error seL4_X86_PageDirectory_Map(seL4_CPtr, seL4_CPtr, seL4_Word, seL4_Word);
seL4_Error seL4_X86_PageTable_Map(seL4_CPtr, seL4_CPtr, seL4_Word, seL4_Word);
seL4_Error seL4_X86_ASIDPool_Assign(seL4_CPtr, seL4_CPtr);
seL4_Word seL4_MappingFailedLookupLevel(void);
seL4_Error seL4_TCB_Configure(seL4_CPtr, seL4_CPtr, seL4_Word, seL4_CPtr, seL4_Word, seL4_Word, seL4_CPtr);
seL4_Error seL4_TCB_SetSchedParams(seL4_CPtr, seL4_CPtr, seL4_Word, seL4_Word, seL4_CPtr, seL4_CPtr);
seL4_Error seL4_TCB_SetTimeoutEndpoint(seL4_CPtr, seL4_CPtr);
seL4_Error seL4_TCB_WriteRegisters(seL4_CPtr, seL4_Word, seL4_Word, seL4_Word, seL4_UserContext *);
seL4_Error seL4_TCB_ReadRegisters(seL4_CPtr, seL4_Word, seL4_Word, seL4_Word, seL4_UserContext *);
seL4_Error seL4_TCB_Suspend(seL4_CPtr);
seL4_Error seL4_SchedControl_ConfigureFlags(seL4_CPtr, seL4_CPtr, uint64_t, uint64_t, seL4_Word, seL4_Word, seL4_Word);
seL4_SchedContext_Consumed_t seL4_SchedContext_Consumed(seL4_CPtr);
seL4_MessageInfo_t seL4_Recv(seL4_CPtr, seL4_Word *, seL4_CPtr);
void seL4_Send(seL4_CPtr, seL4_MessageInfo_t);
void seL4_Signal(seL4_CPtr);
void seL4_Yield(void);
seL4_Word seL4_GetMR(int);
seL4_MessageInfo_t seL4_MessageInfo_new(seL4_Word, seL4_Word, seL4_Word, seL4_Word);
seL4_Word seL4_MessageInfo_get_label(seL4_MessageInfo_t);
void microkit_notify(microkit_channel);
void microkit_x86_ioport_write_8(seL4_Word, seL4_Word, seL4_Word);
seL4_Word microkit_x86_ioport_read_8(seL4_Word, seL4_Word);
/* the node watchdog channel (engine.c wdog_tick) */
typedef seL4_MessageInfo_t microkit_msginfo;
microkit_msginfo microkit_ppcall(microkit_channel, microkit_msginfo);
microkit_msginfo microkit_msginfo_new(seL4_Word, seL4_Word);
seL4_Word microkit_msginfo_get_label(microkit_msginfo);
void microkit_mr_set(uint8_t, seL4_Word);
seL4_Word microkit_mr_get(uint8_t);
