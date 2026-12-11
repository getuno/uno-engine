/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* For the CBMC harnesses of engine.c: the seL4 calls of the memory paths as a kernel that answers
 * anything (any error code, any value; for page mapping, one value of each answer engine.c tells
 * apart, below). Included after engine.c by a harness. */
seL4_Error nondet_sel4_error(void);
seL4_Word nondet_sel4_word(void);
_Bool nondet_bool_k(void);

seL4_Error seL4_Untyped_Retype(seL4_CPtr a, seL4_Word b, seL4_Word c, seL4_CPtr d, seL4_Word e, seL4_Word f, seL4_Word g, seL4_Word h)
{ (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; return nondet_sel4_error(); }
seL4_Error seL4_CNode_Copy(seL4_CPtr a, seL4_Word b, uint8_t c, seL4_CPtr d, seL4_Word e, uint8_t f, seL4_CapRights_t g)
{ (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; return nondet_sel4_error(); }
seL4_Error seL4_CNode_Move(seL4_CPtr a, seL4_Word b, uint8_t c, seL4_CPtr d, seL4_Word e, uint8_t f)
{ (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return nondet_sel4_error(); }
seL4_Error seL4_CNode_Delete(seL4_CPtr a, seL4_Word b, uint8_t c) { (void)a; (void)b; (void)c; return nondet_sel4_error(); }
seL4_Error seL4_CNode_Revoke(seL4_CPtr a, seL4_Word b, uint8_t c) { (void)a; (void)b; (void)c; return nondet_sel4_error(); }
/* Page_Map: engine.c tells three answers apart (mapped, a table missing, any other error: it dies),
 * so one value of each class stands for all (it keeps the loop of cell_map_only/map_own short for
 * the checker). A table can be missing only for the first page of a 64 KiB cluster: clusters are
 * 64 KiB-aligned, so a cluster lies inside one 2 MiB page table, which its first page found or
 * created; the other pages map or fail. */
seL4_Error seL4_X86_Page_Map(seL4_CPtr a, seL4_CPtr b, seL4_Word c, seL4_CapRights_t d, seL4_Word e)
{
    (void)a; (void)b; (void)d; (void)e;
    if (nondet_bool_k()) return seL4_NoError;
    if ((c & (BLK - 1)) == 0 && nondet_bool_k()) return seL4_FailedLookup;
    return (seL4_Error)1;   /* seL4_InvalidArgument: any other error */
}
seL4_Error seL4_X86_Page_Unmap(seL4_CPtr a) { (void)a; return nondet_sel4_error(); }
seL4_Error seL4_X86_PDPT_Map(seL4_CPtr a, seL4_CPtr b, seL4_Word c, seL4_Word d) { (void)a; (void)b; (void)c; (void)d; return nondet_sel4_error(); }
seL4_Error seL4_X86_PageDirectory_Map(seL4_CPtr a, seL4_CPtr b, seL4_Word c, seL4_Word d) { (void)a; (void)b; (void)c; (void)d; return nondet_sel4_error(); }
seL4_Error seL4_X86_PageTable_Map(seL4_CPtr a, seL4_CPtr b, seL4_Word c, seL4_Word d) { (void)a; (void)b; (void)c; (void)d; return nondet_sel4_error(); }
/* The missing level: arch_pt_type and arch_pt_map tell a PDPT, a page directory and anything else
 * (a page table) apart; one value of each. */
seL4_Word seL4_MappingFailedLookupLevel(void)
{
    if (nondet_bool_k()) return SEL4_MAPPING_LOOKUP_NO_PDPT;
    if (nondet_bool_k()) return SEL4_MAPPING_LOOKUP_NO_PD;
    return nondet_sel4_word();
}
seL4_Error seL4_TCB_Suspend(seL4_CPtr a) { (void)a; return nondet_sel4_error(); }
void seL4_Send(seL4_CPtr a, seL4_MessageInfo_t b) { (void)a; (void)b; }
void seL4_Signal(seL4_CPtr a) { (void)a; }
void seL4_Yield(void) {}
