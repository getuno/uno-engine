/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm M1: the cell images built into the VM manager. Table of [start, end) pairs, indexed
 * as in manager/sel4/mgr/src/backend.rs (IMAGE_VMM = 0, IMAGE_TEST = 1, IMAGE_VMM_SMP = 2,
 * IMAGE_VMM_MEM = 3, IMAGE_SVM = 4: the service VM's VMM, R1 of gap 2.3),
 * closed by a null pair.
 */
    .section .rodata.uno_cell_images, "a"
    .balign 4096
#ifdef CELL_VMM_PATH
img_vmm_start:
    .incbin CELL_VMM_PATH
img_vmm_end:
#endif
    .balign 4096
img_test_start:
    .incbin CELL_TEST_PATH
img_test_end:
#ifdef CELL_VMM_SMP_PATH
    .balign 4096
img_smp_start:
    .incbin CELL_VMM_SMP_PATH
img_smp_end:
#endif
#ifdef CELL_VMM_MEM_PATH
    .balign 4096
img_mem_start:
    .incbin CELL_VMM_MEM_PATH
img_mem_end:
#endif
#ifdef CELL_SVM_PATH
    .balign 4096
img_svm_start:
    .incbin CELL_SVM_PATH
img_svm_end:
#endif

    .balign 8
    .globl uno_cell_images
uno_cell_images:
#ifdef CELL_VMM_PATH
    .quad img_vmm_start, img_vmm_end
#else
    .quad 0, 0
#endif
    .quad img_test_start, img_test_end
#ifdef CELL_VMM_SMP_PATH
    .quad img_smp_start, img_smp_end
#else
    .quad 0, 0
#endif
#ifdef CELL_VMM_MEM_PATH
    .quad img_mem_start, img_mem_end
#else
    .quad 0, 0
#endif
#ifdef CELL_SVM_PATH
    .quad img_svm_start, img_svm_end
#else
    .quad 0, 0
#endif
    .quad 0, 0
    .size uno_cell_images, . - uno_cell_images
/* image.rs declares the table as [[usize; 2]; 6]; scripts/m1/check-seams.py checks this size (96)
 * at build time (docs/FFI_SEAMS_1110.md, seam I4). */
