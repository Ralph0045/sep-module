// SPDX-License-Identifier: GPL-2.0-only
// A8/A8X (T7000/T7001) stage1 SEPOS copier for pwned SEP (post-handoff).
// Position-independent; loaded at safe_base + 0x2000 (e.g. 0x005f2000).
//
// Maps AP DRAM source buffer (2 MB aligned) at VA 0x20000000..0x207FFFFF via
// SEP LPAE L2[0x100..0x103], copies [0x2000..sepos_len) to 0x00002000, zeros
// [sepos_len..safe_base), stages [0..0x2000) at safe_base, unmaps 0x20000000,
// and reports completion via mailbox opcode 0xAC ('OKOK' = 0x4f4b4f4b).

#include "a8_sep_abi.h"

.syntax unified
.arch armv7-a
.arm
.text
.balign 4
.global _start

.equ SRC_MAP_VA,   0x20000000

_start:
    b       .Lentry
.Lparams:
    .word   0                      @ +0x04: src_pa_lo
    .word   0                      @ +0x08: src_pa_hi
    .word   0                      @ +0x0c: sepos_len (4-byte aligned, > 0x2000, <= safe_base)
    .word   0                      @ +0x10: expected_w0
    .word   0                      @ +0x14: safe_base (staging addr for first 0x2000 bytes)

.Lentry:
    mov     r12, sp
    movw    sp, #A8_RELOAD_TEMP_SP
    push    {r4-r12, lr}

    adr     r12, .Lparams
    ldm     r12, {r4, r5, r6, r7, r8}
    @ r4 = src_pa_lo
    @ r5 = src_pa_hi
    @ r6 = sepos_len
    @ r7 = expected_w0
    @ r8 = safe_base

    @ Check L2[0x100..0x103] (offsets 0x800..0x81c) are unused (0)
    movw    r10, #:lower16:A8_L2_TABLE_VA
    movt    r10, #:upper16:A8_L2_TABLE_VA
    add     r9, r10, #0x800
    mov     r2, #0
    mov     r3, #4
.Lchk_l2:
    ldr     r0, [r9], #4
    ldr     r1, [r9], #4
    orr     r2, r2, r0
    orr     r2, r2, r1
    subs    r3, r3, #1
    bne     .Lchk_l2
    cmp     r2, #0
    movwne  r0, #:lower16:A8_RELOAD_ERR_L2_BUSY
    movtne  r0, #:upper16:A8_RELOAD_ERR_L2_BUSY
    bne     .Ldone

    @ Map 4 x 2 MB blocks (8 MB) at VA 0x20000000..0x207FFFFF (NS=1, UXN|PXN, AttrIndx=1, SH=10, AF=1)
    add     r9, r10, #0x800
    movw    r0, #0x625
    orr     r0, r4, r0
    orr     r1, r5, #0x00600000
    mov     r2, #4
.Lmap_src:
    str     r0, [r9], #4
    str     r1, [r9], #4
    adds    r0, r0, #0x200000
    adc     r1, r1, #0
    subs    r2, r2, #1
    bne     .Lmap_src

    /* Clean the 32-byte L2[0x100..0x103] range (+0x800..+0x81f; >=32B cache lines). */
    add     r9, r10, #0x800
    mcr     p15, 0, r9, c7, c10, 1 @ DCCMVAC +0x800
    add     r0, r9, #0x1c
    mcr     p15, 0, r0, c7, c10, 1 @ DCCMVAC +0x81c
    dsb     sy
    mov     r0, #0
    mcr     p15, 0, r0, c8, c7, 0  @ TLBIALL
    dsb     sy
    isb     sy

    @ Verify source buffer first word
    movw    r0, #:lower16:SRC_MAP_VA
    movt    r0, #:upper16:SRC_MAP_VA
    ldr     r1, [r0]
    cmp     r1, r7
    beq     .Lhdr_ok
    movw    r11, #:lower16:A8_RELOAD_ERR_BAD_HDR
    movt    r11, #:upper16:A8_RELOAD_ERR_BAD_HDR
    b       .Lunmap

.Lhdr_ok:
    @ Copy [0x2000 .. sepos_len) from SRC_MAP_VA+0x2000 -> 0x00002000
    movw    r0, #:lower16:(SRC_MAP_VA + 0x2000)
    movt    r0, #:upper16:(SRC_MAP_VA + 0x2000)
    mov     r1, #0x2000
    sub     r2, r6, #0x2000
.Lcopy_body16:
    cmp     r2, #16
    blo     .Lcopy_body4
    ldmia   r0!, {r3, r9, r11, r12}
    stmia   r1!, {r3, r9, r11, r12}
    sub     r2, r2, #16
    b       .Lcopy_body16
.Lcopy_body4:
    cmp     r2, #4
    blo     .Lcopy_body_done
    ldr     r3, [r0], #4
    str     r3, [r1], #4
    sub     r2, r2, #4
    b       .Lcopy_body4
.Lcopy_body_done:

    @ Zero [sepos_len .. safe_base)
    mov     r3, #0
.Lzero_tail:
    cmp     r1, r8
    bhs     .Lzero_tail_done
    str     r3, [r1], #4
    b       .Lzero_tail
.Lzero_tail_done:

    @ Copy [0x0000 .. 0x2000) from SRC_MAP_VA -> safe_base (staging)
    movw    r0, #:lower16:SRC_MAP_VA
    movt    r0, #:upper16:SRC_MAP_VA
    mov     r1, r8
    mov     r2, #0x2000
.Lcopy_stage:
    ldmia   r0!, {r3, r9, r11, r12}
    stmia   r1!, {r3, r9, r11, r12}
    subs    r2, r2, #16
    bne     .Lcopy_stage

    dsb     sy
    movw    r11, #:lower16:SEP_PWNED_ACK_OK
    movt    r11, #:upper16:SEP_PWNED_ACK_OK

.Lunmap:
    add     r9, r10, #0x800
    mov     r0, #0
    mov     r1, #8
.Lclr_l2:
    str     r0, [r9], #4
    subs    r1, r1, #1
    bne     .Lclr_l2

    /* Clean the 32-byte L2[0x100..0x103] range (+0x800..+0x81f; >=32B cache lines). */
    add     r9, r10, #0x800
    mcr     p15, 0, r9, c7, c10, 1
    add     r0, r9, #0x1c
    mcr     p15, 0, r0, c7, c10, 1
    dsb     sy
    mov     r0, #0
    mcr     p15, 0, r0, c8, c7, 0  @ TLBIALL
    dsb     sy
    isb     sy

    mov     r0, r11

.Ldone:
    bl      .Lsep_send_ac
    pop     {r4-r12, lr}
    mov     sp, r12
    bx      lr

.Lsep_send_ac:
    movw    r1, #0x00ff
    movt    r1, #SEP_ACK_PEEK
    movw    r2, #:lower16:A8_SEP_MAILBOX_TX
    movt    r2, #:upper16:A8_SEP_MAILBOX_TX
.Ltx_wait:
    ldr     r3, [r2]
    tst     r3, #A8_SEP_TX_FULL
    bne     .Ltx_wait
    str     r1, [r2, #0x10]
    str     r0, [r2, #0x14]
    bx      lr
