// SPDX-License-Identifier: GPL-2.0-only
// A8/A8X (T7000/T7001) SEPROM mailbox emulator + stage2 SEPOS handoff stub.
// Position-independent; loaded at safe_base + 0x3000 (e.g. 0x005f3000),
// strictly outside [0x0..safe_base) and below VBAR/SEPB (0x005f7000..0x005f7fff).
//
// Header parameters patched by PongoOS before jump:
//   +0x04: arg_sepbp   (e.g. 0x005f7800)
//   +0x08: arg_vbar    (e.g. 0x005f7000)
//   +0x0c: arg_staging (e.g. 0x005f0000, holds first 0x2000 bytes of SEPOS)
//   +0x10: arg_sctlr   (e.g. 0x00c51878, pre-smoke SCTLR with M=0, C=0, I=1)
//   +0x14: arg_mode    (0 = SEPROM mailbox emulator; 1 = immediate handoff)

#include "a8_sep_abi.h"

.syntax unified
.arch armv7-a
.arm
.text
.balign 4
.global _start

_start:
    b       .Lentry
.Lparams:
    .word   0                      @ +0x04: arg_sepbp
    .word   0                      @ +0x08: arg_vbar
    .word   0                      @ +0x0c: arg_staging
    .word   0                      @ +0x10: arg_sctlr
    .word   0                      @ +0x14: arg_mode

.Lentry:
    cpsid   if
    adr     r12, .Lparams
    ldr     r0, [r12, #0x10]       @ arg_mode
    cmp     r0, #1
    beq     .Ldo_handoff

    mov     r6, #1                 @ state: 1 = pre-TZ0, 2 = post-TZ0
    movw    r5, #0x2468            @ rotating non-zero RAND state
    movt    r5, #0x1357
    movw    r7, #:lower16:A8_SEP_MAILBOX_BASE
    movt    r7, #:upper16:A8_SEP_MAILBOX_BASE

    @ Initial notification: ep=0xff, op=0xd2, data=1 (also confirms emulator active to PongoOS)
    movw    r0, #0x00ff
    movt    r0, #SEP_ACK_TZ0_DONE
    mov     r1, #1
    mov     r2, #0

.Lsend_msg:
    ldr     r3, [r7, #0x20]        @ TX status (0x3da00ba0)
    tst     r3, #A8_SEP_TX_FULL    @ FULL
    bne     .Lsend_msg
    str     r0, [r7, #0x30]        @ TX0 (0x3da00bb0)
    str     r1, [r7, #0x34]        @ TX1 (0x3da00bb4)
    dsb     sy
    isb     sy

    cmp     r2, #1
    beq     .Lpost_tz0
    cmp     r2, #2
    beq     .Lwait_tx_handoff

.Lrecv_loop:
    ldr     r0, [r7, #0x08]        @ RX status (0x3da00b88)
    tst     r0, #A8_SEP_RX_EMPTY   @ EMPTY
    bne     .Lrecv_loop

    ldr     r0, [r7, #0x18]        @ RX0 (0x3da00b98)
    ldr     r1, [r7, #0x1c]        @ RX1 (0x3da00b9c)
    dmb     sy

    ubfx    r2, r0, #16, #8        @ opcode
    cmp     r2, #SEP_OP_GET_STATUS
    beq     .Lop_status
    cmp     r2, #SEP_OP_BOOT_TZ0
    beq     .Lop_tz0
    cmp     r2, #SEP_OP_FWLOAD
    beq     .Lop_fwload
    cmp     r2, #SEP_OP_RAND
    beq     .Lop_rand
    cmp     r2, #SEP_OP_PING
    blo     .Lop_err
    cmp     r2, #SEP_OP_MAX_VALID
    bhi     .Lop_err

    @ Generic ACK for opcodes 1..24 (covers ping=1, artload=7, tree=17, etc.)
    add     r3, r2, #SEP_ACK_OFFSET
    mov     r1, #0
    mov     r2, #0
    b       .Lreply

.Lop_err:
    mov     r3, #SEP_ACK_ERR
    mov     r1, r2
    mov     r2, #0
    b       .Lreply

.Lop_status:
    mov     r3, #SEP_ACK_STATUS
    mov     r1, r6
    mov     r2, #0
    b       .Lreply

.Lop_tz0:
    cmp     r6, #1
    bne     .Lop_err
    mov     r3, #SEP_ACK_BOOT_TZ0
    mov     r1, #0
    mov     r2, #1
    b       .Lreply

.Lpost_tz0:
    mov     r6, #2
    movw    r0, #0x00ff
    movt    r0, #SEP_ACK_TZ0_DONE
    mov     r1, #2
    mov     r2, #0
    b       .Lsend_msg

.Lop_fwload:
    cmp     r6, #1
    beq     .Lop_err
    mov     r3, #SEP_ACK_FWLOAD
    mov     r1, #0
    mov     r2, #2
    b       .Lreply

.Lop_rand:
    @ Note: returns a deterministic linear counter (NOT cryptographic entropy)
    movw    r3, #0x437b
    movt    r3, #0x1321
    add     r5, r5, r3
    mov     r3, #SEP_ACK_RAND
    mov     r1, r5
    mov     r2, #0

.Lreply:
    bic     r0, r0, #0x00ff0000
    orr     r0, r0, #0x00ff
    orr     r0, r0, r3, lsl #16
    b       .Lsend_msg

.Lwait_tx_handoff:
    @ Brief bounded wait for TX FIFO drain so AppleSEPBooter sees SEP_ACK_FWLOAD before SEPOS init
    movw    r3, #0x4000
.Ltx_drain:
    ldr     r0, [r7, #0x20]
    tst     r0, #A8_SEP_TX_EMPTY
    bne     .Ldo_handoff
    subs    r3, r3, #1
    bne     .Ltx_drain

.Ldo_handoff:
    dsb     sy
    adr     r12, .Lparams
    ldm     r12, {r4, r5, r6, r7}
    @ r4 = sepbp
    @ r5 = vbar
    @ r6 = staging (holds first 0x2000 bytes of SEPOS)
    @ r7 = sctlr (e.g. 0x00c51878: M=0, C=0, I=1)

    @ Turn off MMU/D-cache while running 1:1 in identity-mapped safe region.
    @ Precondition: SCTLR.C was already 0 on SEPROM/smoke entry (arg_sctlr),
    @ so there are no dirty D-cache lines to clean before clearing M/C.
    mcr     p15, 0, r7, c1, c0, 0
    dsb     sy
    isb     sy
    mov     r8, #0
    mcr     p15, 0, r8, c8, c7, 0  @ TLBIALL
    dsb     sy
    isb     sy

    @ Copy staged first 0x2000 bytes to 0x00000000
    mov     r0, r6
    mov     r1, #0
    mov     r2, #0x2000
.Lcopy_head:
    ldmia   r0!, {r8, r9, r10, r11}
    stmia   r1!, {r8, r9, r10, r11}
    subs    r2, r2, #16
    bne     .Lcopy_head

    dsb     sy
    mov     r8, #0
    mcr     p15, 0, r8, c7, c5, 0  @ ICIALLU
    mcr     p15, 0, r8, c7, c5, 6  @ BPIALL
    mcr     p15, 0, r8, c8, c7, 0  @ TLBIALL
    dsb     sy
    isb     sy

    @ Restore VBAR and exact SEPROM post-handoff register state, then jump to 0x0
    mcr     p15, 0, r5, c12, c0, 0
    isb     sy
    mov     r0, r4
    mov     r1, #0
    mov     r2, #0
    mov     r3, #0
    mov     r10, #0
    mov     sp, r1
    mov     lr, r1
    bx      r1
