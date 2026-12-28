// SPDX-License-Identifier: GPL-2.0-only

#ifndef A8_SEP_ABI_H
#define A8_SEP_ABI_H

#ifdef __ASSEMBLER__
#define A8_U32(x) x
#else
#define A8_U32(x) x##U
#endif

/* A8/A8X SEP MMIO mailbox registers and flags */
#define A8_SEP_MAILBOX_BASE        A8_U32(0x3DA00B80)
#define A8_SEP_MAILBOX_TX          A8_U32(0x3DA00BA0)
#define A8_SEP_TX_FULL             A8_U32(0x10000)
#define A8_SEP_TX_EMPTY            A8_U32(0x20000)
#define A8_SEP_RX_EMPTY            A8_U32(0x20000)

/* SEPROM mailbox endpoints, opcodes, and acks */
#define SEP_EP_CTRL                A8_U32(0x00)
#define SEP_EP_ROM                 A8_U32(0xFF)

#define SEP_OP_PING                A8_U32(1)
#define SEP_OP_GET_STATUS          A8_U32(2)
#define SEP_OP_BOOT_TZ0            A8_U32(5)
#define SEP_OP_FWLOAD              A8_U32(6)
#define SEP_OP_ARTLOAD             A8_U32(7)
#define SEP_OP_RESUME              A8_U32(8)
#define SEP_OP_PANIC               A8_U32(10)
#define SEP_OP_RAND                A8_U32(16)
#define SEP_OP_MAX_VALID           A8_U32(24)

#define SEP_ACK_OFFSET             100
#define SEP_ACK_STATUS             (SEP_OP_GET_STATUS + SEP_ACK_OFFSET)
#define SEP_ACK_BOOT_TZ0           (SEP_OP_BOOT_TZ0 + SEP_ACK_OFFSET)
#define SEP_ACK_FWLOAD             (SEP_OP_FWLOAD + SEP_ACK_OFFSET)
#define SEP_ACK_RAND               (SEP_OP_RAND + SEP_ACK_OFFSET)
#define SEP_ACK_PWNED              A8_U32(0xAB)
#define SEP_ACK_PEEK               A8_U32(0xAC)
#define SEP_ACK_ERR                A8_U32(0xC7)
#define SEP_ACK_TZ0_DONE           A8_U32(0xD2)

/* Pwned smoke & stage1 reload protocol */
#define SEP_PWNED_PEEK_OPCODE      A8_U32(0xC0)
#define SEP_PWNED_POKE_ADDR_OPCODE A8_U32(0xC1)
#define SEP_PWNED_POKE_DATA_OPCODE A8_U32(0xC2)
#define SEP_PWNED_BRANCH_OPCODE    A8_U32(0xC3)
#define SEP_PWNED_ACK_OK           A8_U32(0x4F4B4F4B) /* 'OKOK' */

#define A8_RELOAD_TEMP_SP          A8_U32(0x0F00)
#define A8_RELOAD_ERR_L2_BUSY      A8_U32(0xDEAD0001)
#define A8_RELOAD_ERR_BAD_HDR      A8_U32(0xDEAD0002)

/* A8/A8X SEP memory layout */
#define A8_ENTRY_STATE_ADDR        A8_U32(0x0800)
#define A8_ENTRY_STATE_MAGIC       A8_U32(0x53415645) /* 'SAVE' */
#define A8_L2_TABLE_VA             A8_U32(0x101F0000)

#endif /* A8_SEP_ABI_H */
