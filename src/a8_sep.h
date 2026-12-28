// SPDX-License-Identifier: GPL-2.0-only

#ifndef A8_SEP_H
#define A8_SEP_H

#ifndef __ASSEMBLER__
#include <pongo.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "a8_der.h"
#include "a8_parse.h"
#include "a8_sep_abi.h"

/* Supported Apple SoC IDs */
#define A8_SOC_T7000               0x7000U
#define A8_SOC_T7001               0x7001U

/* SEPFW payload size bounds */
#define A8_SEPFW_MIN_SIZE          0x2000U
#define A8_SEPFW_MAX_SIZE          0x800000U

/* SEPROM mailbox control / panic opcodes */
#define SEP_CTRL_BOOTED            0x0dU
#define SEP_OP_ROM_PANIC           0xffU

/* A8/A8X SEP memory layout offsets */
#define A8_SAFE_VBAR_OFFSET        0x7000U
#define A8_RELOAD_STUB_OFFSET      0x2000U
#define A8_EMU_STUB_OFFSET         0x3000U

/* Saved by sep-pwn-smoke.S at A8_ENTRY_STATE_ADDR (0x0800..0x083b) */
struct a8_entry_state {
    uint32_t r0_sepbp;   /* +0x00 */
    uint32_t r1_tz0_sz;  /* +0x04 */
    uint32_t r2;         /* +0x08 */
    uint32_t r3;         /* +0x0c */
    uint32_t r10;        /* +0x10 */
    uint32_t sp;         /* +0x14 */
    uint32_t lr;         /* +0x18 */
    uint32_t cpsr;       /* +0x1c */
    uint32_t ttbr0_lo;   /* +0x20 */
    uint32_t ttbr0_hi;   /* +0x24 */
    uint32_t ttbcr;      /* +0x28 */
    uint32_t sctlr;      /* +0x2c */
    uint32_t mair0;      /* +0x30 */
    uint32_t vbar;       /* +0x34 */
    uint32_t magic;      /* +0x38 */
};

_Static_assert(sizeof(struct a8_entry_state) == 0x3c, "a8_entry_state size mismatch");

enum a8_boot_mode {
    A8_BOOT_NONE = 0,
    A8_BOOT_UNPWNED,
    A8_BOOT_DIRECT,
    A8_BOOT_EMU,
};

enum a8_aes_dir {
    A8_AES_DECRYPT = 0,
    A8_AES_ENCRYPT = 1,
};

struct a8_sep_state {
    volatile bool is_pwned;
    volatile bool has_done_tz0;
    volatile bool has_booted;
    volatile bool has_panicked;
    volatile bool seprom_left_to_sepos;
    volatile bool seprom_accepted_art;
    volatile uint32_t pwned_peek_val;
    volatile uint32_t pwned_peek_seq;
    volatile uint32_t rand_val;
    volatile uint32_t rand_seq;
    volatile uint64_t last_msg;
    volatile uint32_t msg_count;
};

struct a8_reload_buf {
    void *raw_buf;
    size_t raw_alloc_sz;
    uint8_t *aligned_va;
    uint64_t aligned_pa;
    uint32_t aligned_len;
    uint32_t safe_base;
};

extern struct a8_sep_state a8_sep_state;

static inline bool a8_is_arm32_vector_word(uint32_t w)
{
    return (w & 0xff000000U) == 0xea000000U || (w & 0xffff0000U) == 0xe59f0000U;
}

static inline void a8_secure_zero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

/* Implemented in fast_copy.S: copies 64-byte chunks; size must be a multiple of 64. */
void fast_copy(void *dst, const void *src, size_t size);

/* Implemented in a8_mailbox.c */
void a8_mailbox_init(dt_node_t *sep_dev);
void a8_mailbox_teardown(void);
void a8_mailbox_reset_panic(void);
void a8_mailbox_dump_regs(void);
bool a8_mailbox_send_raw(uint8_t ep, uint8_t tag, uint8_t opcode, uint8_t param, uint32_t data);
bool a8_sep_wait_u32_change(volatile const uint32_t *counter, uint32_t before,
                            uint32_t timeout_ms, bool abort_on_panic);
bool a8_sep_wait_flag(volatile const bool *flag, uint32_t timeout_ms, bool abort_on_panic);
bool a8_sep_wait_msg_since(uint32_t msg_before, uint32_t timeout_ms);

void a8_fuse_lock(void);
bool a8_tz0_get(uint64_t *base, uint64_t *size);
bool a8_tz0_locked(void);

bool a8_seprom_ping(void);
bool a8_seprom_boot_tz0(void);
bool a8_seprom_boot_tz0_async(void);
bool a8_seprom_load_sepos(void *firmware, uint8_t mode);
bool a8_seprom_fwload_async_irqoff(void *firmware, bool is_restore);
bool a8_seprom_artload(void);
bool a8_seprom_resume(void);
bool a8_seprom_panic(void);
bool a8_seprom_rand(void);
bool a8_seprom_execute_opcode(uint8_t operation, uint8_t param, uint32_t data);

/* Implemented in a8_sep_cli.c */
void a8_sep_setup(void);
void a8_sep_teardown(void);
void *a8_sep_get_sepfw(uint64_t *len_out, bool *is_restore_out);
void a8_sep_set_boot_mode(enum a8_boot_mode mode);
bool a8_sep_is_waiting_to_boot(void);

/* Implemented in a8_sep_ops.c */
void a8_sep_regs_cmd(const char *cmd, char *args);
void a8_sep_peek_cmd(const char *cmd, char *args);
void a8_sep_poke_cmd(const char *cmd, char *args);
void a8_sep_jump_cmd(const char *cmd, char *args);
void a8_sep_boot_cmd(const char *cmd, char *args);
void a8_sep_reload_cmd(const char *cmd, char *args);
void a8_sep_emu_cmd(const char *cmd, char *args);
void a8_sep_encrypt_cmd(const char *cmd, char *args);
void a8_sep_decrypt_cmd(const char *cmd, char *args);

/* Implemented in a8_sep_exploit.c */
void a8_sep_observe_cmd(const char *cmd, char *args);
void a8_sep_shc_cmd(const char *cmd, char *args);
void a8_sep_replay_cmd(const char *cmd, char *args);
void a8_sep_load_cmd(const char *cmd, char *args);
void a8_sep_diag(const char *args);

bool a8_sep_pwned_read32(uint32_t addr, uint32_t *val_out);
bool a8_sep_pwned_write32(uint32_t addr, uint32_t val);
bool a8_sep_pwned_write_buf(uint32_t addr, const uint8_t *buf, uint32_t len);
bool a8_sep_pwned_write_and_verify_buf(uint32_t addr, const uint8_t *buf, uint32_t len, const char *tag);
bool a8_sep_get_entry_state(uint32_t *sepbp_out, uint32_t *vbar_out, uint32_t *sctlr_out);
bool a8_sep_alloc_reload_buf(uint32_t sepfw_len, struct a8_reload_buf *out);
bool a8_sep_exec_reload_buf(const struct a8_reload_buf *buf);
void a8_sep_free_reload_buf(struct a8_reload_buf *buf);
bool a8_sep_start_emu(bool boot_only);
#endif

#endif /* A8_SEP_H */
