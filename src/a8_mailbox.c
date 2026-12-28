// SPDX-License-Identifier: GPL-2.0-only

#include <pongo.h>
#include <tz/tz.h>
#include "a8_sep.h"
#include "nvram_art.h"

/* A8/A8X fuse controller MMIO offset from gIOBase (0x20e02a000 on T7000/T7001). */
#define A8_FUSE_OFF              0x0e02a000ULL
#define A8_TZ_REG_OFF            0x480ULL
#define A8_MAILBOX_TX_POLLS      1000000U
#define A8_MAILBOX_RX_BATCH      64U
#define A8_MAILBOX_CMD_TIMEOUT_MS    2000U
#define A8_MAILBOX_FWLOAD_TIMEOUT_MS 5000U

#define A8_MBX_INT_RX        0x1000U

struct mailbox_registers32 {
    volatile uint32_t dis_int;  /* 0x00 */
    volatile uint32_t en_int;   /* 0x04 */
    volatile uint32_t snd_sts;  /* 0x08 */
    uint32_t _pad0;             /* 0x0c */
    volatile uint32_t snd0;     /* 0x10 */
    volatile uint32_t snd1;     /* 0x14 */
    uint32_t _pad1[2];          /* 0x18..0x1f */
    volatile uint32_t recv_sts; /* 0x20 */
    uint32_t _pad2[5];          /* 0x24..0x37 */
    volatile uint32_t recv0;    /* 0x38 */
    volatile uint32_t recv1;    /* 0x3c */
};

_Static_assert(offsetof(struct mailbox_registers32, snd0)     == 0x10, "snd0 offset");
_Static_assert(offsetof(struct mailbox_registers32, recv_sts) == 0x20, "recv_sts offset");
_Static_assert(offsetof(struct mailbox_registers32, recv0)    == 0x38, "recv0 offset");
_Static_assert(offsetof(struct mailbox_registers32, recv1)    == 0x3c, "recv1 offset");

struct __attribute__((packed)) a8_sep_message {
    uint8_t ep;
    uint8_t tag;
    uint8_t opcode;
    uint8_t param;
    uint32_t data;
};

_Static_assert(sizeof(struct a8_sep_message) == 8, "a8_sep_message size mismatch");

union a8_sep_message_u {
    struct a8_sep_message msg;
    uint64_t val;
};

static volatile struct mailbox_registers32 *a8_mailbox_regs32;
static uint64_t a8_sep_panic_buf[8];
static uint32_t a8_sep_panic_words;

struct a8_sep_state a8_sep_state;

void a8_fuse_lock(void)
{
    volatile uint32_t *fuse = (volatile uint32_t *)(gIOBase + A8_FUSE_OFF);
    fuse[1] |= 0x80000000U;
}

static inline volatile uint32_t *a8_tz_regs(void)
{
    return (volatile uint32_t *)(gIOBase + A8_TZ_REG_OFF);
}

bool a8_tz0_get(uint64_t *base, uint64_t *size)
{
    volatile uint32_t *reg = a8_tz_regs();
    uint32_t start = reg[0];
    uint32_t end = reg[1];
    if (end < start) {
        return false;
    }
    if (base) *base = ((uint64_t)start << 12) + 0x800000000ULL;
    if (size) *size = ((uint64_t)(end - start + 1U) << 12);
    return true;
}

bool a8_tz0_locked(void)
{
    return a8_tz_regs()[4] != 0;
}

static inline bool a8_mailbox_write(uint64_t value)
{
    if (!a8_mailbox_regs32) {
        iprintf("[sep] mailbox not initialized\n");
        return false;
    }
    for (uint32_t i = 0; i < A8_MAILBOX_TX_POLLS; i++) {
        if ((a8_mailbox_regs32->snd_sts & A8_SEP_TX_FULL) == 0) {
            a8_mailbox_regs32->snd0 = (uint32_t)(value & 0xffffffffULL);
            a8_mailbox_regs32->snd1 = (uint32_t)((value >> 32) & 0xffffffffULL);
            return true;
        }
    }
    iprintf("[sep] mailbox TX timeout (snd_sts=0x%x)\n", a8_mailbox_regs32->snd_sts);
    return false;
}

static inline uint64_t a8_mailbox_read(void)
{
    uint32_t lo = a8_mailbox_regs32->recv0;
    uint32_t hi = a8_mailbox_regs32->recv1;
    return ((uint64_t)lo) | (((uint64_t)hi) << 32);
}

bool a8_mailbox_send_raw(uint8_t ep, uint8_t tag, uint8_t opcode, uint8_t param, uint32_t data)
{
    union a8_sep_message_u msg;
    msg.msg.ep = ep;
    msg.msg.tag = tag;
    msg.msg.opcode = opcode;
    msg.msg.param = param;
    msg.msg.data = data;
    return a8_mailbox_write(msg.val);
}

bool a8_seprom_execute_opcode(uint8_t operation, uint8_t param, uint32_t data)
{
    return a8_mailbox_send_raw(SEP_EP_ROM, 0x0, operation, param, data);
}

void a8_mailbox_reset_panic(void)
{
    disable_interrupts();
    a8_sep_panic_words = 0;
    a8_sep_state.has_panicked = false;
    enable_interrupts();
}

static void a8_handle_seprom_msg(union a8_sep_message_u msg)
{
    switch (msg.msg.opcode) {
        case SEP_OP_ROM_PANIC:
            iprintf("[sep] SEPROM panic! (data=0x%x)\n", msg.msg.data);
            a8_sep_state.has_panicked = true;
            break;
        case SEP_ACK_RAND:
            a8_sep_state.rand_val = msg.msg.data;
            __asm__ volatile("dmb sy" ::: "memory");
            a8_sep_state.rand_seq++;
            break;
        case SEP_ACK_FWLOAD:
            a8_sep_state.seprom_left_to_sepos = true;
            break;
        case (SEP_OP_ARTLOAD + SEP_ACK_OFFSET):
            a8_sep_state.seprom_accepted_art = true;
            break;
        case SEP_ACK_TZ0_DONE:
            __asm__ volatile("dmb sy" ::: "memory");
            a8_sep_state.has_done_tz0 = true;
            break;
        case SEP_ACK_PWNED:
            iprintf("sep pwned: successfully obtained SEPROM code execution\n");
            a8_sep_state.is_pwned = true;
            break;
        case SEP_ACK_PEEK:
            a8_sep_state.pwned_peek_val = msg.msg.data;
            __asm__ volatile("dmb sy" ::: "memory");
            a8_sep_state.pwned_peek_seq++;
            break;
        default:
            break;
    }
}

static void a8_handle_msg(union a8_sep_message_u msg)
{
    a8_sep_state.last_msg = msg.val;
    if (msg.msg.ep == SEP_EP_ROM) {
        a8_handle_seprom_msg(msg);
        if (!a8_sep_state.has_panicked) {
            return;
        }
    } else if (msg.msg.ep == SEP_EP_CTRL) {
        if (msg.msg.opcode == SEP_CTRL_BOOTED) {
            iprintf("[sep] SEPOS booted!\n");
            a8_sep_state.has_booted = true;
        } else {
            iprintf("[sep] ctrl msg: ep=%x tag=%x op=%x param=%x data=%x\n",
                    msg.msg.ep, msg.msg.tag, msg.msg.opcode, msg.msg.param, msg.msg.data);
        }
        return;
    }

    if (a8_sep_state.has_panicked && a8_sep_panic_words < 8) {
        a8_sep_panic_buf[a8_sep_panic_words++] = msg.val;
        if (a8_sep_panic_words == 8) {
            hexdump(a8_sep_panic_buf, sizeof(a8_sep_panic_buf));
            panic("SEPROM panicked; RIP");
        }
    }
}

static void a8_sep_check_mailbox(void)
{
    for (uint32_t n = 0; n < A8_MAILBOX_RX_BATCH && (a8_mailbox_regs32->recv_sts & A8_SEP_RX_EMPTY) == 0; n++) {
        union a8_sep_message_u msg;
        msg.val = a8_mailbox_read();
        a8_handle_msg(msg);
        __asm__ volatile("dmb sy" ::: "memory");
        a8_sep_state.msg_count++;
    }
}

static void a8_sep_irq(void)
{
    while (1) {
        a8_sep_check_mailbox();
        task_exit_irq();
    }
}

bool a8_sep_wait_u32_change(volatile const uint32_t *counter, uint32_t before,
                            uint32_t timeout_ms, bool abort_on_panic)
{
    uint32_t iters = timeout_ms * 10U;
    for (uint32_t i = 0; i < iters; i++) {
        __asm__ volatile("dmb sy" ::: "memory");
        if (*counter != before) {
            return true;
        }
        if (abort_on_panic && a8_sep_state.has_panicked) {
            return false;
        }
        usleep(100);
    }
    __asm__ volatile("dmb sy" ::: "memory");
    return *counter != before;
}

bool a8_sep_wait_flag(volatile const bool *flag, uint32_t timeout_ms, bool abort_on_panic)
{
    uint32_t iters = timeout_ms * 10U;
    for (uint32_t i = 0; i < iters; i++) {
        __asm__ volatile("dmb sy" ::: "memory");
        if (*flag) {
            return true;
        }
        if (abort_on_panic && a8_sep_state.has_panicked) {
            return false;
        }
        usleep(100);
    }
    __asm__ volatile("dmb sy" ::: "memory");
    return *flag;
}

bool a8_sep_wait_msg_since(uint32_t msg_before, uint32_t timeout_ms)
{
    return a8_sep_wait_u32_change(&a8_sep_state.msg_count, msg_before, timeout_ms, true);
}

static bool a8_seprom_exec_and_wait_msg(uint8_t op, uint8_t param, uint32_t data,
                                        uint32_t timeout_ms, const char *label)
{
    disable_interrupts();
    uint32_t msg_before = a8_sep_state.msg_count;
    bool sent = a8_seprom_execute_opcode(op, param, data);
    enable_interrupts();
    if (!sent) {
        return false;
    }
    if (!a8_sep_wait_msg_since(msg_before, timeout_ms)) {
        iprintf("[sep] %s: timed out\n", label);
        return false;
    }
    return true;
}

bool a8_seprom_ping(void)
{
    return a8_seprom_exec_and_wait_msg(SEP_OP_PING, 0, 0, A8_MAILBOX_CMD_TIMEOUT_MS, "ping");
}

bool a8_seprom_boot_tz0(void)
{
    a8_fuse_lock();
    disable_interrupts();
    a8_sep_state.has_done_tz0 = false;
    bool sent = a8_seprom_execute_opcode(SEP_OP_BOOT_TZ0, 0, 0);
    enable_interrupts();
    if (!sent) {
        return false;
    }
    if (!a8_sep_wait_flag(&a8_sep_state.has_done_tz0, A8_MAILBOX_CMD_TIMEOUT_MS, true)) {
        if (!a8_sep_state.has_panicked) {
            iprintf("[sep] boot_tz0: timed out\n");
        }
        return false;
    }
    return true;
}

bool a8_seprom_boot_tz0_async(void)
{
    a8_fuse_lock();
    disable_interrupts();
    bool ok = a8_seprom_execute_opcode(SEP_OP_BOOT_TZ0, 0, 0);
    enable_interrupts();
    return ok;
}

bool a8_seprom_load_sepos(void *firmware, uint8_t mode)
{
    if (!firmware) {
        iprintf("[sep] fwload: no SEPFW buffer loaded\n");
        return false;
    }
    return a8_seprom_exec_and_wait_msg(SEP_OP_FWLOAD, mode,
                                       (uint32_t)(vatophys((uint64_t)firmware) >> 12),
                                       A8_MAILBOX_FWLOAD_TIMEOUT_MS, "fwload");
}

/*
 * Leaves interrupts disabled on success so callers can run timing-sensitive
 * polling loops; caller must call enable_interrupts().
 */
bool a8_seprom_fwload_async_irqoff(void *firmware, bool is_restore)
{
    if (!firmware) {
        iprintf("[sep] fwload_async: no SEPFW buffer loaded\n");
        return false;
    }
    uint8_t mode = is_restore ? 1U : 0U;
    disable_interrupts();
    if (!a8_seprom_execute_opcode(SEP_OP_FWLOAD, mode, (uint32_t)(vatophys((uint64_t)firmware) >> 12))) {
        enable_interrupts();
        return false;
    }
    return true;
}

static bool a8_seprom_load_art_pa(uint64_t art_pa, uint8_t mode)
{
    return a8_seprom_exec_and_wait_msg(SEP_OP_ARTLOAD, mode,
                                       (uint32_t)(art_pa >> 12),
                                       A8_MAILBOX_CMD_TIMEOUT_MS, "artload");
}

bool a8_seprom_artload(void)
{
    if (!loader_xfer_recv_count) {
        nvram_art_t art;
        int rc = nvram_art_load(&art);
        if (rc != NVRAM_ART_OK) {
            iprintf("[sep] nvram_art_load failed: %d\n", rc);
            return false;
        }
        bool ok = a8_seprom_load_art_pa(art.art_pa, 0);
        nvram_art_release(&art);
        return ok;
    }

    size_t art_len = loader_xfer_recv_count;
    if (art_len > NVRAM_ART_PAGE_SIZE) {
        iprintf("[sep] artload: USB payload too large (%zu > %u)\n", art_len, NVRAM_ART_PAGE_SIZE);
        return false;
    }
    void *art_buf = alloc_contig(NVRAM_ART_PAGE_SIZE);
    if (!art_buf) {
        iprintf("[sep] artload: alloc_contig failed\n");
        return false;
    }
    uint64_t art_pa = vatophys_static(art_buf);
    if (((uintptr_t)art_buf & (NVRAM_ART_PAGE_SIZE - 1u)) ||
        (art_pa & (NVRAM_ART_PAGE_SIZE - 1u))) {
        iprintf("[sep] artload: unaligned ART buffer\n");
        free_contig(art_buf, NVRAM_ART_PAGE_SIZE);
        return false;
    }
    memset(art_buf, 0, NVRAM_ART_PAGE_SIZE);
    memcpy(art_buf, loader_xfer_recv_data, art_len);
    cache_clean_and_invalidate(art_buf, NVRAM_ART_PAGE_SIZE);

    bool ok = a8_seprom_load_art_pa(art_pa, 0);
    if (ok) {
        loader_xfer_recv_count = 0;
    }
    free_contig(art_buf, NVRAM_ART_PAGE_SIZE);
    return ok;
}

bool a8_seprom_resume(void)
{
    return a8_seprom_exec_and_wait_msg(SEP_OP_RESUME, 0, 0, A8_MAILBOX_CMD_TIMEOUT_MS, "resume");
}

bool a8_seprom_panic(void)
{
    return a8_seprom_exec_and_wait_msg(SEP_OP_PANIC, 0, 0, A8_MAILBOX_CMD_TIMEOUT_MS, "panic");
}

bool a8_seprom_rand(void)
{
    disable_interrupts();
    uint32_t seq_before = a8_sep_state.rand_seq;
    bool sent = a8_seprom_execute_opcode(SEP_OP_RAND, 0, 0);
    enable_interrupts();
    if (!sent) {
        return false;
    }
    if (!a8_sep_wait_u32_change(&a8_sep_state.rand_seq, seq_before, A8_MAILBOX_CMD_TIMEOUT_MS, true)) {
        iprintf("[sep] rand: timed out\n");
        return false;
    }
    iprintf("[sep] rand: 0x%x\n", a8_sep_state.rand_val);
    return true;
}

void a8_mailbox_dump_regs(void)
{
    if (!a8_mailbox_regs32) {
        iprintf("[sep] MBX32: not initialized\n");
        return;
    }
    iprintf("[sep] MBX32: dis=0x%x en=0x%x snd_sts=0x%x recv_sts=0x%x\n",
            a8_mailbox_regs32->dis_int, a8_mailbox_regs32->en_int,
            a8_mailbox_regs32->snd_sts, a8_mailbox_regs32->recv_sts);
}

void a8_mailbox_teardown(void)
{
    if (a8_mailbox_regs32) {
        a8_mailbox_regs32->dis_int = A8_MBX_INT_RX;
        __asm__ volatile("dsb sy");
    }
}

void a8_mailbox_init(dt_node_t *sep_dev)
{
    size_t len = 0;
    uint64_t *reg = dt_prop(sep_dev, "reg", &len);
    if (!reg || len < 16) {
        panic("a8_mailbox_init: sep reg prop too short");
    }
    a8_mailbox_regs32 = (volatile struct mailbox_registers32 *)(reg[0] + gIOBase + 0x1000ULL);

    uint32_t *ints = dt_prop(sep_dev, "interrupts", &len);
    if (!ints || len != 16) {
        panic("a8_mailbox_init: sep interrupts != 4");
    }

    struct task *sep_irq_task = task_create_extended("a8sep", a8_sep_irq, TASK_IRQ_HANDLER | TASK_PREEMPT, 0);
    for (uint32_t i = 0; i < len / 4; i++) {
        task_bind_to_irq(sep_irq_task, (int)ints[i]);
    }
    task_release(sep_irq_task);

    a8_mailbox_reset_panic();
    a8_mailbox_regs32->dis_int = 0;
    a8_mailbox_regs32->en_int = A8_MBX_INT_RX;
}
