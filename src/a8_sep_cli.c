// SPDX-License-Identifier: GPL-2.0-only

#include <pongo.h>
#include <tz/tz.h>
#include "a8_sep.h"

static bool a8_sep_initialized;
static bool a8_xnu_expects_booted;
static void *a8_sepfw;
static uint64_t a8_sepfw_len;
static uint64_t a8_sepfw_alloc_len;
static bool a8_sepfw_is_restore;
static void *a8_dt_sepfw;
static uint64_t a8_dt_sepfw_len;

static void (*a8_prev_sep_boot_hook)(void);
static enum a8_boot_mode a8_boot_mode;

void *a8_sep_get_sepfw(uint64_t *len_out, bool *is_restore_out)
{
    if (len_out) *len_out = a8_sepfw_len;
    if (is_restore_out) *is_restore_out = a8_sepfw_is_restore;
    return a8_sepfw;
}

bool a8_sep_is_waiting_to_boot(void)
{
    return a8_boot_mode != A8_BOOT_NONE;
}

void a8_sep_set_boot_mode(enum a8_boot_mode mode)
{
    a8_boot_mode = mode;
}

static int a8_parse_sepfw(struct a8_sep_image *img)
{
    if (!a8_sepfw || !a8_sepfw_len || a8_sepfw_len > UINT32_MAX) {
        iprintf("[sep] missing or invalid SEPFW buffer\n");
        return A8_DER_EINVAL;
    }
    int rv = a8_parse_sep_image(a8_sepfw, (size_t)a8_sepfw_len, img, false);
    if (rv == A8_DER_OK) {
        a8_sepfw_is_restore = (img->type == FOURCC_RSEP);
    }
    return rv;
}

static void a8_sep_sepfw_cmd(const char *cmd, char *args)
{
    (void)cmd;
    (void)args;
    struct a8_sep_image img;
    if (loader_xfer_recv_count) {
        int rv = a8_parse_sep_image(loader_xfer_recv_data, loader_xfer_recv_count, &img, false);
        if (rv != A8_DER_OK) {
            iprintf("[sep] SEPFW parse failed (%d), keeping previous SEPFW\n", rv);
            return;
        }

        void *buf = NULL;
        uint64_t alloc_len = 0;
        if (a8_dt_sepfw && loader_xfer_recv_count <= a8_dt_sepfw_len) {
            buf = a8_dt_sepfw;
            alloc_len = a8_dt_sepfw_len;
        } else {
            alloc_len = ((uint64_t)loader_xfer_recv_count + PAGE_MASK) & ~(uint64_t)PAGE_MASK;
            if (alloc_len > UINT32_MAX) {
                iprintf("[sep] SEPFW too large (%llu bytes)\n", (unsigned long long)alloc_len);
                return;
            }
            buf = alloc_contig((uint32_t)alloc_len);
            if (!buf) {
                iprintf("[sep] alloc_contig(%llu) failed\n", (unsigned long long)alloc_len);
                return;
            }
        }

        memcpy(buf, loader_xfer_recv_data, loader_xfer_recv_count);
        if (alloc_len > loader_xfer_recv_count) {
            memset((uint8_t *)buf + loader_xfer_recv_count, 0,
                   (size_t)(alloc_len - loader_xfer_recv_count));
        }
        cache_clean_and_invalidate(buf, (size_t)alloc_len);

        if (a8_sepfw && a8_sepfw != a8_dt_sepfw) {
            free_contig(a8_sepfw, (uint32_t)a8_sepfw_alloc_len);
        }
        a8_sepfw = buf;
        a8_sepfw_len = loader_xfer_recv_count;
        a8_sepfw_alloc_len = alloc_len;
        a8_sepfw_is_restore = (img.type == FOURCC_RSEP);
        loader_xfer_recv_count = 0;
        iprintf("[sep] SEPFW loaded (%llu bytes)\n", (unsigned long long)a8_sepfw_len);
        return;
    }

    int rv = a8_parse_sepfw(&img);
    if (rv != A8_DER_OK) {
        iprintf("[sep] SEPFW parse failed (%d)\n", rv);
    } else {
        iprintf("[sep] SEPFW loaded (%llu bytes)\n", (unsigned long long)a8_sepfw_len);
    }
}

static void a8_sep_send_cmd(const char *cmd, char *args)
{
    (void)cmd;
    uint32_t vals[5] = {0, 0, 0, 0, 0};
    char *cursor = args;
    int count = 0;
    for (; count < 5; count++) {
        char *tok = a8_next_token(&cursor);
        if (!tok) {
            break;
        }
        if (!a8_parse_u32_hex(tok, &vals[count])) {
            iprintf("[sep] invalid hex argument: %s\n", tok);
            return;
        }
    }
    if (count < 3) {
        iprintf("sep send usage: sep send <ep> <tag> <op> [param] [data]\n");
        return;
    }
    if (vals[0] > 0xffU || vals[1] > 0xffU || vals[2] > 0xffU || vals[3] > 0xffU) {
        iprintf("[sep] send: ep/tag/op/param must be <= 0xff\n");
        return;
    }

    iprintf("[sep] send: ep=0x%x tag=0x%x op=0x%x param=0x%x data=0x%x\n",
            vals[0], vals[1], vals[2], vals[3], vals[4]);

    disable_interrupts();
    uint32_t msg_before = a8_sep_state.msg_count;
    bool sent = a8_mailbox_send_raw((uint8_t)vals[0], (uint8_t)vals[1],
                                    (uint8_t)vals[2], (uint8_t)vals[3], vals[4]);
    enable_interrupts();
    if (!sent) {
        return;
    }

    a8_sep_wait_msg_since(msg_before, 200);
    iprintf("[sep] send done: msgs=%u->%u last=0x%llx\n",
            msg_before, a8_sep_state.msg_count,
            (unsigned long long)a8_sep_state.last_msg);
}

static void a8_sep_auto_cmd(const char *cmd, char *args)
{
    (void)cmd;
    (void)args;
    if (a8_tz0_locked()) {
        return;
    }
    if (!a8_xnu_expects_booted) {
        iprintf("[sep] auto: sepfw-booted not set in DT, locking TZ\n");
        tz_lockdown();
        return;
    }
    iprintf("[sep] No need to pwn SEP, just booting...\n");
    tz_lockdown();
    if (a8_seprom_boot_tz0()) {
        a8_sep_set_boot_mode(A8_BOOT_UNPWNED);
    }
}

static void a8_sep_regs_full_cmd(const char *cmd, char *args)
{
    uint64_t tz0_base = 0, tz0_size = 0;
    a8_tz0_get(&tz0_base, &tz0_size);
    iprintf("[sep] TZ0: base=0x%llx size=0x%llx locked=%u\n",
            (unsigned long long)tz0_base, (unsigned long long)tz0_size, (unsigned)a8_tz0_locked());
    a8_mailbox_dump_regs();
    a8_sep_regs_cmd(cmd, args);
}

static void a8_sep_fwload_cmd(const char *cmd, char *args)
{
    (void)cmd;
    (void)args;
    a8_sep_set_boot_mode(A8_BOOT_NONE);
    a8_seprom_load_sepos(a8_sepfw, a8_sepfw_is_restore ? 1U : 0U);
}

static void a8_sep_tz0a_cmd(const char *cmd, char *args)
{
    (void)cmd;
    (void)args;
    if (!a8_seprom_boot_tz0_async()) {
        iprintf("[sep] tz0a: mailbox send failed\n");
    }
}

#define A8_NOARG_CMD(name, fn) \
    static void name(const char *cmd, char *args) { (void)cmd; (void)args; fn(); }

A8_NOARG_CMD(a8_sep_ping_cmd,    a8_seprom_ping)
A8_NOARG_CMD(a8_sep_tz0_cmd,     a8_seprom_boot_tz0)
A8_NOARG_CMD(a8_sep_artload_cmd, a8_seprom_artload)
A8_NOARG_CMD(a8_sep_resume_cmd,  a8_seprom_resume)
A8_NOARG_CMD(a8_sep_panic_cmd,   a8_seprom_panic)
A8_NOARG_CMD(a8_sep_rand_cmd,    a8_seprom_rand)

struct a8_sep_command {
    const char *name;
    const char *desc;
    void (*cb)(const char *cmd, char *args);
};

static void a8_sep_help(const char *cmd, char *args);

static const struct a8_sep_command a8_command_table[] = {
    { "help",     "show usage", a8_sep_help },
    { "auto",     "automatically decide what to do", a8_sep_auto_cmd },
    { "ping",     "ping seprom", a8_sep_ping_cmd },
    { "tz0",      "tell seprom to boot_tz0", a8_sep_tz0_cmd },
    { "tz0a",     "tell seprom to boot_tz0 without waiting", a8_sep_tz0a_cmd },
    { "fwload",   "tell seprom to load sepos image", a8_sep_fwload_cmd },
    { "artload",  "tell seprom to load anti-replay token", a8_sep_artload_cmd },
    { "resume",   "tell seprom to resume", a8_sep_resume_cmd },
    { "panic",    "tell seprom to panic", a8_sep_panic_cmd },
    { "rand",     "ask seprom for randomness", a8_sep_rand_cmd },
    { "peek",     "read a 32 bit value", a8_sep_peek_cmd },
    { "poke",     "write a 32 bit value", a8_sep_poke_cmd },
    { "jump",     "jump to address", a8_sep_jump_cmd },
    { "boot",     "boot prepared tz0 image", a8_sep_boot_cmd },
    { "emu",      "start SEPROM mailbox emulator (optional: auto)", a8_sep_emu_cmd },
    { "send",     "send raw mailbox msg: sep send <ep> <tag> <op> [param] [data]", a8_sep_send_cmd },
    { "regs",     "dump TZ0, mailbox and A8 SEP diagnostics", a8_sep_regs_full_cmd },
    { "reload",   "reload custom sepi IMG4/IM4P into TZ0 (A8/A8X)", a8_sep_reload_cmd },
    { "observe",  "observe how sep works (A8/A8X)", a8_sep_observe_cmd },
    { "shc",      "capture sep state (A8/A8X)", a8_sep_shc_cmd },
    { "replay",   "replay captured sep state (A8/A8X)", a8_sep_replay_cmd },
    { "load",     "load a payload from usb (A8/A8X)", a8_sep_load_cmd },
    { "sepfw",    "inspect or load SEPFW from usb", a8_sep_sepfw_cmd },
    { "encrypt",  "encrypt a kbag (A8/A8X)", a8_sep_encrypt_cmd },
    { "decrypt",  "decrypt a kbag (A8/A8X)", a8_sep_decrypt_cmd },
};

static void a8_sep_help(const char *cmd, char *args)
{
    (void)cmd;
    (void)args;
    iprintf("sep usage (A8/A8X module): sep [subcommand] <options>\nsubcommands:\n");
    for (size_t i = 0; i < sizeof(a8_command_table) / sizeof(a8_command_table[0]); i++) {
        iprintf("%16s | %s\n", a8_command_table[i].name, a8_command_table[i].desc);
    }
}

static void a8_sep_cmd(const char *cmd, char *args)
{
    char *cursor = args;
    char *subcmd = a8_next_token(&cursor);
    if (!subcmd) {
        a8_sep_help(cmd, args);
        return;
    }
    for (size_t i = 0; i < sizeof(a8_command_table) / sizeof(a8_command_table[0]); i++) {
        if (strcmp(subcmd, a8_command_table[i].name) == 0) {
            a8_command_table[i].cb(subcmd, cursor);
            return;
        }
    }
    iprintf("[sep] invalid command: %s\n", subcmd);
    a8_sep_help(cmd, args);
}

void a8_sep_teardown(void)
{
    a8_mailbox_teardown();
}

static void a8_sep_pre_xnu_boot(void)
{
    enum a8_boot_mode mode = a8_boot_mode;
    a8_boot_mode = A8_BOOT_NONE;

    switch (mode) {
        case A8_BOOT_UNPWNED:
            if (a8_sep_state.is_pwned) {
                iprintf("[sep] warning: sep is pwned during unpwned boot\n");
            } else {
                a8_seprom_load_sepos(a8_sepfw, a8_sepfw_is_restore ? 1U : 0U);
            }
            break;
        case A8_BOOT_DIRECT:
            if (!a8_sep_state.is_pwned) {
                iprintf("[sep] warning: sep is not pwned!\n");
            } else {
                a8_sep_start_emu(true);
            }
            break;
        case A8_BOOT_EMU:
            if (!a8_sep_state.is_pwned) {
                iprintf("[sep] warning: sep is not pwned!\n");
            } else {
                a8_sep_start_emu(false);
            }
            break;
        case A8_BOOT_NONE:
        default:
            break;
    }

    if (a8_prev_sep_boot_hook && a8_prev_sep_boot_hook != a8_sep_pre_xnu_boot) {
        a8_prev_sep_boot_hook();
    }
    a8_fuse_lock();
    a8_sep_teardown();
}

void a8_sep_setup(void)
{
    if (a8_sep_initialized) {
        return;
    }
    if (socnum != A8_SOC_T7000 && socnum != A8_SOC_T7001) {
        iprintf("[sep] warning: socnum 0x%x is not A8/A8X (0x%x/0x%x)\n",
                socnum, A8_SOC_T7000, A8_SOC_T7001);
        return;
    }
    if (!gDeviceTree) {
        panic("a8_sep_setup: gDeviceTree is NULL");
    }

    dt_node_t *sep_dev = dt_find(gDeviceTree, "/arm-io/sep");
    if (!sep_dev) {
        panic("a8_sep_setup: /arm-io/sep not found");
    }

    size_t len = 0;
    uint32_t *xnu_wants_booted = dt_prop(sep_dev, "sepfw-booted", &len);
    a8_xnu_expects_booted = xnu_wants_booted && len == 4 && *xnu_wants_booted != 0;

    dt_node_t *map = dt_find(gDeviceTree, "/chosen/memory-map");
    if (map) {
        uint64_t *fw = dt_prop(map, "SEPFW", &len);
        if (fw) {
            if (len != 16) {
                panic("a8_sep_setup: SEPFW has wrong length");
            }
            a8_sepfw = phystokv(fw[0]);
            a8_sepfw_len = fw[1];
            a8_dt_sepfw = a8_sepfw;
            a8_dt_sepfw_len = a8_sepfw_len;
            a8_sepfw_alloc_len = a8_sepfw_len;
        }
    }

    a8_mailbox_init(sep_dev);

    a8_prev_sep_boot_hook = sep_boot_hook;
    sep_boot_hook = a8_sep_pre_xnu_boot;

    command_register("sep", "sep tools (A8/A8X)", a8_sep_cmd);
    a8_sep_initialized = true;
}
