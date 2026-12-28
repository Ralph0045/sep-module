// SPDX-License-Identifier: GPL-2.0-only

#include <pongo.h>
#include <aes/aes.h>
#include "a8_sep.h"

#define A8_CRYPTO_BASE      0x3d300000U
#define A8_CRYPTO_CTRL_OFF  0x04U
#define A8_CRYPTO_CMD_OFF   0x08U
#define A8_CRYPTO_STS_OFF   0x0cU
#define A8_CRYPTO_IN_OFF    0x40U
#define A8_CRYPTO_IV_OFF    0x50U
#define A8_CRYPTO_OUT_OFF   0x70U

#define A8_CRYPTO_CMD_DEC   0x20dU
#define A8_CRYPTO_CMD_ENC   0x20cU
#define A8_CRYPTO_CTRL_GO   1U
#define A8_CRYPTO_STS_DONE  1U
#define A8_CRYPTO_STS_ERR   2U
#define A8_CRYPTO_POLL_MAX  100000

static bool a8_aes_cbc_decrypt(void *key, void *iv, void *data, size_t size)
{
    int r = aes(AES_CBC | AES_DECRYPT | AES_256 | AES_USER_KEY, data, data, size, iv, key);
    if (r != 0) {
        iprintf("[sep] AES decrypt failed (%d)\n", r);
        return false;
    }
    return true;
}

static bool a8_sep_aes_kbag_checked(const uint8_t kbag_in[0x30], uint8_t kbag_out[0x30],
                                    enum a8_aes_dir dir)
{
    bool ok = false;
    uint32_t in_w[12];
    uint32_t out_w[12] = {0};
    uint32_t iv[4] = {0};
    memcpy(in_w, kbag_in, sizeof(in_w));

    uint32_t cmd = (dir == A8_AES_ENCRYPT) ? A8_CRYPTO_CMD_ENC : A8_CRYPTO_CMD_DEC;
    if (!a8_sep_pwned_write32(A8_CRYPTO_BASE + A8_CRYPTO_CMD_OFF, cmd)) {
        goto cleanup;
    }

    for (int i = 0; i < 3; i++) {
        for (int w = 0; w < 4; w++) {
            if (!a8_sep_pwned_write32(A8_CRYPTO_BASE + A8_CRYPTO_IN_OFF + (uint32_t)(w * 4), in_w[4 * i + w]) ||
                !a8_sep_pwned_write32(A8_CRYPTO_BASE + A8_CRYPTO_IV_OFF + (uint32_t)(w * 4), iv[w])) {
                goto cleanup;
            }
        }

        if (!a8_sep_pwned_write32(A8_CRYPTO_BASE + A8_CRYPTO_CTRL_OFF, A8_CRYPTO_CTRL_GO)) {
            goto cleanup;
        }

        bool done = false;
        for (int t = 0; t < A8_CRYPTO_POLL_MAX; t++) {
            uint32_t sts = 0;
            if (!a8_sep_pwned_read32(A8_CRYPTO_BASE + A8_CRYPTO_STS_OFF, &sts)) {
                goto cleanup;
            }
            if (sts & A8_CRYPTO_STS_ERR) {
                iprintf("[sep] A8 crypto error (base=0x%x sts=0x%x)\n", A8_CRYPTO_BASE, sts);
                goto cleanup;
            }
            if (sts & A8_CRYPTO_STS_DONE) {
                done = true;
                break;
            }
        }
        if (!done) {
            iprintf("[sep] A8 crypto timeout (base=0x%x)\n", A8_CRYPTO_BASE);
            goto cleanup;
        }

        for (int w = 0; w < 4; w++) {
            if (!a8_sep_pwned_read32(A8_CRYPTO_BASE + A8_CRYPTO_OUT_OFF + (uint32_t)(w * 4),
                                     &out_w[4 * i + w])) {
                goto cleanup;
            }
        }

        memcpy(iv, (dir == A8_AES_ENCRYPT) ? &out_w[4 * i] : &in_w[4 * i], 0x10);
    }

    memcpy(kbag_out, out_w, sizeof(out_w));
    ok = true;

cleanup:
    a8_secure_zero(in_w, sizeof(in_w));
    a8_secure_zero(out_w, sizeof(out_w));
    a8_secure_zero(iv, sizeof(iv));
    return ok;
}

/*
 * Patch SEPOS privilege/boot checks in the decrypted ARMv7 firmware stream:
 *   - 0xe1810200 (orr r0, r1, r0, lsl #4)             -> 0xe3a00000 (mov r0, #0)
 *   - 0xe1900200 masked 0xfff8ffff (orrs ..., lsl #4) -> 0xe1500000 (cmp r0, r0)
 */
static bool a8_sepfw_kpf(void *sepfw_bytes, size_t sepfw_size)
{
    if (!sepfw_bytes || sepfw_size < 0x24U || ((uintptr_t)sepfw_bytes & 3U) != 0) {
        return false;
    }
    uint32_t *insn_stream = (uint32_t *)sepfw_bytes;
    size_t word_count = sepfw_size / 4U;
    size_t matches = 0;
    size_t match_idx = 0;
    uint32_t orig_insn = 0;
    uint32_t new_insn = 0;

    /* Skip the 8-word ARM exception vector table at offset 0x00..0x1f. */
    for (size_t i = 8; i < word_count; i++) {
        uint32_t insn = insn_stream[i];
        uint32_t repl = 0;
        if (insn == 0xe1810200U) {
            repl = 0xe3a00000U;
        } else if ((insn & 0xfff8ffffU) == 0xe1900200U) {
            repl = 0xe1500000U;
        } else {
            continue;
        }
        if (matches == 0) {
            match_idx = i;
            orig_insn = insn;
            new_insn = repl;
        }
        matches++;
    }
    if (matches == 0) {
        return false;
    }
    insn_stream[match_idx] = new_insn;
    iprintf("[sep] kpf: patched offset 0x%zx (0x%08x -> 0x%08x)\n",
            match_idx * 4U, orig_insn, new_insn);
    if (matches > 1) {
        iprintf("[sep] kpf: warning: %zu candidate matches found; patched first\n", matches);
    }
    return true;
}

static void a8_sep_aes_cmd(char *args, enum a8_aes_dir dir, const char *usage)
{
    char *kbag = a8_next_token(&args);
    if (!kbag) {
        iprintf("%s", usage);
        return;
    }
    if (!a8_sep_state.is_pwned) {
        iprintf("[sep] sep is not pwned!\n");
        return;
    }
    uint8_t kbag_bytes[0x30];
    if (strlen(kbag) != 2 * 0x30 || hexparse(kbag_bytes, kbag, 0x30) != 0) {
        iprintf("[sep] bad kbag\n");
        return;
    }
    uint8_t kbag_out[0x30] = {0};

    iprintf("[sep] kbag in: ");
    for (int i = 0; i < 0x30; i++) iprintf("%02X", kbag_bytes[i]);
    iprintf("\n");

    if (a8_sep_aes_kbag_checked(kbag_bytes, kbag_out, dir)) {
        iprintf("[sep] kbag out: ");
        for (int i = 0; i < 0x30; i++) iprintf("%02X", kbag_out[i]);
        iprintf("\n");
    }

    a8_secure_zero(kbag_bytes, sizeof(kbag_bytes));
    a8_secure_zero(kbag_out, sizeof(kbag_out));
}

void a8_sep_encrypt_cmd(const char *cmd, char *args)
{
    (void)cmd;
    a8_sep_aes_cmd(args, A8_AES_ENCRYPT, "sep encrypt usage: sep encrypt [kbag]\n");
}

void a8_sep_decrypt_cmd(const char *cmd, char *args)
{
    (void)cmd;
    a8_sep_aes_cmd(args, A8_AES_DECRYPT, "sep decrypt usage: sep decrypt [kbag]\n");
}

void a8_sep_regs_cmd(const char *cmd, char *args)
{
    (void)cmd;
    if (!a8_sep_state.is_pwned) {
        return;
    }
    a8_sep_diag(a8_next_token(&args));
}

void a8_sep_peek_cmd(const char *cmd, char *args)
{
    (void)cmd;
    if (!a8_sep_state.is_pwned) {
        iprintf("[sep] sep is not pwned!\n");
        return;
    }
    char *addr_s = a8_next_token(&args);
    uint32_t addr = 0;
    if (!addr_s || !a8_parse_u32_hex(addr_s, &addr)) {
        iprintf("sep peek usage: sep peek [hex_addr]\n");
        return;
    }
    if ((addr & 3U) != 0) {
        iprintf("[sep] peek: address 0x%x must be 4-byte aligned\n", addr);
        return;
    }
    uint32_t rv = 0;
    if (!a8_sep_pwned_read32(addr, &rv)) {
        iprintf("[sep] peek failed @ 0x%x\n", addr);
        return;
    }
    iprintf("[sep] 0x%x: %x (%x %x %x %x)\n",
            addr, rv, rv & 0xff, (rv >> 8) & 0xff, (rv >> 16) & 0xff, (rv >> 24) & 0xff);
}

void a8_sep_poke_cmd(const char *cmd, char *args)
{
    (void)cmd;
    if (!a8_sep_state.is_pwned) {
        iprintf("[sep] sep is not pwned!\n");
        return;
    }
    char *addr_s = a8_next_token(&args);
    char *val_s = a8_next_token(&args);
    uint32_t addr = 0, value = 0;
    if (!addr_s || !val_s || !a8_parse_u32_hex(addr_s, &addr) || !a8_parse_u32_hex(val_s, &value)) {
        iprintf("sep poke usage: sep poke [hex_addr] [hex_val32]\n");
        return;
    }
    if ((addr & 3U) != 0) {
        iprintf("[sep] poke: address 0x%x must be 4-byte aligned\n", addr);
        return;
    }
    iprintf("[sep] writing 0x%x @ 0x%x\n", value, addr);
    if (!a8_sep_pwned_write32(addr, value)) {
        iprintf("[sep] poke failed @ 0x%x\n", addr);
    }
}

void a8_sep_jump_cmd(const char *cmd, char *args)
{
    (void)cmd;
    if (!a8_sep_state.is_pwned) {
        iprintf("[sep] sep is not pwned!\n");
        return;
    }
    char *addr_s = a8_next_token(&args);
    uint32_t addr = 0;
    if (!addr_s || !a8_parse_u32_hex(addr_s, &addr)) {
        iprintf("sep jump usage: sep jump [hex_addr]\n");
        return;
    }
    if (addr == 0) {
        iprintf("[sep] jump: address must be non-zero\n");
        return;
    }
    disable_interrupts();
    bool sent = a8_seprom_execute_opcode(SEP_PWNED_BRANCH_OPCODE, 0, addr);
    enable_interrupts();
    if (!sent) {
        iprintf("[sep] jump failed @ 0x%x\n", addr);
    }
}

void a8_sep_boot_cmd(const char *cmd, char *args)
{
    (void)cmd;
    (void)args;
    if (!a8_sep_is_waiting_to_boot()) {
        iprintf("[sep] payload is not waiting to boot\n");
        return;
    }
    if (!a8_sep_state.is_pwned) {
        iprintf("[sep] sep is not pwned!\n");
        return;
    }
    a8_sep_set_boot_mode(A8_BOOT_NONE);
    a8_sep_start_emu(true);
}

static bool a8_sep_emu_can_run(void)
{
    if (socnum == A8_SOC_T7001) {
        iprintf("[sep] emu: blocked on A8X (0x%x) - SEPROM mailbox emulation is untested on A8X\n", A8_SOC_T7001);
        return false;
    }
    if (socnum != A8_SOC_T7000) {
        iprintf("[sep] emu: unsupported socnum=0x%x (only A8 0x%x is supported)\n", socnum, A8_SOC_T7000);
        return false;
    }
    if (!a8_sep_state.is_pwned) {
        iprintf("[sep] emu: sep is not ready!\n");
        return false;
    }
    if (!a8_sep_is_waiting_to_boot()) {
        iprintf("[sep] emu: sep payload is not waiting to boot\n");
        return false;
    }
    return a8_sep_get_entry_state(NULL, NULL, NULL);
}

void a8_sep_emu_cmd(const char *cmd, char *args)
{
    (void)cmd;
    char *opt = a8_next_token(&args);
    char *extra = a8_next_token(&args);
    if (extra != NULL || (opt != NULL && strcmp(opt, "auto") != 0)) {
        iprintf("sep emu usage: sep emu [auto]\n");
        return;
    }
    if (opt != NULL) {
        if (!a8_sep_emu_can_run()) {
            return;
        }
        a8_sep_set_boot_mode(A8_BOOT_EMU);
        iprintf("[sep] emu: armed sep_boot_hook (SEPROM mailbox emulator mode) for bootx\n");
        return;
    }
    if (!a8_sep_emu_can_run()) {
        return;
    }
    a8_sep_set_boot_mode(A8_BOOT_NONE);
    a8_sep_start_emu(false);
}

static bool a8_reload_staged_sepfw(struct a8_reload_buf *rbuf, uint32_t payload_len)
{
    if (!a8_sepfw_kpf(rbuf->aligned_va, payload_len)) {
        iprintf("[sep] warning: sepfw_kpf pattern not found\n");
    }
    if (!a8_sep_exec_reload_buf(rbuf)) {
        return false;
    }
    a8_sep_set_boot_mode(A8_BOOT_DIRECT);
    iprintf("[sep] SEP payload ready to boot\n");
    return true;
}

static bool a8_extract_reload_payload(const void *buf, size_t len,
                                      const void **payload_out, uint32_t *payload_len_out,
                                      bool *has_kbag_out, uint8_t kbag_out[0x30])
{
    struct a8_sep_image img;
    int rv = a8_parse_sep_image(buf, len, &img, true);
    if (rv != A8_DER_OK) {
        if (len > A8_SEPFW_MIN_SIZE && len <= A8_SEPFW_MAX_SIZE) {
            uint32_t w0 = 0;
            memcpy(&w0, buf, sizeof(w0));
            if (a8_is_arm32_vector_word(w0)) {
                *payload_out = buf;
                *payload_len_out = (uint32_t)len;
                *has_kbag_out = false;
                iprintf("[sep] reload: IMG4/IM4P parse failed (%d), falling back to raw ARM32 payload (%u bytes)\n",
                        rv, *payload_len_out);
                return true;
            }
        }
        iprintf("[sep] reload: invalid sepi IMG4/IM4P (%d)\n", rv);
        return false;
    }

    if (!img.payload || img.payload_len == 0) {
        iprintf("[sep] reload: empty sepi payload\n");
        return false;
    }
    if (img.has_kbag && (img.payload_len & 0xfU) != 0) {
        iprintf("[sep] reload: encrypted payload length 0x%x not 16-byte aligned\n",
                img.payload_len);
        return false;
    }
    if (img.payload_len <= A8_SEPFW_MIN_SIZE || img.payload_len > A8_SEPFW_MAX_SIZE) {
        iprintf("[sep] reload: payload size 0x%x out of range (0x%x..0x%x]\n",
                img.payload_len, A8_SEPFW_MIN_SIZE, A8_SEPFW_MAX_SIZE);
        return false;
    }

    *payload_out = img.payload;
    *payload_len_out = img.payload_len;
    *has_kbag_out = img.has_kbag;
    if (img.has_kbag) {
        memcpy(kbag_out, img.kbag, 0x30);
    }
    return true;
}

void a8_sep_reload_cmd(const char *cmd, char *args)
{
    (void)cmd;
    (void)args;
    if (!a8_sep_state.is_pwned) {
        iprintf("[sep] sep is not pwned! Run 'sep replay' first.\n");
        return;
    }

    const void *buf = NULL;
    size_t len = 0;
    bool from_usb = (loader_xfer_recv_count != 0);
    if (from_usb) {
        buf = loader_xfer_recv_data;
        len = loader_xfer_recv_count;
    } else {
        uint64_t fw_len = 0;
        const void *fw = a8_sep_get_sepfw(&fw_len, NULL);
        if (fw && fw_len) {
            buf = fw;
            len = (size_t)fw_len;
        } else {
            iprintf("[sep] reload: upload a sepi IMG4/IM4P via /send first\n");
            return;
        }
    }

    const void *payload = NULL;
    uint32_t payload_len = 0;
    bool has_kbag = false;
    uint8_t kbag[0x30] = {0};
    if (!a8_extract_reload_payload(buf, len, &payload, &payload_len, &has_kbag, kbag)) {
        a8_secure_zero(kbag, sizeof(kbag));
        return;
    }

    a8_sep_set_boot_mode(A8_BOOT_NONE);

    struct a8_reload_buf rbuf = {0};
    if (!a8_sep_alloc_reload_buf(payload_len, &rbuf)) {
        a8_secure_zero(kbag, sizeof(kbag));
        return;
    }
    memcpy(rbuf.aligned_va, payload, payload_len);
    if (rbuf.aligned_len > payload_len) {
        memset(rbuf.aligned_va + payload_len, 0, rbuf.aligned_len - payload_len);
    }

    if (has_kbag) {
        uint8_t decrypted_kbag[0x30];
        bool ok = a8_sep_aes_kbag_checked(kbag, decrypted_kbag, A8_AES_DECRYPT) &&
                  a8_aes_cbc_decrypt(decrypted_kbag + 0x10, decrypted_kbag,
                                     rbuf.aligned_va, payload_len);
        a8_secure_zero(decrypted_kbag, sizeof(decrypted_kbag));
        a8_secure_zero(kbag, sizeof(kbag));
        if (!ok) {
            a8_sep_free_reload_buf(&rbuf);
            return;
        }
        uint32_t w0 = 0;
        memcpy(&w0, rbuf.aligned_va, sizeof(w0));
        if (!a8_is_arm32_vector_word(w0)) {
            iprintf("[sep] reload: decrypted payload does not start with ARM vector (w0=0x%08x)\n", w0);
            a8_sep_free_reload_buf(&rbuf);
            return;
        }
    }

    if (a8_reload_staged_sepfw(&rbuf, payload_len) && from_usb) {
        loader_xfer_recv_count = 0;
    }
    a8_sep_free_reload_buf(&rbuf);
}
