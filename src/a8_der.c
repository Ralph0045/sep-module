// SPDX-License-Identifier: GPL-2.0-only

#include <string.h>
#include "a8_der.h"

#define ASN1_INTEGER      0x02U
#define ASN1_OCTET_STRING 0x04U
#define ASN1_IA5_STRING   0x16U
#define ASN1_SEQUENCE     0x30U

#define KBAG_TYPE_PROD    1U
#define KBAG_TYPE_DEV     2U

static bool der_tlv(const uint8_t *buf, size_t len, uint32_t *tag_out,
                    const uint8_t **val_out, size_t *val_len_out, size_t *total_out)
{
    if (!buf || len < 2) {
        return false;
    }
    uint32_t tag = buf[0];
    size_t pos = 1;
    if ((tag & 0x1fU) == 0x1fU) {
        uint8_t bx;
        do {
            if (pos >= len) {
                return false;
            }
            bx = buf[pos++];
        } while (bx & 0x80U);
        tag = 0xffffffffU; /* unused high-tag-number form */
    }
    if (pos >= len) {
        return false;
    }
    uint8_t l0 = buf[pos++];
    size_t val_len = 0;
    if ((l0 & 0x80U) == 0) {
        val_len = l0;
    } else {
        size_t noct = l0 & 0x7fU;
        if (noct == 0 || noct > 4 || pos + noct > len) {
            return false;
        }
        for (size_t i = 0; i < noct; i++) {
            val_len = (val_len << 8) | buf[pos++];
        }
    }
    if (val_len > len - pos) {
        return false;
    }
    if (tag_out) *tag_out = tag;
    if (val_out) *val_out = buf + pos;
    if (val_len_out) *val_len_out = val_len;
    if (total_out) *total_out = pos + val_len;
    return true;
}

static bool der_next(const uint8_t **p, const uint8_t *end, uint32_t *tag,
                     const uint8_t **val, size_t *val_len)
{
    size_t total = 0;
    if (*p >= end || !der_tlv(*p, (size_t)(end - *p), tag, val, val_len, &total)) {
        return false;
    }
    *p += total;
    return true;
}

static bool der_fourcc(const uint8_t *p, size_t len, uint32_t *out)
{
    if (len != 4) {
        return false;
    }
    *out = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
    return true;
}

static bool der_u32(const uint8_t *p, size_t len, uint32_t *out)
{
    if (!p || len == 0 || (p[0] & 0x80U)) {
        return false;
    }
    /* Unsigned DER integers >= 0x80000000 carry a single leading 0x00 sign byte. */
    if (len > 1 && p[0] == 0x00U && (p[1] & 0x80U) == 0) {
        return false;
    }
    if (len == 5) {
        if (p[0] != 0x00U) {
            return false;
        }
        p++;
        len--;
    } else if (len > 4) {
        return false;
    }
    uint32_t v = 0;
    for (size_t i = 0; i < len; i++) {
        v = (v << 8) | p[i];
    }
    *out = v;
    return true;
}

static bool parse_kbag(const uint8_t *buf, size_t len, uint8_t kbag[0x30])
{
    uint32_t tag = 0;
    const uint8_t *seq = NULL;
    size_t seq_len = 0;
    if (!der_tlv(buf, len, &tag, &seq, &seq_len, NULL) || tag != ASN1_SEQUENCE) {
        return false;
    }

    uint8_t dev_fallback[0x30];
    bool has_dev_fallback = false;

    const uint8_t *p = seq;
    const uint8_t *end = seq + seq_len;
    const uint8_t *entry = NULL;
    size_t entry_len = 0;
    while (der_next(&p, end, &tag, &entry, &entry_len)) {
        if (tag != ASN1_SEQUENCE) {
            return false;
        }
        const uint8_t *ep = entry;
        const uint8_t *eend = entry + entry_len;
        const uint8_t *sel = NULL, *iv = NULL, *key = NULL;
        size_t sel_len = 0, iv_len = 0, key_len = 0;
        uint32_t t0 = 0, t1 = 0, t2 = 0, kbag_type = 0;
        if (!der_next(&ep, eend, &t0, &sel, &sel_len) || t0 != ASN1_INTEGER ||
            !der_next(&ep, eend, &t1, &iv,  &iv_len)  || t1 != ASN1_OCTET_STRING ||
            !der_next(&ep, eend, &t2, &key, &key_len) || t2 != ASN1_OCTET_STRING ||
            ep != eend ||
            !der_u32(sel, sel_len, &kbag_type)) {
            return false;
        }
        if (iv_len == 16 && key_len == 32) {
            if (kbag_type == KBAG_TYPE_PROD) {
                memcpy(kbag, iv, 16);
                memcpy(kbag + 16, key, 32);
                return true;
            }
            if (kbag_type == KBAG_TYPE_DEV && !has_dev_fallback) {
                memcpy(dev_fallback, iv, 16);
                memcpy(dev_fallback + 16, key, 32);
                has_dev_fallback = true;
            }
        }
    }
    if (p != end) {
        return false;
    }
    if (has_dev_fallback) {
        memcpy(kbag, dev_fallback, sizeof(dev_fallback));
        return true;
    }
    return false;
}

int a8_parse_sep_image(const void *buf, size_t buf_len, struct a8_sep_image *out, bool allow_im4p)
{
    if (!buf || !out) {
        return A8_DER_EINVAL;
    }
    memset(out, 0, sizeof(*out));
    if (buf_len < 2 || buf_len > UINT32_MAX) {
        return A8_DER_ETRUNC;
    }

    uint32_t tag = 0, magic = 0;
    const uint8_t *seq = NULL, *val = NULL;
    size_t seq_len = 0, val_len = 0;
    /* Ignore trailing padding after the outer SEQUENCE (e.g. page-aligned DT SEPFW). */
    if (!der_tlv((const uint8_t *)buf, buf_len, &tag, &seq, &seq_len, NULL)) {
        return A8_DER_ETRUNC;
    }
    if (tag != ASN1_SEQUENCE) {
        return A8_DER_EFORMAT;
    }

    const uint8_t *p = seq;
    const uint8_t *end = seq + seq_len;
    if (!der_next(&p, end, &tag, &val, &val_len) || tag != ASN1_IA5_STRING ||
        !der_fourcc(val, val_len, &magic)) {
        return A8_DER_EFORMAT;
    }

    if (magic == FOURCC_IMG4) {
        const uint8_t *im4p_seq = NULL;
        size_t im4p_len = 0;
        if (!der_next(&p, end, &tag, &im4p_seq, &im4p_len) || tag != ASN1_SEQUENCE) {
            return A8_DER_EFORMAT;
        }
        p = im4p_seq;
        end = im4p_seq + im4p_len;
        if (!der_next(&p, end, &tag, &val, &val_len) || tag != ASN1_IA5_STRING ||
            !der_fourcc(val, val_len, &magic) || magic != FOURCC_IM4P) {
            return A8_DER_EFORMAT;
        }
    } else if (!allow_im4p || magic != FOURCC_IM4P) {
        return A8_DER_EFORMAT;
    }

    if (!der_next(&p, end, &tag, &val, &val_len) || tag != ASN1_IA5_STRING ||
        !der_fourcc(val, val_len, &out->type)) {
        return A8_DER_EFORMAT;
    }
    if (out->type != FOURCC_SEPI && out->type != FOURCC_RSEP) {
        return A8_DER_ETYPE;
    }
    if (!der_next(&p, end, &tag, &val, &val_len) || tag != ASN1_IA5_STRING) {
        return A8_DER_EFORMAT;
    }
    if (!der_next(&p, end, &tag, &val, &val_len) || tag != ASN1_OCTET_STRING) {
        return A8_DER_EFORMAT;
    }
    out->payload = val;
    out->payload_len = (uint32_t)val_len;

    bool seen_kbag = false;
    while (p < end) {
        if (!der_next(&p, end, &tag, &val, &val_len)) {
            return A8_DER_EFORMAT;
        }
        if (tag == ASN1_OCTET_STRING && !seen_kbag) {
            seen_kbag = true;
            if (val_len > 0) {
                if (!parse_kbag(val, val_len, out->kbag)) {
                    return A8_DER_EFORMAT;
                }
                out->has_kbag = true;
            }
        } else if (tag == ASN1_SEQUENCE) {
            /* A trailing SEQUENCE in IM4P carries compression info (e.g. LZSS/LZFSE), unsupported here. */
            return A8_DER_EUNSUP;
        } else if ((tag & 0xc0U) == 0x80U) {
            /* Ignore context-specific optional IM4P properties (e.g. payp [0]). */
        } else {
            return A8_DER_EFORMAT;
        }
    }
    return A8_DER_OK;
}
