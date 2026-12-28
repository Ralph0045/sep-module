// SPDX-License-Identifier: GPL-2.0-only

#ifndef A8_DER_H
#define A8_DER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FOURCC_IMG4 0x494d4734U
#define FOURCC_IM4P 0x494d3450U
#define FOURCC_SEPI 0x73657069U
#define FOURCC_RSEP 0x72736570U

enum a8_der_err {
    A8_DER_OK = 0,
    A8_DER_EINVAL = -1,
    A8_DER_EFORMAT = -2,
    A8_DER_ETRUNC = -3,
    A8_DER_ETYPE = -4,
    A8_DER_EUNSUP = -5,
};

struct a8_sep_image {
    uint32_t type;
    const uint8_t *payload;
    uint32_t payload_len;
    uint8_t kbag[0x30];
    bool has_kbag;
};

int a8_parse_sep_image(const void *buf, size_t buf_len, struct a8_sep_image *out, bool allow_im4p);

#endif /* A8_DER_H */
