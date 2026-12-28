// SPDX-License-Identifier: GPL-2.0-only

#include <stddef.h>
#include "a8_parse.h"

char *a8_next_token(char **cursor)
{
    if (!cursor || !*cursor) {
        return NULL;
    }
    char *p = *cursor;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (!*p) {
        *cursor = p;
        return NULL;
    }
    char *tok = p;
    while (*p && *p != ' ' && *p != '\t') {
        p++;
    }
    if (*p) {
        *p++ = '\0';
    }
    *cursor = p;
    return tok;
}

bool a8_parse_u32_hex(const char *str, uint32_t *out)
{
    if (!str || !*str || !out) {
        return false;
    }
    const char *p = str;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
        if (!*p) {
            return false;
        }
    }
    uint64_t val = 0;
    for (; *p; p++) {
        unsigned int digit;
        if (*p >= '0' && *p <= '9') {
            digit = (unsigned int)(*p - '0');
        } else if (*p >= 'a' && *p <= 'f') {
            digit = (unsigned int)(*p - 'a' + 10);
        } else if (*p >= 'A' && *p <= 'F') {
            digit = (unsigned int)(*p - 'A' + 10);
        } else {
            return false;
        }
        val = (val << 4) | digit;
        if (val > UINT32_MAX) {
            return false;
        }
    }
    *out = (uint32_t)val;
    return true;
}

bool a8_parse_u32_dec(const char *str, uint32_t *out)
{
    if (!str || !*str || !out) {
        return false;
    }
    uint64_t val = 0;
    for (const char *p = str; *p; p++) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        val = val * 10ULL + (uint64_t)(*p - '0');
        if (val > UINT32_MAX) {
            return false;
        }
    }
    *out = (uint32_t)val;
    return true;
}
