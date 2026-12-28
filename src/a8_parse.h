// SPDX-License-Identifier: GPL-2.0-only

#ifndef A8_PARSE_H
#define A8_PARSE_H

#include <stdbool.h>
#include <stdint.h>

char *a8_next_token(char **cursor);
bool a8_parse_u32_hex(const char *str, uint32_t *out);
bool a8_parse_u32_dec(const char *str, uint32_t *out);

#endif /* A8_PARSE_H */
