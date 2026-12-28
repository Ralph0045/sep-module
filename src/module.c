// SPDX-License-Identifier: GPL-2.0-only

#include <pongo.h>
#include "a8_sep.h"

void module_entry(void)
{
    a8_sep_setup();
    iprintf("A8/A8X SEP module loaded\n");
}

char *module_name = "sep_a8_module";

struct pongo_exports exported_symbols[] = {
    {.name = 0, .value = 0}
};
