#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate a C header embedding flat ARMv7 SEP shellcode binaries."""

from __future__ import annotations

import sys
from pathlib import Path


def emit_array(out, sym: str, data: bytes, guard: str | None = None) -> None:
    if guard:
        out.write(f"#ifdef {guard}\n")
    out.write(f"static const uint8_t {sym}[{len(data)}] = {{\n")
    for i in range(0, len(data), 12):
        chunk = ", ".join(f"0x{b:02x}" for b in data[i : i + 12])
        out.write(f"    {chunk},\n")
    out.write("};\n")
    if guard:
        out.write(f"#endif /* {guard} */\n")
    out.write("\n")


def main() -> int:
    if len(sys.argv) < 3:
        sys.stderr.write("usage: gen_header.py <out.h> <sym[:GUARD]=path.bin> ...\n")
        return 1

    out_path = Path(sys.argv[1])
    out_path.parent.mkdir(parents=True, exist_ok=True)

    with out_path.open("w", encoding="utf-8") as out:
        out.write("// Auto-generated from shellcode binaries — do not edit manually.\n")
        out.write("#pragma once\n\n")
        out.write("#include <stdint.h>\n\n")
        for spec in sys.argv[2:]:
            lhs, path_str = spec.split("=", 1)
            if ":" in lhs:
                sym, guard = lhs.split(":", 1)
            else:
                sym, guard = lhs, None
            data = Path(path_str).read_bytes()
            emit_array(out, sym, data, guard)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
