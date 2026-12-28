#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (c) 2026 feiyehua
"""Minimal ELF32-ARM flat binary linker for position-independent shellcodes.

Avoids requiring lld/objcopy for bare-metal armv7a-none-eabi flat blobs on macOS.
"""

import argparse
import struct
import sys

ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFDATA2LSB = 1
EM_ARM = 40

SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_NOBITS = 8
SHT_REL = 9
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHN_UNDEF = 0
SHN_ABS = 0xFFF1


def read_cstr(d: bytes, base: int, off: int, src: str, what: str) -> str:
    start = base + off
    if start < 0 or start >= len(d):
        sys.exit(f"{src}: {what} string offset {off:#x} out of bounds")
    try:
        end = d.index(b"\0", start)
    except ValueError:
        sys.exit(f"{src}: unterminated {what} string at {start:#x}")
    return d[start:end].decode()


def main() -> int:
    parser = argparse.ArgumentParser(description="Link an ARM ELF32 object into a flat binary at base 0x0.")
    parser.add_argument("src", nargs="?", default="sep.o", help="Input ARM ELF32 relocatable object")
    parser.add_argument("out", nargs="?", default="sep.bin", help="Output flat binary path")
    args = parser.parse_args()

    with open(args.src, "rb") as f:
        d = bytearray(f.read())

    if len(d) < 0x34 or d[:4] != ELF_MAGIC or d[4] != ELFCLASS32 or d[5] != ELFDATA2LSB:
        sys.exit(f"{args.src}: expected little-endian ELF32 object")
    e_machine = struct.unpack_from("<H", d, 0x12)[0]
    if e_machine != EM_ARM:
        sys.exit(f"{args.src}: expected EM_ARM (40), got {e_machine}")

    e_shoff = struct.unpack_from("<I", d, 0x20)[0]
    e_shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x2E)
    if e_shentsize != 40 or e_shoff + shnum * 40 > len(d) or shstrndx >= shnum:
        sys.exit(f"{args.src}: truncated or invalid section header table")
    raw = [struct.unpack_from("<IIIIIIIIII", d, e_shoff + i * 40) for i in range(shnum)]
    shstr = raw[shstrndx][4]
    shstr_end = shstr + raw[shstrndx][5]
    if shstr_end > len(d):
        sys.exit(f"{args.src}: truncated section string table")

    secs = {}
    for i, s in enumerate(raw):
        sec_type, sec_off, sec_size = s[1], s[4], s[5]
        if sec_type != SHT_NOBITS and sec_off + sec_size > len(d):
            sys.exit(f"{args.src}: section {i} extends past EOF")
        secs[i] = dict(
            name=read_cstr(d, shstr, s[0], args.src, "section"),
            type=sec_type, flags=s[2], addr=s[3],
            off=sec_off, size=sec_size, link=s[6], info=s[7], align=s[8], ent=s[9],
        )

    symtab_i = next((i for i, s in secs.items() if s["type"] == SHT_SYMTAB), None)
    if symtab_i is None:
        sys.exit(f"{args.src}: missing SHT_SYMTAB")
    st = secs[symtab_i]
    if st["link"] not in secs or st["ent"] != 16 or st["size"] % 16 != 0:
        sys.exit(f"{args.src}: invalid SHT_SYMTAB metadata")
    strtab = secs[st["link"]]

    syms = []
    for i in range(0, st["size"], 16):
        name, value, size, info, _other, shndx = struct.unpack_from("<IIIBBH", d, st["off"] + i)
        syms.append(dict(
            name=read_cstr(d, strtab["off"], name, args.src, "symbol"),
            value=value, size=size, info=info, shndx=shndx,
        ))

    # Mapping symbols ($a/$t/$d) tell us ARM vs Thumb state per offset.
    maps = {}
    for s in syms:
        if s["name"] in ("$a", "$t", "$d") and s["shndx"] != 0:
            maps.setdefault(s["shndx"], []).append((s["value"], s["name"][1]))
    for v in maps.values():
        v.sort()

    def is_thumb_at(shndx: int, offset: int) -> bool:
        if shndx == 0:
            return False
        prev = [state for off, state in maps.get(shndx, []) if off <= offset]
        return bool(prev) and prev[-1] == "t"

    def is_thumb(sym: dict) -> bool:
        if sym["value"] & 1:
            return True
        return is_thumb_at(sym["shndx"], sym["value"] & ~1)

    # Code = .text plus any other allocatable executable PROGBITS section.
    text_i = next((i for i, s in secs.items() if s["name"] == ".text"), None)
    code = ([text_i] if text_i is not None else []) + [
        i for i, s in secs.items()
        if s["type"] == SHT_PROGBITS and s["size"] and i != text_i
        and (s["flags"] & SHF_ALLOC) and (s["flags"] & SHF_EXECINSTR)
    ]
    if not code:
        sys.exit("no code sections found")

    code_set = set(code)
    for i, s in secs.items():
        if i not in code_set and (s["flags"] & SHF_ALLOC) and s["size"] > 0:
            sys.exit(
                f"{args.src}: unsupported allocatable non-code section "
                f"'{s['name']}' ({s['size']} bytes)"
            )

    # Lay code sections out from base 0, 4-byte aligned.
    vma, blob = 0, bytearray()
    for i in code:
        s = secs[i]
        align = max(1, s["align"])
        if align & (align - 1):
            sys.exit(f"{args.src}: non-power-of-two align {align} on {s['name']}")
        aligned_vma = (vma + align - 1) & ~(align - 1)
        if aligned_vma > len(blob):
            blob += b"\0" * (aligned_vma - len(blob))
        vma = aligned_vma
        s["vma"], s["blob_off"] = vma, len(blob)
        chunk = bytearray(d[s["off"]:s["off"] + s["size"]])
        blob += chunk
        vma += len(chunk)
        pad = (-len(blob)) & 3
        blob += b"\0" * pad
        vma += pad

    def sym_addr(sym: dict) -> int:
        if sym["shndx"] == SHN_UNDEF:
            sys.exit(f"undefined symbol: {sym['name']}")
        if sym["shndx"] == SHN_ABS:
            return sym["value"] & ~1
        if sym["shndx"] not in secs or "vma" not in secs[sym["shndx"]]:
            sys.exit(f"symbol {sym['name']} lives in unlinked section {sym['shndx']}")
        return secs[sym["shndx"]]["vma"] + (sym["value"] & ~1)

    for _, s in secs.items():
        if s["type"] != SHT_REL:
            continue
        if s["info"] not in secs:
            sys.exit(f"{args.src}: relocation target section {s['info']} out of range")
        tgt = secs[s["info"]]
        if "blob_off" not in tgt:
            continue
        if s["size"] % 8 != 0:
            sys.exit(f"{args.src}: invalid SHT_REL size {s['size']} in {s['name']}")
        for off in range(0, s["size"], 8):
            r_offset, r_info = struct.unpack_from("<II", d, s["off"] + off)
            r_type = r_info & 0xFF
            sym_idx = r_info >> 8
            if sym_idx >= len(syms):
                sys.exit(f"{args.src}: relocation symbol index {sym_idx} out of range")
            if r_offset + 4 > tgt["size"]:
                sys.exit(f"{args.src}: relocation offset {r_offset:#x} out of range for {tgt['name']}")
            sym = syms[sym_idx]
            P = tgt["vma"] + r_offset
            S = sym_addr(sym)
            pos = tgt["blob_off"] + r_offset
            insn = struct.unpack_from("<I", blob, pos)[0]

            if r_type == 28:  # R_ARM_CALL
                if is_thumb_at(s["info"], r_offset):
                    sys.exit(f"thumb-caller BL not supported ({sym['name']})")
                imm = S - (P + 8)
                if imm < -0x2000000 or imm >= 0x2000000:
                    sys.exit(f"branch out of 24-bit signed range for {sym['name']} ({imm})")
                if is_thumb(sym):
                    new = 0xFA000000 | (((imm >> 1) & 1) << 24) | ((imm >> 2) & 0xFFFFFF)
                    kind = "BLX(ARM->Thumb)"
                else:
                    if imm & 3:
                        sys.exit(f"misaligned ARM branch to {sym['name']}")
                    new = (insn & 0xFF000000) | ((imm >> 2) & 0xFFFFFF)
                    kind = "BL(ARM->ARM)"
            else:
                sys.exit(f"unsupported reloc type {r_type} for {sym['name']} @{r_offset:#x}")

            struct.pack_into("<I", blob, pos, new)
            print(f"{sym['name']:<24} @{P:#06x} -> {S:#010x} {kind}  0x{new:08x}")

    with open(args.out, "wb") as f:
        f.write(blob)
    print(f"wrote {args.out} ({len(blob)} bytes, base 0x0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
