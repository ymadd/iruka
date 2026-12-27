#!/usr/bin/env python3
"""The linker that rustc calls. Links fully with rust-lld, then rebuilds the result as a .fap for the Flipper loader.

- Calls within a section have fixed addresses, so they are left out of the relocation table (less memory and time to load).
- Calls to firmware functions go through an 8-byte thunk per function. Otherwise the loader makes a 48-byte one for each.
- A leading fw_ is removed from names, to borrow firmware functions such as memcpy that clash with compiler_builtins.
"""

import os
import struct
import subprocess
import sys

R_ABS32, R_THM_CALL, R_THM_JUMP24, R_NONE = 2, 10, 30, 0
SHT = {".text": 1, ".rel.text": 9, ".fapmeta": 1, ".symtab": 2, ".strtab": 3, ".shstrtab": 3}
THUNK = bytes.fromhex("dff800f0 00000000")  # ldr.w pc, [pc]; .word function address


def branch(high, low, offset):
    """Rewrites the target of a BL / B.W."""
    assert -(1 << 24) <= offset < 1 << 24
    s = offset >> 24 & 1
    high = high & 0xF800 | s << 10 | offset >> 12 & 0x3FF
    low = low & 0xD000 | (~(offset >> 23) ^ s) << 13 & 0x2000 | (~(offset >> 22) ^ s) << 11 & 0x800
    return struct.pack("<HH", high, low | offset >> 1 & 0x7FF)


def main():
    args = sys.argv[1:]
    path = args[args.index("-o") + 1]
    subprocess.run(["rust-lld", "-flavor", "gnu", *args], check=True)
    os.replace(path, path + ".elf")  # Keeps the function names. Used to examine sizes
    with open(path + ".elf", "rb") as f:
        elf = f.read()

    entry, _, table = struct.unpack_from("<III", elf, 24)
    count, names = struct.unpack_from("<HH", elf, 48)
    headers = [struct.unpack_from("<10I", elf, table + 40 * i) for i in range(count)]

    def string(section, offset):
        start = headers[section][4] + offset
        return elf[start : elf.index(b"\0", start)].decode()

    sections = {string(names, h[0]): h for h in headers}
    loaded = [name for name, h in sections.items() if h[2] & 2 and h[5]]
    assert loaded == [".text"] and sections[".text"][3] == 0 and sections[".text"][8] <= 8, loaded

    text_index = headers.index(sections[".text"])

    def content(name):
        return elf[sections[name][4] :][: sections[name][5]] if name in sections else b""

    text = bytearray(content(".text"))
    text += bytes(-len(text) % 4)
    strings, relocations = bytearray(b"\0_start\0"), []
    # Nothing, the section itself, and the entry point (needed by uFBT, which links the result once more)
    symbols = [bytes(16), struct.pack("<IIIBBH", 0, 0, 0, 3, 0, 1), struct.pack("<IIIBBH", 1, entry, 0, 0x12, 0, 1)]
    outside, thunks = {}, {}

    def symbol(name):
        if name not in outside:
            outside[name] = len(symbols)
            symbols.append(struct.pack("<IIIBBH", len(strings), 0, 0, 0x10, 0, 0))
            strings.extend(name.encode() + b"\0")
        return outside[name]

    for at, info in struct.iter_unpack("<II", content(".rel.text")):
        kind = info & 0xFF
        name, _, _, _, _, where = struct.unpack_from("<IIIBBH", content(".symtab"), 16 * (info >> 8))
        assert where in (0, text_index) or kind == R_NONE, "reference to a section that is not loaded into RAM"
        name = string(sections[".symtab"][6], name).removeprefix("fw_") if where == 0 else None
        if kind == R_ABS32:
            relocations.append((at, symbol(name) if name else 1))
        elif kind in (R_THM_CALL, R_THM_JUMP24):
            if name:
                if name not in thunks:
                    thunks[name] = len(text)
                    relocations.append((len(text) + 4, symbol(name)))
                    text += THUNK
                high, low = struct.unpack_from("<HH", text, at)
                text[at : at + 4] = branch(high, low, thunks[name] - at - 4)
        elif kind != R_NONE:
            raise SystemExit(f"cannot rewrite the address of relocation {kind} (47 and 48 do not occur with --release)")

    body = {
        ".text": (bytes(text), 7, 0, 0, 8, 0),
        ".rel.text": (b"".join(struct.pack("<II", at, s << 8 | R_ABS32) for at, s in relocations), 0x40, 3, 1, 4, 8),
        ".symtab": (b"".join(symbols), 0, 4, 2, 4, 16),
        ".strtab": (bytes(strings), 0, 0, 0, 1, 0),
        ".fapmeta": (content(".fapmeta"), 0, 0, 0, 1, 0),
        ".shstrtab": (b"\0" + b"".join(n.encode() + b"\0" for n in SHT), 0, 0, 0, 1, 0),
    }
    if ".fapmeta" not in sections:  # Built with --features ufbt
        del body[".fapmeta"]
    out, table = bytearray(52), [bytes(40)]
    for name, (data, flags, link, info, align, size) in body.items():
        out += bytes(-len(out) % align)
        at = body[".shstrtab"][0].index(b"\0" + name.encode() + b"\0") + 1
        table.append(struct.pack("<10I", at, SHT[name], flags, 0, len(out), len(data), link, info, align, size))
        out += data
    out += bytes(-len(out) % 4)
    identity = elf[:16] + struct.pack("<HHI", 1, 40, 1)
    out[:52] = identity + struct.pack(
        "<IIIIHHHHHH", entry, 0, len(out), 0x5000000, 52, 0, 0, 40, len(table), len(table) - 1
    )
    with open(path, "wb") as f:
        f.write(out + b"".join(table))


if __name__ == "__main__":
    main()
