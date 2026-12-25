"""rda test fixture: the least of a kernelcache `sym copy` reads, an arm64e
MH_FILESET whose kernel entry's symbol table names what thin.s uses:
`_IOLog` at 0x7001000, `OSObject::release() const` at 0x7002000 (and a
local `_lck` there first: an external symbol wins).

Built with: python tests/fixtures/kc.py tests/fixtures/kc
"""

import struct
import sys

SYMS = [("_lck", 0x0E, 0x7002000), ("_IOLog", 0x0F, 0x7001000), ("__ZNK8OSObject7releaseEv", 0x0F, 0x7002000)]
KERNEL, SYMOFF, STROFF = 0x1000, 0x2000, 0x3000


def build() -> bytes:
    entry_id = b"com.apple.kernel\0\0\0\0\0\0\0"
    entry = struct.pack("<IIQQII", 0x80000035, 32 + len(entry_id), 0x7000000, KERNEL, 32, 0) + entry_id
    # arm64e, MH_FILESET, one command
    head = struct.pack("<IiIIIIII", 0xFEEDFACF, 0x0100000C, 2, 0xC, 1, len(entry), 0, 0)
    strtab, nlist = b"\0", b""
    for name, kind, value in SYMS:
        nlist += struct.pack("<IBBHQ", len(strtab), kind, 1, 0, value)
        strtab += name.encode() + b"\0"
    symtab = struct.pack("<IIIIII", 0x2, 24, SYMOFF, len(SYMS), STROFF, len(strtab))
    kernel = struct.pack("<IiIIIIII", 0xFEEDFACF, 0x0100000C, 2, 2, 1, len(symtab), 0, 0) + symtab
    out = bytearray(STROFF + len(strtab))
    out[: len(head) + len(entry)] = head + entry
    out[KERNEL : KERNEL + len(kernel)] = kernel
    out[SYMOFF : SYMOFF + len(nlist)] = nlist
    out[STROFF:] = strtab
    return bytes(out)


if __name__ == "__main__":
    with open(sys.argv[1], "wb") as f:
        f.write(build())
