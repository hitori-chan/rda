"""rda test fixture: a raw arm64 firmware image wrapped in an ELF, as `ld -b
binary` and a linker script leave one.

- The file declares the image alone: its segment's memory size is its file
  size, so the BSS the code reaches past the image's end is mapped by
  nothing. `read_flag`, `set_flag` and `flag_addr` use one flag there, and
  the `get_N` a table across twelve pages.
- `_binary_image_bin_size` is an absolute symbol. IDA's ELF loader puts it in
  an `abs` segment of its own, 8 bytes past the image's end, where
  `read_low` reads a global of the BSS.
- `read_device` reads a register 64 MB past the image: no BSS.
- `guarded` opens with PACIBSP and has no symbol: `_start` alone calls it.

Built with: python tests/fixtures/wrapped.py tests/fixtures/wrapped
"""

import struct
import sys

HEADERS, TEXT = 0x40000000, 0x40004000  # vm addresses
OFFSET = 0x4000  # the image's file offset

RET, NOP, PACIBSP, RETAB = 0xD65F03C0, 0xD503201F, 0xD503237F, 0xD65F0FFF


def adrp(rd: int, pc: int, target: int) -> int:
    imm = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    return 0x90000000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7FFFF) << 5) | rd


def ldrb(rt: int, rn: int, off: int) -> int:
    return 0x39400000 | (off << 10) | (rn << 5) | rt


def strb(rt: int, rn: int, off: int) -> int:
    return 0x39000000 | (off << 10) | (rn << 5) | rt


def add_x(rd: int, rn: int, imm: int) -> int:
    return 0x91000000 | (imm << 10) | (rn << 5) | rd


def movz_w(rd: int, n: int) -> int:
    return 0x52800000 | (n << 5) | rd


def bl(pc: int, target: int) -> int:
    return 0x94000000 | (((target - pc) >> 2) & 0x3FFFFFF)


def code(end: int) -> tuple[bytes, dict[str, int]]:
    """The image, for an image ending at `end`: its code, and its functions'
    addresses (`guarded` under its own key, with no symbol made of it)."""
    page = end & ~0xFFF
    flag, table, low, device = page + 0x36C9, page + 0x8000, end + 10, TEXT + 0x4000000
    words: list[int] = []
    syms: dict[str, int] = {}

    def here() -> int:
        return TEXT + 4 * len(words)

    def fn(name: str, body) -> None:
        syms[name] = here()
        words.extend(body(here()))

    guarded = TEXT + 8
    fn("_start", lambda pc: [bl(pc, guarded), RET])
    fn("guarded", lambda _: [PACIBSP, movz_w(0, 7), RETAB])
    fn("read_flag", lambda pc: [adrp(8, pc, flag), ldrb(0, 8, flag & 0xFFF), RET])
    fn("set_flag", lambda pc: [adrp(8, pc, flag), movz_w(9, 1), strb(9, 8, flag & 0xFFF), RET])
    fn("flag_addr", lambda pc: [adrp(0, pc, flag), add_x(0, 0, flag & 0xFFF), RET])
    for n in range(12):
        fn(f"get_{n}", lambda pc, n=n: [adrp(8, pc, table + n * 0x1000), ldrb(0, 8, 0x10), RET])
    fn("read_low", lambda pc: [adrp(8, pc, low), ldrb(0, 8, low & 0xFFF), RET])
    fn("read_device", lambda pc: [adrp(8, pc, device), ldrb(0, 8, 0x44), RET])
    while len(words) % 2:  # the image ends on 8 bytes: `abs` starts 8 past it
        words.append(NOP)
    return b"".join(struct.pack("<I", w) for w in words), syms


def build() -> bytes:
    size = len(code(TEXT)[0])
    image, syms = code(TEXT + size)
    guarded = syms.pop("guarded")
    assert guarded == TEXT + 8

    strtab, symtab = b"\0", b"\0" * 24

    def symbol(name: str, info: int, shndx: int, value: int) -> None:
        nonlocal strtab, symtab
        symtab += struct.pack("<IBBHQQ", len(strtab), info, 0, shndx, value, 0)
        strtab += name.encode() + b"\0"

    for name, value in syms.items():
        symbol(name, 0x12, 1, value)  # GLOBAL FUNC
    symbol("_binary_image_bin_start", 0x10, 1, TEXT)
    symbol("_binary_image_bin_end", 0x10, 1, TEXT + size)
    symbol("_binary_image_bin_size", 0x10, 0xFFF1, size)  # SHN_ABS

    names = [b"", b".text", b".symtab", b".strtab", b".shstrtab"]
    shstrtab, at = b"", {}
    for n in names:
        at[n] = len(shstrtab)
        shstrtab += n + b"\0"

    sym_at = OFFSET + size
    str_at = sym_at + len(symtab)
    shstr_at = str_at + len(strtab)
    sh_at = (shstr_at + len(shstrtab) + 7) & ~7

    def section(name: bytes, kind: int, flags: int, addr: int, off: int, n: int, link: int, info: int, align: int,
                ent: int) -> bytes:  # fmt: skip
        return struct.pack("<IIQQQQIIQQ", at[name], kind, flags, addr, off, n, link, info, align, ent)

    sections = b"".join(
        (
            b"\0" * 64,
            section(b".text", 1, 7, TEXT, OFFSET, size, 0, 0, 1, 0),  # WAX
            section(b".symtab", 2, 0, 0, sym_at, len(symtab), 3, 1, 8, 24),
            section(b".strtab", 3, 0, 0, str_at, len(strtab), 0, 0, 1, 0),
            section(b".shstrtab", 3, 0, 0, shstr_at, len(shstrtab), 0, 0, 1, 0),
        )
    )
    phsize = 56 * 2
    headers = 64 + phsize
    ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    ehdr = ident + struct.pack("<HHIQQQIHHHHHH", 2, 183, 1, TEXT, 64, sh_at, 0, 64, 56, 2, 64, 5, 4)
    phdrs = struct.pack("<IIQQQQQQ", 1, 4, 0, HEADERS, HEADERS, headers, headers, 0x1000)
    phdrs += struct.pack("<IIQQQQQQ", 1, 7, OFFSET, TEXT, TEXT, size, size, 0x1000)  # RWX, memory size = file size
    out = bytearray(ehdr + phdrs)
    out += b"\0" * (OFFSET - len(out))
    out += image + symtab + strtab + shstrtab
    out += b"\0" * (sh_at - len(out))
    return bytes(out + sections)


if __name__ == "__main__":
    with open(sys.argv[1], "wb") as f:
        f.write(build())
