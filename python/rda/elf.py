"""An ELF object file's symbols and relocations, as the file has them (no
IDA here)."""

import struct
from typing import NamedTuple

ARM, AARCH64, RISCV = 40, 183, 243  # e_machine

BRANCH, JAL, GOT_HI20, PCREL_LO12_I, PCREL_LO12_S, RVC_BRANCH, RVC_JUMP = 16, 17, 20, 24, 25, 44, 45  # R_RISCV_…
LESS = {38, 39, 40, 52}  # SUB16, SUB32, SUB64, SUB6: from what the place's other relocation counts
EIGHT = {62: {1, 24}, AARCH64: {257}, RISCV: {2}}  # R_X86_64_64 and _PC64, ABS64, R_RISCV_64: 8 bytes, others 4 at most
CALLS = {BRANCH, JAL, 18, 19, RVC_BRANCH, RVC_JUMP}  # CALL, CALL_PLT


class Section(NamedTuple):
    name: str
    type: int
    flags: int
    offset: int
    size: int

    @property
    def held(self) -> bool:
        """In memory, with bytes in the file."""
        return self.placed and self.type != 8  # SHT_NOBITS

    @property
    def placed(self) -> bool:
        """In memory."""
        return bool(self.flags & 2 and self.size)  # SHF_ALLOC


class Symbol(NamedTuple):
    name: str
    section: int  # 0: another file's
    value: int
    size: int
    function: bool


class Site(NamedTuple):
    """One relocation: at `at` in the section `section`."""

    section: int
    at: int
    type: int
    symbol: Symbol
    addend: int


class Object(NamedTuple):
    machine: int
    sections: list[Section]
    symbols: list[Symbol]
    sites: list[Site]


def read(b: bytes) -> Object | None:
    """An object file (`.o`, a kernel module); None of any other. `sites`
    are those relocations that have their addends beside them, as all of
    AArch64's and RISC-V's do."""
    if len(b) < 52 or b[:4] != b"\x7fELF":
        return None
    order, wide = "<" if b[5] == 1 else ">", b[4] == 2
    kind, machine = struct.unpack_from(order + "HH", b, 16)
    if kind != 1:  # ET_REL
        return None
    rows = _headers(b, order, wide)
    at = struct.unpack_from(order + "H", b, 62 if wide else 50)[0]  # the names' section
    names = [_text(b, rows[at][4] + r[0]) for r in rows] if at < len(rows) else [""] * len(rows)
    sections = [Section(name, r[1], r[2], r[4], r[5]) for name, r in zip(names, rows, strict=True)]
    symbols = next((_symbols(b, r, rows[r[6]], order, wide) for r in rows if r[1] == 2), [])
    sites = []
    entry = struct.Struct(order + ("QQq" if wide else "IIi"))
    for r in rows:
        if r[1] != 4 or not sections[r[7]].held:  # SHT_RELA, of what is in memory
            continue
        for k in range(r[5] // entry.size):
            where, info, addend = entry.unpack_from(b, r[4] + entry.size * k)
            sites.append(
                Site(r[7], where, info & (0xFFFFFFFF if wide else 0xFF), symbols[info >> (32 if wide else 8)], addend)
            )
    return Object(machine, sections, symbols, sites)


def _headers(b: bytes, order: str, wide: bool) -> list[tuple]:
    """The sections' headers."""
    at = struct.unpack_from(order + ("Q" if wide else "I"), b, 40 if wide else 32)[0]
    n = struct.unpack_from(order + "H", b, 60 if wide else 48)[0]
    form = struct.Struct(order + ("IIQQQQIIQQ" if wide else "IIIIIIIIII"))
    return [form.unpack_from(b, at + form.size * i) for i in range(n)]


def _symbols(b: bytes, table: tuple, names: tuple, order: str, wide: bool) -> list[Symbol]:
    out = []
    form = struct.Struct(order + ("IBBHQQ" if wide else "IIIBBH"))
    for k in range(table[5] // form.size):
        if wide:
            name, info, _, section, value, size = form.unpack_from(b, table[4] + form.size * k)
        else:
            name, value, size, info, _, section = form.unpack_from(b, table[4] + form.size * k)
        out.append(Symbol(_text(b, names[4] + name), section, value, size, info & 0xF == 2))
    return out


def between(b: bytes, start: str, stop: str) -> tuple[int, int] | None:
    """What lies from the symbol `start` to `stop` in a linked file: where in
    the file, and its size. By the file's symbols: IDA has one name for an
    address, and one table's end is where the next starts. None of a file
    without them, or that isn't whole."""
    try:
        if len(b) < 52 or b[:4] != b"\x7fELF":
            return None
        order, wide = "<" if b[5] == 1 else ">", b[4] == 2
        rows = _headers(b, order, wide)
        at = _addresses(b, rows, (start, stop), order, wide)
        if len(at) < 2 or at[stop] <= at[start]:
            return None
        for _, kind, flags, address, offset, size, *_ in rows:
            if flags & 2 and kind != 8 and address <= at[start] and at[stop] <= address + size:
                return offset + at[start] - address, at[stop] - at[start]
    except (struct.error, IndexError):
        pass
    return None


def _addresses(b: bytes, rows: list[tuple], names: tuple, order: str, wide: bool) -> dict[str, int]:
    entry = struct.Struct(order + ("IBBHQQ" if wide else "IIIBBH"))
    out = {}
    for r in rows:
        if r[1] != 2:  # SHT_SYMTAB
            continue
        start, size = rows[r[6]][4], rows[r[6]][5]
        text = bytes(b[start : start + size])
        for name in names:
            said, i = set(), -1  # a longer name may end with it
            while (i := text.find(name.encode() + b"\0", i + 1)) >= 0:
                said.add(i)
            if not said:
                continue
            for row in entry.iter_unpack(b[r[4] : r[4] + r[5] // entry.size * entry.size]):
                if row[0] in said:
                    out[name] = row[4] if wide else row[1]
                    break
    return out


def _text(b: bytes, at: int) -> str:
    end = b.find(b"\0", at)
    return b[at:end].decode(errors="replace") if end >= 0 else ""  # beyond the file: a name of no use


def _bits(v: int, *places: tuple[int, int, int]) -> int:
    """`v`'s bits put where an instruction has them: each (its lowest bit in
    `v`, how many, where they go)."""
    return sum((v >> low & (1 << n) - 1) << to for low, n, to in places)


# Each jump's reach in bits with its sign, its size, and its distance's places
_JUMPS = {
    BRANCH: (13, 4, ((12, 1, 31), (5, 6, 25), (1, 4, 8), (11, 1, 7))),
    JAL: (21, 4, ((20, 1, 31), (1, 10, 21), (11, 1, 20), (12, 8, 12))),
    RVC_BRANCH: (9, 2, ((8, 1, 12), (3, 2, 10), (6, 2, 5), (1, 2, 3), (5, 1, 2))),
    RVC_JUMP: (12, 2, ((11, 1, 12), (4, 1, 11), (8, 2, 9), (10, 1, 8), (6, 1, 7), (7, 1, 6), (1, 3, 3), (5, 1, 2))),
}
JUMPS = {kind: size for kind, (_, size, _) in _JUMPS.items()}


def jump(kind: int, was: bytes, by: int) -> bytes | None:
    """The RISC-V jump or branch `was`, going `by` bytes on (JUMPS has its
    size): None where it can't go so far."""
    reach, size, places = _JUMPS[kind]
    if by & 1 or not -(1 << reach - 1) <= by < 1 << reach - 1:
        return None
    clear = _bits(-1, *places)
    return (int.from_bytes(was, "little") & ~clear | _bits(by, *places)).to_bytes(size, "little")


def address_of(load: int) -> int | None:
    """The `ld` (`lw`) that reads an address from the GOT, as the `addi` that
    makes it: what a linker writes where it needs no GOT."""
    return load & ~0x707F | 0x13 if load & 0x7F == 3 and load >> 12 & 7 in (2, 3) else None


def section(b: bytes, name: str) -> bytes | None:
    """What the file has in the section `name`; None without one."""
    if len(b) < 52 or b[:4] != b"\x7fELF":
        return None
    order, wide = "<" if b[5] == 1 else ">", b[4] == 2
    try:
        rows = _headers(b, order, wide)
        names = rows[struct.unpack_from(order + "H", b, 62 if wide else 50)[0]]
        for r in rows:
            if r[1] != 8 and _text(b, names[4] + r[0]) == name:  # SHT_NOBITS
                return bytes(b[r[4] : r[4] + r[5]])
    except (struct.error, IndexError):
        pass  # a file that is cut short
    return None


def symbols(b: bytes) -> list[tuple[int | None, Symbol]]:
    """A linked file's own, each with where it is in the file; None: in
    memory the file has no bytes for (`.bss`)."""
    order, wide = "<" if b[5] == 1 else ">", b[4] == 2
    rows = _headers(b, order, wide)
    out = []
    for r in rows:
        if r[1] != 2:  # SHT_SYMTAB
            continue
        for s in _symbols(b, r, rows[r[6]], order, wide):
            if 0 < s.section < len(rows) and (of := rows[s.section])[2] & 2:  # SHF_ALLOC
                out.append((of[4] + s.value - of[3] if of[1] != 8 else None, s))  # SHT_NOBITS
    return out
