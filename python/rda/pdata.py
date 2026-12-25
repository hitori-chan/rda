"""The functions a Windows program's unwind table describes: `.pdata`, on x64
and ARM64 a record for each function that calls or keeps a frame, by address.

A record is where the function starts and, on x64, its end and where its
unwind information is; on ARM64, either that information, packed, or where it
is. Pure Python: no IDA needed (tests/py)."""

import struct
from collections.abc import Callable

_CHAINED = 4  # x64: UNW_FLAG_CHAININFO
# ARM64's kinds of record: 0, the information is elsewhere; 1, packed; and
_FRAGMENT = 2  # packed, of a part without a prologue
_VENEER = 3  # the linker's jump to a part too far away for a branch: as the part's, whose record it names
_END, _END_C = 0xE4, 0xE5  # ARM64's codes: the prologue's end, or the part's own share of it


def place(header: bytes, arm64: bool) -> tuple[int, int] | None:
    """(start, size) of the table, from the image's base, as the program's
    header says (`header`: from its `PE` on, as IDA keeps it: laid out as a
    32-bit program's). A program with code for ARM64 and x64 both (ARM64X)
    has the table of the other right behind it. None: there is none, or
    not for the code that IDA reads (`arm64`: ARM64EC's is x64's)."""
    if len(header) < 152:
        return None
    machine, (start, size) = struct.unpack_from("<H", header, 4)[0], struct.unpack_from("<II", header, 144)
    return (start, size) if start and machine == (0xAA64 if arm64 else 0x8664) else None


def x64(table: bytes, read: Callable[[int, int], bytes]) -> list[tuple[int, int, int | None]]:
    """(start, size, of) of what `table` describes, all counted from the
    image's base; `read(at, size)` gives its bytes. `of`: the start of the
    function it is a part of, moved elsewhere by the compiler; None: it is
    one itself."""
    out = []
    for start, end, info in struct.iter_unpack("<III", table[: len(table) // 12 * 12]):
        if not start < end:
            continue
        of = None
        for _ in range(32):  # a part's record may be another part's
            chain = _chained(read, info)
            if chain is None:
                break
            of, _, info = chain
        out.append((start, end - start, None if of == start else of))
    return out


def _chained(read: Callable[[int, int], bytes], info: int) -> tuple[int, int, int] | None:
    """The record that the unwind information at `info` goes on to."""
    if info & 1:  # it is that record's place itself
        b = read(info & ~1, 12)
    else:
        head = read(info, 4)
        if len(head) < 4 or not head[0] >> 3 & _CHAINED:
            return None
        b = read(info + 4 + (head[2] + 1 & ~1) * 2, 12)
    return struct.unpack("<III", b) if len(b) == 12 else None


def arm64(table: bytes, read: Callable[[int, int], bytes]) -> list[tuple[int, int, bool]]:
    """(start, size, moved) of what `table` describes, as `x64`'s; `moved`:
    a part, though not of what. A function may have several records, one
    after the other: all but the first are such parts."""
    out = []
    for start, info in struct.iter_unpack("<II", table[: len(table) // 8 * 8]):
        if not start or info & 3 == _VENEER:
            continue
        if info & 3:
            size, moved = info >> 2 & 0x7FF, info & 3 == _FRAGMENT
        else:
            b = read(info, 8)
            if len(b) < 8:
                continue
            head, more = struct.unpack("<II", b)
            size, epilogs, words = head & 0x3FFFF, head >> 22 & 0x1F, head >> 27
            codes = info + 4
            if not epilogs and not words:
                epilogs, words, codes = more & 0xFFFF, more >> 16 & 0xFF, info + 8
            if not head >> 21 & 1:  # E: its one epilogue has no word of its own
                codes += 4 * epilogs
            moved = _borrows(read(codes, 4 * words))
        if size:
            out.append((start, 4 * size, moved))
    return out


def _borrows(codes: bytes) -> bool:
    """These unwind codes are of a part: the frame is another record's."""
    i = 0
    while i < len(codes) and codes[i] != _END:
        c = codes[i]
        if c == _END_C:
            return True
        # one byte below 0xC0, two below 0xE0; then each its own
        i += (
            1
            if c < 0xC0
            else 2
            if c < 0xE0
            else {0xE0: 4, 0xE2: 2, 0xE7: 3, 0xF8: 2, 0xF9: 3, 0xFA: 4, 0xFB: 5}.get(c, 1)
        )
    return False


def veneers(table: bytes) -> list[int]:
    """ARM64: where the linker's long jumps are (`ADRP X16; ADD; BR X16`),
    12 bytes each, between functions, in no record that has a size."""
    rows = struct.iter_unpack("<II", table[: len(table) // 8 * 8])
    return [start for start, info in rows if start and info & 3 == _VENEER]
