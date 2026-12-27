"""What an AArch64 instruction does with the general registers and the flags,
from its bits. IDA's own account of it is of no use for a proof: it says that
`umull` writes its first source, and not that `svc` reads anything."""

READS_FLAGS, SETS_FLAGS = 1, 2
_SP, _LR = 31, 1 << 30
# of two sources: divisions, shifts, `pacga`, checksums
_TWO = frozenset((2, 3, 8, 9, 10, 11, 12, *range(16, 24)))
_NO_REGISTER = frozenset((0, 1, 2, 3, 4, 5, 20, 32, 34, 36, 38))  # hints: `nop`, `yield`, `bti` …


def leaves(w: int) -> bool:
    """`b`, `br`, `ret`, and those that check a signature."""
    return w >> 26 == 0b000101 or w >> 25 == 0b1101011 and w >> 21 & 7 in (0, 2)


def branches(w: int) -> bool:
    """`b.cond`, `cbz`, `tbz`."""
    return w >> 24 == 0x54 or w >> 26 & 0b11111 == 0b01101


def calls(w: int) -> bool:
    return w >> 26 == 0b100101 or w >> 25 == 0b1101011 and w >> 21 & 7 == 1


def jump(w: int) -> int | None:
    """How far a `b` or `bl` goes."""
    return signed(w & 0x3FFFFFF, 26) * 4 if w >> 26 & 31 == 0b00101 else None


def zeroes(w: int) -> bool:
    """`mov Rd, #0`: a compiler may clear what a function used."""
    return w & 0x7FFFFFE0 == 0x52800000 or w & 0x7FFFFFE0 == 0x2A1F03E0


def is_memory(w: int) -> bool:
    return w >> 25 & 5 == 4


def is_load(w: int) -> bool:
    """It reads memory; of a system register (`mrs`) too: either may be read
    for what the reading does."""
    if w >> 20 == 0xD53:
        return True
    if not is_memory(w):
        return False
    kind = w >> 28 & 3
    if kind == 1:  # from beside the code; ldapur, stlur
        return not w >> 24 & 1 or bool(w >> 22 & 3)
    if kind == 2 or w >> 26 & 1:  # a pair; SIMD's
        return bool(w >> 22 & 1)
    if kind == 0:  # what fails or not (`stxr`) counts as one that reads, as an atomic does
        return w >> 21 & 7 != 0b100
    return bool(w >> 22 & 3) or w >> 21 & 9 == 1 and w >> 10 & 3 != 2


def moves(w: int) -> int | None:
    """How far the instruction moves the stack pointer. None: its code
    doesn't say."""
    if w >> 24 & 0x1F == 0x11 and w & 31 == _SP and not w >> 29 & 1:  # add, sub with a number
        n = (w >> 10 & 0xFFF) << (12 if w >> 22 & 1 else 0)
        return None if w >> 5 & 31 != _SP else -n if w >> 30 & 1 else n
    if w >> 24 & 0x1F == 0x0B and w >> 21 & 1 and w & 31 == _SP and not w >> 29 & 1:  # with a register
        return None
    if w >> 23 & 0x3F == 0b100100 and w & 31 == _SP and w >> 29 & 3 != 3:  # and sp, x9, #-16
        return None
    if w >> 5 & 31 != _SP or not is_memory(w):
        return 0
    if w >> 28 & 3 == 2 and w >> 23 & 1:  # a pair, before or after which it moves
        size = 4 << (w >> 30) if w >> 26 & 1 else 8 if w >> 31 else 4
        return signed(w >> 15 & 0x7F, 7) * size
    if w >> 28 & 3 == 3 and not w >> 24 & 1 and not w >> 21 & 1 and w >> 10 & 1:
        return signed(w >> 12 & 0x1FF, 9)
    return 0


def signed(v: int, bits: int) -> int:
    return (v ^ 1 << bits - 1) - (1 << bits - 1)


def bits(*registers: int) -> int:
    """A bit for each; 31 is the stack pointer or zero, and none."""
    out = 0
    for r in registers:
        out |= 1 << r
    return out & 0x7FFFFFFF


def uses(w: int) -> tuple[int, int, int] | None:
    """The registers it reads, and writes, a bit each; and what it does with
    the flags. None: nothing certain is known of it, as of `svc`."""
    d, n, a, m = w & 31, w >> 5 & 31, w >> 10 & 31, w >> 16 & 31
    group = w >> 25 & 15
    if group >> 1 == 0b100:
        return _with_number(w, d, n, m)
    if group >> 1 == 0b101:
        return _system(w, d, n)
    if group & 7 == 0b101:
        return _with_registers(w, d, n, a, m)
    if group & 5 == 0b100:
        return _memory(w, d, n, a, m)
    return _simd(w, d, n) if group & 7 == 0b111 else None


def _with_number(w: int, d: int, n: int, m: int) -> tuple[int, int, int] | None:
    kind, opc = w >> 23 & 7, w >> 29 & 3
    if kind < 2:  # adr, adrp
        return 0, bits(d), 0
    if kind == 2:  # add, sub
        return bits(n), bits(d), SETS_FLAGS if opc & 1 else 0
    if kind == 4:  # and, orr, eor, ands
        return bits(n), bits(d), SETS_FLAGS if opc == 3 else 0
    if kind == 5 and opc != 1:  # mov; movk keeps the rest
        return bits(d) if opc == 3 else 0, bits(d), 0
    if kind == 6 and opc != 3:  # sbfm, ubfm; bfm keeps the rest
        return bits(n, d) if opc == 1 else bits(n), bits(d), 0
    if kind == 7 and not opc and not w >> 21 & 1:  # extr
        return bits(n, m), bits(d), 0
    return None


def _system(w: int, d: int, n: int) -> tuple[int, int, int] | None:
    if w >> 26 == 0b000101:  # b
        return 0, 0, 0
    if w >> 25 == 0b1101011 and w >> 21 & 7 in (0, 2):  # br, ret; the signed ones have a second
        return bits(n, d) if w >> 11 & 1 else bits(n), 0, 0
    if w & 0xFFFFF01F == 0xD503201F:
        hint = w >> 5 & 0x7F
        if hint == 7 or 24 <= hint < 32:  # xpaclri, paciasp …
            return _LR, _LR, 0
        return (0, 0, 0) if hint in _NO_REGISTER else None
    if w & 0xFFFFF01F == 0xD503301F:  # dmb, isb …
        return 0, 0, 0
    if w >> 20 in (0xD51, 0xD53) and w >> 12 & 0xFF != 0x34 | 0x80:  # msr, mrs, but for the flags'
        return (0, bits(d), 0) if w >> 21 & 1 else (bits(d), 0, 0)
    return (bits(d), 0, 0) if w >> 19 == 0xD508 >> 3 else None  # dc, tlbi …


def _with_registers(w: int, d: int, n: int, a: int, m: int) -> tuple[int, int, int] | None:
    sets = SETS_FLAGS if w >> 29 & 1 else 0
    if not w >> 28 & 1:
        if not w >> 24 & 1:  # and, orr, eor, ands
            return bits(n, m), bits(d), SETS_FLAGS if w >> 29 & 3 == 3 else 0
        if w >> 21 & 1 and w >> 22 & 3:
            return None
        return bits(n, m), bits(d), sets  # add, sub
    if w >> 24 & 1:  # madd, msub; smull, umulh and those like them
        return (bits(n, m, a), bits(d), 0) if w >> 29 & 3 == 0 and w >> 21 & 7 in (0, 1, 2, 5, 6) else None
    kind, op = w >> 21 & 7, w >> 10 & 63
    if kind == 0 and op == 0:  # adc, sbc
        return bits(n, m), bits(d), READS_FLAGS | sets
    if kind == 2 and not op & 1 and not w >> 4 & 1 and sets:  # ccmp, ccmn
        return bits(n) if op & 2 else bits(n, m), 0, READS_FLAGS | SETS_FLAGS
    if kind == 4 and not op & 2 and not sets:  # csel, csinc …
        return bits(n, m), bits(d), READS_FLAGS
    if kind != 6 or sets:
        return None
    if not w >> 30 & 1:
        return (bits(n, m), bits(d), 0) if op in _TWO else None
    if m == 0 and op < 6:  # rbit, rev, clz, cls
        return bits(n), bits(d), 0
    return (bits(n, d), bits(d), 0) if m == 1 and op < 18 else None  # pacia …


def _memory(w: int, d: int, n: int, a: int, m: int) -> tuple[int, int, int] | None:
    kind, simd, size, load = w >> 28 & 3, w >> 26 & 1, w >> 30, w >> 22 & 1
    if kind == 2:  # a pair
        if not simd and (size == 3 or size == 1 and not load):
            return None
        back = bits(n) if w >> 23 & 1 else 0
        if simd:
            return bits(n), back, 0
        return (bits(n), bits(d, a) | back, 0) if load else (bits(n, d, a), back, 0)
    if kind == 0:
        return _exclusive(w, d, n, a, m)
    if kind == 1:
        if not w >> 24 & 1:  # ldr from beside the code; prfm
            return 0, 0 if simd or size == 3 else bits(d), 0
        if simd or w >> 21 & 1 or w >> 10 & 3 or size == 3 and w >> 23 & 1:
            return None
        return (bits(n), bits(d), 0) if w >> 22 & 3 else (bits(n, d), 0, 0)  # ldapur, stlur
    reads, back = bits(n), 0
    if not w >> 24 & 1:
        how = w >> 10 & 3
        if w >> 21 & 1:
            if how == 0:
                return _atomic(w, d, n, m)
            if how != 2:
                return None
            reads |= bits(m)
        elif how & 1:
            back = bits(n)
    if simd:
        return reads, back, 0
    opc = w >> 22 & 3
    if size == 3 and opc == 2:  # prfm
        return None if back else (reads, 0, 0)
    if size > 1 and opc == 3:
        return None
    return (reads, back | bits(d), 0) if opc else (reads | bits(d), back, 0)


def _exclusive(w: int, d: int, n: int, a: int, m: int) -> tuple[int, int, int] | None:
    load = w >> 22 & 1
    if w >> 26 & 1:  # ld1, st1 and those like them, on SIMD's
        if w >> 31 or w >> 25 & 1:
            return None
        return (bits(n, m), bits(n), 0) if w >> 23 & 1 else (bits(n), 0, 0)
    if w >> 24 & 63 != 0b001000:
        return None
    if w >> 23 & 1:
        if w >> 21 & 1:  # cas
            return bits(n, d, m), bits(m), 0
        return (bits(n), bits(d), 0) if load else (bits(n, d), 0, 0)  # ldar, stlr
    if w >> 21 & 1:
        if not w >> 31:  # casp: two of each
            return None
        return (bits(n), bits(d, a), 0) if load else (bits(n, d, a), bits(m), 0)
    return (bits(n), bits(d), 0) if load else (bits(n, d), bits(m), 0)


def _atomic(w: int, d: int, n: int, m: int) -> tuple[int, int, int] | None:
    if w >> 26 & 1:
        return None
    if not w >> 15 & 1 or w >> 12 & 15 == 8:  # ldadd, swp and those like them
        return bits(n, m), bits(d), 0
    return (bits(n), bits(d), 0) if w >> 12 & 15 == 12 and m == 31 else None  # ldapr


def _simd(w: int, d: int, n: int) -> tuple[int, int, int] | None:
    if w & 0x5F200000 == 0x1E000000:  # to and from numbers with a fixed point
        op = w >> 16 & 31
        if w >> 29 & 1:
            return None
        return (0, bits(d), 0) if op in (24, 25) else (bits(n), 0, 0) if op in (2, 3) else None
    if w >> 24 & 0x5F == 0x1E:
        if w >> 29 & 1 or w >> 31 and w >> 10 & 63:
            return None
        how = w >> 10 & 3
        if how == 1:  # fccmp
            return 0, 0, READS_FLAGS | SETS_FLAGS
        if how == 3:  # fcsel
            return 0, 0, READS_FLAGS
        if how == 0 and w >> 10 & 15 == 8:  # fcmp
            return 0, 0, SETS_FLAGS
        if how == 0 and not w >> 10 & 63:
            op, rounds = w >> 16 & 7, w >> 19 & 3
            if op < 2 or op in (4, 5) and not rounds or op == 6 and rounds < 2:  # fcvtzs, fmov
                return 0, bits(d), 0
            return (bits(n), 0, 0) if op in (2, 3) and not rounds or op == 7 and rounds < 2 else None  # scvtf, fmov
        return 0, 0, 0
    if w >> 31:
        return None
    if w & 0x9FE0FC00 == 0x0E000C00 or w & 0xFFE0FC00 == 0x4E001C00:  # dup, ins
        return (bits(n), 0, 0) if not w >> 29 & 1 else None
    if w & 0xBFE0FC00 in (0x0E002C00, 0x0E003C00):  # smov, umov
        return 0, bits(d), 0
    return 0, 0, 0
