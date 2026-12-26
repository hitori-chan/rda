"""AArch64's functions with a variable number of arguments. `variadic.py` says
why they are looked for.

Such a function keeps the registers of the arguments it doesn't name side by
side, and fills a `va_list`: where the arguments on the stack are, where
the general registers end, where the SIMD registers do, -8 times how many
general ones they are, and -16 times how many SIMD ones: 0 without any, as a
Linux kernel and firmware are built (`-mgeneral-regs-only`). The code is
read as it is, four bytes an instruction.
"""

import re

import ida_bytes
import ida_idp
import ida_regfinder

from . import ida

CONSTANT = re.compile(rb"[\xe0-\xff][\x00-\x06]\x80[\x12\x92]", re.S)  # mov Rd, #-8 * the registers not named
_SP = _ZERO = 31
_LOST = (*range(19), 30)  # by a call
_MOST = 1200  # instructions looked at of one function


def named(f: int, part: int | None) -> tuple[int, int | None] | None:
    """How many arguments `f` names before its `...` (`variadic.find`), read in the order of
    its code, then in `part`'s from the jump there. None: it has none."""
    it = _Reader({**{i: ("argument", i) for i in range(8)}, _SP: ("stack", 0)}, {})
    if (n := it.chunks(f)) is not None or part is None:
        return n
    to = next((ea for ea in it.ahead if ida.func_start(ea) == part), None)
    return _Reader(*it.ahead[to]).chunks(part, to) if to is not None else None


def is_text(call: int, i: int) -> bool:
    """Argument `i` of the call is text."""
    at = ida_regfinder.reg_value_info_t()
    reg = ida_idp.str2reg(f"X{i}")
    return (
        ida_regfinder.find_reg_value_info(at, call, reg)
        and at.is_num()
        and all(ida_bytes.is_strlit(ida_bytes.get_flags(at[k].val)) for k in range(len(at)))
    )


def keeps_simd(code: bytes) -> bool:
    """It stores one of `q0` to `q7`, by itself or with the next."""
    words = (int.from_bytes(code[i : i + 4], "little") for i in range(0, len(code) - 3, 4))
    return any(w & 0x18 == 0 and (w & 0xFE400000 == 0xAC000000 or w & 0xFFC00000 == 0x3D800000) for w in words)


def _signed(v: int, bits: int) -> int:
    return (v ^ 1 << bits - 1) - (1 << bits - 1)


class _Reader:
    """What a function keeps in registers and on its stack: ("argument", i),
    ("simd", i), ("stack", where: 0 is `sp` on entry) or ("number", n)."""

    def __init__(self, regs: dict, slots: dict):
        self.regs, self.slots = regs, slots  # a slot: what, and in how many bytes
        self.lists: set[int] = set()  # where a `va_list` may be
        self.ahead: dict[int, tuple[dict, dict]] = {}  # where a jump goes → what is kept there
        self.over, self.left = False, _MOST

    def chunks(self, f: int, at: int = 0) -> tuple[int, int | None] | None:
        for start, end in ida.chunks(f):
            start = max(start, at)
            if start < end and (code := ida.read(start, end - start)) and (n := self._read(code, start)) is not None:
                return n
        return None

    def _read(self, code: bytes, start: int) -> tuple[int, int | None] | None:
        for i in range(0, len(code) - 3, 4):
            if self.over and start + i in self.ahead:  # the way before it ended: this is reached by a jump
                self.regs, self.slots = (dict(x) for x in self.ahead[start + i])
            if not self.left:
                return None
            self.left -= 1
            if (n := self._step(int.from_bytes(code[i : i + 4], "little"), start + i)) is not None:
                return n
        return None

    def _step(self, w: int, ea: int) -> tuple[int, int | None] | None:
        """What the instruction changes; the arguments named, once a
        `va_list` is whole."""
        self.over = False
        rd, rn, rm, wide = w & 31, w >> 5 & 31, w >> 16 & 31, 8 if w >> 31 else 4
        if w & 0x1F800000 == 0x11000000:  # add, sub
            by, flags = (w >> 10 & 0xFFF) << (12 if w >> 22 & 1 else 0), w >> 29 & 1
            kind, v = self.regs.get(rn, ("", 0))
            if not (flags and rd == _ZERO):
                known = kind == "stack" and wide == 8 or kind == "number"
                v += -by if w >> 30 & 1 else by
                self._set(rd, (kind, v if kind == "stack" else v & (1 << 8 * wide) - 1) if known else None)
        elif w & 0x1F800000 == 0x12800000:  # movn, movz, movk
            how, by, v = w >> 29 & 3, (w >> 21 & 3) * 16, self.regs.get(rd, ("", 0))
            n = (w >> 5 & 0xFFFF) << by
            if how == 3:
                self._set(rd, ("number", v[1] & ~(0xFFFF << by) | n) if v[0] == "number" else None)
            elif rd != _ZERO:
                self._set(rd, ("number", (n if how else ~n) & (1 << 8 * wide) - 1))
        elif w & 0x7FE0FFE0 == 0x2A0003E0:  # mov
            if rd != _ZERO:
                self._set(rd, self._value(rm, wide))
        elif w & 0x3A000000 == 0x28000000:  # stp, ldp
            size = 4 << (w >> 30) if w >> 26 & 1 else wide
            return self._memory(w, rn, _signed(w >> 15 & 127, 7) * size, [rd, w >> 10 & 31], size, w >> 23 & 3)
        elif w & 0x3B000000 == 0x39000000:  # str, ldr
            size = _size(w)
            return self._memory(w, rn, (w >> 10 & 0xFFF) * size, [rd], size, 0)
        elif w & 0x3B200000 == 0x38000000:  # stur, ldur, or with what changes the base
            return self._memory(w, rn, _signed(w >> 12 & 0x1FF, 9), [rd], _size(w), w >> 10 & 3)
        elif w & 0x3B200C00 == 0x38200800:  # with an index
            if w >> 22 & 3 and not w >> 26 & 1:
                self._set(rd, None)
        elif w & 0x7C000000 == 0x14000000 and not w >> 31:  # b
            self._reach(ea + _signed(w & 0x3FFFFFF, 26) * 4)
            self.over = True
        elif w & 0xFC000000 == 0x94000000 or w & 0xFEE00000 == 0xD6200000:  # bl, blr
            for r in _LOST:
                self.regs.pop(r, None)
        elif w & 0xFE000000 == 0xD6000000:  # br, ret
            self.over = True
        elif w & 0xFF000000 == 0x54000000 or w & 0x7E000000 == 0x34000000:  # b.cond, cbz
            self._reach(ea + _signed(w >> 5 & 0x7FFFF, 19) * 4)
        elif w & 0x7E000000 == 0x36000000:  # tbz
            self._reach(ea + _signed(w >> 5 & 0x3FFF, 14) * 4)
        elif w & 0xFFE00000 != 0xD5000000:  # not msr, a hint or a barrier
            if rd != _SP or w & 0x1F800000 == 0x12000000 and w >> 29 & 3 != 3 or w & 0x3FE00000 == 0x0B200000:
                self._set(rd, None)  # to `cmp` and most others 31 is no register, to `and sp, …` and `sub sp, …` it is
            if w & 0x3F000000 == 0x08000000:  # stxr: whether it did
                self._set(rm, None)
        return None

    def _reach(self, to: int) -> None:
        self.ahead.setdefault(to, (dict(self.regs), dict(self.slots)))

    def _set(self, r: int, v: tuple | None) -> None:
        if v is None:
            self.regs.pop(r, None)
        else:
            self.regs[r] = v

    def _value(self, r: int, size: int) -> tuple | None:
        if r == _ZERO:
            return "number", 0
        v = self.regs.get(r)
        if size == 8 or v is None:
            return v
        return ("number", v[1] & (1 << 8 * size) - 1) if v[0] == "number" else None

    def _memory(
        self, w: int, base: int, by: int, regs: list[int], size: int, how: int
    ) -> tuple[int, int | None] | None:
        """A load or store. `how`: 1, the base changes after it; 3, before."""
        kind, at = self.regs.get(base, ("", 0))
        at, vector, found = at if how == 1 else at + by, w >> 26 & 1, None
        load = w >> 22 & (1 if len(regs) == 2 or vector else 3)
        if load:
            for k, r in enumerate(regs if not vector else ()):
                v, bytes_ = self.slots.get(at + k * size, (None, 0)) if kind == "stack" else (None, 0)
                if r != _ZERO:
                    self._set(r, v if bytes_ == size == 8 else None)
        elif kind == "stack":
            for k, r in enumerate(regs):
                self._store(
                    at + k * size, self._value(r, size) if not vector else ("simd", r) if size == 16 else None, size
                )
            found = next((n for x in self.lists if (n := self._list(x)) is not None), None)
        if how & 1:
            self._set(base, (kind, at + by if how == 1 else at) if kind == "stack" else None)
        return found

    def _store(self, at: int, v: tuple | None, size: int) -> None:
        for x in range(at - 7, at + size):  # what it writes over
            if x in self.slots and x + self.slots[x][1] > at:
                del self.slots[x]
        self.slots[at] = v, size
        if v is not None and v[0] == "number":
            self.lists |= {at - 24, at - 28}

    def _list(self, at: int) -> tuple[int, int | None] | None:
        """The arguments named by the `va_list` at `at`, if it is whole."""
        (a, _), (b, _), (c, size) = (self.slots.get(at + i, (None, 0)) for i in (0, 8, 24))
        if a != ("stack", 0) or b is None or b[0] != "stack" or c is None or c[0] != "number":
            return None
        n, simd = c[1] & 0xFFFFFFFF, c[1] >> 32
        if size == 4:  # the SIMD registers' in a store of its own
            d, _ = self.slots.get(at + 28, (None, 0))
            if d is None or d[0] != "number":
                return None
            simd = d[1]
        names = self._first("argument", b[1], _signed(n, 32), 8)
        if names is None:
            return None
        end, doubles = self.slots.get(at + 16, (None, 0))[0], _signed(simd & 0xFFFFFFFF, 32)
        if doubles == 0:
            return names, None
        if end is None:
            return None
        return names, self._first("simd", end[1], doubles, 16) if end[0] == "stack" else None

    def _first(self, kind: str, end: int, n: int, size: int) -> int | None:
        """The first of the registers kept from `n` bytes before `end` to there,
        one after another."""
        if n % size or not -8 * size <= n < 0:
            return None
        first = self.slots.get(end + n, (None, 0))[0]
        if first is None or first[0] != kind:
            return None
        kept = (self.slots.get(end + n + i * size) == ((kind, first[1] + i), size) for i in range(-n // size))
        return first[1] if all(kept) else None


def _size(w: int) -> int:
    """How many bytes a load or a store of one register is of."""
    return 16 if w >> 26 & 1 and w >> 23 & 1 and not w >> 30 else 1 << (w >> 30)
