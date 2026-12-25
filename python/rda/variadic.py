"""Functions that take a variable number of arguments, where they are built
without the SSE registers, as the Linux kernel is for x86-64: Hex-Rays knows
one by what it does with those, and gives such a function as many parameters
as it can reach.

A function that calls `va_start` keeps the registers of the arguments it
doesn't name side by side, and fills a `va_list`: 8 times the registers it
names, where the arguments on the stack are, and where the registers are.
AArch64's are read by `variadic_arm64.py`.
"""

import itertools
import re

import ida_bytes
import ida_frame
import ida_funcs
import ida_ida
import ida_idp
import ida_segment
import ida_ua
import ida_xref

from . import ida, variadic_arm64

_NAMED = re.compile(  # 8 * the registers named: mov dword [rsp or rbp + N], or with the next field, 48, to a register
    rb"(?:\xc7(?:\x04\x24|\x44\x24.|\x84\x24.{4}|\x45.|\x85.{4})[\x08\x10\x18\x20\x28\x30]"
    rb"|[\x48\x49][\xb8-\xbf][\x08\x10\x18\x20\x28\x30]\0\0\0\x30)\0\0\0",
    re.S,
)
_ARGUMENTS = 7, 6, 2, 1, 8, 9  # rdi, rsi, rdx, rcx, r8, r9, as IDA counts registers
_SP = 4
_LOST = 0, 1, 2, 6, 7, 8, 9, 10, 11  # by a call
_IMPLIED = dict.fromkeys(("movs", "stos", "lods", "scas", "cmps"), (1, 6, 7))  # what else these change
_IMPLIED |= dict.fromkeys(("mul", "imul", "div", "idiv", "cdq", "cqo", "cwd", "rdtsc", "rdmsr", "cmpxchg"), (0, 2))
_IMPLIED |= {"cpuid": (0, 1, 2, 3), "xgetbv": (0, 2), "xchg": (0, 1, 2, 6, 7, 8, 9)}
_MOST = 600  # instructions looked at of one function


def arm64() -> bool:
    return ida_idp.ph_get_id() == ida_idp.PLFM_ARM and ida.width() == 8 and not ida_ida.inf_is_be()


def find(tracer: int | None) -> dict[int, int]:
    """Each such function → how many arguments it names. `tracer`:
    `__fentry__`, which changes no register."""
    if arm64():
        constant, named = variadic_arm64.CONSTANT, variadic_arm64.named
    else:
        constant, named = _NAMED, lambda f, part: _named(f, part, tracer)
    wanted = {}  # in order, each once
    for si in ida.segments():
        if si.get_type() != ida_segment.SEG_CODE or not (code := ida.read(si.start_ea, si.end_ea - si.start_ea)):
            continue
        for m in constant.finditer(code):
            if (f := ida.func_start(si.start_ea + m.start())) is not None:
                wanted[f] = True
    out = {}
    for f in wanted:
        of, n = f, named(f, None)
        if n is None and (of := _parent(f)) is not None:
            n = named(of, f)
        if n is not None:
            out[of] = n
    return out


def takes_text(f: int, i: int) -> bool:
    """One of its first few calls has text for argument `i`, from 0: a format
    most likely."""
    if i >= len(_ARGUMENTS) and not arm64():
        return False
    calls = itertools.islice((x.frm for x in ida.refs_to(f) if x.type in (ida_xref.fl_CN, ida_xref.fl_CF)), 8)
    if arm64():
        return any(variadic_arm64.is_text(c, i) for c in calls)
    return any(_text(c, _ARGUMENTS[i]) for c in calls)


def _text(call: int, reg: int) -> bool:
    insn, ea = ida_ua.insn_t(), call
    for _ in range(12):
        ea = ida_bytes.prev_head(ea, ea - 16)
        if ea == ida.BADADDR or not ida_ua.decode_insn(insn, ea) or insn.get_canon_mnem() == "call":
            return False
        to, of = insn.ops[0], insn.ops[1]
        if to.type == ida_ua.o_reg and to.reg == reg:
            kinds = {("mov", ida_ua.o_imm): of.value, ("lea", ida_ua.o_mem): of.addr}
            at = kinds.get((insn.get_canon_mnem(), of.type))
            return at is not None and ida_bytes.is_strlit(ida_bytes.get_flags(at))
    return False


def _parent(part: int) -> int | None:
    """The function whose rarely run part `part` is: the only one to jump
    there."""
    of = {ida.func_start(x.frm) for x in ida.refs_to(part) if x.iscode and x.type in (ida_xref.fl_JN, ida_xref.fl_JF)}
    return of.pop() if len(of) == 1 else None


def _named(f: int, part: int | None, tracer: int | None) -> int | None:
    """How many arguments `f` names before its `...`, read in the order of
    its code, then in `part`'s from the jump there. None: it has none."""
    regs = {r: ("argument", i) for i, r in enumerate(_ARGUMENTS)}
    frame = _Frame(regs, tracer)
    for start, end in ida.chunks(f):
        if (n := frame.read(f, start, end, 0, part)) is not None:
            return n
    if part is None or frame.there is None:
        return None
    frame.regs, at = frame.there
    for start, end in ida.chunks(part):
        if (n := frame.read(part, start, end, at, None)) is not None:
            return n
    return None


class _Frame:
    """What a function keeps in registers and on its stack: ("argument", i),
    ("stack", where: 0 is the return address) or ("number", n)."""

    def __init__(self, regs: dict, tracer: int | None):
        self.regs, self.slots, self.there, self.left, self.tracer = regs, {}, None, _MOST, tracer
        self.rex = 0

    def read(self, f: int, start: int, end: int, at: int, part: int | None) -> int | None:
        fn, insn, ea = ida_funcs.get_func(f), ida_ua.insn_t(), start
        while ea < end and self.left:
            if not (size := ida_ua.decode_insn(insn, ea)):
                return None
            self.left -= 1
            self.regs[_SP] = "stack", at + ida_frame.get_spd(fn, ea)
            if part is not None and self.there is None and any(x.to == part for x in ida.refs_from(ea) if x.iscode):
                self.there = dict(self.regs), self.regs[_SP][1]
            if (where := self._step(insn)) is not None and (n := self._list(where)) is not None:
                return n
            ea += size
        return None

    def _step(self, insn) -> int | None:
        """What the instruction changes; where on the stack it wrote."""
        to, of, name = insn.ops[0], insn.ops[1], insn.get_canon_mnem()
        wrote, self.rex = None, insn.insnpref
        if name == "call":
            for r in _LOST if to.addr != self.tracer or to.type != ida_ua.o_near else ():
                self.regs.pop(r, None)
        elif name in ("mov", "lea"):
            what = self._value(of, name == "lea")
            if to.type == ida_ua.o_reg:
                if what is not None and to.dtype == ida_ua.dt_qword:
                    self.regs[to.reg] = what
                else:
                    self.regs.pop(to.reg, None)
            elif (wrote := self._place(to)) is not None:
                self.slots[wrote] = what
        elif name != "pop":  # what a way out restores: the code behind it goes on from before
            alone = name != "imul" or of.type == ida_ua.o_void  # `imul ebp, edx` changes no other
            for r in _IMPLIED.get(name, ()) if alone else ():
                self.regs.pop(r, None)
            if to.type == ida_ua.o_reg and insn.get_canon_feature() & ida_idp.CF_CHG1:
                self.regs.pop(to.reg, None)
        return wrote

    def _value(self, o, address: bool):
        if address:
            where = self._place(o)
            return None if where is None else ("stack", where)
        if o.type == ida_ua.o_imm:
            return "number", o.value
        if o.dtype != ida_ua.dt_qword:
            return None
        return self.regs.get(o.reg) if o.type == ida_ua.o_reg else self.slots.get(self._place(o))

    def _place(self, o) -> int | None:
        """Where on the stack the operand is."""
        if o.type not in (ida_ua.o_displ, ida_ua.o_phrase):
            return None
        reg = o.reg
        if o.specflag1:  # a SIB byte: `rsp` or `r12`, or with an index
            reg = o.specflag2 & 7 | (self.rex & 1) << 3
            if o.specflag2 >> 3 & 7 | (self.rex & 2) << 2 != 4:
                return None
        kind, base = self.regs.get(reg) or ("", 0)
        if kind != "stack":
            return None
        by = o.addr if o.type == ida_ua.o_displ else 0
        return base + ((by & 0xFFFFFFFF) ^ 0x80000000) - 0x80000000

    def _list(self, wrote: int) -> int | None:
        """The arguments named by the `va_list` that is whole with what was
        written at `wrote`."""
        for at in (wrote, wrote - 8, wrote - 16):
            (a, n), (b, stack), (c, saved) = (self.slots.get(at + i) or ("", 0) for i in (0, 8, 16))
            n = n & 0xFFFFFFFF if n >> 32 == 48 else n
            if (a, b, c) != ("number", "stack", "stack") or n % 8 or not 8 <= n <= 48 or stack < 8 or stack % 8:
                continue
            named = n // 8
            if any(self.slots.get(saved + 8 * i) != ("argument", i) for i in range(named, 6)):
                continue
            if named == 6 or stack == 8:
                return named + stack // 8 - 1
        return None
