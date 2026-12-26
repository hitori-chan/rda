"""The operand values `find const` and `xref to STRUCT.member` search: per code
segment (or some functions: `codeindex.Span`), each instruction's immediates,
displacements and the constants it makes with those before it. Kept while the
instructions don't change (hooks.insns_revision)."""

import bisect
import collections

import ida_allins
import ida_bytes
import ida_ida
import ida_idp
import ida_nalt
import ida_ua
import ida_xref

from . import codeindex, ida


class Operands:
    """Instructions by operand value: immediates (IDA's merged macros
    whole: `MOV X1, #0x4750555F53570000`, `ADRL X2, powerStates`) and
    displacements (`[X19,#0x550]`), AArch64 constants built over a few
    instructions (`_build`), and a switch's case values (`switch_cases`),
    at its jump. Instructions are added in address order, a run at a time
    (`add`)."""

    def __init__(self):
        self.imm: dict[int, list[int]] = collections.defaultdict(list)
        self.disp: dict[int, list[int]] = collections.defaultdict(list)
        self.built: dict[int, list[tuple[int, str]]] = collections.defaultdict(list)
        self.cases: dict[int, list[tuple[int, int]]] = collections.defaultdict(list)  # (switch jump, case's code)
        proc = ida_ida.inf_get_procname()
        self._arm = proc in ("ARM", "ARMB")
        # an instruction may have an empty operand slot before its last (S/390's `mvhi`, Hexagon)
        self._gaps = proc not in ("ARM", "ARMB", "metapc")
        self._regs: dict[int, tuple[bool, int]] = {}  # register → what is being built in it (_build)
        self._prev_end = None

    def packed(self) -> tuple:
        return dict(self.imm), dict(self.disp), dict(self.built), dict(self.cases)

    @classmethod
    def unpacked(cls, *maps: dict) -> "Operands":
        """One that is all there (nothing more to `add`)."""
        self = cls()
        self.imm, self.disp, self.built, self.cases = maps
        return self

    def redo(self, h: int) -> bool:
        """An operand of the instruction at `h` is part of an address now
        (`[X8,#qword_…@PAGEOFF]`), or a displacement again; whether what it
        uses changed."""
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, h):
            return False
        fl, uses = ida_bytes.get_flags(h), {}
        for n in range(codeindex.MAXOP):
            o = insn.ops[n]
            if o.type == ida_ua.o_void:
                break
            if o.type == ida_ua.o_displ and o.addr:
                v = o.addr & codeindex.M64
                uses[v] = uses.get(v, False) or not ida_bytes.is_off(fl, n)
        changed = False
        for v, used in uses.items():
            at = self.disp.setdefault(v, [])
            i = bisect.bisect_left(at, h)
            if (i < len(at) and at[i] == h) != used:
                changed = True
                if used:
                    at.insert(i, h)
                else:
                    del at[i : bisect.bisect_right(at, h)]
        return changed

    def add_switches(self, start: int, end: int) -> bool:
        """The switches with their jump in [start, end), those there already
        but for; whether there were more."""
        more = False
        for h in ida.heads(start, end) if start < end else ():
            if ida_nalt.get_switch_info(h) is None:
                continue
            for v, to in switch_cases(h, self._arm):
                at = self.cases.setdefault(v, [])
                if (h, to) not in at:
                    bisect.insort(at, (h, to))
                    more = True
        return more

    def add(self, heads, i: int, j: int) -> None:
        """The instructions heads[i:j]."""
        insn = ida_ua.insn_t()
        imm, disp, cases, regs, arm = self.imm, self.disp, self.cases, self._regs, self._arm
        o_void, o_imm, o_displ = ida_ua.o_void, ida_ua.o_imm, ida_ua.o_displ
        prev_end, gaps = self._prev_end, self._gaps
        for k in range(i, j):
            h, part = heads[k], False
            if not ida_ua.decode_insn(insn, h):
                continue
            ops = insn.ops
            fl = None
            for n in range(codeindex.MAXOP):
                o = ops[n]
                t = o.type
                if t == o_void:
                    if gaps:
                        continue
                    break
                if t == o_imm:
                    v = o.value & codeindex.M64
                    if arm and insn.itype in _SUMS:
                        if o.specval == 12:  # `#0x12,LSL#12`
                            v <<= 12
                            part = True
                        elif insn.itype == ida_allins.ARM_cmn:  # compares with the negative
                            imm[-v & codeindex.M64].append(h)
                    imm[v].append(h)
                elif t == o_displ and o.addr:
                    if fl is None:
                        fl = ida_bytes.get_flags(h)
                    if not ida_bytes.is_off(fl, n):  # `[X8,#qword_…@PAGEOFF]`: part of an address
                        disp[o.addr & codeindex.M64].append(h)
            if insn.get_canon_feature() & ida_idp.CF_JUMP and not ida_idp.is_call_insn(insn):
                for v, to in switch_cases(h, arm):
                    cases[v].append((h, to))
            if arm:
                if regs and (h != prev_end or _joined(h)):
                    regs.clear()
                if regs or part or insn.itype in _MOVS:  # with nothing being built, only these start
                    _build(insn, ops, regs, self.built)
                prev_end = h + insn.size
        self._prev_end = prev_end

    def find(self, value: int, size: int) -> list[tuple[int, str, str | None, int | None]]:
        """(address, kind, register, case's code) of the instructions using
        `value` (`size` bytes wide: zero- or sign-extended alike), in
        address order."""
        out = {}
        for v in forms(value, size):
            for h in self.imm.get(v, ()):
                out.setdefault(h, (h, "operand", None, None))
            for h in self.disp.get(v, ()):
                out.setdefault(h, (h, "displacement", None, None))
            for h, r in self.built.get(v, ()):
                out.setdefault(h, (h, "built", r, None))
            for h, to in self.cases.get(v, ()):
                if ida_nalt.get_switch_info(h) is not None:  # it went with its function
                    out.setdefault(h, (h, "case", None, to))
        return [out[h] for h in sorted(out)]


def forms(value: int, size: int) -> set[int]:
    """`value` as an operand may hold it: as given, and sign-extended from
    `size` bytes to 64 bits."""
    bits = 8 * size
    v = value & ((1 << bits) - 1)
    out = {value & codeindex.M64, v}
    if v >> (bits - 1):
        out.add((v - (1 << bits)) & codeindex.M64)
    return out


def _joined(ea: int) -> bool:
    """Control reaches `ea` by a jump: a register's value isn't known."""
    for x in ida.refs_to(ea, ida_xref.XREF_FAR):
        if x.iscode and x.type in (ida_xref.fl_JF, ida_xref.fl_JN):
            return True
    return False


_MOVS = frozenset((ida_allins.ARM_mov, ida_allins.ARM_movl))
_SUMS = frozenset((ida_allins.ARM_add, ida_allins.ARM_sub, ida_allins.ARM_cmp, ida_allins.ARM_cmn))


def _build(insn, ops, regs: dict, built) -> None:
    """A constant over several instructions, kept by register as (whether
    it is added to another value, the constant so far): a `mov`'s, then its
    `movk`s'; or the high part of a sum, too wide for one immediate, that
    the next instruction ends: `ADD W8, W0, #0x12,LSL#12` then `ADD W8,
    W8, #0x345` (W0 + 0x12345), `CMN W8, #0x345` (W0 == -0x12345) or `LDR
    W0, [X8,#0x340]` (at X0 + 0x12340). Anything else writing the register
    forgets it."""
    if ida_idp.is_call_insn(insn):
        regs.clear()
        return
    d, s, it = ops[0], ops[1], insn.itype
    o_reg, o_imm = ida_ua.o_reg, ida_ua.o_imm
    if it in _SUMS:
        compare = it in (ida_allins.ARM_cmp, ida_allins.ARM_cmn)
        src, n = (d, s) if compare else (s, ops[2])
        if src.type == o_reg and n.type == o_imm:
            high = regs.get(src.reg, (False, 0))
            v = n.value << 12 if n.specval == 12 else n.value
            v = -v if it in (ida_allins.ARM_sub, ida_allins.ARM_cmn) else v
            if high[0]:  # x + high, then: compared with v; or v added
                whole = v - high[1] if compare else high[1] + v
                for w in {whole, abs(whole)} if not compare else (whole,):  # `x - 0x12345` holds both, as one SUB does
                    built[w & codeindex.M64].append((insn.ea, ida_idp.get_reg_name(src.reg, 8).upper()))
            if not compare:
                if n.specval == 12 and not high[0]:
                    regs[d.reg] = (True, v)
                else:
                    regs.pop(d.reg, None)
            return
    if d.type == o_reg and s.type == o_imm and it in _MOVS:
        regs[d.reg] = (False, s.value)
        return
    if d.type == o_reg and s.type == o_imm and it == ida_allins.ARM_movk and not regs.get(d.reg, (True, 0))[0]:
        shift = s.specval
        v = (regs[d.reg][1] & ~(0xFFFF << shift) | (s.value & 0xFFFF) << shift) & codeindex.M64
        regs[d.reg] = (False, v)
        built[v].append((insn.ea, ida_idp.get_reg_name(d.reg, 8).upper()))
        return
    for o in (s, ops[2]):  # a load, store or pair at the sum
        if o.type == ida_ua.o_displ and o.addr and regs.get(o.reg, (False, 0))[0]:
            v = (regs[o.reg][1] + o.addr) & codeindex.M64
            built[v].append((insn.ea, ida_idp.get_reg_name(o.reg, 8).upper()))
    if d.type == o_reg and insn.get_canon_feature() & ida_idp.CF_CHG1:
        regs.pop(d.reg, None)


def switch_cases(ea: int, arm: bool) -> list[tuple[int, int]]:
    """(value, case's code) of the switch whose jump is at `ea` (none: no
    switch), the values as the source compares them; a jump table's entry
    for the default is no case. IDA's are the index's after a subtraction
    it read (`SUB W8, W0, #0x41`); on AArch64 the base a compiler adds
    instead, from a register holding a constant (`MOV W8, #0xBECFCCD0`
    then `ADD W8, W23, W8`: the cases 0 to 9 are 0x41303330 to
    0x41303339), is put back (`_base`)."""
    si = ida_nalt.get_switch_info(ea)
    if si is None:
        return []
    got = ida_xref.calc_switch_cases(ea, si)
    if got is None:
        return []
    base, mask = _base(si) if arm and si.lowcase == 0 else (0, codeindex.M64)
    cases = zip(got.cases, got.targets, strict=False)
    return [((v - base) & mask, to) for vs, to in cases if to != si.defjump for v in vs]


def _base(si) -> tuple[int, int]:
    """What the code added to the value before comparing it as a switch's
    index, and the value's mask: the instruction defining the register the
    switch compares (at IDA's `startea`) is an `ADD` or `SUB` of an
    immediate or of a register holding a constant."""
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, si.startea) or insn.ops[0].type != ida_ua.o_reg:
        return 0, codeindex.M64
    d = _setting(si.startea, insn.ops[0].reg)
    if d is None or d.itype not in (ida_allins.ARM_add, ida_allins.ARM_sub) or d.ops[3].type != ida_ua.o_void:
        return 0, codeindex.M64
    a, b = d.ops[1], d.ops[2]
    c = _constant(d, b)
    if c is None and d.itype == ida_allins.ARM_add:  # the constant first: x = c + i
        c = _constant(d, a)
    if c is None:
        return 0, codeindex.M64
    return (c if d.itype == ida_allins.ARM_add else -c), (1 << 8 * ida_ua.get_dtype_size(d.ops[0].dtype)) - 1


def _constant(at, op) -> int | None:
    """An operand of the instruction `at` as a constant: an immediate, or a
    register a `mov` (and `movk`s) just before set."""
    if op.type == ida_ua.o_imm:
        return op.value
    if op.type != ida_ua.o_reg:
        return None
    value, kept, ea = 0, 0, at.ea  # the bits later `movk`s set, and which
    while (d := _setting(ea, op.reg)) is not None:
        s = d.ops[1]
        if s.type != ida_ua.o_imm:
            return None
        if d.itype in _MOVS:
            return value | s.value & ~kept
        if d.itype != ida_allins.ARM_movk:
            return None
        field = 0xFFFF << s.specval
        value |= (s.value & 0xFFFF) << s.specval & ~kept
        kept |= field
        ea = d.ea
    return None


def _setting(ea: int, reg: int, limit: int = 8):
    """The instruction that last wrote `reg` before control reaches `ea`,
    on the one path there (`_before`), within `limit` instructions and
    with no call between; None if there is none."""
    insn = ida_ua.insn_t()
    for _ in range(limit):
        ea = _before(ea)
        if ea is None or not ida_ua.decode_insn(insn, ea) or ida_idp.is_call_insn(insn):
            return None
        o = insn.ops[0]
        if o.type == ida_ua.o_reg and o.reg == reg and insn.get_canon_feature() & ida_idp.CF_CHG1:
            return insn
    return None


def _before(ea: int) -> int | None:
    """The one instruction control reaches `ea` from: the one before it,
    or a jump to it when that one can't fall through (a compiler's second
    check of a switch's index, reached by the first's `B.LS`). None when
    control comes from more than one."""
    jumps = []
    for x in ida.refs_to(ea, ida_xref.XREF_FAR):
        if x.iscode and x.type in (ida_xref.fl_JF, ida_xref.fl_JN):
            jumps.append(x.frm)
    falls = ida_bytes.is_flow(ida_bytes.get_flags(ea))  # from the instruction before
    if falls and not jumps:
        return ida_bytes.prev_head(ea, 0)
    return jumps[0] if not falls and len(jumps) == 1 else None
