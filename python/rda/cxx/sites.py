"""Virtual call sites, on AArch64 and x86-64.

A virtual call is an indirect call or jump through a pointer loaded from
`base + slot`, where `base` was itself loaded (the vtable pointer read from
the object): `ldr x16,[x0]; …; ldr x9,[x16,#0x190]; blraa x9,x17`, or
`mov rax,[rdi]; call qword ptr [rax+0x10]`. The instructions before the
call are followed back to a call or the function's start, across arm64e's
check of the authenticated vtable pointer (`b.eq ok; brk #0xc472; ok:`);
code IDA made no function of counts too (a function with a switch it could
not finish). On arm64e the call's discriminator (`movk x17,#0xb2c6,LSL
#48`) names the method (lineage.py).

A qualified call (`super::free()`, `-fapple-kext`) goes through the named
class's own vtable, whose address the code takes (`adrl`) or, for a class
in another image, loads from the GOT: that address is the vtable's start,
two words before its slots, and the call reaches that vtable's function at
the slot only.
"""

from dataclasses import dataclass

import ida_allins
import ida_bytes
import ida_funcs
import ida_ida
import ida_idp
import ida_nalt
import ida_segment
import ida_ua
import idautils

from .. import ida
from . import vtables
from .insn import BADADDR, Decoder, before, reg, regname, signed

WINDOW = 24
"""Instructions before a call that can feed it: enough for arm64e, whose
check of the authenticated vtable pointer adds seven."""

_ARM_MASK, _ARM_INDIRECT = 0xFEDFF000, 0xD61F0000  # br, blr, braa, blraa, braaz… (not ret)
_CHG = (ida_idp.CF_CHG1, ida_idp.CF_CHG2, ida_idp.CF_CHG3, ida_idp.CF_CHG4, ida_idp.CF_CHG5, ida_idp.CF_CHG6)
_LOADS = (ida_allins.ARM_ldr, ida_allins.ARM_ldur, ida_allins.ARM_ldapr, ida_allins.ARM_ldapur, ida_allins.ARM_ldtr)


@dataclass(frozen=True)
class Site:
    """A virtual call: the call or jump (`jump`: a tail call), the load of
    the slot, the slot's offset from the address point, the discriminator
    it authenticates with (None: none), and for a qualified call the start
    of the vtable it goes through."""

    call: int
    load: int
    slot: int
    disc: int | None
    jump: bool
    vtable: int | None = None


@dataclass(frozen=True)
class _Value:
    loaded: bool = False  # read from memory: maybe a vtable pointer
    plus: int | None = None  # a loaded value (or a vtable's start) plus this
    slot: tuple[int, int, int | None] | None = None  # read from a slot: (offset, load address, vtable)
    table: int | None = None  # a vtable's start: a symbol's address, or another image's from the GOT
    const: int | None = None  # a constant (`mov x17, #0x888`): a slot's offset to add


def _isa() -> str | None:
    """`arm64`, `x86_64`, or None: a processor this module doesn't read."""
    if ida.width() != 8:
        return None
    return {"ARM": "arm64", "metapc": "x86_64"}.get(ida_ida.inf_get_procname())


def indirect() -> list[int]:
    """The indirect calls and jumps in code, found by a bit-masked search
    of the instruction bytes (in IDA, not instruction by instruction)."""
    isa = _isa()
    if isa == "arm64":
        pattern, mask = _ARM_INDIRECT.to_bytes(4, "little"), _ARM_MASK.to_bytes(4, "little")
        return [ea for ea in _search(pattern, mask) if ea % 4 == 0 and _code_head(ea)]
    if isa == "x86_64":
        # FF /2 (call r/m) and FF /4 (jmp r/m): the opcode, then a ModRM whose
        # reg field is 2 or 4 (a prefix may come before it)
        out = set()
        for modrm in (0x10, 0x20):
            for ea in _search(bytes([0xFF, modrm]), b"\xff\x38"):
                h = ida_bytes.get_item_head(ea)
                if _code_head(h):
                    out.add(h)
        return sorted(out)
    return []


def _code_head(ea: int) -> bool:
    f = ida_bytes.get_flags(ea)
    return ida_bytes.is_code(f) and ida_bytes.is_head(f)


def _search(pattern: bytes, mask: bytes):
    p = ida_bytes.compiled_binpat_t()
    p.bytes, p.mask = pattern, mask
    patterns = ida_bytes.compiled_binpat_vec_t()
    patterns.push_back(p)
    flags = ida_bytes.BIN_SEARCH_FORWARD | ida_bytes.BIN_SEARCH_NOSHOW | ida_bytes.BIN_SEARCH_BITMASK
    for si in ida.segments():
        if not si.get_perm() & ida_segment.SEGPERM_EXEC or ida.is_extern(si):
            continue
        ea, end = si.start_ea, si.end_ea
        while ea < end:
            ea = ida_bytes.bin_search(ea, end, patterns, flags)[0]
            if ea == BADADDR:
                break
            yield ea
            ea += 1


def find(decode: Decoder, branches: list[int]) -> list[Site]:
    """The virtual calls among `branches` (indirect()), in address order."""
    return [s for ea in branches if (s := at(decode, ea)) is not None]


def at(decode: Decoder, ea: int) -> Site | None:
    """The virtual call at `ea`, if the instruction there is one."""
    isa = _isa()
    insn = decode(ea)
    if insn is None or isa is None:
        return None
    if isa == "arm64":
        if insn.itype not in (ida_allins.ARM_br, ida_allins.ARM_blr) or insn.ops[0].type != ida_ua.o_reg:
            return None
    elif insn.itype not in (ida_allins.NN_callni, ida_allins.NN_jmpni):
        return None
    if _switch(ea):
        return None
    feed = _feed(decode, ida_funcs.get_func_start(ea), insn)
    return _arm(insn, feed) if isa == "arm64" else _x86(insn, feed)


def _feed(decode: Decoder, func: int, call: ida_ua.insn_t) -> list[ida_ua.insn_t]:
    """The instructions that reach the call, in order: back to a call, the
    function's start, a join, or WINDOW."""
    window = [call.ea]
    cur = call.ea
    for _ in range(WINDOW):
        prev = before(func, cur)
        if prev is None or prev in window:
            break
        insn = decode(prev)
        if insn is None or ida_idp.is_call_insn(insn):
            break
        window.insert(0, prev)
        cur = prev
    return [decode(ea) for ea in window[:-1]]


def _clobber(insn: ida_ua.insn_t, state: dict[str, _Value]) -> None:
    """Forget the registers `insn` writes."""
    feature = insn.get_canon_feature()
    for i, chg in enumerate(_CHG):
        if feature & chg and insn.ops[i].type == ida_ua.o_reg:
            state.pop(reg(insn.ops[i]), None)


def _copy(state: dict[str, _Value], d: ida_ua.op_t, s: ida_ua.op_t) -> None:
    v = state.get(reg(s))
    if v is None:
        state.pop(reg(d), None)
    else:
        state[reg(d)] = v


def _pointer(v: _Value | None) -> bool:
    """A loaded value, or one plus an offset: maybe a vtable pointer."""
    return v is not None and (v.loaded or v.plus is not None)


# -- AArch64


def _arm(call: ida_ua.insn_t, feed: list[ida_ua.insn_t]) -> Site | None:
    state: dict[str, _Value] = {}
    w = ida.width()
    for insn in feed:
        _step_arm(insn, state, w)
    v = state.get(reg(call.ops[0]))
    if v is None or v.slot is None:
        return None
    off, load, table = v.slot
    return Site(call.ea, load, off, _disc(call, feed), call.itype == ida_allins.ARM_br, table)


def _step_arm(insn: ida_ua.insn_t, state: dict[str, _Value], w: int) -> None:
    """What `insn` leaves in the registers it writes."""
    it, ops = insn.itype, insn.ops
    d = ops[0]
    if d.type == ida_ua.o_reg and it in _LOADS:
        src, slot, table = ops[1], None, None
        if src.type == ida_ua.o_displ:
            base = state.get(reg(src))
            off = (base.plus or 0) + signed(src.addr) if base is not None else 0
            if base is not None and base.table is not None and off >= 2 * w:
                slot = (off - 2 * w, insn.ea, base.table)
            elif _pointer(base) and off >= 0:
                slot = (off, insn.ea, None)
        if slot is None:
            table = next((v for c in idautils.DataRefsFrom(insn.ea) if (v := _table(c)) is not None), None)
        state[reg(d)] = _Value(loaded=True, slot=slot, table=table)
        return
    if it == ida_allins.ARM_ldp and d.type == ida_ua.o_reg and ops[1].type == ida_ua.o_reg:
        # two words: maybe the vtable pointer and the field after it (`ldp x16, x8, [x0]`); no slot, which
        # a table of records' `ldp x16, x9, [x8, #8]; braa x16, x17` isn't
        state[reg(d)] = state[reg(ops[1])] = _Value(loaded=True)
        return
    if it == ida_allins.ARM_mov and d.type == ida_ua.o_reg and ops[1].type == ida_ua.o_imm:
        state[reg(d)] = _Value(const=ops[1].value)
        return
    if (
        it in (ida_allins.ARM_add, ida_allins.ARM_sub)
        and d.type == ida_ua.o_reg
        and ops[1].type == ida_ua.o_reg
        and ops[2].type in (ida_ua.o_imm, ida_ua.o_reg)
    ):
        base = state.get(reg(ops[1]))
        if ops[2].type == ida_ua.o_imm:
            k = ops[2].value << (ops[2].specval if ops[2].specval == 12 else 0)
        else:  # a slot's offset too large for the instruction, in a register
            other = state.get(reg(ops[2]))
            if other is None or other.const is None:
                state.pop(reg(d), None)
                return
            k = other.const
        if _pointer(base) or (base is not None and base.table is not None):
            state[reg(d)] = _Value(plus=(base.plus or 0) + (k if it == ida_allins.ARM_add else -k), table=base.table)
        elif (t := _address_of_table(insn)) is not None:
            state[reg(d)] = _Value(table=t)
        else:
            state.pop(reg(d), None)
        return
    if d.type == ida_ua.o_reg and it in (ida_allins.ARM_adrl, ida_allins.ARM_adr):  # adrp's page, then add
        t = _address_of_table(insn)
        if t is not None:
            state[reg(d)] = _Value(table=t)
        else:
            state.pop(reg(d), None)
        return
    if it == ida_allins.ARM_mov and d.type == ida_ua.o_reg and ops[1].type == ida_ua.o_reg:
        _copy(state, d, ops[1])
        return
    if it in (ida_allins.ARM_aut, ida_allins.ARM_xpac):  # authenticated in place: still the pointer
        return
    _clobber(insn, state)


def _address_of_table(insn: ida_ua.insn_t) -> int | None:
    """The vtable whose address `insn` computes (`adrl x1, __ZTV…`)."""
    return next((t for t in idautils.DataRefsFrom(insn.ea) if vtables.is_symbol(t)), None)


def _table(cell: int) -> int | None:
    """The word at `cell` (a constant address: the GOT) as a vtable's
    start: a vtable symbol's address, or another image's. Not a word the
    image leaves unset (an object constructed at run time). An object file
    has no GOT: the load names the imported vtable itself."""
    si = ida.seg(cell)
    if si is not None and ida.is_extern(si):
        return cell if vtables.is_symbol(cell) else None
    w = ida.width()
    if not ida_bytes.is_loaded(cell) or not ida_bytes.is_loaded(cell + w - 1):
        return None
    v = ida.word(cell)
    return v if v and v != BADADDR and (vtables.is_symbol(v) or ida.foreign(v)) else None


def _disc(call: ida_ua.insn_t, feed: list[ida_ua.insn_t]) -> int | None:
    """The discriminator a `blraa`/`braa`/`blrab`/`brab` authenticates with:
    the `movk …, LSL #48` that last set its modifier register."""
    mnem = ida_ua.print_insn_mnem(call.ea).upper()
    if not mnem.endswith(("AA", "AB")) or call.ops[1].type != ida_ua.o_reg:
        return None
    mod = reg(call.ops[1])
    for insn in reversed(feed):
        if insn.ops[0].type != ida_ua.o_reg or reg(insn.ops[0]) != mod:
            continue
        if not insn.get_canon_feature() & ida_idp.CF_CHG1:
            continue
        o = insn.ops[1]
        if insn.itype == ida_allins.ARM_movk and o.type == ida_ua.o_imm and o.specval == 48:
            return o.value & 0xFFFF
        return None
    return None


# -- x86-64


def _x86(call: ida_ua.insn_t, feed: list[ida_ua.insn_t]) -> Site | None:
    state: dict[str, _Value] = {}
    for insn in feed:
        _step_x86(insn, state)
    op = call.ops[0]
    v = state.get(reg(op)) if op.type == ida_ua.o_reg else _load_x86(call, op, state)  # `call [rax+0x10]` loads it
    if v is None or v.slot is None:
        return None
    return Site(call.ea, v.slot[1], v.slot[0], None, call.itype == ida_allins.NN_jmpni)


def _base_x86(insn: ida_ua.insn_t, op: ida_ua.op_t) -> str | None:
    """A memory operand's base register when it has no index (`[rax+0x10]`,
    `[r12]`), as IDA's intel.hpp reads the SIB byte."""
    if op.type not in (ida_ua.o_phrase, ida_ua.o_displ):
        return None
    if not op.specflag1:
        return regname(op.phrase)
    sib = op.specflag2
    if ((sib >> 3) & 7) | (8 if insn.insnpref & 2 else 0) != 4:  # an index register
        return None
    return regname((sib & 7) | (8 if insn.insnpref & 1 else 0))


def _load_x86(insn: ida_ua.insn_t, op: ida_ua.op_t, state: dict[str, _Value]) -> _Value:
    """What a load from memory operand `op` gives: a slot's contents when
    its base is a loaded pointer."""
    b = _base_x86(insn, op)
    base = state.get(b) if b is not None else None
    if _pointer(base):
        off = (base.plus or 0) + (signed(op.addr) if op.type == ida_ua.o_displ else 0)
        if off >= 0:
            return _Value(loaded=True, slot=(off, insn.ea, None))
    return _Value(loaded=True)


def _step_x86(insn: ida_ua.insn_t, state: dict[str, _Value]) -> None:
    """What `insn` leaves in the registers it writes (_step_arm's x86-64)."""
    it, ops = insn.itype, insn.ops
    d, src = ops[0], ops[1]
    if d.type == ida_ua.o_reg and d.dtype == ida_ua.dt_qword:
        if it == ida_allins.NN_mov and src.type in (ida_ua.o_phrase, ida_ua.o_displ):
            state[reg(d)] = _load_x86(insn, src, state)
            return
        if it == ida_allins.NN_mov and src.type == ida_ua.o_reg:
            _copy(state, d, src)
            return
        if it == ida_allins.NN_lea and src.type == ida_ua.o_displ:
            b = _base_x86(insn, src)
            base = state.get(b) if b is not None else None
            if _pointer(base):
                state[reg(d)] = _Value(plus=(base.plus or 0) + signed(src.addr))
                return
        if it in (ida_allins.NN_add, ida_allins.NN_sub) and src.type == ida_ua.o_imm:
            base = state.get(reg(d))
            if _pointer(base):
                k = signed(src.value)
                state[reg(d)] = _Value(plus=(base.plus or 0) + (k if it == ida_allins.NN_add else -k))
                return
    _clobber(insn, state)


def _switch(ea: int) -> bool:
    r = ida_nalt.get_switch_info(ida_nalt.switch_info_t(), ea)  # the info, or None
    return r is not None and (not isinstance(r, int) or r > 0)
