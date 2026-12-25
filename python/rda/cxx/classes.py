"""The class tree of an IOKit image, from its OSMetaClass registrations.

Each libkern class registers its metaclass in a static initializer:
`OSMetaClass::OSMetaClass(&C::gMetaClass, "C", &Base::gMetaClass, sizeof(C))`,
`adrl x0, …; adrl x1, "C"; adrl x2, …; mov w3, #size; bl …`. That names
each class's base and its objects' size. A base in another image (a
kernelcache's kext loads its address from the GOT) is named only when its
`gMetaClass` symbol is: the kext's import, or an object file's symbol.
"""

from dataclasses import dataclass

import ida_allins
import ida_bytes
import ida_funcs
import ida_idp
import ida_nalt
import ida_name
import ida_ua
import idautils

from .. import ida, names
from . import mangle
from .insn import BADADDR, Decoder, before, reg

SCAN = 8
"""Instructions from the `gMetaClass` reference to the call."""
WINDOW = 64
"""Instructions back from the call for an argument."""


@dataclass(frozen=True)
class Registration:
    """A class (nested-name components, `11AGXFirmware`), its base's (None:
    no base, or one in another image whose name the database lacks), the
    size of its objects, and whether the base is in another image."""

    key: str
    base: str | None
    size: int | None
    external: bool


def metaclass(name: str | None) -> str | None:
    """The class whose `gMetaClass` `name` is, as nested-name components."""
    m = mangle.method(name)
    return m.cls if m is not None and m.head == "_ZN" and m.rest == "10gMetaClassE" else None


def printed(key: str) -> str:
    """Nested-name components as rda prints the class (`11AGXFirmware` →
    `AGXFirmware`)."""
    d = names.demangle(f"_ZN{key}10gMetaClassE")
    return d.removesuffix("::gMetaClass") if d else key


def ancestors(regs: dict[str, Registration], key: str) -> list[str]:
    """`key` and its bases, nearest first, up to the first in another
    image (when named) or with none."""
    out = [key]
    while (r := regs.get(out[-1])) is not None and r.base is not None and r.base not in out:
        out.append(r.base)
    return out


def read(decode: Decoder) -> dict[str, Registration]:
    """The registrations in the database, by class."""
    out: dict[str, Registration] = {}
    for i in range(ida_name.get_nlist_size()):
        key = metaclass(ida_name.get_nlist_name(i))
        if key is None or key in out:
            continue
        ea = ida_name.get_nlist_ea(i)
        si = ida.seg(ea)
        if si is None or ida.is_extern(si):
            continue
        for ref in idautils.DataRefsTo(ea):
            r = _registration(decode, ref, ea, key)
            if r is not None:
                out[key] = r
                break
    return out


def _registration(decode: Decoder, ref: int, meta: int, key: str) -> Registration | None:
    func = ida_funcs.get_func_start(ref)
    if func == BADADDR:
        return None
    ea = ref
    for _ in range(SCAN):
        insn = decode(ea)
        if insn is None:
            return None
        if ida_idp.is_call_insn(insn):
            break
        ea = ida_bytes.next_head(ea, BADADDR)
        if ida_funcs.get_func_start(ea) != func:
            return None
    else:
        return None
    if meta not in _targets(_source(decode, func, ea, "X0")):
        return None
    full = printed(key)
    if _string(_source(decode, func, ea, "X1")) not in (full, full.rsplit("::", 1)[-1]):
        return None
    base, external = _base(_source(decode, func, ea, "X2"))
    return Registration(key, base, _value(decode, func, ea, "X3"), external)


_KEPT = frozenset(f"X{n}" for n in range(19, 29))  # callee-saved: a call leaves them


def _source(decode: Decoder, func: int, ea: int, r: str) -> ida_ua.insn_t | None:
    """The instruction that last wrote register `r` before `ea`, through
    `mov`s between registers (a base loaded once into x19 for several
    registrations)."""
    cur = ea
    for _ in range(WINDOW):
        prev = before(func, cur)
        insn = decode(prev) if prev is not None else None
        if insn is None:
            return None
        cur = prev
        if ida_idp.is_call_insn(insn):
            if r not in _KEPT:
                return None
            continue
        d = insn.ops[0]
        if d.type != ida_ua.o_reg or not insn.get_canon_feature() & ida_idp.CF_CHG1 or reg(d) != r:
            continue
        if insn.itype == ida_allins.ARM_mov and insn.ops[1].type == ida_ua.o_reg:
            r = reg(insn.ops[1])
            continue
        return insn
    return None


def _targets(insn: ida_ua.insn_t | None) -> list[int]:
    return list(idautils.DataRefsFrom(insn.ea)) if insn is not None else []


def _string(insn: ida_ua.insn_t | None) -> str | None:
    for t in _targets(insn):
        b = ida_bytes.get_strlit_contents(t, -1, ida_nalt.STRTYPE_C)
        if b:
            return b.decode("utf-8", "replace")
    return None


def _base(insn: ida_ua.insn_t | None) -> tuple[str | None, bool]:
    """The class whose `gMetaClass` the instruction puts in x2 (its
    address, or loaded from a pointer to it: the GOT), and whether that is
    in another image."""
    for t in _targets(insn):
        key = metaclass(names.raw(t))
        if key is not None:
            return key, _elsewhere(t)
        if insn.itype in (ida_allins.ARM_ldr, ida_allins.ARM_ldur):  # a pointer to it
            v = ida.word(t)
            key = metaclass(names.raw(v))
            for x in idautils.DataRefsFrom(t):
                key = key or metaclass(names.raw(x))
            return key, _elsewhere(v)
    return None, False


def _elsewhere(ea: int) -> bool:
    si = ida.seg(ea)
    return si is None or ida.is_extern(si)


def _value(decode: Decoder, func: int, ea: int, r: str) -> int | None:
    """The constant `mov` (and `movk`) put in register `r` before `ea`."""
    v = 0
    for _ in range(4):
        insn = _source(decode, func, ea, r)
        if insn is None or insn.ops[1].type != ida_ua.o_imm:
            return None
        o = insn.ops[1]
        if insn.itype == ida_allins.ARM_movk:
            v |= (o.value & 0xFFFF) << o.specval
            ea = insn.ea
            continue
        if insn.itype in (ida_allins.ARM_mov, ida_allins.ARM_movl):  # movl: IDA's mov+movk
            return v | o.value
        return None
    return None
