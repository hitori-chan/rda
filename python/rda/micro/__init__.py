"""Hex-Rays' microcode, read for the addresses code computes (addrs.py), on
every processor it decompiles but AArch64 (a64.py): x86, ARM, MIPS,
PowerPC, RISC-V, ….

The microcode is read as Hex-Rays first makes it (MMAT_GENERATED): one
form for all, each access an `ldx` or an `stx` whose address is computed
in steps, each step with its instruction's address, and nothing left out
yet, as a read nothing uses is later. What it has beside the code is put
right here: the load it adds to a store it makes in parts (x86's `movss
[rdi+8], xmm0`), by what IDA says the instruction does; an atomic, a call
of a helper with the pointer (`__strex`); the stack pointer after a call,
by IDA's, as in the first block, whose `sub rsp, 0x28` it leaves out; a
switch in a function that has made no frame, which it has as a call.

A register is (its number in microcode, its size). A number narrower than
a pointer is no pointer: added to one, it is an index."""

import ida_bytes
import ida_funcs
import ida_hexrays as hr
import ida_idp
import ida_name
import ida_range
import ida_ua

from .. import affine, err, ida
from ..regflow import ENTRY, Access, Callees, bounded, root, run, where
from . import steps
from .abi import abi
from .cells import BELOW
from .follow import ARG, WHERE, Follow
from .insn import GOT, LOW, Names, moves, stored, takes

__all__ = ["BELOW", "GOT", "LOW", "analyse", "moves", "reg_name", "stored", "supported", "takes"]

_usable: list = []


def supported() -> bool:
    """Whether Hex-Rays decompiles this processor's code here."""
    if not _usable:
        _usable.append(bool(hr.init_hexrays_plugin() and hr.is_decompiler_usable()))
    return _usable[0]


def analyse(f: int, callees: Callees) -> list[tuple]:
    """Each access `f` makes to an address it computes (regflow.py): from a
    global's (`base`), or from an opaque value's (`root`). A function
    Hex-Rays makes no microcode of is an error."""
    fn = ida_funcs.get_func(f)
    if fn is None or ida.is_extern(ida.seg(f)):
        return []
    from .. import decomp, hooks, linux

    decomp.ready()
    linux.before(f)
    why = hr.hexrays_failure_t()
    with hooks.hexrays():  # it may add its types (`__m128i`)
        mba = _generated(hr.mba_ranges_t(fn), why)
        if mba is None:
            raise err.Err("undecompilable", why.desc())
        parts = [(mba, 0, ida.BADADDR), *_left_out(f, mba)]
    at = abi()
    s = steps.Steps(f, at, Names(at.x86, at.ptr), parts)
    start = {at.sp: affine.Form(0, 0, (), True)}
    for k in s.keys & s.real:
        if k[1] == at.ptr and k != at.sp:
            n = root(f, ENTRY, hr.mreg2reg(*k))
            # one no argument comes in: its caller's; followed only where nothing else set it
            start[k] = affine.opaque(n if k in at.args else -n)
    found = run(Follow(s, callees), 0, s.succs, s.code, start)
    return bounded(_whole([acc for n in sorted(found) for acc in found[n]]), s.tables)


def _generated(ranges, why):
    mba = hr.gen_microcode(ranges, why, None, hr.DECOMP_WARNINGS | hr.DECOMP_NO_WAIT, hr.MMAT_GENERATED)
    if mba is not None:
        mba.build_graph()
    return mba


def _left_out(f: int, mba) -> list[tuple]:
    """The code no way leads to, which the function's own microcode leaves
    out (C++'s handlers of exceptions), in parts: its microcode, start and
    end. A part leaves out what no way leads to in it: that is one more."""
    out: list[tuple] = []
    todo = [(s, e, mba) for s, e in ida.chunks(f)]
    while todo:
        for s, e in _gaps(*todo.pop()):
            ranges = ida_range.rangevec_t()
            ranges.push_back(ida_range.range_t(s, e))
            named = ida_name.get_name(s)
            got = _generated(hr.mba_ranges_t(ranges), hr.hexrays_failure_t())
            if not named and ida_name.get_name(s):  # it labels where the part starts
                ida_name.set_name(s, "", ida_name.SN_NOCHECK | ida_name.SN_NOWARN)
            if got is not None and any(got.get_mblock(n).start == s for n in range(1, got.qty)):
                out.append((got, s, e))
                todo.append((s, e, got))
    return out


def _gaps(s: int, e: int, mba) -> list[tuple[int, int]]:
    """The code from `s` to `e` that is in no block of `mba`."""
    blocks = sorted((b.start, b.end) for b in map(mba.get_mblock, range(mba.qty)) if s <= b.start < b.end <= e)
    out, at = [], s
    for start, end in [*blocks, (e, e)]:
        if at < start:
            code = [h for h in ida.heads(at, start) if ida_bytes.is_code(ida_bytes.get_flags(h))]
            if code and not _aside(code):  # not the padding, nor a switch's table, around it
                out.append((code[0], ida_bytes.get_item_end(code[-1])))
        at = max(at, end)
    return out


def _aside(code: list[int]) -> bool:
    """Whether it is a jump over padding nothing leads to (32-bit GCC's,
    before a loop): it says nothing of what the registers hold there."""
    insn = ida_ua.insn_t()
    jump = len(code) == 1 and ida_ua.decode_insn(insn, code[0]) and insn.ops[0].type == ida_ua.o_near
    return bool(jump) and not ida_idp.is_call_insn(insn) and not any(ida.refs_to(code[0]))


def _whole(accs: list[Access]) -> list[Access]:
    """An instruction's accesses side by side as one (`LDM`), each once."""
    out: dict[tuple, dict] = {}
    for a in accs:
        out.setdefault(a._replace(off=0, size=0, value=None), {}).setdefault((a.off, a.size), a._replace(nth=0))
    done: dict[Access, None] = {}
    for spans in out.values():
        last = None
        for _, a in sorted(spans.items(), key=lambda s: s[0]):
            if last is not None and a.off <= last.off + last.size:
                last = last._replace(size=max(last.size, a.off + a.size - last.off), value=None)
                continue
            if last is not None:
                done[last] = None
            last = a
        done[last] = None
    return list(done)


def reg_name(r: int) -> str:
    """The register a root (regflow.root) came in, or the argument."""
    size, n = abi().ptr, r & 0xFF
    if n == WHERE:
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, where(r)) or insn.ops[0].type != ida_ua.o_reg:
            return "p"
        n = insn.ops[0].reg
    elif n >= ARG:
        return f"arg_{(n - ARG) * size:X}"
    return ida_idp.get_reg_name(n, size) or f"r{n}"
