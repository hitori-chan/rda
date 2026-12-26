"""The functions IDA leaves out because no call says where they are: one
that only a pointer refers to (`pointed`: a callback in a table, whose code
IDA took for data, or left with no function), and one that others end with a
jump to (`shared`), which IDA makes a part of one of them. Then those that
nothing refers to at all (`unreferenced`)."""

from typing import NamedTuple

import ida_auto
import ida_bytes
import ida_frame
import ida_funcs
import ida_idp
import ida_ua
import ida_xref

from .. import ida
from . import flow, gaps, insns, unreferenced, unwind

_LONGEST = 1 << 14  # bytes a function may have to be read here
_JUMPS = (ida_xref.fl_JN, ida_xref.fl_JF)


def run() -> dict:
    """The functions no call says of where they are, made. Not in a cache,
    whose images' functions are named."""
    if ida.is_cache():
        return {}
    records = gaps.Records([(r.ea, r.end) for r in unwind.records()])
    there = flow.arm64() or ida_idp.ph_get_id() == ida_idp.PLFM_386
    made = (_shared(records) if there else 0) + unreferenced.run(records)
    return {"functions_uncalled": made + (_pointed(records) if there else 0)}


def _shared(records: gaps.Records) -> int:
    """Make functions of the parts that are one (`shared`): how many."""
    from .. import annot, funcs

    parts = shared(flow.arm64_branches() if flow.arm64() else flow.x86_branches(), records)
    parts = [(ea, end) for ea, end in parts if ida.func_start(ea) not in annot.functions()[0]]
    for ea, _ in parts:
        c = ida_funcs.get_fchunk(ea)
        if c is not None and c.start_ea != ea:  # right behind one that jumps to it; None: cut off with one before it
            f = ida.func_start(ea)
            ida_funcs.set_func_end(c.start_ea, before(c.start_ea, ea))
            ida_funcs.reanalyze_function_ea(f)
    refused = funcs.make([ea for ea, _ in parts])
    ida_auto.auto_wait()
    return len(parts) - len(refused)


def _pointed(records: gaps.Records) -> int:
    """Make those a pointer refers to (`pointed`): how many."""
    from .. import annot, funcs

    made, alone = 0, True
    for _ in range(16):  # one may end with a jump to another, no function yet
        found, waits = pointed(flow.code_sections(), records, alone)
        found = [(ea, end) for ea, end in found if not annot.removed(ea)]
        for ea, end in found:
            if not all(ida_bytes.is_code(ida_bytes.get_flags(h)) for h in ida.heads(ea, end)):
                ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, end - ea)
        new = len(found) - len(funcs.make([ea for ea, _ in found]))
        ida_auto.auto_wait()
        made += new
        if not new and not (alone and waits):
            break
        alone = alone and bool(new)
    return made


def pointed(segments: list, records: gaps.Records, alone: bool = True) -> tuple[list[tuple[int, int]], bool]:
    """(start, end) of what no function holds and is one: a pointer refers to
    it, nothing runs into it, one may start there (`_starts`) and it reads as
    a whole one's (`_body`), and IDA made nothing more of it than bytes.
    `segments`: those of code alone. `alone`: not one that others would be
    in (`_holds`), as it jumps to one further on: that is found first. And
    whether there was such a one.

    An interpreter's labels read so too (`goto **pc++`): each ends with a
    jump through a register, and the last may return. So what ends with one
    is none, nor what the pointers beside its own refer to."""
    found, labels, waits = {}, set(), False
    behind = ida.BADADDR  # the last one's end: the next may start there, though IDA has data on both sides
    for si in segments:
        for start, end in gaps.between(si.start_ea, si.end_ea):
            ea = start
            while ea < end:
                at = ida_bytes.has_xref(ida_bytes.get_flags(ea)) and ea not in records
                at = at and (ea == behind or _starts(si, ea))
                b = _body(ea, end) if at else None
                if b and alone and not b.switches and _holds(ea, b):
                    behind, b, waits = b.first, None, True
                by = gaps.by_pointer(ea, b.end) if b and not gaps.meant(ea, b.end) else None
                if not by:
                    ea = ida_bytes.next_that(ea, end, ida_bytes.has_xref)
                    continue
                if b.anywhere:
                    labels |= by
                else:
                    found[ea] = b.end, by
                ea = behind = b.end
    beside = gaps.beside(labels)
    return [(ea, end) for ea, (end, by) in found.items() if not by & beside], waits


def _starts(si, ea: int) -> bool:
    """A function may start at `ea`: on x86, where any byte may, one is
    aligned or follows code or filler. Constants (a linker may put them
    behind the code, `/merge:.rdata=.text`) come one after another."""
    if ida_idp.ph_get_id() != ida_idp.PLFM_386 or ea % 16 == 0 or ea == si.start_ea:
        return True
    h = ida_bytes.get_item_head(ea - 1)
    return ida.func_start(h) is not None or ida_bytes.is_code(ida_bytes.get_flags(h)) or bool(insns.filler(h, ea))


class _Body(NamedTuple):
    end: int
    anywhere: bool  # its last instruction jumps to what a register holds
    first: int  # behind the first instruction that nothing goes on from
    switches: bool  # one before the last does so: a `switch`


def _holds(ea: int, b: _Body) -> bool:
    """Something but code refers to what is behind an end in [ea, b.end)."""
    at = b.first - 1
    while (at := ida_bytes.next_that(at, b.end, ida_bytes.has_xref)) < b.end:
        if not ida_bytes.is_flow(ida_bytes.get_flags(at)) and gaps.by_pointer(at, b.end):
            return True
    return False


def _body(ea: int, end: int) -> _Body | None:
    """The function at `ea`, that its code comes to the end of before `end`:
    each instruction one there is, no jump but within it or to a function's
    start, and after it a function's end, filler or the next one referred to.
    None: it reads as none."""
    insn = ida_ua.insn_t()
    at = far = ea
    first, switches, was = 0, False, ""
    while at < end and at - ea < _LONGEST:
        size = ida_ua.decode_insn(insn, at)
        if size <= 0 or insn.itype == 0 or at + size > end or at == ea and insns.filler(at, end):
            return None
        name = insn.get_canon_mnem()
        # an i486 compares two floats with `fnstsw ax; sahf`
        if not insns.compiled(insn) and not (name == "sahf" and was in ("fnstsw", "fstsw")):
            return None
        was = name
        call = ida_idp.is_call_insn(insn)
        for op in insn.ops:
            if op.type == ida_ua.o_void:
                break
            if op.type not in (ida_ua.o_near, ida_ua.o_far):
                continue
            if ea <= op.addr < end and not call:
                far = max(far, op.addr)
            elif not ida.mapped(op.addr) or not call and ida.func_start(op.addr) != op.addr:
                return None
        at += size
        if not insns.stops(insn):
            continue
        first = first or at
        if at <= far:
            switches = switches or insns.anywhere(insn)
        else:
            if at != end and not insns.filler(at, end) and not ida_bytes.has_xref(ida_bytes.get_flags(at)):
                return None
            return _Body(at, insns.anywhere(insn), first, switches)
    return None


def shared(branches, records: gaps.Records) -> list[tuple[int, int]]:
    """(start, end) of the parts of functions that are one: two functions or
    more jump to its start, each with its frame gone, as to a function that
    returns for them, and nothing else leads into it or back out into theirs.
    `branches`: (site, target) of every one in code."""
    into = {t for h, t in branches if ida.func_start(t) not in (None, t, ida.func_start(h))}
    out = []
    for start in sorted(into):
        if ida_bytes.is_flow(ida_bytes.get_flags(start)) or start in records:
            continue
        froms = [(x.frm, x.type) for x in ida.refs_to(start, ida_xref.XREF_NOFLOW) if x.iscode]
        by = {ida.func_start(frm) for frm, _ in froms}
        if len(by) < 2 or None in by or not all(how in _JUMPS and _frameless(frm) for frm, how in froms):
            continue
        c = ida_funcs.get_fchunk(start)
        end = c.end_ea if c.start_ea == start else (b := _body(start, c.end_ea)) and b.end
        if end is not None and _alone(start, end):
            out.append((start, end))
    return out


def _frameless(ea: int) -> bool:
    """The function at `ea` has nothing on the stack there."""
    return ida_frame.get_spd(ida_funcs.get_func(ea), ea) == 0


def before(start: int, ea: int) -> int:
    """The end of the code in [start, ea), without the filler up to `ea`."""
    while (at := ida_bytes.prev_head(ea, start)) != ida.BADADDR and insns.filler(at, ea):
        ea = at
    return ea


def _alone(start: int, end: int) -> bool:
    """Nothing outside [start, end) jumps into it past its start, and it
    jumps out only to functions."""
    for h in ida.heads(start, end):
        if h != start and any(x.iscode and not start <= x.frm < end for x in ida.refs_to(h, ida_xref.XREF_NOFLOW)):
            return False
        for x in ida.refs_from(h):
            if x.iscode and x.type in _JUMPS and not start <= x.to < end and ida.func_start(x.to) != x.to:
                return False
    return True
