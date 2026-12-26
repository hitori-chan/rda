"""The functions IDA leaves out because no call says where they are: one
that only a pointer refers to (`pointed`: a callback in a table, whose code
IDA took for data, or left with no function), and one that others end with a
jump to (`shared`), which IDA makes a part of one of them."""

import bisect
from typing import NamedTuple

import ida_auto
import ida_bytes
import ida_frame
import ida_funcs
import ida_idp
import ida_nalt
import ida_typeinf
import ida_ua
import ida_xref

from .. import ida
from . import flow, unwind

_LONGEST = 1 << 14  # bytes a function may have to be read here
_JUMPS = (ida_xref.fl_JN, ida_xref.fl_JF)
_NOT_COMPILED = frozenset(
    "aaa aad aam aas arpl bound cmc daa das enter icebp ins insb insd into jcxz jecxz jrcxz lahf lds les loop loope"
    " loopne outs outsb outsd retf sahf salc setalc xlat xlatb".split()
)
"""x86's one-byte leftovers, which numbers read as and code hardly has: not
those a driver or an interrupt's handler does (`in`, `cli`, `iret`, …)."""


def run() -> dict:
    """The functions no call says of where they are, made. Not in a cache,
    whose images' functions are named."""
    if ida.is_cache() or not (flow.arm64() or ida_idp.ph_get_id() == ida_idp.PLFM_386):
        return {}
    from .. import annot, funcs

    records = Records([(r.ea, r.end) for r in unwind.records()])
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
    made = [ea for ea, _ in parts if ea not in refused]
    alone = True
    for _ in range(16):  # one may end with a jump to another, no function yet
        found, waits = pointed(flow.code_sections(), records, alone)
        found = [(ea, end) for ea, end in found if not annot.removed(ea)]
        for ea, end in found:
            if not all(ida_bytes.is_code(ida_bytes.get_flags(h)) for h in ida.heads(ea, end)):
                ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, end - ea)
        refused = funcs.make([ea for ea, _ in found])
        ida_auto.auto_wait()
        made += (new := [ea for ea, _ in found if ea not in refused])
        if not new and not (alone and waits):
            break
        alone = alone and bool(new)
    return {"functions_uncalled": len(made)}


class Records:
    """What a program's unwind table describes: `spans`, (start, end) each.
    What is in one and is no function there is a part of one."""

    def __init__(self, spans: list[tuple[int, int]]):
        self.spans = sorted(spans)

    def __contains__(self, ea: int) -> bool:
        i = bisect.bisect_right(self.spans, (ea, ida.BADADDR)) - 1
        return i >= 0 and ea < self.spans[i][1]


def pointed(segments: list, records: Records, alone: bool = True) -> tuple[list[tuple[int, int]], bool]:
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
        for start, end in _between(si.start_ea, si.end_ea):
            ea = start
            while ea < end:
                at = ida_bytes.has_xref(ida_bytes.get_flags(ea)) and ea not in records
                at = at and (ea == behind or _starts(si, ea))
                b = _body(ea, end) if at else None
                if b and alone and not b.switches and _holds(ea, b):
                    behind, b, waits = b.first, None, True
                by = _by_pointer(ea, b.end) if b and not _meant(ea, b.end) else None
                if not by:
                    ea = ida_bytes.next_that(ea, end, ida_bytes.has_xref)
                    continue
                if b.anywhere:
                    labels |= by
                else:
                    found[ea] = b.end, by
                ea = behind = b.end
    beside = _runs(labels)
    return [(ea, end) for ea, (end, by) in found.items() if not by & beside], waits


def _runs(slots: set[int]) -> set[int]:
    """`slots`, and the pointers beside each, one behind another, that lead
    to code no function starts with."""
    out = set()
    for slot in sorted(slots):
        out.add(slot)
        for step in (ida.width(), -ida.width()):
            at = slot + step
            while at not in out and _to_no_function(at):
                out.add(at)
                at += step
    return out


def _to_no_function(slot: int) -> bool:
    if ida_bytes.is_code(ida_bytes.get_flags(slot)):
        return False
    to = next((x.to for x in ida.refs_from(slot) if not x.iscode), None)
    return to is not None and (si := ida.seg(to)) is not None and ida.is_code_seg(si) and ida.func_start(to) != to


def _between(ea: int, end: int):
    """What of [ea, end) no function holds."""
    while ea < end:
        c = ida_funcs.get_fchunk(ea)
        if c is None:
            c = ida_funcs.get_next_fchunk(ea)
            to = end if c is None else min(c.start_ea, end)
            yield ea, to
            if c is None:
                return
        ea = c.end_ea


def _starts(si, ea: int) -> bool:
    """A function may start at `ea`: on x86, where any byte may, one is
    aligned or follows code or filler. Constants (a linker may put them
    behind the code, `/merge:.rdata=.text`) come one after another."""
    if ida_idp.ph_get_id() != ida_idp.PLFM_386 or ea % 16 == 0 or ea == si.start_ea:
        return True
    h = ida_bytes.get_item_head(ea - 1)
    return ida.func_start(h) is not None or ida_bytes.is_code(ida_bytes.get_flags(h)) or _filler(h)


def _meant(ea: int, end: int) -> bool:
    """Something in [ea, end) is data that IDA or a person said is some: a
    string, a pointer, a structure, or one with a name, a type or a
    comment."""
    t = ida_typeinf.tinfo_t()
    for h in (ida_bytes.get_item_head(ea), *ida.heads(ea + 1, end)):
        fl = ida_bytes.get_flags(h)
        if ida_bytes.is_data(fl) and (
            ida_bytes.is_strlit(fl)
            or ida_bytes.is_struct(fl)
            or ida_bytes.is_off0(fl)
            or ida_bytes.has_user_name(fl)
            or ida_bytes.has_cmt(fl)
            or ida_nalt.get_tinfo(t, h)
        ):
            return True
    return False


def _by_pointer(ea: int, end: int) -> set[int]:
    """Where the pointers to the function [ea, end) are, those in data or an
    instruction's; none when a jump but its own leads there, or something
    reads or writes it. An unwind table's say nothing: it names parts
    too."""
    out = set()
    if ida_bytes.is_flow(ida_bytes.get_flags(ea)) or ea % 4 and ida_idp.ph_get_id() == ida_idp.PLFM_ARM:
        return out
    for x in ida.refs_to(ea, ida_xref.XREF_NOFLOW):
        if x.iscode:
            if ea <= x.frm < end:
                continue
            return set()
        if x.type in (ida_xref.dr_R, ida_xref.dr_W):
            return set()
        si = ida.seg(x.frm)
        if si is None or ida.section(si) in (".pdata", ".xdata", ".eh_frame", "__eh_frame"):
            continue
        # what an instruction refers to may be a constant beside the code
        if not ida.is_code_seg(si) or ida_bytes.is_code(ida_bytes.get_flags(ea)):
            out.add(x.frm)
    return out


class _Body(NamedTuple):
    end: int
    anywhere: bool  # its last instruction jumps to what a register holds
    first: int  # behind the first instruction that nothing goes on from
    switches: bool  # one before the last does so: a `switch`


def _holds(ea: int, b: _Body) -> bool:
    """Something but code refers to what is behind an end in [ea, b.end)."""
    at = b.first - 1
    while (at := ida_bytes.next_that(at, b.end, ida_bytes.has_xref)) < b.end:
        if not ida_bytes.is_flow(ida_bytes.get_flags(at)) and _by_pointer(at, b.end):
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
        if size <= 0 or insn.itype == 0 or at + size > end or at == ea and _filler(at):
            return None
        is_x86 = ida_idp.ph_get_id() == ida_idp.PLFM_386
        name = insn.get_canon_mnem()
        # an i486 compares two floats with `fnstsw ax; sahf`
        if is_x86 and name in _NOT_COMPILED and not (name == "sahf" and was in ("fnstsw", "fstsw")):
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
        if not _stops(insn):
            continue
        first = first or at
        if at <= far:
            switches = switches or _anywhere(insn)
        else:
            if at != end and not _filler(at) and not ida_bytes.has_xref(ida_bytes.get_flags(at)):
                return None
            return _Body(at, _anywhere(insn), first, switches)
    return None


def _stops(insn) -> bool:
    """Nothing goes on from `insn` to the next."""
    if ida_idp.is_ret_insn(insn) or insn.get_canon_feature() & ida_idp.CF_STOP:
        return True
    # IDA doesn't say it of ARM's; the condition is in `segpref`, 14 none. Not UDF: any number under 0x10000
    return insn.get_canon_mnem() in ("B", "BR", "BRK") and insn.segpref in (0, 14)


def _anywhere(insn) -> bool:
    """It jumps to what a register holds, or a table; not to an import, whose
    one slot x86's `jmp [g]` names."""
    slot = insn.Op1.type == ida_ua.o_mem and not insn.Op1.specflag1  # an index's byte (SIB)
    return ida_idp.is_indirect_jump_insn(insn) and not slot


def _filler(ea: int) -> bool:
    """What compilers put between two functions: traps, `nop`s, zeros."""
    if ida_bytes.is_align(ida_bytes.get_flags(ea)):
        return True
    if ida_idp.ph_get_id() == ida_idp.PLFM_ARM:
        word = ida_bytes.get_dword(ea)
        return word in (0, 0xD503201F) or word & 0xFFE0001F == 0xD4200000
    insn = ida_ua.insn_t()
    return ida_bytes.get_byte(ea) == 0xCC or ida_ua.decode_insn(insn, ea) > 0 and insn.get_canon_mnem() == "nop"


def shared(branches, records: Records) -> list[tuple[int, int]]:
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
    while (at := ida_bytes.prev_head(ea, start)) != ida.BADADDR and _filler(at):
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
