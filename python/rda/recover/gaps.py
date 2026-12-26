"""The code no function holds: where it is, what refers to it, and what is in
an unwind table's record."""

import bisect

import ida_bytes
import ida_funcs
import ida_idp
import ida_nalt
import ida_typeinf
import ida_xref

from .. import ida


class Records:
    """What a program's unwind table describes: `spans`, (start, end) each.
    What is in one and is no function there is a part of one."""

    def __init__(self, spans: list[tuple[int, int]]):
        self.spans = sorted(spans)

    def __contains__(self, ea: int) -> bool:
        return self.end(ea) is not None

    def end(self, ea: int) -> int | None:
        """The end of the one `ea` is in."""
        i = bisect.bisect_right(self.spans, (ea, ida.BADADDR)) - 1
        return self.spans[i][1] if i >= 0 and ea < self.spans[i][1] else None


def between(ea: int, end: int):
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


def meant(ea: int, end: int, constants: set[int] | None = None) -> bool:
    """Something in [ea, end) is data that IDA or a person said is some: a
    string, a pointer, a structure, or one with a name, a type or a
    comment. `constants`: what its code reads, where that reads whole: they
    are none, nor is a string that nothing refers to, which IDA guessed (or
    a person made, where the database had them before: it had no name yet)."""
    from .. import annot

    t, theirs = ida_typeinf.tinfo_t(), constants is not None and annot.had_a_person()
    for h in (ida_bytes.get_item_head(ea), *ida.heads(ea + 1, end)):
        fl = ida_bytes.get_flags(h)
        if not ida_bytes.is_data(fl) or constants is not None and h in constants:
            continue
        guessed = (
            constants is not None and not ida_bytes.has_xref(fl) and (not theirs or annot.first_name(h) is not None)
        )
        if ida_bytes.is_strlit(fl) and guessed:
            continue
        if (
            ida_bytes.is_strlit(fl)
            or ida_bytes.is_struct(fl)
            or ida_bytes.is_off0(fl)
            or ida_bytes.has_user_name(fl)
            or ida_bytes.has_cmt(fl)
            or ida_nalt.get_tinfo(t, h)
        ):
            return True
    return False


def by_pointer(ea: int, end: int, jumps: bool = False) -> set[int]:
    """Where the pointers to the function [ea, end) are, those in data or an
    instruction's; none when a jump but its own leads there (but with
    `jumps`), or something reads or writes it. An unwind table's say
    nothing: it names parts too."""
    out = set()
    if ida_bytes.is_flow(ida_bytes.get_flags(ea)) or ea % 4 and ida_idp.ph_get_id() == ida_idp.PLFM_ARM:
        return out
    for x in ida.refs_to(ea, ida_xref.XREF_NOFLOW):
        if x.iscode:
            if jumps or ea <= x.frm < end:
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


def beside(slots: set[int]) -> set[int]:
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
