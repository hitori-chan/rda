"""What an ELF's or a Windows program's unwind table says: the `unwind`
recovery pass. The table has where functions start and end, and so which calls
never return: a compiler ends a function with a call only where that is so."""

from collections.abc import Generator
from typing import NamedTuple

import ida_auto
import ida_bytes
import ida_funcs
import ida_ida
import ida_nalt
import ida_netnode
import ida_xref

from .. import ida
from . import cold, flow, noreturn


def run() -> Generator[None, None, dict]:
    """What the unwind table (ehframe.py) knows and IDA doesn't: where each
    function ends, so IDA doesn't run on into the next; and that each
    address it names is a function, one that only code's or data's pointers
    refer to (911 of libcrypto's 12,222, up to 8 in a small program), or
    that IDA took for a tail, or several's, because functions end with a
    jump to it (18 of libssl's, libcurl's and libstdc++'s 8,000). A part
    the compiler moved out of a function is a tail of that; one nothing
    jumps to (a C++ cleanup) is left a function, or no function has it."""
    if ida.is_cache():
        return {}
    from .. import funcs
    from . import moved

    table = records()
    if not table:
        return {"parts_moved": (yield from moved.give_back(_split_off(table), []))}
    back = (yield from moved.give_back(table, _veneers())) if table[0].sure else 0
    _cut(table)
    made = 0
    for parts in (False, True):  # functions first: IDA gives them the parts they jump to
        found = []
        for r in table:
            f = ida.func_start(r.ea)
            if f == r.ea:
                continue
            if f is not None:
                if not r.moved and any(s == r.ea for s, _ in ida.chunks(f)) and _is_entry(r):
                    found.append(r.ea)
            elif not parts and (r.moved or flow.awaited(r.ea)):
                continue
            elif (of := _part_of(r)) is not None:
                ida_funcs.append_func_tail(ida_funcs.get_func(of), r.ea, r.end)
            else:
                found.append(r.ea)
        funcs.make(found)
        ida_auto.auto_wait()
        made += sum(1 for ea in found if ida.func_start(ea) == ea)
        if found:
            _cut(table)
    ended = _ended(table)
    if ended:
        _cut(table)
    if table[0].sure:
        moved.whole(table)
    else:  # now that their functions are there, and calls that end one do
        back = yield from moved.give_back(_split_off(table), [])
        _end_there(table)
    return {"functions_unwound": made, "noreturn_unwound": ended, "parts_moved": back}


class _Record(NamedTuple):
    """What a record of the unwind table describes: from `ea` to `end`.
    `moved`: a part a compiler moved out of its function; `before`: what
    the record before it in the table starts at, unless that ends here;
    `sure`: a Windows table, that says of each whether it is a part, and
    on x64 (`of`) of what."""

    ea: int
    end: int
    moved: bool
    before: int | None = None
    sure: bool = False
    of: int | None = None


def records() -> list[_Record]:
    """What the unwind table describes in the database's code, but the
    linker's stubs (one record for all), by address; and what an object
    file's symbols do."""
    from .. import ehframe, relocs

    if table := windows():
        return table
    every = {}
    for si in ida.segments():
        if ida.section(si) in (".eh_frame", "__eh_frame"):
            b = ida_bytes.get_bytes(si.start_ea, si.end_ea - si.start_ea) or b""
            at = end = None
            for ea, size, moved in ehframe.functions(b, si.start_ea, ida.width(), ida_ida.inf_is_be()):
                next_to = end is not None and end <= ea < end + 64  # over padding
                every[ea] = ea + size, moved, None if next_to else at
                at, end = ea, ea + size
    for ea, end, name in relocs.functions():
        if ea not in every:
            every[ea] = end, ".cold" in name, None  # GCC's part of another
    out = []
    for ea, (end, moved, before) in every.items():
        si = ida.seg(ea)
        if si is not None and ida.is_code_seg(si) and not ida.is_extern(si) and not si.get_name().startswith(".plt"):
            out.append(_Record(_past_padding(ea), end, moved, before))
    return sorted(out)


def windows() -> list[_Record]:
    """What a Windows program's table describes. Records that one stretch
    of a function's code has are one here."""
    from .. import pdata

    base, b, arm = ida_nalt.get_imagebase(), _pdata(), flow.arm64()
    out = []
    for at, size, part in (pdata.arm64 if arm else pdata.x64)(b, lambda at, n: ida.read(base + at, n) or b""):
        r = _Record(
            base + at,
            base + at + size,
            part not in (None, False),
            sure=True,
            of=None if arm or part is None else base + part,
        )
        last = out[-1] if out else None
        on = ida_bytes.is_flow(ida_bytes.get_flags(r.ea)) if arm else last and r.of in (last.ea, last.of)
        if last and r.moved and last.end == r.ea and on:
            out[-1] = last._replace(end=r.end)
        elif (s := ida.seg(r.ea)) is not None and ida.is_code_seg(s):
            out.append(r)
    return out


def _pdata() -> bytes:
    """A 64-bit Windows program's unwind table."""
    from .. import pdata

    if ida_ida.inf_get_filetype() != ida_ida.f_PE or not ida_ida.inf_is_64bit():
        return b""
    at = pdata.place(ida_netnode.netnode("$ PE header").valobj() or b"", flow.arm64())
    return at and ida.read(ida_nalt.get_imagebase() + at[0], at[1]) or b""


def _veneers() -> list[int]:
    from .. import pdata

    return [ida_nalt.get_imagebase() + at for at in pdata.veneers(_pdata())] if flow.arm64() else []


def _ended(table: list[_Record]) -> int:
    """Mark noreturn the callees of the calls that are the last instruction
    of one of `table`, where IDA goes on after it: a compiler ends a
    function with a call only where that never returns (`log(); trap();`
    ends with the trap). That is one call: only those of which `noreturn.never`
    says it of every call."""
    sure = table[0].sure  # Windows: a trap follows, that IDA doesn't go on to
    last_of = _before_trap if sure else _last
    calls = flow.calls_only([last for r in table if (last := last_of(r)) is not None])
    ends = {r.end for r in table}
    marked: set[int] = set()
    for _ in range(8):  # what only calls those never returns either
        found = noreturn.never({t for call in calls if (t := _callee_past(call, sure)) is not None}, ends, sure)
        if not found - marked:
            break
        marked |= found
        noreturn.mark(found)
    return len(marked)


def _end_there(table: list[_Record]) -> None:
    """No way on from the call that each of `table` ends with to the next
    function: that one never returns, whatever others of its callee do
    (`error(1, …)`), and the C had a call of that function behind it. Not
    where the function itself goes on there: each block may have a record
    (Clang's basic block sections)."""
    from .. import annot

    for r in table:
        last = _last(r)
        if last is None or not flow.goes_past(last) or not flow.calls_only([last]):
            continue
        f, after = ida.func_start(last), ida.func_start(r.end)
        if None not in (f, after) and f != after and f not in annot.functions()[0]:
            ida_xref.del_cref(last, r.end, False)


def _split_off(table: list[_Record]) -> list[_Record]:
    """The parts GCC split off that IDA has as functions, by address."""
    ends = {r.ea: r.end for r in table}
    of = cold.owners(table)
    return [_Record(ea, ends.get(ea) or ida.func_end(ea), True, of=f) for ea, f in sorted(of.items())]


def _callee_past(call: int, last: bool = False) -> int | None:
    """What the call at `call` calls, past a stub, where IDA goes on after
    it (`last`: or it is a function's last) and the callee has no way out."""
    if not last and not flow.goes_past(call):
        return None
    to = [x.to for x in ida.refs_from(call) if x.iscode and x.type in (ida_xref.fl_CN, ida_xref.fl_CF)]
    if len(to) != 1:
        return None
    t = flow.behind(to[0])
    here = ida.func_start(t) == t and not ida.is_extern(ida.seg(t))
    return None if here and noreturn.way_out(t) or last and noreturn.stops(t) else t


def _cut(table: list[_Record]) -> None:
    """End each function where its record ends, when that goes nowhere on,
    or with a call: that one doesn't return, whatever others do. IDA keeps
    the padding after it, or runs on into the next function, and keeps a
    function that follows one jumping to it. Not where the function jumps
    to what follows: a part of it with no record, or one with its own that
    is no function (`_is_entry`). Nor one a person gave its end."""
    from .. import annot

    for r, after in zip(table, [*table[1:], None], strict=True):
        last, end = _last(r), r.end
        f = None if last is None else ida.func_start(last)
        if f is None or f in annot.functions()[0] or flow.goes_past(last) and not flow.calls_only([last]):
            continue
        stop = next(e for s, e in ida.chunks(f) if s <= last < e)
        to = stop if after is None else after.ea
        if stop <= end or stop > to and (after.moved or flow.jumps_to(f, to) and not _is_entry(after)):
            continue
        h = end
        while h < min(stop, to) and not flow.jumps_to(f, h):
            h = ida_bytes.get_item_end(h)
        if h >= min(stop, to):
            ida_funcs.set_func_end(last, end)


def _last(r: _Record) -> int | None:
    """The last instruction of what `r` describes."""
    at = ida_bytes.prev_head(r.end, r.ea)
    if at == ida.BADADDR or not ida_bytes.is_code(ida_bytes.get_flags(at)) or ida_bytes.get_item_end(at) != r.end:
        return None
    return at


def _before_trap(r: _Record) -> int | None:
    """The last instruction of `r` but the trap a Windows compiler puts after
    a call that never returns: `int3`, on ARM64 `BRK #0xF000` (Clang's is
    the `BRK #1` of any trap, and says nothing)."""
    trap = b"\x00\x00\x3e\xd4" if flow.arm64() else b"\xcc"
    at = r.end
    while (at := ida_bytes.prev_head(at, r.ea)) != ida.BADADDR:
        b = ida.read(at, min(ida_bytes.get_item_end(at), r.end) - at) or b""
        if b.replace(trap, b""):
            return at if ida_bytes.is_code(ida_bytes.get_flags(at)) else None
    return None


def _past_padding(ea: int) -> int:
    """The function an unwind record at `ea` is of: glibc starts some at the
    `nop` before their function, for a debugger that looks up a return
    address less one. Not past a `nop` something refers to, or one where
    functions start (16 bytes): a kernel's, kept there to be patched."""
    from .. import funcs

    if ea % 16 == 0 or ida.func_start(ea) == ea or next(ida.refs_to(ea, ida_xref.XREF_NOFLOW), None) is not None:
        return ea
    at = ea
    while at % 16 and at - ea < 16:
        fl = ida_bytes.get_flags(at)
        if not ida_bytes.is_align(fl) and not (ida_bytes.is_code(fl) and funcs.padding([at])):
            return ea
        at = ida_bytes.get_item_end(at)
    return at if at % 16 == 0 else ea


def _pointed(ea: int) -> bool:
    """A pointer in data refers to `ea`."""
    return any(not ida_bytes.is_code(ida_bytes.get_flags(x.frm)) for x in ida.refs_to(ea, ida_xref.XREF_DATA))


def _is_entry(r: _Record) -> bool:
    """A function starts at `r`: a call or a pointer in data refers to it,
    or a function jumps to it that it is no moved part of (`_part_of`)."""
    by = flow.jumpers(r.ea)
    return by is not None and (_pointed(r.ea) or by == {flow.CALL} or bool(by) and _part_of(r) is None)


def _part_of(r: _Record) -> int | None:
    """The function `r` is a part of, moved elsewhere: its jumps alone lead
    there, and its record is the one before. (Such a record starts with a
    frame, `moved`, but where the function had none yet.)"""
    if r.of is not None:
        return ida.func_start(r.of)
    by = flow.jumpers(r.ea)
    if by is None or not r.sure and _pointed(r.ea) or len(by) != 1 or by == {flow.CALL}:
        return None
    f = next(iter(by))
    if r.sure:
        return f if r.moved else None
    return f if r.before is not None and ida.func_start(r.before) == f else None
