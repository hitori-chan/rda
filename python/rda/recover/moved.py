"""The parts a compiler moved out of its functions, given back: a Windows
compiler's, and those GCC splits off (`f.cold`) in a program with symbols.

A Windows unwind table (pdata.py) says of each piece of code whether it is a
function or a part, but on ARM64 not of what; there a branch may also be too
short to reach the part, and goes through a jump the linker put between two
functions. IDA gives such a jump, and the part behind it, to the function that
ends there. The branches say whose they are."""

import bisect
import collections
import itertools
from collections.abc import Generator, Iterable

import ida_auto
import ida_bytes
import ida_funcs
import ida_xref

from .. import annot, ida

VENEER = 12  # bytes
_AT_ONCE = 200  # parts, or functions IDA analyses again, in a step


def _owners(table: list, veneers: list[int]) -> dict[int, int]:
    """The function that each part and each of the linker's jumps is of: the
    one that goes on there, by a jump or from the instruction before, or
    through others of these. Not those that several go on to, or that
    something calls."""
    starts, jumps = [r.ea for r in table], sorted(veneers)

    def at(ea: int) -> tuple[int | None, int | None]:
        """The part or the linker's jump that `ea` is in, and the function,
        where that is known at once."""
        i = bisect.bisect_right(starts, ea) - 1
        if i >= 0 and ea < table[i].end:
            r = table[i]
            return r.ea, r.of or (None if r.moved else r.ea)
        i = bisect.bisect_right(jumps, ea) - 1
        if i >= 0 and ea < jumps[i] + VENEER:
            return jumps[i], None
        return None, ida.func_start(ea)  # a function without a frame has no record

    of: dict[int, int | None] = {}  # None: of no one function
    goes_on = collections.defaultdict(set)  # one of these → those it goes on to
    todo = []

    def say(start: int, f: int | None) -> None:
        if of.get(start, f) != f:
            f = None
        if start not in of or of[start] != f:
            of[start] = f
            todo.append(start)

    for start in [r.ea for r in table if r.moved and r.of is None] + jumps:
        refs = [(x.frm, x.type) for x in ida.refs_to(start, ida_xref.XREF_NOFLOW) if x.iscode]
        if any(how in (ida_xref.fl_CN, ida_xref.fl_CF) for _, how in refs):
            say(start, None)
        from_ = [frm for frm, _ in refs]
        if ida_bytes.is_flow(ida_bytes.get_flags(start)):
            from_.append(ida_bytes.prev_head(start, 0))
        for piece, f in map(at, from_):
            if f is not None:
                say(start, f)
            elif piece is not None:
                goes_on[piece].add(start)
    while todo:
        piece = todo.pop()
        for start in goes_on[piece]:
            say(start, of[piece])
    return {start: f for start, f in of.items() if f is not None} | {r.ea: r.of for r in table if r.moved and r.of}


def give_back(table: list, veneers: list[int]) -> Generator[None, None, int]:
    """Each part and each of the linker's jumps in the function it is of,
    and in no other. How many were elsewhere."""
    done = 0
    for _ in range(4):  # what no function held may lead to more
        n = yield from _once(table, veneers)
        done += n
        if not n:
            break
    return done


def _once(table: list, veneers: list[int]) -> Generator[None, None, int]:
    spans = sorted([(r.ea, r.end) for r in table if r.moved] + [(v, v + VENEER) for v in veneers])
    now = {start: ida.func_start(start) for start, _ in spans}
    of = {start: f for start, f in _owners(table, veneers).items() if ida.func_start(f) == f}
    wrong = [(start, end) for start, end in spans if start in of and now[start] != of[start]]
    changed = set()

    def put(some: Iterable[tuple[int, int]]) -> None:
        for start, end in some:
            f = of.get(start, now[start])
            if f is not None and ida.func_start(start) is None and ida.func_start(f) == f:
                for lo, hi in _free(start, end):  # IDA may have some of it there
                    if ida_funcs.append_func_tail(ida_funcs.get_func(f), lo, hi):
                        changed.add(f)

    for some in itertools.batched(wrong, _AT_ONCE):
        for start, _ in some:
            while (f := ida.func_start(start)) not in (None, of[start]) and _take(f, start):
                changed.add(f)
        put(some)
        yield
    put(spans)  # those cut off with one too
    for some in itertools.batched(sorted(changed), _AT_ONCE):
        for f in some:
            if ida.func_start(f) == f:
                ida_funcs.reanalyze_function_ea(f)
        ida_auto.auto_wait()
        yield
    return sum(ida.func_start(start) == of[start] for start, _ in wrong)


def _free(start: int, end: int) -> list[tuple[int, int]]:
    """What no function holds of [start, end), as (start, end)."""
    out, at = [], start
    while at < end:
        if (c := ida_funcs.get_fchunk(at)) is not None:
            at = c.end_ea
            continue
        c = ida_funcs.get_next_fchunk(at)
        to = min(end, c.start_ea) if c is not None else end
        out.append((at, to))
        at = to
    return out


def whole(table: list) -> None:
    """Each function to its record's end: a compiler ends one that ends with
    a call that never returns with a trap, and IDA makes that a function of
    its own."""
    starts = {r.ea for r in table}
    for r in table:
        f = ida.func_start(r.ea)
        if f != r.ea or f in annot.functions()[0]:
            continue
        end = next(e for s, e in ida.chunks(f) if s == f)
        while (
            end < r.end
            and ida.func_start(end) == end
            and end not in starts
            and not ida_bytes.has_xref(ida_bytes.get_flags(end))
            and not annot.persons(end)
        ):
            if not ida_funcs.del_func(end):
                break
        if end < r.end and all(ida.func_start(h) is None and _is_code(h) for h in ida.heads(end, r.end)):
            ida_funcs.set_func_end(f, r.end)


def _is_code(h: int) -> bool:
    """An instruction, or the `int3` behind a call that IDA takes for data
    as the call never returns."""
    return ida_bytes.is_code(ida_bytes.get_flags(h)) or ida.width() == 8 and ida_bytes.get_byte(h) == 0xCC


def _take(f: int, start: int) -> bool:
    """Take what is at `start`, and what follows it there, from `f`: not
    where a person made that a function, or gave `f` its bounds."""
    if f == start:
        return not annot.persons(f) and ida_funcs.del_func(f)
    if f in annot.functions()[0]:
        return False
    lo = next(s for s, e in ida.chunks(f) if s <= start < e)
    if lo == start:
        return ida_funcs.remove_func_tail(ida_funcs.get_func(f), lo)
    return ida_funcs.set_func_end(lo, start)
