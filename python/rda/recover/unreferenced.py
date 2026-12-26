"""The functions nothing refers to, found by where they lie: what is between
two functions is read from its start, one whole function behind another."""

import collections
import functools
from typing import NamedTuple

import ida_auto
import ida_bytes
import ida_funcs
import ida_idp
import ida_ua
import ida_xref

from .. import ida
from . import flow, gaps, insns

_LONGEST = 1 << 18  # bytes of a function
_EARLIER = 12  # instructions before a jump that make its address
_JUMPS = (ida_xref.fl_JN, ida_xref.fl_JF)


def run(records: gaps.Records) -> int:
    """How many were made. Those behind a `switch` come after IDA found its
    cases, in the next round."""
    from .. import annot, funcs

    if ida_idp.ph_get_id() not in insns.KNOWN or insns.is_arm64() and _hashed():
        return 0
    made, tried, spans = 0, set(), [(si.start_ea, si.end_ea) for si in flow.code_sections()]
    while spans:
        found = find(spans, records)
        found = {ea: r for ea, r in found.items() if ea not in tried and not annot.removed(ea)}
        tried |= found.keys()  # so it comes to an end
        parts = [r.part for r in found.values() if r.part is not None]
        for ea in parts:
            ida_funcs.del_func(ea)
        ends = {ea: r.end for ea, r in found.items()}
        _make(ends)
        if parts:
            funcs.make([ea for ea in parts if ida.func_start(ea) is None])
        ida_auto.auto_wait()
        # on PowerPC IDA then lays an array over one that is right behind the zeros after another
        if lost := {ea: end for ea, end in ends.items() if ida.func_start(ea) != ea}:
            _make(lost)
            ida_auto.auto_wait()
        made += sum(ida.func_start(ea) == ea for ea in ends)
        rests: dict[int, int] = {}
        for ea, r in found.items():
            rests[r.rest] = min(ea, rests.get(r.rest, ea))
        spans = sorted((ea, end) for end, ea in rests.items())
    return made


def _hashed() -> bool:
    """The functions have a number each right before them, of their type
    (Clang's kCFI), which may read as an instruction of theirs."""
    starts = list(ida.functions())
    before = [ea - 4 for ea in starts if ida.func_start(ea - 4) is None and ida.mapped(ea - 4)]
    numbers = [ea for ea in before if not insns.filler(ea, ea + 4) and not ida_bytes.is_code(ida_bytes.get_flags(ea))]
    return len(numbers) > len(starts) / 10


def _make(ends: dict[int, int]) -> None:
    """Functions of those, (start: end): IDA refuses one whose code it can't
    follow to its end (`syscall`), but not with that."""
    from .. import funcs

    for ea in funcs.make(list(ends)):
        funcs.make([ea], ends[ea])


class _Read(NamedTuple):
    """A function read whole."""

    end: int
    constants: set[int]  # each byte its code reads near it
    by_table: bool  # it jumps where a table says that IDA doesn't have: the cases come next
    into: bool  # it jumps into a function, past its start
    part: int | None = None  # the function behind it that it goes on in, and nothing calls
    sure: bool = True  # nothing before its end may be another's start
    rest: int = 0  # where what no function holds ends


def find(spans: list[tuple[int, int]], records: gaps.Records) -> dict[int, _Read]:
    """The functions in `spans`, (start, end) each, by where they start.

    An interpreter's labels read so too, each ending with a jump through a
    register: none is one that a pointer refers to and that ends so, nor
    those the pointers beside it lead to (`gaps.beside`)."""
    found, pointers, labels, each = {}, {}, set(), _alignment()
    for kept in (_code, _jumps, _runs_on):
        kept.cache_clear()
    for span in spans:
        for start, end in gaps.between(*span):
            if not _in_switch(start):
                found |= _functions(start, end, each, records)
    for ea, r in found.items():
        pointers[ea] = {at for at in gaps.by_pointer(ea, r.end, jumps=True) if _in_table(at)}
        if pointers[ea] and _last_jumps_anywhere(ea, r.end):
            labels |= pointers[ea]
    beside = gaps.beside(labels)
    return {ea: r for ea, r in found.items() if not pointers[ea] & beside}


def _in_table(slot: int) -> bool:
    """`slot` may be one of an interpreter's: it is data, and not in the
    linker's table of every address the code needs."""
    return not ida_bytes.is_code(ida_bytes.get_flags(slot)) and not ida.is_got(ida.seg(slot))


def _alignment() -> int:
    """What the starts of 9 in 10 functions are a multiple of: up to 16. Of
    those that something says are one."""
    starts = [ea for ea in ida.functions() if not _is_part(ea)]
    return next((n for n in (16, 8, 4, 2) if sum(ea % n == 0 for ea in starts) >= 0.9 * len(starts)), 1)


def _functions(start: int, end: int, each: int, records: gaps.Records) -> dict[int, _Read]:
    """Those in [start, end), which no function holds: `each` starts at a
    multiple of that."""
    out, constants, at = {}, set(), start
    while True:
        begin = _past(at, end, constants)
        down = begin - begin % each
        size = insns.nop(down) if at <= down < begin < end else 0
        if size and (size == begin - down or ida_idp.ph_get_id() != insns.X86):  # its own; x86's many are a hash's
            begin = down
        elif begin % each and (size := _hash(begin)) and (begin + size) % each == 0:
            begin += size
        if begin >= end:
            return out
        if (to := records.end(begin)) is not None:  # a part of one
            at = to
            continue
        r = _read(begin, end)
        if r is None:
            if out:  # it may read so by chance, as what follows doesn't
                out.popitem()
            return out
        constants |= r.constants
        takes = _takes_stack(begin, r.end)
        # some are compiled for size, one right behind another
        starts = begin % each == 0 or begin == at and takes
        if starts and takes is not False and _is_one(begin, r):
            out[begin] = r._replace(rest=end)
        if r.by_table or r.part is not None:
            return out
        at = r.end


def _hash(ea: int) -> int:
    """The size of the number of a function's type before it, as x86's code
    has it: `mov eax, N` (Clang's kCFI)."""
    return 5 if ida_idp.ph_get_id() == insns.X86 and ida_bytes.get_byte(ea) == 0xB8 else 0


def _past(ea: int, end: int, constants: set[int]) -> int:
    """`ea`, past filler and the constants that code reads."""
    while ea < end:
        size = 1 if ea in constants else _constant(ea) or insns.filler(ea, end)
        if not size:
            break
        ea += size
    return ea


def _constant(ea: int) -> int:
    """The size of what is at `ea` and an instruction reads."""
    if ida_bytes.is_code(ida_bytes.get_flags(ea)):
        return 0
    read = any(x.type == ida_xref.dr_R and ida_bytes.is_code(ida_bytes.get_flags(x.frm)) for x in ida.refs_to(ea))
    return max(ida_bytes.get_item_size(ea), 4) if read else 0


def _is_one(ea: int, r: _Read) -> bool:
    """[ea, r.end) is no part of another function: it isn't right behind a
    call, which IDA may have wrong as one that never returns, and no jump
    leads into it from another or out of it into one, nor one on a
    condition from any other code, but the rest of it behind. Nor is it
    data."""
    goes_on = r.by_table or r.part is not None
    if r.into or not r.sure or _behind_call(ea) or gaps.meant(ea, r.end, r.constants):
        return False
    at = ea - 1
    while (at := ida_bytes.next_that(at, r.end, ida_bytes.has_xref)) < r.end:
        for x in ida.refs_to(at, ida_xref.XREF_NOFLOW):
            if not x.iscode or x.type not in _JUMPS or ea <= x.frm < r.end:
                continue
            if insns.filler(x.frm, x.frm + 4):  # LLD's `d4d4` in Thumb code is a `BMI`
                continue
            if ida.func_start(x.frm) is not None or not _always(x.frm) and not (goes_on and x.frm >= r.end):
                return False
    return True


def _always(ea: int) -> bool:
    """The jump at `ea` always goes, as one to another function at a
    function's end does."""
    insn = ida_ua.insn_t()
    return ida_ua.decode_insn(insn, ea) > 0 and insns.stops(insn)


def _read(ea: int, end: int) -> _Read | None:
    """The function at `ea`, that its code comes to the end of before `end`:
    each instruction one there is, and no jump or call to nowhere. It
    ends behind an instruction that stops, or a call that filler follows,
    past where its own jumps lead; None: it reads as none.

    A jump that always goes may end it, as a call of the function it leads
    to: it is one within only when the code there jumps back (`_back`),
    or when another leads to the same place."""
    earlier, constants, exits = collections.deque(maxlen=_EARLIER), set(), set()
    at = far = ea
    jump, tables, part, conditional, sure = None, False, None, 0, True
    step, is_arm = insns.step(ea), ida_idp.ph_get_id() == insns.ARM
    while at < end and at - ea < _LONGEST:
        if at in constants:  # a pool in its middle, or a table
            at += 1
            continue
        insn = ida_ua.insn_t()
        size = ida_ua.decode_insn(insn, at)
        if size <= 0 or insn.itype == 0 or at + size > end or not insns.compiled(insn):
            return None
        stops, calls = insns.stops(insn) and not conditional, ida_idp.is_call_insn(insn)
        conditional = max(conditional - 1, insns.conditional(insn))
        if insns.by_table(insn, earlier):
            if not (known := ida.tables(at)):
                tables = True
                if insns.name(insn) in ("TBB", "TBH"):  # the table comes right behind
                    return _Read(at + size, constants, True, False)
            for table, each, n in known:  # and the byte behind an odd number of them
                behind = table + -(-each * n // step) * step
                constants |= set(range(table, behind)) if ea <= table < end else set()
            far = max([far, *(x.to for x in ida.refs_from(at) if x.iscode and ea <= x.to < end)])
        if is_arm:
            for op in insn.ops:
                if op.type == ida_ua.o_mem and 0 < op.addr - at <= 0x1000:
                    pool = op.addr & ~3
                    constants |= set(range(pool, pool + max(ida_ua.get_dtype_size(op.dtype), 4)))
        next_at = at + size
        if insns.has_slot(insn):
            slot = ida_ua.insn_t()
            if (size := ida_ua.decode_insn(slot, next_at)) <= 0:
                return None
            earlier.appendleft(slot)
            next_at += size
        for to in insns.targets(insn):
            if not ida.mapped(to):
                return None
            if calls:
                continue
            if stops:
                if jump is not None:
                    exits.add(jump)
                jump = to
                if far < to < end and _back(to, ea, max(far, next_at), far >= next_at, end):
                    far = to
            elif (f := ida.func_start(to)) not in (None, to):
                if f != end or not _is_part(f):
                    return None
                part = f
            elif ea <= to < end:
                far = max(far, to)
        earlier.appendleft(insn)
        alone, at = at == ea, next_at
        if calls and not stops:
            ends = _never_returns(at, end)
            sure = sure and ends is not None
        if not stops and not (calls and ends):
            if at == end and at > far and (part or _is_part(at)):
                return _Read(at, constants, tables, False, at, sure)
            continue
        if at <= far or at in exits:
            continue
        if alone and not ida_idp.is_ret_insn(insn) and (jump is None or jump != ea and ida.func_start(jump) != jump):
            return None
        if jump is not None:
            exits.add(jump)
        return _Read(at, constants, tables, any(ida.func_start(to) not in (None, to) for to in exits), part, sure)
    return None


@functools.cache
def _code(ea: int) -> tuple[int, bool, tuple[int, ...], int]:
    """The instruction at `ea`: its size (0: none), whether nothing goes on
    from it, where it jumps to, and how many behind it are on a condition
    (`insns.conditional`)."""
    insn = ida_ua.insn_t()
    if (size := ida_ua.decode_insn(insn, ea)) <= 0:
        return 0, True, (), 0
    jumps = () if ida_idp.is_call_insn(insn) else tuple(insns.targets(insn))
    return size, insns.stops(insn), jumps, insns.conditional(insn)


@functools.cache
def _jumps(ea: int, end: int) -> tuple[list[tuple[int, bool]], int]:
    """Where the code from `ea` to where nothing goes on jumps to, and
    whether always; and where that is."""
    out, at, far, conditional = [], ea, ea, 0
    while at < end and at - ea < _LONGEST:
        size, stops, targets, more = _code(at)
        if not size:
            break
        stops = stops and not conditional
        conditional = max(conditional - 1, more)
        out += [(to, stops) for to in targets]
        if not stops:
            far = max([far, *(to for to in targets if ea <= to < end)])
        at += size
        if stops and at > far:
            break
    return out, at


def _back(to: int, start: int, known: int, on: bool, end: int) -> bool:
    """The code at `to` jumps back into the function at `start`, whose own
    is all before `known`, and (`on`) goes on there: a loop entered at its
    condition, or a part set behind the rest. Behind `known`, a jump that
    always goes may be a call of another one there, unless code runs into
    where it leads."""
    back = {(t, always) for t, always in _jumps(to, end)[0] if start < t < to}
    if any(t < known or not always for t, always in back):
        return True
    return any(on if t == known else _runs_on(t, known) for t, _ in back)


class _RunsOn:
    """Whether the code before an address goes on to it, with no end right
    before: read once, from the first `known` before it asked with."""

    def __init__(self):
        self.of: dict[int, bool] = {}

    def __call__(self, ea: int, known: int) -> bool:
        at, on = known, False
        while ea not in self.of:
            if at >= ea or not (size := _code(at)[0]):
                self.of[ea] = at == ea and on
                break
            on = not _code(at)[1] and not insns.filler(at, ea)
            at += size
        return self.of[ea]

    def cache_clear(self) -> None:
        self.of.clear()


_runs_on = _RunsOn()


def _never_returns(ea: int, end: int) -> bool | None:
    """The call before `ea` ends its function, as filler follows: not the
    linker's `nop` behind each of PowerPC's, but what is behind that, nor
    MSVC's behind some. A compiler puts filler before a loop too: that is
    the rest of the function if it gives stack back first. None: it may be."""
    if ea >= end:
        return True
    if ida_idp.ph_get_id() == insns.PPC and ida_bytes.get_dword(ea) == 0x60000000:
        ea += 4
        return not _is_part(ea) if ea >= end else ida_bytes.get_dword(ea) == 0
    if not insns.filler(ea, end):
        return False
    after = _past(ea, end, set())
    if ida_idp.ph_get_id() == insns.X86 and after % 16:
        return False
    jumps, to = _jumps(after, end)
    if not insns.nop(ea) or all(t != after for t, _ in jumps):
        return True
    return False if _takes_stack(after, to) is False else None


def _is_part(ea: int) -> bool:
    """The function at `ea` is code IDA found no start of: nothing calls it,
    no pointer refers to it, and no person said anything of it."""
    from .. import annot

    if ida.func_start(ea) != ea or ida_bytes.has_user_name(ida_bytes.get_flags(ea)) or annot.persons(ea):
        return False
    return all(x.iscode and x.type in _JUMPS for x in ida.refs_to(ea, ida_xref.XREF_NOFLOW))


def _last(ea: int) -> list:
    """The last instructions before `ea`, the last first."""
    out = []
    while len(out) <= _EARLIER and (ea := ida_bytes.prev_head(ea, 0)) != ida.BADADDR:
        insn = ida_ua.insn_t()
        if ida_bytes.is_code(ida_bytes.get_flags(ea)) and ida_ua.decode_insn(insn, ea) > 0:
            out.append(insn)
    return out


def _in_switch(ea: int) -> bool:
    """The function before `ea` ends with a jump by a table IDA doesn't have:
    the cases come next."""
    last = _last(ea)
    if last and len(last) > 1 and insns.has_slot(last[1]):
        last = last[1:]
    return bool(last) and insns.by_table(last[0], last[1:]) and not ida.tables(last[0].ea)


def _behind_call(ea: int) -> bool:
    """The instruction right before `ea` is a call."""
    last = _last(ea)[:2]
    if not last or ida_bytes.get_item_end(last[0].ea) != ea:
        return False
    return any(ida_idp.is_call_insn(i) for i in last[: 2 if len(last) > 1 and insns.has_slot(last[1]) else 1])


def _takes_stack(ea: int, end: int) -> bool | None:
    """The first instruction in [ea, end) that moves the stack pointer makes
    room, as a function does, or (False) gives some back, as a part of one
    does; None: there is none."""
    insn = ida_ua.insn_t()
    while ea < end and (size := ida_ua.decode_insn(insn, ea)) > 0:
        if (takes := insns.takes_stack(insn)) is not None:
            return takes
        ea += size
    return None


def _last_jumps_anywhere(ea: int, end: int) -> bool:
    """The code in [ea, end) ends with a jump through a register."""
    insn, last = ida_ua.insn_t(), None
    while ea < end and (size := ida_ua.decode_insn(insn, ea)) > 0:
        if insns.stops(insn):
            last = insns.anywhere(insn)
        ea += size
    return bool(last)
