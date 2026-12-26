"""The parts GCC splits off a function for its code that runs seldom, which a
symbol (`f.cold`) has IDA make a function of: whose they are, for the
`unwind` pass to give back (moved.py). In a program without symbols each is
in its function."""

import bisect
import re

import ida_frame
import ida_funcs
import ida_ida
import ida_name
import ida_xref

from .. import ida

_NAME = re.compile(r"(.+)\.cold(?:\.\d+)*(?:_\d+)?$")  # `_0`: IDA's, for the second of a name


def owners(table: list) -> dict[int, int]:
    """Each such part, and the one function whose jumps lead to it, or to
    a part that jumps to it. `table`: the unwind records, which know whose
    code IDA has in no function, or in the part. Not one that something
    calls, nor a function that is just named so (`_is_of`). Not in a
    Mach-O: Clang's `f.cold.1` is a function."""
    if ida_ida.inf_get_filetype() == ida_ida.f_MACHO:
        return {}
    named = {f: m[1] for f in ida.functions() if (m := _NAME.match(ida_name.get_name(f) or ""))}
    starts = [r.ea for r in table]

    def holds(ea: int) -> int | None:
        i = bisect.bisect_right(starts, ea) - 1
        ea = starts[i] if i >= 0 and ea < table[i].end else ea
        return ea if ea in named else ida.func_start(ea)

    by: dict[int, list[tuple[int, int | None]]] = {}  # the jumps to each, and what holds them
    for part in named:
        refs = [x for x in ida.refs_to(part, ida_xref.XREF_NOFLOW) if x.iscode]
        if refs and all(x.type in (ida_xref.fl_JN, ida_xref.fl_JF) for x in refs):
            by[part] = [(x.frm, holds(x.frm)) for x in refs]
    of: dict[int, int] = {}
    while True:  # a part's part comes after it
        found = {}
        for part in by.keys() - of.keys():
            fs = {of.get(f, f) for _, f in by[part] if f != part}
            if len(fs) == 1 and (f := fs.pop()) is not None and f not in named and _is_of(named[part], f, by[part]):
                found[part] = f
        if not found:
            return of
        of |= found


def _is_of(name: str, f: int, jumps: list[tuple[int, int | None]]) -> bool:
    """`f` is the function `name`, or a jump of it leaves with its frame
    still there, as none to another function does. A function may be named
    `cold` in a file or a module `name` (Zig's `t.cold`), and `f` may have
    another name too, the one IDA shows."""
    if _plain(ida_name.get_name(f) or "") == _plain(name):
        return True
    p = ida_funcs.get_func(f)
    return any(holder == f and ida.func_start(at) == f and ida_frame.get_spd(p, at) != 0 for at, holder in jumps)


def _plain(name: str) -> str:
    """`name` without IDA's number for the second of it, PowerPC's dot, and
    which of a class's constructors or destructors it is: two that are the
    same code have two names."""
    return re.sub(r"([CD])\d(?=E)", r"\1", re.sub(r"_\d+$", "", name.removeprefix(".")))
