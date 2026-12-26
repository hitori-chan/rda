"""Functions IDA left out, or ran together.

- `at_symbols`: at the symbols still on code outside any function (switch
  labels `def_`, `jpt_` excluded).
- `at_prologues`: at the PACIBSPs that open code no function holds.
- `split`: a function holding a call's target past its entry (IDA took a
  branch to code it hadn't made a function yet for a jump of its own, and the
  code between) is made again as the functions its code is."""

import bisect

import ida_auto
import ida_bytes
import ida_funcs
import ida_name

from .. import ida
from . import flow


def at_symbols() -> dict:
    from .. import annot

    made = 0
    # the names once, not once per segment: a dyld shared cache's database
    # names a million selectors
    named = sorted(
        ida_name.get_nlist_ea(i)
        for i in range(ida_name.get_nlist_size())
        if not ida_name.get_nlist_name(i).startswith(("def_", "jpt_"))
    )
    for si in flow.code_segments():
        starts = sorted(ida.functions(si.start_ea, si.end_ea))
        syms = named[bisect.bisect_left(named, si.start_ea) : bisect.bisect_left(named, si.end_ea)]
        for ea in syms:
            if ida.func_start(ea) is not None or not ida_bytes.is_code(ida_bytes.get_flags(ea)) or annot.removed(ea):
                continue
            if ida_funcs.add_func(ea):
                made += 1
                continue
            i = bisect.bisect_right(starts, ea)
            j = bisect.bisect_right(syms, ea)
            end = min(starts[i] if i < len(starts) else si.end_ea, syms[j] if j < len(syms) else si.end_ea)
            if ida_funcs.add_func(ea, end):
                made += 1
    ida_auto.auto_wait()
    return {"functions_made": made}


_PACIBSP = bytes.fromhex("7f2303d5")


def at_prologues() -> dict:
    """A function at each PACIBSP in code no function holds that nothing
    runs into: arm64e code opens a function with it, and IDA's analysis
    leaves some out (iBoot's system call dispatcher, 15 KB). Not in a cache:
    its images' functions are named, and it found none in the ones measured,
    while one made would run four passes again over the whole cache."""
    if not flow.arm64() or ida.is_cache():
        return {}
    from .. import funcs

    found = []
    for si in flow.code_segments():
        ea, end = (si.start_ea + 3) & ~3, si.end_ea
        while ea + 4 <= end:
            n = min(flow.READ, (end - ea) & ~3)
            b = ida_bytes.get_bytes(ea, n) or b""
            i = b.find(_PACIBSP)
            while i >= 0:
                f = ida_bytes.get_flags(ea + i)
                if not i & 3 and ida_bytes.is_code(f) and not ida_bytes.is_flow(f) and ida.func_start(ea + i) is None:
                    found.append(ea + i)
                i = b.find(_PACIBSP, i + 1)
            ea += n
    refused = funcs.make(found)
    ida_auto.auto_wait()
    return {"functions_at_prologues": len(found) - len(refused)}


def split() -> dict:
    """The functions IDA ran together (`funcs.inside`, calls only: a
    public symbol inside a function may be a second entry), each made
    again as the functions its code is (`funcs.split`), but for one a
    person gave its bounds, or whose C they worked on."""
    from .. import annot, fmt, funcs

    held = [f for f in ida.functions() if not ida.foreign(f) and funcs.inside(f, symbols=False)]
    held = [f for f in held if not annot.persons(f, kept=True)]
    split, made, refused = 0, 0, []
    for f in held:
        h = funcs.inside(f, symbols=False) if ida.func_start(f) == f else []
        if not h:  # a piece of one split before
            continue
        split += 1
        ok, no = funcs.split(f, h)
        made += len(ok)
        refused += no  # code no function holds (`fn gaps`)
    out = {"functions_split": split, "functions_made_of_them": made}
    if refused:
        out["functions_refused"] = [fmt.addr(ea) for ea in refused[:8]]
    return out
