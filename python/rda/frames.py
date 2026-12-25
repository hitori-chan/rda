"""A function's stack frame: read, and made anew as new bytes under the
function leave another (`patch.py`, `before.py`)."""

import re

import ida_auto
import ida_frame
import ida_funcs
import ida_idp
import ida_typeinf

FLAGS = ida_funcs.FUNC_FAR, ida_funcs.FUNC_FRAME, ida_funcs.FUNC_THUNK, ida_funcs.FUNC_LIB, ida_funcs.FUNC_OUTLINE
"""Returns to another code segment; has a frame pointer; only jumps on; a
library's; a part of others that the compiler made one."""

Variable = list[str]  # its name, and its type as `tinfo_t.serialize` has it
_PLACED = re.compile(r"(var|arg)_s?[0-9A-F]+$")  # a name IDA gives by the place


def is_idas(v: Variable) -> bool:
    """Its name says its place, and its type no more than its size."""
    name, kind, _ = v
    basic = int(kind[:2] or "0", 16) & ida_typeinf.TYPE_BASE_MASK
    return bool(_PLACED.match(name)) and basic in (ida_typeinf.BT_UNK, ida_typeinf.BT_VOID)


def _members(f: int):
    """What is in the frame. Not in a list: a member goes with this."""
    t, d = ida_typeinf.tinfo_t(), ida_typeinf.udt_type_data_t()
    if ida_frame.get_func_frame_ea(t, f) and t.get_udt_details(d):
        yield from d


def variables(f: int) -> dict[int, Variable]:
    """Those of the function at `f`, by where they are from the return
    address."""
    base, out = ida_frame.frame_off_retaddr_ea(f), {}
    for m in _members(f):
        if not m.is_special_member():
            out[m.offset // 8 - base] = variable(m)
    return out


def shown(f: int) -> dict[str, int]:
    """What each variable's name stands for in an instruction (`var_4`: -4):
    where it is from the return address, or from the saved frame pointer in
    a function that has one."""
    fi, by = ida_funcs.func_entry_info_t(), 0
    if ida_funcs.get_func_entry_info(fi, f) and fi.get_flags() & ida_funcs.FUNC_FRAME:
        by = fi.get_frregs()
    return {v[0]: at + by for at, v in variables(f).items()}


def variable(m: ida_typeinf.udm_t) -> Variable:
    kind, fields, _ = (*(m.type.serialize() or ()), None, None, None)[:3]
    return [m.name, (kind or b"").hex(), (fields or b"").hex()]


def _put(f: int, at: int, v: Variable) -> None:
    """The variable `v` at `at` in the frame, over what is there."""
    name, kind, fields = v
    t, off = ida_typeinf.tinfo_t(), at + ida_frame.frame_off_retaddr_ea(f)
    if off < 0 or not t.deserialize(None, bytes.fromhex(kind), bytes.fromhex(fields) or None):
        return
    end = off + max(t.get_size(), 1)
    there = [(m.offset // 8, (m.offset + m.size) // 8) for m in _members(f) if not m.is_retaddr()]
    for start, stop in there:  # IDA deletes those that are in a range whole
        if start < end and stop > off:
            ida_frame.delete_frame_members_ea(f, start, stop)
    ida_frame.add_frame_member_ea(f, name, off, t)


def exactly(f: int, wanted: dict[int, Variable]) -> None:
    """The variables of the function at `f` are these."""
    base, now = ida_frame.frame_off_retaddr_ea(f), variables(f)
    sizes = {m.offset // 8: m.size // 8 for m in _members(f)}
    wrong = [at for at, v in now.items() if v != wanted.get(at)]
    for at in wrong:  # all first: one may have another's name
        ida_frame.delete_frame_members_ea(f, at + base, at + base + sizes[at + base])
    for at, v in sorted(wanted.items()):
        if now.get(at) != v:
            _put(f, at, v)


def return_size(f: int) -> int:
    """The size of the return address in the frame: 0 where it has none."""
    return next((m.size // 8 for m in _members(f) if m.is_retaddr()), 0)


def make(f: int, sizes: list[int], flags: int) -> None:
    """The frame of these sizes (variables, saved registers, arguments off
    the stack, where the frame pointer is), for a function of these
    `FLAGS`, with the variables IDA finds."""
    *parts, fpd = sizes
    ida_frame.del_frame_ea(f)
    for flag in FLAGS:
        ida_funcs.set_func_flag(f, flag, bool(flags & flag))
    if any(sizes):
        ida_frame.add_frame_ea(f, *parts)
        ida_frame.update_fpd_ea(f, fpd)
    else:
        ida_frame.set_frame_size_ea(f, 0, 0, 0)
    _read(f)


def moved(f: int, old: dict[int, Variable], by: int) -> None:
    """The frame made anew where new code left the stack `by` bytes from
    where it was: IDA names no variable again in one it emptied. Someone's
    variables (of `old`) go where they are now."""
    ida_frame.del_frame_ea(f)
    _read(f)
    named(f, old, by)


def named(f: int, old: dict[int, Variable], by: int = 0) -> None:
    """The variables of `old` whose names don't say their place, that IDA
    didn't find by itself, where it has one named so."""
    new = variables(f)
    there = {name for name, *_ in new.values()}
    for at, v in old.items():
        if v[0] in there or _PLACED.match(v[0]):
            continue
        for x in (at + by, at):
            if x in new and _PLACED.match(new[x][0]):
                _put(f, x, v)
                break


def _read(f: int) -> None:
    ida_funcs.reanalyze_function_ea(f)
    ida_auto.auto_wait()
    ida_idp._processor_t.analyze_prolog(f)  # else Hex-Rays does, and a switch loses what people said there
    ida_auto.auto_wait()
    not_empty(f)


def not_empty(f: int) -> None:
    """Hex-Rays gives no C with a frame that has nothing in it."""
    if not ida_frame.get_func_frame_ea(ida_typeinf.tinfo_t(), f):
        ida_frame.del_frame_ea(f)
