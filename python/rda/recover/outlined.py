"""Code a compiler outlined: the `outlined` pass, on AArch64.

LLVM (`-Oz`, Apple's `-Os`) moves instructions that several functions have
alike into one of its own (`OUTLINED_FUNCTION_12`), which works on their
registers and their stack: it leaves a value in `x9`, or saves their `x19`.
Hex-Rays puts such code back into the C of those that call it, where IDA says
it is outlined; IDA does by that name alone. Without it their C is wrong: it
lacks what the part does, has parameters nobody passes, or there is none.

A part is known by what no whole function does (`proof.sign`), or stands among
those that are (`proof.among`): a compiler puts them behind a file's functions.
One that saves the registers of a function moves its stack, which IDA counts
from the instructions: it is told so where that one is called (`_stack`).
"""

import json
import re

import ida_auto
import ida_bytes
import ida_frame
import ida_funcs
import ida_nalt
import ida_xref

from .. import frames, ida, names
from . import a64, flow, proof

_NAME = re.compile(r"_?OUTLINED_FUNCTION_(\d|PROLOG_|EPILOG_)")
_LONGEST = 256  # bytes of a part: they are short
_BTI = 0xD503245F, 0xD50324DF  # `bti c`, `bti jc`: something may point here
_CHECK = [0xCA1E07D0, 0xB6F00050, 0xD4388E20]  # eor x16, x30, x30, lsl #1; tbz x16, #62, #8; brk #0xc471
_CALLS = {ida_xref.fl_CN, ida_xref.fl_CF}
_BLOB = "O"  # in the passes' node: the functions this one marked


def run() -> dict:
    """The parts, marked; and what IDA then has to know of their callers."""
    from .. import decomp, golang, recover, variadic

    if not flow.arm64() or golang.is_go():
        return {}
    found = parts()
    every = {f for f in found if not _around(f, found)}
    was = {f for f in ida.functions() if ida.func_flags(f) & ida_funcs.FUNC_OUTLINE}
    ours = _marked(was)
    wrong = every - was | (found | ours) & was - every
    for f in wrong:
        ida_funcs.set_func_flag(f, ida_funcs.FUNC_OUTLINE, f in every)
    if now := sorted(every & ours | every - was):
        recover.node().setblob(json.dumps(now).encode(), 0, _BLOB)
    else:
        recover.node().delblob(0, _BLOB)
    if anew := len(wrong) + _stack(every):
        decomp.forget()
        variadic.forget_guesses([*found | wrong])
    return {"outlined": len(every), "outlined_anew": anew} if every or wrong else {}


def _marked(was: set[int]) -> set[int]:
    """Which of those marked the pass itself did, not IDA by their names nor a
    person. A database may be from before it kept them."""
    from .. import recover

    if blob := recover.node().getblob(0, _BLOB):
        return was & set(json.loads(blob))
    return {f for f in was if not _named(f)} if "outlined" in recover.recorded().get("passes", {}) else set()


def note(f: int) -> str | None:
    """What the C of `f` alone doesn't say."""
    if not ida.func_flags(f) & ida_funcs.FUNC_OUTLINE:
        return None
    return (
        f"{names.qualified(f)} is code the compiler outlined, on the registers and the stack of the functions that "
        f"call it: their C has it in place, this has little of it, and `rda dis {names.qualified(f)}` all"
    )


def parts() -> set[int]:
    """The functions that are such a part."""
    code = {f: _named(f) or _code(f) for f in ida.functions()}
    whole, first = proof.sample([f for f, c in code.items() if c is None])
    # nothing refers to what handles an exception, which IDA has as functions: it goes on in another's registers
    own = proof.carried([_words(f, first) for f in whole if any(True for _ in ida.refs_to(f))]) | _swift()
    maybe = {f for f, c in code.items() if c}

    def sign(f: int, c: list[int] | bool | None) -> int | None:
        if isinstance(c, list):
            return proof.sign(c, own, _target((ida.func_end(f) or f) - 4) in maybe)
        return proof.PROVED if c else None

    return proof.among([(f, sign(f, c)) for f, c in code.items()])


def _named(f: int) -> bool | None:
    """The compiler's name for one is there. IDA knows a Mach-O's by it."""
    return ida_bytes.has_user_name(ida_bytes.get_flags(f)) and bool(_NAME.match(names.raw(f))) or None


def _code(f: int) -> list[int] | None:
    """The instructions of `f`, if it may be one: code without a jump in it,
    that has no name but one given since it was marked, and that others call
    or jump to, but nothing points at. One may be enough: a linker drops the
    others that nothing uses. But a call of what comes next is a place in a
    function (`bl .+4`). It is without the check of the return address that
    arm64e has before a last jump."""
    end, flags = ida.func_end(f), ida.func_flags(f)
    if end is None or not 8 <= end - f <= _LONGEST or len(code := _words(f, (end - f) // 4)) * 4 != end - f:
        return None
    if code[-4:-1] == _CHECK:
        del code[-4:-1]
    if not a64.leaves(code[-1]) or code[0] in _BTI or ida_nalt.is_userti(f) or len(ida.chunks(f)) > 1:
        return None
    if any(a64.leaves(w) or a64.branches(w) or a64.uses(w) is None and not a64.calls(w) for w in code[:-1]):
        return None
    if ida_bytes.has_user_name(ida_bytes.get_flags(f)) and not flags & ida_funcs.FUNC_OUTLINE:
        return None
    at = {x.frm: _target(x.frm) if x.iscode else None for x in ida.refs_to(f)}
    inside = f - 4 in at and a64.calls(ida_bytes.get_dword(f - 4))
    return code if set(at.values()) == {f} and not inside else None


def _words(ea: int, count: int) -> list[int]:
    code = ida.read(ea, count * 4) or b""
    return [int.from_bytes(code[i : i + 4], "little") for i in range(0, len(code) - 3, 4)]


def _target(ea: int) -> int | None:
    """Where a `b` or `bl` goes."""
    far = a64.jump(ida_bytes.get_dword(ea))
    return None if far is None else ea + far & (1 << 64) - 1


def _swift() -> int:
    """The registers in which Swift's functions get or return something:
    `self`, the error and the context."""
    return a64.bits(20, 21, 22) if any("swift5_" in ida.section(si) for si in ida.segments()) else 0


def _around(f: int, found: set[int]) -> bool:
    """It ends with a jump Hex-Rays has no right C for once it is put back:
    into a function that calls it, which calls itself, there is none; and one
    to where IDA has no function (another file's, of a Mach-O object) reads
    as a return, and the rest of the caller is gone."""
    to, seen = f, set()
    while to in found and to not in seen:
        seen.add(to)
        end = ida.func_end(to)
        to = _target(end - 4) if end else None
    callers, todo = set(), [f]
    while todo:
        for x in ida.refs_to(todo.pop()):
            if (c := ida.func_start(x.frm)) is not None and c not in callers:
                callers.add(c)
                if c in found:
                    todo.append(c)
    return to is not None and ida.func_start(to) in {*callers, None}


# -- the stack of those that call them ---------------------------------------


def _stack(marked: set[int]) -> int:
    """Where a part that moves the stack is called, IDA is told by how much:
    how many functions had it wrong."""
    by: dict[int, int] = {}  # a part → how far it moves it
    for _ in range(8):  # one may call another
        was = dict(by)
        for f in marked:
            end = ida.func_end(f)
            at = _depths(f, by)
            if end is not None and end - 4 in at and (n := at[end - 4] + by.get(_target(end - 4), 0)):
                by[f] = n
        if by == was:
            break
    sites = [(x.frm, n) for f, n in by.items() for x in ida.refs_to(f) if x.iscode and x.type in _CALLS]
    callers = {f for at, _ in sites if (f := ida.func_start(at)) is not None}.difference(marked)
    return sum(_tell(f, by) for f in sorted(callers))


def _tell(f: int, by: dict[int, int]) -> bool:
    """IDA has the stack of `f` as the parts it calls leave it. Whether it
    hadn't. IDA works out where the stack is where a jump leads anew each
    time it reads the code, but not where it was told; so it is, at each."""
    want = {ea: at for ea, at in _depths(f, by).items() if ida_bytes.is_head(ida_bytes.get_flags(ea))}
    if all(ida_frame.get_func_spd(f, ea) == at for ea, at in want.items()):
        return False
    starts: set[int] = set()
    for ea in want:
        w = ida_bytes.get_dword(ea)
        starts |= {to for to in _next(ea, w) if to != ea + 4 or a64.branches(w)}
    variables = frames.variables(f)
    moved = min(by.get(_target(ea), 0) for ea in want)
    for _ in range(8):  # what lies behind a return is told once that is
        for ea in sorted(want):
            now = ida_frame.get_func_spd(f, ea)
            if ea != f and (now != want[ea] or ea in starts):
                ida_frame.add_user_stkpnt(ea, ida_frame.get_func_sp_delta(f, ea) + want[ea] - now)
        ida_auto.auto_wait()
        if all(ida_frame.get_func_spd(f, ea) == at for ea, at in want.items()):
            break
    frames.moved(f, variables, moved)
    return True


def _depths(f: int, by: dict[int, int]) -> dict[int, int]:
    """Where the stack pointer is at each instruction of `f`, from where it
    was on entry, with what the parts it calls (`by`) add."""
    code = [(s, e, ida.read(s, e - s) or b"") for s, e in ida.chunks(f)]
    out, todo, frame = {f: 0}, [f], None
    while todo:
        ea = todo.pop()
        part = next(((s, b) for s, e, b in code if s <= ea < e), None)
        if part is None or len(part[1]) < ea - part[0] + 4:
            out.pop(ea)
            continue
        w = int.from_bytes(part[1][ea - part[0] :][:4], "little")
        sp, n = out[ea], a64.moves(w)
        if w & 0xFFC003FF == 0x910003FD:  # add x29, sp, #n
            frame = sp + (w >> 10 & 0xFFF)
        if n is None:
            n = 0
            if w & 0xBF8003FF == 0x910003BF and frame is not None:  # add or sub sp, x29, #n
                n = frame + (-1 if w >> 30 & 1 else 1) * (w >> 10 & 0xFFF) - sp
        elif a64.calls(w):
            n = by.get(_target(ea), 0)
        for to in _next(ea, w):
            if to not in out:
                out[to] = sp + n
                todo.append(to)
    return out


def _next(ea: int, w: int) -> list[int]:
    """Where it goes on from the instruction."""
    if w >> 26 == 0b000101:
        return [_target(ea)]
    if a64.leaves(w):  # a switch's
        return [x.to for x in ida.refs_from(ea) if x.iscode] if w >> 21 & 7 == 0 else []
    flags = ida_bytes.get_flags(ea + 4)
    out = [ea + 4] if ida_bytes.is_flow(flags) or ida_bytes.is_tail(flags) else []  # a tail: `adrl` is two
    if w >> 24 == 0x54 or w >> 25 & 0x3F == 0b011010:
        out.append(ea + a64.signed(w >> 5 & 0x7FFFF, 19) * 4)
    elif w >> 25 & 0x3F == 0b011011:
        out.append(ea + a64.signed(w >> 5 & 0x3FFF, 14) * 4)
    return out
