"""What a patch may change around it, as facts (`before.py`): each a kind, an
address and a value. What each is now, and how it is given back."""

import itertools

import ida_allins
import ida_bytes
import ida_funcs
import ida_hexrays
import ida_ida
import ida_idp
import ida_nalt
import ida_name
import ida_netnode
import ida_offset
import ida_typeinf
import ida_ua
import ida_xref

from . import frames, ida

ITEM = "i"  # [size, type (`CODE`, …), what more it needs, a switch's cases]
FORM = "o"  # how an instruction's operands are shown, where not as the processor has them
LINE, REPEATED = "c", "r"  # comments
END = "e"  # of a function: None where none starts
TAILS = "t"  # its parts elsewhere: [[start, end]]
FLAGS = "g"  # `frames.FLAGS`
FRAME = "s"  # its sizes: variables, saved registers, arguments off the stack, where the frame pointer is
VARS = "v"  # its variables: [[where from the return address, name, type]]
SAID = "m"  # its comments: [line, repeatable]
GUESS = "p"  # the prototype it has, where Hex-Rays or IDA gave that: [type, its parameters' names, flags]
RETURNS = "n"  # 1 or 0
OF_ITEMS = ITEM, FORM, LINE, REPEATED
OF_FUNCTIONS = END, TAILS, FLAGS, FRAME, VARS, SAID, GUESS, RETURNS
BY_HEXRAYS = GUESS, RETURNS
"""What it says anew as it decompiles, also of the functions that call the one
patched, or that it calls."""

CODE, NOTHING, INSIDE = -1, -2, -3
CALLERS = 128
"""Of a patched function, how many have their guess noted."""

REACH = 0x4000
"""How far from a patch its function's code is looked through."""

TYPED = (ida_nalt.AFL_USERTI | ida_nalt.AFL_HR_GUESSED_FUNC | ida_nalt.AFL_HR_GUESSED_DATA) & 0xFFFFFFFF
"""Whose type it is."""

_MADE = 0xFF00000000000023
"""The kernel's node of where the analysis made a function: 1 by address."""

KEEP = ida_bytes.DELIT_KEEPFUNC | ida_bytes.DELIT_NOTRUNC
"""The function that starts or runs through bytes made undefined stays."""

Key = tuple[str, int]


def item(ea: int, end: int) -> list[int]:
    """What is at `ea`; where there is nothing, as far as that goes, up to
    `end`."""
    flags = ida_bytes.get_flags(ea)
    if ida_bytes.is_code(flags):
        size = ida_bytes.get_item_size(ea)
        on = ida_bytes.is_flow(ida_bytes.get_flags(ea + size))
        return [size, CODE, 0, 0 if on else _cases(ea)]
    if ida_bytes.is_data(flags):
        info, more = ida_nalt.opinfo_t(), 0
        if ida_bytes.get_opinfo(info, ea, 0, flags):
            more = info.strtype if ida_bytes.is_strlit(flags) else info.tid if ida_bytes.is_struct(flags) else 0
        return [ida_bytes.get_item_size(ea), flags & ida_bytes.DT_TYPE, more, 0]
    if ida_bytes.is_tail(flags):
        return [0, INSIDE, 0, 0]
    return [min(ida_bytes.next_head(ea, end), end) - ea, NOTHING, 0, 0]


def _cases(ea: int) -> int:
    """How many cases the switch that IDA found at `ea` has: 0 for none."""
    si = ida_nalt.get_switch_info(ea)
    return 0 if si is None or si.flags & ida_nalt.SWI_USER else si.get_jtable_size()


_OPS = [ida_bytes.get_operand_type_shift(n) for n in range(ida_ida.UA_MAXOP)]
_ANY_OP = sum(0xF << shift for shift in _OPS)
_SIGNS = ida_nalt.AFL_SIGN0 | ida_nalt.AFL_SIGN1 | ida_nalt.AFL_BNOT0 | ida_nalt.AFL_BNOT1
_IDAS = ida_bytes.FF_N_VOID, ida_bytes.FF_N_STK, ida_bytes.FF_N_CUST
"""Kinds of operand left out: none; the stack's variables, which IDA finds;
a plugin's."""


def forms(ea: int) -> list[list[int]]:
    """How the operands of the instruction, or the data, at `ea` are shown,
    where that is not by default: [which, the kind, what that needs]."""
    flags = ida_bytes.get_flags(ea)
    if ida_bytes.is_strlit(flags) or ida_bytes.is_struct(flags) or not ida_bytes.is_head(flags):
        return []
    out = [[-1, signs]] if (signs := ida_nalt.get_aflags(ea) & _SIGNS) else []
    for n, shift in enumerate(_OPS if flags & _ANY_OP else ()):
        kind = flags >> shift & 0xF
        if kind == ida_bytes.FF_N_OFF:
            ri = ida_nalt.refinfo_t()
            if ida_nalt.get_refinfo(ri, ea, n):
                out.append([n, kind, ri.flags, ri.base, ri.target, ri.tdelta])
        elif kind == ida_bytes.FF_N_ENUM:
            out.append([n, kind, *ida_bytes.get_enum_id(ea, n)])
        elif kind == ida_bytes.FF_N_STRO:
            path, delta = ida_bytes.get_stroff_path(ea, n)
            out.append([n, kind, delta, *path])
        elif kind not in _IDAS:
            out.append([n, kind])
    return out


def create(ea: int, was: list) -> None:
    """The data item that `was` (`item`) at `ea`, where nothing is now."""
    size, kind, more, _ = was
    if kind == ida_bytes.FF_STRLIT:
        ida_bytes.create_strlit(ea, size, more)
    elif kind == ida_bytes.FF_ALIGN:
        ida_bytes.create_align(ea, size, 0)
    else:
        ida_bytes.create_data(ea, kind, size, more or ida.BADADDR)


def show(ea: int, wanted: list[list[int]]) -> None:
    """What is at `ea` as `forms` had it."""
    now = forms(ea)
    if now == wanted:
        return
    for n in {n for n, *_ in now if n >= 0} - {n for n, *_ in wanted}:
        ida_bytes.clr_op_type(ea, n)
    if (signs := next((s for n, s, *_ in wanted if n < 0), 0)) != ida_nalt.get_aflags(ea) & _SIGNS:
        ida_nalt.clr_abits(ea, _SIGNS)
        ida_nalt.set_abits(ea, signs)
    for n, kind, *what in (w for w in wanted if w[0] >= 0 and w not in now):
        if kind == ida_bytes.FF_N_OFF:
            ri = ida_nalt.refinfo_t()
            ri.flags, ri.base, ri.target, ri.tdelta = what
            ida_offset.op_offset_ex(ea, n, ri)
        elif kind == ida_bytes.FF_N_ENUM:
            ida_bytes.op_enum(ea, n, *what)
        elif kind == ida_bytes.FF_N_STRO:
            insn = ida_ua.insn_t()
            ida_ua.decode_insn(insn, ea)
            ida_bytes.op_stroff(insn, n, what[1:], what[0])
        else:
            ida_bytes.set_op_type(ea, ida_bytes.get_operand_flag(kind, n), n)


def function(f: int) -> dict[str, object]:
    """The facts of the function at `f`."""
    fi = ida_funcs.func_entry_info_t()
    if not ida_funcs.get_func_entry_info(fi, f) or fi.start_ea != f:
        return dict.fromkeys(OF_FUNCTIONS)
    return {
        END: fi.end_ea,
        TAILS: [[*c] for c in ida.chunks(f)[1:]],
        FLAGS: fi.get_flags() & sum(frames.FLAGS),
        FRAME: [fi.get_frsize(), fi.get_frregs(), fi.get_argsize(), fi.get_fpd()],
        VARS: listed(frames.variables(f)),
        SAID: [ida_funcs.get_func_cmt_ea(f, rep) or "" for rep in (False, True)],
        GUESS: guess(f),
        RETURNS: int(returns(f)),
    }


def callers(f: int) -> set[int]:
    """The functions that call the one at `f`, and those that call them; and
    each that only jumps on to one of these: it has that one's prototype."""
    found, new = set(), {f}
    for left in (2, 1, 0):
        calls = set()
        while new:
            froms = (x.frm for g in new for x in ida.refs_to(g) if x.iscode)
            at = {g for frm in itertools.islice(froms, CALLERS) if (g := ida.func_start(frm)) is not None}
            at -= found | calls | {f}
            new = {g for g in at if ida_funcs.get_func_flags(g) & ida_funcs.FUNC_THUNK}
            found |= new
            calls |= at - new if left else set()
        found |= calls
        new = calls
    return found


def guess(f: int) -> list | None:
    t = ida_typeinf.tinfo_t()
    if ida_nalt.is_userti(f) or not ida_nalt.get_tinfo(t, f):
        return None
    kind, fields, _ = (*(t.serialize() or (b"",)), None, None)[:3]
    return [kind.hex(), (fields or b"").hex(), ida_nalt.get_aflags(f) & TYPED]


def returns(f: int) -> bool:
    return not ida_funcs.get_func_flags(f) & ida_funcs.FUNC_NORET


def comes_back(f: int, others: set[int]) -> bool | None:
    """Whether a path through the code of the function at `f` gets to a
    return, or on to a function that returns; None where the code doesn't
    show it (a jump whose targets IDA doesn't know). Those of `others` do."""

    def goes_on(g: int) -> bool:
        return g in others or returns(g)

    insn, seen, todo, unknown = ida_ua.insn_t(), set(), [f], False
    arm = ida_idp.ph_get_id() == ida_idp.PLFM_ARM  # IDA has CF_STOP for no instruction of its
    while todo:
        ea = todo.pop()
        if ea in seen:
            continue
        seen.add(ea)
        if len(seen) > 20000 or not ida_bytes.is_code(ida_bytes.get_flags(ea)) or not ida_ua.decode_insn(insn, ea):
            unknown = True
            continue
        after, features = ea + insn.size, insn.get_canon_feature()
        if ida_idp.is_ret_insn(insn):
            return True
        called, jumps = [], []
        for x in ida.refs_from(ea):
            if x.type in (ida_xref.fl_CN, ida_xref.fl_CF):
                called.append(x.to)
            elif x.type in (ida_xref.fl_JN, ida_xref.fl_JF):
                jumps.append(x.to)
        for to in jumps:
            g = ida.func_start(to)
            if g == to and g != f:
                if goes_on(g):
                    return True
            elif g is None or f in ida.holders(to):
                todo.append(to)
            else:
                unknown = True
        if called:
            if (
                arm
                and insn.segpref != _ALWAYS
                or all(goes_on(g) for to in called if (g := ida.func_start(to)) is not None)
            ):
                todo.append(after)
        elif ida_bytes.is_flow(ida_bytes.get_flags(after)):
            todo.append(after)
        elif not jumps:
            stops = insn.itype in _TRAPS if arm else features & ida_idp.CF_STOP
            unknown |= bool(features & ida_idp.CF_JUMP) or not stops
    return None if unknown else False


class All(set):
    def __contains__(self, _):
        return True


_ALWAYS = 14  # ARM's condition of an instruction that has none, where IDA has x86's segment
_TRAPS = (ida_allins.ARM_brk, ida_allins.ARM_bkpt, ida_allins.ARM_udf, ida_allins.ARM_und, ida_allins.ARM_hlt)


def far_no_more(functions: set[int]) -> None:
    """A function that jumped to one with a far return (x86's `retf`) in a
    patch isn't far any more either: Hex-Rays has no C of one in 64 bits.
    One is far for a far return of its own, or for one it jumps on to."""

    def far(f: int) -> bool:
        return bool(ida_funcs.get_func_flags(f) & ida_funcs.FUNC_FAR)

    def returns_far(f: int) -> bool:
        insn = ida_ua.insn_t()
        heads = (h for a, b in ida.chunks(f) for h in ida.heads(a, b))
        return any(ida_ua.decode_insn(insn, h) and insn.itype in _FAR_RETURNS for h in heads)

    def jumps(refs) -> list[tuple[int, int]]:
        return [(x.frm, x.to) for x in refs if x.type in (ida_xref.fl_JN, ida_xref.fl_JF)]

    todo, seen = [f for f in functions if ida.func_start(f) == f and not far(f)], set()
    while todo:  # those that jump on to one of these, and are far
        for g in {ida.func_start(frm) for frm, _ in jumps(ida.refs_to(todo.pop()))} - {None} - seen:
            if far(g) and not returns_far(g):
                seen.add(g)
                todo.append(g)
    heads = {g: [h for a, b in ida.chunks(g) for h in ida.heads(a, b)] for g in seen}
    on = {
        g: {ida.func_start(to) for h in hs for _, to in jumps(ida.refs_from(h))} - {None, g} for g, hs in heads.items()
    }
    while stay := {g for g in seen if any(far(to) and to not in seen for to in on[g])}:
        seen -= stay
    for g in seen:
        ida_funcs.set_func_flag(g, ida_funcs.FUNC_FAR, False)


_FAR_RETURNS = (ida_allins.NN_retf, ida_allins.NN_retfw, ida_allins.NN_retfd, ida_allins.NN_retfq)


def said_not_to(f: int) -> bool:
    """Someone's prototype says that the function at `f` doesn't return."""
    t, details = ida_typeinf.tinfo_t(), ida_typeinf.func_type_data_t()
    return ida_nalt.is_userti(f) and ida_nalt.get_tinfo(t, f) and t.get_func_details(details) and details.is_noret()


def type_returns(f: int, does: bool) -> None:
    """The prototype of the function at `f`, if no person gave it, says so
    too: Hex-Rays, or IDA for a thunk, wrote `__noreturn` in it."""
    t, details = ida_typeinf.tinfo_t(), ida_typeinf.func_type_data_t()
    if ida_nalt.is_userti(f) or not ida_nalt.get_tinfo(t, f) or not t.get_func_details(details):
        return
    if details.is_noret() == does:
        details.flags ^= ida_typeinf.FTI_NORET
        if (new := ida_typeinf.tinfo_t()).create_func(details):
            give_type(f, new, ida_nalt.get_aflags(f) & TYPED)


def guessed(f: int) -> bool:
    """The function at `f` has the prototype the decompiler gave it."""
    return bool(ida_nalt.get_aflags(f) & ida_nalt.AFL_HR_GUESSED_FUNC) and not ida_nalt.is_userti(f)


def give_guess(f: int, guess: list | None) -> None:
    ida_nalt.del_tinfo(f)
    t = ida_typeinf.tinfo_t()
    if guess is not None and t.deserialize(None, bytes.fromhex(guess[0]), bytes.fromhex(guess[1]) or None):
        give_type(f, t, guess[2])


def give_type(ea: int, t: ida_typeinf.tinfo_t, whose: int) -> None:
    """The type `t` at `ea`, with its flags of `TYPED`. `apply_tinfo` would
    write comments at a function's calls."""
    ida_nalt.set_tinfo(ea, t)
    ida_nalt.clr_abits(ea, TYPED)
    ida_nalt.set_abits(ea, whose)


def copied(f: int) -> None:
    """If IDA gave the function at `f`, which only jumps on, the prototype of
    where it jumps, that is a guess: it comes with that one's flags, so as a
    person's."""
    t, there = ida_typeinf.tinfo_t(), ida_typeinf.tinfo_t()
    if not ida_nalt.is_userti(f) or not ida_nalt.get_tinfo(t, f):
        return
    for to in {ida.thunk_target(f), ida_xref.get_first_fcref_from(f)} - {None, ida.BADADDR, f}:
        if ida_nalt.get_tinfo(there, to) and there.equals_to(t):
            give_type(f, t, ida_nalt.AFL_HR_GUESSED_FUNC)


def by_name(f: int) -> None:
    """The function at `f` has the prototype its name says (a C++ method's
    `this` and parameters), or none."""
    ida_nalt.del_tinfo(f)
    t, name = ida_typeinf.tinfo_t(), ida_name.get_name(f)
    if not ida_name.demangle_name(name, 0) and name.lstrip("_") not in ("main", "wmain", "WinMain", "wWinMain"):
        return  # IDA would guess from the stack
    if ida_typeinf.guess_tinfo(t, f) == ida_typeinf.GUESS_FUNC_OK:
        give_type(f, t, 0)


def undefine(ea: int, size: int) -> None:
    """The bytes at `ea` made undefined. What IDA named and typed there by
    itself (`main`) would go with them."""
    called, types = [], []
    for b in range(ea, ea + size):
        flags, t = ida_bytes.get_flags(b), ida_typeinf.tinfo_t()
        if ida_bytes.has_name(flags) and ida_bytes.has_auto_name(flags):
            called.append((b, ida_name.get_name(b)))
        if ida_bytes.is_head(flags) and ida_nalt.get_tinfo(t, b):
            types.append((b, t, ida_nalt.get_aflags(b) & TYPED))
    ida_bytes.del_items(ea, KEEP, size)
    for b, name in called:
        if ida_name.get_name(b) != name:
            ida_name.set_name(b, name, ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_AUTO)
    for b, t, of in types:
        if not ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), b):
            give_type(b, t, of)


def value(key: Key, before: object) -> object:
    """The fact's value as it is; `before`: an earlier one, for its size."""
    kind, ea = key
    if kind == ITEM:
        return item(ea, ea + before[0])
    if kind == FORM:
        return forms(ea)
    if kind in (LINE, REPEATED):
        inside = ida_bytes.is_tail(ida_bytes.get_flags(ea))  # IDA gives the instruction's there
        return None if inside else ida_bytes.get_cmt(ea, kind == REPEATED)
    if kind == GUESS:
        return guess(ea)
    if kind == RETURNS:
        return int(returns(ea)) if ida.func_start(ea) == ea else None
    return function(ea)[kind]


def same(kind: str, one: object, other: object) -> bool:
    """How far there is nothing says more of what is behind."""
    return one == other or kind == ITEM and one[1] == other[1] == NOTHING


def variables(before: list | None, since: list | None, now: list | None) -> list | None:
    """A function's, but for the patch: those of `before`, with what someone
    did to one since. One that IDA put there `patchnotes.now` has its name by its
    place, and no type."""
    if before is None or now is None:
        return before
    was, left, found = ({at: v for at, *v in x or ()} for x in (before, since, now))
    persons = {at for at, v in found.items() if v != left.get(at) and not frames.is_idas(v)}
    return listed(was | {at: found[at] for at in persons})


def in_c(f: int) -> list[tuple]:
    """What people said in the C of the function at `f`: [what saves it, it]."""
    if not ida_hexrays.init_hexrays_plugin():
        return []
    out, lvars = [], ida_hexrays.lvar_uservec_t()
    if ida_hexrays.restore_user_lvar_settings(lvars, f) and (not lvars.lvvec.empty() or lvars.lmaps.size()):
        out.append((ida_hexrays.save_user_lvar_settings, lvars))
    for what in ("cmts", "numforms", "iflags", "unions", "labels"):
        if (said := getattr(ida_hexrays, f"restore_user_{what}")(f)) is not None and said.size():
            out.append((getattr(ida_hexrays, f"save_user_{what}"), said))
    return out


def say_in_c(f: int, said: list[tuple]) -> None:
    for save, what in said:
        save(f, what)


def known(f: int) -> bool:
    """Someone, or the file, said something of the function at `f`."""
    known = ida_bytes.has_name(ida_bytes.get_flags(f)) or ida_nalt.is_userti(f)
    return known or any(ida_funcs.get_func_cmt_ea(f, rep) for rep in (False, True)) or bool(in_c(f))


def unmake(f: int) -> None:
    """The function that the analysis made at `f` goes, as if there had been
    none: it would make none there a second time, for the same patch."""
    ida_funcs.del_func(f)
    ida_netnode.netnode(_MADE).altdel(f)


def tails(f: int, tails: list[list[int]]) -> None:
    """The function at `f` has these parts elsewhere, and no others. IDA may
    make a smaller one of what is left of one that goes."""
    for _ in range(16):
        if not (others := [c for c in ida.chunks(f)[1:] if [*c] not in tails]):
            break
        ida_funcs.remove_func_tail_ea(f, others[0][0])
    there = ida.chunks(f)
    for start, end in tails:
        if (start, end) not in there:
            ida_funcs.append_func_tail_ea(f, start, end)


def listed(variables: dict[int, frames.Variable | None]) -> list[list]:
    """As `VARS` has them."""
    return [[at, *v] for at, v in sorted(variables.items()) if v is not None]
