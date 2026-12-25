"""What was there before a patch, for `patch rm` to bring back.

New bytes change more than themselves: items around them, how operands are
shown, comments, a function's end, parts and frame, which functions return.
Each such thing is a *fact*: its kind, its address, its value. IDA tells of
each change before it makes it, so as a patch is made (`Before`) each fact is
taken down at its first. What isn't as it was in the end is noted, with its
value before all patches and its value since. `patch rm` gives back the first
where the second is still there: what is neither, someone changed since, and
it stays. With other patches left, what still isn't as it was stays noted,
for one of them.

What Hex-Rays or IDA reads into a patched function later, and into those
that call it, is noted by itself (`_Later`): any `patch rm` gives it back,
and with another patch left Hex-Rays says it again.

The notes are in the journal's netnode (`patch.py`)."""

import bisect
import contextlib
import itertools
import json
import secrets

import ida_allins
import ida_auto
import ida_bytes
import ida_frame
import ida_funcs
import ida_hexrays
import ida_ida
import ida_idp
import ida_nalt
import ida_name
import ida_netnode
import ida_offset
import ida_regfinder
import ida_typeinf
import ida_ua
import ida_xref

from . import annot, ctx, fmt, frames, ida, names, origin
from .edit import peoples

NODE = "$ rda patches"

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


# -- the notes ----------------------------------------------------------------

Note = list  # [before all patches, since, whether a person's]
_LAST, _STATE = 0, 1  # of a count: the last id; what `_Notes` has
_OLD_END = "E"  # 0.56's: where a function ended before a patch


class _Notes:
    """The notes of each patch, or of each function, by its address, kept in
    memory while the database has them: an undo may change them. Tags in the
    netnode: `ids` has where the notes of an address are; `notes` them, at
    that << 24; `count`."""

    def __init__(self, ids: str, notes: str, count: str):
        self.tags = ids, notes, count
        self.of: dict[int, dict[Key, Note]] = {}
        self.at: dict[Key, int] = {}
        self.spans: dict[int, list[tuple[int, int]]] = {}  # of the items that were there: [start, end)
        self.items: list[tuple[int, int]] = []  # these, in order
        self.state = 0

    def read(self) -> None:
        n, (ids, blobs, count) = ida.node(NODE), self.tags
        state = n.altval(_STATE, count) if n is not None else 0
        if state == self.state and state:
            return
        self.of, self.at, self.spans, self.state = {}, {}, {}, state
        patch = n.altfirst(ids) if state else ida.BADADDR
        while patch != ida.BADADDR:
            found = json.loads(n.getblob(n.altval(patch, ids) << 24, blobs) or b"{}")
            self._hold(patch, {(k[0], int(k[1:], 16)): note for k, note in found.items()})
            patch = n.altnext(patch, ids)
        self.items = sorted(itertools.chain(*self.spans.values()))

    def _hold(self, patch: int, notes: dict[Key, Note]) -> None:
        for key in self.of.pop(patch, {}):
            if self.at.get(key) == patch:
                del self.at[key]
        if notes:
            self.of[patch] = notes
            self.at |= dict.fromkeys(notes, patch)
        self.spans[patch] = [(ea, ea + note[0][0]) for (kind, ea), note in notes.items() if kind == ITEM]

    def inside(self, ea: int) -> int | None:
        """Where an item started that `ea` was in before all patches, of the
        noted ones."""
        i = bisect.bisect_right(self.items, (ea, ida.BADADDR))
        return self.items[i - 1][0] if i and self.items[i - 1][1] > ea else None

    def get(self, key: Key) -> Note | None:
        return self.of[self.at[key]][key] if key in self.at else None

    def write(self, new: dict[int, dict[Key, Note]]) -> None:
        """These are the notes of these patches: a patch without any goes."""
        n, (ids, blobs, count) = ida.node(NODE, create=True), self.tags
        for patch, notes in new.items():
            if notes == self.of.get(patch, {}):
                continue
            where = n.altval(patch, ids)
            if where:
                n.delblob(where << 24, blobs)
            if notes:
                if not where:
                    where = n.altval(_LAST, count) + 1
                    n.altset(_LAST, where, count)
                    n.altset(patch, where, ids)
                text = json.dumps({f"{kind}{ea:x}": note for (kind, ea), note in notes.items()}, ensure_ascii=False)
                n.setblob(text.encode(), where << 24, blobs)
            elif where:
                n.altdel(patch, ids)
            self._hold(patch, notes)
        self.state = secrets.randbits(62) + 1  # no count: an undo and another patch come to the same
        n.altset(_STATE, self.state, count)
        self.items = sorted(itertools.chain(*self.spans.values()))


_notes = _Notes("I", "N", "K")
_later = _Notes("L", "M", "Q")  # by function: `_Later`


# -- the facts ----------------------------------------------------------------


def _within(ea: int) -> bool:
    """Before all patches `ea` was in the middle of an item, one of those noted."""
    return any((start := notes.inside(ea)) is not None and start < ea for notes in (_notes, _later))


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


def _create(ea: int, was: list) -> None:
    """The data item that `was` (`item`) at `ea`, where nothing is now."""
    size, kind, more, _ = was
    if kind == ida_bytes.FF_STRLIT:
        ida_bytes.create_strlit(ea, size, more)
    elif kind == ida_bytes.FF_ALIGN:
        ida_bytes.create_align(ea, size, 0)
    else:
        ida_bytes.create_data(ea, kind, size, more or ida.BADADDR)


def _show(ea: int, wanted: list[list[int]]) -> None:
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
        VARS: _listed(frames.variables(f)),
        SAID: [ida_funcs.get_func_cmt_ea(f, rep) or "" for rep in (False, True)],
        GUESS: _guess(f),
        RETURNS: int(returns(f)),
    }


def _callers(f: int) -> set[int]:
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


def _guess(f: int) -> list | None:
    t = ida_typeinf.tinfo_t()
    if ida_nalt.is_userti(f) or not ida_nalt.get_tinfo(t, f):
        return None
    kind, fields, _ = (*(t.serialize() or (b"",)), None, None)[:3]
    return [kind.hex(), (fields or b"").hex(), ida_nalt.get_aflags(f) & TYPED]


def returns(f: int) -> bool:
    return not ida_funcs.get_func_flags(f) & ida_funcs.FUNC_NORET


def _comes_back(f: int, others: set[int]) -> bool | None:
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


class _All(set):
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


def _said_not_to(f: int) -> bool:
    """Someone's prototype says that the function at `f` doesn't return."""
    t, details = ida_typeinf.tinfo_t(), ida_typeinf.func_type_data_t()
    return ida_nalt.is_userti(f) and ida_nalt.get_tinfo(t, f) and t.get_func_details(details) and details.is_noret()


def _type_returns(f: int, does: bool) -> None:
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


def _give_guess(f: int, guess: list | None) -> None:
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


def _first(seen: list[tuple[int, int]], ea: int, end: int) -> list[tuple[int, int]]:
    """The parts of [ea, end) that are in none of `seen`, sorted; now they
    are."""
    i = bisect.bisect_right(seen, (ea, ida.BADADDR))
    i -= bool(i and seen[i - 1][1] > ea)
    parts, at, j = [], ea, i
    while j < len(seen) and seen[j][0] < end:
        if at < seen[j][0]:
            parts.append((at, seen[j][0]))
        at, j = max(at, seen[j][1]), j + 1
    if at < end:
        parts.append((at, end))
    if parts:
        seen[i:j] = sorted((*seen[i:j], *parts))
    return parts


# -- one patch made, or taken back --------------------------------------------


class Before(ida_idp.IDB_Hooks):
    """What changes around the patch at [start, end) as it is made, or taken
    back (`back`), as it was. `near`: the functions at it; `patches`: those
    there are now. `sure`: the patch taken back is one that has notes (0.56's
    have none)."""

    def __init__(self, start: int, end: int, near: set[int], patches: list[tuple[int, int]], back: bool, sure: bool):
        super().__init__()
        self.start, self.end, self.back, self.sure = start, end, back, sure
        self.near, self.patches = near, patches
        self.moved = {}  # a function's start while its first instruction is made anew: its own
        self.dropped = set()  # functions
        self.facts: dict[Key, object] = {}
        self.persons: set[Key] = set()  # comments that went (`whose`)
        self.seen: list[tuple[int, int]] = []  # what was undone or made: [start, end)
        self.undone = _Undone(self)
        _notes.read()
        _later.read()
        for f in near:
            self._see_function(f)
        self._see_switches()
        others = {g for f in near for g in _callers(f)} | self._called() - near
        self.facts |= {(GUESS, g): _guess(g) for g in others}
        self._old_ends()
        self.taken: dict[Key, Note] = {}  # the notes of the patch that goes
        for notes in _later.of.values() if back else ():
            self.taken |= notes
        self.went = [patch for patch in _notes.of if start <= patch < end] if back else []
        for patch in self.went:
            self.taken |= _notes.of[patch]
        self.still = {key: _still(key, note, value(key, note[0])) for key, note in self.taken.items()}
        self.given: set[Key] = set()  # of `BY_HEXRAYS`, back as before the patch
        self.kept: set[Key] = set()  # of `RETURNS`, not back

    # what IDA does

    def __enter__(self):
        self.hook()
        self.undone.hook()

    def __exit__(self, *_):
        self.unhook()
        self.undone.unhook()

    def _new(self, ea: int, size: int) -> list[tuple[int, int]]:
        """The parts of [ea, ea + size) that nothing was undone or made in
        yet; now it is."""
        end = ea + size
        for start, _ in _notes.items[bisect.bisect_left(_notes.items, (ea,)) :]:  # what isn't as it was there
            if start >= end:
                break
            for key in ((kind, start) for kind in OF_ITEMS):
                if (note := _notes.get(key)) is not None:
                    self.facts.setdefault(key, value(key, note[0]))
        return _first(self.seen, ea, end)

    def see(self, ea: int) -> None:
        """The item at `ea` is about to go."""
        size = ida_bytes.get_item_size(ea)
        if not (parts := self._new(ea, size)) or parts[0][0] != ea:
            return  # one that was made meanwhile
        self.facts.setdefault((ITEM, ea), item(ea, ea + size))
        self.facts.setdefault((FORM, ea), forms(ea))
        for kind in (LINE, REPEATED):
            self._see_comment(kind, ea)

    def _see_comment(self, kind: str, ea: int) -> None:
        if (kind, ea) not in self.facts:
            self.facts[kind, ea] = ida_bytes.get_cmt(ea, kind == REPEATED)

    def make_code(self, insn):
        return self.make_data(insn.ea, 0, 0, insn.size)

    def make_data(self, ea, flags, tid, size):
        for start, end in self._new(ea, size):  # what was there in the rest is known
            self.facts.setdefault((ITEM, start), [end - start, NOTHING, 0, 0])
        return 0

    def changing_cmt(self, ea, repeatable, new):
        if not ida_bytes.is_tail(ida_bytes.get_flags(ea)):
            self._see_comment(REPEATED if repeatable else LINE, ea)
        return 0

    def changing_op_type(self, ea, n, info):
        if (FORM, ea) not in self.facts:
            self.facts[FORM, ea] = forms(ea)
        return 0

    def function_added(self, f):
        self.facts.setdefault((END, f), None)
        return 0

    def deleting_function(self, f):
        f = self.moved.get(f, f)
        self.dropped.add(f)
        self._see_function(f)
        return 0

    def set_function_end(self, chunk, end):
        for f in ida.holders(chunk.start_ea):
            self._see_function(f)
        return 0

    def set_function_start(self, chunk, start):
        self._see_function(chunk.start_ea)
        if start not in self.moved:
            self.facts.setdefault((END, start), None)
        return 0

    def deleting_function_tail(self, f, tail):
        self._see_function(f)
        return 0

    def function_tail_appended(self, f, tail):
        if self._see_function(f):
            self.facts[TAILS, f] = [c for c in self.facts[TAILS, f] if c[0] != tail.start_ea]
        return 0

    def function_noret_changed(self, f):
        self.facts.setdefault((RETURNS, f), int(not returns(f)))
        return 0

    # what is there

    def _parts(self) -> list[tuple[int, int]]:
        """Of the functions at the patch, what is near it."""
        lo, hi = self.start - REACH, self.end + REACH
        parts = (c for f in self.near if ida.func_start(f) == f for c in ida.chunks(f))
        return [(max(start, lo), min(end, hi)) for start, end in parts if start < hi and end > lo]

    def _see_switches(self) -> None:
        """Of these IDA doesn't tell."""
        for start, end in self._parts():
            for ea in ida.heads(start, end):
                if ida_bytes.is_code(ida_bytes.get_flags(ea)) and (here := item(ea, end))[3]:
                    self.facts[ITEM, ea] = here

    def _called(self) -> set[int]:
        """The functions that those at the patch call."""
        to = {ida_xref.get_first_fcref_from(ea) for part in self._parts() for ea in ida.heads(*part)}
        return {f for f in to - {ida.BADADDR} if ida.func_start(f) == f}

    def _see_function(self, f: int) -> bool:
        """The function at `f` is about to change. Whether it is the first
        time."""
        if (END, f) in self.facts or ida.func_start(f) != f or f in self.moved:
            return False
        self.facts = {(kind, f): v for kind, v in function(f).items()} | self.facts
        return True

    def _old_ends(self) -> None:
        """0.56's notes of where a function ended, as this version's."""
        n, new = ida.node(NODE, create=True), {}
        for f in self.near:
            if was := n.altval(f, _OLD_END):
                n.altdel(f, _OLD_END)
                patch, now = self.start if self.back else self._nearest(f), self.facts[END, f]
                if patch is not None and now is not None and (END, f) not in _notes.at:
                    new.setdefault(patch, dict(_notes.of.get(patch, {})))[END, f] = [was, now, 0]
        _notes.write(new)

    def _nearest(self, ea: int) -> int | None:
        return min((at for at, _ in self.patches), key=lambda at: abs(at - ea), default=None)

    def wanted(self, key: Key) -> object:
        """What the patch that goes leaves: what was there before it, if it
        changed that and no one has since, or else what is there."""
        if key[0] == VARS and key in self.taken:
            return _variables(*self.taken[key][:2], self.facts.get(key))
        return self.taken[key][0] if key in self.taken and self.still[key] else self.facts.get(key)

    def whose(self) -> None:
        """Which of the comments that went a person wrote: before the
        analysis ends, as origin.py has them as gone then."""
        kinds = {LINE: "line", REPEATED: "repeatable"}
        went = [
            (key, text) for key, text in self.facts.items() if key[0] in kinds and text and value(key, None) != text
        ]
        for ea, kind, _ in peoples([(ea, kinds[kind], text) for (kind, ea), text in went]):
            self.persons.add((LINE if kind == "line" else REPEATED, ea))

    # what `patch rm` gives back, in order

    def items(self, was: set[int]) -> list[tuple[int, int]]:
        """The data that was there, first of all: IDA finds a switch's cases
        in its table. The code to read again outside of the patch, with its
        end; `was` gets the bytes that were code."""
        code = []
        for (kind, f), (before, *_) in self.taken.items():
            if kind == END and before is None and self.still[kind, f] and not _known(f):
                _unmake(f)
        items = {ea: note[0] for (kind, ea), note in self.taken.items() if kind == ITEM}
        for ea, (size, kind, *_) in items.items():
            inside = self.start <= ea < self.end
            if kind == CODE and inside:  # the patch's bytes are read as code again
                for h in ida.heads(ea, ea + size):
                    if ida_bytes.is_data(ida_bytes.get_flags(h)):
                        undefine(h, ida_bytes.get_item_size(h))
            elif inside or self.still[ITEM, ea]:
                for f in ida.functions(ea, ea + size) if kind != CODE else ():  # as Hex-Rays read the patch's code
                    if not _known(f):
                        _unmake(f)
                undefine(ea, size)
            else:
                continue
            if kind == CODE:
                was.update(range(ea, ea + size))
                if not inside:
                    code.append((ea, ea + size))
        for ea, was_there in items.items():
            if was_there[1] >= 0 and (self.start <= ea < self.end or self.still[ITEM, ea]):
                _create(ea, was_there)
        return code

    def data_again(self) -> None:
        """The data that IDA's analysis changed again since `items`: what the
        code that is back points into."""
        for (kind, ea), (before, *_) in self.taken.items():
            if kind != ITEM or before[1] < 0 or not (self.start <= ea < self.end or self.still[kind, ea]):
                continue
            if not self._patched(ea, ea + before[0]) and not _same(ITEM, value((kind, ea), before), before):
                undefine(ea, before[0])
                _create(ea, before)

    def _patched(self, start: int, end: int) -> bool:
        return any(at < end and stop > start for at, stop in self.patches)

    def flow(self) -> None:
        """Where the code goes: which functions return; a switch's cases,
        which IDA found fewer of with a patch in them; what a register
        holds, which it has from the code above."""
        again = {ea for (kind, ea), note in self.taken.items() if kind == RETURNS and self.still[kind, ea] and note[0]}
        while kept := {f for f in again if ida.func_start(f) == f and _comes_back(f, again) is False}:
            again -= kept  # by what someone said since of one it calls, or by another patch
            self.kept |= {(RETURNS, f) for f in kept}
        for (kind, ea), (before, since, *_) in self.taken.items():
            if not self.still[kind, ea]:
                continue
            if kind == RETURNS and before is not None and ida.func_start(ea) == ea:
                if before and ea not in again:
                    continue
                if returns(ea) != before:
                    ida_funcs.set_func_flag(ea, ida_funcs.FUNC_NORET, not before)
                    _type_returns(ea, bool(before))
                elif before == since:
                    continue
                ida_auto.reanalyze_callers(ea, not before)  # also where IDA said so itself: they still stop there
            elif kind == ITEM and before[3] and item(ea, ea + before[0]) != before:
                ida_nalt.del_switch_info(ea)
        ida_regfinder.invalidate_regfinder_cache()
        for part in self._parts():
            ida_auto.plan_range(*part)
        ida_auto.auto_wait()
        for f in self.near:
            if ida.func_start(f) != f or not returns(f):
                continue
            if _said_not_to(f):  # IDA saw the code that does
                ida_funcs.set_func_flag(f, ida_funcs.FUNC_NORET, True)
            elif not ida_nalt.is_userti(f) and _comes_back(f, set()) is False and _comes_back(f, _All()) is not False:
                ida_funcs.set_func_flag(f, ida_funcs.FUNC_NORET, True)  # by what was said since of one it calls
                _type_returns(f, False)
                ida_auto.reanalyze_callers(f, True)

    def _free(self, f: int) -> bool:
        """No patch is in the function at `f`, or at it, any more."""
        parts = [(f, self.wanted((END, f)) or f), *(ida.chunks(f) if ida.func_start(f) == f else ())]
        return not any(at < end + 16 and stop > start - 16 for at, stop in self.patches for start, end in parts)

    def make_functions(self) -> None:
        """Those that the patch had taken away, before IDA gives their code
        to one that jumps there."""
        for kind, f in self.taken:
            if kind == END and self.still[END, f] and ida.func_start(f) is None and self._free(f):
                if (end := self.wanted((END, f))) is not None:
                    for h in ida.heads(f, end):  # no other had a part in it
                        for g in ida.holders(h):
                            _tails(g, [[*c] for c in ida.chunks(g)[1:] if not c[0] <= h < c[1]])
                    ida_funcs.add_func(f, end)

    def functions_again(self) -> set[int]:
        """Gives back the functions that no patch is in or at any more.
        Which those are."""
        free = {f for f in self.near | {f for kind, f in self.taken if kind in OF_FUNCTIONS} if self._free(f)}
        ends = {f: end for f in sorted(free) if (end := self.wanted((END, f))) is not None}
        for f, end in ends.items():  # one may be in the way of the other
            if ida.func_start(f) == f and ida.func_end(f) > end:
                ida_funcs.set_func_end(f, end)
        for f, end in ends.items():
            if ida.func_start(f) != f:
                ida_funcs.add_func(f, end)
            elif (cut := ida.func_end(f)) < end:
                for kind, ea in sorted(self.taken):  # IDA undoes code after a call that doesn't return, but in one
                    if kind == ITEM and cut <= ea < end and self.taken[kind, ea][0][1] == CODE:
                        if ida_bytes.is_unknown(ida_bytes.get_flags(ea)):
                            ida_ua.create_insn(ea)
                _tails(f, [[*c] for c in ida.chunks(f)[1:] if not cut <= c[0] < end])  # what a jump there gave it
                ida_funcs.set_func_end(f, end)
            if ida.func_start(f) == f:
                self._function(f)
        return free

    def _function(self, f: int) -> None:
        if not self.sure and (FRAME, f) not in self.taken:
            return  # IDA has it from the code
        now = function(f)
        if (tails := self.wanted((TAILS, f))) is not None and tails != now[TAILS]:
            _tails(f, tails)
        sizes, flags = self.wanted((FRAME, f)), self.wanted((FLAGS, f))
        if sizes is not None and [sizes, flags] != [now[FRAME], now[FLAGS]]:
            frames.make(f, sizes, flags)
        if (variables := self.wanted((VARS, f))) is not None:
            frames.exactly(f, {at: v for at, *v in variables})
        for rep, text in enumerate(self.wanted((SAID, f)) or ()):
            if (ida_funcs.get_func_cmt_ea(f, bool(rep)) or "") != text:
                ida_funcs.set_func_cmt_ea(f, text, bool(rep))
        frames.not_empty(f)

    def by_hexrays(self) -> None:
        """What it said of the function and of those around it, before it saw
        the patch's code."""
        if not all(self._free(f) for f in self.near):
            return
        for (kind, f), (before, *_) in self.taken.items():
            if kind in BY_HEXRAYS and self.still[kind, f] and (kind, f) not in self.kept:
                self.given.add((kind, f))
                if kind == GUESS and ida.func_start(f) == f and _guess(f) != before:
                    _give_guess(f, before)

    def shown(self, stop: int) -> None:
        """How operands are shown, where IDA read more into code that is as
        it was, or into the code that came back ([start, stop))."""
        wanted = {}
        for (kind, h), shown in self.facts.items():
            was = self.facts.get((ITEM, h))
            if kind == FORM and not self.start <= h < stop and (was is None or was[:2] == item(h, h + 1)[:2]):
                wanted[h] = shown
        for h in ida.heads(self.start, stop) if self.back and self.sure else ():
            if (FORM, h) not in _notes.at and ida_bytes.is_code(ida_bytes.get_flags(h)):
                wanted[h] = []  # what is shown was said of the patch's code
        for (kind, h), (before, *_) in self.taken.items():
            if kind == FORM and (self.start <= h < stop or self.still[kind, h]):
                wanted[h] = before
        for h, shown in wanted.items():
            if ida_bytes.is_head(ida_bytes.get_flags(h)):
                _show(h, shown)

    def comments(self) -> None:
        """People's comments stay where they were. One that new code has
        inside an instruction can't: it comes back once that is gone. So do
        IDA's with the code they are on."""
        wanted = {}  # {key: (text, whether a person's)}
        removed = []  # of IDA's, by someone since: with the code that is back it says them anew
        for key, text in self.facts.items():
            if key[0] in (LINE, REPEATED) and text is not None:
                wanted[key] = text, key in self.persons
            elif key[0] in (LINE, REPEATED) and self.back and self.sure and not self.still.get(key):
                if annot.had_comment(key[1], "line" if key[0] == LINE else "repeatable"):
                    removed.append(key)
        for key, (before, _, person) in self.taken.items():
            if key[0] in (LINE, REPEATED) and self.still[key]:
                wanted[key] = before, bool(person)
        hidden = []
        for (kind, ea), (text, person) in wanted.items():
            rep = kind == REPEATED
            if ida_bytes.get_cmt(ea, rep) == text and not ida_bytes.is_tail(ida_bytes.get_flags(ea)):
                continue
            if ida_bytes.is_tail(ida_bytes.get_flags(ea)):
                hidden += [ea] * (person and self.facts.get((kind, ea)) == text)
            elif person:
                ida_bytes.set_cmt(ea, text, rep)
            elif (kind, ea) in self.taken:
                with origin.watching():  # it is still no one's
                    ida_bytes.set_cmt(ea, text or "", rep)
        for kind, ea in removed:
            if ida_bytes.get_cmt(ea, kind == REPEATED):
                with origin.watching():
                    ida_bytes.set_cmt(ea, "", kind == REPEATED)
        if hidden:
            where = ", ".join(map(fmt.addr, sorted(set(hidden))))
            how = "`rda undo`" if self.back else "`patch rm`"
            ctx.note(f"inside an instruction now, and so gone: the comment at {where}; {how} brings it back")

    # the end

    def say(self) -> None:
        """Says which functions are gone."""
        gone = [f for f in sorted(self.dropped) if ida.func_start(f) != f and self.wanted((END, f)) is not None]
        if gone:
            which = ", ".join(f"{names.loc(f)} ({fmt.addr(f)})" for f in gone)
            how = (
                "`rda undo` brings it back"
                if self.back
                else "`patch rm` makes it again, and `rda undo` brings back what was said in its C too"
            )
            ctx.note(f"no function now: {which}; {how}")

    def note(self) -> None:
        """Notes what isn't as it was before all patches: that is what a
        note says, if no one changed it since, or else what was there now."""
        new = {patch: {} for patch in self.went}
        later = {f: {} for f in _later.of} if self.back else {}
        nearest = self._nearest(self.start)
        for key in {**self.facts, **self.taken}:
            had = self.taken.get(key) or _notes.get(key)
            if had is None and (not self.sure or self._patchs(key)):
                continue
            before = self._before(key, had)
            since = value(key, before)
            same = _same(key[0], since, before)
            own = key[0] in (FORM, LINE, REPEATED) and before
            own = own and self._patched(key[1], max(ida_bytes.get_item_end(key[1]), key[1] + 1))
            own = own or key[0] == GUESS and (had is not None or not self.back)  # Hex-Rays says it anew at any time
            patch = _notes.at[key] if had is not None and key not in self.taken else nearest
            if patch is None:
                continue
            if key in _later.at and not self.back:  # one note for each
                f = _later.at[key]
                later.setdefault(f, dict(_later.of[f])).pop(key)
            notes = new.setdefault(patch, dict(_notes.of.get(patch, {})))
            guess = key[0] == GUESS and self.patches  # another one may be why of the next
            if key in self.given and not guess or same and not own:
                notes.pop(key, None)
            else:
                notes[key] = [before, since, had[2] if had is not None else int(key in self.persons)]
        _notes.write(new)
        _later.write(later)

    def _before(self, key: Key, had: Note | None) -> object:
        """Its value before all patches; `had`: the note there was."""
        kind, ea = key
        if had is None:
            patched = any(at <= ea < end for at, end in (*self.patches, (self.start, self.end)))
            if kind == FORM and patched and _notes.inside(ea) == ea:
                return []  # one that an instruction in a patch had would be noted
            before, since, *_ = _later.get(key) or (None, None)
            return before if key in _later.at and self.facts[key] == since else self.facts[key]
        if kind == VARS:
            return _variables(*had[:2], self.facts[key] if key in self.facts else value(key, had[0]))
        if key in self.taken:
            still = self.still[key]
        else:
            still = _still(key, had, self.facts[key])
        return had[0] if still else self.facts[key] if key in self.facts else value(key, had[0])

    def _patchs(self, key: Key) -> bool:
        """This, that no note is of, is of what a patch left there."""
        return key[0] in OF_ITEMS and _within(key[1])


class _Undone(ida_idp.IDP_Hooks):
    """What IDA undoes far from the patch, before it is gone."""

    def __init__(self, whose: "Before | _Later"):
        super().__init__()
        self.whose = whose

    def ev_undefine(self, ea):
        self.whose.see(ea)
        return 0


now: list[Before | None] = [None]  # of the patch being made, or taken back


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
        return _guess(ea)
    if kind == RETURNS:
        return int(returns(ea)) if ida.func_start(ea) == ea else None
    return function(ea)[kind]


def _still(key: Key, note: Note, now: object) -> bool:
    """This, as it is `now`, is as the patch left it, or Hex-Rays changed it
    since."""
    kind, ea = key
    if kind == RETURNS:
        return not _said_not_to(ea)
    return not ida_nalt.is_userti(ea) if kind == GUESS else _same(kind, now, note[1])


def _same(kind: str, one: object, other: object) -> bool:
    """How far there is nothing says more of what is behind."""
    return one == other or kind == ITEM and one[1] == other[1] == NOTHING


def _variables(before: list | None, since: list | None, now: list | None) -> list | None:
    """A function's, but for the patch: those of `before`, with what someone
    did to one since. One that IDA put there `now` has its name by its
    place, and no type."""
    if before is None or now is None:
        return before
    was, left, found = ({at: v for at, *v in x or ()} for x in (before, since, now))
    persons = {at for at, v in found.items() if v != left.get(at) and not frames.is_idas(v)}
    return _listed(was | {at: found[at] for at in persons})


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


def _known(f: int) -> bool:
    """Someone, or the file, said something of the function at `f`."""
    known = ida_bytes.has_name(ida_bytes.get_flags(f)) or ida_nalt.is_userti(f)
    return known or any(ida_funcs.get_func_cmt_ea(f, rep) for rep in (False, True)) or bool(in_c(f))


def _unmake(f: int) -> None:
    """The function that the analysis made at `f` goes, as if there had been
    none: it would make none there a second time, for the same patch."""
    ida_funcs.del_func(f)
    ida_netnode.netnode(_MADE).altdel(f)


def _tails(f: int, tails: list[list[int]]) -> None:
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


# -- what is read into patched code later -------------------------------------


class _Later(ida_idp.IDB_Hooks):
    """What Hex-Rays as rda decompiles, or IDA, changes in the functions
    that a patch is in, or around them: functions made where one is called,
    whether they return, how operands are shown (a number that is an address
    now, given to what is a pointer now), comments on arguments, the stack's
    variables."""

    def __init__(self):
        super().__init__()
        self.facts: dict[Key, object] = {}
        self.frames: dict[int, dict[int, frames.Variable | None]] = {}  # {function: {where: the variable}}
        self.seen: list[tuple[int, int]] = []  # what was undone or made: [start, end)
        self.undone = _Undone(self)

    def see(self, ea: int) -> None:
        """The item at `ea` is about to go."""
        end = ea + ida_bytes.get_item_size(ea)
        self._see_noted(ea, end)
        if (parts := _first(self.seen, ea, end)) and parts[0][0] == ea:  # else one that was made meanwhile
            self.facts.setdefault((ITEM, ea), item(ea, end))

    def _see_noted(self, start: int, end: int) -> None:
        """Items there were in [start, end) before a patch: inside another
        one now, or nothing."""
        for notes in (_notes, _later):
            for ea, _ in notes.items[bisect.bisect_left(notes.items, (start,)) :]:
                if ea >= end:
                    break
                if (note := notes.get((ITEM, ea))) is not None:
                    self.facts.setdefault((ITEM, ea), value((ITEM, ea), note[0]))

    def make_code(self, insn):
        return self.make_data(insn.ea, 0, 0, insn.size)

    def make_data(self, ea, flags, tid, size):
        self._see_noted(ea, ea + size)
        _first(self.seen, ea, ea + size)
        return 0

    def _variable(self, f: int, at: int, was: frames.Variable | None) -> int:
        self.frames.setdefault(f, {}).setdefault(at // 8 - ida_frame.frame_off_retaddr_ea(f), was)
        return 0

    def frame_udm_created(self, f, m):
        return self._variable(f, m.offset, None)

    def frame_udm_deleted(self, f, tid, m):
        return self._variable(f, m.offset, frames.variable(m))

    def frame_udm_renamed(self, f, m, name):
        return self._variable(f, m.offset, [name, *frames.variable(m)[1:]])

    def frame_udm_changed(self, f, tid, was, m):
        self._variable(f, was.offset, frames.variable(was))
        return self._variable(f, m.offset, None)

    def changing_op_type(self, ea, n, info):
        self.facts.setdefault((FORM, ea), forms(ea))
        return 0

    def changing_cmt(self, ea, repeatable, new):
        key = REPEATED if repeatable else LINE, ea
        self.facts.setdefault(key, value(key, None))
        return 0

    def function_added(self, f):
        self.facts = dict.fromkeys(((kind, f) for kind in OF_FUNCTIONS), None) | self.facts
        return 0

    def function_noret_changed(self, f):
        self.facts.setdefault((RETURNS, f), int(not returns(f)))
        return 0

    def set_function_end(self, chunk, end):
        if ida.func_start(chunk.start_ea) == chunk.start_ea:
            self.facts.setdefault((END, chunk.start_ea), chunk.end_ea)
        return 0


_watch: list[_Later] = []
_noting = [False]  # in `later()`: one in another is part of it


@contextlib.contextmanager
def later(command: bool = False):
    """Around rda's call to Hex-Rays, and IDA's analysis of what that
    queued: notes for `patch rm` what a patch is why of. `command`: around
    IDA's analysis of what a command changed; there a patch is why some
    don't return, and the command of all else."""
    if now[0] is not None or _noting[0] or ida.node(NODE) is None or not (patches := _patches()):
        yield
        return
    _notes.read()
    _later.read()
    _watch[:] = _watch or [_Later()]
    _watch[0].facts.clear()
    _watch[0].frames.clear()
    _watch[0].seen.clear()
    _watch[0].hook()
    _watch[0].undone.hook()
    _noting[0] = True
    try:
        yield
    finally:
        _noting[0] = False
        _watch[0].unhook()
        _watch[0].undone.unhook()
        if command:
            _watch[0].facts = {key: v for key, v in _watch[0].facts.items() if key[0] in (RETURNS, END, ITEM)}
            _watch[0].frames.clear()
        if _watch[0].facts or _watch[0].frames:
            _note_later(_watch[0].facts, _watch[0].frames, patches)


def _patches() -> list[int]:
    from . import patch

    return [at for at, _, _ in patch.runs()]


def _note_later(facts: dict[Key, object], stacks: dict, patches: list[int]) -> None:
    """Notes those of functions that a patch may be why of: it is in them,
    or in one that they call, or changed what is said of that; and is what
    changed one that is noted. Not what people said since."""
    cut = {f: (ida.func_end(f), end) for (kind, f), end in facts.items() if kind == END and end is not None}
    cut = {f: (now, end) for f, (now, end) in cut.items() if now is not None and now < end}
    patched = {g for at in patches for g in ida.holders(at)}
    patched |= {f for f, (now, end) in cut.items() if any(now <= at < end for at in patches)}
    for f, (before, since, *_) in ((f, _later.get((kind, f))) for kind, f in _later.at if kind == END):
        if f not in cut and before is not None and since == ida.func_end(f):
            cut[f] = since, before
    noted = {kind: {g for notes in (_notes, _later) for k, g in notes.at if k == kind} for kind in BY_HEXRAYS}
    new = {_notes: {}, _later: {}}
    ends = {f: [before, value((kind, f), None), 0] for (kind, f), before in facts.items() if kind == RETURNS}
    ends = {f: note for f, note in ends.items() if f not in noted[RETURNS] and note[0] != note[1]}
    why = [g for g in patched | noted[RETURNS] if not _said_not_to(g)]
    for g in why:  # why one that calls it returns, or doesn't, as it does; and that one of the next
        for f in ({ida.func_start(x.frm) for x in ida.refs_to(g)} | {g}) & ends.keys():
            if not _said_not_to(f) and (f in patched or f != g and returns(f) == returns(g)):
                new[_later].setdefault(f, dict(_later.of.get(f, {})))[RETURNS, f] = ends.pop(f)
                why.append(f)
    stops = {g for g in why if not returns(g)}
    short = {f: part for f, part in cut.items() if f in patched or _calls(f) & stops}

    def cut_off(ea: int) -> int | None:
        """The function that this was of, till a patch had it end before."""
        return next((f for f, (now, end) in short.items() if now <= ea < end), None)

    def undone_in(ea: int) -> int | None:
        f = cut_off(ea)
        return f if f is not None else next((g for g in ida.holders(ea) if g in patched), None)

    items: dict[int, dict[Key, object]] = {}
    for key, before in facts.items():
        (kind, ea), since = key, value(key, before)
        f = undone_in(ea) if kind == ITEM else ida.func_start(ea)
        if since == before or f is None or kind == ITEM and _within(ea):
            continue
        if notes := next((notes for notes in (_notes, _later) if key in notes.at), None):
            had, at = notes.get(key), notes.at[key]
            if had[1] == before and not (kind == RETURNS and _said_not_to(f)):
                new[notes].setdefault(at, dict(notes.of[at]))[key] = [had[0], since, had[2]]
        elif kind == END:
            made = before is None and patched & {ida.func_start(x.frm) for x in ida.refs_to(f)}
            if made or f in short or before is None and cut_off(f) is not None:
                new[_later].setdefault(f, dict(_later.of.get(f, {})))[key] = [before, since, 0]
        elif kind == ITEM:
            new[_later].setdefault(f, dict(_later.of.get(f, {})))[key] = [before, since, 0]
        elif kind in OF_ITEMS:
            items.setdefault(f, {})[key] = [before, since, 0]
    changed = patched | noted[GUESS] | set(why)
    for f, found in items.items():
        if f in patched or _calls(f) & changed:
            new[_later].setdefault(f, dict(_later.of.get(f, {}))).update(found)
    for f, was in stacks.items():
        if ida.func_start(f) != f:
            continue
        key, there = (VARS, f), frames.variables(f)
        if notes := next((notes for notes in (_notes, _later) if key in notes.at), None):
            at, (before, since, *_) = notes.at[key], notes.get(key)
            since = {x: v for x, *v in since or ()}
            since |= {x: there.get(x) for x, v in was.items() if since.get(x) == v}  # else someone's
        elif f in patched:
            notes, at, before, since = _later, f, _listed(there | was), there
        else:
            continue
        if (since := _listed(since)) != before:
            new[notes].setdefault(at, dict(notes.of.get(at, {})))[key] = [before, since, 0]
    for notes, found in new.items():
        if found:
            notes.write(found)


def _listed(variables: dict[int, frames.Variable | None]) -> list[list]:
    """As `VARS` has them."""
    return [[at, *v] for at, v in sorted(variables.items()) if v is not None]


def _calls(f: int) -> set[int]:
    """The functions the one at `f` calls that no person gave a prototype."""
    to = {ida.func_start(x.to) for c in ida.chunks(f) for h in ida.heads(*c) for x in ida.refs_from(h)}
    return {g for g in to - {None, f} if not ida_nalt.is_userti(g)}
