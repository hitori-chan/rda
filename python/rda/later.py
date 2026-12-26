"""What Hex-Rays or IDA reads into a patched function later, and into those that
call it, noted by itself (`before.py`)."""

import bisect
import contextlib

import ida_bytes
import ida_frame
import ida_idp
import ida_nalt

from . import fact, frames, ida, patchnotes
from .patchnotes import of_functions, of_patches


class _Later(ida_idp.IDB_Hooks):
    """What Hex-Rays as rda decompiles, or IDA, changes in the functions
    that a patch is in, or around them: functions made where one is called,
    whether they return, how operands are shown (a number that is an address
    now, given to what is a pointer now), comments on arguments, the stack's
    variables."""

    def __init__(self):
        super().__init__()
        self.facts: dict[fact.Key, object] = {}
        self.frames: dict[int, dict[int, frames.Variable | None]] = {}  # {function: {where: the variable}}
        self.seen: list[tuple[int, int]] = []  # what was undone or made: [start, end)
        self.undone = patchnotes.Undone(self)

    def see(self, ea: int) -> None:
        """The item at `ea` is about to go."""
        end = ea + ida_bytes.get_item_size(ea)
        self._see_noted(ea, end)
        if (parts := patchnotes.first(self.seen, ea, end)) and parts[0][0] == ea:  # else one that was made meanwhile
            self.facts.setdefault((fact.ITEM, ea), fact.item(ea, end))

    def _see_noted(self, start: int, end: int) -> None:
        """Items there were in [start, end) before a patch: inside another
        one now, or nothing."""
        for notes in (of_patches, of_functions):
            for ea, _ in notes.items[bisect.bisect_left(notes.items, (start,)) :]:
                if ea >= end:
                    break
                if (note := notes.get((fact.ITEM, ea))) is not None:
                    self.facts.setdefault((fact.ITEM, ea), fact.value((fact.ITEM, ea), note[0]))

    def make_code(self, insn):
        return self.make_data(insn.ea, 0, 0, insn.size)

    def make_data(self, ea, flags, tid, size):
        self._see_noted(ea, ea + size)
        patchnotes.first(self.seen, ea, ea + size)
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
        self.facts.setdefault((fact.FORM, ea), fact.forms(ea))
        return 0

    def changing_cmt(self, ea, repeatable, new):
        key = fact.REPEATED if repeatable else fact.LINE, ea
        self.facts.setdefault(key, fact.value(key, None))
        return 0

    def function_added(self, f):
        self.facts = dict.fromkeys(((kind, f) for kind in fact.OF_FUNCTIONS), None) | self.facts
        return 0

    def function_noret_changed(self, f):
        self.facts.setdefault((fact.RETURNS, f), int(not fact.returns(f)))
        return 0

    def set_function_end(self, chunk, end):
        if ida.func_start(chunk.start_ea) == chunk.start_ea:
            self.facts.setdefault((fact.END, chunk.start_ea), chunk.end_ea)
        return 0


_watch: list[_Later] = []
_noting = [False]  # in `later()`: one in another is part of it


@contextlib.contextmanager
def watched(command: bool = False):
    """Around rda's call to Hex-Rays, and IDA's analysis of what that
    queued: notes for `patch rm` what a patch is why of. `command`: around
    IDA's analysis of what a command changed; there a patch is why some
    don't return, and the command of all else."""
    if patchnotes.now[0] is not None or _noting[0] or ida.node(patchnotes.NODE) is None or not (patches := _patches()):
        yield
        return
    of_patches.read()
    of_functions.read()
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
            _watch[0].facts = {
                key: v for key, v in _watch[0].facts.items() if key[0] in (fact.RETURNS, fact.END, fact.ITEM)
            }
            _watch[0].frames.clear()
        if _watch[0].facts or _watch[0].frames:
            _note_later(_watch[0].facts, _watch[0].frames, patches)


def _patches() -> list[int]:
    from . import patch

    return [at for at, _, _ in patch.runs()]


def _note_later(facts: dict[fact.Key, object], stacks: dict, patches: list[int]) -> None:
    """Notes those of functions that a patch may be why of: it is in them,
    or in one that they call, or changed what is said of that; and is what
    changed one that is noted. Not what people said since."""
    cut = {f: (ida.func_end(f), end) for (kind, f), end in facts.items() if kind == fact.END and end is not None}
    cut = {f: (now, end) for f, (now, end) in cut.items() if now is not None and now < end}
    patched = {g for at in patches for g in ida.holders(at)}
    patched |= {f for f, (now, end) in cut.items() if any(now <= at < end for at in patches)}
    for f, (was, since, *_) in ((f, of_functions.get((kind, f))) for kind, f in of_functions.at if kind == fact.END):
        if f not in cut and was is not None and since == ida.func_end(f):
            cut[f] = since, was
    noted = {
        kind: {g for notes in (of_patches, of_functions) for k, g in notes.at if k == kind} for kind in fact.BY_HEXRAYS
    }
    new = {of_patches: {}, of_functions: {}}
    ends = {f: [before, fact.value((kind, f), None), 0] for (kind, f), before in facts.items() if kind == fact.RETURNS}
    ends = {f: note for f, note in ends.items() if f not in noted[fact.RETURNS] and note[0] != note[1]}
    why = [g for g in patched | noted[fact.RETURNS] if not fact.said_not_to(g)]
    for g in why:  # why one that calls it returns, or doesn't, as it does; and that one of the next
        for f in ({ida.func_start(x.frm) for x in ida.refs_to(g)} | {g}) & ends.keys():
            if not fact.said_not_to(f) and (f in patched or f != g and fact.returns(f) == fact.returns(g)):
                new[of_functions].setdefault(f, dict(of_functions.of.get(f, {})))[fact.RETURNS, f] = ends.pop(f)
                why.append(f)
    stops = {g for g in why if not fact.returns(g)}
    short = {f: part for f, part in cut.items() if f in patched or _calls(f) & stops}

    def cut_off(ea: int) -> int | None:
        """The function that this was of, till a patch had it end before."""
        return next((f for f, (now, end) in short.items() if now <= ea < end), None)

    def undone_in(ea: int) -> int | None:
        f = cut_off(ea)
        return f if f is not None else next((g for g in ida.holders(ea) if g in patched), None)

    items: dict[int, dict[fact.Key, object]] = {}
    for key, before in facts.items():
        (kind, ea), since = key, fact.value(key, before)
        f = undone_in(ea) if kind == fact.ITEM else ida.func_start(ea)
        if since == before or f is None or kind == fact.ITEM and patchnotes.within(ea):
            continue
        if notes := next((notes for notes in (of_patches, of_functions) if key in notes.at), None):
            had, at = notes.get(key), notes.at[key]
            if had[1] == before and not (kind == fact.RETURNS and fact.said_not_to(f)):
                new[notes].setdefault(at, dict(notes.of[at]))[key] = [had[0], since, had[2]]
        elif kind == fact.END:
            made = before is None and patched & {ida.func_start(x.frm) for x in ida.refs_to(f)}
            if made or f in short or before is None and cut_off(f) is not None:
                new[of_functions].setdefault(f, dict(of_functions.of.get(f, {})))[key] = [
                    before,
                    since,
                    0,
                ]
        elif kind == fact.ITEM:
            new[of_functions].setdefault(f, dict(of_functions.of.get(f, {})))[key] = [
                before,
                since,
                0,
            ]
        elif kind in fact.OF_ITEMS:
            items.setdefault(f, {})[key] = [before, since, 0]
    changed = patched | noted[fact.GUESS] | set(why)
    for f, found in items.items():
        if f in patched or _calls(f) & changed:
            new[of_functions].setdefault(f, dict(of_functions.of.get(f, {}))).update(found)
    for f, was in stacks.items():
        if ida.func_start(f) != f:
            continue
        key, there = (fact.VARS, f), frames.variables(f)
        if notes := next((notes for notes in (of_patches, of_functions) if key in notes.at), None):
            at, (before, since, *_) = notes.at[key], notes.get(key)
            since = {x: v for x, *v in since or ()}
            since |= {x: there.get(x) for x, v in was.items() if since.get(x) == v}  # else someone's
        elif f in patched:
            notes, at, before, since = of_functions, f, fact.listed(there | was), there
        else:
            continue
        if (since := fact.listed(since)) != before:
            new[notes].setdefault(at, dict(notes.of.get(at, {})))[key] = [before, since, 0]
    for notes, found in new.items():
        if found:
            notes.write(found)


def _calls(f: int) -> set[int]:
    """The functions the one at `f` calls that no person gave a prototype."""
    to = {ida.func_start(x.to) for c in ida.chunks(f) for h in ida.heads(*c) for x in ida.refs_from(h)}
    return {g for g in to - {None, f} if not ida_nalt.is_userti(g)}
