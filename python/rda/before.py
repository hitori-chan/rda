"""What was there before a patch, for `patch rm` to bring back.

New bytes change more than themselves: items around them, how operands are
shown, comments, a function's end, parts and frame, which functions return.
Each such thing is a *fact*: its kind, its address, its value. IDA tells of
each change before it makes it, so as a patch is made (`Before`) each fact is
taken down at its first. What isn't as it was in the end is noted, with its
value before all patches and its value since. `patch rm` gives back the first
where the second is still there (`giveback.py`): what is neither, someone
changed since, and it stays. With other patches left, what still isn't as it
was stays noted, for one of them.

What Hex-Rays or IDA reads into a patched function later, and into those
that call it, is noted by itself (`later.py`): any `patch rm` gives it back,
and with another patch left Hex-Rays says it again.

A fact is `fact.py`'s, a note `patchnotes.py`'s."""

import bisect

import ida_bytes
import ida_idp
import ida_xref

from . import annot, ctx, fact, fmt, ida, names, origin, patchnotes
from .edit import peoples
from .patchnotes import of_functions, of_patches


class Before(ida_idp.IDB_Hooks):
    """What changes around the patch at [start, end) as it is made, as it
    was. `near`: the functions at it; `patches`: those there are now."""

    back = False  # the patch is taken back (`giveback.py`)
    sure = True  # it has notes

    def __init__(self, start: int, end: int, near: set[int], patches: list[tuple[int, int]]):
        super().__init__()
        self.start, self.end = start, end
        self.near, self.patches = near, patches
        self.moved = {}  # a function's start while its first instruction is made anew: its own
        self.dropped = set()  # functions
        self.facts: dict[fact.Key, object] = {}
        self.persons: set[fact.Key] = set()  # comments that went (`whose`)
        self.seen: list[tuple[int, int]] = []  # what was undone or made: [start, end)
        self.undone = patchnotes.Undone(self)
        of_patches.read()
        of_functions.read()
        for f in near:
            self._see_function(f)
        self._see_switches()
        others = {g for f in near for g in fact.callers(f)} | self._called() - near
        self.facts |= {(fact.GUESS, g): fact.guess(g) for g in others}
        self._old_ends()
        self.taken: dict[fact.Key, patchnotes.Note] = {}  # the notes of the patch that goes
        self.still: dict[fact.Key, bool] = {}  # and whether what each is of is as that patch left it
        self.went: list[int] = []  # that patch: where each of its notes is
        self.given: set[fact.Key] = set()  # of `fact.BY_HEXRAYS`, back as before the patch
        self.kept: set[fact.Key] = set()  # of `fact.RETURNS`, not back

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
        for start, _ in of_patches.items[bisect.bisect_left(of_patches.items, (ea,)) :]:  # what isn't as it was there
            if start >= end:
                break
            for key in ((kind, start) for kind in fact.OF_ITEMS):
                if (note := of_patches.get(key)) is not None:
                    self.facts.setdefault(key, fact.value(key, note[0]))
        return patchnotes.first(self.seen, ea, end)

    def see(self, ea: int) -> None:
        """The item at `ea` is about to go."""
        size = ida_bytes.get_item_size(ea)
        if not (parts := self._new(ea, size)) or parts[0][0] != ea:
            return  # one that was made meanwhile
        self.facts.setdefault((fact.ITEM, ea), fact.item(ea, ea + size))
        self.facts.setdefault((fact.FORM, ea), fact.forms(ea))
        for kind in (fact.LINE, fact.REPEATED):
            self._see_comment(kind, ea)

    def _see_comment(self, kind: str, ea: int) -> None:
        if (kind, ea) not in self.facts:
            self.facts[kind, ea] = ida_bytes.get_cmt(ea, kind == fact.REPEATED)

    def make_code(self, insn):
        return self.make_data(insn.ea, 0, 0, insn.size)

    def make_data(self, ea, flags, tid, size):
        for start, end in self._new(ea, size):  # what was there in the rest is known
            self.facts.setdefault((fact.ITEM, start), [end - start, fact.NOTHING, 0, 0])
        return 0

    def changing_cmt(self, ea, repeatable, new):
        if not ida_bytes.is_tail(ida_bytes.get_flags(ea)):
            self._see_comment(fact.REPEATED if repeatable else fact.LINE, ea)
        return 0

    def changing_op_type(self, ea, n, info):
        if (fact.FORM, ea) not in self.facts:
            self.facts[fact.FORM, ea] = fact.forms(ea)
        return 0

    def function_added(self, f):
        self.facts.setdefault((fact.END, f), None)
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
            self.facts.setdefault((fact.END, start), None)
        return 0

    def deleting_function_tail(self, f, tail):
        self._see_function(f)
        return 0

    def function_tail_appended(self, f, tail):
        if self._see_function(f):
            self.facts[fact.TAILS, f] = [c for c in self.facts[fact.TAILS, f] if c[0] != tail.start_ea]
        return 0

    def function_noret_changed(self, f):
        self.facts.setdefault((fact.RETURNS, f), int(not fact.returns(f)))
        return 0

    # what is there

    def _parts(self) -> list[tuple[int, int]]:
        """Of the functions at the patch, what is near it."""
        lo, hi = self.start - fact.REACH, self.end + fact.REACH
        parts = (c for f in self.near if ida.func_start(f) == f for c in ida.chunks(f))
        return [(max(start, lo), min(end, hi)) for start, end in parts if start < hi and end > lo]

    def _see_switches(self) -> None:
        """Of these IDA doesn't tell."""
        for start, end in self._parts():
            for ea in ida.heads(start, end):
                if ida_bytes.is_code(ida_bytes.get_flags(ea)) and (here := fact.item(ea, end))[3]:
                    self.facts[fact.ITEM, ea] = here

    def _called(self) -> set[int]:
        """The functions that those at the patch call."""
        to = {ida_xref.get_first_fcref_from(ea) for part in self._parts() for ea in ida.heads(*part)}
        return {f for f in to - {ida.BADADDR} if ida.func_start(f) == f}

    def _see_function(self, f: int) -> bool:
        """The function at `f` is about to change. Whether it is the first
        time."""
        if (fact.END, f) in self.facts or ida.func_start(f) != f or f in self.moved:
            return False
        self.facts = {(kind, f): v for kind, v in fact.function(f).items()} | self.facts
        return True

    def _old_ends(self) -> None:
        """0.56's notes of where a function ended, as this version's."""
        n, new = ida.node(patchnotes.NODE, create=True), {}
        for f in self.near:
            if was := n.altval(f, patchnotes.OLD_END):
                n.altdel(f, patchnotes.OLD_END)
                patch, now = self.start if self.back else self._nearest(f), self.facts[fact.END, f]
                if patch is not None and now is not None and (fact.END, f) not in of_patches.at:
                    new.setdefault(patch, dict(of_patches.of.get(patch, {})))[fact.END, f] = [was, now, 0]
        of_patches.write(new)

    def _nearest(self, ea: int) -> int | None:
        return min((at for at, _ in self.patches), key=lambda at: abs(at - ea), default=None)

    def wanted(self, key: fact.Key) -> object:
        """What the patch that goes leaves: what was there before it, if it
        changed that and no one has since, or else what is there."""
        if key[0] == fact.VARS and key in self.taken:
            return fact.variables(*self.taken[key][:2], self.facts.get(key))
        return self.taken[key][0] if key in self.taken and self.still[key] else self.facts.get(key)

    def whose(self) -> None:
        """Which of the comments that went a person wrote: before the
        analysis ends, as origin.py has them as gone then."""
        kinds = {fact.LINE: "line", fact.REPEATED: "repeatable"}
        went = [
            (key, text)
            for key, text in self.facts.items()
            if key[0] in kinds and text and fact.value(key, None) != text
        ]
        for ea, kind, _ in peoples([(ea, kinds[kind], text) for (kind, ea), text in went]):
            self.persons.add((fact.LINE if kind == "line" else fact.REPEATED, ea))

    # what stays as it was around it

    def _patched(self, start: int, end: int) -> bool:
        return any(at < end and stop > start for at, stop in self.patches)

    def shown(self, stop: int) -> None:
        """How operands are shown, where IDA read more into code that is as
        it was, or into the code that came back ([start, stop))."""
        wanted = {}
        for (kind, h), shown in self.facts.items():
            was = self.facts.get((fact.ITEM, h))
            if kind == fact.FORM and not self.start <= h < stop and (was is None or was[:2] == fact.item(h, h + 1)[:2]):
                wanted[h] = shown
        for h in ida.heads(self.start, stop) if self.back and self.sure else ():
            if (fact.FORM, h) not in of_patches.at and ida_bytes.is_code(ida_bytes.get_flags(h)):
                wanted[h] = []  # what is shown was said of the patch's code
        for (kind, h), (before, *_) in self.taken.items():
            if kind == fact.FORM and (self.start <= h < stop or self.still[kind, h]):
                wanted[h] = before
        for h, shown in wanted.items():
            if ida_bytes.is_head(ida_bytes.get_flags(h)):
                fact.show(h, shown)

    def comments(self) -> None:
        """People's comments stay where they were. One that new code has
        inside an instruction can't: it comes back once that is gone. So do
        IDA's with the code they are on."""
        wanted = {}  # {key: (text, whether a person's)}
        removed = []  # of IDA's, by someone since: with the code that is back it says them anew
        for key, text in self.facts.items():
            if key[0] in (fact.LINE, fact.REPEATED) and text is not None:
                wanted[key] = text, key in self.persons
            elif key[0] in (fact.LINE, fact.REPEATED) and self.back and self.sure and not self.still.get(key):
                if annot.had_comment(key[1], "line" if key[0] == fact.LINE else "repeatable"):
                    removed.append(key)
        for key, (before, _, person) in self.taken.items():
            if key[0] in (fact.LINE, fact.REPEATED) and self.still[key]:
                wanted[key] = before, bool(person)
        hidden = []
        for (kind, ea), (text, person) in wanted.items():
            rep = kind == fact.REPEATED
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
            if ida_bytes.get_cmt(ea, kind == fact.REPEATED):
                with origin.watching():
                    ida_bytes.set_cmt(ea, "", kind == fact.REPEATED)
        if hidden:
            where = ", ".join(map(fmt.addr, sorted(set(hidden))))
            how = "`rda undo`" if self.back else "`patch rm`"
            ctx.note(f"inside an instruction now, and so gone: the comment at {where}; {how} brings it back")

    # the end

    def say(self) -> None:
        """Says which functions are gone."""
        gone = [f for f in sorted(self.dropped) if ida.func_start(f) != f and self.wanted((fact.END, f)) is not None]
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
        later = {f: {} for f in of_functions.of} if self.back else {}
        nearest = self._nearest(self.start)
        for key in {**self.facts, **self.taken}:
            had = self.taken.get(key) or of_patches.get(key)
            if had is None and (not self.sure or self._patchs(key)):
                continue
            before = self._before(key, had)
            since = fact.value(key, before)
            same = fact.same(key[0], since, before)
            own = key[0] in (fact.FORM, fact.LINE, fact.REPEATED) and before
            own = own and self._patched(key[1], max(ida_bytes.get_item_end(key[1]), key[1] + 1))
            own = (
                own or key[0] == fact.GUESS and (had is not None or not self.back)
            )  # Hex-Rays says it anew at any time
            patch = of_patches.at[key] if had is not None and key not in self.taken else nearest
            if patch is None:
                continue
            if key in of_functions.at and not self.back:  # one note for each
                f = of_functions.at[key]
                later.setdefault(f, dict(of_functions.of[f])).pop(key)
            notes = new.setdefault(patch, dict(of_patches.of.get(patch, {})))
            guess = key[0] == fact.GUESS and self.patches  # another one may be why of the next
            if key in self.given and not guess or same and not own:
                notes.pop(key, None)
            else:
                notes[key] = [before, since, had[2] if had is not None else int(key in self.persons)]
        of_patches.write(new)
        of_functions.write(later)

    def _before(self, key: fact.Key, had: patchnotes.Note | None) -> object:
        """Its value before all patches; `had`: the note there was."""
        kind, ea = key
        if had is None:
            patched = any(at <= ea < end for at, end in (*self.patches, (self.start, self.end)))
            if kind == fact.FORM and patched and of_patches.inside(ea) == ea:
                return []  # one that an instruction in a patch had would be noted
            before, since, *_ = of_functions.get(key) or (None, None)
            return before if key in of_functions.at and self.facts[key] == since else self.facts[key]
        if kind == fact.VARS:
            return fact.variables(*had[:2], self.facts[key] if key in self.facts else fact.value(key, had[0]))
        if key in self.taken:
            still = self.still[key]
        else:
            still = patchnotes.still(key, had, self.facts[key])
        return had[0] if still else self.facts[key] if key in self.facts else fact.value(key, had[0])

    def _patchs(self, key: fact.Key) -> bool:
        """This, that no note is of, is of what a patch left there."""
        return key[0] in fact.OF_ITEMS and patchnotes.within(key[1])
