"""What `patch rm` gives back of what was there before a patch, by its notes
(`before.py`), in the order `patch.py` asks: IDA's analysis runs in between,
and changes some of it again."""

import ida_auto
import ida_bytes
import ida_funcs
import ida_nalt
import ida_regfinder
import ida_ua

from . import fact, frames, ida, patchnotes
from .before import Before
from .patchnotes import of_functions, of_patches


class GiveBack(Before):
    """The patch at [start, end) as it is taken back. `sure`: it is one that
    has notes (0.56's have none)."""

    back = True

    def __init__(self, start: int, end: int, near: set[int], patches: list[tuple[int, int]], sure: bool):
        super().__init__(start, end, near, patches)
        self.sure = sure
        for notes in of_functions.of.values():
            self.taken |= notes
        self.went = [patch for patch in of_patches.of if start <= patch < end]
        for patch in self.went:
            self.taken |= of_patches.of[patch]
        self.still = {key: patchnotes.still(key, note, fact.value(key, note[0])) for key, note in self.taken.items()}

    def items(self, was: set[int]) -> list[tuple[int, int]]:
        """The data that was there, first of all: IDA finds a switch's cases
        in its table. The code to read again outside of the patch, with its
        end; `was` gets the bytes that were code."""
        code = []
        for (kind, f), (before, *_) in self.taken.items():
            if kind == fact.END and before is None and self.still[kind, f] and not fact.known(f):
                fact.unmake(f)
        items = {ea: note[0] for (kind, ea), note in self.taken.items() if kind == fact.ITEM}
        for ea, (size, kind, *_) in items.items():
            inside = self.start <= ea < self.end
            if kind == fact.CODE and inside:  # the patch's bytes are read as code again
                for h in ida.heads(ea, ea + size):
                    if ida_bytes.is_data(ida_bytes.get_flags(h)):
                        fact.undefine(h, ida_bytes.get_item_size(h))
            elif inside or self.still[fact.ITEM, ea]:
                for f in ida.functions(ea, ea + size) if kind != fact.CODE else ():  # as Hex-Rays read the patch's code
                    if not fact.known(f):
                        fact.unmake(f)
                fact.undefine(ea, size)
            else:
                continue
            if kind == fact.CODE:
                was.update(range(ea, ea + size))
                if not inside:
                    code.append((ea, ea + size))
        for ea, was_there in items.items():
            if was_there[1] >= 0 and (self.start <= ea < self.end or self.still[fact.ITEM, ea]):
                fact.create(ea, was_there)
        return code

    def make_functions(self) -> None:
        """Those that the patch had taken away, before IDA gives their code
        to one that jumps there."""
        for kind, f in self.taken:
            if kind == fact.END and self.still[fact.END, f] and ida.func_start(f) is None and self._free(f):
                if (end := self.wanted((fact.END, f))) is not None:
                    for h in ida.heads(f, end):  # no other had a part in it
                        for g in ida.holders(h):
                            fact.tails(g, [[*c] for c in ida.chunks(g)[1:] if not c[0] <= h < c[1]])
                    ida_funcs.add_func(f, end)

    def flow(self) -> None:
        """Where the code goes: which functions return; a switch's cases,
        which IDA found fewer of with a patch in them; what a register
        holds, which it has from the code above."""
        again = {
            ea for (kind, ea), note in self.taken.items() if kind == fact.RETURNS and self.still[kind, ea] and note[0]
        }
        while kept := {f for f in again if ida.func_start(f) == f and fact.comes_back(f, again) is False}:
            again -= kept  # by what someone said since of one it calls, or by another patch
            self.kept |= {(fact.RETURNS, f) for f in kept}
        for (kind, ea), (before, since, *_) in self.taken.items():
            if not self.still[kind, ea]:
                continue
            if kind == fact.RETURNS and before is not None and ida.func_start(ea) == ea:
                if before and ea not in again:
                    continue
                if fact.returns(ea) != before:
                    ida_funcs.set_func_flag(ea, ida_funcs.FUNC_NORET, not before)
                    fact.type_returns(ea, bool(before))
                elif before == since:
                    continue
                ida_auto.reanalyze_callers(ea, not before)  # also where IDA said so itself: they still stop there
            elif kind == fact.ITEM and before[3] and fact.item(ea, ea + before[0]) != before:
                ida_nalt.del_switch_info(ea)
        ida_regfinder.invalidate_regfinder_cache()
        for part in self._parts():
            ida_auto.plan_range(*part)
        ida_auto.auto_wait()
        for f in self.near:
            if ida.func_start(f) != f or not fact.returns(f):
                continue
            if fact.said_not_to(f):  # IDA saw the code that does
                ida_funcs.set_func_flag(f, ida_funcs.FUNC_NORET, True)
            elif (
                not ida_nalt.is_userti(f)
                and fact.comes_back(f, set()) is False
                and fact.comes_back(f, fact.All()) is not False
            ):
                ida_funcs.set_func_flag(f, ida_funcs.FUNC_NORET, True)  # by what was said since of one it calls
                fact.type_returns(f, False)
                ida_auto.reanalyze_callers(f, True)

    def functions_again(self) -> set[int]:
        """Gives back the functions that no patch is in or at any more.
        Which those are."""
        free = {f for f in self.near | {f for kind, f in self.taken if kind in fact.OF_FUNCTIONS} if self._free(f)}
        ends = {f: end for f in sorted(free) if (end := self.wanted((fact.END, f))) is not None}
        for f, end in ends.items():  # one may be in the way of the other
            if ida.func_start(f) == f and ida.func_end(f) > end:
                ida_funcs.set_func_end(f, end)
        for f, end in ends.items():
            if ida.func_start(f) != f:
                ida_funcs.add_func(f, end)
            elif (cut := ida.func_end(f)) < end:
                for kind, ea in sorted(self.taken):  # IDA undoes code after a call that doesn't return, but in one
                    if kind == fact.ITEM and cut <= ea < end and self.taken[kind, ea][0][1] == fact.CODE:
                        if ida_bytes.is_unknown(ida_bytes.get_flags(ea)):
                            ida_ua.create_insn(ea)
                fact.tails(f, [[*c] for c in ida.chunks(f)[1:] if not cut <= c[0] < end])  # what a jump there gave it
                ida_funcs.set_func_end(f, end)
            if ida.func_start(f) == f:
                self._function(f)
        return free

    def _function(self, f: int) -> None:
        if not self.sure and (fact.FRAME, f) not in self.taken:
            return  # IDA has it from the code
        now = fact.function(f)
        if (tails := self.wanted((fact.TAILS, f))) is not None and tails != now[fact.TAILS]:
            fact.tails(f, tails)
        sizes, flags = self.wanted((fact.FRAME, f)), self.wanted((fact.FLAGS, f))
        if sizes is not None and [sizes, flags] != [now[fact.FRAME], now[fact.FLAGS]]:
            frames.make(f, sizes, flags)
        if (variables := self.wanted((fact.VARS, f))) is not None:
            frames.exactly(f, {at: v for at, *v in variables})
        for rep, text in enumerate(self.wanted((fact.SAID, f)) or ()):
            if (ida_funcs.get_func_cmt_ea(f, bool(rep)) or "") != text:
                ida_funcs.set_func_cmt_ea(f, text, bool(rep))
        frames.not_empty(f)

    def _free(self, f: int) -> bool:
        """No patch is in the function at `f`, or at it, any more."""
        parts = [(f, self.wanted((fact.END, f)) or f), *(ida.chunks(f) if ida.func_start(f) == f else ())]
        return not any(at < end + 16 and stop > start - 16 for at, stop in self.patches for start, end in parts)

    def by_hexrays(self) -> None:
        """What it said of the function and of those around it, before it saw
        the patch's code."""
        if not all(self._free(f) for f in self.near):
            return
        for (kind, f), (before, *_) in self.taken.items():
            if kind in fact.BY_HEXRAYS and self.still[kind, f] and (kind, f) not in self.kept:
                self.given.add((kind, f))
                if kind == fact.GUESS and ida.func_start(f) == f and fact.guess(f) != before:
                    fact.give_guess(f, before)

    def data_again(self) -> None:
        """The data that IDA's analysis changed again since `items`: what the
        code that is back points into."""
        for (kind, ea), (before, *_) in self.taken.items():
            if kind != fact.ITEM or before[1] < 0 or not (self.start <= ea < self.end or self.still[kind, ea]):
                continue
            if not self._patched(ea, ea + before[0]) and not fact.same(
                fact.ITEM, fact.value((kind, ea), before), before
            ):
                fact.undefine(ea, before[0])
                fact.create(ea, before)
