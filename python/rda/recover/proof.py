"""Which code is no function, but a part a compiler outlined from several:
what `outlined` marks, told from the instructions alone.

What a whole function reads and leaves is the ABI's. A program's own language
may have another, which `carried` finds."""

from collections import Counter

from . import a64

_SP = 31
_KEPT = a64.bits(*range(19, 30))  # what a function gives back as it was
_SCRATCH = a64.bits(*range(9, 15))  # no argument comes in these; in x15 it may
_LEFT = a64.bits(*range(16))  # a stub leaves values in x16 and x17
_SAMPLE, _FIRST, _SHARE = 4000, 16, 20


def proved(code: list[int], own: int, on: bool) -> bool:
    """The code does what no whole function does: it reads a register or the
    flags that no caller sets for one, changes a register that isn't its
    own, returns with the stack moved, or leaves a value where no caller
    looks. `own`: the registers in which this program's functions may get or
    return something else (`carried`); `on`: it goes on in what may be a part
    itself, which may look there."""
    kept, scratch = _KEPT & ~own, _SCRATCH & ~own
    there = left = 0  # registers: set or saved here; set, and not read since
    sp, flags, compared, called, stored, asked = 0, False, False, False, False, False
    for w in code:
        if a64.calls(w):  # one that saves registers for its caller, maybe
            called, compared, left = True, False, 0
            continue
        if (used := a64.uses(w)) is None or (by := a64.moves(w)) is None:
            return False
        reads, writes, does = used
        memory, load, base = a64.is_memory(w), a64.is_load(w), w >> 5 & 31
        new = reads & ~there
        if memory and not load:  # `setjmp` keeps them all; a function saves those it changes
            stored = True
            saved = a64.bits(w & 31, w >> 10 & 31) if w >> 28 & 3 == 2 else a64.bits(w & 31)
            new &= ~(saved & ~a64.bits(base))
            if base == _SP and (sp < 0 or by):
                there |= saved
            elif base == _SP and not called and saved & kept & ~there:  # where its caller keeps them
                return True
        if not called:
            if new & (kept | scratch) or does & a64.READS_FLAGS and not flags:
                return True
            asked |= memory and load and base == 8 and bool(new & 1 << 8)
            if (not load or base == _SP) and writes & ~there & kept:
                return True
        there |= writes
        left &= ~reads
        # without optimization, a compare is a `subs` whose result nothing reads
        left = left & ~writes if load or a64.zeroes(w) or does & a64.SETS_FLAGS else left | writes
        if does & a64.READS_FLAGS:
            compared = False
        if does & a64.SETS_FLAGS:
            flags, compared = True, not writes
        sp += by
    # what lies at x8 is a structure to return: read, for its bit fields, only to be stored
    if sp and not called or asked and not stored:
        return True
    if on:
        return False
    returns = a64.jump(code[-1]) is None and code[-1] >> 21 & 7 == 2
    results = a64.bits(*range(4 if own else 2)) if returns else a64.bits(*range(9))
    return compared or bool(left & _LEFT & ~results & ~own)


def carried(whole: list[list[int]]) -> int:
    """The registers that prove nothing here: all of `_KEPT` and `_SCRATCH`,
    where functions get something in one, as Dart's, OCaml's and Haskell's
    do: one in 20 of those that are no parts reads it, by its first
    instructions, without setting it."""
    found: Counter[int] = Counter()
    for code in whole:
        there = got = 0
        for w in code:
            if a64.calls(w) or a64.leaves(w) or a64.branches(w) or (used := a64.uses(w)) is None:
                break
            reads, writes, _ = used
            if a64.is_memory(w) and not a64.is_load(w):  # saved
                reads &= a64.bits(w >> 5 & 31)
            got |= reads & ~there
            there |= writes
        found.update(r for r in range(9, 30) if (got & (_KEPT | _SCRATCH)) >> r & 1)
    return _KEPT | _SCRATCH if any(n > 2 and n * _SHARE > len(whole) for n in found.values()) else 0


def sample(functions: list[int]) -> tuple[list[int], int]:
    """Those `carried` looks at, and how many instructions of each."""
    return functions[:: len(functions) // _SAMPLE + 1], _FIRST


def among(held: list[tuple[int, bool | None]], callers) -> set[int]:
    """Those proved, and those between two that are, with nothing else
    there: a compiler puts them one after another, behind the functions of a
    file. So what calls one (`callers`) stands before the group's end, and
    behind the parts of the file before, or where what calls those proved
    does."""
    out: set[int] = set()
    before = 0  # the last part of the file before
    group: list[tuple[int, bool]] = []
    for here, one in (*held, (1 << 64, None)):
        if one is not None:
            group.append((here, one))
            continue
        if sure := [f for f, one in group if one]:
            first = min(before, *(c for f in sure for c in callers(f)))
            between = [f for f, one in group if not one and sure[0] < f < sure[-1]]
            out.update(sure, (f for f in between if all(first <= c < here for c in callers(f))))
            before = sure[-1]
        group = []
    return out
