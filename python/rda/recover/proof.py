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
_ARGUMENTS = a64.bits(*range(8))
_X8 = a64.bits(8)  # where a function is told to put the structure it returns
_SWIFT = a64.bits(20, 22)  # an object, an asynchronous function's frame: what Swift hands its functions
PROVED, HINTED, SWIFTS, PLAIN = 3, 2, 1, 0  # what the code says (`sign`)
_SAMPLE, _FIRST, _SHARE = 4000, 16, 20


def sign(code: list[int], own: int, on: bool) -> int:
    """Whether the code does what no whole function does, what few do, or
    what Swift's do (some in a program of C are too few for `carried`).
    `own`: the registers in which this program's functions may get or return
    something else (`carried`); `on`: it goes on in what may be a part
    itself, which may look at what this one leaves."""
    if _lends(code) or proved(code, own, on, _KEPT & ~_SWIFT):
        return PROVED
    if _hinted(code, own):
        return HINTED
    return SWIFTS if proved(code, own, on) else PLAIN


def proved(code: list[int], own: int, on: bool, kept: int = _KEPT) -> bool:
    """It reads a register or the flags that no caller sets for a function,
    changes a register that isn't its own, returns with the stack moved, or
    leaves a value where no caller looks."""
    kept, scratch = kept & ~own, _SCRATCH & ~own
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
            elif base == _SP and not called and saved & ~there & (kept | scratch | (0 if own else _X8)):
                return True  # where its caller keeps them, or passes them on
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
    if asked and not stored or sp > 0 and not called:
        return True
    if on:
        return sp < 0 and not called
    # a function it goes on in takes nothing more: only assembly leaves it that
    results = a64.bits(*range(4 if own else 2))
    return _returns(code) and (sp < 0 and not called or compared or bool(left & _LEFT & ~results & ~own))


def _returns(code: list[int]) -> bool:
    return a64.jump(code[-1]) is None and code[-1] >> 21 & 7 == 2


def _lends(code: list[int]) -> bool:
    """Without a frame, it passes on an address in the stack, or returns
    having put something there: it is its caller's."""
    lent, put, got = 0, False, False
    for w in code:
        if a64.calls(w) or a64.moves(w) != 0 or (used := a64.uses(w)) is None:
            return False
        lent &= ~(used[0] | used[1])
        if w & 0xFF8003E0 == 0x910003E0 and w >> 10 & 0xFFF:  # add xN, sp, #n; `mov x0, sp` asks where the stack is
            lent |= a64.bits(w & 31) & _ARGUMENTS
        if a64.is_memory(w) and w >> 5 & 31 == _SP:
            put, got = put or not a64.is_load(w), got or a64.is_load(w)
    return bool(lent) or put and not got and _returns(code)


def _hinted(code: list[int], own: int) -> bool:
    """Without a frame, it uses the stack, where few functions get an
    argument, or returns with something in `x2` to `x15`, as few do."""
    left, stack = 0, False
    for w in code:
        if a64.calls(w) or a64.moves(w) != 0 or (used := a64.uses(w)) is None:
            return False
        # what an atomic access gives is often of no use: `ldadd w8, w8, [x0]`
        left = left & ~(used[0] | used[1]) if w & 0x3B200C00 == 0x38200000 else left & ~used[0] | used[1]
        stack |= a64.is_memory(w) and w >> 5 & 31 == _SP
    results = a64.bits(*range(4 if own else 2))
    return stack or _returns(code) and bool(left & _LEFT & ~results & ~own)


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


def among(held: list[tuple[int, int | None]]) -> set[int]:
    """The parts, of each function's `sign` (none: it is a whole one). A
    compiler puts them one after another, behind the functions of a file. So
    they are those proved, those hinted at with one, and all between two of
    them, with nothing else there; and those like Swift's right beside them.
    What calls one says little: a linker makes one of several files' alike."""
    out: set[int] = set()
    group: list[tuple[int, int]] = []
    for f, one in (*held, (0, None)):
        if one is not None:
            group.append((f, one))
            continue
        if any(one == PROVED for _, one in group):
            sure = [i for i, (_, one) in enumerate(group) if one >= HINTED]
            first, last = sure[0], sure[-1]
            while first and group[first - 1][1]:
                first -= 1
            while last + 1 < len(group) and group[last + 1][1]:
                last += 1
            out.update(f for f, _ in group[first : last + 1])
        group = []
    return out
