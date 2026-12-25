"""Addresses as code computes them, and whether one reaches a target: the
arithmetic of `xref to`'s computed accesses (addrs.py), without IDA.

A `Form` is a register's value: `base + off`, plus unknown integers times
`strides` (`qword_C3368 + 0x280 + 0x168*k`), from 0 up, or down where the
code counts down (`&g[15] - i*4`, a loop from an array's end). `base` is the
address an instruction named (IDA's symbol, an `adrp` page until its
`@PAGEOFF` completes it), 0 for a plain number; `frame` marks a value
relative to the stack pointer on entry (a spill slot's address); `root`,
one the code got without naming it (an argument, a value loaded, a call's
result: a pointer, or a number). An unknown value is None; times a
constant, it or a root is an index (`k * 0x168`). `least` and `most` are
the least and the largest each of those integers can be: 0 and any, where
the code doesn't say more (`i & 3`); `who`, which unknown each is, where
that is known: `i + i*2` is one, `i * 3`. `begins`: the value with every
index 0 is one the code has, a loop's first. `also`: the other values it
may be, where two branches of the code made one each (`x = c ? p + 0x10 :
q + 0x20`)."""

from functools import reduce
from itertools import product as pairs
from math import gcd
from operator import or_
from typing import NamedTuple

MAX_STRIDES = 2  # past two unknowns an address says too little
MAX_ALSO = 6  # the values one of several may be: past them, what they have in common
FEW = 16  # a number of as many bits is bounded by them: `(signed char)c`, not `(int)n >> 1`
MERGED = -1  # the root of a value from two roots: a pointer from more than one place
TRAP = -2  # the root of a pointer made so that following it traps
LOST = -3  # the root of a pointer made in a way not followed here
# a root below LOST: what a register held on entry that a function only saves for its caller
OLDER = 1 << 96  # in a root whose instruction has run again: a value from an earlier turn, which one isn't known
ANY = 1 << 64  # an index nothing bounds
_FAR = ANY**4  # and a number: past any that has bounds


class Form(NamedTuple):
    base: int
    off: int
    strides: tuple[int, ...] = ()
    frame: bool = False
    root: int = 0
    most: tuple[int, ...] = ()  # one for each stride; none given: ANY
    number: object = False  # on another way in, a number and no `root`: where the two met (regflow.made), or True
    also: tuple = ()  # of Forms
    who: tuple = ()  # one for each stride, 0 where it isn't known; none given: none is
    least: tuple = ()  # one for each stride; none given: 0
    begins: bool = False
    alt: object = 0  # which choice made its `also`, where that is known: another value with it goes along

    def each(self) -> list["Form"]:
        """The values it may be, one by one."""
        return [self._replace(also=(), alt=0), *self.also] if self.also else [self]

    def terms(self) -> list[tuple]:
        """(stride, its least index, its largest, which unknown) each."""
        n = len(self.strides)
        if not n:
            return []
        return list(zip(self.strides, *ranges(n, self.most, self.least), self.who or (0,) * n, strict=True))


def ranges(n: int, most: tuple, least: tuple) -> tuple[tuple, tuple]:
    """The least and the largest of each of `n` indexes, spelled out."""
    return least or (0,) * n, most or (ANY,) * n


class Minus(NamedTuple):
    """An unknown (`Form.who`) counted down: a stride is positive."""

    of: object


class Past(NamedTuple):
    """An unknown (`Form.who`) that is a root and `off`, or a number: which,
    `at` tells (Form.number)."""

    of: object
    off: int
    at: tuple


def bare(w):
    """What an unknown is named after."""
    while type(w) in (Minus, Past):
        w = w.of
    return w


STACK = Form(0, 0, (1,), True)  # somewhere in the stack


def opaque(root: int) -> Form:
    return Form(0, 0, (), False, root)


def const(n: int) -> Form:
    return Form(0, n)


def named(ea: int) -> Form:
    return Form(ea, 0)


def is_const(f: Form | None) -> bool:
    return f is not None and not (f.base or f.strides or f.frame or f.root or f.also)


def is_address(f: Form | None) -> bool:
    """An address in the database: a named base, not the stack's."""
    return f is not None and f.base != 0 and not f.frame


def _pointer(f: Form) -> bool:
    return bool(f.base or f.frame or f.root)


def _first(f: Form) -> bool:
    """Whether the code has the value with every index 0."""
    return f.begins or not f.strides


def _form(
    base: int, off: int, terms, frame: bool = False, root: int = 0, begins: bool = False, number: object = False
) -> Form:
    """A form of (stride, least index, largest, which unknown) terms, each
    stride positive and once, each unknown too: `i + i*2`, `i*8 - i`. A root
    added to a multiple of itself is an index, no pointer. Past
    MAX_STRIDES, one joins another, those with a bound first: `r*0x30 +
    (y&3)*0xc + (x&3)*4` steps by 0x30 and by 4."""
    terms = [(-s, -hi, -lo, w.of) if type(w) is Minus else (s, lo, hi, w) for s, lo, hi, w in terms]
    if root and any(w == root for *_, w in terms):
        terms, root = [*terms, (1, 0, ANY, root)], 0
    out: dict[int, tuple] = {}  # a stride: its least index, its largest
    ids: dict = {}
    for s, lo, hi, w in _gathered(terms) if len(terms) > 1 else terms:
        if s < 0:
            s, lo, hi, w = -s, -hi, -lo, w and Minus(w)
        if s:
            ids[s] = 0 if s in out else w
            out[s] = _wide(out.get(s, (0, 0)), (lo, hi))
    while len(out) > MAX_STRIDES:
        few, other = sorted(out, key=lambda s: (ANY in map(abs, out[s]), s))[:2]
        a, b = out.pop(few), out.pop(other)
        g = gcd(few, other)
        both = [
            x * ANY if abs(m) == ANY or abs(n) == ANY else (few * m + other * n) // g
            for x, m, n in zip((-1, 1), a, b, strict=True)
        ]
        ids[g] = 0
        out[g] = _wide(out.get(g, (0, 0)), both)
    strides = tuple(sorted(out))
    who = tuple(ids[s] for s in strides)
    number = number if root else False
    if not strides:
        return Form(base, off, (), frame, root, number=number)
    most, least = bounds([out[s] for s in strides])
    return Form(base, off, strides, frame, root, most, number, (), who if any(who) else (), least, begins)


def _wide(a, b) -> tuple[int, int]:
    """The least and the largest of a sum of two indexes."""
    return max(-ANY, a[0] + b[0]), min(ANY, a[1] + b[1])


def bounds(of) -> tuple[tuple, tuple]:
    """(`most`, `least`) as a Form has them, of a (least, largest) for each
    stride."""
    least, most = zip(*of, strict=True)
    return () if all(n == ANY for n in most) else tuple(most), tuple(least) if any(least) else ()


def nameless(f: Form) -> Form:
    """`f` with nothing said of which unknown each index is."""
    return f._replace(who=()) if f.who else f


def _gathered(terms) -> list[tuple]:
    """The terms, one for each unknown that is known."""
    out, of = [], {}
    for s, lo, hi, w in terms:
        if not w:
            out.append((s, lo, hi, w))
        else:
            t, a, b = of.get(w, (0, -ANY, ANY))
            of[w] = t + s, max(a, lo), min(b, hi)
    return out + [(s, lo, hi, w) for w, (s, lo, hi) in of.items()]


def lift(f, a: Form | None, b: Form | None = None) -> Form | None:
    """`f` of values that may be one of several: of each, and what comes of
    them. Two from one choice (`x*8 - x`) go together, each with its own;
    any others, each with each."""
    of, by = a.each() if a else [None], b.each() if b else [None]
    alts = {v.alt for v in (a, b) if v is not None and v.also}
    if len(alts) == 1 and (alt := alts.pop()):
        n = max(len(of), len(by))
        out = [f(x) if b is None else f(x, y) for x, y in zip(of * (n // len(of)), by * (n // len(by)), strict=True)]
        if None in out:
            return None
        return out[0] if len(set(out)) == 1 else out[0]._replace(also=tuple(out[1:]), alt=alt)
    out = None
    for n, (x, y) in enumerate(pairs(of, by)):
        v = f(x) if b is None else f(x, y)
        out = v if not n else join(out, v)
        if out is None:
            return None
    return out


def plus(a: Form | None, b: Form | None) -> Form | None:
    """`a + b`: a number or an index added to an address (or to the stack's);
    two addresses added say nothing."""
    if a is None or b is None:
        return None
    if a.also or b.also:
        return lift(plus, a, b)
    if _pointer(a) and _pointer(b):
        if not _named_root(a) or a.root != b.root or (b := times(b, 1)) is None:  # `i + i`
            return None
    if _pointer(b):
        a, b = b, a
    a = _counted(a, b)
    if not b.strides:
        return a._replace(off=a.off + b.off)
    first = _first(a) and _first(b)
    return _form(a.base, a.off + b.off, a.terms() + b.terms(), a.frame, a.root, first, a.number)


def _named_root(f: Form) -> bool:
    """Whether its root is one value, not one of several, one lost or one
    from an earlier turn."""
    return 0 < f.root < OLDER or f.root < LOST


def _own(f: Form):
    """What `times` names the index it makes of a root after. One that may
    be a number instead (`i + 1 == n ? 0 : i + 1`) is another unknown, from
    0 on, whatever it adds to the root."""
    if not _named_root(f) or f.number is True:
        return 0
    return Past(f.root, f.off, f.number) if f.number else f.root


def _counted(a: Form, b: Form) -> Form:
    """`a`, or the index `times` makes of it, where `b` has a multiple of
    its root and `_form` would take the two for one."""
    return times(a, 1) if a.number and a.root in map(bare, b.who) else a


def up(w):
    """The unknown itself, of one counted down."""
    return w.of if type(w) is Minus else w


def low(a: Form, place: int, size: int) -> Form | None:
    """The low `size` bytes of a root, or of what is added to one: an index
    (`(int)i`); `place`: what names of it end with (regflow.py)."""
    if not _named_root(a) or a.base or a.frame:
        return None
    if a.number:
        return _form(0, min(a.off, 0), [(1, 0, ANY, 0), *a.terms()])
    return _form(0, a.off, [(1, 0, ANY, (place, a.root, size)), *a.terms()])


def wrapped(a: Form | None, bits: int) -> Form | None:
    """A number that `bits` bits hold, the lowest of them signed: `i +
    0xffffffff` is `i - 1`."""
    if a is None or a.also:
        return a and lift(lambda v: wrapped(v, bits), a)
    off = signed(a.off, bits)
    return a if _pointer(a) or off == a.off else a._replace(off=off)


def signed(n: int, bits: int) -> int:
    n &= (1 << bits) - 1
    return n - (1 << bits) if n >> (bits - 1) else n


def minus(a: Form | None, b: Form | None) -> Form | None:
    """`a - b` for a number `b`, a multiple of what `a` has (`i*8 - i`), or
    an index from an address (`&g[15] - i*4`) or a number (`15 - i`)."""
    if is_const(b):
        return plus(a, const(-b.off))
    if a is None or b is None:
        return None
    if a.also or b.also:
        return lift(minus, a, b)
    down = is_address(a) or not (a.frame or a.root and _pointer(b))
    b = times(b, 1)
    has = {_own(a), *map(up, a.who)}
    if b is None or not (down or all(w and up(w) in has for w in b.who or (0,))):
        return None
    a = _counted(a, b)
    terms = a.terms() + [(-s, lo, hi, w) for s, lo, hi, w in b.terms()]
    return _form(a.base, a.off - b.off, terms, a.frame, a.root, _first(a) and _first(b))


def less(a: Form | None, b: Form | None) -> Form | None:
    """`minus`, and an address less a number nothing is known of."""
    return minus(a, times(None, 1) if b is None and is_address(a) else b)


def times(a: Form | None, n: int) -> Form | None:
    """`a * n` (an unknown or a root: an index); an address scaled says
    nothing."""
    if a is None:
        return _form(0, 0, [(n, 0, ANY, 0)]) if n else const(0)
    if a.also:
        return lift(lambda v: times(v, n), a)
    if a.base or a.frame:
        return None
    if a.root:
        if not n:
            return const(0)
        off = min(a.off, 0) if a.number else a.off  # `i = i + 1 == n ? 0 : i + 1`
        return _form(0, off * n, [(n, 0, ANY, _own(a)), *_scaled(a, n)])
    return _form(0, a.off * n, _scaled(a, n), begins=a.begins)


def _scaled(a: Form, n: int) -> list[tuple]:
    return [(s * n, lo, hi, w) for s, lo, hi, w in a.terms()]


def span(a: Form) -> tuple[int, int]:
    """The least and the largest number `a` may be; beyond ANY, nothing
    bounds it."""
    lo, hi = (a.off + sum(s * r[n] for s, *r, _ in a.terms()) for n in (0, 1))
    return lo, hi


def _ends(a: Form) -> tuple[int, int]:
    """`span`, -_FAR or _FAR for the side nothing bounds."""
    lo, hi = span(a)
    down, up = (any(abs(r[n]) == ANY for _, *r, _ in a.terms()) for n in (0, 1))
    return -_FAR if down else lo, _FAR if up else hi


def _step(a: Form | None) -> tuple[int, int]:
    """The bit in steps of which a number with an index goes, and what its
    bits below that are: 16 and 4 of `i*0x30 + 4`."""
    if a is None or _pointer(a):
        return 1, 0
    every = reduce(or_, a.strides)
    return every & -every, a.off % (every & -every)


def masked(a: Form | None, mask: int) -> Form:
    """`a & mask`: a number from 0 to `mask`, in the steps `a` and the mask
    leave (`(unsigned char)(i * 16)`)."""
    if a is not None and a.also:
        return lift(lambda v: masked(v, mask), a)
    if is_const(a):
        return const(a.off & mask)
    if a is not None and not _pointer(a) and mask & (mask + 1) == 0:
        lo, hi = span(a)
        if 0 <= lo and hi <= mask:
            return a  # it keeps every bit
    step, at = _step(a)
    high = mask & -step
    if not high:
        return const(at & mask)
    low = high & -high
    return Form(0, at & mask, (low,), most=(high // low,))


def floored(a: Form | None, low: int) -> Form | None:
    """`a & -low` of a number, `low` a power of two: rounded down."""
    if a is not None and a.also:
        return lift(lambda v: floored(v, low), a)
    if a is None or _pointer(a):
        return None
    if all(s % low == 0 for s in a.strides):
        return a._replace(off=a.off & -low)
    lo, hi = _ends(a)
    return _between(lo if lo == -_FAR else lo & -low, hi, low)


def _between(lo: int, hi: int, step: int, off: int = 0) -> Form:
    """`off` and a number nothing is known of but its bounds, _FAR or not,
    and that it goes in steps of `step`: an index that may be 0, as any."""
    lo = -ANY if lo == -_FAR else _ceil(lo, step)
    hi = ANY if hi == _FAR else hi // step
    first = lo if lo > 0 else min(hi, 0)
    most, least = bounds([(lo if lo == -ANY else lo - first, hi if hi == ANY else hi - first)])
    return Form(0, off + first * step, (step,), most=most, least=least)


def extended(a: Form | None, bits: int) -> Form:
    """The low `bits` bits of `a`, sign-extended (`(signed char)c`): what a
    number they hold is, else one they hold, in the steps of `a`."""
    if a is not None and a.also:
        return lift(lambda v: extended(v, bits), a)
    if is_const(a):
        return const(signed(a.off, bits))
    half = 1 << (bits - 1)
    if a is not None and not _pointer(a):
        lo, hi = span(a)
        if -half <= lo and hi < half:
            return a
    step, at = _step(a)
    if step > half:
        return const(signed(at, bits))
    return Form(0, at, (step,), most=((half - 1 - at) // step,), least=(-(half // step),))


def shifted(a: Form | None, by: int, bits: int, sign: bool) -> Form | None:
    """`a >> by` for `a` of `bits` bits: exact where the bits it drops are
    the same for any index (`(i << 32) >> 30`), else a number that the
    bounds of `a`, or the bits kept, bound (`(signed char)c` is `c << 24 >>
    24`). An index nothing bounds is taken to stay within the bits."""
    if a is not None and a.also:
        return lift(lambda v: shifted(v, by, bits, sign), a)
    if is_const(a):
        return const((signed(a.off, bits) if sign else a.off & ((1 << bits) - 1)) >> by)
    if not by:
        return a if a is None or not _pointer(a) else None
    left, exact = bits - by, None
    if a is not None and not _pointer(a):
        if not any(s & ((1 << by) - 1) for s in a.strides):
            exact = a._replace(off=a.off >> by, strides=tuple(s >> by for s in a.strides))
        lo, hi = _ends(a)
        top = 1 << (bits - sign)
        fits = (-top if sign else 0) <= lo and hi < top
        few = left - _step(exact)[0].bit_length() < FEW  # of the index's own: `(short)i * 16`
        if fits or not few and (sign or exact is not None and lo >= 0) and _FAR in (-lo, hi):
            return exact or _between(lo if lo == -_FAR else lo >> by, hi if hi == _FAR else hi >> by, 1)
    elif left > FEW and sign:
        return None
    return extended(exact, left) if sign else masked(exact, (1 << left) - 1)


def either(a: Form | None, n: int) -> Form | None:
    """`a | n`: `a + n` where every `a` has zeros at the bits of `n`; else
    `n` and what `a` has beside its bits, in steps of the lowest bit either
    has (`i*0x20 | 0x80`), or, `n` below 0, from it to -1."""
    if a is not None and a.also:
        return lift(lambda v: either(v, n), a)
    if is_const(a):
        return const(a.off | n)
    if n < 0:
        return plus(masked(a, ~n), const(n))
    if a is None or _pointer(a):
        return None
    if any(v & ((1 << n.bit_length()) - 1) for v in (a.off, *a.strides)):
        bits = reduce(or_, (n, a.off, *a.strides))
        lo, hi = _ends(a)
        return _between(0 if lo >= 0 else lo if lo == -_FAR else lo - n, hi, bits & -bits, n)
    return plus(a, const(n))


def product(a: Form | None, b: Form | None) -> Form | None:
    """`a * b`, one of them a number."""
    if is_const(b):
        return times(a, b.off)
    if is_const(a):
        return times(b, a.off)
    return None


def symbol(a: Form | None, n: int) -> Form | None:
    """`a + n` where `n` completes the address IDA names (`ADD X8, X8,
    #g@PAGEOFF`, `[X8,#g@PAGEOFF]`): an `adrp` page becomes the symbol,
    an object file's page 0 too."""
    if a is None:
        return None
    if a.also:
        return lift(lambda v: symbol(v, n), a)
    if not (a.frame or a.root or a.off):
        return a._replace(base=a.base + n)
    return plus(a, const(n))


def _rank(f: Form) -> int:
    """How far code follows a value on one of two ways in: a number (null, a
    register's use before), a pointer that traps, what the caller had in a
    register, a pointer."""
    if not _pointer(f):
        return 0
    return 1 if f.root == TRAP else 2 if f.root < LOST else 3


def meet(a: Form | None, b: Form | None) -> Form | None:
    """A value on two ways in, `a` on the first: the same, or the same base
    stepped by a constant (a pointer walking a table, a counter): from where
    `a` is, up or down to `b`, the step a stride; two roots at the same
    offset, a MERGED one; the one code follows further (_rank), but for the
    stack's. An index the two bound differently, or one of them alone has,
    has no bound: in a loop it may grow each time."""
    if a is None or b is None or a == b:
        return a if a == b else None
    if a.also or b.also:
        return _each(a, b) or meet(reduce(_both, a.each()), reduce(_both, b.each()))
    number = a.number if a.number == b.number else True  # another number, or the first
    number = number if _pointer(a) and _pointer(b) else True
    if _rank(a) != _rank(b):
        most = max(a, b, key=_rank)
        return None if most.frame else most._replace(number=number and most.root != 0)
    if a.root and b.root and a.root != b.root:
        if (a.off, a.strides) != (b.off, b.strides) or a.base or b.base or a.frame or b.frame:
            return None
        d, root = 0, MERGED
    elif a.base != b.base or a.frame != b.frame or a.root != b.root:
        return None
    else:
        a, b = _close(a, b)
        d, root = b.off - a.off, a.root
    x, y = ({s: (lo, hi, w) for s, lo, hi, w in v.terms()} for v in (a, b))
    steps = {}
    for s in sorted(x | y):
        (lo, hi, _), (lo2, hi2, _) = x.get(s, (0, 0, 0)), y.get(s, (0, 0, 0))
        steps[s] = lo if lo == lo2 else -ANY, hi if hi == hi2 else ANY
    who = {} if d else {s: x[s][2] for s in x.keys() & y.keys() if x[s][2] == y[s][2]}
    if d:
        steps = _stepped(steps, d)
    begins = _first(a) or not d and _first(b)
    return _form(a.base, a.off, [(s, *r, who.get(s, 0)) for s, r in steps.items()], a.frame, root, begins, number)


def _each(a: Form, b: Form) -> Form | None:
    """`meet` of two that may be the same several pointers (`p = c ? g : h`,
    stepped): of each and its own."""
    x, y = ({(v.base, v.frame, v.root): v for v in f.each()} for f in (a, b))
    if x.keys() != y.keys() or not len(x) == len(a.each()) == len(b.each()):
        return None
    out = [meet(v, y[k]) for k, v in x.items()]
    if None in out or len(set(out)) < len(out):
        return None
    alike = a.alt == b.alt and list(x) == list(y)
    return out[0]._replace(also=tuple(out[1:]), alt=a.alt if alike else 0)


def _close(a: Form, b: Form) -> tuple[Form, Form]:
    """Two numbers, signed if that is what brings them together: -1 as 32
    bits have it, and the 0 after it."""
    narrow = all(-(1 << 31) <= v.off < 1 << 32 for v in (a, b))  # not `i << 32`, one less each turn
    if _pointer(a) or _pointer(b) or not narrow or not 1 << 31 <= abs(a.off - b.off) <= 1 << 32:
        return a, b
    return wrapped(a, 32), wrapped(b, 32)


def _stepped(steps: dict[int, tuple], d: int) -> dict[int, tuple]:
    """The strides, each with its least index and its largest, and a step of
    `d` too: one it is a multiple of has any index that way then, but for
    one whose bound ends before it (`t[i].arr[j & 3]`); past MAX_STRIDES,
    the step it has in common with another."""
    way, d = (0, ANY) if d > 0 else (-ANY, 0), abs(d)
    steps = dict(steps)

    def within() -> int | None:
        s = max((s for s in steps if d % s == 0), default=None)
        room = s is not None and s != d and len(steps) < MAX_STRIDES
        return None if room and s * (steps[s][1] - steps[s][0]) < d else s

    while (s := within()) is None and len(steps) >= MAX_STRIDES:
        s = max(steps, key=lambda s: gcd(s, d))
        if gcd(s, d) == 1:
            return steps | {d: way}  # too many
        way, d = _any(steps.pop(s), way), gcd(s, d)
    d = d if s is None else s
    way = _any(steps.pop(d, (0, 0)), way)
    for s in [s for s in steps if s % d == 0]:  # what the step already reaches is no other stride
        way = _any(steps.pop(s), way)
    return dict(sorted({**steps, d: way}.items()))


def _any(a: tuple, b: tuple) -> tuple[int, int]:
    """No bound on the sides of 0 that either index goes to."""
    return -ANY if a[0] or b[0] else 0, ANY if a[1] or b[1] else 0


def _both(a: Form | None, b: Form | None) -> Form | None:
    """`meet` of two that neither comes first of: from the lower one up, or
    from the higher of two counted down."""
    if a is None or b is None:
        return None
    a, b = _close(a, b)
    down = bool(a.strides or b.strides) and not any(hi for v in (a, b) for _, _, hi, _ in v.terms())
    return meet(b, a) if a.off != b.off and (a.off > b.off) != down else meet(a, b)


def join(a: Form | None, b: Form | None) -> Form | None:
    """A value where two branches meet, no loop: both, when what they have
    in common (`_both`) says less than they do."""
    if a is None or b is None or a == b:
        return a if a == b else None
    both = list(dict.fromkeys((*a.each(), *b.each())))
    if a.also or b.also:
        plain = [both[0]]
        for v in both[1:]:  # each that is no other's: two roots at one offset are one
            n = next((n for n, w in enumerate(plain) if _covers(w, v)), None)
            if n is None:
                plain.append(v)
            else:
                plain[n] = _both(plain[n], v)
        both = plain
    elif _covers(a, b):
        return _both(a, b)
    if len(both) == 1:
        return both[0]
    if len(both) > MAX_ALSO or any(v.frame or _rank(v) != _rank(both[0]) for v in both):
        return reduce(_both, both)
    return both[0]._replace(also=tuple(both[1:]))


def _covers(a: Form, b: Form) -> bool:
    """Whether what `a` and `b` have in common is as much as either says: no
    step of its own between them."""
    v = _both(a, b)
    return v is not None and set(v.strides) == {*a.strides, *b.strides}


def unbounded(a: Form) -> Form:
    """`a` with nothing said of its indexes but which way they go."""
    if not (a.most or a.least):
        return a
    most, least = bounds([_any((lo, hi), (0, 0)) for _, lo, hi, _ in a.terms()])
    return a._replace(most=most, least=least)


def settled(off: int, strides: tuple, most: tuple, least: tuple = ()) -> tuple[int, tuple, tuple]:
    """An access that starts below what its code names and reaches it by its
    indexes, as from its first element there: (offset, `most`, `least`).
    `table[(c & 0xff) - 65]`'s first is at 0, and it has 190 more."""
    of = [list(r) for r in zip(*ranges(len(strides), most, least), strict=True)]
    up = [n for n, (_, hi) in enumerate(of) if hi]
    if off >= 0 or not up:
        return off, most, least
    small, large = up[0], up[-1]
    for n in (
        min(-off // strides[large], of[large][1]),
        _ceil(-off, strides[large]),
    ):  # `grid[r - 1][c - 1]`; `grid[r - 1][c]`
        rest = off + n * strides[large]
        m = _ceil(-rest, strides[small]) if rest < 0 else 0
        used = {small: m, large: n} if small != large else {small: m + n}
        if all(k <= of[at][1] for at, k in used.items()):
            for at, k in used.items():
                of[at] = [0, of[at][1] if of[at][1] == ANY else of[at][1] - k]
            return rest + m * strides[small], *bounds(of)
    return off, most, least


def _ceil(a: int, b: int) -> int:
    return -(-a // b)


def _near(k0: int, k1: int, lo: int, hi: int) -> int | None:
    """The index from `k0` to `k1`, and from `lo` to `hi`, nearest 0."""
    k0, k1 = max(k0, lo), min(k1, hi)
    return None if k0 > k1 else max(k0, min(k1, 0))


def reach(at: int, strides: tuple, size: int, target: int, width: int, cap: int, most: tuple = (), least: tuple = ()):
    """Whether an access of `size` bytes at `at + Σ strides·k` can touch
    `width` bytes at `target`, each index from its `least` to its `most`.
    None: never; ("hit", k): with these indexes, one for each stride, the
    smaller first; None: it has none; ("over", k): only with one past
    `cap`, either way."""
    lo, hi = target - size + 1, target + width - 1  # where the access may start
    if not strides:
        return ("hit", None) if lo <= at <= hi else None
    of = list(zip(*ranges(len(strides), most, least), strict=True))
    if len(strides) == 1:
        s = strides[0]
        k = _near(_ceil(lo - at, s), (hi - at) // s, *of[0])
        return None if k is None else ("hit" if abs(k) <= cap else "over", (k,))
    if k := _reach_two(at, strides, lo, hi, [(max(a, -cap), min(b, cap)) for a, b in of]):
        return "hit", k
    return ("over", k) if (k := _reach_two(at, strides, lo, hi, of)) else None


def _reach_two(at: int, strides: tuple, lo: int, hi: int, of: list) -> tuple[int, int] | None:
    """The indexes that put `at` from `lo` to `hi`: a row, the larger
    stride's, nearest there, then what is left in it."""
    (s1, s2), ((lo1, hi1), (lo2, hi2)) = strides, of
    turn = s1 // gcd(s1, s2)  # further on, the same places in a step again
    ways = []
    if hi1 or not lo1:  # up in a row that starts at or below
        top = min(hi2, (hi - at) // s2)
        ways.append(range(top, max(lo2 - 1, top - turn), -1))
    if lo1:  # down in one that starts at or above
        low = max(lo2, _ceil(lo - at, s2))
        ways.append(range(low, min(hi2 + 1, low + turn)))
    for way in ways:
        for k2 in way:
            row = at + s2 * k2
            k1 = _near(_ceil(lo - row, s1), (hi - row) // s1, lo1, hi1)
            if k1 is not None:
                return k1, k2
            if _ceil(lo - row, s1) > hi1 if way.step < 0 else (hi - row) // s1 < lo1:
                break  # the next are further
    return None


def reach_every(
    at: int,
    strides: tuple,
    size: int,
    target: int,
    width: int,
    period: int,
    cap: int,
    most: tuple = (),
    least: tuple = (),
    field: int = 0,
):
    """`reach` for the field at `target` of every record of a table, those
    `period·j` bytes on (j ≥ 0), `field` bytes into it: ("hit", None): one
    of any record; ("hit", (j,)): of record j; ("over", (j,)): of those
    past `cap` alone; ("view", None): by steps of another size than a
    record's (a table's words, one by one)."""
    of = list(zip(*ranges(len(strides), most, least), strict=True)) if strides else []
    d = at - target
    inner = [(s, *r) for s, r in zip(strides, of, strict=True) if s % period]
    if d + sum(s * hi for s, (_, hi) in zip(strides, of, strict=True)) + size <= 0:
        return None  # it stays below
    lowest = d + sum(s * lo for s, (lo, _) in zip(strides, of, strict=True) if s % period == 0)

    def record(d: int) -> int:  # the first whose field ends past there
        return max(0, (d - width) // period + 1)

    def touches(d: int) -> bool:
        r = d % period
        return r < width or r + size > period

    if not inner:
        if not strides:
            j = record(d)
            return None if period * j >= d + size else ("hit" if j <= cap else "over", (j,))
        if not touches(d):
            return None
        j = record(lowest)
        return ("hit", None) if j <= cap else ("over", (j,))
    if len(inner) == 1:
        s, lo, hi = inner[0]
        if len(strides) > 1:  # `t[i].arr[j]`: in its record
            first = (d + field) % period
            k = _near(
                _ceil(max(field - size + 1, 0) - first, s), (min(field + width - 1, period - size) - first) // s, lo, hi
            )
            j = record(lowest)
            return None if k is None else ("hit", None) if j <= cap else ("over", (j,))
        if abs(lo) < ANY and hi < ANY:  # `t[2].arr[i & 3]`
            lo = max(lo, _ceil(1 - size - d, s))  # not below the table
            for k in sorted(range(max(lo, -period), min(hi, max(lo, 0) + period) + 1), key=abs):
                j = record(d + s * k)
                if period * j < d + s * k + size:
                    return "hit" if j <= cap else "over", (j,)
            return None
    step = reduce(gcd, strides, period)
    r = d % step
    return ("view", None) if r < width or r + size > step else None
