"""What a function's registers hold as addresses, block by block: the pass
over its flow that both of `addrs.py`'s readers share, AArch64's
instructions (`a64.py`) and Hex-Rays' microcode (`micro.py`).

A state maps a register (or a stack slot) to its value (affine.Form),
kept where every way into a block agrees; a pointer or a counter stepping
by a constant is made a stride. An index nothing more is known of is
named after what made it (affine.Form.who): an instruction and its
register (`made`), a block where ways that differ meet, or its root. The
name ends where that runs again: the next is another value, and so is
an opaque one (affine.OLDER).

An access is a tuple, as `addrs.py` keeps them on disk: `Access`."""

import bisect
import heapq
from typing import NamedTuple

from . import affine, err

_WORK = 10_000_000  # the values met in a function before it is given up: some 15 s
_STEPS = 16  # the instructions that take as long as a state's values met once
_CHANGES = 6  # a register's values at a block's end before it is forgotten there

ENTRY, LOAD, CALL, AUTH = 0, 1, 2, 3  # what put an opaque value in its register (root)

BULK = {  # callee: ((pointer argument, size argument, writes), …)
    "memset": ((0, 2, True),),
    "bzero": ((0, 1, True),),
    "memcpy": ((0, 2, True), (1, 2, False)),
    "memmove": ((0, 2, True), (1, 2, False)),
}


class Access(NamedTuple):
    """What an instruction, or a call of `call` (BULK), reads or writes: at
    the address an affine.Form's fields of the same names give."""

    ea: int
    base: int
    off: int
    strides: tuple
    size: int
    write: bool
    call: str | None
    root: int
    most: tuple
    value: object  # what it writes, where that is a number: its text; a pair's, two
    least: tuple = ()
    begins: bool = False
    nth: int = 0  # of the places it may be, while a reader puts an instruction's together


def access(ea: int, v, size: int, write: bool, call=None, value=None) -> Access:
    return Access(ea, v.base, v.off, v.strides, size, write, call, v.root, v.most, value, v.least, v.begins)


class Callees(NamedTuple):
    """The functions a reader knows: `bulk`, BULK's by address; `probes`,
    those that check there is room for a large frame."""

    bulk: dict
    probes: frozenset


def root(ea: int, kind: int, reg: int) -> int:
    """An opaque value's id: what put it in `reg` (ENTRY, LOAD, CALL, AUTH),
    where. Never 0, which is none."""
    return ea + 1 << 10 | kind << 8 | reg & 0xFF


def kind(r: int) -> int:
    return r >> 8 & 3


def where(r: int) -> int:
    return ((r & affine.OLDER - 1) >> 10) - 1


def made(v, ea: int, reg):
    """`v`, which the instruction at `ea` puts in `reg`: its index named, if
    it is one nothing names; which of a root and a number it is; and which
    choice, if it is one of several."""
    if v is None:
        return None
    if v.also and not v.alt:
        v = v._replace(alt=(ea, reg))
    if v.number is True or v.also and any(w.number is True for w in v.also):
        alt = v.alt
        v, *also = (w._replace(number=w.number and (ea, reg)) for w in v.each())
        v = v._replace(also=tuple(also), alt=alt)
    return v._replace(who=((ea, reg),)) if len(v.strides) == 1 and not v.who else v


def _place(w) -> int:
    """Where what an index is named after is: a root's instruction, another's
    (`made`, affine.low)."""
    w = affine.bare(w)
    return where(abs(w)) if isinstance(w, int) else w[0]


def _outlived(v, of):
    """`v` where the places `of` holds run again: without the names of the
    indexes made there, and a root from there one of an earlier turn."""
    if v.who and any(w and (of(_place(w)) or type(m := affine.up(w)) is affine.Past and of(m.at[0])) for w in v.who):
        v = affine.nameless(v)
    if v.number and v.number is not True and of(v.number[0]):
        v = v._replace(number=True)
    if 0 < v.root < affine.OLDER and kind(v.root) != ENTRY and of(where(v.root)):
        v = v._replace(root=v.root | affine.OLDER)
    if v.also:
        v = v._replace(also=tuple(_outlived(w, of) for w in v.also), alt=0 if v.alt and of(v.alt[0]) else v.alt)
    return v


def s64(v: int) -> int:
    v &= (1 << 64) - 1
    return v - (1 << 64) if v >> 63 else v


def _order(entry: int, succs: dict[int, list[int]]) -> dict[int, int]:
    """Each block reached from `entry` → its place in the flow (reverse
    postorder): after every block that leads to it, but for loops."""
    out, seen, todo = [], {entry}, [(entry, iter(succs[entry]))]
    while todo:
        b, rest = todo[-1]
        s = next((s for s in rest if s not in seen), None)
        if s is None:
            out.append(b)
            todo.pop()
        else:
            seen.add(s)
            todo.append((s, iter(succs[s])))
    return {b: i for i, b in enumerate(reversed(out))}


class Reader:
    """A function as `run` follows it. A reader has these: `step(i, st,
    out)` does an instruction to the state and adds what it accesses to
    `out`; `forget(st, reg)` makes a register unknown; `at(i)`: an
    instruction's address; `calls(i)`: whether it is a call; `jumps(i)`: or
    a jump that nothing says where to."""

    def __init__(self, f: int, width: int, sp):
        self.f, self.width, self.sp = f, width, sp  # `width`: a pointer's; `sp`: the stack pointer's key
        self.frame: tuple | None = None  # the variables IDA has in its stack: where each starts, and ends
        self.rooms: dict[int, tuple[int, int]] = {}  # a place in the stack → those of its variable
        # the variables whose address the code so far has made → the lowest place given of each
        self.given: dict[int, int] = {}
        self.out: list[tuple] = []

    def variables(self) -> list[tuple[int, int]]:
        """Where each variable in the stack starts, and its size."""
        from . import ida

        return ida.frame_vars(self.f)

    def room(self, off: int) -> tuple[int, int]:
        """Where the variable at `off` in the stack starts and ends; the
        pointer's cell there, where IDA has none."""
        got = self.rooms.get(off)
        if got is None:
            if self.frame is None:
                of = sorted((at, at + size) for at, size in self.variables())
                self.frame = [at for at, _ in of], [end for _, end in of]
            starts, ends = self.frame
            n = bisect.bisect_right(starts, off) - 1
            at = off - off % self.width
            got = self.rooms[off] = (starts[n], ends[n]) if n >= 0 and off < ends[n] else (at, at + self.width)
        return got

    def gives(self, v) -> None:
        """A register has the address `v`, or memory: if it is the stack's,
        code elsewhere may have it from here on, by a register, a structure,
        a closure. One that is the frame's own gives nothing away until its
        value is stored (clang's `rbp`, for any variable's address)."""
        for w in v.each() if v is not None else ():
            if w.frame:
                for at, low in self.reached(w.off):
                    self.given[at] = min(self.given.get(at, low), low)

    def reached(self, off: int) -> list[tuple[int, int]]:
        """What code with the address `off` may change: its variable, a
        pointer's bytes at least; (the start of each, the lowest place)."""
        out, at, end = [], off, off + self.width
        while at < end:
            start, to = self.room(at)
            out.append((start, at))
            at = to
        return out

    def called(self, st: dict, args: list) -> set[int]:
        """What a call given these values may change in the stack: `get(&p)`,
        the slot at the address and as far as the variable there goes; a
        variable whose address was made before; the constants above one
        given, which may be fields of the same structure; any index's bound.
        The addresses given."""
        to = {v.off for a in args if a is not None for v in a.each() if v.frame and not v.strides}
        low = min(to, default=None)
        whole = dict(self.given)
        for off in to:
            for at, place in self.reached(off):
                whole[at] = min(whole.get(at, place), place)
        for k, v in list(st.items()):
            if type(k) is not tuple or k[0] != "s":
                continue
            if self.within(whole, k[1]) or low is not None and low < k[1] and _constant(v):
                del st[k]
            elif v.most or v.least:
                st[k] = affine.unbounded(v)
        return to

    def within(self, given: dict[int, int], at: int) -> bool:
        low = given.get(self.room(at)[0])
        return low is not None and low <= at

    def wrote(self, st: dict, at, n: int, what=None) -> None:
        """What a store of `n` bytes at `at` ends in the stack: the slots
        there; by an index, those of its variable, but that a pointer there
        may still be the one, or be `what` it stores, and the constants it
        may reach further; through a pointer that may be to a variable whose
        address was made, what is there."""
        for v in at.each() if at is not None else (None,):
            if v is not None and v.frame and not v.strides:
                for o in range(v.off - self.width + 1, v.off + n):
                    st.pop(("s", o), None)
                continue
            if v is not None and v.frame:
                low, high = (v.off + sum(s * r[of] for s, *r, _ in v.terms()) for of in (0, 1))
                start, end = self.room(v.off)
                for k in [k for k in st if type(k) is tuple and k[0] == "s" and low - self.width < k[1] < high + n]:
                    if _constant(st[k]) or start <= k[1] < end and n != self.width:
                        del st[k]
                    elif start <= k[1] < end and (one := affine.join(st[k], what or _ANOTHER)) is not None:
                        st[k] = one
                    elif start <= k[1] < end:
                        del st[k]
            elif self.given and (v is None or v.root > 0 and kind(v.root) != ENTRY or affine.LOST <= v.root < 0):
                for k in [k for k in st if type(k) is tuple and k[0] == "s" and self.within(self.given, k[1])]:
                    del st[k]


_ANOTHER = affine.opaque(affine.LOST)  # a pointer nothing is known of


def _constant(v) -> bool:
    """A number, or a global's address: what code writes in a variable. A
    pointer is more often one saved there, which nothing else changes."""
    return any(not (w.frame or w.root) for w in v.each())


def run(r: Reader, entry: int, succs: dict[int, list[int]], code: dict, start: dict) -> dict[int, list]:
    """The accesses in each block, by its id: `code` has its instructions,
    `succs` the blocks after it, `start` what the registers hold on entry."""
    preds: dict[int, list[int]] = {b: [] for b in succs}
    for b, to in succs.items():
        for s in to:
            preds[s].append(b)
    outs: dict[int, dict] = {}
    given: dict[int, dict] = {}  # Reader.given at a block's end
    changes: dict[tuple, int] = {}
    found: dict[int, list] = {}
    order = _order(entry, succs)
    work = [(0, 0, entry)]  # a heap: a block after the ways into it, a loop's head again after all of the loop
    queued = {entry}
    heads = set()  # the blocks of `apart` a pass started from
    apart = [b for b in succs if b not in order]  # no way in: an exception's handler; read once the rest is
    held = None  # what one starts with
    spent = 0
    places: dict[int, set] = {}  # a block's instructions' addresses

    def ins(bid: int) -> dict:
        st = dict(start) if bid == entry else dict(held) if bid in heads else None
        ways = sorted((p for p in preds[bid] if p in outs), key=order.__getitem__)
        r.given = {}
        for p in given if bid in heads else ways:
            for at, low in given[p].items():
                r.given[at] = min(r.given.get(at, low), low)
        of = [outs[p] for p in ways]  # one not reached yet says nothing: the others decide
        if bid == entry:  # a loop, or a call of itself: an argument is one whatever it holds
            for o in of:
                st = {k: m if (m := affine.meet(v, o.get(k))) and m.root == v.root else v for k, v in st.items()}
        elif of:
            if st is None:
                st, of, ways = dict(of[0]), of[1:], ways[1:]
            # a loop's way back makes a stride of a step, two branches either value
            on = sum(order[p] < order[bid] for p in ways)
            for both, some in ((affine.join, of[:on]), (affine.meet, of[on:])):
                st = st if not some else {k: v for k, w in st.items() if (v := _merged(both, w, k, some)) is not None}
        st = st or {}
        st.setdefault(r.sp, affine.STACK)
        for k, v in st.items():
            if v.strides or v.also or v.number or v.root > 0 and kind(v.root) != ENTRY:
                if (here := places.get(bid)) is None:
                    here = places[bid] = {~bid, *map(r.at, code[bid])}
                st[k] = made(_outlived(v, here.__contains__), ~bid, k)
        return st

    while work or apart:
        if not work:
            b = apart.pop(0)
            if b in outs:
                continue
            if held is None:
                held = _held(r, outs, ins, code, start.get(r.sp))
            heads.add(b)
            order.update((s, len(order) + n) for s, n in _order(b, succs).items() if s not in order)
            work, queued = [(0, 0, b)], {b}
        turn, _, bid = heapq.heappop(work)
        queued.discard(bid)
        st = ins(bid)
        spent += len(st) * (len(preds[bid]) + len(code[bid]) // _STEPS + 1)
        if spent > _WORK:
            raise err.Err("too_large", "too large to follow")
        out = found[bid] = []  # its last visit has every way in as it ends up
        for i in code[bid]:
            r.step(i, st, out)
        old, had = outs.get(bid), given.get(bid)
        if old is not None:
            for k in [k for k, v in st.items() if (w := old.get(k)) is not v and w != v]:
                n = changes[bid, k] = changes.get((bid, k), 0) + 1
                if n > _CHANGES:
                    r.forget(st, k)
        if st != old or had != r.given:
            outs[bid], given[bid] = st, dict(r.given)
            for s in succs[bid]:
                if s not in queued:
                    heapq.heappush(work, (turn + (order[s] <= order[bid]), order[s], s))
                    queued.add(s)
    return {
        b: [a._replace(root=a.root & affine.OLDER - 1) if a.root >= affine.OLDER else a for a in accs]
        for b, accs in found.items()
    }


def _merged(both, v, k, states: list[dict]):
    """The value of `k`, `v` in one state, in these too: each that is
    another taken once."""
    first, seen = v, {id(v): v}
    for o in states:
        if (w := o.get(k)) is first:
            continue  # what most ways leave as it was is one object
        if w is None or v is None:
            return None
        if id(w) not in seen:
            if w not in seen.values():
                v = both(v, w)
            seen[id(w)] = w
    return v


def _held(r: Reader, outs: dict, ins, code: dict, sp) -> dict:
    """What every call in the blocks read so far leaves the same: an
    exception comes from one of them, whichever it is. A jump that may lead
    anywhere, with the frame still there (no call of another function in
    the place of this one), is as one."""
    held = None
    for bid in outs:
        st = ins(bid)
        for i in code[bid]:
            r.step(i, st, [])
            if r.calls(i) or r.jumps(i) and st.get(r.sp) != sp:
                held = dict(st) if held is None else {k: v for k, v in held.items() if st.get(k) == v}
    return held or {}


def bounded(accs: list[Access], tables: list[tuple[int, int, int]]) -> list[Access]:
    """The accesses, with the index into a switch's table (address, an
    entry's size, entries) no higher than its last entry's: the variable
    itself, where the first case isn't 0 (`table[c - 1]`)."""
    out = []
    for a in accs:
        for at, size, n in tables if a.base and len(a.strides) == 1 and not a.least else ():
            first, odd = divmod(at - a.base - a.off, size)
            if a.strides[0] == size and not odd and (a.base == at or not first) and first + n > 0:
                a = a._replace(most=(first + n - 1,))
        out.append(a)
    return out
