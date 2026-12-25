"""BTF, the types a Linux kernel and its modules carry for the kernel's own
use, stripped or not (no IDA here): a list of types that name each other by
number, 0 being `void`. A module's goes on from its kernel's, whose numbers
and names it uses: it says nothing without them, and something else with
another build's (`Btf.whole`). One built outside the kernel's tree goes on
from a short list of what it names of the kernel's instead (`rebased`)."""

import functools
import struct
import zlib
from collections.abc import Iterable, Iterator
from typing import NamedTuple

INT, PTR, ARRAY, STRUCT, UNION, ENUM, FWD, TYPEDEF, VOLATILE, CONST = range(1, 11)
RESTRICT, FUNC, FUNC_PROTO, VAR, DATASEC, FLOAT, DECL_TAG, TYPE_TAG, ENUM64 = range(11, 20)

_FIXED = {INT: 4, ARRAY: 12, VAR: 4, DECL_TAG: 4}  # the bytes behind a type's first twelve
_EACH = {STRUCT: 12, UNION: 12, DATASEC: 12, ENUM64: 12, ENUM: 8, FUNC_PROTO: 8}  # and for each of its members
_REFERS = {PTR, TYPEDEF, VOLATILE, CONST, RESTRICT, FUNC, FUNC_PROTO, VAR, DECL_TAG, TYPE_TAG}  # `size` is a type
_ALONE = {INT, FLOAT, FWD}
_ALIKE = {ENUM64: ENUM}
_QUALIFIERS = {VOLATILE, CONST, RESTRICT, TYPE_TAG}
_NAMED = {STRUCT, UNION, ENUM, ENUM64, TYPEDEF}  # what others hold by its name, if it has one
_DEEP = 100  # types in each other at most: 20 in a kernel's
_WIDE = 1 << 16  # types in one at most: 1,484 in a kernel's
_MANY = 1 << 21  # types to make at most: 701,235 for all of a kernel's 149,456
SIGNED, BOOL = 1, 4  # an INT's encoding


class Type(NamedTuple):
    kind: int
    name: str
    flag: bool  # of a structure: its members may be bit fields; of an enum: signed; of a FWD: a union's
    size: int  # bytes, or the type it is of (`to`)
    parts: tuple  # what is behind: an INT's encoding, an ARRAY's (element, count), members

    @property
    def to(self) -> int:
        return self.size


class Member(NamedTuple):
    name: str
    type: int
    at: int  # in bits
    bits: int  # a bit field's; else 0


def _leads(d: Type) -> list[int]:
    """The types `d` is made of; 0 is `void`."""
    if d.kind in (STRUCT, UNION):
        return [m.type for m in d.parts]
    if d.kind == FUNC_PROTO:
        return [d.to, *(t for _, t in d.parts)]
    if d.kind == ARRAY:
        return [d.parts[0]]
    return [d.to] if d.kind in _REFERS else []


class Btf:
    """The one in `b`, going on from `base`. ValueError: it is none, or not
    whole in itself."""

    def __init__(self, b: bytes, base: "Btf | None" = None):
        order = {b"\x9f\xeb": "<", b"\xeb\x9f": ">"}.get(bytes(b[:2]))
        if order is None or len(b) < 24:
            raise ValueError("no BTF header")
        head, types, size, names, length = struct.unpack_from(order + "5I", b, 4)
        if max(head + types + size, head + names + length) > len(b):
            raise ValueError("it is cut short")
        self.base, self.big = base, order == ">"
        self.first = base.end if base else 1
        self._names_at = base._names_at + len(base._names) if base else 0
        self._types, self._names = b[head + types :][:size], b[head + names :][:length]
        self._order = order
        self._at, i = [], 0
        words = struct.Struct(order + "III")
        while i < size:
            self._at.append(i)
            if i + 12 > size:
                raise ValueError("it ends in a type")
            info = words.unpack_from(self._types, i)[1]
            kind = info >> 24 & 0x1F
            if not INT <= kind <= ENUM64:
                raise ValueError(f"a type of kind {kind}, which rda doesn't know")
            i += 12 + _FIXED.get(kind, 0) + _EACH.get(kind, 0) * (info & 0xFFFF)
        if i != size:
            raise ValueError("it ends in a type")
        self.end = self.first + len(self._at)
        self.type = functools.cache(self._type)

    def _words(self, type_id: int) -> tuple[int, int, int, int]:
        """Its first words, and where it is."""
        at = self._at[type_id - self.first]
        return (*struct.unpack_from(self._order + "III", self._types, at), at)

    def kind(self, type_id: int) -> int:
        """0 is `void`'s."""
        if type_id < self.first:
            return self.base.kind(type_id) if type_id else 0
        return self._words(type_id)[1] >> 24 & 0x1F

    def _type(self, type_id: int) -> Type:
        if 0 < type_id < self.first:
            return self.base.type(type_id)
        name, info, size, at = self._words(type_id)
        kind, n = info >> 24 & 0x1F, info & 0xFFFF
        words = (_FIXED.get(kind, 0) + _EACH.get(kind, 0) * n) // 4
        return Type(kind, self.text(name), bool(info >> 31), size, self._parts(at + 12, words, kind, bool(info >> 31)))

    def _parts(self, at: int, words: int, kind: int, flag: bool) -> tuple:
        w = struct.unpack_from(f"{self._order}{words}I", self._types, at)
        if kind in (STRUCT, UNION):
            return tuple(
                Member(self.text(n), t, *((o & 0xFFFFFF, o >> 24) if flag else (o, 0)))
                for n, t, o in zip(w[::3], w[1::3], w[2::3], strict=True)
            )
        if kind == FUNC_PROTO:
            return tuple((self.text(n), t) for n, t in zip(w[::2], w[1::2], strict=True))
        if kind == ENUM:
            return tuple((self.text(n), v - (v >> 31 << 32) * flag) for n, v in zip(w[::2], w[1::2], strict=True))
        if kind == ENUM64:
            values = (low | high << 32 for low, high in zip(w[1::3], w[2::3], strict=True))
            return tuple((self.text(n), v - (v >> 63 << 64) * flag) for n, v in zip(w[::3], values, strict=True))
        return w

    def text(self, place: int) -> str:
        if place < self._names_at:
            return self.base.text(place)
        at = place - self._names_at
        return self._names[at : self._names.index(b"\0", at)].decode(errors="replace")

    def plain(self, type_id: int) -> int:
        """Without its qualifiers."""
        while self.kind(type_id) in _QUALIFIERS:
            type_id = self.type(type_id).to
        return type_id

    def own(self) -> Iterator[int]:
        """Its own types, not its base's."""
        return iter(range(self.first, self.end))

    def functions(self) -> dict[str, int]:
        """Its own functions' prototypes, by name."""
        found = ((self._words(i)[0], self._words(i)[2]) for i in self.own() if self.kind(i) == FUNC)
        return {self.text(name): proto for name, proto in found}

    def whole(self) -> bool:
        """What it names is in it or its base, and is what it should be: not
        so for a module's without its kernel's, or with another one's. Nor
        is a type a name for itself."""
        starts = self._starts()
        first = self.base._starts() if self.base else ()

        def named(place: int) -> bool:
            return (
                place - self._names_at in starts
                if place >= self._names_at
                else self.base is not None and place in first
            )

        return all(self._fits(i, named) for i in self.own()) and self._ends()

    def extent(self, ids: Iterable[int]) -> int:
        """How many types making those in `ids` takes, one without a name
        counted wherever it is: IDA has a copy of it in each that holds it.
        ValueError: one is part of itself, or there are too many."""
        done: dict[tuple[int, bool], tuple[int, int]] = {}

        def walk(i: int, inside: bool, depth: int) -> tuple[int, int]:
            """(levels, types) of `i`; `inside`: a part, not behind a pointer."""
            if got := done.get((i, inside)):
                return got
            if depth > _DEEP:
                raise ValueError("one of its types is part of itself")
            d = self.type(i)
            within = inside and d.kind not in (PTR, FUNC_PROTO)
            deep, n = 0, 1
            for to in filter(None, _leads(d)):
                named = self._is_named(to)
                if within or not named:
                    levels, types = walk(to, within, depth + 1)
                    deep, n = max(deep, levels), n + (1 if named else types)
            if deep >= _DEEP:
                raise ValueError(f"its types are more than {_DEEP} deep in each other")
            if n > _WIDE:
                raise ValueError("those without a name are in each other too many times")
            return done.setdefault((i, inside), (deep + 1, n))

        if (n := sum(walk(i, True, 0)[1] for i in ids)) > _MANY:
            raise ValueError("it has too many types")
        return n

    def _is_named(self, i: int) -> bool:
        return self.kind(i) in _NAMED and bool(self.type(i).name)

    def _ends(self) -> bool:
        """What each typedef, qualifier and array is of leads to another kind."""
        done: set[int] = set()
        for i in self.own():
            chain = set()
            while i >= self.first and i not in done and (k := self.kind(i)) in _QUALIFIERS | {TYPEDEF, ARRAY}:
                if i in chain:
                    return False
                chain.add(i)
                i = self.type(i).parts[0] if k == ARRAY else self.type(i).to
            done |= chain
        return True

    def _starts(self) -> set[int]:
        """Where a name starts, from the first of all."""
        out, at = {0}, -1
        while (at := self._names.find(b"\0", at + 1)) >= 0:
            out.add(at + 1)
        out.discard(len(self._names))
        return out

    def _fits(self, type_id: int, named) -> bool:
        name, info, to, at = self._words(type_id)
        kind, n = info >> 24 & 0x1F, info & 0xFFFF
        words = (_FIXED.get(kind, 0) + _EACH.get(kind, 0) * n) // 4
        w = struct.unpack_from(f"{self._order}{words}I", self._types, at + 12)
        if not named(name):
            return False
        if kind in (INT, FLOAT, FWD):
            return True
        if kind in (ENUM, ENUM64):
            return all(map(named, w[:: 2 if kind == ENUM else 3]))
        if kind == ARRAY:
            return max(w[:2]) < self.end
        if kind in (STRUCT, UNION):
            return all(map(named, w[::3])) and max(w[1::3], default=0) < self.end
        if kind == DATASEC:
            return max(w[::3], default=0) < self.end
        if to >= self.end:
            return False
        if kind == FUNC_PROTO:
            return all(map(named, w[::2])) and max(w[1::2], default=0) < self.end
        return kind != FUNC or self.kind(to) == FUNC_PROTO

    def crc(self) -> int:
        """Tells one build's from another's."""
        return zlib.crc32(self._names, zlib.crc32(self._types))


def rebased(b: bytes, few: bytes, kernel: Btf) -> Btf:
    """The one in `b`, going on from `kernel`, whose types it has in `few`
    by name and size alone. ValueError: the kernel has no such one, or
    `Btf`'s."""
    base = Btf(few, None)
    own = Btf(b, base)
    if own.big != kernel.big:
        raise ValueError("it is of the other byte order")
    to = _found(base, kernel)
    ahead, names = kernel._names_at + len(kernel._names), len(base._names)

    def name(place: int) -> int:
        if not place:
            return 0
        return ahead + (len(own._names) + place if place < names else place - names)

    def number(i: int) -> int:
        return to[i] if i < base.end else i - base.end + kernel.end

    words = list(struct.unpack(f"{own._order}{len(own._types) // 4}I", own._types))
    for i in own.own():
        at = own._words(i)[3] // 4
        kind, n = words[at + 1] >> 24 & 0x1F, words[at + 1] & 0xFFFF
        words[at] = name(words[at])
        if kind in _REFERS:
            words[at + 2] = number(words[at + 2])
        first = at + 3
        size = _EACH.get(kind, 0) // 4
        for k in range(first, first + n * size, size or 1):
            if kind != DATASEC:
                words[k] = name(words[k])
            if kind in (STRUCT, UNION, FUNC_PROTO):
                words[k + 1] = number(words[k + 1])
            elif kind == DATASEC:
                words[k] = number(words[k])
        if kind == ARRAY:
            words[first : first + 2] = map(number, words[first : first + 2])
    types, texts = struct.pack(f"{own._order}{len(words)}I", *words), own._names + base._names
    head = struct.pack(own._order + "5I", 24, 0, len(types), len(types), len(texts))
    return Btf(bytes(b[:4]) + head + types + texts, kernel)


def _found(few: Btf, kernel: Btf) -> list[int]:
    """The number in `kernel` of each type of `few`."""
    wanted = {few.type(i).name for i in few.own()}
    has: dict[tuple[int, str], list[int]] = {}
    for i in kernel.own():
        kind = kernel.kind(i)
        if (kind in _ALONE or kind in (STRUCT, UNION, ENUM, ENUM64)) and (name := kernel.type(i).name) in wanted:
            has.setdefault((_ALIKE.get(kind, kind), name), []).append(i)
    out = [0]
    for i in few.own():
        d = few.type(i)
        kind = (UNION if d.flag else STRUCT) if d.kind == FWD else _ALIKE.get(d.kind, d.kind)
        those = has.get((kind, d.name), [])
        if d.kind == FWD:
            those = those or has.get((FWD, d.name), [])
        else:
            those = [
                j for j in those if kernel.type(j).size == d.size and (d.kind != INT or kernel.type(j).parts == d.parts)
            ]
        if not those:
            raise ValueError(f"its kernel has a {d.name or 'type'} that this one hasn't")
        out.append(those[0])
    return out
