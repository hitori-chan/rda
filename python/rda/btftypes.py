"""BTF's types as the database's local types: those asked for, and all they
lead to. A type has its number there before what it is of is known, as they
name each other in circles."""

import functools

import ida_ida
import ida_typeinf

from . import annot, btf, ida
from .origin import crc, one_line

_SIGNED = {
    1: ida_typeinf.BTF_CHAR,
    2: ida_typeinf.BT_INT16,
    4: ida_typeinf.BTF_INT,
    8: ida_typeinf.BT_INT64,
    16: ida_typeinf.BT_INT128,
}
_UNSIGNED = {
    1: ida_typeinf.BTF_UCHAR,
    2: ida_typeinf.BTF_UINT16,
    4: ida_typeinf.BTF_UINT,
    8: ida_typeinf.BTF_UINT64,
    16: ida_typeinf.BTF_UINT128,
}
_FLOATS = {4: ida_typeinf.BTF_FLOAT, 8: ida_typeinf.BTF_DOUBLE}
_COMPOSITE = {btf.STRUCT, btf.UNION}
_ENUM = {btf.ENUM, btf.ENUM64}
_OF = {btf.TYPEDEF, btf.VOLATILE, btf.CONST, btf.RESTRICT, btf.TYPE_TAG}
_DECLARED = {
    btf.STRUCT: ida_typeinf.BTF_STRUCT,
    btf.UNION: ida_typeinf.BTF_UNION,
    btf.ENUM: ida_typeinf.BTF_ENUM,
    btf.ENUM64: ida_typeinf.BTF_ENUM,
    btf.TYPEDEF: ida_typeinf.BTF_TYPEDEF,
}
_FIXED, _PACKED, _ALIGNED = -1, 1, tuple(1 << n for n in range(4, 13))  # ways to lay out a structure, but for 0
_GAPS = 64  # bit fields without a name at most, in one structure
_COMPARED = 16  # types of a name looked at for an equal one
_REGPARM = 0, 2, 1  # eax, edx, ecx: what a 32-bit x86 kernel passes arguments in


class Types:
    """The types `roots` lead to. `before`: the names an earlier run gave
    the database's. ValueError: they can't be made (`Btf.extent`)."""

    def __init__(self, b: btf.Btf, roots: set[int], before: set[str]):
        self.b, self._before = b, before
        self.names: set[str] = set()  # the database's types it makes
        self._til = ida_typeinf.get_idati()
        self._base = (annot.baseline() or {}).get("types", {}) if before else {}
        self._made: dict[int, ida_typeinf.tinfo_t] = {}
        self._called: dict[int, str] = {}
        self._ordinals: dict[int, int] = {}
        self._undefined: set[int] = set()
        self.refused: list[str] = []  # those it has no such layout for, which have their size alone
        self._twins: dict[int, int] = {}  # a type → an equal one, which stands for it
        self._whole: dict[tuple[bool, str], int] | None = None
        self._plain = ida_typeinf.tinfo_t()
        ida_typeinf.parse_decl(self._plain, None, "int f(int);", ida_typeinf.PT_SIL)
        self.regparm = ida_ida.inf_get_procname() == "metapc" and ida.width() == 4
        reached = self._reached(roots)
        b.extent(reached)
        self._name(reached)

    def make(self) -> None:
        for i in self._ordinals:
            self._number(i)

    def of(self, i: int) -> ida_typeinf.tinfo_t | None:
        """The type `i`, whole once `make` has run. None: a function IDA
        has no way to say how it is called."""
        i = self._one(i)
        if i not in self._made:
            self._made[i] = self._make(i)
        return self._made[i]

    def asmlinkage(self, i: int) -> ida_typeinf.tinfo_t | None:
        """The function `i` with its arguments on the stack, where others
        have them in registers (`regparm`)."""
        self.regparm = False
        try:
            return self._function(self.b.type(i))
        finally:
            self.regparm = True

    def _one(self, i: int) -> int:
        """The type that stands for `i`."""
        while i in self._twins:
            i = self._twins[i]
        return i

    def _reached(self, roots: set[int]) -> list[int]:
        """All they lead to: a module's own first, which so have their names
        where its kernel has another of one."""
        todo, seen = list(roots), set(roots)
        while todo:
            d = self.b.type(todo.pop())
            if d.kind in _COMPOSITE:
                to = [m.type for m in d.parts]
            elif d.kind == btf.FUNC_PROTO:
                to = [d.to, *(of for _, of in d.parts)]
            elif d.kind == btf.ARRAY:
                to = [d.parts[0]]
            elif d.kind == btf.FWD:
                to = [self._declared(d)]
            else:
                to = [] if d.kind in _ENUM | {btf.INT, btf.FLOAT} else [d.to]
            new = {t for t in to if t} - seen
            seen |= new
            todo += new
        first = self.b.first if self.b.base else 0
        return sorted(seen, key=lambda i: (i < first, i))

    def _declared(self, d: btf.Type) -> int:
        """The structure that `struct page;` is of; 0 for none."""
        if self._whole is None:
            self._whole = {}
            for i in range(1, self.b.end):
                if (k := self.b.kind(i)) in _COMPOSITE:
                    self._whole.setdefault((k == btf.UNION, self.b.type(i).name), i)
        return self._whole.get((d.flag, d.name), 0)

    def _name(self, reached: list[int]) -> None:
        """Gives each its name and number in the database, where no two may
        share a name: another of one is `name_2`."""
        names, declared = {}, []
        for i in reached:
            d = self.b.type(i)
            if d.kind == btf.FWD and not self._declared(d):
                declared.append(i)
            if d.kind == btf.TYPEDEF and self.b.kind(to := self.b.plain(d.to)) in _COMPOSITE | _ENUM:
                if not self.b.type(to).name and to not in names:
                    names[to], self._twins[i] = d.name, to  # `typedef struct { … } atomic_t`
                    continue
            if d.kind in _COMPOSITE | _ENUM | {btf.TYPEDEF} and d.name:
                names[i] = d.name
        first: dict[tuple, list[int]] = {}
        taken = _Names()
        for i, name in names.items():
            alike = first.setdefault((name, *self._looks(i)), [])
            if (twin := next((j for j in alike[:_COMPARED] if self._equal(i, j)), None)) is not None:
                self._twins[i] = twin
                continue
            alike.append(i)
            one, at = taken.take(name, functools.partial(self._place, i))
            self._called[i], (self._ordinals[i], mine) = one, at
            if mine:
                self._undefined.add(i)
                self.names.add(one)
        for i in declared:
            d = self.b.type(i)
            self._called[i], _ = taken.take(d.name, functools.partial(self._declares, _DECLARED[_whole_kind(d)]))
        self._constants = self._name_constants([i for i in self._ordinals if i in self._undefined])

    def _looks(self, i: int) -> tuple:
        """What two equal types have the same of, but for a name."""
        d = self.b.type(i)
        if d.kind in _COMPOSITE:
            return d.kind, d.size, tuple(m[:1] + m[2:] for m in d.parts)
        return (d.kind, *d[2:]) if d.kind in _ENUM else (d.kind,)

    def _declares(self, kind: int, name: str) -> bool | None:
        """The database's type `name` can be what a `struct name;` of that
        kind is of, or there is none yet. None: it is something else."""
        if not (ordinal := ida_typeinf.get_type_ordinal(self._til, name)):
            return True
        t = ida_typeinf.tinfo_t()
        if not t.get_numbered_type(self._til, ordinal):
            return None
        union = kind == ida_typeinf.BTF_UNION
        same = (t.is_forward_union() if union else t.is_forward_struct()) or (t.is_union() if union else t.is_struct())
        return True if same else None

    def _name_constants(self, those: list[int]) -> dict[int, list[str]]:
        """Each enum's constants: IDA takes one from the enum that has it for
        another of its name, so that is `name_2`."""
        taken, out = _Names(_constants(self._before)), {}
        for i in those:
            if (d := self.b.type(i)).kind in _ENUM:
                out[i] = [taken.take(name)[0] for name, _ in d.parts]
        return out

    def _equal(self, i: int, j: int, deep: int = 4) -> bool:
        """Two types a module and its kernel both have, or two files of one:
        as far as names, sizes and places tell."""
        i, j = self.b.plain(i), self.b.plain(j)
        if i == j or not i or not j:
            return i == j
        a, b = self.b.type(i), self.b.type(j)
        if (a.kind, a.name) != (b.kind, b.name) or not deep:
            return (a.kind, a.name) == (b.kind, b.name) and bool(a.name)
        if a.kind in _COMPOSITE:
            return a.size == b.size and [(m.name, *m[2:]) for m in a.parts] == [(m.name, *m[2:]) for m in b.parts]
        if a.kind == btf.ARRAY:
            return a.parts[2] == b.parts[2] and self._equal(a.parts[0], b.parts[0], deep - 1)
        if a.kind == btf.FUNC_PROTO:
            ways = zip([a.to, *(p[1] for p in a.parts)], [b.to, *(p[1] for p in b.parts)], strict=False)
            return len(a.parts) == len(b.parts) and all(self._equal(x, y, deep - 1) for x, y in ways)
        if a.kind in (btf.PTR, btf.TYPEDEF):
            return self._equal(a.to, b.to, deep - 1)
        return a[2:] == b[2:]

    def _place(self, i: int, name: str) -> tuple[int, bool] | None:
        """The number of the database's type `name`, and whether it is to be
        made what `i` is. None: it is another."""
        if not (ordinal := ida_typeinf.get_type_ordinal(self._til, name)):
            return ida_typeinf.alloc_type_ordinals(self._til, 1), True
        t = ida_typeinf.tinfo_t()
        if not t.get_numbered_type(self._til, ordinal) or t.is_forward_decl():
            return ordinal, True
        c = one_line(name, t)
        if name in self._before:
            return ordinal, self._base.get(name, crc(c)) == crc(c)  # a person's change stays
        if self._alike(i, t):
            return ordinal, False
        return (ordinal, True) if annot.from_library(name, c) else None

    def _alike(self, i: int, t: ida_typeinf.tinfo_t) -> bool:
        """`t` has the size of `i`, and members of the same names."""
        while self.b.kind(i := self.b.plain(i)) == btf.TYPEDEF:
            i = self.b.type(i).to
        if not i or t.get_size() != self._size(i):
            return False
        d, udt = self.b.type(i), ida_typeinf.udt_type_data_t()
        if d.kind not in _COMPOSITE:
            return not t.is_udt()
        return t.get_udt_details(udt) and [m.name for m in udt] == [m.name for m in d.parts]

    def _make(self, i: int) -> ida_typeinf.tinfo_t | None:
        if not (kind := self.b.kind(i)):
            return ida_typeinf.tinfo_t(ida_typeinf.BT_VOID)
        d, t = self.b.type(i), ida_typeinf.tinfo_t()
        if i in self._ordinals:
            t.create_typedef(self._til, self._ordinals[i], _DECLARED[kind])
        elif kind == btf.INT:
            t = _integer(d)
        elif kind == btf.FLOAT:
            t = ida_typeinf.tinfo_t(_FLOATS.get(d.size, ida_typeinf.BTF_LDOUBLE))
        elif kind == btf.PTR:
            t.create_ptr(self._or_void(d.to))
        elif kind == btf.ARRAY:
            t.create_array(self.of(d.parts[0]), d.parts[2])
        elif kind in (btf.VOLATILE, btf.CONST):
            t = ida_typeinf.tinfo_t(self._or_void(d.to))
            (t.set_const if kind == btf.CONST else t.set_volatile)()
        elif kind in (btf.RESTRICT, btf.TYPE_TAG):
            t = self._or_void(d.to)
        elif kind == btf.FUNC_PROTO:
            t = self._function(d)
        elif kind == btf.FWD:
            if whole := self._declared(d):
                return self.of(whole)
            name, struct = self._called[i], _DECLARED[_whole_kind(d)]
            ida_typeinf.tinfo_t().create_forward_decl(self._til, struct, name)  # none if there is one, or it whole
            t.create_typedef(self._til, name, struct)
        else:
            t = self._define(i)  # without a name: a part of what holds it
        return t

    def _or_void(self, i: int) -> ida_typeinf.tinfo_t:
        """The type `i`; of a function that can't be said, `void`."""
        return self.of(i) or ida_typeinf.tinfo_t(ida_typeinf.BT_VOID)

    def _function(self, d: btf.Type) -> ida_typeinf.tinfo_t | None:
        if any(map(self._is_fatal, (d.to, *(of for _, of in d.parts)))):
            return None
        f = ida_typeinf.func_type_data_t()
        f.rettype = self.of(d.to)
        more = bool(d.parts) and d.parts[-1] == ("", 0)  # `...`
        for name, of in d.parts[:-1] if more else d.parts:
            a = ida_typeinf.funcarg_t()
            a.name, a.type = name, self.of(of)
            f.push_back(a)
        f.set_cc(ida_typeinf.CM_CC_ELLIPSIS if more else self._plain.get_cc())
        if self.regparm and not more and not self._in_registers(f, d):
            return None
        t = ida_typeinf.tinfo_t()
        t.create_func(f)
        return t

    def _is_fatal(self, i: int) -> bool:
        """IDA 9.5 dies of `i` passed by value: a structure that is
        `__fixed` with a bit field, or has one in it."""
        self._held(i)
        todo, seen = [self.of(i)], set()
        while todo:
            t, udt = todo.pop(), ida_typeinf.udt_type_data_t()
            while t.is_array():
                t = t.get_array_element()
            if not t.is_udt() or (name := t.dstr()) in seen or not t.get_udt_details(udt):
                continue
            seen.add(name)
            if udt.is_fixed() and any(m.is_bitfield() for m in udt):
                return True
            todo += [ida_typeinf.tinfo_t(m.type) for m in udt]
        return False

    def _in_registers(self, f: ida_typeinf.func_type_data_t, d: btf.Type) -> bool:
        """As a 32-bit x86 kernel's code has them (`-mregparm=3`): False for
        what it returns through a pointer."""
        f.set_cc(ida_typeinf.CM_CC_SPECIAL)
        if (out := self._size(d.to)) not in (0, 1, 2, 4, 8):
            return False
        if out:
            f.retloc.set_reg2(0, 2) if out == 8 else f.retloc.set_reg1(0)
        left, on_stack = list(_REGPARM), 0
        for a, (_, of) in zip(f, d.parts, strict=True):
            words = (self._size(of) + 3) // 4
            regs, left = (left[:words], left[words:]) if words <= len(left) else ([], [])
            if len(regs) > 2:
                parts = ida_typeinf.scattered_aloc_t()
                for k, r in enumerate(regs):
                    part = ida_typeinf.argpart_t()
                    part.set_reg1(r)
                    part.off, part.size = 4 * k, 4
                    parts.push_back(part)
                a.argloc.consume_scattered(parts)
            elif regs:
                a.argloc.set_reg2(*regs) if len(regs) == 2 else a.argloc.set_reg1(*regs)
            else:
                a.argloc.set_stkoff(on_stack)
                on_stack += 4 * words
        return True

    def _number(self, i: int) -> None:
        """Defines `i`, after those whose size it has."""
        i = self._one(i)
        if i in self._undefined:
            self._undefined.remove(i)
            t, name = self._define(i), self._called[i]
            if code := t.set_numbered_type(self._til, self._ordinals[i], ida_typeinf.NTF_REPLACE, name):
                raise ValueError(f"IDA refused the type {name}: {ida_typeinf.tinfo_errstr(code)}")

    def _held(self, i: int) -> None:
        """A type that is about to be a part of another, by value."""
        while (k := self.b.kind(i)) in _OF | {btf.ARRAY}:
            self._number(i)
            i = self.b.type(i).parts[0] if k == btf.ARRAY else self.b.type(i).to
        self._number(i)

    def _size(self, i: int) -> int:
        """In bytes."""
        times = 1
        while (k := self.b.kind(i)) in _OF | {btf.ARRAY}:
            d = self.b.type(i)
            i, times = (d.parts[0], times * d.parts[2]) if k == btf.ARRAY else (d.to, times)
        if k == btf.PTR:
            return times * ida.width()
        return 0 if k in (0, btf.FUNC_PROTO, btf.FWD) else times * self.b.type(i).size

    def _define(self, i: int) -> ida_typeinf.tinfo_t:
        d = self.b.type(i)
        if d.kind == btf.TYPEDEF:
            self._held(d.to)
            return ida_typeinf.tinfo_t(self._or_void(d.to))
        if d.kind in _ENUM:
            return _enum(d, self._constants.get(i) or [name for name, _ in d.parts])
        return self._structure(d, self._called.get(i, "a part of another"))

    def _structure(self, d: btf.Type, name: str) -> ida_typeinf.tinfo_t:
        """Laid out as a compiler would, if that is how BTF has it, or
        packed, or aligned to more; else each member fixed where it is."""
        members = [
            m
            for j, m in enumerate(d.parts)
            # IDA has no place for `struct {}` between others, nor for `data[]`
            if d.kind == btf.UNION or j == len(d.parts) - 1 or self._size(m.type)
        ]
        for m in members:
            self._held(m.type)
        whole = members if d.kind == btf.UNION else self._with_gaps(members)
        for way in (0, _PACKED, *(n for n in _ALIGNED if d.size % n == 0)):
            if (t := self._laid_out(d, whole, way)) is not None:
                return t
        if (t := self._laid_out(d, members, _FIXED)) is None:
            self.refused.append(name)
            t = self._laid_out(d, [], _FIXED)
        return t

    def _laid_out(self, d: btf.Type, members: list[btf.Member], way: int) -> ida_typeinf.tinfo_t | None:
        """None: IDA puts one of them elsewhere, `way`."""
        kind = btf.UNION if d.kind == btf.UNION and members else btf.STRUCT
        udt, laid = ida_typeinf.udt_type_data_t(), ida_typeinf.udt_type_data_t()
        udt.is_union, udt.total_size = kind == btf.UNION, d.size
        if way == _FIXED:
            udt.set_fixed()
        elif way == _PACKED:
            udt.taudt_bits |= ida_typeinf.TAUDT_UNALIGNED
        elif way:
            udt.sda, udt.effalign = way.bit_length(), way
        for m in members:
            u = ida_typeinf.udm_t()
            u.name, u.offset = m.name, m.at
            u.type = self._bits(m) if m.bits else self.of(m.type)
            u.size = m.bits or 8 * self._size(m.type)
            udt.push_back(u)
        t = ida_typeinf.tinfo_t()
        if not t.create_udt(udt, _DECLARED[kind]) or not t.get_udt_details(laid):
            return None
        return t if laid.total_size == d.size and [m.offset for m in laid] == [m.at for m in members] else None

    def _with_gaps(self, members: list[btf.Member]) -> list[btf.Member]:
        """With a bit field without a name, `unsigned : 3`, where one isn't
        right behind the bits before it."""
        out, end = [], 0
        for m in members:
            unit = 8 * self._size(m.type) or 1
            if m.bits and (m.at - end) // unit + len(out) - len(members) > _GAPS:
                return members
            if m.bits and end < m.at != (end if end % unit + m.bits <= unit else end + -end % unit):
                while end < m.at:
                    to = min(m.at, end - end % unit + unit)
                    out.append(btf.Member("", m.type, end, to - end))
                    end = to
            out.append(m)
            end = m.at + (m.bits or unit)
        return out

    def _bits(self, m: btf.Member) -> ida_typeinf.tinfo_t:
        i = self.b.plain(m.type)
        while self.b.kind(i) == btf.TYPEDEF:
            i = self.b.plain(self.b.type(i).to)
        of, t = self.b.type(i), ida_typeinf.tinfo_t()
        signed = of.parts[0] >> 24 & btf.SIGNED if of.kind == btf.INT else of.flag
        t.create_bitfield(of.size, m.bits, not signed)
        return t


class _Names:
    """Names each given to one thing: to another, with a number behind it."""

    def __init__(self, taken: set[str] = frozenset()):
        self._taken = set(taken)
        self._next: dict[str, int] = {}

    def take(self, name: str, at=lambda _: True) -> tuple[str, object]:
        """The first of `name`, `name_2`, … that is free and `at` has
        something for, and that."""
        one = name if name not in self._next else ""
        while not one or one in self._taken or (has := at(one)) is None:
            self._next[name] = n = self._next.get(name, 1) + 1
            one = f"{name}_{n}"
        self._next.setdefault(name, 1)
        self._taken.add(one)
        return one, has


def _whole_kind(d: btf.Type) -> int:
    """What a FWD is the declaration of."""
    return btf.UNION if d.flag else btf.STRUCT


def _integer(d: btf.Type) -> ida_typeinf.tinfo_t:
    how = d.parts[0] >> 24
    if how & btf.BOOL and d.size == 1:
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_BOOL)
    if d.name == "char":  # signed or not is the processor's
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_CHAR)
    if of := (_SIGNED if how & btf.SIGNED else _UNSIGNED).get(d.size):
        return ida_typeinf.tinfo_t(of)
    t = ida_typeinf.tinfo_t()  # of no size a processor has: its bytes
    t.create_array(ida_typeinf.tinfo_t(_UNSIGNED[1]), d.size)
    return t


def _enum(d: btf.Type, names: list[str]) -> ida_typeinf.tinfo_t:
    e = ida_typeinf.enum_type_data_t()
    e.set_nbytes(d.size)
    for name, (_, v) in zip(names, d.parts, strict=True):
        m = ida_typeinf.edm_t()
        m.name, m.value = name, v & 0xFFFFFFFFFFFFFFFF
        e.push_back(m)
    t = ida_typeinf.tinfo_t()
    t.create_enum(e)
    return t


def _constants(but: set[str]) -> set[str]:
    """The names of the constants the database's enums have, without those
    called one of `but`."""
    out = set()
    for n in range(1, ida_typeinf.get_ordinal_limit()):
        t, e = ida_typeinf.tinfo_t(), ida_typeinf.enum_type_data_t()
        if ida_typeinf.get_numbered_type_name(None, n) not in but and t.get_numbered_type(None, n):
            if t.is_enum() and t.get_enum_details(e):
                out.update(m.name for m in e)
    return out
