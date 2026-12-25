"""Itanium mangled names, and the arm64e discriminators made from them.

A virtual call on arm64e authenticates the pointer it loads from a vtable
slot with a discriminator: the hash of the mangled name of the method as
first declared (`_ZN11AGXFirmware12bootFirmwareEv`), the same for every
override. Pure Python: no IDA needed.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import NamedTuple

_K0, _K1 = 0x794A1079EBC9D4B5, 0xD48187421B8BEC6F  # LLVM's fixed key, as two little-endian words
_M = (1 << 64) - 1
_SEEN = re.compile(r"S(?:[0-9A-Z]*_|t)")  # a name seen before, and `std`


def _rotl(x: int, b: int) -> int:
    return ((x << b) | (x >> (64 - b))) & _M


@lru_cache(maxsize=1 << 16)
def disc(name: str) -> int:
    """`ptrauth_string_discriminator(name)`: SipHash-2-4 of the name under
    LLVM's fixed key, reduced to 1…0xffff."""
    data = name.encode()
    v0, v1 = _K0 ^ 0x736F6D6570736575, _K1 ^ 0x646F72616E646F6D
    v2, v3 = _K0 ^ 0x6C7967656E657261, _K1 ^ 0x7465646279746573

    def rounds(n: int) -> None:
        nonlocal v0, v1, v2, v3
        for _ in range(n):
            v0 = (v0 + v1) & _M
            v1 = _rotl(v1, 13) ^ v0
            v0 = _rotl(v0, 32)
            v2 = (v2 + v3) & _M
            v3 = _rotl(v3, 16) ^ v2
            v0 = (v0 + v3) & _M
            v3 = _rotl(v3, 21) ^ v0
            v2 = (v2 + v1) & _M
            v1 = _rotl(v1, 17) ^ v2
            v2 = _rotl(v2, 32)

    end = len(data) - len(data) % 8
    for i in range(0, end, 8):
        m = int.from_bytes(data[i : i + 8], "little")
        v3 ^= m
        rounds(2)
        v0 ^= m
    last = (len(data) & 0xFF) << 56 | int.from_bytes(data[end:], "little")
    v3 ^= last
    rounds(2)
    v0 ^= last
    v2 ^= 0xFF
    rounds(4)
    return (v0 ^ v1 ^ v2 ^ v3) % 0xFFFF + 1


class Method(NamedTuple):
    """A method's mangled name around its class: `_ZN` and qualifiers
    (`head`), the class's nested-name components (`cls`), and the method's
    own name, `E` and the parameters (`rest`)."""

    head: str
    cls: str
    rest: str

    @property
    def name(self) -> str:
        return self.head + self.cls + self.rest

    def renamed(self, cls: str) -> str | None:
        """The same method's name in class `cls` (nested-name components),
        its parameters' substitutions made again for that class
        (`_ZN3Drv5startEP9IOService` in `9IOService` is
        `_ZN9IOService5startEPS_`); None for a form not read here."""
        return renamed(self, cls)

    @property
    def own(self) -> str:
        """The method's own name component (`12bootFirmware`, `D1`)."""
        return self.rest[: _component(self.rest, 0)]

    @property
    def template(self) -> bool:
        """A template function (`3getILj4EE`): its mangled name spells its
        return type too."""
        r = self.rest
        j = _source_name(r, 0) if r[:1].isdigit() else 2
        return 0 <= j < len(r) and r[j] == "I"


def itanium(mangled: str | None) -> str | None:
    """`mangled` without a Mach-O symbol's extra `_` or a clone's suffix
    (`.3365`, `.cold.1`)."""
    if not mangled:
        return None
    s = mangled[1:] if mangled.startswith("__Z") else mangled
    return s.split(".", 1)[0]


@lru_cache(maxsize=1 << 16)
def method(mangled: str | None) -> Method | None:
    """`mangled` as a method's name, or None: not `_ZN…`, no class, or a
    form not read here (one outside ASCII: a length counts bytes)."""
    s = itanium(mangled)
    if not s or not s.startswith("_ZN") or not s.isascii():
        return None
    i = 3
    while i < len(s) and s[i] in "rVKRO":
        i += 1
    head, last = i, -1
    while i < len(s) and s[i] != "E":
        last = i
        i = _component(s, i)
        if i < 0:
            return None
    if i >= len(s) or last <= head:
        return None
    return Method(s[:head], s[head:last], s[last:])


_AGAIN = re.compile(r"^(_{1,3}ZT[VIST])(.+?)(_\d+)$")


def split_again(symbol: str) -> tuple[str, str] | None:
    """The symbol of a class's vtable or typeinfo that IDA gave a number, as
    another class of that name has it (two source files' `Impl`, each in an
    anonymous namespace): the symbol without it, and one that names the
    class with it (`_ZTV4Impl_0`: `_ZTV4Impl`, `_ZTV6Impl_0`)."""
    m = _AGAIN.match(symbol)
    if m is None:
        return None
    prefix, t, number = m.groups()
    nested = t.startswith("N") and t.endswith("E")
    end = len(t) - nested
    i, last = nested or 2 * t.startswith("St"), -1
    while 0 <= i < end:
        i, last = _component(t[:end], i), i
    if i != end or last < 0 or not t[last].isdigit():
        return None
    j = _source_name(t, last)
    name = t[last:j].lstrip("0123456789")
    return prefix + t, f"{prefix}{t[:last]}{len(name) + len(number)}{name}{number}{t[j:]}"


def vtable_class(mangled: str | None) -> str | None:
    """The class a vtable symbol names, as nested-name components
    (`11AGXFirmware` for `_ZTV11AGXFirmware`, `3foo3Bar` for
    `_ZTVN3foo3BarE`, `St9exception` for `std::exception`'s, `Sd` for
    `std::iostream`'s), or None. Another class of that name has IDA's
    number in its own (`split_again`)."""
    if mangled and (again := split_again(mangled)):
        mangled = again[1]
    s = itanium(mangled)
    if not s or not s.startswith("_ZTV") or not s.isascii():
        return None
    t = s[4:]
    if t.startswith("N") and t.endswith("E"):
        t = t[1:-1]
    if t in _ABBREVIATIONS:
        return t
    if t == "St":
        return None
    i = 2 * t.startswith("St")
    while i < len(t):
        i = _component(t, i)
        if i < 0:
            return None
    return t or None


_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def vtable_symbol(cls: str) -> str | None:
    """The vtable symbol of class `cls` written `A::B` (`_ZTVN1A1BE`), or
    None for a form not written here (templates, operators)."""
    parts = cls.split("::")
    if not all(_IDENT.fullmatch(p) for p in parts):
        return None
    std = int(parts[0] == "std" and len(parts) > 1)
    body = ("St" if std else "") + "".join(f"{len(p)}{p}" for p in parts[std:])
    return "_ZTV" + (f"N{body}E" if len(parts) - std > 1 else body)


def _component(s: str, i: int) -> int:
    """Past the nested-name component at `i`: a source name with any
    template arguments, a constructor or destructor (`C1`, `D0`) or an
    operator (`eq`); -1 for anything else."""
    if i >= len(s):
        return -1
    c = s[i]
    if c.isdigit():
        j = _source_name(s, i)
    elif (
        c in "CD"
        and i + 1 < len(s)
        and s[i + 1].isdigit()
        or c.islower()
        and i + 1 < len(s)
        and s[i + 1].islower()
        and not s.startswith("cv", i)
    ):
        j = i + 2
    else:
        return -1
    return _template_args(s, j) if 0 <= j < len(s) and s[j] == "I" else j


def _source_name(s: str, i: int) -> int:
    j = i
    while j < len(s) and s[j].isdigit():
        j += 1
    if j - i > 9:  # no length, and `int` takes 4300 digits at most
        return -1
    end = j + int(s[i:j])
    return end if end <= len(s) else -1


def _named(s: str, i: int) -> int:
    """Past the name of a type at `i`: `4Mode`, `St4Mode`, `N3foo4ModeE`,
    `NS0_3BarIiE4ModeE`, a name seen before (`S1_`); -1 for another form."""
    nested = s.startswith("N", i)
    i += nested
    if m := _SEEN.match(s, i):
        i = m.end()
        if not nested and m[0] != "St":
            return i
    while i < len(s) and s[i].isdigit():
        i = _source_name(s, i)
        if i < 0 or not nested:
            return i
        if s.startswith("I", i) and (i := _template_args(s, i)) < 0:
            return -1
    return i + 1 if nested and s.startswith("E", i) else -1


def _template_args(s: str, i: int) -> int:
    """Past the template arguments `I…E` at `i`, or -1."""
    depth = 0
    while i < len(s):
        c = s[i]
        if c.isdigit():
            i = _source_name(s, i)
            if i < 0:
                return -1
            continue
        if c in "INXJ":
            depth += 1
        elif c == "E":
            depth -= 1
            if depth == 0:
                return i + 1
        elif c == "L":  # a literal: L, its type, its digits, E
            j = i + 1
            if j < len(s) and s[j] == "_":
                return -1
            if s.startswith(("N", "S"), j) or s[j : j + 1].isdigit():  # an enumeration's
                j = _named(s, j)
                if j < 0:
                    return -1
            else:
                j += 2 if j < len(s) and s[j] == "D" else 1
            while j < len(s) and (s[j].isdigit() or s[j] == "n"):
                j += 1
            if j >= len(s) or s[j] != "E":
                return -1
            i = j
        elif c in "ST":  # a substitution or template parameter: S_, S3_, T_, or St
            j = i + 1
            if c == "S" and j < len(s) and s[j].islower():
                i = j
            else:
                while j < len(s) and s[j] != "_":
                    j += 1
                if j >= len(s):
                    return -1
                i = j
        elif c == "D":  # Dn, Dp, Ds…: two letters
            i += 1
        i += 1
    return -1


@lru_cache(maxsize=1 << 16)
def unqualified_params(demangled: str | None) -> str | None:
    """The parameter list of a demangled function name, with what follows
    it (`(AGXAccelerator *)`, `(void) const`), or None."""
    if not demangled:
        return None
    i = _params_start(demangled)
    return demangled[i:] if i >= 0 else None


def _params_start(s: str) -> int:
    """Where the outermost trailing `(…)` of `s` starts, or -1."""
    end = s.rfind(")")
    if end < 0:
        return -1
    depth = 0
    for i in range(end, -1, -1):
        if s[i] == ")":
            depth += 1
        elif s[i] == "(":
            depth -= 1
            if depth == 0:
                return i
    return -1


# Substitutions. A mangled name refers back to a name or type it already
# spelled (`S_`, `S0_`, … in order of appearance; ABI 5.1.10): the class's
# prefixes, then each parameter type that is not a builtin. In another class
# the same parameters refer back differently, so renaming a method reads its
# parameters into trees (references resolved) and writes them again. A name
# is ("n", levels), each level (text, template args or None); a type is
# ("b", code) for a builtin, else (kind, …) for P, R, O, cv, F, A, M.

_BUILTIN = frozenset("vwbcahstijlmxynofdegz")
_BUILTIN_D = frozenset({"Dn", "Da", "Dc", "Dd", "De", "Df", "Dh", "Di", "Ds", "Du"})
_ABBREVIATIONS = frozenset({"Sa", "Sb", "Ss", "Si", "So", "Sd"})  # std::allocator, …


class _Unread(Exception):
    """A form not read here: template parameters, expressions, ABI tags…"""


_UNREAD = _Unread, IndexError, ValueError, RecursionError  # any name a file may have


@lru_cache(maxsize=1 << 16)
def renamed(m: Method, cls: str) -> str | None:
    """`m` in class `cls`: see Method.renamed."""
    params, levels = _params(m.name, len(m.head)), _levels(cls)
    if params is None or levels is None:
        return None
    try:
        w = _Writer()
        if w.prefix(levels) != cls:
            return None
        return m.head + cls + m.own + "E" + "".join(w.type(t) for t in params)
    except _UNREAD:
        return None


@lru_cache(maxsize=1 << 16)
def _params(name: str, head: int) -> list | None:
    """A method's parameters, read (renamed() writes them for each class)."""
    try:
        return _Reader(name).method(head)
    except _UNREAD:
        return None


@lru_cache(maxsize=1 << 12)
def _levels(cls: str) -> tuple | None:
    try:
        return _Reader(cls).prefix()
    except _UNREAD:
        return None


def _seq(n: int) -> str:
    """The reference to candidate `n`: `S_`, `S0_`, …, `S9_`, `SA_`, …"""
    if n == 0:
        return "S_"
    n, digits = n - 1, ""
    while True:
        digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"[n % 36] + digits
        n //= 36
        if n == 0:
            return f"S{digits}_"


def _alone(levels: tuple) -> bool:
    """`St` or an abbreviation by itself: never a candidate."""
    return len(levels) == 1 and levels[0][1] is None and (levels[0][0] == "St" or levels[0][0] in _ABBREVIATIONS)


def _nested(levels: tuple) -> bool:
    """Written `N…E`: more than one level, not counting a leading `St`."""
    return len(levels) > (2 if levels[0][0] == "St" else 1)


class _Reader:
    """Reads names and types, keeping the candidates a reference can name."""

    def __init__(self, s: str):
        self.s, self.i, self.table = s, 0, []

    def peek(self, n: int = 1) -> str:
        return self.s[self.i : self.i + n]

    def take(self, n: int = 1) -> str:
        t = self.peek(n)
        if len(t) < n:
            raise _Unread
        self.i += n
        return t

    def method(self, head: int) -> list:
        """A method's name from past its head (`_ZN`, `_ZNK`): its class's
        levels as candidates, then its own name, `E`, and the parameter
        types, which it returns (`v` alone for none)."""
        self.i, levels = head, ()
        while not self._own():
            levels = self.level(levels)
        self.i = self._name_end()
        if self.take() != "E":
            raise _Unread
        params = []
        while self.i < len(self.s):
            params.append(self.type())
        return params

    def prefix(self) -> tuple:
        """The whole string as a class's nested-name components."""
        levels = ()
        while self.i < len(self.s):
            levels = self.level(levels)
        if not levels:
            raise _Unread
        return levels

    def _own(self) -> bool:
        """At the method's own name: a plain name followed by `E`."""
        c = self.peek()
        if not (c.isdigit() or c in "CD" or c.islower()) or self.peek(2) == "St":
            return False
        return self.s[self._name_end() : self._name_end() + 1] == "E"

    def _name_end(self) -> int:
        """Past the unqualified name at `i` (a source name, a constructor or
        destructor, an operator), before any template args."""
        s, i = self.s, self.i
        if s[i].isdigit():
            j = i
            while s[j].isdigit():
                j += 1
            return j + int(s[i:j])
        if s[i] in "CD" and s[i + 1].isdigit() or s[i].islower() and s[i + 1].islower() and s[i : i + 2] != "cv":
            return i + 2
        raise _Unread

    def level(self, prefix: tuple) -> tuple:
        """`prefix` and the nested-name component at `i`."""
        if self.peek(2) == "St":
            self.i += 2
            return prefix + (("St", None),)
        if self.peek() == "S":
            if prefix:
                raise _Unread
            node = self.substitution()
            if node[0] != "n":
                raise _Unread
            out, new = node[1], False
        else:
            j = self._name_end()
            out, new = prefix + ((self.s[self.i : j], None),), True
            self.i = j
            if self.peek() == "B":
                raise _Unread  # an ABI tag
        if self.peek() == "I":
            if out[-1][1] is not None:
                raise _Unread
            if new and not _alone(out):
                self.table.append(("n", out))  # the template's name
            out = out[:-1] + ((out[-1][0], self.args()),)
            new = True
        if new and not _alone(out):
            self.table.append(("n", out))
        return out

    def substitution(self):
        if self.peek(2) in _ABBREVIATIONS:
            return ("n", ((self.take(2), None),))
        self.i += 1
        j = self.s.index("_", self.i)
        seq, self.i = self.s[self.i : j], j + 1
        n = int(seq, 36) + 1 if seq else 0
        if n >= len(self.table):
            raise _Unread
        return self.table[n]

    def args(self) -> tuple:
        """Template args `I…E`."""
        self.i += 1
        out = []
        while self.peek() != "E":
            if self.peek() == "L":  # a literal: its type and value
                self.i += 1
                if self.peek(2) == "_Z":
                    raise _Unread
                t = self.type()
                j = self.s.index("E", self.i)
                out.append(("L", t, self.s[self.i : j]))
                self.i = j + 1
            elif self.peek() in ("X", "J", "T", ""):
                raise _Unread
            else:
                out.append(self.type())
        self.i += 1
        return tuple(out)

    def type(self):
        c = self.peek()
        if c in _BUILTIN:
            self.i += 1
            return ("b", c)
        if c == "D":
            code = self.take(2)
            if code not in _BUILTIN_D:
                raise _Unread
            return ("b", code)
        if c == "N":
            self.i += 1
            levels = ()
            while self.peek() != "E":
                levels = self.level(levels)
            self.i += 1
            return ("n", levels)
        if c.isdigit() or self.peek(2) == "St" or self.peek(2) in _ABBREVIATIONS:
            levels = self.level(())
            return ("n", self.level(levels) if levels == (("St", None),) else levels)
        if c == "S":
            node = self.substitution()
            if self.peek() == "I":  # a template, instantiated
                if node[0] != "n" or node[1][-1][1] is not None:
                    raise _Unread
                node = ("n", node[1][:-1] + ((node[1][-1][0], self.args()),))
                self.table.append(node)
            return node
        self.i += 1
        if c in "PRO":
            node = (c, self.type())
        elif c in "rVK":
            q = c
            while self.peek() in ("r", "V", "K"):
                q += self.take()
            node = ("cv", q, self.type())
        elif c == "F":
            extern_c = self.peek() == "Y"
            self.i += extern_c
            ret, params = self.type(), []
            while self.peek() != "E" and not (self.peek() in ("R", "O") and self.s[self.i + 1 : self.i + 2] == "E"):
                params.append(self.type())
            ref = self.take() if self.peek() != "E" else ""
            self.take()
            node = ("F", extern_c, ret, tuple(params), ref)
        elif c == "A":
            j = self.s.index("_", self.i)
            dim, self.i = self.s[self.i : j], j + 1
            if dim and not dim.isdigit():
                raise _Unread
            node = ("A", dim, self.type())
        elif c == "M":
            cls = self.type()
            node = ("M", cls, self.type())
        else:
            raise _Unread
        self.table.append(node)
        return node


class _Writer:
    """Writes names and types, referring to the candidates it wrote."""

    def __init__(self):
        self.table: dict = {}

    def _add(self, key) -> None:
        self.table.setdefault(key, len(self.table))

    def prefix(self, levels: tuple) -> str:
        """`levels` as a nested-name prefix, adding each as a candidate."""
        if not levels:
            return ""
        key = ("n", levels)
        if key in self.table:
            return _seq(self.table[key])
        text, args = levels[-1]
        if args is None:
            out = self.prefix(levels[:-1]) + text
        else:
            template = levels[:-1] + ((text, None),)
            if ("n", template) in self.table:
                out = _seq(self.table[("n", template)])
            else:
                out = self.prefix(levels[:-1]) + text
                if not _alone(template):
                    self._add(("n", template))
            out += "I" + "".join(self._arg(a) for a in args) + "E"
        if not _alone(levels):
            self._add(key)
        return out

    def _arg(self, a) -> str:
        return "L" + self.type(a[1]) + a[2] + "E" if a[0] == "L" else self.type(a)

    def type(self, t) -> str:
        kind = t[0]
        if kind == "b":
            return t[1]
        if t in self.table:
            return _seq(self.table[t])
        if kind == "n":
            out = self.prefix(t[1])
            return f"N{out}E" if _nested(t[1]) else out
        if kind in ("P", "R", "O"):
            out = kind + self.type(t[1])
        elif kind == "cv":
            out = t[1] + self.type(t[2])
        elif kind == "F":
            _, extern_c, ret, params, ref = t
            out = "F" + ("Y" if extern_c else "") + self.type(ret) + "".join(self.type(p) for p in params) + ref + "E"
        elif kind == "A":
            out = "A" + t[1] + "_" + self.type(t[2])
        else:  # M
            out = "M" + self.type(t[1]) + self.type(t[2])
        self._add(t)
        return out
