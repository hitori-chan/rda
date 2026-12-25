"""Names as rda prints them: C++ names demangled and qualified, without
parameters (`AGXFirmware::bootFirmware`), vtables as `Class::vtable`; the
mangled name is its own field. `loc(ea)` is `name+0xoff`, and every `loc`
is accepted back as a target."""

import bisect
import collections
import functools
import re

import ida_bytes
import ida_name

from . import fmt, hooks, ida
from .demangled import msvc, strip_params

_SPECIAL = (
    ("`vtable for'", "vtable"),
    ("`typeinfo for'", "typeinfo"),
    ("`typeinfo name for'", "typeinfo_name"),
    ("`VTT for'", "VTT"),
    ("`guard variable for'", "guard"),
)
_SUFFIX = re.compile(r"^(.*?)((?:\.[0-9A-Za-z_]+)+|_[0-9]+|_vfpthunk_)$")
_MANGLED = re.compile(r"^(?:_{1,3}Z|\?)")  # Itanium's, Microsoft's
_SHORT = ida_name.MNG_SHORT_FORM | ida_name.MNG_NOTYPE  # no access, class keys, return and variable types
_AGAIN = re.compile(r"^(\?.+)(_\d+)$")  # IDA's `_0` for a duplicate: no Microsoft name ends so


_BLOCK = re.compile(r"^_*(_Z.+)_block_invoke(_\d+)?((?:\.[0-9A-Za-z_]+)*)$")


# Large enough for a kernelcache's names (about 500 000): the names index
# reads every name after each rename, in order, which an LRU smaller than
# that misses every time.
@functools.lru_cache(maxsize=1 << 20)
def demangle(raw: str) -> str | None:
    """`raw` demangled and qualified without parameters; None when it is
    not a mangled name. A block's invoke function (`___ZN3Foo3barEv_block_invoke`,
    which IDA leaves mangled) is `Foo::bar::block_invoke`."""
    m = _BLOCK.match(raw or "")
    if m:
        inner = demangle(m.group(1))
        return f"{inner}::block_invoke{m.group(2) or ''}{m.group(3)}" if inner else None
    if not raw or not _MANGLED.match(raw):
        return None
    if raw[0] == "?":
        m = _AGAIN.match(raw)
        d = ida_name.demangle_name(m.group(1) if m else raw, _SHORT)
        # every string literal's name demangles to `string'
        return msvc(d) + (m.group(2) if m else "") if d and d != "`string'" else None
    if raw[-1].isdigit() and "_ZT" in raw[:5]:
        from .cxx.mangle import split_again  # its package needs this module

        raw = (split_again(raw) or (raw, raw))[1]
    d = ida_name.demangle_name(raw, 0)
    if not d:
        m = _SUFFIX.match(raw)  # a clone (`.cold.1`), IDA's `_0` for a duplicate, a `_vfpthunk_`
        if m:
            base = ida_name.demangle_name(m.group(1), 0)
            if base:
                return strip_params(base) + m.group(2)
        return None
    for prefix, kind in _SPECIAL:
        if d.startswith(prefix):
            return f"{d[len(prefix) :]}::{kind}"
    return strip_params(d)


def display(raw: str) -> str:
    return demangle(raw) or raw


_IN_TEXT = re.compile(r"(?<![\w$.])_{1,3}Z[\w$.]+|(?<![\w$.@?])\?[\w$?@]+")


def unmangled(text: str) -> str:
    """The mangled names in `text` (an operand, an instruction) as rda
    prints names: IDA shows them mangled."""
    if "_Z" not in text and "?" not in text:
        return text
    return _IN_TEXT.sub(lambda m: demangle(m.group(0)) or m.group(0), text)


def with_params(raw: str) -> str | None:
    """A mangled name demangled with its parameters, `()` for none:
    `OSObject::release(int)const`, what tells overloads apart."""
    if not _MANGLED.match(raw or ""):
        return None
    if raw[0] == "?":
        d = ida_name.demangle_name(raw, _SHORT)
        return msvc(d, params=True).replace("(void)", "()") if d else None
    d = ida_name.demangle_name(raw, 0)
    return d.replace("(void)", "()") if d else None


def distinct(ea: int) -> str | None:
    """The name at `ea` as rda prints it, with its parameters when another
    address prints the same."""
    q = qualified(ea)
    same = by_name(q) if q is not None else []
    if len(same) > 1:
        mine = with_params(raw(ea))
        if mine and sum(with_params(raw(o)) == mine for o in same) == 1:  # not D0 and D1 destructors
            return mine
    return q


_DEDUP = re.compile(r"^(.+)_\d+$")


def undeduplicated(raw_name: str) -> str:
    """`raw_name` without the `_0` IDA appends to a name another address
    holds (`sym copy` names a stub and the other image's function it jumps
    to alike): the name, as the C prints it."""
    m = _DEDUP.match(raw_name)
    return m.group(1) if m and ida_name.get_name_ea(ida.BADADDR, m.group(1)) != ida.BADADDR else raw_name


def mangled(raw: str) -> str | None:
    return raw if raw and demangle(raw) else None


def raw(ea: int) -> str:
    return ida_name.get_name(ea) or ""


def qualified(ea: int) -> str | None:
    """The name at `ea` as rda prints it; None when there is none."""
    n = raw(ea)
    return display(n) if n else None


_scope: dict = {}


def functions(image: str | None = None, part: str = "") -> list[int]:
    """The functions (of `image`) whose name has `part` in it, any case, in
    address order. The last answer is kept while functions and names stay
    as they are: a command working in slices asks at each (a kernelcache
    has 100,000 functions). Not to be changed."""
    key = (image, part.lower(), hooks.revision())
    if _scope.get("key") != key:
        want = part.lower()
        found = [f for f in ida.functions(image=image) if not want or want in (qualified(f) or "").lower()]
        _scope.update(key=key, funcs=found)
    return _scope["funcs"]


def symbol(ea: int) -> str | None:
    """The name at `ea` when it is a symbol, not one IDA made up."""
    return qualified(ea) if has_symbol(ea) else None


def has_symbol(ea: int) -> bool:
    """A name that isn't one IDA made up (`sub_`, `loc_`, `off_`, `aString`)."""
    f = ida_bytes.get_flags(ea)
    return ida_bytes.has_name(f) and not ida_bytes.has_auto_name(f) and not _DUMMY.match(raw(ea))


_CLONE = re.compile(r"(?: \[clone\]|\.cold(?:\.\d+)?|\.\d+)+$")
_DUMMY = re.compile(
    r"(?:def|jpt|loc|locret|sub|nullsub|j|off|unk|byte|word|dword|qword|stru|asc|xmmword|ymmword)_[0-9A-Fa-f]+$"
)


class _Index:
    """Names by address and by printed name, rebuilt after any change."""

    def __init__(self):
        self.rev = -1

    def get(self):
        if self.rev != hooks.revision():
            self._build()
        return self

    def _build(self):
        self.addrs = []
        self.by_name = {}
        self.symbols = []
        n = ida_name.get_nlist_size()
        for i in range(n):
            ea = ida_name.get_nlist_ea(i)
            nm = ida_name.get_nlist_name(i)
            self.addrs.append(ea)
            self.by_name.setdefault(display(nm), []).append(ea)
            if has_symbol(ea):
                self.symbols.append(ea)
        for eas in self.by_name.values():  # functions first: what a name usually means
            if len(eas) > 1:
                eas.sort(key=lambda ea: ida.func_start(ea) != ea)
        self.unsuffixed = {}  # `F` for `F [clone]`, `F.3237`: the names the C prints
        for name, eas in self.by_name.items():
            base = _CLONE.sub("", name)
            if base != name and base not in self.by_name:
                self.unsuffixed.setdefault(base, []).extend(eas)
        self.symbols.sort()
        self.vtables = {}
        self.segment_names = None
        self.rev = hooks.revision()

    def shared(self, segment: str) -> bool:
        """Another segment has this name too (Mach-O's `__const`)."""
        if self.segment_names is None:
            self.segment_names = collections.Counter(si.get_name() for si in ida.segments())
        return self.segment_names[segment] > 1

    def vtable_at(self, point: int) -> tuple[int, int]:
        """The vtable of the address point `point`: (it, past its last slot)."""
        end = self.vtables.get(point)
        if end is None:
            from .cxx import vtables

            end = self.vtables[point] = point + len(vtables.entries_at(point)) * ida.width()
        return point, end

    def symbols_in(self, start: int, end: int) -> list[int]:
        """The symbols in [start, end)."""
        return self.symbols[bisect.bisect_left(self.symbols, start) : bisect.bisect_left(self.symbols, end)]

    def symbol_before(self, ea: int) -> int | None:
        i = bisect.bisect_right(self.symbols, ea) - 1
        return self.symbols[i] if i >= 0 else None


INDEX = _Index()


def by_name(name: str) -> list[int]:
    found = INDEX.get().by_name.get(name, [])
    if not found and name.endswith("::vtable"):  # a Microsoft one's symbol names a base too, a stripped file's has none
        from .cxx import msvc as classes

        c = classes.classes().get(classes.key_of(name.removesuffix("::vtable")))
        found = [c.vtable] if c is not None and c.vtable is not None else []
    return found


def unclone(name: str) -> str:
    """`F [clone]`, `F.3237` as the method or object they copy: `F`."""
    return _CLONE.sub("", name)


_CLONE_TAIL = re.compile(r"^(.+?)((?:\.cold|\.\d+)+)$")


def clone_suffix(raw_name: str) -> str | None:
    """The suffix of a C++ function's clone (`.cold.1`, `.3237`), which
    Hex-Rays leaves out of the name it prints; None for any other name."""
    m = _CLONE_TAIL.match(raw_name or "")
    return m.group(2) if m and _MANGLED.match(raw_name) else None


def clone_named(name: str) -> list[int]:
    """`F.cold.1` as `dec` prints a call of a clone: the clones of `F`
    whose mangled names end in that suffix."""
    m = _CLONE_TAIL.match(name)
    if not m:
        return []
    found = by_name(m.group(1) + " [clone]") + unsuffixed(m.group(1))
    return sorted({ea for ea in found if raw(ea).endswith(m.group(2))})


def unsuffixed(name: str) -> list[int]:
    """The addresses whose name is `name` plus a clone's suffix (` [clone]`,
    `.3237`): Hex-Rays prints them without it."""
    return INDEX.get().unsuffixed.get(name, [])


def all_names() -> dict:
    return INDEX.get().by_name


_NEAR = 0x400
"""How far past a symbol `loc` names an address by it: farther, the
symbol says nothing of what is there."""


def loc(ea: int) -> str:
    """`ea` as `name+0xoff`: inside a function, the function (`-0x40` in a
    chunk before its entry); a name exactly here (IDA's `ext_…` too); in a
    vtable, up to its last slot, `Class::vtable+0xoff`; IDA's `off_…`-style name exactly here;
    inside a named item, the item; else the nearest symbol before it in its
    segment, up to _NEAR before; else `segment+0xoff` (the address when
    another segment has its name, or none holds it)."""
    f = ida.func_start(ea)
    if f is not None:
        return _plus(qualified(f) or fmt.addr(f), ea - f)
    here = raw(ea)
    if here and not _DUMMY.match(here):
        return qualified(ea)
    v = vtable_of(ea)
    if v is not None and v[1] <= ea < v[2]:  # a slot: from the name, at the start or the point
        return _plus(qualified(v[0]) or fmt.addr(v[0]), ea - v[0])
    if here:
        return qualified(ea)
    past = _past_vtable(ea)  # what IDA made one item with it too
    head = ida_bytes.get_item_head(ea)
    if (
        head != ida.BADADDR
        and head <= ea
        and not (past and head <= (vtable_of(ea) or (ea,))[0])
        and (has_symbol(head) or ida_bytes.is_strlit(ida_bytes.get_flags(head)))
    ):
        q = qualified(head)
        if q:
            return _plus(q, ea - head)
    si = ida.seg(ea)
    if si is None:
        return fmt.addr(ea)
    s = INDEX.get().symbol_before(ea)
    if s is not None and s >= si.start_ea and ea - s <= _NEAR and not past:
        return _plus(qualified(s) or fmt.addr(s), ea - s)
    if INDEX.get().shared(si.get_name()):
        return fmt.addr(ea)  # two segments share the name (Mach-O's __const): it wouldn't read back
    return _plus(si.get_name(), ea - si.start_ea)


_VTABLE = re.compile(r"^(?:_{1,2}ZTV|\?\?_7)|::vtable(_\d+)?$")  # IDA 9.5's `_1`: a part of a derived one


def vtable_of(ea: int) -> tuple[int, int, int] | None:
    """The vtable `ea` is in or after, before the next symbol: (the symbol
    that names it, its address point, past its last slot). A `_ZTV…` symbol
    names its start (vtables.point); Microsoft's `??_7…` its address point,
    as IDA 9.5's names do (`Class::vtable`, and the parts it typed inside a
    derived class's, `Base::vtable_1`, which are the derived one's)."""
    idx = INDEX.get()
    s = idx.symbol_before(ea)
    for _ in range(16):
        if s is None:
            return None
        n = raw(s)
        m = _VTABLE.search(n)
        if m is None:
            return None
        if m.group(1) is None:
            from .cxx import vtables

            own = vtables.is_symbol(s)
            if not (own and vtables.is_again(s)):
                return s, *idx.vtable_at(vtables.point(s) if own else s)
        s = idx.symbol_before(s - 1)
    return None


def vtable_slot(ea: int) -> tuple[str, int] | None:
    """`ea` a slot of a vtable: the vtable's name and the slot's offset from
    its address point. The slots end where `class ls` counts them to: what
    follows is other data (a table of names after ApplePMGR's 444)."""
    v = vtable_of(ea)
    if v is None:
        return None
    s, point, end = v
    return (qualified(s), ea - point) if point <= ea < end else None


def _past_vtable(ea: int) -> bool:
    """`ea` after a vtable's last slot, before the next symbol: no part of
    the vtable, which would name it."""
    v = vtable_of(ea)
    return v is not None and ea >= v[2]


def _plus(name: str, off: int) -> str:
    if off == 0:
        return name
    return f"{name}+{off:#x}" if off > 0 else f"{name}-{-off:#x}"
