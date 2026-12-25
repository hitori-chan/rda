"""C++ bases from Itanium RTTI (GCC, Clang): each typeinfo object the
database names (`_ZTI…`; IDA names them in a stripped binary too) starts
with a pointer into one of `__cxxabiv1`'s typeinfo classes' vtables, which
says how many bases it has: none (`__class_type_info`), one
(`__si_class_type_info`: the base's typeinfo follows the name) or several
(`__vmi_class_type_info`: flags, a count, then a typeinfo and an
offset-and-flags word per base)."""

import re
from dataclasses import dataclass

import ida_bytes
import ida_name

from .. import ida, names
from . import classes, mangle, msvc, vtables

_KINDS = {
    "_ZTVN10__cxxabiv117__class_type_infoE": "class",
    "_ZTVN10__cxxabiv120__si_class_type_infoE": "si",
    "_ZTVN10__cxxabiv121__vmi_class_type_infoE": "vmi",
}
_SYMBOL = re.compile(r"^_{1,2}ZTI")


@dataclass(frozen=True)
class Typeinfo:
    """A class's typeinfo: where it is, the class (nested-name components)
    and its bases' (in order; the first is the primary base), which of
    them are virtual, and where in an object each is (None for a virtual
    one: that is the object's class's to say). `whole`: these are all."""

    ea: int
    key: str
    bases: tuple[str, ...]
    virtual: tuple[str, ...] = ()
    offsets: tuple[int | None, ...] = ()
    whole: bool = True


def key_of(symbol: str) -> str | None:
    """The class a typeinfo symbol names, as nested-name components."""
    s = mangle.itanium(symbol)
    if not s or not s.startswith("_ZTI"):
        return None
    return mangle.vtable_class("_ZTV" + s[4:])


def read() -> dict[str, Typeinfo]:
    """The database's typeinfo objects, by class (Microsoft's: msvc.py)."""
    w = ida.width()
    out = {c.key: Typeinfo(c.ea, c.key, c.bases, c.virtual, c.offsets) for c in msvc.classes().values()}
    for i in range(ida_name.get_nlist_size()):
        name = ida_name.get_nlist_name(i)
        if not _SYMBOL.match(name):
            continue
        ea = ida_name.get_nlist_ea(i)
        si = ida.seg(ea)
        key = key_of(name)
        if si is None or ida.is_extern(si) or key is None or not ida.loaded(ea):
            continue
        kind = _kind(ida.word(ea), w)
        if kind is None:
            continue
        bases: list[str] = []
        virtual = []
        offsets: list[int | None] = [0]
        count = 0
        if kind == "si":
            bases = [b] if (b := _class_at(ida.word(ea + 2 * w))) is not None else []
        elif kind == "vmi":
            count = ida_bytes.get_dword(ea + 2 * w + 4)
            offsets = []
            for j in range(min(count, 64)):
                b = _class_at(ida.word(ea + 2 * w + 8 + 2 * w * j))
                if b is not None:
                    bases.append(b)
                    flags = ida.word(ea + 3 * w + 8 + 2 * w * j)
                    offsets.append(None if flags & 1 else flags >> 8)  # __virtual_mask
                    if flags & 1:
                        virtual.append(b)
        whole = len(bases) == {"si": 1, "vmi": count}.get(kind, 0)
        out[key] = Typeinfo(ea, key, tuple(bases), tuple(virtual), tuple(offsets[: len(bases)]), whole)
    return out


def vtables_left(every: dict[str, Typeinfo], have: set) -> list[vtables.Vtable]:
    """The vtables of the classes that `have` none, by what refers to their
    typeinfo: in a stripped program IDA names none that nothing refers to (a
    class only others derive from).
    Not of a class with a virtual base: such a table may be the one a
    constructor of a class deriving from it uses."""
    w, microsoft, out = ida.width(), msvc.classes(), []
    for key, ti in every.items():
        if key in have or key in microsoft or _virtual(every, key):
            continue
        for x in ida.refs_to(ti.ea):
            at = x.frm + w  # its first slot, if it is one: a zero and the typeinfo before
            if x.iscode or ida.word(x.frm) != ti.ea or ida.word(x.frm - w) != 0 or not ida.loaded(x.frm - w):
                continue
            if slots := vtables.entries_at(at):
                symbol = f"_ZTV{names.raw(ti.ea).lstrip('_').removeprefix('ZTI')}"
                out.append(vtables.Vtable(symbol, classes.printed(key), key, at - 2 * w, at, tuple(slots)))
                break
    return out


def _virtual(every: dict[str, Typeinfo], key: str) -> bool:
    """The class or one it derives from has a virtual base."""
    todo, seen = [key], set()
    while todo:
        ti = every.get(k := todo.pop())
        if ti is None or k in seen:
            continue
        if ti.virtual:
            return True
        seen.add(k)
        todo += ti.bases
    return False


def base_at(every: dict[str, Typeinfo], key: str, offset: int, have: set[str]) -> str | None:
    """The base of the class `key` that is `offset` into an object, and so
    has the vtable there: a direct one, or one of theirs. An empty base may
    be at the same place, and has none. So, of several, the one known to
    have one (`_polymorphic`); else the one that isn't empty: Itanium puts
    an empty base where the object starts, unless its type is there already
    (`_once`). None: a virtual one's place, or not known."""
    found, todo, seen, unsure = set(), [(key, offset)], set(), False
    while todo and len(seen) < 1000:
        k, at = todo.pop()
        if (k, at) in seen:
            continue
        seen.add((k, at))
        if (ti := every.get(k)) is None:
            unsure = True
            continue
        unsure = unsure or not ti.whole
        for b, o in zip(ti.bases, ti.offsets, strict=False):
            if o is None:  # a virtual one, somewhere
                unsure = True
            elif o == at != 0:
                found.add(b)
            elif o < at:
                todo.append((b, at - o))
    if todo:
        return None
    sure = {b for b in found if _polymorphic(every, b, have)}
    if not sure and not msvc.classes():
        sure = {b for b in found if _once(every, key, b)}
    if not sure and not unsure:
        sure = found
    return sure.pop() if len(sure) == 1 else None


def _polymorphic(every: dict[str, Typeinfo], key: str, have: set[str]) -> bool:
    """The class has a vtable: here (`have`), by a base's, for a virtual
    base; or its typeinfo is another library's, where its vtable is too: one
    without a vtable has its typeinfo wherever that is used."""
    todo, seen = [key], set()
    while todo:
        ti = every.get(k := todo.pop())
        if ti is None or k in have or ti.virtual:
            return True
        if k not in seen:
            seen.add(k)
            todo += ti.bases
    return False


def _once(every: dict[str, Typeinfo], key: str, base: str) -> bool:
    """`base` and its bases are each once in an object of the class `key`,
    whose classes are all known."""

    def within(top: str) -> list[str] | None:
        out, todo = [], [top]
        while todo:
            ti = every.get(k := todo.pop())
            if ti is None or not ti.whole or len(out) > 1000:
                return None
            out.append(k)
            todo += ti.bases
        return out

    whole = within(key)
    return whole is not None and all(whole.count(b) == 1 for b in within(base) or ())


def _kind(vptr: int, w: int) -> str | None:
    """The typeinfo class whose vtable `vptr` points into: its address
    point, or (an import IDA resolved to the symbol itself) its start."""
    for at in (vptr - 2 * w, vptr):
        k = _KINDS.get(mangle.itanium(names.raw(at)) or "")
        if k is not None:
            return k
    return None


def _class_at(ea: int) -> str | None:
    return key_of(names.raw(ea))
