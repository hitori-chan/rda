"""Vtables, from their symbols (`_ZTV…`): what a binary built without RTTI
(a kext) keeps of its classes. Microsoft's: msvc.py.

A vtable symbol names its start: the offset-to-top word and the RTTI word
(before them, the offsets of a class with virtual bases), then the slots
from the address point on. A slot holds a function of the
database, an import (a name in the extern segment), or an address in
another image (`ida.foreign`: unmapped, or in rda's EXTERN_CALLS).
"""

import collections
import os
import re
from dataclasses import dataclass, replace

import ida_bytes
import ida_fixup
import ida_loader
import ida_nalt
import ida_name

from .. import fmt, ida, names
from . import mangle, msvc

_SYMBOL = re.compile(r"^_{1,2}ZTV")
# IDA 9.5's own: a vtable's address point (typed `Class_vtbl`), and a part of
# one it typed inside another (`OSObject::vtable_1` 23 slots into AGXAccelerator's)
_IDA = re.compile(r"::vtable(_\d+)?$")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


@dataclass(frozen=True)
class Entry:
    """A slot: its address, and what it holds: a function or another
    image's address (`target`), or an import (`imported`, its name)."""

    cell: int
    target: int | None
    imported: str | None = None


@dataclass(frozen=True)
class Vtable:
    """A class's vtable: its symbol (mangled), the class as rda prints it
    (`AGXFirmware`) and as mangled names spell it (`key`, nested-name
    components: `11AGXFirmware`; None for a form not read), where it
    starts, its address point (slot 0), its slots, and where in an object
    the pointer to it is."""

    symbol: str
    cls: str
    key: str | None
    start: int
    point: int
    entries: tuple[Entry, ...]
    offset: int = 0


def is_symbol(ea: int) -> bool:
    """A vtable symbol names `ea`."""
    return bool(_SYMBOL.match(names.raw(ea)))


_TYPEINFO = re.compile(r"^_{1,3}ZTI")
_OFFSET = 1 << 24  # an offset in a vtable (to the top, to a virtual base) is less


def _offset(v: int) -> bool:
    """The word `v` is an offset, not a pointer."""
    top = 1 << (8 * ida.width())
    return v < _OFFSET or v > top - _OFFSET


def _typeinfo(v: int) -> bool:
    return bool(_TYPEINFO.match(names.raw(v)))


def point(start: int) -> int:
    """The address point of the vtable whose symbol is at `start`: two words
    on, more for a class with virtual bases, whose offsets to them (and its
    virtual calls') come first."""
    w = ida.width()
    usual = start + 2 * w
    first, second = ida.word(start), ida.word(start + w)
    if _typeinfo(second) or first == 0 and (second == 0 or not _offset(second)):
        return usual
    rtti = None
    for at in range(usual, usual + 64 * w, w):
        if ida_bytes.has_name(ida_bytes.get_flags(at)) and not _IDA.search(names.raw(at)):
            break  # the next symbol: nothing of this vtable was read
        v = ida.word(at)
        if _typeinfo(v):
            return at + w
        if not _offset(v) or ida.func_start(v) == v:  # a slot: a class without RTTI
            rtti = at
            break
    return rtti or usual


def is_again(ea: int) -> bool:
    """The symbol at `ea` is a name IDA made for the rest of a vtable whose
    symbol is before it (`_ZTV1X_0`, past the offsets to X's virtual bases,
    in `_ZTV1X`), not another vtable of a class of that name."""
    raw = names.raw(ea)
    first = ida_name.get_name_ea(ida.BADADDR, names.undeduplicated(raw))
    return first != ida.BADADDR and 0 < ea - first <= 64 * ida.width() and point(first) == point(ea)


def class_of(symbol: str) -> str:
    """The class a vtable symbol names, as rda prints it."""
    base = symbol.split(".", 1)[0]  # a clone's suffix (`.6053`)
    return names.display(base).removesuffix("::vtable")


def read() -> list[Vtable]:
    """Every vtable a symbol names, by class; and those IDA names at their
    address point (`Class::vtable`) where no symbol names the start (a
    stripped kernel's)."""
    w = ida.width()
    out = []
    for i in range(ida_name.get_nlist_size()):
        name = ida_name.get_nlist_name(i)
        ea = ida_name.get_nlist_ea(i)
        if _SYMBOL.match(name):
            if name.endswith("_ptr") and ida_name.get_name_ea(ida.BADADDR, name[:-4]) != ida.BADADDR:
                continue  # the linker's pointer to one (a GOT cell)
            if is_again(ea):
                continue
            start, cls, key = ea, class_of(name), mangle.vtable_class(name)
            at = point(start)
        elif name.endswith("::vtable") and ida.word(ea - 2 * w) == 0 and not is_symbol(ea - 2 * w):
            start, at, cls = ea - 2 * w, ea, name.removesuffix("::vtable")
            parts = cls.split("::")
            key = "".join(f"{len(p)}{p}" for p in parts) if all(_IDENT.fullmatch(p) for p in parts) else None
        else:
            continue
        si = ida.seg(start)
        if si is None or ida.is_extern(si):
            continue  # an import: another image's vtable
        entries = entries_at(at)
        if entries:
            out.append(Vtable(name, cls, key, start, at, tuple(entries)))
    for c in msvc.classes().values():
        if c.vtable is not None and (entries := entries_at(c.vtable)):
            out.append(Vtable(c.symbol, c.name, c.key, c.vtable, c.vtable, tuple(entries), c.offset))
    out.sort(key=lambda v: (v.cls, v.start))
    return out


def others(vt: Vtable) -> list[Vtable]:
    """The vtables a class with several bases has behind its first, one for
    each base after it: `offset` is where in an object the pointer to it
    is. Each starts as the first does, its offset to the top not 0, with the
    same RTTI word."""
    c = msvc.classes().get(vt.key or "")
    if c is not None and c.vtable == vt.point:
        parts = [(at, off) for off, at in c.others]
        return [replace(vt, point=at, entries=tuple(got), offset=off) for at, off in parts if (got := entries_at(at))]
    w = ida.width()
    rtti, out = ida.word(vt.point - w), []
    last = vt
    while (at := _next(last.entries[-1].cell + w, rtti)) is not None and (got := entries_at(at)):
        last = replace(vt, point=at, entries=tuple(got), offset=-ida.word(at - 2 * w) & ((1 << 8 * w) - 1))
        out.append(last)
    return out


def _next(at: int, rtti: int) -> int | None:
    """The address point of the vtable at `at` of the class whose RTTI word
    is `rtti` (0: built without)."""
    w = ida.width()
    for i in range(64):  # the offsets of virtual bases first, that to the top last
        if i and ida_bytes.has_name(ida_bytes.get_flags(at)) and not _IDA.search(names.raw(at)):
            return None
        top, v = ida.word(at), ida.word(at + w)
        if not _offset(top):
            return None
        if v == rtti and top >= (1 << 8 * w) - _OFFSET:
            return at + 2 * w
        at += w
    return None


def entries_at(point: int) -> list[Entry]:
    """The slots from the address point until a zero word, the next named
    item (but IDA's parts of vtables), or a word pointing at data (a data
    segment's, or a data item in code's: a string in __TEXT). A slot
    pointing into another image stays: a kext inherits methods from the
    kernel."""
    w = ida.width()
    si = ida.seg(point)
    fixed = ida_fixup.exists_fixup(point)
    out: list[Entry] = []
    for i in range(4096):
        cell = point + i * w
        if si is None or cell + w > si.end_ea:
            break
        if i > 0 and ida_bytes.has_name(ida_bytes.get_flags(cell)) and not _IDA.search(names.raw(cell)):
            break
        v = ida.word(cell)
        if v == 0 and not ida_fixup.exists_fixup(cell):  # an object file relocates every slot, even to 0
            break
        # a secondary vtable's words (multiple inheritance): an offset to the
        # top, or first one to a virtual base, which no relocation makes
        if _offset(v) and (v >= _OFFSET or fixed and not ida_fixup.exists_fixup(cell)):
            break
        ts = ida.seg(v)
        if ts is None or ts.get_name() == ida.EXTERN_CALLS:
            out.append(Entry(cell, v))
        elif ida.is_extern(ts):
            out.append(Entry(cell, None, names.raw(v) or f"{v:08x}"))
        elif ida.is_code_seg(ts) and not ida_bytes.is_data(ida_bytes.get_flags(v)):
            out.append(Entry(cell, ida.code_at(v)))
        else:  # data: a string a table after the vtable names, in __TEXT (r-x) or an object file's rwx
            break
    return out


def pure(e: Entry) -> bool:
    """The slot holds `__cxa_pure_virtual`: a kext's import of it, or in a
    kernelcache the kernel's own function."""
    name = e.imported if e.imported is not None else names.raw(e.target) if e.target is not None else ""
    return name.lstrip("_") == "cxa_pure_virtual"


def open_slot(e: Entry) -> bool:
    """The slot names no method of this image: pure virtual, or another
    image's address."""
    return pure(e) or (e.target is not None and ida.foreign(e.target))


def held(e: Entry) -> str:
    """What a slot holds, as rda prints it: the function, the import, or
    another image's address."""
    if e.imported is not None:
        return names.display(e.imported)
    if ida.foreign(e.target):
        if not ida_bytes.has_user_name(ida_bytes.get_flags(e.target)):
            return fmt.addr(e.target)  # IDA's made-up name (unk_…, ext_…) says nothing
        return names.display(names.undeduplicated(names.raw(e.target)))
    return names.distinct(e.target) or fmt.addr(e.target)


def input_file():
    """The input file, opened (None: gone): rda's store keeps it beside the
    database."""
    path = ida_nalt.get_input_file_path() or ""
    here = os.path.join(os.path.dirname(ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or ""), os.path.basename(path))
    for p in (here, path):
        if p and os.path.isfile(p):
            return open(p, "rb")  # noqa: SIM115 - the caller closes it
    return None


_LOW = 0xFFFFFFFF
_ALL = (1 << 64) - 1


def discriminators(vts: list[Vtable]) -> dict[int, int]:
    """Each signed slot's discriminator, by cell: arm64e signs a slot with
    its method's (the hash of the mangled name as first declared), so a
    call through the slot with that discriminator reaches what it holds.
    The database has the pointer; the word as linked is the input file's,
    else, the file gone, the database's original (IDA's loader or the
    fixups pass wrote the pointer over it: 15 times slower to read). Such a word is an
    authenticated rebase, not the pointer (a kernel's has bit 63 set too: a
    kext taken out of a kernelcache holds the pointers it resolved to), and
    its low 32 bits are the target's offset from one base: words that don't
    agree (another file's) give none."""
    if ida.width() != 8:
        return {}
    cells = {e.cell: e.target for vt in vts for e in vt.entries if e.target is not None}
    linked = _linked(vts)
    raw = {c: w for c, w in (linked or {}).items() if c in cells and _rebase(w, cells[c])}
    if linked is None:  # the file is gone
        for cell, t in cells.items():
            w = ida_bytes.get_original_qword(cell)
            if _rebase(w, t):
                raw[cell] = w
    bases = collections.Counter((cells[c] - (w & _LOW)) & _ALL for c, w in raw.items() if c in cells)
    if not bases:
        return {}
    base, n = bases.most_common(1)[0]
    if n * 10 < bases.total() * 9:
        return {}
    return {c: (w >> 32) & 0xFFFF for c, w in raw.items() if c in cells and (cells[c] - (w & _LOW)) & _ALL == base}


def _rebase(w: int, target: int) -> bool:
    """`w` is an arm64e authenticated rebase (bit 63, not a bind: bit 62
    clear), not the pointer it resolves to."""
    return w >> 62 == 2 and w != target


def _linked(vts: list[Vtable]) -> dict[int, int] | None:
    """The words with bit 63 set the input file has in the vtables' cells,
    a vtable's in one read; none in a dyld shared cache (its images'
    formats differ). None: no input file."""
    f = input_file()
    if f is None:
        return None
    out: dict[int, int] = {}
    with f:
        if f.read(7) == b"dyld_v1":
            return {}
        for vt in vts:
            if not vt.entries:
                continue
            first = ida_loader.get_fileregion_offset(vt.entries[0].cell)
            last = ida_loader.get_fileregion_offset(vt.entries[-1].cell)
            n = len(vt.entries)
            if first is None or first < 0 or last != first + 8 * (n - 1):
                continue
            f.seek(first)
            b = f.read(8 * n)
            if len(b) != 8 * n:
                continue
            for e, w in zip(vt.entries, memoryview(b).cast("Q"), strict=True):
                if w >> 63:
                    out[e.cell] = w
    return out
