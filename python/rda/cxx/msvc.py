"""Classes of Microsoft's C++ ABI (a Windows program), from its RTTI and
from vtable symbols (`??_7…`: a PDB's, an object file's, IDA's own).

The word before a vtable's first slot points at a complete object locator:
a signature (1 in a 64-bit image, whose locators hold offsets from the
image's base; 0 in a 32-bit one, which hold addresses), the vtable's offset
in the object, a constructor's offset, the type descriptor, the class
hierarchy. A type descriptor is two words, then the class's name
(`.?AVFile@@`); a hierarchy lists the class and all it derives from, each
base with how many bases it has itself."""

import array
import re
import sys
from dataclasses import dataclass

import ida_bytes
import ida_ida
import ida_nalt
import ida_name

from .. import hooks, ida, names

_VFTABLE = re.compile(r"^\?\?_7")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


@dataclass(frozen=True)
class Class:
    """A class: its name as rda prints it, its key (rtti.Typeinfo.key: the
    name itself, for one with template arguments), its type descriptor (its
    vtable where there is none: built without RTTI), its direct bases'
    keys, its vtable's address point (None: no vtable here), symbol and
    offset in an object (not 0 where only a virtual base has one), which
    bases are virtual, where in an object each is (None for those), and its
    other bases' vtables: (offset, address point) each."""

    name: str
    key: str
    ea: int
    bases: tuple[str, ...]
    vtable: int | None
    symbol: str
    offset: int = 0
    virtual: tuple[str, ...] = ()
    offsets: tuple[int | None, ...] = ()
    others: tuple[tuple[int, int], ...] = ()


_made: dict = {}


def classes() -> dict[str, Class]:
    """The database's classes, by key (kept while it doesn't change)."""
    rev = hooks.revision()
    if _made.get("rev") != rev:
        _made.update(rev=rev, classes=_read())
    return _made["classes"]


def key_of(name: str) -> str:
    parts = name.split("::")
    return "".join(f"{len(p)}{p}" for p in parts) if all(_IDENT.fullmatch(p) for p in parts) else name


def _read() -> dict[str, Class]:
    if ida_ida.inf_get_filetype() not in (ida_ida.f_PE, ida_ida.f_COFF):
        return {}
    w = ida.width()
    base = ida_nalt.get_imagebase() if w == 8 else 0  # what a locator's offsets count from
    parts = _data(w)
    types, spelled = _descriptors(parts, w)
    tables: dict[int, set[tuple[int, int]]] = {}  # type descriptor → its vtables: (offset, vtable)
    hierarchy: dict[int, int] = {}
    locators = _locators(parts, types, base, w)
    for at, v in _words(parts, w):
        if v in locators:
            offset, td, chd = locators[v]
            hierarchy[td] = chd
            tables.setdefault(td, set()).add((offset, at + w))
    out, taken = {}, set(types.values())
    for td, name in types.items():
        bases = _bases(hierarchy[td], base, types) if td in hierarchy else ()
        (offset, table), *others = sorted(tables.get(td, [(0, None)]))
        key = key_of(name)
        out[key] = Class(
            name,
            key,
            td,
            tuple(key_of(b) for b, _ in bases),
            table,
            _raw(table, name),
            offset,
            tuple(key_of(b) for b, at in bases if at is None),
            tuple(at for _, at in bases),
            tuple(others),
        )
    for i in range(ida_name.get_nlist_size()):  # those without RTTI, by their symbols
        raw = ida_name.get_nlist_name(i)
        if not _VFTABLE.match(raw) or raw.endswith("_ptr"):
            continue
        ea = ida_name.get_nlist_ea(i)
        name, _, _of = names.display(raw).partition("::vtable")
        si = ida.seg(ea)
        cls = raw[4:].partition("@@6B")[0]
        if cls not in spelled and si is not None and not ida.is_extern(si):
            spelled[cls] = name = _another(name, taken)
            out[key_of(name)] = Class(name, key_of(name), ea, (), ea, raw)
    return out


def _another(name: str, taken: set[str]) -> str:
    """`name`, with a number when a class has `taken` it: each source file's
    anonymous namespace is another, and prints the same."""
    n, out = 0, name
    while out in taken:
        out, n = f"{name}_{n}", n + 1
    taken.add(out)
    return out


def _raw(table: int | None, name: str) -> str:
    return (names.raw(table) if table is not None else "") or f"{name}::vtable"


def _data(w: int) -> list[tuple[int, bytes]]:
    """The data segments' bytes: (address, bytes), whole words."""
    out = []
    for si in ida.segments():
        if ida.is_extern(si) or ida.is_code_seg(si) or not ida.loaded(si.start_ea):
            continue
        n = (si.end_ea - si.start_ea) // w * w
        b = ida_bytes.get_bytes(si.start_ea, n)
        if b:
            out.append((si.start_ea, b))
    return out


def _words(parts: list[tuple[int, bytes]], size: int):
    """Every aligned little-endian word of `size` bytes: (address, value)."""
    for ea, b in parts:
        a = array.array("Q" if size == 8 else "I", b[: len(b) // size * size])
        if sys.byteorder != "little":
            a.byteswap()
        yield from zip(range(ea, ea + len(b), size), a, strict=False)


_TYPE = re.compile(rb"\.\?A[UV]([!-~]{1,2000})\0")


def _descriptors(parts: list[tuple[int, bytes]], w: int) -> tuple[dict[int, str], dict[str, str]]:
    """The type descriptors of classes and structures: address → name, and
    the names by the mangled ones."""
    out, spelled, taken = {}, {}, set()
    for ea, b in parts:
        for m in _TYPE.finditer(b):
            at = m.start() - 2 * w
            name = names.demangle(f"??_7{m.group(1).decode('ascii')}6B@") if at >= 0 else None
            if name and name.endswith("::vtable"):
                out[ea + at] = name = _another(name.removesuffix("::vtable"), taken)
                spelled[m.group(1).decode("ascii").removesuffix("@@")] = name
    return out, spelled


def _locators(parts, types: dict[int, str], base: int, w: int) -> dict[int, tuple[int, int, int]]:
    """The complete object locators: address → (the vtable's offset in the
    object, type descriptor, class hierarchy)."""
    if not types:
        return {}
    want = {td - base for td in types}
    out = {}
    for at, v in _words(parts, 4):
        if v not in want:
            continue
        ea = at - 12
        if ida_bytes.get_dword(ea) != (w == 8) or w == 8 and ida_bytes.get_dword(ea + 20) != ea - base:
            continue
        out[ea] = ida_bytes.get_dword(ea + 4), v + base, ida_bytes.get_dword(ea + 16) + base
    return out


def _bases(chd: int, base: int, types: dict[int, str]) -> list[tuple[str, int | None]]:
    """The direct bases a class hierarchy lists: name, and where in an
    object; None for a virtual one (found through the table at `pdisp`, -1
    for another)."""
    n, at = ida_bytes.get_dword(chd + 8), ida_bytes.get_dword(chd + 12) + base
    out, i = [], 1  # the first is the class itself
    while i < min(n, 1024):
        d = ida_bytes.get_dword(at + 4 * i) + base
        name = types.get(ida_bytes.get_dword(d) + base)
        if name is None:
            break
        out.append((name, ida_bytes.get_dword(d + 8) if ida_bytes.get_dword(d + 12) == 0xFFFFFFFF else None))
        i += 1 + ida_bytes.get_dword(d + 4)
    return out
