"""Targets as users write them (`rda help targets`):

    hex            0x401000, 00401000, fffffe0007c4e0b0, 1000 (bare: digits, or 6+ hex digits);
                   a negative number is a shell's `$((…))` past 2^63 (-4398046445516)
    name           exact, mangled, or qualified (`AGXFirmware::bootFirmware`);
                   a C symbol as the C prints it (`foo` for `_foo`)
    IDA's names    sub_401000, loc_…, off_…; Ghidra's FUN_401000, DAT_…, LAB_…
    ± offset       main+0x2c, AGXFoo::vtable+0x10, main-0x8, main+16
    "text"         the defined string with exactly that text (C escapes)

A read-only command takes the first function whose name contains the text
when nothing matches exactly, and says so; a write never does.
"""

import difflib
import re

import ida_bytes
import ida_ida
import ida_idaapi
import ida_name

from . import ctx, err, fmt, ida, kc, names
from .demangled import strip_params

_OFF = re.compile(r"^(.+?)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)$")
_HEX = re.compile(r"^(?:0x[0-9a-fA-F]+|[0-9a-fA-F]{6,}|[0-9]+)$")
# a shell's `$((0xfffffc0000100888 + 8))`: an address past 2^63 as a negative number
_NEGATIVE = re.compile(r"^-[0-9]{6,}$")
_GHIDRA = re.compile(r"^(?:FUN|DAT|LAB|PTR|SUB|EXT|UNK|thunk_FUN)_([0-9a-fA-F]+)$")
# IDA's names for an address it has no other name for (`sub_401000`)
_DUMMY = re.compile(
    r"^(?:sub|j_sub|loc|locret|off|unk|byte|word|dword|qword|oword|xmmword|ymmword|zmmword"
    r"|stru|asc|flt|dbl|tbyte|algn|jpt|def)_([0-9a-fA-F]+)$"
)


def parse_int(s: str) -> int:
    s = s.strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)


def _text(t: str | int) -> str:
    """A target as text: an address `rda py` code passes as a number as its
    hex (a negative one past 2^63, as Python's arithmetic makes it)."""
    if isinstance(t, int) and not isinstance(t, bool):
        return hex(t & ((1 << 64) - 1))
    return t.strip()


def lookup(t: str | int) -> int | None:
    """`t` as an address when it names one exactly (± an offset); None
    otherwise, with no error built (a caller tries something else)."""
    t = _text(t)
    ea = _exact(t) if t else None
    if ea is not None:
        return ea
    m = _OFF.match(t)
    if m:
        base = lookup(m.group(1))
        if base is not None:
            return _away(base, m, t)
    return None


def _away(base: int, m: re.Match, t: str) -> int:
    """The address `m` (_OFF) of `t` says, from `base`."""
    off = parse_int(m.group(3))
    ea = base + off if m.group(2) == "+" else base - off
    if not 0 <= ea < 1 << 64:
        raise _beyond(t)
    return ea


def _beyond(t: str) -> err.Err:
    """IDA's functions raise a TypeError for such a number."""
    return err.bad_args(f"{t} is no address: it doesn't fit in 64 bits")


def in_undefined(t: str) -> tuple[int, int] | None:
    """(symbol, offset) of `theirs+0x10`, a place in an object file's
    undefined symbol where that address is another one's: IDA puts those 8
    bytes apart (`ida.room`)."""
    m = _OFF.match(_text(t))
    base = lookup(m.group(1)) if m else None
    if base is None or not ida.is_extern(ida.seg(base)) or ida.func_start(base) == base:
        return None
    off = parse_int(m.group(3)) * (1 if m.group(2) == "+" else -1)
    room = ida.room(base)
    return (base, off) if off and not (room and room[0] <= base + off < room[1]) else None


def resolve(t: str | int, *, fuzzy: bool = True) -> int:
    """`t` as an address (an address already: `rda py`'s `func(ea)`)."""
    t = _text(t)
    if not t:
        raise err.bad_args("empty target")
    ea = _exact(t, widen=fuzzy)
    if ea is not None:
        return ea
    m = _OFF.match(t)
    if m:
        return _away(resolve(m.group(1), fuzzy=fuzzy), m, t)
    _no_method(t)
    if fuzzy and len(t) >= 3 and any(c.isalpha() for c in t):
        low = t.lower()
        hits = sorted(
            {
                ea
                for name, eas in names.all_names().items()
                if low in name.lower()
                for ea in eas
                if ida.func_start(ea) == ea
            }
        )
        if hits:
            ctx.note(
                f"no name is {t!r}: took {names.qualified(hits[0])} ({fmt.addr(hits[0])}), the first function whose name contains it"
                + (f" ({len(hits)} do)" if len(hits) > 1 else "")
            )
            return hits[0]
    raise not_found(t)


def _exact(t: str, widen: bool = False) -> int | None:
    """`widen`: a short address (or IDA's name for one, `sub_2C8E0`) not
    in the database is the mapped one it is the low bits of, with a note."""
    if len(t) >= 2 and t[0] == t[-1] == '"':
        return _string(t)
    if _NEGATIVE.match(t) and int(t) >= -(1 << 63):
        return _address(int(t) & ((1 << 64) - 1), t, widen)
    if _HEX.match(t):
        named, v = ida_name.get_name_ea(ida_idaapi.BADADDR, t), int(t, 16)
        if named == ida_idaapi.BADADDR:
            return _address(v, t, widen)
        if t == fmt.addr(v) and ida.mapped(v):  # as rda prints one, in an export too
            if named != v:
                ctx.note(f"took the address {t}, not the symbol of that name at {fmt.addr(named)}")
            return v
    m = _GHIDRA.match(t)
    if m:
        return _address(int(m.group(1), 16), t)
    ea = ida_name.get_name_ea(ida_idaapi.BADADDR, t)
    if ea != ida_idaapi.BADADDR:
        return ea
    eas = names.by_name(t)
    if not eas and t[0] != "_" and (ea := ida_name.get_name_ea(ida_idaapi.BADADDR, "_" + t)) != ida_idaapi.BADADDR:
        return ea  # a C symbol as the decompiler prints it: `foo` for `_foo`
    if not eas and "(" in t:  # an overload: `OSObject::release(int)`
        eas = _overload(t)
    if not eas:  # a clone as `dec` prints it: `F.cold.1`
        eas = names.clone_named(t)
    if not eas and (eas := names.unsuffixed(t)):  # as the C prints it: `F` for `F [clone]`
        ctx.note(f"no name is {t}: took {names.qualified(eas[0])} ({fmt.addr(eas[0])})")
    if not eas and (m := _DUMMY.match(t)):
        v = int(m.group(1), 16)
        if ida.mapped(v):  # IDA's name for it before someone named it: an older output's
            eas = [v]
            ctx.note(f"no name is {t}: took its address, {names.loc(v)} now")
        elif widen and (full := _widen(v)) is not None:  # notes write `sub_2C8E0` for sub_FFFFFC000002C8E0
            eas = [full]
            ctx.note(f"no name is {t}: took {names.loc(full)} ({fmt.addr(full)}), whose address ends in {v:X}")
    if not eas:  # a segment, as locs print one: `__const+0x3ee8`
        eas = [si.start_ea for si in ida.segments() if si.get_name() == t]
    if eas:
        if len(eas) > 1:
            other = ", ".join(f"{names.distinct(e) or t} at {fmt.addr(e)}" for e in eas[1:4])
            ctx.note(
                f"{len(eas)} addresses are named {t}: took {names.distinct(eas[0]) or t} at {fmt.addr(eas[0])} (also {other})"
            )
        return eas[0]
    return None


def _string(t: str) -> int:
    """The string whose text is the literal `t`: a defined one, else those
    bytes, NUL before and after, where no defined string is (find str)."""
    from .search import search
    from .syms import strings

    try:
        want = t[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape")
    except UnicodeDecodeError:
        want = t[1:-1]
    hits = [ea for ea, r in strings() if r["value"] == want]
    if not hits and want:
        raw = want.encode() + b"\0"
        hits = [ea for ea in search(raw) if ida.read(ea - 1, 1) in (b"\0", None)][:16]
    if not hits:
        raise err.not_found(f"no string is {t}", f"`rda str ls {fmt.word(t[1:-1])}` lists the strings containing it")
    if len(hits) > 1:
        also = ", ".join(fmt.addr(e) for e in hits[1:4])
        ctx.note(f"{len(hits)} strings are {t}: took {fmt.addr(hits[0])} (also {also})")
    return hits[0]


def _overload(t: str) -> list[int]:
    """The functions whose name with parameters is `t` (spaces, `void`
    and a trailing `const` aside)."""

    def key(s: str) -> str:
        s = s.replace(" ", "").replace("(void)", "()")
        return s.removesuffix("const")

    def short(ea: int) -> str:  # as IDA shows it in an instruction: `ulong` for `unsigned long`
        return key(ida_name.get_short_name(ea) or "")

    want, name = key(t), strip_params(t)
    if found := [ea for ea in names.by_name(name) if want == key(names.with_params(names.raw(ea) or "") or "")]:
        return found  # the whole name, before one that is short for another
    if (found := [ea for ea in names.by_name(name) if want == short(ea)]) or "::" not in name:
        return found
    last = "::" + name.rsplit("::", 1)[1]  # IDA shows `std::string` for all of `std::__cxx11::basic_string<…>`
    same = lambda n: "::~" in n if last.startswith("::~") else n.endswith(last)  # noqa: E731
    return [ea for n, eas in names.all_names().items() if same(n) for ea in eas if want == short(ea)]


def _address(v: int, t: str, widen: bool = False) -> int:
    """A number given as an address. A short one that isn't mapped but is
    the low bits of a mapped address: that one, with a note (`widen`), or
    an error that names it (a write takes no guess). Bare digits are hex;
    ones mapped only as a decimal number (a shell's `$((…))` prints
    decimal) get a note saying so. (Those can't widen: a decimal number
    mapped past 2^32 has 10 digits, past 2^32 read as hex.)"""
    if v >> 64 == 0 and ida.mapped(v):
        return v
    if t.isdigit() and t.isascii() and (d := int(t)) != v and ida.mapped(d):
        ctx.note(
            f"{t} read as hex, as rda reads bare digits, is not in the database; as a decimal number it is "
            f"{fmt.addr(d)} ({names.loc(d)}); a shell's $((…)) prints decimal: write {fmt.addr(d)}, "
            "or let rda add (ADDR+0x10, ADDR-8)"
        )
    if v >> 64:
        raise _beyond(t)
    full = _widen(v)
    if full is not None:
        if widen:
            ctx.note(f"{t} is not in the database: took {fmt.addr(full)} ({names.loc(full)}), whose low bits it is")
            return full
        raise err.not_found(f"{t} is not in the database", f"did you mean {fmt.addr(full)}?")
    return v


def _widen(v: int) -> int | None:
    if v >= 1 << 32:
        return None
    hi = ida_ida.inf_get_min_ea() & ~0xFFFFFFFF
    for cand in (hi | v, (ida_ida.inf_get_max_ea() - 1) & ~0xFFFFFFFF | v):
        if cand != v and ida.mapped(cand):
            return cand
    return None


def _no_method(t: str) -> None:
    """A virtual method no function is named for (pure virtual here, or
    another image's) is no address: say what reaches it instead."""
    if "::" not in t or "(" in t:
        return
    from . import cxx

    if cxx.current().declared(t):
        member = t.rpartition("::")[2]
        raise err.not_found(
            f"no function is {t}: a virtual method only declared here (pure virtual, in a base whose "
            "vtable the compiler left out, or another image's)",
            f"`rda xref to {fmt.word(t)}` lists its calls, `rda fn ls ::{member}` the functions that implement it",
        )


def not_found(t: str) -> err.Err:
    close = difflib.get_close_matches(t, list(names.all_names()), n=3, cutoff=0.75)
    hint = f"did you mean {', '.join(close)}?" if close else "`rda fn ls PATTERN` or `rda sym ls PATTERN` lists names"
    return err.not_found(f"no address or name matches {t!r}", hint)


def function(t: str | int, *, fuzzy: bool = True) -> int:
    """`t` as the entry of the function holding it."""
    t = _text(t)
    ea = resolve(t, fuzzy=fuzzy)
    f = ida.func_start(ea)
    if f is None:
        raise err.not_found(f"{shown(t, ea)} is in no function", _no_function(t, ea))
    return f


def _no_function(t: str, ea: int) -> str:
    """The way on from an address no function holds: code IDA left out of
    every function can be made one, from where its run starts (`fn gaps`)."""
    if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
        return f"`rda addr {fmt.word(t)}` says what is there"
    from . import funcs

    head = low = ida_bytes.get_item_head(ea)
    for _ in range(1 << 16):
        p = ida_bytes.prev_head(low, 0)
        if p == ida_idaapi.BADADDR or not ida_bytes.is_code(ida_bytes.get_flags(p)) or ida.func_start(p) is not None:
            break
        low = p
    start = next((run[0] for run, _ in funcs.runs(low, ida_bytes.get_item_end(head)) if head in run), head)
    return f"it is code no function holds: `rda fn create {fmt.addr(start)}` makes one, and `rda dis {fmt.addr(start)}` reads it"


def shown(t: str, ea: int) -> str:
    """A target as an error names it: with its address when it isn't one."""
    t = t.strip()
    try:
        if int(t, 16) == ea:
            return fmt.addr(ea)
    except ValueError:
        pass
    return f"{t} ({fmt.addr(ea)})"


def must_map(ea: int, t: str) -> int:
    if not ida.mapped(ea):
        kext, image = kc.unloaded(ea), None
        if kext is None:
            from . import dsc

            image = dsc.unloaded(ea)
        where = (
            f": it is in {kext}, a kext of the kernelcache this database did not load"
            if kext
            else f": it is in {image}, an image of the dyld shared cache this database did not load"
            if image
            else ""
        )
        hint = (
            f"this database's `rda open` with `--kext {kext}` added makes one with it"
            if kext
            else f"this database's `rda open` with `--image {image}` added makes one with it"
            if image
            else "`rda mem map` lists its segments"
        )
        raise err.Err("not_mapped", f"{shown(t, ea)} is not in the database{where}", hint, address=fmt.addr(ea))
    return ea
