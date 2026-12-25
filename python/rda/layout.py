"""`mem read ADDR --as TYPE` for a structure, union or array type: the
bytes at an address decoded field by field, nested ones flattened
(`hdr.size`, `ring[2].head`); a table of them one row per record. TYPE is
a type of the database's, or a layout given inline (`struct { u32 n;
char name[56]; void *fn; }`), parsed for the read alone, never stored."""

import difflib
import re
import struct

import ida_ida
import ida_nalt
import ida_typeinf
import idc

from . import ctx, err, fmt, ida, names

MAX_ROWS = 4096
_ARRAY_SHOWN = 64  # elements of an array of structures
_VALUES_SHOWN = 256  # of an array of numbers


_ALIASES = {  # `--as`'s scalar names, in a layout given inline
    "u8": "unsigned __int8",
    "u16": "unsigned __int16",
    "u32": "unsigned __int32",
    "u64": "unsigned __int64",
    "i8": "signed __int8",
    "i16": "__int16",
    "i32": "__int32",
    "i64": "__int64",
    "f32": "float",
    "f64": "double",
    "ptr": "void *",
}
_ALIAS = re.compile(r"\b(" + "|".join(_ALIASES) + r")\b")


def inline(decl: str) -> ida_typeinf.tinfo_t:
    """A layout given inline (`struct { u32 n; void *fn; }`, `--as`'s
    scalar names allowed), parsed with the database's types and stored
    nowhere (`parse_decl` with no flag to keep it)."""
    text = _ALIAS.sub(lambda m: _ALIASES[m.group(1)], decl.strip())
    t = ida_typeinf.tinfo_t()
    udt = ida_typeinf.udt_type_data_t()
    if (
        ida_typeinf.parse_decl(t, None, text + ";", ida_typeinf.PT_SIL) is None
        or t.get_size() <= 0
        or ((t.is_struct() or t.is_union()) and (not t.get_udt_details(udt) or udt.empty()))
    ):
        raise err.bad_args(
            f"--as {decl!r}: IDA can't read it as C",
            "a declaration such as 'struct { u32 n; char name[56]; void *fn; }': C types, the database's, "
            + ", ".join(_ALIASES),
        )
    return t


def named(name: str) -> ida_typeinf.tinfo_t:
    """The local type `name` (`struct` or `union` before it allowed), or a
    layout given inline (`inline`)."""
    if "{" in name:
        return inline(name)
    t = ida_typeinf.tinfo_t()
    bare = name.strip()
    for prefix in ("struct ", "union ", "class "):
        bare = bare.removeprefix(prefix)
    if t.get_named_type(None, bare) and not t.is_forward_decl():
        return t
    if ida_typeinf.parse_decl(t, None, name.strip() + ";", ida_typeinf.PT_SIL) is not None and t.get_size() > 0:
        return t
    every = [ida_typeinf.get_numbered_type_name(None, i) for i in range(1, ida_typeinf.get_ordinal_limit())]
    close = difflib.get_close_matches(bare, [n for n in every if n], n=3, cutoff=0.6)
    raise err.not_found(
        f"no type {name!r}",
        f"did you mean {', '.join(close)}?" if close else "`rda type ls PATTERN` lists the database's types",
    )


def decode(t: ida_typeinf.tinfo_t, ea: int, count: int) -> list[dict]:
    """`count` objects of type `t` from `ea`, one row per leaf field."""
    size = t.get_size()
    if size <= 0 or size >= ida.BADADDR:
        raise err.bad_args(f"{t} has no size")
    rows: list[dict] = []
    for i in range(count):
        base = ea + i * size
        prefix = f"[{i}]" if count > 1 else ""
        _walk(t, base, 0, prefix, rows)
        if len(rows) > MAX_ROWS:
            ctx.note(f"the first {MAX_ROWS} fields: read the others from their own address")
            break
    return rows[:MAX_ROWS]


def records(t: ida_typeinf.tinfo_t, ea: int, count: int) -> list[dict]:
    """`count` records of type `t` from `ea`, one row each: `index`,
    `address`, then each leaf field by its path (`hdr.size`), a pointer
    as the `name+0xoff` it points at (absent when null), a char array and
    what a `char *` points at as text."""
    size = t.get_size()
    if size <= 0 or size >= ida.BADADDR:
        raise err.bad_args(f"{t} has no size")
    out = []
    for i in range(count):
        base = ea + i * size
        if i == MAX_ROWS or not (ida.loaded(base) and ida.loaded(base + size - 1)):
            why = "has the next" if i == MAX_ROWS else "holds no whole one"
            ctx.note(f"{i} of {count} records: {fmt.addr(base)} {why}")
            break
        leaves: list[dict] = []
        _walk(t, base, 0, "", leaves)
        r = {"index": i, "address": fmt.addr(base)}
        for leaf in leaves:
            key = leaf.get("field") or "value"
            r[key] = leaf.get("text", leaf.get("target", leaf.get("value")))
            if leaf.get("type", "").endswith("*") and leaf.get("value") in (None, fmt.addr(0)):
                r[key] = None
        out.append(fmt.row(r))
    return out


def _shown(n: int, most: int, path: str) -> range:
    """The elements of an array to read: a long one's first, with a note."""
    if n > most:
        ctx.note(f"{path or 'the array'}: its first {most} elements of {n}")
    return range(min(n, most))


def _walk(t, base: int, off: int, path: str, rows: list[dict]) -> None:
    if len(rows) > MAX_ROWS:  # one more than are shown: they are cut
        return
    if t.is_struct() or t.is_union():
        udt = ida_typeinf.udt_type_data_t()
        if not t.get_udt_details(udt):
            return
        for m in udt:
            if m.is_gap():
                continue
            name = f"{path}.{m.name}" if path else m.name
            if m.is_bitfield():
                rows.append(_bits(base, off, m, name))
                continue
            _walk(m.type, base, off + m.offset // 8, name, rows)
        return
    if t.is_array():
        el, n = t.get_array_element(), t.get_array_nelems()
        es = el.get_size()
        if (el.is_char() or el.is_uchar()) and es == 1:  # text
            rows.append(_leaf(t, base, off, path, _text(base + off, n)))
            return
        if el.is_struct() or el.is_union() or el.is_array():
            for j in _shown(n, _ARRAY_SHOWN, path):
                _walk(el, base, off + j * es, f"{path}[{j}]", rows)
            return
        values = [_scalar(el, base + off + j * es) for j in _shown(n, _VALUES_SHOWN, path)]
        rows.append(_leaf(t, base, off, path, values))
        return
    rows.append(_leaf(t, base, off, path, None))


def _leaf(t, base: int, off: int, path: str, value) -> dict:
    ea = base + off
    r = {
        "address": fmt.addr(ea),
        "offset": fmt.hx(off),
        "field": path or None,
        "type": fmt.text(str(t)),
    }
    if value is None:
        if t.is_ptr():
            v = ida.word(ea) if ida.loaded(ea) else None
            if v is not None:
                r["value"] = fmt.addr(v)
                if v and ida.mapped(v):
                    r["target"] = names.loc(ida.code_at(v))
                    if t.get_pointed_object().is_char():
                        r["text"] = _string(v)
        else:
            value = _scalar(t, ea)
    if value is not None:
        r["value"] = value
    return fmt.row(r)


def _scalar(t, ea: int):
    size = t.get_size()
    if size not in (1, 2, 4, 8, 16) or not ida.loaded(ea):
        return None
    b = ida.read(ea, size)
    if b is None:
        return None
    order = "big" if _be() else "little"
    if t.is_floating() and size in (4, 8):
        return struct.unpack((">" if _be() else "<") + ("f" if size == 4 else "d"), b)[0]
    v = int.from_bytes(b, order)
    if t.is_bool():
        return bool(v)
    if t.is_ptr():
        return fmt.addr(v)
    if t.is_signed() and v >> (8 * size - 1):
        v -= 1 << (8 * size)
    return fmt.hx(v)


def _bits(base: int, off: int, m, name: str) -> dict:
    """A bit field. Its first bit is the lowest of its byte, on a big-endian
    machine the highest."""
    start = off * 8 + m.offset
    byte = start // 8
    span = (start % 8 + m.size + 7) // 8
    b = ida.read(base + byte, span) or b"\0" * span
    if _be():
        v = int.from_bytes(b, "big") >> (span * 8 - start % 8 - m.size)
    else:
        v = int.from_bytes(b, "little") >> (start % 8)
    v &= (1 << m.size) - 1
    if m.size > 1 and m.type.is_signed() and v >> (m.size - 1):  # a flag is 1: IDA has a `_Bool : 1` as signed
        v -= 1 << m.size
    return fmt.row(
        {
            "address": fmt.addr(base + byte),
            "offset": fmt.hx(byte),
            "field": name,
            "type": str(m.type),
            "value": fmt.hx(v),
        }
    )


def _string(ea: int) -> str | None:
    """The string at `ea`: a literal's own text, else what is there up to
    a NUL; None when that is no text."""
    if text := ida.string(ea):
        return text
    s = idc.get_strlit_contents(ea, -1, ida_nalt.STRTYPE_C)
    try:
        text = s.decode() if s else ""
    except UnicodeDecodeError:
        return None
    return fmt.text(text) if text and all(c.isprintable() or c in "\t\r\n" for c in text) else None


def _text(ea: int, n: int) -> str:
    b = ida.read(ea, n) or b""
    return fmt.text(b.split(b"\0", 1)[0].decode("utf-8", "replace"))


def _be() -> bool:
    return ida_ida.inf_is_be()
