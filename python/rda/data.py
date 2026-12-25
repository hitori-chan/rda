"""What is at an address (`addr`), memory (`mem read`, `mem map`)."""

import re
import struct

import ida_bytes
import ida_ida
import ida_loader
import ida_nalt
import ida_typeinf

from . import ctx, dsc, err, fmt, ida, names, syms, target
from .registry import command


def file_offset(ea: int) -> str | None:
    off = ida_loader.get_fileregion_offset(ea)
    return fmt.hx(off) if off is not None and off >= 0 else None


def refs_to(ea: int) -> int:
    return sum(1 for _ in ida.refs_to(ea))


def data_kind(head: int) -> tuple[str | None, dict]:
    """A data item's type, and its value (and target, for a pointer)."""
    f = ida_bytes.get_flags(head)
    size = ida_bytes.get_item_size(head)
    extra = {}
    if ida_bytes.is_strlit(f):
        extra["value"] = ida.string(head) or ""
        return "string", extra
    if ida_bytes.is_struct(f):
        tif = ida_typeinf.tinfo_t()
        name = tif.get_type_name() if ida_nalt.get_tinfo(tif, head) else None
        return name or "struct", extra
    if ida_bytes.is_off0(f) and size == ida.width():
        if not ida.loaded(head):
            return "pointer", extra
        v = ida.word(head)
        extra["value"] = fmt.addr(v)
        if ida.mapped(v):
            extra["target"] = names.loc(ida.code_at(v))
        return "pointer", extra
    if size in (1, 2, 4, 8) and (
        ida_bytes.is_byte(f) or ida_bytes.is_word(f) or ida_bytes.is_dword(f) or ida_bytes.is_qword(f)
    ):
        b = ida.read_loaded(head, size)
        if b is not None:
            extra["value"] = fmt.hx(int.from_bytes(b, _order()))
        return f"u{size * 8}", extra
    if ida_bytes.is_align(f):
        return "align", extra
    if ida_bytes.is_data(f):
        return "data", extra
    return None, extra


def _order() -> str:
    return "big" if ida_ida.inf_is_be() else "little"


def addr_row(t: str) -> dict:
    ea = target.resolve(t)
    r = {"address": fmt.addr(ea)}
    si = ida.seg(ea)
    if si is None or not ida.mapped(ea):
        r["input"] = t
        r["error"] = f"{target.shown(t, ea)} is not in the database" + (
            " (another image's address)" if si is not None else ""
        )
        r["hint"] = "`rda mem map` lists its segments"
        r["code"] = "not_mapped"
        return fmt.row(r)
    r["loc"] = names.loc(ea)
    slot = names.vtable_slot(ea)
    if slot is not None and slot[1] % ida.width() == 0:  # the number `class slots` and calls give
        r["vtable"], r["slot"] = slot[0], fmt.hx(slot[1])
    r["image"] = ida.image(ea)
    r["segment"] = si.get_name()
    r["segment_offset"] = fmt.hx(ea - si.start_ea)
    r["perms"] = ida.perms(si)
    r["file_offset"] = file_offset(ea)
    f = ida.func_start(ea)
    if f is not None:
        r["function"] = names.qualified(f)
        r["function_offset"] = fmt.hx(ea - f)
    head = ida_bytes.get_item_head(ea)
    fl = ida_bytes.get_flags(head)
    if ida_bytes.is_code(fl):
        from .code import insn_row

        ir = insn_row(head)
        r["code"] = " ".join((ir.get("prefix", ""), ir["mnemonic"], ", ".join(ir.get("operands", [])))).strip()
        if head != ea:
            r["code_address"] = fmt.addr(head)
    else:
        kind, extra = data_kind(head) if ida_bytes.is_data(fl) else (None, {})
        if kind:
            r["data"] = kind
            r["data_address"] = fmt.addr(head)
            r.update(extra)
        elif ida.width() and ea % ida.width() == 0 and ida.loaded(ea):
            v = ida.word(ea)
            if v and ida.mapped(v):
                r["points_to"] = fmt.addr(v)
                r["target"] = names.loc(ida.code_at(v))
    n = names.raw(ea)
    if n and (names.has_symbol(ea) or ida_bytes.is_strlit(ida_bytes.get_flags(ea))):
        r["symbol"] = names.display(n)
        if names.mangled(n):
            r["mangled"] = n
        r.update(syms.facts(ea))
    r["refs_to"] = refs_to(ea) or None  # left out when 0
    if si.get_name() == ida.EXTERN_CALLS:  # where calls into another image land
        r["foreign"] = True
        tif = ida_typeinf.tinfo_t()
        if ida_nalt.get_tinfo(tif, ea):  # rda's noreturn pass gives one that never returns a type
            r["type"] = fmt.text(ida_typeinf.print_tinfo("", 0, 0, ida_typeinf.PRTYPE_1LINE, tif, "", ""))
        ctx.note(
            "EXTERN_CALLS holds other images' code (the kernel's, for a kext), unnamed here: "
            "a kernelcache's database (`rda open KC --kext BUNDLE`) names it"
        )
    return fmt.row(r)


@command("addr")
def addr(args: dict) -> dict:
    out = []
    for t in args["targets"]:
        try:
            out.append(addr_row(t))
        except err.Err as e:
            out.append(fmt.row({"input": t, "error": e.msg, "hint": e.hint, "code": e.code, "address": e.address}))
    return {"rows": out, "total": len(out)}


@command("mem_map")
def mem_map(args: dict) -> dict:
    out = []
    for si in ida.segments(args.get("image")):
        out.append(
            fmt.row(
                {
                    "name": si.get_name(),
                    "image": ida.image(si.start_ea),
                    "start": fmt.addr(si.start_ea),
                    "end": fmt.addr(si.end_ea - 1),
                    "size": si.end_ea - si.start_ea,
                    "perms": ida.perms(si),
                    "class": si.get_sclass(),
                    "file_offset": file_offset(si.start_ea),
                }
            )
        )
    return fmt.rows(out, args)


_SCALARS = {
    "u8": ("B", 1),
    "u16": ("H", 2),
    "u32": ("I", 4),
    "u64": ("Q", 8),
    "i8": ("b", 1),
    "i16": ("h", 2),
    "i32": ("i", 4),
    "i64": ("q", 8),
    "f32": ("f", 4),
    "f64": ("d", 8),
}


def _width(kind: str) -> int:
    """Bytes per value of `--as kind`."""
    if kind == "ptr":
        return ida.width()
    if kind in _SCALARS:
        return _SCALARS[kind][1]
    from . import layout

    return max(1, layout.named(kind).get_size())


def _input() -> str | None:
    """The file IDA built the database from, where it still is."""
    import os

    p = ida_nalt.get_input_file_path()
    return p if p and os.path.isfile(p) else None


def _no_bytes(ea: int) -> err.Err:
    return err.not_found(
        f"{fmt.addr(ea)}: no bytes there (an uninitialised segment)", "`rda mem map` lists the segments"
    )


def _read_to(ea: int, got: int, n: int, size: int = 1) -> None:
    """Says that only `got` of `n` values of `size` bytes are at `ea`."""
    if not got:
        raise _no_bytes(ea)
    if got < n:
        what = "bytes" if size == 1 else "values"
        ctx.note(f"{got} of {n} {what}: {fmt.addr(ea + got * size)} holds none (`rda mem map` lists the segments)")


def _file_bytes(ea: int, size: int) -> bytes | None:
    """The input file's `size` bytes at `ea`: None where the file holds
    none (memory past the image, a segment the loader made), or the input
    is gone."""
    path = _input()
    off = ida_loader.get_fileregion_offset(ea)
    if path is None or off < 0 or ida_loader.get_fileregion_offset(ea + size - 1) != off + size - 1:
        return None
    with open(path, "rb") as f:
        f.seek(off)
        return f.read(size)


def _file_reader(ea: int):
    """`ida.read`'s like for `--file-bytes`, checked at `ea` first."""
    if _input() is None:
        raise err.not_found(
            f"{ida_nalt.get_input_file_path() or 'the input'} is not there: --file-bytes reads the file the database was built from"
        )
    if _file_bytes(ea, 1) is None:
        raise err.not_found(f"{fmt.addr(ea)} is in no part of the input file (memory the loader made)")
    return _file_bytes


def _differs(ea: int, got: bytes) -> None:
    """A note when pointers at `ea` hold the loader's placeholders for
    imports (addresses in its extern segment) where the input file holds
    other values: a memory dump's, whose cells hold the addresses dyld
    bound. Chained fixups, which the database holds applied, say nothing."""
    raw = _file_bytes(ea, len(got))
    if raw is None or raw == got:
        return
    w, order = ida.width(), _order()
    hit = []
    for i in range((-ea) % w, len(got) - w + 1, w):  # the aligned words
        if got[i : i + w] == raw[i : i + w]:
            continue
        si = ida.seg(int.from_bytes(got[i : i + w], order))
        v = int.from_bytes(raw[i : i + w], order)
        # the file's: an address outside the image (another library's), not 0 (bound when
        # loaded), nor a chained fixup (high bits), nor a lazy pointer's stub helper (inside)
        if si is not None and ida.is_extern(si) and v and not v >> (8 * w - 17) and not ida.mapped(v):
            hit.append(ea + i)
    if hit:
        ctx.note(
            f"{len(hit)} pointer{'s' if len(hit) > 1 else ''} here (the first at {fmt.addr(hit[0])}) "
            f"hold{'' if len(hit) > 1 else 's'} the loader's placeholder{'s' if len(hit) > 1 else ''} for "
            "imports, where the input file holds addresses outside the image (a memory dump's, as dyld bound "
            "them): --file-bytes reads the file's"
        )


@command("mem_read")
def mem_read(args: dict) -> dict:
    t = args["target"]
    if args.get("file_offset"):
        off = target.parse_int(t)
        ea = ida_loader.get_fileregion_ea(off)
        if ea == ida.BADADDR:
            raise err.not_found(f"file offset {fmt.hx(off)} is mapped nowhere")
    else:
        ea = target.must_map(target.resolve(t), t)
    kind = args.get("as")
    from_file = bool(args.get("file_bytes"))
    read = _file_reader(ea) if from_file else ida.read_loaded
    if not kind:
        size = int(args["size"]) if args.get("size") is not None else 64
        if not 0 < size <= 1 << 20:
            raise err.bad_args(f"size {size}: 1 to 1048576 bytes at a time")
        if not from_file:
            dsc.fill_at(ea, size)
        b = read(ea, size)
        _read_to(ea, len(b or b""), size)
        if not from_file:
            _differs(ea, b)
        return {
            "data": {
                "address": fmt.addr(ea),
                "size": len(b),
                "hex": b.hex(),
                "ascii": "".join(chr(c) if 0x20 <= c < 0x7F else "." for c in b),
            }
        }
    n = int(args.get("n") or 0)
    if m := re.fullmatch(r"(.+?)\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]", kind):  # `u64[8]`, `struct {…}[8]`: -n 8
        if n:
            raise err.bad_args(f"--as {kind} says how many already: drop -n")
        kind, n = m.group(1), int(m.group(2), 0)
    if args.get("size") is not None:  # SIZE bytes, read as values
        if n:
            raise err.bad_args("SIZE (bytes) or -n N (values), not both")
        n = -(-int(args["size"]) // _width(kind))
    n = n or int(args.get("few") or 1)
    order = "<" if _order() == "little" else ">"
    out = []
    if from_file and kind != "ptr" and kind not in _SCALARS:
        raise err.bad_args(
            f"--file-bytes reads bytes, scalars and pointers, not {kind}",
            "`rda mem read ADDR SIZE --file-bytes` dumps them",
        )
    if not from_file:
        dsc.fill_at(ea, n * _width(kind))
    if kind == "ptr":
        w = ida.width()
        for i in range(n):
            a = ea + i * w
            b = read(a, w)
            if b is None or len(b) < w:
                break
            v = int.from_bytes(b, _order())
            r = {"address": fmt.addr(a), "offset": fmt.hx(i * w), "value": fmt.addr(v)}
            if v and ida.mapped(v):
                r["target"] = names.loc(ida.code_at(v))
            slot = names.vtable_slot(a)
            if slot:
                r["vtable"], r["slot"] = slot[0], fmt.hx(slot[1])
            out.append(r)
        _read_to(ea, len(out), n, w)
        if not from_file:
            _differs(ea, ida.read(ea, len(out) * w) or b"")
        return {"rows": out, "total": len(out)}
    if kind not in _SCALARS:  # a type of the database's, or one inline: field by field, a table by record
        from . import layout

        t = layout.named(kind)
        if not ida.loaded(ea):
            raise _no_bytes(ea)
        if n > 1 and (t.is_struct() or t.is_union()):
            return {"rows": layout.records(t, ea, n)}
        return {"rows": layout.decode(t, ea, n)}
    code, size = _SCALARS[kind]
    for i in range(n):
        a = ea + i * size
        b = read(a, size)
        if b is None or len(b) < size:
            break
        (v,) = struct.unpack(order + code, b)
        r = {"address": fmt.addr(a), "offset": fmt.hx(i * size)}
        if kind.startswith("u"):
            r["value"] = fmt.hx(v)
            r["dec"] = str(v)
        else:
            r["value"] = v
        out.append(r)
    _read_to(ea, len(out), n, size)
    return {"rows": out, "total": len(out)}
