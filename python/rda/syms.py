"""Symbols (`sym ls`) and strings (`str ls`)."""

import ida_bytes
import ida_name
import ida_search
import ida_segment
import idc

from . import fmt, ida, names
from .registry import command


def sym_kind(ea: int, si) -> str:
    if si is not None and si.get_type() == ida_segment.SEG_XTRN:
        return "import"
    if ida.func_start(ea) == ea:
        return "function"
    f = ida_bytes.get_flags(ea)
    if ida_bytes.is_code(f):
        return "label"
    if ida_bytes.is_strlit(f):
        return "string"
    return "data"


def facts(ea: int) -> dict:
    """What the symbol at `ea` is: its kind, and how it is linked."""
    return {
        "kind": sym_kind(ea, ida.seg(ea)),
        "public": ida_name.is_public_name(ea),
        "weak": ida_name.is_weak_name(ea),
    }


def sym_row(ea: int, raw: str) -> dict:
    return fmt.row(
        {
            "name": names.display(raw),
            "address": fmt.addr(ea),
            "image": ida.image(ea),
            **facts(ea),
            "mangled": names.mangled(raw),
        }
    )


def _symbols(include_auto: bool, image: str | None):
    for i in range(ida_name.get_nlist_size()):
        ea = ida_name.get_nlist_ea(i)
        if not include_auto and not names.has_symbol(ea):
            continue
        if not ida.in_image(ida.image(ea), image):
            continue
        yield ea, ida_name.get_nlist_name(i)


@command("sym_ls")
def sym_ls(args: dict) -> dict:
    return fmt.rows(
        _symbols(bool(args.get("all")), args.get("image")),
        args,
        key=lambda s: names.display(s[1]),
        make=lambda s: sym_row(*s),
    )


def string_heads(image: str | None = None):
    """Every defined string's address, in order: in data segments, and among
    the data in code ones (a firmware maps its `__cstring` executable with
    its code, an object file has one segment)."""
    for si in ida.segments(image):
        yield from _string_heads(si)


def _string_heads(si):
    if si.get_type() in (ida_segment.SEG_XTRN, ida_segment.SEG_BSS):
        return
    heads = _data_heads(si) if ida.is_code_seg(si) else ida.heads(si.start_ea, si.end_ea)
    for h in heads:
        if ida_bytes.is_strlit(ida_bytes.get_flags(h)):
            yield h


_texts: dict = {"of": None, "held": 0, "by": {}}  # the strings of the segments read, by its bounds
_TEXTS_MAX = 1_000_000  # strings held


def strings(image: str | None = None):
    """(address, row) of every defined string, in address order
    (`string_heads`). Their texts are read once, until data changes: a
    kernelcache's 25,000 take half a second."""
    for si in ida.segments(image):
        for h, size, st, text in _strings_of(si):
            r = {"address": fmt.addr(h), "value": text, "size": size}
            if st & 0xFF:
                r["encoding"] = {1: "utf-16", 2: "utf-32"}.get(st & 0xFF, str(st))
            yield h, r


def _strings_of(si) -> list:
    """(address, size, type, text) of each string of a segment."""
    from . import hooks

    rev, at = hooks.data_revision(), (si.start_ea, si.end_ea)
    if _texts["of"] != rev:
        _texts.update(of=rev, held=0, by={})
    if (got := _texts["by"].get(at)) is None or hooks.in_script():
        got = [
            (h, ida_bytes.get_item_size(h), idc.get_str_type(h) or 0, text)
            for h in _string_heads(si)
            if (text := ida.string(h)) is not None
        ]
        if _texts["held"] + len(got) <= _TEXTS_MAX and not hooks.in_script():  # it may change bytes unseen
            _texts["held"] += len(got)
            _texts["by"][at] = got
    return got


def _data_heads(si):
    """The data items of a code segment, IDA stepping over the code."""
    ea = si.start_ea
    if not ida_bytes.is_data(ida_bytes.get_flags(ea)):
        ea = ida_search.find_data(ea, ida_search.SEARCH_DOWN | ida_search.SEARCH_NEXT)
    while ea != ida.BADADDR and ea < si.end_ea:
        yield ea
        ea = ida_search.find_data(ea, ida_search.SEARCH_DOWN | ida_search.SEARCH_NEXT)


@command("str_ls")
def str_ls(args: dict) -> dict:
    from .search import refs_into

    def row(at):
        ea, r = at
        if args.get("refs"):
            r["refs"] = refs_into(ea, r["size"]) or None
        return fmt.row(r)

    return fmt.rows(strings(args.get("image")), args, key=lambda at: at[1]["value"], make=row)
