"""The C Hex-Rays prints, as lines of text: each with the address and the ctree
item it is of, and as rda's settings print it in a GUI too."""

import re

import ida_hexrays
import ida_lines

from . import decomp, fmt, ida, lang, names

_ANCHOR = re.compile("\x01\\(([0-9A-Fa-f]{16})")
# An IDA with a GUI prints with its user's settings; rda's output reads as
# headless: argument-name hints (`f(a1: 0x15)`, anchors 0x8000xxxx around
# them) left out, and numbers of 10 and up in hex.
_HINT = re.compile("\x01\\(000000008000[0-9A-F]{4}\x01\x04[^\x02]*\x02\x04\x01\\(0000000080000000 ?")
_DECIMAL = re.compile("\x01\\(([0-9A-F]{16})\x01(.)(-?)(\\d+)([uU]?(?:[lL]{1,2}|i64|i32|i16|i8)?)\x02\\2")


def _headless(tagged: str, items) -> str:
    """A GUI's line as rda's settings would print it."""

    def hexed(m):
        i, v = int(m.group(1), 16), int(m.group(4))
        if v < 10 or i & 0xC0000000 or i >= len(items) or items[i].op != ida_hexrays.cot_num:
            return m.group(0)
        return f"\x01({m.group(1)}\x01{m.group(2)}{m.group(3)}0x{v:X}{m.group(5)}\x02{m.group(2)}"

    return _DECIMAL.sub(hexed, _HINT.sub("", tagged))


def _clones(items) -> dict[int, str]:
    """The items naming a clone of a C++ function (`__ZN…Ev.cold.1`), by
    index, with its suffix: Hex-Rays prints the name it copies, so a call
    of `F`'s cold part inside `F` reads as `F` calling itself."""
    out = {}
    for i, it in enumerate(items):
        if it.op == ida_hexrays.cot_obj and (suffix := names.clone_suffix(names.raw(it.cexpr.obj_ea))):
            out[i] = suffix
    return out


def _suffixed(tagged: str, clones: dict[int, str]) -> str:
    """`tagged` with each clone's suffix after its name (the text up to the
    first color end after its item's anchor)."""
    for m in reversed(list(_ANCHOR.finditer(tagged))):
        suffix = clones.get(int(m.group(1), 16) & 0x1FFFFFFF) if not int(m.group(1), 16) & 0xC0000000 else None
        end = tagged.find("\x02", m.end()) if suffix else -1
        if end >= 0:
            tagged = tagged[:end] + suffix + tagged[end:]
    return tagged


def lines(cf) -> list[tuple[int | None, str]]:
    """The pseudocode, each line with the address of the first ctree item
    on it (None: a declaration, a brace)."""
    items = cf.treeitems
    theirs = decomp.gui()
    annotators = lang.annotators()
    clones = None
    out = []
    for sl in cf.get_pseudocode():
        if clones is None:  # the items exist once the pseudocode does
            clones = _clones(items)
        tagged = _headless(sl.line, items) if theirs else sl.line
        if clones:
            tagged = _suffixed(tagged, clones)
        for la in annotators:
            tagged = la.annotate(tagged, items)
        ea = None
        for m in _ANCHOR.finditer(tagged):
            a = int(m.group(1), 16)
            if a & 0xC0000000:  # a local variable's or a type's anchor, not an item's
                continue
            i = a & 0x1FFFFFFF
            if i < len(items) and items[i].ea != ida.BADADDR and items[i].op != ida_hexrays.cit_block:
                ea = items[i].ea  # a block's anchor is on its braces and blank lines: no statement there
                break
        text = fmt.text(ida_lines.tag_remove(tagged))
        out.append((ea if text.strip() else None, text))
    return out


_NOT_ITEM = ida_hexrays.ANCHOR_MASK | ida_hexrays.ANCHOR_BLKCMT  # a variable's, a type's, a comment's anchor


def item_lines(cf) -> dict[int, int]:
    """Each ctree item's line (from 1), by its index: the first line its
    anchor is on (an expression's only one, where find_item_coords finds
    it, reading every line for each item)."""
    out: dict[int, int] = {}
    for y, sl in enumerate(cf.get_pseudocode(), 1):
        for m in _ANCHOR.finditer(sl.line):
            a = int(m.group(1), 16)
            if not a & _NOT_ITEM:
                out.setdefault(a & ida_hexrays.ANCHOR_INDEX, y)
    return out


def expr_text(cf, e) -> str:
    """An expression as `dec` prints it."""
    if decomp.gui() and not len(cf.treeitems):
        cf.get_pseudocode()  # its items, for _headless
    tagged = e.print1(cf)
    if decomp.gui():
        tagged = _headless(tagged, cf.treeitems)
    return fmt.text(ida_lines.tag_remove(tagged))


def statement(cf, ea: int) -> int | None:
    """The address of the statement whose code holds `ea` (Hex-Rays' map
    from instructions to the C), where a comment in the C goes."""
    eamap = cf.get_eamap()
    if ea not in eamap:
        return None
    for item in eamap[ea]:
        it = item
        while it is not None and it.is_expr():
            it = cf.body.find_parent_of(it)
        if it is not None and it.op != ida_hexrays.cit_block and it.ea != ida.BADADDR:
            return it.ea
    return None
