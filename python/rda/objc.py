"""Objective-C message sends: the calls of a selector (`find calls save:`,
`xref to '-[Cls save:]'`). A send names a selector, not a method: which
class's method it reaches depends on the receiver, unknown at the call.

The forms (`send` in a row):

    stub      a call of a selector stub (`_objc_msgSend$save:`): the stub
              sets the selector and jumps to objc_msgSend
    msgSend   a call of objc_msgSend (or another of its family) with the
              selector in x1 (rsi on x86-64)
    super     the same through objc_msgSendSuper or objc_msgSendSuper2:
              `[super save:]`; or a call of the function a compiler
              outlined one into (it sets x1 and x0, then jumps to
              objc_msgSendSuper2)

The selector in the register is read back from the call, through moves, to
the load from its reference (`selRef_save:`, in `__objc_selrefs`) or the
address of its name (a dyld shared cache's code adds it, `sel_save:`).
IDA names those, and the stubs, after the selector."""

import re

import ida_bytes
import ida_idp
import ida_name
import ida_ua
import ida_xref

from . import ctx, err, fmt, ida, lang, names

_METHOD = re.compile(r"^([-+])\[(\S+) ([^\]\s]+)\]$")
_SELECTOR = re.compile(r"^[A-Za-z_]\w*(?::|(?:[A-Za-z_]\w*)?:)*$")
_FAMILY = re.compile(r"^(?:j_)*_*objc_msgSend(Super2?)?(?:_stret|_fpret|_fp2ret)?(?:_ptr|_thunk)?(?:_\d+)?$")
_STUBS = ("_objc_msgSend$", "objc_msgSend$")
_BACK = 48  # instructions read back from a call for the selector's register
_STUB_SIZE = 0x40


class Send(lang.Call):
    """One send: the call (or tail jump), its form, its selector."""

    def __init__(self, ea: int, jump: bool, form: str, selector: str):
        self.ea, self.jump, self.form, self.selector = ea, jump, form, selector

    def row(self) -> dict:
        f = ida.func_start(self.ea)
        return {
            "from": fmt.addr(self.ea),
            "image": ida.image(self.ea),
            "function": names.qualified(f) if f is not None else None,
            "loc": names.loc(self.ea),
            "kind": "jump" if self.jump else "call",
            "selector": self.selector,
            "send": self.form,
        }


def method(name: str) -> str | None:
    """The selector of a method's name (`-[Cls save:]` → `save:`)."""
    m = _METHOD.match(name.strip())
    return m.group(3) if m else None


def wanted(t: str) -> str | None:
    """The selector `t` names when it names no address: a method of any
    class (`-[Cls save:]`), a selector with arguments (`save:`), or one
    without that the database sends (`reset`)."""
    t = t.strip()
    sel = method(t)
    if sel is not None:
        return sel
    if "::" in t or not _SELECTOR.match(t):
        return None
    if ":" in t or known(t):
        return t
    return None


def known(sel: str) -> bool:
    """The database names the selector (`sel_save:`) or a stub of it."""
    strings, stubs = _names(sel)
    return bool(strings or stubs)


def _names(sel: str) -> tuple[list[int], list[int]]:
    """The addresses of the selector's name (`sel_save:`) and of its
    stubs (`_objc_msgSend$save:`, a function or an import)."""
    strings = names.by_name("sel_" + sel)
    if not strings:
        ea = ida_name.get_name_ea(ida.BADADDR, "sel_" + sel)
        strings = [ea] if ea != ida.BADADDR else []
    stubs = [ea for p in _STUBS for ea in names.by_name(p + sel)]
    return strings, stubs


def selectors() -> list[str]:
    """Every selector the database names: for a near miss's hint."""
    out = set()
    for name in names.all_names():
        if name.startswith("sel_"):
            out.add(name[4:])
        for p in _STUBS:
            if name.startswith(p):
                out.add(name[len(p) :])
    return sorted(out)


def missing(sel: str) -> err.Err:
    import difflib

    close = difflib.get_close_matches(sel, selectors(), n=3, cutoff=0.7)
    return err.not_found(
        f"no selector {sel} in this database: nothing sends it",
        f"did you mean {', '.join(close)}?"
        if close
        else f"`rda sym ls {sel.split(':')[0]}` lists the names holding it (sel_…, selRef_…, _objc_msgSend$…)",
    )


def family(ea: int) -> str | None:
    """`msgSend` or `super` when `ea` is objc_msgSend or one of its family
    (an import, a stub of it, a pointer to it)."""
    m = _FAMILY.match(names.raw(ea))
    if m is None:
        return None
    return "super" if m.group(1) else "msgSend"


def _register() -> int | None:
    """The register a send's selector is in."""
    if ida_idp.ph_get_id() == ida_idp.PLFM_ARM and ida.width() == 8:
        return ida_idp.str2reg("X1")
    if ida_idp.ph_get_id() == ida_idp.PLFM_386 and ida.width() == 8:
        return ida_idp.str2reg("rsi")
    return None


def _code_refs_to(ea: int) -> list[tuple[int, bool]]:
    """(from, a jump) for each call or jump to `ea`."""
    out = []
    for x in ida.refs_to(ea):
        t = x.type & ida_xref.XREF_MASK
        if x.iscode and t in (ida_xref.fl_CF, ida_xref.fl_CN, ida_xref.fl_JF, ida_xref.fl_JN):
            out.append((x.frm, t in (ida_xref.fl_JF, ida_xref.fl_JN)))
    return out


def _refs_to(ea: int) -> list[int]:
    """Where anything refers to `ea` from (data or code), flow aside."""
    out = []
    for x in ida.refs_to(ea):
        out.append(x.frm)
    return out


def _targets(insn_ea: int) -> list[tuple[int, bool]]:
    """What a call or jump goes to: (target, a jump), from IDA's code
    references, else the pointer a call through memory reads."""
    out = []
    data = []
    for x in ida.refs_from(insn_ea):
        t = x.type & ida_xref.XREF_MASK
        if x.iscode and t in (ida_xref.fl_CF, ida_xref.fl_CN, ida_xref.fl_JF, ida_xref.fl_JN):
            out.append((x.to, t in (ida_xref.fl_JF, ida_xref.fl_JN)))
        elif not x.iscode:
            data.append(x.to)
    if not out and data:
        insn = ida_ua.insn_t()
        if ida_ua.decode_insn(insn, insn_ea) and ida_idp.is_call_insn(insn):
            out = [(d, False) for d in data]
    return out


def _sets(insn, reg: int) -> bool:
    """The instruction writes `reg` (its first operand, a register it
    changes)."""
    op = insn.ops[0]
    return op.type == ida_ua.o_reg and op.reg == reg and bool(insn.get_canon_feature() & ida_idp.CF_CHG1)


def _source(insn) -> int | None:
    """The register a move copies (`MOV X1, X22`), else None."""
    if insn.get_canon_mnem().lower() != "mov":
        return None
    op = insn.ops[1]
    return op.reg if op.type == ida_ua.o_reg else None


def _flows_in(ea: int) -> list[int]:
    """The instructions control reaches `ea` from: the one before it, when
    it falls through, and the jumps to it."""
    out = []
    if ida_bytes.is_flow(ida_bytes.get_flags(ea)):
        p = ida_bytes.prev_head(ea, 0)
        if p != ida.BADADDR:
            out.append(p)
    for x in ida.refs_to(ea):
        if x.iscode and (x.type & ida_xref.XREF_MASK) in (ida_xref.fl_JF, ida_xref.fl_JN):
            out.append(x.frm)
    return out


def selector_at(call: int, wants: set[int], reg: int) -> bool:
    """`reg` holds one of `wants` (the selector's name or references) at
    `call`, on some path to it: read back through moves to the
    instruction that set it."""
    f = ida.func_start(call)
    todo = [(p, reg, _BACK) for p in _flows_in(call)]
    seen = set()
    insn = ida_ua.insn_t()
    while todo:
        ea, r, left = todo.pop()
        if left <= 0 or (ea, r) in seen or ida.func_start(ea) != f:
            continue
        seen.add((ea, r))
        if not ida_ua.decode_insn(insn, ea):
            continue
        if _sets(insn, r):
            src = _source(insn)
            if src is not None:
                todo += [(p, src, left - 1) for p in _flows_in(ea)]
                continue
            for x in ida.refs_from(ea, ida_xref.XREF_DATA):
                if x.to in wants:
                    return True
            continue  # set from something else
        todo += [(p, r, left - 1) for p in _flows_in(ea)]
    return False


def _stub(f: int) -> str | None:
    """A selector stub: small, no call in it, ending in a jump. Its
    callers' form: `super` when it jumps to objc_msgSendSuper2 (a
    compiler's outlined `[super save:]`), else `stub`; None: no stub."""
    if ida.func_size(f) > _STUB_SIZE:
        return None
    insn = ida_ua.insn_t()
    form = "stub"
    for start, end in ida.chunks(f):
        for ea in ida.heads(start, end):
            if ida_ua.decode_insn(insn, ea) and ida_idp.is_call_insn(insn):
                return None
            if any(jump and family(to) == "super" for to, jump in _targets(ea)):
                form = "super"
    return form


def sends(sel: str) -> list[Send]:
    """Every send of `sel`, in address order."""
    strings, stubs = _names(sel)
    reg = _register()
    found: dict[int, Send] = {}

    def through_stub(stub: int, form: str = "stub") -> None:
        for frm, jump in _code_refs_to(stub):
            found.setdefault(frm, Send(frm, jump, form, sel))

    for s in stubs:
        through_stub(s)
    # its references: pointer-sized words holding the name's address
    refs = {frm for s in strings for frm in _refs_to(s) if not _is_code(frm) and ida.word(frm) == s}
    wants = set(strings) | refs
    users = {frm for w in wants for frm in _refs_to(w) if _is_code(frm)}
    insn = ida_ua.insn_t()
    for f in sorted({ida.func_start(u) for u in users} - {None}):
        if f in stubs:
            continue
        if (form := _stub(f)) is not None:
            through_stub(f, form)
            continue
        if reg is None:
            continue
        for start, end in ida.chunks(f):
            for ea in ida.heads(start, end):
                if ea in found or not ida_ua.decode_insn(insn, ea):
                    continue
                for to, jump in _targets(ea):
                    form = family(to)
                    if form is not None and selector_at(ea, wants, reg):
                        found[ea] = Send(ea, jump, form, sel)
                        break
    return [found[k] for k in sorted(found)]


def _is_code(ea: int) -> bool:
    return ida_bytes.is_code(ida_bytes.get_flags(ea))


def note(t: str, sel: str) -> None:
    """A method's calls are its selector's sends, to any receiver."""
    if method(t) is not None:
        ctx.note(f"the sends of {sel} to any receiver: {t.strip()} gets those whose receiver is of its class")


class ObjC(lang.Language):
    """A selector's message sends: the calls of a method, or of a selector
    no function has (`xref to`, `find calls`, `cg callers`)."""

    name = "objc"

    def named(self, t: str) -> lang.Found | None:
        sel = wanted(t)
        if sel is None:
            return None
        found = sends(sel)
        if not found and not known(sel):
            raise missing(sel)
        note(t, sel)
        return lang.Found(found, sel)

    def calls(self, f: int, note_them: bool = False) -> list:
        sel = method(names.raw(f)) if ida.func_start(f) == f else None
        if sel is None:
            return []
        if note_them:
            note(names.raw(f), sel)
        return sends(sel)


language = ObjC()
