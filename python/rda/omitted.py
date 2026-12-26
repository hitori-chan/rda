"""What of a function's code its C leaves out, for the note `dec` ends with."""

import re

import ida_bytes
import ida_funcs
import ida_gdl
import ida_hexrays
import ida_idp
import ida_segment
import ida_ua
import ida_xref

from . import fmt, ida, linux, names

_LEFT = 8
"""Instructions the C may leave out before `dec` says so (Hex-Rays folds a
bounds check's CMP and B.EQ into the switch they guard)."""


def left_out(cf) -> str | None:
    """What of the function's code its C leaves out, as a note: the blocks
    none of whose instructions Hex-Rays maps to a statement, which it
    found unreachable (a branch on a value it took for a constant), and
    the functions called that its C never names."""
    em = cf.get_eamap()
    pf = ida_funcs.get_func(cf.entry_ea)
    if pf is None:
        return None
    gone = []
    sp = ida_idp.str2reg("SP")
    insn = ida_ua.insn_t()
    blocks = list(ida_gdl.FlowChart(pf))
    for b in blocks:
        body = [
            h
            for h in ida.heads(b.start_ea, b.end_ea)
            if ida_bytes.is_code(ida_bytes.get_flags(h)) and ida_ua.decode_insn(insn, h) and not _epilogue(insn, sp)
        ]
        if body and not any(h in em for h in body):
            gone.append((b, len(body)))
    n = sum(k for _, k in gone)
    calls = _unnamed(cf, blocks)
    name = names.qualified(cf.entry_ea) or fmt.addr(cf.entry_ea)
    if n < _LEFT:
        if not calls:
            return None
        some = ", ".join(f"{c} at {fmt.addr(h)}" for h, c in calls[:3]) + (", …" if len(calls) > 3 else "")
        return (
            f"{name} calls {some}, which its C doesn't show: Hex-Rays took the call for unreachable or for an operation; "
            f"`rda dis {fmt.addr(calls[0][0])} -C 8` reads it"
        )
    first = min(b.start_ea for b, _ in gone)
    where = fmt.addr(first) if len(gone) == 1 else f"{len(gone)} blocks, the first at {fmt.addr(first)}"
    also = f", with the calls of {', '.join(c for _, c in calls[:3])}{', …' if len(calls) > 3 else ''}" if calls else ""
    return (
        f"{n} instructions of {name} aren't in its C ({where}{also}): "
        f"Hex-Rays found them unreachable{_folded(gone)}; `rda dis {fmt.addr(first)}` reads them"
    )


def _unnamed(cf, blocks: list) -> list[tuple[int, str]]:
    """(site, callee) of the calls the C leaves out: of a function it names
    nowhere, from code the function's flow reaches (an exception's handler,
    which Hex-Rays never prints, isn't). One Hex-Rays merged with another
    call of the function is there. Not one that never returns (a failed
    stack check): its block says nothing the function does."""
    cf.get_pseudocode()  # the items exist once the pseudocode does
    said = {i.cexpr.obj_ea for i in cf.treeitems if i.op == ida_hexrays.cot_obj}
    by = {b.id: b for b in blocks}
    seen, todo = set(), [b.id for b in blocks if b.start_ea == cf.entry_ea]
    while todo:
        n = todo.pop()
        if n not in seen and n in by:
            seen.add(n)
            todo += [s.id for s in by[n].succs()]
    out: dict[int, tuple[int, str]] = {}
    insn = ida_ua.insn_t()
    for b in (by[n] for n in sorted(seen)):
        for h in ida.heads(b.start_ea, b.end_ea):
            if not ida_ua.decode_insn(insn, h) or not ida_idp.is_call_insn(insn):
                continue
            o = insn.ops[0]
            if o.type not in (ida_ua.o_near, ida_ua.o_far) or o.addr in said or o.addr in out:
                continue
            if linux.unseen(o.addr):
                continue
            f = ida.func_start(o.addr)
            if f == o.addr and not ida.is_noret(f) and ida.thunk_target(f) not in said and not _own_form(f):
                out[o.addr] = (h, names.qualified(o.addr) or fmt.addr(o.addr))
    return sorted(out.values())


def _own_form(f: int) -> bool:
    """A function whose calls Hex-Rays prints in a form of its own: a part
    of the function a compiler outlined (its instructions), and _RUNTIME."""
    if ida_funcs.get_func(f).flags & ida_funcs.FUNC_OUTLINE:
        return True
    return _RUNTIME.match(names.raw(f)) is not None


_RUNTIME = re.compile(
    r"""(j_)?_*(
    objc_                                  # Objective-C's: a message, a reference counted
    | stack_chk_fail | security_check | guard_ | (thread_)?chkstk | alloca_probe  # a check: nothing
    | SEH_ | EH_ | x86\.get_pc_thunk        # a frame's start, its own address
    | aeabi_ | a?u?ll(div|mul|rem|shl|shr|dvrm)  # arithmetic: an operator, a cast
    | (u?div|u?mod|u?divmod|mul|add|sub|neg|abs|u?cmp|eq|ne|lt|le|gt|ge|unord|ashl|ashr|lshr
       |extend|trunc|fix|fixuns|float|floatun|floatuns|powi|clz|ctz|ffs|popcount|parity|bswap)
      ([hbsdxt][fic]){1,2}\d?$
    )""",
    re.VERBOSE,
)


_RETURNS = {"RET", "RETAA", "RETAB", "AUTIBSP", "AUTIASP", "retn", "retf", "leave", "pop"}


def _epilogue(insn, sp: int) -> bool:
    """A return's instruction: the C has a block's return without them
    (Hex-Rays maps a `RET` to the function's end, reachable or not)."""
    m = insn.get_canon_mnem()
    if m in _RETURNS:
        return True
    return m in ("LDP", "LDR") and any(
        op.type in (ida_ua.o_displ, ida_ua.o_phrase) and op.reg == sp for op in (insn.Op1, insn.Op2, insn.Op3)
    )


def _folded(gone) -> str:
    """The read-only value a branch into the code left out reads, which
    Hex-Rays took for a constant: `, taking X (read-only, 0x…) for a
    constant`."""
    left = {b.start_ea for b, _ in gone}
    x = ida_xref.xrefblk_t()
    for b, _ in gone:
        for p in b.preds():
            if p.start_ea in left:
                continue
            for h in ida.heads(p.start_ea, p.end_ea):
                ok = x.first_from(h, ida_xref.XREF_DATA)
                while ok:
                    si = ida.seg(x.to)
                    if (
                        x.type == ida_xref.dr_R
                        and si is not None
                        and not ida.is_code_seg(si)
                        and not si.get_perm() & ida_segment.SEGPERM_WRITE
                    ):
                        size = ida_bytes.get_item_size(x.to)
                        v = int.from_bytes(ida.read(x.to, size if size in (1, 2, 4, 8) else 8) or b"", "little")
                        return f", taking {names.loc(x.to)} (read-only, {fmt.hx(v)}) for a constant"
                    ok = x.next_from()
    return ""
