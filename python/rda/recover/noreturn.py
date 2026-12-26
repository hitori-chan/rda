"""Calls that never return: the `noreturn` recovery pass, and the evidence
for it that others use.

A kext calls the kernel at addresses it doesn't map, so IDA can't know that a
panic doesn't return, and lets execution flow into the jump table after it.
Sparse extern segments cover those targets. A callee whose call sites are
followed by data, a function start or a trap (at least 2, and 20 % of its
sites) is marked noreturn, in the database too; the sites are analysed again.

A function IDA marked noreturn that has a way out (a return, a tail jump to
code not known to stop) is not: IDA marks one whose tail jump lands in another
image's code, which it has no function for (`B ext_…`). The C runtime's `exit`
and Go's `gopanic` have a return nothing gets to: those are known by name."""

import functools

import ida_auto
import ida_bytes
import ida_diskio
import ida_funcs
import ida_gdl
import ida_ida
import ida_idp
import ida_nalt
import ida_name
import ida_typeinf
import ida_ua
import ida_xref

from .. import ida, linux
from . import flow, memory


def run() -> dict:
    imports = mark(_library_marks())
    sites = flow.outside_sites()
    unheld = sorted(t for t in sites if ida.seg(t) is None)
    segs = memory.extern_segments(unheld) if unheld else 0
    marked = []
    insn = ida_ua.insn_t()
    for t, cs in sites.items():
        if not ida_name.get_name(t):
            ida_name.set_name(t, f"ext_{t:x}", ida_name.SN_NOCHECK | ida_name.SN_NOWARN | ida_name.SN_AUTO)
        for c in cs:  # IDA made no reference to an address no segment held
            if ida_ua.decode_insn(insn, c):
                ida_xref.add_cref(c, t, ida_xref.fl_CN if ida_idp.is_call_insn(insn) else ida_xref.fl_JN)
        if _never_returns(flow.calls_only(cs)):
            ida_nalt.set_noret(t)
            marked.append(t)
    # Functions in the database with the same evidence (a trap's clones)
    for f in list(ida.functions()):
        if ida.is_noret(f):
            continue
        cs = flow.call_sites(f)
        if len(cs) >= 2 and _never_returns(cs) and (not _elf_import(f) or never({f}, set())):
            ida_funcs.set_func_flag(f, ida_funcs.FUNC_NORET, True)
            marked.append(f)
            sites[f] = cs
    affected = set()
    for t in marked:
        for c in sites[t]:
            ida_auto.auto_recreate_insn(c)
            if (f := ida.func_start(c)) is not None:
                affected.add(f)
    ida_auto.auto_wait()
    for f in sorted(affected):  # the functions holding the calls: they end there now
        ida_funcs.reanalyze_function_ea(f)
    ida_auto.auto_wait()
    return {
        "extern_segments": segs,
        "extern_targets": len([t for t in sites if ida.func_start(t) != t]),
        "noreturn": len(marked) + imports,
        "returning": _unmark_returning(),
    }


def _stops_after(site: int) -> bool:
    """What follows a call can't be where it returns to: data, a function
    start, a trap or a prologue."""
    nxt = ida_bytes.next_head(site, ida.BADADDR)
    if nxt == ida.BADADDR:
        return True
    if linux.goes_on(nxt):
        return False
    if not ida_bytes.is_code(ida_bytes.get_flags(nxt)):
        return True
    if ida.func_start(nxt) == nxt:
        return True
    insn = ida_ua.insn_t()
    return bool(ida_ua.decode_insn(insn, nxt)) and insn.get_canon_mnem() in flow.TRAPS


def _never_returns(calls: list[int]) -> bool:
    bad = sum(1 for c in calls if _stops_after(c))
    return bad >= 2 and bad >= 0.2 * len(calls)


def _library_marks() -> set[int]:
    """The imports whose library declares that they never return, and the
    library's functions IDA lists, that aren't marked."""
    from .. import annot

    out = set()
    for si in ida.segments():
        if ida.is_extern(si):
            for f in ida.functions(si.start_ea, si.end_ea):
                if not ida.is_noret(f) and not annot.retyped(f) and of_import(f):
                    out.add(f)
    return out | {f for f in ida.functions() if not ida.is_noret(f) and _librarys(f) and not annot.retyped(f)}


def _librarys(f: int) -> bool:
    """`f` is a library's function in the program (IDA knows it by its
    code), or one of Go's runtime (by its name), that is known never to
    return: the C runtime's `exit`, or Go's `gopanic`, was compiled
    without that being said, and has a `ret` nothing gets to."""
    from .. import annot, golang

    name = ida_name.get_name(f) or ""
    if golang.is_go() and (got := golang.runtime_name(name)):
        return got in golang.STOPS or got in _noreturn_names()
    if not ida.func_flags(f) & ida_funcs.FUNC_LIB:
        return False
    return name.strip("._") in _noreturn_names() or annot.first_name(f) in _noreturn_crcs()


def _elf_import(f: int) -> bool:
    return ida_ida.inf_get_filetype() == ida_ida.f_ELF and ida.is_extern(ida.seg(f))


def of_import(f: int) -> bool | None:
    """Whether the import `f` never returns: IDA lists its name
    (`noret.cfg`), the Linux kernel's source says so of it, or how IDA's
    type libraries declare it; None: no import, or none says."""
    si = ida.seg(f)
    if si is None or not ida.is_extern(si):
        return None
    name = (ida_name.get_name(f) or "").removeprefix("__imp_").split("@")[0]
    if ida_ida.inf_get_filetype() == ida_ida.f_MACHO:
        name = name.removeprefix("_")
    if name.strip("._") in _noreturn_names() or name in linux.STOPS and linux.is_module():
        return True
    says = _declared_noreturn(name)
    # a library that doesn't say so of `abort` (i386's) says it of none
    return None if says is False and not _declared_noreturn("abort") else says


@functools.cache
def _noreturn_names() -> frozenset[str]:
    """The names IDA marks by itself, without the `_` and `.` around them."""
    path = ida_diskio.getsysfile("noret.cfg", ida_diskio.CFG_SUBDIR)
    if not path:
        return frozenset()
    with open(path, encoding="utf-8", errors="replace") as f:
        return frozenset(name for line in f if (name := line.partition(";")[0].strip().strip("._")))


@functools.cache
def _noreturn_crcs() -> frozenset[int]:
    """Those names as a baseline has them, with the `_` before them too."""
    from ..origin import crc

    return frozenset(crc("_" * n + name) for name in _noreturn_names() for n in range(4))


def _declared_noreturn(name: str) -> bool | None:
    """How IDA's type libraries declare `name`; None: they don't have it."""
    got = ida_typeinf.get_named_type(None, name, ida_typeinf.NTF_SYMU) if name else None
    t, ftd = ida_typeinf.tinfo_t(), ida_typeinf.func_type_data_t()
    if not got or not t.deserialize(None, got[1], got[2]) or not t.get_func_details(ftd, ida_typeinf.GTD_NO_ARGLOCS):
        return None
    return bool(ftd.flags & ida_typeinf.FTI_NORET)


def never(some: set[int], ends: set[int], sure: bool = False) -> set[int]:
    """Those of `some` that no call returns from, as what a compiler wrote
    after each shows (`_no_way_on`): `error(1, …)` ends a function, and
    `error(0, …)` doesn't. In doubt one returns: marked wrongly, it hides
    the code after its calls. `ends`: where records end. `sure`: on Windows
    a trap follows such a call, and it may be the program's (`trace();
    __debugbreak();`, an assertion's): what an import does isn't here to
    see, so only one that is known for it."""
    sites = {}
    for t in some:
        known = of_import(t)
        if known is False or known is None and sure and ida.is_extern(ida.seg(t)):
            continue
        refs = [
            (x.frm, x.type)
            for s in flow.with_stubs(t)
            for x in ida.refs_to(s, ida_xref.XREF_NOFLOW)
            if x.iscode and not ((f := ida.func_start(x.frm)) is not None and flow.is_stub(f))
        ]
        # a compiler makes a jump of a function's last call only when that returns
        if any(how in (ida_xref.fl_JN, ida_xref.fl_JF) for _, how in refs):
            continue
        sites[t] = [frm for frm, _ in refs]
    found = set(sites)
    while out := {t for t in found if not all(_no_way_on(c, ends, found) for c in sites[t])}:
        found -= out
    return found


def _no_way_on(call: int, ends: set[int], never: set[int]) -> bool:
    """What follows the call at `call` shows that it doesn't return: its
    function's end, a trap; or a block something else leads to that ends so
    too, or with a call of one of `never`. A compiler puts what an `if`
    does before such a call behind the function's code, one after the
    other; a block that goes back there, or returns, may be where an `if`
    around the call joins."""
    ea = ida_bytes.get_item_end(call)
    apart = False  # something else than the call leads here
    for _ in range(256):
        if ea in ends or ida.func_start(ea) == ea or not ida_bytes.is_code(ida_bytes.get_flags(ea)):
            return True
        apart = apart or any(True for _ in ida.refs_to(ea, ida_xref.XREF_NOFLOW))
        mnem = ida_ua.ua_mnem(ea)
        if (mnem in flow.TRAPS or mnem == "int") and not linux.goes_on(ea):
            return True
        if not apart and mnem not in ("nop", "NOP", "xchg"):  # those align what follows
            return False
        refs = [(x.to, x.type) for x in ida.refs_from(ea) if x.iscode]
        if any(how in (ida_xref.fl_CN, ida_xref.fl_CF) and flow.behind(to) in never for to, how in refs):
            return True
        if not flow.goes_past(ea):
            return bool(flow.calls_only([ea]))  # of one IDA knows never returns
        if any(how in (ida_xref.fl_JN, ida_xref.fl_JF) for _, how in refs):
            return False
        ea = ida_bytes.get_item_end(ea)
    return False


def mark(found: set[int]) -> int:
    """The functions and imports `found` never return: so marked, and the
    linker's stubs to them, their callers analysed again. How many."""
    callers = set()
    for t in set().union(*map(flow.with_stubs, found)):
        if ida.func_start(t) == t:  # an import too, where IDA made it one
            ida_funcs.set_func_flag(t, ida_funcs.FUNC_NORET, True)
        else:
            ida_nalt.set_noret(t)
        for site in flow.call_sites(t):
            if flow.goes_past(site):  # not those IDA has right: a library has thousands
                ida_auto.auto_recreate_insn(site)
                callers.add(ida.func_start(site))
    ida_auto.auto_wait()
    for f in sorted(callers - {None}):
        ida_funcs.reanalyze_function_ea(f)
    ida_auto.auto_wait()
    return len(found)


def _unmark_returning() -> int:
    """Clear noreturn from the functions with a way out (an import has no
    code to tell by, and a library's are known), and from their prototypes (IDA's guess, or the types
    pass's copy of it, says `__noreturn`); their callers are reanalysed, so
    a caller that only ended at such a call gets its way out in the next
    round."""
    cleared = 0
    for _ in range(8):
        found = [
            f
            for f in ida.functions()
            if ida.is_noret(f) and not ida.is_extern(ida.seg(f)) and not _librarys(f) and not said(f) and way_out(f)
        ]
        for f in found:
            _unmark(f)
        cleared += len(found)
        ida_auto.auto_wait()
        if not found:
            break
    return cleared


def _unmark(f: int) -> None:
    ida_funcs.set_func_flag(f, ida_funcs.FUNC_NORET, False)
    returning_prototype(f)
    for c in flow.call_sites(f):
        _rejoin(c)
    ida_auto.reanalyze_callers(f, False)


def callers_go_on(functions: set[int]) -> None:
    """Of `functions`, which IDA may have taken for never returning, those
    that have a way out: the callers it ended at a call of one go on there,
    where IDA has cleared the mark by itself too; and then theirs."""
    done: set[int] = set()  # one with no way out yet may get it in a later round
    while functions := functions - done:
        functions = _callers_go_on(functions, done)


def _callers_go_on(functions: set[int], done: set[int]) -> set[int]:
    ended, jump = [], []
    for f in sorted(functions):
        if said(f) or not way_out(f):
            continue
        done.add(f)
        jump += [x.frm for x in ida.refs_to(f) if x.iscode and x.type in (ida_xref.fl_JN, ida_xref.fl_JF)]
        sites = [c for c in flow.call_sites(f) if ida.func_start(ida_bytes.get_item_end(c)) != ida.func_start(c)]
        if sites or ida.is_noret(f):
            _unmark(f)
            ended += sites
    ida_auto.auto_wait()
    for c in ended:
        if flow.goes_past(c):
            lengthen(c)
    ida_auto.auto_wait()
    return {f for f in map(ida.func_start, ended + jump) if f is not None}


def lengthen(ea: int) -> None:
    """The function that ends at `ea` has the code behind it too, as far as
    that goes on from there or from the function, and is in none. Not one a
    person gave its bounds."""
    from .. import annot

    f, first = ida.func_start(ea), ida_bytes.get_item_end(ea)
    if f is None or f in annot.functions()[0]:
        return
    behind, at = [], first
    while ida_bytes.is_code(ida_bytes.get_flags(at)) and ida.func_start(at) is None:
        behind.append(at)
        at = ida_bytes.get_item_end(at)
    if not behind:
        return
    todo = [first, *(h for h in behind if any(x.iscode and ida.func_start(x.frm) == f for x in ida.refs_to(h)))]
    free, end = set(behind), first
    while todo:
        at = todo.pop()
        while at in free:
            free.discard(at)
            nxt = ida_bytes.get_item_end(at)
            end = max(end, nxt)
            todo += [x.to for x in ida.refs_from(at) if x.iscode and x.type in (ida_xref.fl_JN, ida_xref.fl_JF)]
            if not ida_bytes.is_flow(ida_bytes.get_flags(nxt)):
                break
            at = nxt
    if ida_funcs.set_func_end(ea, end):
        ida_funcs.reanalyze_function_ea(f)


def said(f: int) -> bool:
    """A person's prototype for `f` says `__noreturn` (`annot.retyped`): it
    stays so."""
    from .. import annot

    t = ida_typeinf.tinfo_t()
    ftd = ida_typeinf.func_type_data_t()
    return (
        ida_nalt.is_userti(f)  # not Hex-Rays' guess
        and annot.retyped(f)
        and ida_nalt.get_tinfo(t, f)
        and t.get_func_details(ftd, ida_typeinf.GTD_NO_ARGLOCS)
        and bool(ftd.flags & ida_typeinf.FTI_NORET)
    )


def _rejoin(site: int) -> None:
    """The code after a call IDA took for noreturn, made a function of its
    own (`sub_…`) that nothing calls, jumps to or points at: back in the
    caller, which goes on there. Not a person's, nor to one they gave its
    bounds."""
    from .. import annot

    caller = ida_funcs.get_func(site)
    after = ida_bytes.next_head(site, ida.BADADDR)
    if caller is None or after == ida.BADADDR or ida.func_start(after) != after or caller.start_ea == after:
        return
    if not ida_bytes.has_dummy_name(ida_bytes.get_flags(after)):
        return
    for x in ida.refs_to(after, ida_xref.XREF_ALL):
        if not (x.iscode and x.type == ida_xref.fl_F):
            return
    if annot.persons(after) or caller.start_ea in annot.functions()[0]:
        return
    tails = ida.chunks(after)
    ida_funcs.del_func(after)
    for start, end in tails:
        ida_funcs.append_func_tail(caller, start, end)
    ida_funcs.reanalyze_function_ea(caller.start_ea)


_RETS = [w.to_bytes(4, "little") for w in (0xD65F03C0, 0xD65F0BFF, 0xD65F0FFF)]
"""AArch64's RET, RETAA and RETAB."""


def way_out(f: int) -> bool:
    """`f` has an exit that returns (`_returns`). A return ends a block
    with no way on, so on AArch64 one found by its encoding answers
    without the flow chart (a tenth of the time, on 3,000 of a
    kernelcache's functions)."""
    return linux.returns(f) or (flow.arm64() and _has_ret(f)) or any(_returns(f, ea) for ea in _exits(f))


def _has_ret(f: int) -> bool:
    for s, e in ida.chunks(f):
        b = ida_bytes.get_bytes(s, e - s) or b""
        for p in _RETS:
            i = b.find(p)
            while i >= 0:
                if (s + i) % 4 == 0 and ida_bytes.is_code(ida_bytes.get_flags(s + i)):
                    return True
                i = b.find(p, i + 1)
    return False


def _exits(f: int):
    """The last instruction of each of `f`'s blocks that leads out of it."""
    fn = ida_funcs.get_func(f)
    if fn is None:
        return
    fc = ida_gdl.qflow_chart_t("", fn, ida.BADADDR, ida.BADADDR, ida_gdl.FC_NOEXT | ida_gdl.FC_NOPREDS)
    for i in range(fc.size()):
        if fc.nsucc(i) == 0:
            b = fc[i]
            if b.end_ea > b.start_ea:
                yield ida_bytes.prev_head(b.end_ea, b.start_ea)


def _returns(f: int, ea: int) -> bool:
    """The exit at `ea` returns: a return, a jump out of `f` to code not
    known to stop, a jump through a register that is no switch."""
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea) or ida_idp.is_call_insn(insn) or insn.get_canon_mnem() in flow.TRAPS:
        return False
    if ida_idp.is_ret_insn(insn):
        return True
    targets = []
    for x in ida.refs_from(ea):
        if x.iscode:
            targets.append(x.to)
    if not targets:
        return ida_idp.is_indirect_jump_insn(insn) and ida_nalt.get_switch_info(ea) is None
    return any(ida.func_start(t) != f and not stops(t) for t in targets)


def stops(t: int) -> bool:
    return ida.is_noret(t) if ida.func_start(t) == t else ida_nalt.is_noret(t)


def returning_prototype(f: int) -> None:
    """`f`'s prototype without `__noreturn`, returning what IDA now
    guesses where it had `void` for it."""
    t = ida_typeinf.tinfo_t()
    ftd = ida_typeinf.func_type_data_t()
    if (
        not ida_nalt.get_tinfo(t, f)
        or not t.get_func_details(ftd, ida_typeinf.GTD_NO_ARGLOCS)
        or not ftd.flags & ida_typeinf.FTI_NORET
    ):
        return
    ftd.flags &= ~ida_typeinf.FTI_NORET
    g = ida_typeinf.tinfo_t()
    gtd = ida_typeinf.func_type_data_t()
    if (
        ftd.rettype.is_void()
        and ida_typeinf.guess_tinfo(g, f) == ida_typeinf.GUESS_FUNC_OK
        and g.get_func_details(gtd, ida_typeinf.GTD_NO_ARGLOCS)
    ):
        ftd.rettype = gtd.rettype
    nt = ida_typeinf.tinfo_t()
    if nt.create_func(ftd):
        ida_typeinf.apply_tinfo(
            f, nt, ida_typeinf.TINFO_DEFINITE if ida_nalt.is_userti(f) else ida_typeinf.TINFO_GUESSED
        )
