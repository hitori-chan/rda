"""Functions (`fn ls`, `fn get`) and the call graph (`cg callers`,
`cg callees`)."""

import re
from typing import NamedTuple

import ida_funcs
import ida_idp
import ida_nalt
import ida_typeinf
import ida_ua
import ida_xref

from . import ctx, err, fmt, ida, lang, names, target
from .code import indirect_call
from .registry import command

_HIDDEN_THIS = re.compile(r"__hidden (?=this\b)")


def signature(ea: int) -> str | None:
    """The prototype when the database has one (set, or from a library or
    the demangler); None for IDA's guesses. `this` as the decompiler
    prints it: IDA 9.5 marks the one it reads from a mangled name
    `__hidden` (`Foo *__hidden this`)."""
    tif = ida_typeinf.tinfo_t()
    if not ida_nalt.get_tinfo(tif, ea):
        return None
    s = ida_typeinf.print_tinfo("", 0, 0, ida_typeinf.PRTYPE_1LINE, tif, names.qualified(ea) or "", "")
    return _HIDDEN_THIS.sub("", fmt.text(s)) if s else None


def fn_row(f: int, full: bool = False) -> dict:
    from . import tags

    raw = names.raw(f)
    cs = ida.chunks(f)
    r = {
        "name": name(f),
        "address": fmt.addr(f),
        "image": ida.image(f),
        "size": sum(e - s for s, e in cs),
        "signature": signature(f),
        "noret": ida.is_noret(f),
        "thunk": ida.is_thunk(f),
        "lib": ida.is_lib(f),
        "chunks": len(cs) if len(cs) > 1 else None,
        "mangled": names.mangled(raw),
        "tags": tags.of(f),
    }
    if full:
        r["end"] = fmt.addr(cs[0][1] - 1) if cs else None  # the last address, as --end and mem map
        if len(cs) > 1:
            r["ranges"] = [{"start": fmt.addr(s), "end": fmt.addr(e - 1)} for s, e in sorted(cs)]
        r["refs_to"] = sum(1 for _ in _refs_to(f))
        r["calls"] = len({site for site, _, _ in calls_from(f)})
        r["comment"] = fmt.text(ida_funcs.get_func_cmt_ea(f, False) or ida_funcs.get_func_cmt_ea(f, True) or "")
        r["inside"] = [fmt.addr(ea) for ea in inside(f)] or None
    return fmt.row(r)


def inside(f: int, symbols: bool = True) -> list[int]:
    """Other functions' entry points in `f`'s code: the targets of calls
    past its entry (but a call to the next instruction, x86's way to read
    the PC), and with `symbols` public symbols. IDA takes a function it
    hasn't made yet for the code of one that branches to it, the code
    between too."""
    import ida_bytes
    import ida_name

    # only an address with a reference (or a name) can be one: IDA finds
    # those, so the code's millions of instructions aren't each asked
    test = (lambda fl: ida_bytes.has_xref(fl) or ida_bytes.has_name(fl)) if symbols else ida_bytes.has_xref
    out = []
    for s, e in ida.chunks(f):
        h = s if test(ida_bytes.get_flags(s)) else ida_bytes.next_that(s, e, test)
        while h != ida.BADADDR and h < e:
            if (
                h != f
                and ida_bytes.is_head(ida_bytes.get_flags(h))
                and (_called(h, _refs_to(h)) or (symbols and ida_name.is_public_name(h) and names.has_symbol(h)))
            ):
                out.append(h)
            h = ida_bytes.next_that(h, e, test)
    return sorted(out)


def inside_note(f: int, held: list[int] | None = None) -> str | None:
    """A note on the other functions' entry points `f` holds (`inside`)."""
    held = inside(f) if held is None else held
    if not held:
        return None
    name, n = names.qualified(f), len(held)
    shown = ", ".join(names.loc(ea) for ea in held[:3]) + (", …" if n > 3 else "")
    code = " OR ".join(f"address >= {fmt.hx(s)} AND address < {fmt.hx(e)}" for s, e in pieces_of(f, held))
    what = f"{n} other functions' entries" if n > 1 else "another function's entry"
    return (
        f"{name} holds {what} ({shown}): "
        f"IDA took {'them' if n > 1 else 'it'} for its code. `rda fn rm {fmt.addr(f)}`, then "
        f"`rda fn gaps -f 'NOT padding AND ({code})' | rda fn create -` makes its code functions again"
    )


_PADDING = ("nop", "brk", "udf", "hlt", "ud2", "align")
_FILLER = re.compile(r"int\s+3\b|xchg\s+(\w+), \1$|lea\s+(\w+), \[\2(\+0h?)?\]$")  # x86's, by other names


@command("fn_gaps")
def fn_gaps(args: dict) -> dict:
    """Runs of instructions no function holds, in code segments: what
    analysis may have missed (`padding`: only NOPs, traps, alignment). A
    run ends where the code before it doesn't go on to it (`_starts`), so
    each is one function's code as a rule, and `fn gaps | fn create -`
    makes them all."""
    import ida_segment

    def gen():
        for si in ida.segments(args.get("image")):
            if si.get_type() != ida_segment.SEG_CODE and si.get_sclass() != "CODE":
                continue
            for run, end in runs(si.start_ea, si.end_ea):
                yield _gap(run, end)

    return fmt.rows(gen(), args, field="loc", scan=True)


def runs(start: int, end: int):
    """(heads, end) of each run of code no function holds in [start, end),
    one function's code as a rule (`_starts`)."""
    import ida_bytes

    run: list[int] = []
    stop = None
    for h in ida.heads(start, end):
        if ida_bytes.is_code(ida_bytes.get_flags(h)) and ida.func_start(h) is None:
            if run and (h != stop or _starts(h, run[0])):
                yield run, stop
                run = []
            run.append(h)
            stop = ida_bytes.get_item_end(h)
        elif run:
            yield run, stop
            run = []
    if run:
        yield run, stop


def padding(run: list[int]) -> bool:
    """A run of only NOPs, traps and alignment (64 instructions at most)."""
    import ida_bytes

    from .codeindex import text

    arm = ida_idp.ph_get_id() == ida_idp.PLFM_ARM and ida.width() == 4

    def filler(h: int) -> bool:
        if arm and ida_bytes.get_bytes(h, 2) == b"\xd4\xd4":
            return True  # lld's, between 32-bit functions
        t = text(h).lower()
        return t.split(" ", 1)[0] in _PADDING or _FILLER.match(t) is not None

    return len(run) <= 64 and all(filler(h) for h in run)


def make(eas: list[int], end: int | None = None) -> list[int]:
    """Functions at `eas` (`end`: one's end, exclusive), the highest first:
    a branch to a function made already is a tail call, so a thunk to a
    later one (`B ADDR`) stays a thunk; one a function made here took for
    a tail (a branch back to it) is taken back from it, from each that
    shares the tail. The addresses IDA refused, and those where a person
    removed one before the passes that run now; the rest made."""
    from . import annot

    refused = []
    for ea in sorted(set(eas), reverse=True):
        if annot.is_running() and annot.removed(ea):
            refused.append(ea)
            continue
        owners = []
        for _ in range(16):  # a tail several functions share passes to the next as one lets go
            owner = ida.func_start(ea)
            if owner is None or owner == ea or not ida_funcs.remove_func_tail_ea(owner, ea):
                break
            owners.append(owner)
        if ida.func_start(ea) == ea:
            continue
        if not ida_funcs.add_func(ea, to := ida.BADADDR if end is None else end) and not _uncovered(ea, to):
            refused.append(ea)
            continue
        if end is None:
            _whole(ea)
        for owner in owners:
            ida_funcs.reanalyze_function_ea(owner)
    return refused


def _uncovered(ea: int, end: int) -> bool:
    """The function at `ea` made, to `end`, where IDA took the zeros before
    it and its first instructions for one array, as it does on PowerPC; not
    where something refers to the rest of that, or a person said it is some."""
    import ida_bytes

    from .recover import gaps

    head = ida_bytes.get_item_head(ea)
    fl, to = ida_bytes.get_flags(head), ida_bytes.get_item_end(head)
    if head == ea or not ida_bytes.is_data(fl) or any(ida.read(head, ea - head) or b"\1") or gaps.meant(head, ea):
        return False
    if any(at != ea and next(ida.refs_to(at, ida_xref.XREF_NOFLOW), None) for at in range(head, to)):
        return False
    ida_bytes.del_items(head, ida_bytes.DELIT_SIMPLE)
    if ida_funcs.add_func(ea, end):
        return True
    ida_bytes.create_data(head, fl & (ida_bytes.DT_TYPE | ida_bytes.MS_CLS), to - head, ida.BADADDR)
    return False


def _whole(f: int) -> None:
    """Give the function just made at `f` the code IDA left out: it ends one
    of `endbr64` and a jump to another function (a thunk) at the jump. It
    goes on through the code no function holds that its last instruction
    runs into, to one that nothing runs on from."""
    import ida_bytes

    e = end = ida.func_end(f)
    while e is not None and ida.func_start(e) is None:
        fl = ida_bytes.get_flags(e)
        if not ida_bytes.is_code(fl) or not ida_bytes.is_flow(fl):
            break
        e = ida_bytes.get_item_end(e)
    if e != end:
        ida_funcs.set_func_end(f, e)


def split(f: int, held: list[int]) -> tuple[list[int], list[int]]:
    """Make again the functions `f` ran into (`held`: their entries): `f`
    deleted, a function at each run of its code (`runs`, padding left) in
    the pieces of it that hold an entry (and its own); then at each run of
    its other pieces that none of those took back as a tail (code reached
    by a pointer only). The entries made, and those IDA refused."""
    chunks = sorted(ida.chunks(f))
    pieces = pieces_of(f, held)
    cmts = [ida_funcs.get_func_cmt_ea(f, rep) for rep in (False, True)]  # the function's, not its address's
    ida_funcs.del_func(f)

    def starts(of):
        return [run[0] for s, e in of for run, _ in runs(s, e) if not padding(run)]

    first = starts(pieces)
    refused = make(first)
    import ida_auto

    ida_auto.auto_wait()  # the tails those jump to, taken back
    rest = starts([c for c in chunks if c not in pieces])
    refused += make(rest)
    for rep, c in zip((False, True), cmts, strict=True):
        if c and ida.func_start(f) == f:
            ida_funcs.set_func_cmt_ea(f, c, rep)
    return [ea for ea in first + rest if ea not in refused], refused


def pieces_of(f: int, held: list[int]) -> list[tuple[int, int]]:
    """`f`'s chunks that hold its entry or one of `held`."""
    return [(s, e) for s, e in sorted(ida.chunks(f)) if s <= f < e or any(s <= ea < e for ea in held)]


_NEAR = 0x10000  # how far below a jump into a run may come from


def _starts(h: int, first: int) -> bool:
    """Whether code no function holds at `h` starts a function, not the
    run from `first` it follows: a call's target (`_called`), or code the
    instruction before doesn't go on to (a return, a branch) that no jump
    in the run reaches (from code no function holds, between `first` and
    `_NEAR` past `h`: a loop's head under a branch back)."""
    import ida_bytes

    refs = list(_refs_to(h))
    if _called(h, refs):
        return True
    if ida_bytes.is_flow(ida_bytes.get_flags(h)):
        return False
    return not any(t in _JUMPS and first <= frm < h + _NEAR and ida.func_start(frm) is None for frm, t, _, _ in refs)


def _called(h: int, refs) -> bool:
    """Whether a call reaches `h` (`refs`: `_refs_to(h)`'s), but a call to
    the next instruction: x86's way to read the PC. Nor does one that says
    itself where it goes: of `call __x86_indirect_thunk_rcx` IDA guesses
    where to, by what `rcx` may have, which may be no address at all."""
    import ida_bytes

    return any(t in _CALLS and ida_bytes.get_item_end(frm) != h and _says(frm, h) for frm, t, _, _ in refs)


def _says(call: int, to: int) -> bool:
    """The instruction itself, but for one that doesn't have where it goes.
    Of an object file's on PowerPC IDA counts the address from its own."""
    import ida_ua

    insn = ida_ua.insn_t()
    ida_ua.decode_insn(insn, call)
    near = [op for op in insn.ops if op.type in (ida_ua.o_near, ida_ua.o_far)]
    return not near or any(to in (op.addr, ida_ua.map_code_ea(insn, op)) for op in near)


def _gap(run: list[int], end: int) -> dict:
    from .codeindex import text

    insns = [text(h) for h in run[:64]]
    return fmt.row(
        {
            "address": fmt.addr(run[0]),
            "loc": names.loc(run[0]),
            "image": ida.image(run[0]),
            "size": end - run[0],
            "insns": len(run),
            "first": insns[0],
            "padding": padding(run),
        }
    )


@command("fn_ls")
def fn_ls(args: dict) -> dict:
    start = target.resolve(args["start"]) if args.get("start") else None
    end = target.resolve(args["end"]) + 1 if args.get("end") else None
    return fmt.rows(ida.functions(start, end, args.get("image")), args, key=name, make=fn_row)


def name(f: int) -> str:
    """A function's name as fn_row prints it."""
    raw = names.raw(f)
    return names.display(raw) if raw else fmt.addr(f)


@command("fn_get")
def fn_get(args: dict) -> dict:
    f = target.function(args["target"])
    row = fn_row(f, full=True)
    if note := inside_note(f, [int(a, 16) for a in row.get("inside") or ()]):
        ctx.note(note)
    return {"data": row}


def _refs_to(ea: int):
    """(from, type, code, added by a user or rda) of every reference to
    `ea`, flow excluded."""
    for x in ida.refs_to(ea):
        yield x.frm, x.type, x.iscode, x.user


_CALLS = (ida_xref.fl_CF, ida_xref.fl_CN)
_JUMPS = (ida_xref.fl_JF, ida_xref.fl_JN)


def calls_to(f: int):
    """(site, caller entry, virtual) of every call to `f`: tail calls (a
    jump from another function) too, and virtual calls whose discriminator
    names its method (xrefs.py)."""
    seen = set()
    for frm, t, iscode, user in _refs_to(f):
        if not iscode:
            continue
        caller = ida.func_start(frm)
        if t in _CALLS or (t in _JUMPS and caller is not None and caller != f):
            seen.add(frm)
            yield frm, caller, bool(user) and indirect_call(frm)  # the recovery passes add virtual calls
    from .xrefs import in_vtable

    if in_vtable(f):
        from . import cxx

        for c in cxx.current().function_calls(f).calls:
            if c.site.call not in seen and c.settled:
                yield c.site.call, ida.func_start(c.site.call), True


class Method(NamedTuple):
    """A virtual call's callee when no function here stands for it: its
    method is another image's, or has more than MAX_TARGETS
    implementations (`targets`); or no discriminator says which method
    (`maybe`: the slot and discriminator are all there is)."""

    name: str
    targets: int
    slot: int | None = None
    disc: int | None = None
    maybe: bool = False


def calls_from(f: int):
    """(site, callee, virtual) of every call in `f`'s body: direct ones,
    and what each virtual call whose method is named may reach (an
    address, or a Method)."""
    insn = ida_ua.insn_t()
    model = None
    for s, e in ida.chunks(f):
        for h in ida.heads(s, e):
            if not ida_ua.decode_insn(insn, h):
                continue
            is_call = ida_idp.is_call_insn(insn)
            indirect = indirect_call(h)
            found = set()
            for x in ida.refs_from(h):
                virtual = bool(x.user) and indirect  # added by the recovery passes
                if x.iscode and (x.type in _CALLS or (is_call and x.type in _JUMPS)):
                    found.add(x.to)
                    yield h, x.to, virtual
                elif x.iscode and x.type in _JUMPS:
                    callee = ida.func_start(x.to)
                    if callee is not None and callee != f and callee == x.to:
                        found.add(x.to)
                        yield h, x.to, virtual  # a tail call
            if indirect:
                if model is None:
                    from . import cxx

                    model = cxx.current()
                site = model.site(h)
                if site is None:
                    continue
                decl = model.name(site)
                if decl is not None or site.vtable is not None or model.signed(site) is not None:
                    targets, n = model.reach(site, decl)
                    for t in targets:
                        if t not in found:
                            yield h, t, True
                    if not targets and site.vtable is None:  # another image's method, or too many
                        what = decl.method if decl is not None else f"slot {fmt.hx(site.slot)}"
                        yield h, Method(what, n, site.slot, site.disc), True
                elif not found:  # a call no discriminator settles
                    yield h, Method(f"slot {fmt.hx(site.slot)}", 0, site.slot, site.disc, True), True


def _graph(start: int | None, depth: int, step, first=None, ends: list | None = None):
    """Breadth-first rows `{name, address, call_site, depth, parent}`: one
    per function reached, at its first call site (`virtual`: a virtual
    call's; `send`: an Objective-C message send's form); past depth 1
    `parent` is the function it was reached from.
    `first`: the first level's (site, function, virtual), when `start` is
    no function (a pure virtual method). `ends` gets the functions `step`
    found nothing for."""
    seen = {start}
    frontier = [start]
    out = []
    for d in range(1, depth + 1):
        if not frontier:
            break
        nxt = []
        for f in frontier:
            found = list(first if first is not None and d == 1 else step(f))
            if not found and ends is not None and f is not None:
                ends.append(f)
            for site, other, virtual in found:
                if other is None:
                    continue
                if other in seen:
                    continue
                seen.add(other)
                method = isinstance(other, Method)
                out.append(
                    fmt.row(
                        {
                            "name": other.name if method else names.qualified(other) or fmt.addr(other),
                            "address": None if method else fmt.addr(other),
                            "image": None if method else ida.image(other),
                            "call_site": fmt.addr(site),
                            "virtual": virtual is True,
                            "send": virtual if isinstance(virtual, str) else None,
                            "slot": fmt.hx(other.slot) if method and other.slot is not None else None,
                            "disc": fmt.hx(other.disc) if method and other.disc is not None else None,
                            "maybe": method and other.maybe,
                            "targets": (other.targets or None) if method else None,
                            "depth": d,
                            "parent": fmt.addr(f) if d > 1 else None,  # what it calls, or is called by
                        }
                    )
                )
                if not method and ida.func_start(other) == other:
                    nxt.append(other)
        frontier = nxt
    return out


def _callees(f: int):
    """`calls_from`, a call of a linker's stub as one of the function of
    this image it jumps to."""
    from . import imports

    for site, g, v in calls_from(f):
        t = None if isinstance(g, Method) else imports.own_target(g)
        yield site, g if t is None else t, v


def _callers(g: int):
    """(site, caller, virtual) of each call of `g`, by any of its
    addresses here (imports.others), its stubs themselves left out; an
    Objective-C method's selector's sends too (virtual: the send's form)."""
    from . import imports

    same = [g, *imports.others(g)]
    for f in same:
        for site, caller, v in calls_to(f):
            if caller not in same:
                yield site, caller if caller is not None else site, v
    for c in lang.calls(g):
        yield c.ea, ida.func_start(c.ea) or c.ea, c.form


@command("cg_callers")
def cg_callers(args: dict) -> dict:
    """Callers of a function, or of a method no function is named for
    (`AGXFirmware::bootFirmware`, pure virtual there; `-[Cls save:]`,
    another image's): an Objective-C method's are its selector's sends."""
    from . import cxx
    from .xrefs import elsewhere, in_vtable

    t = args["target"]
    depth = int(args.get("depth") or 1)
    if depth < 1:
        raise err.bad_args("--depth must be at least 1")
    here = target.lookup(t)
    found = lang.named(t) if here is None else None
    if found is not None:  # a selector, or an Objective-C method no function has: its sends
        first = [(c.ea, ida.func_start(c.ea) or c.ea, c.form) for c in found.calls]
        return fmt.rows(_graph(None, depth, _callers, first), args)
    calls = cxx.current().method_calls(t.strip()) if here is None and "::" in t else None
    if calls is not None:  # a method no function has
        first = [
            (c.site.call, f if (f := ida.func_start(c.site.call)) is not None else c.site.call, True)
            for c in calls.calls
            if c.settled
        ]
        _maybes(len(calls.calls) - len(first), t)
        if not calls.calls and not calls.guessed:
            elsewhere([t.strip()], held=False)
        return fmt.rows(_graph(None, depth, _callers, first), args)
    f = target.function(t)
    ends: list[int] = []
    rows = _graph(f, depth, _callers, ends=ends)
    if in_vtable(f):
        calls = cxx.current().function_calls(f)
        _maybes(sum(1 for c in calls.calls if not c.settled), t)
    _referenced(ends)
    return fmt.rows(rows, args)


def _referenced(ends: list[int]) -> None:
    """Of the functions no call reaches, those code still gets to: a vtable
    holds them (another image's calls are in its database), or their
    address is in other data (a pointer passed on)."""
    from .xrefs import elsewhere, in_vtable

    held = [f for f in ends if any(not iscode and not ida.in_loader_table(a) for a, _, iscode, _ in _refs_to(f))]
    slots = [f for f in held if in_vtable(f)]
    if slots:
        elsewhere([names.qualified(f) or fmt.addr(f) for f in slots])
    data = [f for f in held if f not in slots]
    if data:
        shown = ", ".join(names.qualified(f) or fmt.addr(f) for f in data[:3])
        more = f" and {len(data) - 3} more" if len(data) > 3 else ""
        ctx.note(
            f"no call reaches {shown}{more}, but data refers to {'them' if len(data) > 1 else 'it'} "
            f"(a pointer passed on, a table): `rda xref to {fmt.word(names.qualified(data[0]) or fmt.addr(data[0]))}`"
        )


def _maybes(n: int, t: str) -> None:
    if n:
        ctx.note(
            f"{n} more virtual call{'s' if n > 1 else ''} may reach it: no PAC discriminator says which method "
            f"(`rda xref to {fmt.word(t)}` lists {'them' if n > 1 else 'it'})"
        )


@command("cg_callees")
def cg_callees(args: dict) -> dict:
    f = target.function(args["target"])
    depth = int(args.get("depth") or 1)
    if depth < 1:
        raise err.bad_args("--depth must be at least 1")
    return fmt.rows(_graph(f, depth, _callees), args)
