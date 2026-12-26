"""Decompiled C: `dec`. Constants print in hex (Hex-Rays' DEFAULT_RADIX for
this process, never `hexrays.cfg`); `--addr` puts each line's address in
front of it."""

import collections
import contextlib
import os
import re
import time

import ida_auto
import ida_bytes
import ida_funcs
import ida_gdl
import ida_hexrays
import ida_idp
import ida_lines
import ida_segment
import ida_ua
import ida_xref

from . import ctx, err, fmt, fold, hooks, ida, imports, lang, linux, names, recover, target, variadic, worker
from .registry import command

_ready = []


def ready() -> None:
    """Hex-Rays, set up for this process: hex constants, no argument-name
    hints (`f(a1: 0x15)` isn't C), a call and its arguments on one line
    when they fit in 200 columns (grep finds them together), functions up
    to 4 MB (the command's time bounds a big one), again after an undo,
    which takes them back. An IDA with a GUI keeps its user's settings:
    lines() undoes the first two in rda's output."""
    if _ready and _ready[0] == hooks.undos():
        return
    if not ida_hexrays.init_hexrays_plugin():
        raise err.Err("no_decompiler", "the Hex-Rays decompiler is not available for this database's processor")
    if not ida_hexrays.is_decompiler_usable():
        raise err.Err("no_decompiler", "IDA's license has no Hex-Rays decompiler for this database's processor")
    hooks.put_back()  # after the GUI's undo; rda's own did (edit.undo)
    if not gui():
        for setting in ("DEFAULT_RADIX = 16", "ARG_HINTS_MODE = 0", "RIGHT_MARGIN = 200", "MAX_FUNCSIZE = 4096"):
            ida_hexrays.change_hexrays_config(setting)
        # C decompiled before keeps its old line breaks: a process that ran
        # an older rda (or IDA's defaults) would mix two widths
        ida_hexrays.clear_cached_cfuncs()
    _ready[:] = [hooks.undos()]


def gui() -> bool:
    import ida_kernwin

    return ida_kernwin.is_idaq() and os.environ.get("IDA_IS_INTERACTIVE") == "1"


_seen = [-1]
# function → the most time (ms) Hex-Rays gave up after, at C revision `_gave_up_at`:
# it would again, until what the C shows changes
_gave_up: dict[int, int] = {}
_gave_up_at = [-1]
EACH = 60_000
"""Hex-Rays' most time (ms) for one function of a pass over many (`cache`
False): one it can't settle would hold the pass (a dyld cache image's
GenerateAndAttachCoreMediaMetaDataDictionary: over 23 min), and a
background build has no time of its own. `timeout.call`'s default, so a
command with it sees no change."""


_LONGER = 1.5
"""How much more time than Hex-Rays gave up after is worth another try: a
command's time for a function is what it has left, a little more or less
in each."""


def forget() -> None:
    """Drop Hex-Rays' decompiled functions: a type, a prototype or a name
    they show changed (Hex-Rays would print the old ones)."""
    if ida_hexrays.init_hexrays_plugin():
        ida_hexrays.clear_cached_cfuncs()
    _seen[0] = hooks.types_revision()


def changed(f: int) -> None:
    """A write changed what Hex-Rays prints of `f` without an event the
    hooks count (`hooks.edited`): what was made from its C is made again,
    and Hex-Rays' decompiled functions go."""
    hooks.edited(f)
    _gave_up.pop(f, None)
    forget()


_SETTLED = 500  # changes of Hex-Rays' own looked up one by one; past them, all is made again


class OfC(dict):
    """{function: what a command made of its C}, for the IDA process's life
    while the C stays as it was."""

    def __init__(self):
        super().__init__()
        self._at: tuple | None = None  # the C revision, the writes that moved it, the edits and settled items seen
        self._made: dict[int, int] = {}  # function → hooks.settled_count() once its C was made
        self._failed: set[int] = set()  # those with no C
        self._short: set[int] = set()  # of them, those Hex-Rays gave up on in the time they had

    def __setitem__(self, f: int, value) -> None:
        super().__setitem__(f, value)
        self._failed.discard(f)
        self._made[f] = hooks.settled_count()

    def failed(self, f: int, value, e: err.Err) -> None:
        """`f` has no C, for `e`: `value` stands for it, until the next
        command if that is for want of time (it may have more)."""
        self[f] = value
        self._failed.add(f)
        if e.code == "decompile_timeout":
            self._short.add(f)

    def note_failed(self, fs) -> None:
        """Says which of the functions `fs` have no C to read."""
        failed = self._failed.intersection(fs)
        short = failed & self._short
        most = {f for f in short if _gave_up.get(f, 0) >= EACH}  # a pass over many gives each no more
        for some, why in (
            (short - most, "Hex-Rays gave up in the time it had (`--timeout SECONDS` gives longer)"),
            (most, f"Hex-Rays gave up after {EACH // 1000} s (`rda dec F --timeout SECONDS` first, then this again)"),
            (failed - short, "Hex-Rays gives no C (`rda dec F` says why)"),
        ):
            if some:
                ctx.note(
                    f"{len(some)} function{'s' if len(some) > 1 else ''} not read, {why}: "
                    + ", ".join(names.qualified(f) or fmt.addr(f) for f in sorted(some)[:3])
                    + (", …" if len(some) > 3 else "")
                )

    def current(self, going: bool = False) -> bool:
        """Drop the functions whose C a change since shows in: a write's
        (`hooks.c_edits`), or what Hex-Rays changed as it decompiled others
        (`hooks.settling`); all, when any function's C may differ. `going`:
        a command's next slice, which only a write starts over (IDA's
        analysis between two would, each time). Whether nothing went."""
        hooks.hold_c()
        if not going:
            for f in self._short:
                self.pop(f, None)
            self._short.clear()
        rev, wrote = hooks.c_revision(), hooks.writes("c")
        was, self._at = self._at, (rev, wrote, hooks.c_edits(0)[1], hooks.settled_count())
        if was is None or (was[0] != rev and not (going and was[1] == wrote)):
            self.clear()
            return False
        stale = set(hooks.c_edits(was[2])[0])
        if going:
            self._at = (*self._at[:3], was[3])  # at the next command: a scan's own would have it go on for ever
        elif self:
            changed, _ = hooks.settling(was[3])
            if len(changed) > _SETTLED:
                self.clear()
                return False
            for i, ea in enumerate(changed, start=was[3] + 1):  # the count once it was logged
                stale.update(f for f in hooks.referrers(ea) or () if self._made.get(f, i) < i)
        gone = [f for f in stale if self.pop(f, self) is not self]
        return not gone


def forget_gave_up(f: int) -> None:
    """A write changed `f`'s C (`hooks.c_edits`): Hex-Rays may settle it
    now, in the time it had before."""
    _gave_up.pop(f, None)


def gave_up() -> dict[int, int]:
    """The functions Hex-Rays gave up on in their time while the C stays as
    it is, and the most time (ms) each had (a copy: any thread)."""
    return dict(_gave_up) if _gave_up_at[0] == hooks.peek("c") else {}


def gave_up_before(times: dict[int, int]) -> None:
    """What an earlier process saw Hex-Rays give up on, for the C as it is
    (persist.py): it gives up again in as long."""
    _current_gave_up()
    for f, ms in times.items():
        _gave_up[f] = max(ms, _gave_up.get(f, 0))


def decompile(f: int, cache: bool = True, mba: bool = False, nth: tuple[int, int] = (1, 1)):
    """Hex-Rays' C of `f`; `cache` False: a function it has not decompiled
    already isn't kept in its cache, and it has EACH at most (a pass over
    many functions). `mba`: with gooMBA (`_mba`), decompiled anew and not
    kept, the C Hex-Rays kept made again after. `nth`: which of how many a
    command decompiles; without a limit, one of several has EACH."""
    ready()
    if mba:
        _goomba()
        ida_hexrays.mark_cfunc_dirty(f)
    t0 = time.monotonic()
    if not (recover.drain(lambda: _out_of_time(t0)) and ida_auto.auto_is_ok()):
        # IDA's first analysis goes on, or more is queued than a function waits
        # for: this function's code first, rather than C from half of it.
        with hooks.analysis():
            for start, end in ida.chunks(f):
                ida_auto.auto_wait_range(start, end)
        ctx.current().analysed_first = True
    if _seen[0] != hooks.types_revision():
        forget()
    hf = ida_hexrays.hexrays_failure_t()
    flags = ida_hexrays.DECOMP_NO_WAIT
    if mba or (not cache and not ida_hexrays.has_cached_cfunc(f)):
        flags |= ida_hexrays.DECOMP_NO_CACHE
    budget = _budget()
    alone = budget > 0 or nth[1] == 1
    if not cache:
        budget = min(budget, EACH) if budget else EACH
    elif not alone:
        budget = EACH
    _current_gave_up()
    tried = None if ida_hexrays.has_cached_cfunc(f) else _gave_up.get(f)
    if tried is not None and 0 < budget < tried * _LONGER:  # it would again, after as long
        e = err.Err(
            "decompile_timeout",
            f"{names.qualified(f)}: Hex-Rays gave up after {tried / 1000:.0f} s already, and this command has "
            "hardly longer",
            f"`--timeout SECONDS` over {tried / 1000:.0f} gives it longer",
        )
        e.again = True  # not tried: nothing new
        raise e
    was = ida_hexrays.set_decompiler_timeout(budget)
    of = f", {nth[0]} of {nth[1]}" if nth[1] > 1 else ""
    worker.doing(f"decompiling {names.qualified(f) or fmt.addr(f)} ({fmt.addr(f)}){of}")
    empty = ida_auto.auto_is_ok()
    try:
        with hooks.hexrays():
            after = None if ida_hexrays.has_cached_cfunc(f) else lang.prepare(f)
            cf = None
            try:
                with linux.held([f]), _mba(mba):
                    cf = ida_hexrays.decompile(f, hf, flags)
            finally:
                if after:
                    after(cf is not None)
            imports.share_type(f)
    finally:
        ida_hexrays.set_decompiler_timeout(was)
        worker.doing(None)
        hooks.queued(empty, ida_auto.auto_is_ok())
    if cf is None:
        if hf.code == ida_hexrays.MERR_TIMEOUT:
            _gave_up[f] = max(budget, tried or 0)
            raise err.Err(
                "decompile_timeout",
                f"{names.qualified(f)}: Hex-Rays gave up after {budget / 1000:.0f} s, "
                + ("the command's time" if alone else "the most one of several has"),
                "`--timeout SECONDS` gives it longer" if alone else "by itself it has the command's time",
            )
        _gave_up.pop(f, None)
        kind = hf.desc() or hf.str  # str alone is empty for some ("call analysis failed")
        why = kind + (f": {hf.str}" if hf.str and hf.str not in kind else "")
        at = f" at {fmt.addr(hf.errea)}" if hf.errea != ida.BADADDR else ""
        callee = _callee(hf)
        e = err.Err("decompile_failed", f"{names.qualified(f)}: {why}{at}", _fix(callee))
        e.why, e.callee = kind, callee  # what failures alike share: a search over many groups them
        raise e
    _gave_up.pop(f, None)
    return cf


def _goomba() -> None:
    """IDA's gooMBA plugin is there, or an error saying it isn't."""
    import ida_diskio

    where = ida_diskio.idadir(ida_diskio.PLG_SUBDIR)
    if not os.path.exists(os.path.join(where, "goomba.so")):
        raise err.Err("no_goomba", f"--mba needs IDA's gooMBA plugin, not in {where}")


@contextlib.contextmanager
def _mba(on: bool):
    """gooMBA on for a decompile: the plugin reads `VD_MBA_AUTO` from the
    environment on each one (`change_hexrays_config` and `goomba.cfg`
    can't reach it under idalib). A simplification whose z3 proof runs
    out of time is taken as proved (its `MBA_Z3_ASSUME_TIMEOUTS_CORRECT`)."""
    if not on:
        yield
        return
    was = os.environ.get("VD_MBA_AUTO")
    os.environ["VD_MBA_AUTO"] = "1"
    try:
        yield
    finally:
        if was is None:
            os.environ.pop("VD_MBA_AUTO", None)
        else:
            os.environ["VD_MBA_AUTO"] = was


def _current_gave_up() -> None:
    """What Hex-Rays gave up on holds while the C revision stays: its own
    changes as it decompiles move none."""
    if _gave_up_at[0] != hooks.c_revision():
        _gave_up.clear()
        _gave_up_at[0] = hooks.c_revision()


def _out_of_time(t0: float) -> bool:
    """A second of the queue at most per function: more is `rda open`'s."""
    left = ctx.current().left()
    return time.monotonic() - t0 > 1 or (left is not None and left < 2)


def _budget() -> int:
    """Hex-Rays' time for one function, ms: what the command has left, less
    time to reply (0: no limit), 24 days at most: IDA takes an `int`. One
    function's C cannot be sliced: past the command's time, IDA would go on
    with the command already failed."""
    left = ctx.current().left()
    if left is None:
        return 0
    return min(max(1000, int((left - max(2.0, left / 10)) * 1000)), (1 << 31) - 1)


def _callee(hf) -> int | None:
    """The function a call Hex-Rays cannot settle calls (None: another
    failure, or a call through a register)."""
    if hf.code != ida_hexrays.MERR_BADCALL or hf.errea == ida.BADADDR:
        return None
    x = ida_xref.xrefblk_t()
    ok = x.first_from(hf.errea, ida_xref.XREF_NOFLOW)
    while ok and not x.iscode:
        ok = x.next_from()
    return x.to if ok else None


def _fix(callee: int | None) -> str | None:
    """What makes Hex-Rays decompile it: the prototype of the function a
    call it cannot settle calls (a variadic one, typically)."""
    if callee is None:
        return None
    n = names.qualified(callee) or fmt.addr(callee)
    return (
        f"Hex-Rays cannot match that call of {n} with {n}'s prototype: give it the right one, as "
        f"`rda type apply {fmt.word(n)} 'int f(int a, ...)'`, with `...` if it takes a variable number of arguments"
    )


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
    theirs = gui()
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
    if gui() and not len(cf.treeitems):
        cf.get_pseudocode()  # its items, for _headless
    tagged = e.print1(cf)
    if gui():
        tagged = _headless(tagged, cf.treeitems)
    return fmt.text(ida_lines.tag_remove(tagged))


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


_rules: dict = {}  # the fold rules as the CLI sent them → compiled


def _units(ls, args) -> tuple[list[tuple], dict]:
    """The C as shown: (numbers of the lines it stands for, address, text,
    the fold rule's name or None); a fold rule's lines are one line,
    numbered as its first (`fold`: the rules, none with --raw), and the
    language's own code is folded (`lang.folds`: Go's stack checks; not
    with `all`). And how many times each rule matched."""
    given = tuple((r["name"], r["match"], r["replace"]) for r in args.get("fold") or [])
    texts = [text for _, text in ls]
    built = lang.folds(texts) if not args.get("raw") else None
    if not given and not built:
        return [((n,), ea, text, None) for n, (ea, text) in enumerate(ls, 1)], {}
    if given not in _rules:
        try:
            _rules[given] = [fold.Rule(*r) for r in given]
        except ValueError as e:
            raise err.bad_args(str(e), "the rule is a [[fold]] in .rda.toml (`rda help workspace`)") from None
    shown, counts = fold.apply(texts, _rules[given], built)
    out = []
    for idx, text, rule in shown:
        if text is None:
            ea, text = ls[idx[0]]
        else:
            ea = next((ls[i][0] for i in idx if ls[i][0] is not None), None)
        out.append((tuple(i + 1 for i in idx), ea, text, rule))
    return out, counts


_CASE = re.compile(r"^( *)(?:case (.+)|default):\s*$")
_LABEL = re.compile(r"^[A-Za-z_]\w*:\s*$")  # a goto's label: Hex-Rays prints it at column 0
_GOTO = re.compile(r"\bgoto ([A-Za-z_]\w*);")
_ENDS = re.compile(r"^(?:return\b|goto |break;|continue;)")
_NUM = re.compile(r"(-?)(0[xX][0-9A-Fa-f]+|\d+)(?:[uU]?(?:[lL]{1,2}|i64|i32|i16|i8)?)")
_MAX_LABELS = 10


def case_value(text: str) -> int | str:
    """A case's value as the C prints it (`0x6D`, `-1`, `'A'`, `5u`) as a
    number; anything else (an enum's member) as its text."""
    t = text.strip()
    if len(t) >= 3 and t[0] == t[-1] == "'":
        try:
            ch = t[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape")
        except (UnicodeDecodeError, UnicodeEncodeError):
            return t
        return ord(ch) if len(ch) == 1 else t
    m = _NUM.fullmatch(t)
    if not m:
        return t
    v = int(m.group(2), 16) if m.group(2).lower().startswith("0x") else int(m.group(2))
    return -v if m.group(1) else v


def _same_case(a: int | str, b: int | str, sizes: tuple[int, ...] = (4, 8)) -> bool:
    """`-7` and `0xFFFFFFF9` are one case in a switch on 4 bytes, `-7` and
    `0xF9` in one on a byte (`sizes`: how many it may be on)."""
    if a == b or isinstance(a, str) or isinstance(b, str):
        return a == b
    lo, hi = sorted((a, b))
    return lo < 0 and any(hi == lo + (1 << 8 * n) for n in sizes)


def _switch_sizes(cf) -> list[int]:
    """How many bytes each `switch` is on, in the order the C has them."""
    out = []

    class V(ida_hexrays.ctree_visitor_t):
        def visit_insn(self, i):
            if i.op == ida_hexrays.cit_switch:
                out.append(i.cswitch.expr.type.get_size())
            return 0

    V(ida_hexrays.CV_FAST).apply_to(cf.body, None)
    return out


_EQUALS = re.compile(r"([=!])= (-?(?:0[xX][0-9A-Fa-f]+|\d+)|'(?:[^'\\]|\\.)+')")


_QUOTED = re.compile(r"""\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'""")


def _heads(texts: list[str]) -> list[int]:
    """The line the statement or the condition each line is of starts at:
    Hex-Rays breaks a long one inside its parentheses."""
    out, head, depth = [], 0, 0
    for j, t in enumerate(texts):
        if depth <= 0:
            head, depth = j, 0
        out.append(head)
        bare = _QUOTED.sub("", t)
        depth += bare.count("(") - bare.count(")")
    return out


def _compared(texts: list[str], key) -> tuple[list[list[int]], set[int], str]:
    """The lines comparing with a value no case has, _MAX_LABELS at most: a
    compiler makes `if`s of a sparse switch's cases. As `_cases`: each with
    what it governs (for `!=`, what runs when they are equal too: to the
    end of its block or the first `return` there), the lines to mark; and
    what the note says of them."""

    def indent(j: int) -> int:  # a goto's label, at column 0, is of the block around it
        return 1 << 16 if _LABEL.match(texts[j]) else len(texts[j]) - len(texts[j].lstrip(" "))

    heads = _heads(texts)
    runs, marked, more = [], set(), 0
    for j, t in enumerate(texts):
        ops = {op for op, v in _EQUALS.findall(t) if _same_case(case_value(v), key)}
        if not ops:
            continue
        if len(marked) == _MAX_LABELS:
            more += 1
            continue
        marked.add(j)
        a, n = heads[j], len(texts)
        d, b = indent(a), j + 1
        while b < n and heads[b] == a:  # the rest of a condition on several lines
            b += 1
        braces = b < n and texts[b].strip() == "{"
        while b < n and (indent(b) > d or braces and indent(b) == d):
            b += 1
            if braces and texts[b - 1].strip() == "}" and indent(b - 1) == d:
                break
        while "!" in ops and b < n and indent(b) >= d:
            b += 1
            if indent(b - 1) == d and _ENDS.match(texts[b - 1].lstrip()):
                break
        while _LABEL.match(texts[b - 1]):  # of what follows
            b -= 1
        if fresh := [k for k in range(a, b) if not runs or k > runs[-1][-1]]:  # not in the one before
            runs.append(fresh)
    if not marked:
        return [], marked, ""
    return (
        runs,
        marked,
        "; what compares with it" + (f" ({more} more lines do)" if more else "") + ":",
    )


def _shown_value(v: int | str) -> str:
    return fmt.hx(v) if isinstance(v, int) and v >= 0 else str(v)


def _cases(units, args, name: str, sizes: list[int]) -> tuple[list[list[int]], set[int]]:
    """`--case N`: each case labelled N, its `switch` line and the labels it
    shares its lines with, to the next label of its switch; then the lines
    of the labels its gotos go to, in the order they are reached, each once:
    to the end of their block or the first `return`, `goto`, `break` or
    `continue` there. Without such a case, the lines comparing with N
    (`_compared`). Runs of units, and the lines to mark. `sizes`:
    the switches' (`_switch_sizes`)."""
    want = str(args["case"]).strip()
    key = "default" if want == "default" else case_value(want)
    texts = [u[2] for u in units]

    def indent(j: int) -> int:
        return len(texts[j]) - len(texts[j].lstrip(" "))

    def label(j: int):  # a case label's (indent, value)
        m = _CASE.match(texts[j])
        if m is None:
            return None
        return len(m.group(1)), "default" if m.group(2) is None else case_value(m.group(2))

    def skip(j: int) -> bool:  # a goto's label or a blank line: no statement
        return not texts[j].strip() or bool(_LABEL.match(texts[j]))

    def switch(a: int, d: int) -> int:  # its line, from its first label's or one below: before the `{` they are in
        k = a - 1
        while k >= 0 and (skip(k) or indent(k) >= d):
            k -= 1
        return k - 1 if k > 0 and texts[k - 1].lstrip().startswith("switch") else -1

    lines = [j for j, t in enumerate(texts) if t.lstrip().startswith("switch (")]
    size = dict(zip(lines, sizes, strict=True)) if len(lines) == len(sizes) else {}

    runs, marked, every = [], set(), []
    for j in range(len(units)):
        lab = label(j)
        if lab is None:
            continue
        d, v = lab
        every.append(v)
        if not _same_case(v, key, (1, 2, 4, 8)) or v != key and not _same_case(v, key, (size.get(switch(j, d), 4),)):
            continue
        marked.add(j)
        a = j
        while a > 0 and (up := label(a - 1)) is not None and up[0] == d:
            a -= 1
        if runs and a <= runs[-1][-1]:  # a label of the case just shown
            continue
        b = j + 1
        while b < len(units) and (low := label(b)) is not None and low[0] == d:  # `case 1:` `case 2:`: one body
            b += 1
        while b < len(units) and (skip(b) or indent(b) > d):
            b += 1
        runs.append(([k] if (k := switch(a, d)) >= 0 else []) + list(range(a, b)))
    if not marked:
        runs, marked, compared = _compared(texts, key)
        if every:
            seen = list(dict.fromkeys(_shown_value(v) for v in every))
            more = f" and {len(seen) - 16} more" if len(seen) > 16 else ""
            ctx.note(f"no case {want} in {name}'s C: its switches' cases are {', '.join(seen[:16])}{more}{compared}")
        else:
            ctx.note(f"{name}'s C has no switch{compared}")
        return runs, marked
    at = {texts[j].strip()[:-1]: j for j in range(len(units)) if _LABEL.match(texts[j])}
    shown = {j for r in runs for j in r}
    todo = [g for r in runs for j in r for g in _GOTO.findall(texts[j])]
    done: set[str] = set()
    while todo:
        g = todo.pop(0)
        if g in done or g not in at:
            continue
        done.add(g)
        if at[g] in shown:  # inside what is shown already
            continue
        if len(done) > _MAX_LABELS:
            ctx.note(f"the gotos go on past {_MAX_LABELS} labels: `--grep '^{g}:' -C 20` reads the next")
            break
        p = at[g]
        block = [p]
        s = next((indent(j) for j in range(p + 1, len(units)) if not skip(j)), 0)
        for j in range(p + 1, len(units)):
            if j in shown or (not skip(j) and indent(j) < s):
                break
            block.append(j)
            if not skip(j) and indent(j) == s and _ENDS.match(texts[j].lstrip()):
                break
        runs.append(block)
        shown.update(block)
        todo += [x for j in block for x in _GOTO.findall(texts[j])]
    return runs, marked


def _window(units, ls, args, cf, name: str) -> list[tuple]:
    """`--lines A:B` (1-based, inclusive), `--grep RE [-C N]`, `--at ADDR
    [-C N]`, `--case N`: the units shown, each (number, (address, text),
    marked, the numbers it stands for). Lines `--at` points at are marked,
    and `--case`'s labels; `--grep` reads a folded line's own lines too."""
    total = len(ls)

    def shown(u, marked=False):
        return (u[0][0], (u[1], u[2]), marked, u[0])

    if args.get("case") is not None:
        runs, marked = _cases(units, args, name, _switch_sizes(cf))
        out, prev = [], None
        for j in (j for r in runs for j in r):
            if prev is not None and j != prev + 1:  # runs apart, as grep -C
                out.append((None, (None, "--"), False, ()))
            out.append(shown(units[j], j in marked))
            prev = j
        return out
    if args.get("at"):
        ea = target.resolve(args["at"])
        stmt = statement(cf, ea)
        hits = [i for i, u in enumerate(units) if stmt is not None and any(ls[n - 1][0] == stmt for n in u[0])]
        if not hits:
            ctx.note(f"{fmt.addr(ea)} is in no statement of {name}'s C (Hex-Rays merged or dropped its code)")
            return []
        c = int(args["context"]) if args.get("context") is not None else 3
        i = hits[0]
        return [shown(u, j == i) for j, u in enumerate(units) if i - c <= j <= i + c]
    if args.get("lines"):
        a, _, b = args["lines"].partition(":")
        try:
            lo = int(a) if a else 1
            hi = int(b) if b else total
        except ValueError:
            raise err.bad_args(f"--lines {args['lines']!r}: A:B, 1-based line numbers (A: to the end)") from None
        units = [u for u in units if any(lo <= n <= hi for n in u[0])]
        if not units:
            ctx.note(f"--lines {args['lines']}: {name}'s C has {total} lines")
    if not args.get("grep"):
        return [shown(u) for u in units]
    try:
        rx = re.compile(args["grep"], re.I)
    except re.error as e:
        raise err.bad_args(f"--grep {args['grep']!r}: {e}") from None
    c = int(args.get("context") or 0)
    hits = [
        i
        for i, (ns, _, text, rule) in enumerate(units)
        if rx.search(text) or (rule and any(rx.search(ls[n - 1][1]) for n in ns))
    ]
    if not hits:
        ctx.note(f"--grep {args['grep']!r}: no line of {name}'s C matches")
    keep = sorted({j for i in hits for j in range(max(0, i - c), min(len(units), i + c + 1))})
    out, prev = [], None
    for j in keep:
        if c and prev is not None and j != prev + 1:  # groups of context, as grep -C
            out.append((None, (None, "--"), False, ()))
        out.append(shown(units[j]))
        prev = j
    return out


def _declarations(cf, ls) -> set[int]:
    """The numbers of the local variables' declaration lines, and of the
    blank line after them: Hex-Rays' header is the prototype (a long one
    one parameter a line), `{`, then those (`hdrlines`)."""
    brace = next((i for i, (_, t) in enumerate(ls[: cf.hdrlines]) if t.strip() == "{"), 1)
    out = set(range(brace + 2, cf.hdrlines + 1))
    if out and cf.hdrlines < len(ls) and not ls[cf.hdrlines][1].strip():
        out.add(cf.hdrlines + 1)
    return out


_DECL = re.compile(r"^(?P<spec>.*\s)(?P<decl>\**[A-Za-z_]\w*(?:\[[^\]]*\])*)$")


def _compact(win, decls: set[int], said: dict[str, str]) -> list[tuple]:
    """The window with the local variables' declarations one line per
    type, Hex-Rays' register and stack comments left out (`__int64 v2, v5;
    OSMetaClassBase *v7, *v13;`): a declarator other than a name, its
    pointers and its array bounds (a function pointer) keeps its line, and
    so does a variable with a comment (`said`, by name). The first line
    stands for the numbers of those it replaces."""
    out, groups, taken, at = [], {}, [], None
    for w in win:
        if w[0] not in decls:
            out.append(w)
            continue
        if at is None:
            at = len(out)
        taken.extend(w[3])
        decl = w[1][1].split("; //", 1)[0].strip().removesuffix(";")
        if not decl:
            continue
        m = _DECL.match(decl)
        if said and (own := said.keys() & set(re.findall(r"\w+", m["decl"] if m else decl))):
            groups[f"{decl}; // {said[own.pop()]}"] = []
            continue
        key, part = (m["spec"], m["decl"]) if m else (decl, None)
        groups.setdefault(key, []).append(part)
    if at is None:
        return out
    block = []
    for spec, parts in groups.items():
        if not parts:  # one with a comment
            block.append(f"  {spec}")
        if None in parts:  # one that can't share its line
            block.extend(f"  {spec};" for p in parts if p is None)
            parts = [p for p in parts if p is not None]
        if parts:
            block.append(f"  {spec}{', '.join(parts)};")
    rows = [(None, (None, t), False, ()) for t in block] + [(None, (None, ""), False, ())]
    rows[0] = (None, rows[0][1], False, tuple(taken))
    return out[:at] + rows + out[at:]


def render(ls_window, with_addr: bool, with_numbers: bool) -> str:
    """Lines `(number, (address, text), marked, numbers)`: numbered,
    addressed, a marked one with `>`."""
    out = []
    for n, (ea, s), marked, _ in ls_window:
        prefix = ""
        if with_numbers:
            prefix += (">" if marked else " ") + (f"{n:>4}  " if n is not None else "      ")
        if with_addr:
            prefix += (fmt.addr(ea) if ea is not None else " " * len(fmt.addr(0))) + "  "
        out.append(prefix + s if s != "--" or n is not None else "--")
    return "\n".join(out)


def each(args: dict):
    """(row, entry, C) of each of `targets`: the row has its `name` and
    `address`, or its `error` where there is no C (an `import` has none).
    Once the slice's time is up it stops, for each function has the
    command's time; `nth` is the first target's place in the command's, and
    how many those are."""
    first, total = args.get("nth") or (1, len(args["targets"]))
    for i, t in enumerate(args["targets"]):
        if i and args.get("nth") and ctx.current().over():
            return
        try:
            f = target.function(t)
        except err.Err as e:
            yield {"name": t, "error": e.msg + (f" ({e.hint})" if e.hint else "")}, None, None
            continue
        r = {"name": names.qualified(f), "address": fmt.addr(f)}
        try:
            cf = decompile(f, mba=bool(args.get("mba")), nth=(first + i, total))
        except err.Err as e:  # the row names the function already
            if e.code == "decompile_timeout" and args.get("at"):
                e.hint += f"; `rda dis {fmt.word(args['at'])} -C 8` reads the instructions there at once"
            r["error"] = e.msg.removeprefix(f"{r['name']}: ") + (f" ({e.hint})" if e.hint else "")
            if (si := ida.seg(f)) is not None and ida.is_extern(si):
                r["import"] = True  # it has none
            yield r, f, None
            continue
        yield r, f, cf


def reply(rows: list[dict], args: dict, done: int) -> dict:
    """The rows of the `done` functions `each` got to, and how many are left
    (`rest`)."""
    out = {"rows": rows, "total": len(rows)}
    if done < len(args["targets"]):
        out["rest"] = len(args["targets"]) - done
    return out


@command("dec")
def dec(args: dict) -> dict:
    """C per function, as many as the slice's time allows (`each`)."""
    from .funcs import inside_note

    out, done = [], 0
    for r, f, cf in each(args):
        done += 1
        out.append(r)
        if cf is None:
            continue
        if note := left_out(cf):
            ctx.note(note)
        if note := linux.note(f) or variadic.note(f):
            ctx.note(note)
        if note := inside_note(f):
            ctx.note(note)
        ls = lines(cf)
        units, counts = _units(ls, args)
        win = _window(units, ls, args, cf, r["name"])
        if args.get("no_locals"):
            drop = _declarations(cf, ls)
            win = [w for w in win if w[0] not in drop]
        elif not args.get("raw"):
            said = {v.name: " ".join(v.cmt.split()) for v in cf.get_lvars() if v.cmt and v.name}
            win = _compact(win, _declarations(cf, ls), said)
        r["code"] = render(win, bool(args.get("addr")), not args.get("plain"))
        if sum(len(w[3]) for w in win) != len(ls):  # some left out: how many there are
            r["lines"] = len(ls)
        folded = counts
        if args.get("lines") or args.get("grep") or args.get("at") or args.get("case") is not None:  # the window's
            rule = {u[0][0]: u[3] for u in units if u[3]}
            folded = collections.Counter(rule[w[0]] for w in win if w[0] in rule)
        if folded:  # each rule, as many times as it matched
            r["folded"] = dict(folded)
    return reply(out, args, done)
