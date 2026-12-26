"""Hex-Rays: set up for this process, a function decompiled in the time a
command has, those it gave up on, and what commands made of a function's C.
Constants print in hex (its DEFAULT_RADIX for this process, never
`hexrays.cfg`)."""

import contextlib
import os
import time

import ida_auto
import ida_hexrays
import ida_xref

from . import ctx, err, fmt, hooks, ida, imports, lang, linux, names, recover, worker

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


rules: dict = {}  # the fold rules as the CLI sent them → compiled
