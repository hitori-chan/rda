"""Revision numbers that change with the database, from any client (the
GUI too): a cache rebuilds when the one it depends on moves.

    insns_revision()  the instructions, and the segments they are in
    flow_revision()   those and which function holds each
    code_revision()   those and functions' flags, frames and prototypes
    revision()        those and names
    types_revision()  those and types and prototypes (what decompiled C shows)
    c_revision()      those, but what Hex-Rays changes as rda decompiles
                      (`hexrays()`) and what changes one function's C alone
                      (`c_edits`): the C of what it decompiled before
    local_types_revision()  the local types (what types there are, by name)
    text_revision()   the instructions, and what changes how much of them
                      prints (a structure's members, as operands show them)
    data_revision()   the data items, strings among them, and the bytes
    undos()           undos and redos

A rename, data made or a function's new frame changes how a few
instructions print: `edits(since)` lists what they show, for a cache of
their text to redo those. An operand's new form changes what one uses
(`op_edits`).
A write that changes the C of a few functions moves the types revision
but not the C's: `c_edits(since)` lists the functions, for the C of
every function to make those again. A frame member's name or type, a
local variable's, a comment in the C or the function's: that function.
A name, a prototype or a type set on an item, data made of it
(`_shown`): the function holding it and the functions referring to it,
through thunks and data that point to it (a stub, a GOT slot), up to
`_SHOWN_MAX` of them.

Hex-Rays changes the database as it decompiles a function: its stack
frame's members, an operand's type, data it finds the code reads (on the
AGX kexts, 5 types revisions in 30 functions decompiled), and on x64 a
local type it sets up again in each process (`gcc_va_list`, as it was);
and it queues analysis that runs later (`analysis()`: on x64, a
function's flags and comments updated).
It would make again from the code what it changed, so the C of every
function (ctext.py) holds through them, as it holds through a search's
own decompiles: C made before may show such data or a frame's member as
it was.
"""

import contextlib
import functools
import itertools

import ida_auto
import ida_idp

from . import origin

_rev = {"insns": 0, "flow": 0, "code": 0, "bytes": 0, "names": 0, "types": 0, "text": 0, "local": 0, "c": 0, "data": 0}
_undos = [0]
_wrote = dict.fromkeys(_rev, 0)  # the commands that moved each (`writing`)
_hexrays = [0]  # rda's Hex-Rays call runs (`hexrays()`)
_queued = [False]  # IDA's analysis queue holds only what Hex-Rays queued as rda decompiled
_script = [False]  # a script's code runs (`script()`)
_writing = [0]  # commands that may write, running (`writing`)
_hook = []
_edits: list[tuple[str, int, int]] = []  # ("item" | "insn" | "func", address, bytes of the item)
_op_edits: list[int] = []  # instructions whose operand has another form; functions made
_c_edits: list[int] = []  # functions whose C alone a write changed (`c_edits`)
_MAX_EDITS = 10000
_SHOWN_MAX = 2000  # functions one item's write logs; past it, the C starts over
_c_held = [False]  # this process made or read C (`hold_c`): what a write changes in it is worth finding
_settled: list[int] = []  # items whose name or type Hex-Rays changed as rda decompiled (`settling`)
_ti_before: dict = {}  # an address's type as Hex-Rays starts changing it
_made: list[dict[str, bool]] = []  # local types made or changed, while asked for (`types_made`)
_its_types: dict[str, tuple] = {}  # local types it added as rda decompiled: name → (ordinal, definition) (`put_back`)


def _untold(kind: str) -> None:
    """A change no line of an export tells, when it is a person's: their
    script's, or made in IDA's window; not a command's, Hex-Rays' or IDA's
    analysis'."""
    if _hexrays[0] or origin.is_watching() or ida_auto.get_auto_state() != ida_auto.AU_NONE:
        return
    if _script[0] or (not _writing[0] and _in_window()):
        origin.note_untold(kind)


def _in_window() -> bool:
    from . import decomp

    return decomp.gui()


def _everything() -> None:
    for k in ("insns", "flow", "code", "names", "text", "local", "data"):
        _rev[k] += 1
    _types()
    _edits.clear()
    _op_edits.clear()


def rewritten() -> None:
    """Code changed in a way IDA tells no hook of: `ida_bytes.put_bytes`,
    `ida_fixup.patch_fixup_value`."""
    install()
    _everything()


def _functions() -> None:
    """A function made, deleted or with other bounds: the same instructions."""
    for k in ("flow", "code", "names", "local"):
        _rev[k] += 1
    _types()


def _data(ea: int, n: int) -> None:
    """The `n` bytes at `ea` are other data now: the instructions stay,
    those that refer to them print another name, and so does the C."""
    _rev["names"] += 1
    _rev["data"] += 1
    _edit("item", ea, n)
    _in_c(None if _hexrays[0] or not _c_held[0] else _referring(ea, n))


def _types() -> None:
    _rev["types"] += 1
    if not _hexrays[0]:
        _rev["c"] += 1


def _local(f: int) -> None:
    """What changed shows in `f`'s C alone: the types revision moves, and
    the C of `f` is made again, the rest's holds."""
    _in_c([f])


def _in_c(fs) -> None:
    """What changed shows in the C of the functions `fs` alone (None: of
    any): the types revision moves; their C is made again, the rest's
    holds."""
    _rev["types"] += 1
    if _hexrays[0]:
        return
    if fs is None or len(_c_edits) + len(fs) > _MAX_EDITS:  # the C starts over
        _rev["c"] += 1
        _c_edits.clear()
    else:
        _c_edits.extend(fs)


def _shown(ea: int) -> None:
    """A name or a type at `ea` changed: it shows in the C of the function
    holding it and of those referring to it or into it (`_referring`),
    when this process has C (IDA's analysis renames thousands as it loads
    a kext)."""
    _in_c(None if _hexrays[0] or not _c_held[0] else _referring(ea, _size(ea)))


_DATA_MAX = 0x10000  # bytes of data whose references are looked for one by one


def _size(ea: int) -> int:
    """The bytes of the data at `ea` (`g_box.hi` is a reference into it), 1
    for anything else."""
    import ida_bytes

    return ida_bytes.get_item_size(ea) if ida_bytes.is_data(ida_bytes.get_flags(ea)) else 1


def referred(ea: int, n: int) -> list[int]:
    """The addresses in the `n` bytes at `ea` something refers to."""
    import ida_bytes

    end, out = ea + n, []
    while ea < end:
        if ida_bytes.has_xref(ida_bytes.get_flags(ea)):
            out.append(ea)
        ea += 1
    return out


def _referring(ea: int, n: int) -> set[int] | None:
    """The functions whose C may show the data in the `n` bytes at `ea`;
    None: too many."""
    if n > _DATA_MAX:
        return None
    out: set[int] = set()
    for a in {ea, *referred(ea, n)}:
        fs = referrers(a)
        if fs is None or len(out | fs) > _SHOWN_MAX:
            return None
        out |= fs
    return out


def hold_c() -> None:
    """This process made or read the C of every function (ctext.py): a
    write's items are worth finding the functions of (`shown`)."""
    _c_held[0] = True


def referrers(ea: int) -> set[int] | None:
    """The functions whose C may show the item at `ea` by name or type: the
    one holding it, the one before that runs on into it (its C calls it),
    those with a reference to it, and through a thunk or
    data with one (a stub, a GOT slot, a pointer table), those referring
    to that. None: more than `_SHOWN_MAX`."""
    import ida_bytes
    import ida_xref

    from . import ida

    out: set[int] = set()
    f = ida.func_start(ea)
    if f is not None:
        out.add(f)
        if f == ea and ida_bytes.is_flow(ida_bytes.get_flags(ea)):
            before = ida.func_start(ida_bytes.prev_head(ea, 0))
            out.update([before] if before is not None else [])
    seen, todo = {ea}, [(ea, 0)]
    x = ida_xref.xrefblk_t()
    while todo:
        at, depth = todo.pop()
        ok = x.first_to(at, ida_xref.XREF_NOFLOW)
        while ok:
            frm = x.frm
            ok = x.next_to()
            g = ida.func_start(frm)
            if g is not None:
                if g not in out:
                    out.add(g)
                    if len(out) > _SHOWN_MAX:
                        return None
                    if ida.is_thunk(g) and depth < 3 and g not in seen:
                        seen.add(g)
                        todo.append((g, depth + 1))
                continue
            head = ida_bytes.get_item_head(frm)
            if depth < 3 and head not in seen:
                seen.add(head)
                todo.append((head, depth + 1))
    return out


class _Hooks(ida_idp.IDB_Hooks):
    def _code(self, *args):
        _everything()
        return 0

    def _function(self, *args):
        """Another function's variables, `sub_X` for `loc_X`, `var_10` for
        `[SP,#0x10]`: any line of it."""
        _functions()
        _rev["text"] += 1
        return 0

    def _bytes(self, *args):
        _everything()
        _rev["bytes"] += 1
        return 0

    def _types(self, *args):
        _types()
        return 0

    def _members(self, *args):  # struct offsets in operands print member names
        _types()
        if not _hexrays[0]:  # those of a type it makes for itself are in none
            _rev["text"] += 1
        return 0

    def renamed(self, ea, *args):
        if _hexrays[0] and args and not args[0]:  # a label of Hex-Rays' own, taken back (micro.py)
            return 0
        _rev["names"] += 1
        _shown(ea)
        _edit("item", ea, _size(ea))
        return 0

    def segm_name_changed(self, *args):  # `segment+0x10` names an address
        _rev["names"] += 1
        _types()
        return 0

    def op_type_changed(self, ea, n):
        _untold("operands' forms")
        _formed(ea)
        _edit("insn", ea)
        _op_edit(ea)
        return 0

    def op_ti_changed(self, ea, *args):
        _formed(ea)
        return 0

    def func_updated(self, pfn):
        """A function's flags, frame or prototype: its C, its callers', and
        its variables in its instructions."""
        from . import keeper

        if keeper.in_save():
            return 0
        for k in ("code", "names", "local"):
            _rev[k] += 1
        _edit("func", pfn.start_ea)
        _shown(pfn.start_ea)
        return 0

    def func_added(self, pfn):
        _functions()
        _op_edit(pfn.start_ea)  # IDA may find a switch in it now
        _edit("item", pfn.start_ea)
        _edit("func", pfn.start_ea)
        return 0

    def destroyed_items(self, ea1, ea2, *args):
        """Items gone: instructions maybe, in a segment of code."""
        from . import ida

        si = ida.seg(ea1)
        if si is None or ida.is_code_seg(si):
            _everything()
        else:
            _data(ea1, ea2 - ea1)
        return 0

    def frame_udm_renamed(self, func_ea, *args):  # a stack variable's name or type: that function's
        _untold("stack variables")
        _local(func_ea)
        _edit("func", func_ea)
        return 0

    frame_udm_changed = frame_udm_renamed
    deleting_func = _function
    set_func_start = _function
    set_func_end = _function
    func_tail_appended = _function
    func_tail_deleted = _function
    segm_added = _bytes
    segm_deleted = _bytes
    segm_moved = _bytes
    make_code = _code

    def byte_patched(self, *args):
        _untold("patched bytes")
        return self._bytes()

    def changing_ti(self, ea, *args):
        if _hexrays[0]:
            _ti_before[ea] = _ti(ea)
        return 0

    def ti_changed(self, ea, type=None, fnames=None, *args):
        """A type set on an address: a person's (rda's type apply, the
        GUI's), or a guess Hex-Rays leaves on each function it decompiles.
        The guesses would make every decompile forget all the others; one
        that differs from the guess before is logged (`settling`)."""
        import ida_nalt

        if _hexrays[0]:
            if _ti_before.pop(ea, None) != (type, fnames or b""):
                _settled.append(ea)
        elif ida_nalt.is_userti(ea):
            _shown(ea)
        return 0

    def make_data(self, ea, flags, tid, n, *args):
        if _hexrays[0]:
            _settled.append(ea)  # an item the C names: a callee's `qword_X + 4` becomes `qword_Y`
        _data(ea, n)
        return 0

    def func_noret_changed(self, pfn):
        if _hexrays[0]:
            _settled.append(pfn.start_ea)
        _functions()
        return 0

    def closebase(self, *args):
        """The database closes, saved or not: the C goes to disk for it."""
        from . import keeper

        try:
            keeper.closed()
        except Exception:  # noqa: BLE001, S110 - the close goes on; the C is made again
            pass
        return 0

    def local_types_changed(self, ltc, ordinal, name):
        _types()
        _rev["local"] += 1
        if name and ltc in (ida_idp.LTC_ADDED, ida_idp.LTC_EDITED):
            for made in _made:
                made.setdefault(name, ltc != ida_idp.LTC_ADDED)
        if _hexrays[0] and ltc == ida_idp.LTC_ADDED and name:
            _its_types[name] = (ordinal, None)
        elif ltc == ida_idp.LTC_DELETED:
            _its_types.pop(name, None)
        return 0

    lt_udm_created = _members
    lt_udm_deleted = _members
    lt_udm_renamed = _members
    lt_udm_changed = _members
    lt_udt_expanded = _members


class _Undo(ida_idp.IDP_Hooks):
    """An undo or redo (rda's, the GUI's) sends no IDB events: anything may
    have changed."""

    def ev_ending_undo(self, action_name, is_undo):
        _everything()
        _rev["bytes"] += 1
        _undos[0] += 1
        return 0


@contextlib.contextmanager
def writing():
    """A command that may write runs (a write, `py`, a recovery pass): the
    revisions it moves are told apart (`writes`)."""
    install()
    before = dict(_rev)
    _writing[0] += 1
    try:
        yield
    finally:
        _writing[0] -= 1
        for k, v in before.items():
            _wrote[k] += _rev[k] != v


def writes(kind: str) -> int:
    """How often a command or an undo moved the revision `kind`: a build in
    slices goes on when IDA's analysis moved it between two, and starts
    over when one of these did."""
    return _wrote[kind] + _undos[0]


def undos() -> int:
    """Undos and redos so far: one takes back this process's Hex-Rays
    settings too (decomp.ready)."""
    install()
    return _undos[0]


def _ti(ea: int):
    """The type at `ea` as `ti_changed` passes one: (type, field names)."""
    import ida_nalt
    import ida_typeinf

    t = ida_typeinf.tinfo_t()
    if not ida_nalt.get_tinfo(t, ea):
        return None
    s = t.serialize()
    return (s[0], s[1] or b"") if s else None


def settling(since: int) -> tuple[list[int], int]:
    """The items whose type Hex-Rays changed (a function's guessed
    prototype, its return or arguments' types), or that it made (data its
    code reads), or made noreturn, as rda decompiled, after the first
    `since`; and the count to pass next time. The C of a function that
    shows one, made before, is no longer what decompiling it gives."""
    since = min(since, len(_settled))
    return _settled[since:], len(_settled)


def settled_count() -> int:
    """How many `settling` has logged."""
    return len(_settled)


def _formed(ea: int) -> None:
    """An operand at `ea` has another form: it shows in the C of the
    function it is in, one of data (each item has one) where that does."""
    from . import ida

    f = ida.func_start(ea)
    if f is None:
        _shown(ea)
    else:
        _in_c([f])


def _op_edit(ea: int) -> None:
    if len(_op_edits) >= _MAX_EDITS:
        _rev["insns"] += 1
        _rev["flow"] += 1
        _op_edits.clear()
    _op_edits.append(ea)


def _edit(kind: str, ea: int, n: int = 1) -> None:
    if len(_edits) >= _MAX_EDITS or n > _DATA_MAX:  # past this, redoing everything is cheaper
        _rev["text"] += 1
        _edits.clear()
    else:
        _edits.append((kind, ea, n))


def install() -> None:
    if not _hook:
        for h in (_Hooks(), _Undo()):
            h.hook()
            _hook.append(h)


def uninstall() -> None:
    while _hook:
        _hook.pop().unhook()


def revision() -> int:
    install()
    return _rev["names"]


def peek(kind: str) -> int:
    """A revision as it is, installing nothing: for another thread (the
    keeper's), once a call on the main thread installed the hooks."""
    return _rev[kind]


def flow_revision() -> int:
    install()
    return _rev["flow"]


def code_revision() -> int:
    install()
    return _rev["code"]


def insns_revision() -> int:
    install()
    return _rev["insns"]


def bytes_revision() -> int:
    install()
    return _rev["bytes"]


def data_revision() -> int:
    install()
    return _rev["data"]


def types_revision() -> int:
    install()
    return _rev["types"]


def c_revision() -> int:
    install()
    return _rev["c"]


def edited(f: int) -> None:
    """A write changed what `f`'s decompiled C shows with no event the
    hooks count: a local variable's name or type (Hex-Rays keeps them in
    its own netnodes), the function's comment, a comment in its C. The
    types revision moves; of the C, `f`'s is made again (`c_edits`)."""
    install()
    _local(f)


def c_edits(since: int) -> tuple[list[int], int]:
    """The functions whose C alone changed after the first `since` (while
    the C revision stays), and the count to pass next time. Any thread:
    installs nothing."""
    since = min(since, len(_c_edits))
    return _c_edits[since:], len(_c_edits)


def in_hexrays() -> bool:
    """rda's Hex-Rays call runs (`hexrays()`), or IDA's analysis of what it
    queued (`analysis()`)."""
    return bool(_hexrays[0])


def queued(was_empty: bool, empty: bool) -> None:
    """After rda's Hex-Rays call, whether IDA's analysis queue was empty
    before and is now: what it queued (a function it made noreturn, data
    it found) is its change too, while nothing else is queued."""
    if empty:
        return
    if _script[0] and was_empty:  # at once: what the script queues next is its own
        with hexrays():
            ida_auto.auto_wait()
    else:
        _queued[0] = was_empty or _queued[0]


def others_queue() -> None:
    """A write, `py`: what IDA's analysis queue holds is not Hex-Rays' alone."""
    _queued[0] = False


def in_script() -> bool:
    return _script[0]


def script_queues() -> None:
    """What waits in IDA's analysis queue is a script's (`script()`), but for
    a first analysis that goes on."""
    from . import annot

    if not ida_auto.auto_is_ok() and annot.has_baseline():
        origin.by_script(True)


def _analysing(call):
    """IDA's `call` that runs its analysis, for a script."""

    @functools.wraps(call)
    def run(*args, **kwargs):
        with origin.scripts_analysis():
            return call(*args, **kwargs)

    return run


def _theirs(call):
    """Hex-Rays' `call` for a script: what it changes, and queues, is IDA's
    as when rda decompiles; what waited in the queue is the script's."""

    from . import before

    @functools.wraps(call)
    def run(*args, **kwargs):
        if _hexrays[0]:  # rda's own, which the script called
            return call(*args, **kwargs)
        script_queues()
        empty = ida_auto.auto_is_ok()
        try:
            with origin.watching(), before.later(), _linux([*args, *kwargs.values()]):
                return call(*args, **kwargs)
        finally:
            queued(empty, ida_auto.auto_is_ok())

    return run


def _linux(args: list):
    """Around a script's decompile: the C of a function it names by an
    address, its func_t or its ranges, alone or in a list, is `dec`'s."""
    from . import ida, linux

    linux.hook()
    functions = []
    for a in itertools.chain(*(a if isinstance(a, (list, tuple)) else [a] for a in args)):
        ea = a if isinstance(a, int) else getattr(getattr(a, "pfn", None) or a, "start_ea", getattr(a, "func_ea", None))
        if isinstance(ea, int) and not isinstance(ea, bool) and ida.func_start(ea) == ea:
            functions.append(ea)
    return linux.held(functions)


_CALLS = (  # what a script calls whose changes are IDA's, some or all: where, which, what goes around it
    ("ida_hexrays", ("decompile", "decompile_func", "decompile_function", "decompile_many", "gen_microcode"), _theirs),
    ("ida_auto", ("auto_wait", "auto_wait_range", "plan_and_wait", "auto_make_step"), _analysing),
)


class _References(ida_idp.IDP_Hooks):
    """A reference a script makes or deletes, a jump table's case say: no
    IDB event tells."""

    def ev_add_cref(self, frm, *args):
        _op_edit(frm)
        return 0

    def ev_del_cref(self, frm, *args):
        _op_edit(frm)
        return 0

    def ev_add_dref(self, frm, *args):
        _op_edit(frm)
        return 0

    def ev_del_dref(self, frm, *args):
        _op_edit(frm)
        return 0


@contextlib.contextmanager
def script():
    """Around a script's code (`rda py`): what it changes and what it leaves
    IDA's analysis to do, which runs before the next command, are a
    person's; what Hex-Rays changes as it decompiles for it is not."""
    import sys

    others_queue()
    were = []
    for home, fns, around in _CALLS:
        for m in map(sys.modules.get, (home, "idaapi", "idc")):  # these two have others' names too
            were += [(m, n, getattr(m, n), around) for n in fns if hasattr(m, n)]
    for m, n, call, around in were:
        setattr(m, n, around(call))
    _script[0] = True
    references = _References()
    references.hook()
    try:
        yield
    finally:
        references.unhook()
        _script[0] = False
        for m, n, call, _ in were:
            setattr(m, n, call)
        _rev["data"] += 1  # what no event tells: a string's type set, a byte put
        script_queues()


@contextlib.contextmanager
def analysis():
    """Around a run of IDA's queued analysis: its changes are IDA's
    (origin.py), but for what a script queued; what Hex-Rays alone queued
    runs as part of its change (`hexrays()`)."""
    from . import before

    if _script[0]:  # what waits as the script decompiles
        script_queues()
    if not _queued[0]:
        with origin.scripts_analysis() if origin.by_script() else origin.watching(), before.later(command=True):
            yield
        if ida_auto.auto_is_ok() and origin.by_script():
            origin.by_script(False)
        return
    with hexrays():
        yield
    if ida_auto.auto_is_ok():
        _queued[0] = False


def analyse() -> None:
    """IDA's analysis of what a command queued, to its end."""
    with analysis():
        ida_auto.auto_wait()


@contextlib.contextmanager
def hexrays():
    """Around rda's call to Hex-Rays: what it changes meanwhile moves no
    `c_revision()` (the module's docstring), and is IDA's (origin.py)."""
    from . import before

    install()
    with origin.watching(), contextlib.nullcontext() if _hexrays[0] else before.later():
        _hexrays[0] += 1
        try:
            yield
        finally:
            _hexrays[0] -= 1
            _define_its_types()


def _define_its_types() -> None:
    import ida_typeinf

    for name, (ordinal, definition) in _its_types.items():
        if definition is None:
            _its_types[name] = (ordinal, ida_typeinf.get_numbered_type(ida_typeinf.get_idati(), ordinal))


def put_back() -> None:
    """After an undo or a redo: the local types Hex-Rays added as it
    decompiled (`int32x4_t`, a library's `BOOL`), which went with the write
    before them. It goes on using them by number, and fails on every
    function that needs one gone (INTERR 50098): each is put back under
    its number, before another type takes it. IDA can still redo."""
    import ida_typeinf

    til = ida_typeinf.get_idati()
    gone = [
        (ordinal, name, definition)
        for name, (ordinal, definition) in _its_types.items()
        if definition and not ida_typeinf.get_type_ordinal(til, name)
    ]
    if not gone:
        return
    with hexrays():
        for ordinal, name, definition in sorted(gone, key=lambda g: g[0]):
            short = ordinal + 1 - max(ida_typeinf.get_ordinal_limit(til), 1)
            if short > 0:
                ida_typeinf.alloc_type_ordinals(til, short)
            if ida_typeinf.get_numbered_type_name(til, ordinal) is None:
                ida_typeinf.set_numbered_type(til, ordinal, ida_typeinf.NTF_REPLACE, name, *definition)


def local_types_revision() -> int:
    install()
    return _rev["local"]


@contextlib.contextmanager
def types_made():
    """The local types IDA makes or changes meanwhile: name → there before."""
    install()
    made: dict[str, bool] = {}
    _made.append(made)
    try:
        yield made
    finally:
        _made.remove(made)


def text_revision() -> int:
    install()
    return _rev["text"]


def edits(since: int) -> tuple[list[tuple[str, int, int]], int]:
    """The changes to how a few instructions print after the first
    `since`, and the count to pass next time; `since` from before the last
    text revision reads as 0."""
    install()
    since = min(since, len(_edits))
    return _edits[since:], len(_edits)


def op_edits(since: int) -> tuple[list[int], int]:
    """The same of the instructions whose operand has another form, and of
    the functions made, by the instructions' revision."""
    install()
    since = min(since, len(_op_edits))
    return _op_edits[since:], len(_op_edits)


# a long build (persist.py): the revision it holds for, and the log of what a few of its items changed by since
_BUILDS = {
    "ctext": ("c", _c_edits),
    "operands": ("insns", _op_edits),
    "text": ("text", _edits),
    "accesses": ("flow", _op_edits),
}


def basis(build: str) -> tuple[int, int]:
    """The revision a long build holds for, and how many edits its log has
    (any thread, once the hooks are in)."""
    rev, log = _BUILDS[build]
    return _rev[rev], len(log)


def logged(build: str, since: int) -> list:
    """The edits in a long build's log after the first `since`."""
    return _BUILDS[build][1][since:]
