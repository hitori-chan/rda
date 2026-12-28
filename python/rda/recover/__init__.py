"""The passes `rda open` runs after IDA's analysis (docs/PASSES.md): their
list, their order, and the command that runs them, one a call, or a slice of
one that decompiles. Each is idempotent; the database records the version of
each it ran, so opening it again runs only the ones that are new or changed
(`due`).

What a pass does is said where it is: `memory`, `noreturn`, `functions`,
`unwind`, `uncalled`, `outlined`, `pointers`, `execs` and `dispatch` here;
`relocs`, `linux`, `variadic` and `linuxtypes`, which commands use too,
beside this package; a language's own in its module (`cxx/passes.py`,
`golang.py`)."""

import json
import os
import time
import traceback
import types

import ida_auto
import ida_funcs
import ida_netnode

from .. import ctx, hooks, ida, keeper, lang, linux, linuxtypes, origin, relocs, variadic, worker
from ..registry import command
from . import dispatch, execs, functions, memory, noreturn, outlined, pointers, systables, uncalled, unwind

NODE = "$ rda"


def node() -> ida_netnode.netnode:
    return ida_netnode.netnode(NODE, 0, True)


def _record(d: dict) -> None:
    """In a blob: a hash value holds 1024 bytes, which the stats outgrow."""
    n = node()
    n.delblob(0, _BLOB)
    n.setblob(json.dumps(d).encode(), 0, _BLOB)


_BLOB = "R"


def _dispatch() -> dict:
    return {**dispatch.run(), **systables.run()}


def _comments() -> dict:
    """The comments IDA's loader and analysis left (an ELF header's field
    notes): `cmt ls` shows the ones added since."""
    from ..edit import loader_comments

    found = loader_comments(record=True)
    return {"comments_from_ida": found}


PASSES = [  # rda's own: name, version, what it does (progress), the pass; the languages' come before dispatch
    # 2: no patch written over
    ("relocs", 2, "an object file's relocations", relocs.run),
    # 3: the name `split` took from the return thunk; 4: what a warning's message asks for; 5: functions
    # with a variable number of arguments have a pass of their own
    ("linux", 5, "Linux's static keys and warnings", linux.run),
    ("fixups", 1, "chained fixups", memory.fixups),
    ("bss", 1, "memory past the image", memory.bss),
    ("execs", 1, "code in segments classed as data", execs.run),
    # 2: references to other images' code; 3: tail jumps to them return; 4: from functions only; 5: AArch64's
    # B and BL read in bulk, a return found by its encoding (the same); 6: an import is as its library
    # declares it; 9: a Linux module's, by name
    ("noreturn", 9, "calls that never return", noreturn.run),
    ("symbols", 1, "functions at symbols", functions.at_symbols),
    ("prologues", 1, "functions at prologues", functions.at_prologues),
    # 2: calls that end one; tails; no moved parts; 3: Windows'; 4: an object file's symbols; 5: `f.cold`
    ("unwind", 5, "functions of the unwind table", unwind.run),
    # 2: a thunk with `endbr64` made whole; 3: not where IDA guesses that a call goes
    ("split", 3, "functions IDA ran together", functions.split),
    ("btf", 1, "a Linux kernel's types", linuxtypes.run),
    # 2: not in a kernelcache's headers and strings; 3: a dyld cache's; 4: read in bulk (the same)
    ("pointers", 4, "pointers", pointers.run),
    # 2: two shared parts in one function; 3: those nothing refers to, on more processors
    ("uncalled", 3, "functions nothing calls", uncalled.run),
    # 2: registers from the instruction, not from IDA; what is no part any more is unmarked; 3: those called once
    ("outlined", 3, "code the compiler outlined", outlined.run),
    # 2: `double` before the `...`; AArch64 with SIMD registers; behind `uncalled`; 3: a stub's
    ("variadic", 3, "functions with a variable number of arguments", variadic.run),
    ("imports", 1, "other images' addresses", pointers.imports),
    ("slots", 1, "calls through pointer slots", pointers.slots),
    # 2: a return found by its encoding (the same)
    ("rodata", 2, "read-only data the code writes", pointers.rodata),
    ("strings", 1, "wide strings", pointers.strings),
    # 3: the older IOExternalMethodDispatch; 4: a kernel's system calls, traps and MIG routines; 5: their
    # names searched in C strings alone (the same)
    ("dispatch", 5, "dispatch tables' names", _dispatch),
    ("comments", 1, "IDA's comments", _comments),
]

CHANGES = {  # what each of rda's own passes changes of what commands answer (rda.READS)
    "relocs": {"functions", "code", "refs", "c", "bytes", "segments"},
    "linux": {"functions", "code", "refs", "c"},
    "fixups": {"functions", "code", "refs", "c", "bytes"},
    "bss": {"functions", "code", "refs", "c", "bytes", "segments"},
    "execs": {"functions", "code", "refs", "c", "segments"},
    "noreturn": {"functions", "code", "refs", "c", "segments"},  # EXTERN_CALLS
    "symbols": {"functions", "code", "refs", "c"},
    "prologues": {"functions", "code", "refs", "c"},
    "unwind": {"functions", "code", "refs", "c"},
    "split": {"functions", "code", "refs", "c"},
    "btf": {"functions", "types", "refs", "c"},
    "pointers": {"refs", "c"},
    "uncalled": {"functions", "code", "refs", "c"},
    "outlined": {"functions", "code", "c"},
    "variadic": {"functions", "c"},
    "imports": {"refs", "c", "segments"},
    "slots": {"refs", "functions", "c"},
    "rodata": {"c"},
    "strings": {"strings", "refs", "c"},
    "dispatch": {"functions", "code", "refs", "c"},
    "comments": {"code", "c"},
}


def passes() -> list:
    """Every pass in the order they run: rda's own (PASSES), each
    language's (lang.passes) before dispatch, which names their methods."""
    out = []
    for p in PASSES:
        if p[0] == "dispatch":
            out += [lp[:4] for lp in lang.passes()]
        out.append(p)
    return out


SHOWN = (
    "functions_split",
    "relocations",
    "static_keys",
    "warnings",
    "outlined",
    "variadic",
    "btf_types",
    "btf_prototypes",
    "fixups",
    "bss_bytes",
    "segments_classed",
)  # what of rda's own passes' stats `rda open` prints


def shown(stats: dict | None) -> list[list]:
    """What `rda open` prints of the passes' stats, in order, each found:
    the functions they added, then rda's own (SHOWN) and each language's
    (`shown`)."""
    if not stats:
        return []
    out = []
    added = stats.get("functions", 0) - stats.get("functions_before", 0)
    if "functions" in stats and added > 0:
        out.append(["functions_added", added])
    keys = [*SHOWN, *(k for la in lang.languages() for k in la.shown)]
    return out + [[k, stats[k]] for k in keys if isinstance(stats.get(k), int) and stats[k] > 0]


def changes() -> dict:
    """What each pass changes of what commands answer: rda's own (CHANGES)
    and the languages'."""
    return {**CHANGES, **{lp[0]: lp[4] for lp in lang.passes()}}


def drain(over) -> bool:
    """Run what IDA's analysis queued since the database was analysed (a
    write's reanalysis, the decompiler's, `rda py`'s) until `over()`: in a
    process without a GUI nothing else runs it, and every answer after it
    would wait on it. False while some is left to run. A GUI runs its own;
    a database whose first analysis goes on (an `rda open` out of time) is
    left to ida-nexus, which goes on with it: its answers say so. A
    script's runs in any database (`origin.by_script`)."""
    from ..decomp import gui

    if ida_auto.auto_is_ok() or gui() or not (recorded().get("passes") or origin.by_script()):
        return True
    was = ida_auto.enable_auto(True)
    try:
        with hooks.analysis():
            while ida_auto.auto_make_step(0, ida.BADADDR):
                if over():
                    break
    finally:
        ida_auto.enable_auto(was)
    return ida_auto.auto_is_ok()


def recorded() -> dict:
    """What the database records: `{passes: {name: version}, stats}`."""
    b = node().getblob(0, _BLOB)
    try:
        return json.loads(b) if b else {}
    except ValueError:
        return {}


def due(force: bool = False) -> list[str]:
    """The passes to run: new or changed ones (all with `force`; none when
    `rda open --no-recover` made the database)."""
    rec = recorded()
    if rec.get("declined") and not force:
        return []
    done = rec.get("passes", {})
    every = passes()
    todo = {name for name, version, *_ in every if force or done.get(name) != version}
    todo |= {name for name, f in rec.get("failed", {}).items() if f["by"] != _ME}
    if done:  # analysed: a language's passes only where it is (a new rda's, on every database there is)
        todo -= lang.absent()
    if "fixups" in todo and done and any(starts for _, starts in memory.chain_starts()):
        todo |= set(_AFTER_FIXUPS)  # they read the vtables the fixups write
    return [name for name, *_ in every if name in todo]


_ME = __name__.split(".")[0]  # this rda's package


def _failed(name: str, title: str, e: Exception) -> dict:
    """A pass that raised costs its own finds, not the analysis or the
    other passes: the note, and what the database records. This rda
    doesn't run it again by itself (it would fail again), another does."""
    at = traceback.extract_tb(e.__traceback__)[-1]
    why = f"{type(e).__name__}: {e} ({os.path.basename(at.filename)}:{at.lineno})"
    ctx.note(
        f"the recovery pass {name} ({title}) stopped on an error, so what it finds is missing here: {why}; "
        "`rda open --recover` runs it again, as a newer rda does by itself"
        + ("\n" + "".join(traceback.format_exception(e)) if ctx.current().verbose else "")
    )
    return {"why": why, "by": _ME}


_AFTER_FIXUPS = ("pointers", "virtual", "types", "calls")
"""The passes that ran on a database's encoded pointers, before `fixups`."""


_AFTER_FUNCTIONS = ("outlined", "variadic", "slots", "virtual", "types", "calls")
"""The passes that read the functions a `split` made again: a method in
one IDA ran into another had no function, no prototype, no `this`."""


_AGAIN = {
    "relocs": ("relocations", ("noreturn", "symbols", "unwind", "split", "pointers", *_AFTER_FUNCTIONS)),
    "linux": ("linux_ways", ("noreturn", "unwind", "split", *_AFTER_FUNCTIONS)),
    "bss": ("bss_bytes", ("pointers", *_AFTER_FUNCTIONS)),
    "execs": (
        "segments_classed",
        ("noreturn", "symbols", "prologues", "unwind", "split", "pointers", *_AFTER_FUNCTIONS),
    ),
    "prologues": ("functions_at_prologues", _AFTER_FUNCTIONS),
    "unwind": ("functions_unwound", _AFTER_FUNCTIONS),
    "split": ("functions_split", _AFTER_FUNCTIONS),
    "uncalled": ("functions_uncalled", _AFTER_FUNCTIONS),
    "outlined": ("outlined_anew", _AFTER_FUNCTIONS[1:]),
}
"""What a pass that found something (its stat) makes run again on a database
that ran the others before: `bss` maps memory words in data may point at,
and IDA's analysis of the code again makes functions; `execs` makes a
program's functions, which the others never read."""


def forget() -> None:
    """Images were loaded into a copy of a database that ran the passes,
    maybe: all of them are to run."""
    _record({})


ENDED: set[int] = set()
"""The background processes that ran the passes to their end (`final`)."""


_said: list[str] = []


_told = [False]  # nothing is left to tell


def tell_later(notes: list[str], ended: bool) -> None:
    """What the passes said in a background process (their command was
    stopped): kept in the database once they ended, for the next command
    that prints notes (`untold`)."""
    _said.extend(notes)
    if ended and _said:
        rec = recorded()
        _record({**rec, "untold": [*rec.get("untold", []), *_said]})
        _said.clear()
        _told[0] = False


def untold() -> list[str]:
    """`tell_later`'s notes, once."""
    if _told[0]:
        return []
    _told[0] = True
    rec = recorded()
    if said := rec.pop("untold", []):
        keeper.changed()
        _record(rec)
    return said


_going: dict = {}  # a pass that has begun, by name


def _run(name: str, run, going: bool) -> dict | None:
    """What the pass found. One that decompiles is a generator, a step a
    function: None as its slice is over, and `going` goes on with it."""
    pass_ = _going.pop(name, None)
    if pass_ is None or not going:
        pass_ = run()
    if not isinstance(pass_, types.GeneratorType):
        return pass_
    try:
        while not ctx.current().over():
            next(pass_)
    except StopIteration as e:
        return e.value
    _going[name] = pass_
    return None


@command("recover")
def recover(args: dict) -> dict:
    """One pass per call (`step`: its index in the due list): returns
    `continue` until done. `waited`: the background process the CLI
    waited for, which was to run the same."""
    if args.get("waited") in ENDED:
        return {"data": {"ended": True}}
    if args.get("final"):  # after IDA's last analysis: a kernelcache's types methods late
        from .. import annot

        try:
            lang.final()
            if annot.is_running() and (table := unwind.windows()):  # that analysis ended some at a call again
                from . import moved

                moved.whole(table)
        except Exception as e:  # noqa: BLE001 - as a pass's
            _failed("final", "types IDA gave late", e)
        annot.settle()  # what `rda export` compares with
        return {"data": {}}
    if args.get("decline"):  # `rda open --no-recover`: plain IDA, and no reminders
        from .. import annot

        if not recorded().get("passes"):
            _record({"passes": {}, "declined": True})
        ida_auto.auto_wait()
        annot.settle()
        return {"data": {}}
    todo = args.get("todo")
    if todo is None:
        todo = due(bool(args.get("force")))
        if kernel := args.get("btf"):
            linuxtypes.name_kernel(kernel["path"], kernel.get("crc"))
            todo = [name for name, *_ in passes() if name in {*todo, "btf"}]
        if not todo:
            return {"data": {}}
    step = int(args.get("step") or 0)
    stats = dict(args.get("stats") or {})
    from .. import annot

    if step == 0:
        stats["functions_before"] = ida_funcs.get_func_qty()
    annot.before_passes()
    t0 = time.monotonic()
    every = passes()
    each = {name: (version, title, fn) for name, version, title, fn in every}
    worker.doing(f"the recovery pass {todo[step]}")
    ida_auto.auto_wait()  # IDA's analysis first (a kernelcache's types its methods late)
    failed = dict(args.get("failed") or {})
    try:
        if (found := _run(todo[step], each[todo[step]][2], bool(args.get("going")))) is None:
            took = {**stats.get("pass_seconds", {})}
            took[todo[step]] = round(took.get(todo[step], 0) + time.monotonic() - t0, 2)
            go_on = {"todo": todo, "step": step, "stats": {**stats, "pass_seconds": took}, "failed": failed}
            return {"continue": {**go_on, "going": True}, "progress": each[todo[step]][1]}
        stats.update(found)
    except Exception as e:  # noqa: BLE001 - one item a pass can't take is not the database's end
        failed[todo[step]] = _failed(todo[step], each[todo[step]][1], e)
    ida_auto.auto_wait()  # what the pass queued
    stat, again = _AGAIN.get(todo[step], (None, ()))
    if stats.get(stat):
        order = [name for name, *_ in every]
        todo = sorted(set(todo) | set(again), key=order.index)
    worker.doing(None)
    took = time.monotonic() - t0
    if args.get("going"):
        took += stats.get("pass_seconds", {}).get(todo[step], 0)
    stats["seconds"] = round(stats.get("seconds", 0) + took, 2)
    stats.setdefault("pass_seconds", {})[todo[step]] = round(took, 2)
    if step + 1 < len(todo):
        go_on = {"todo": todo, "step": step + 1, "stats": stats, "failed": failed}
        return {"continue": go_on, "progress": each[todo[step + 1]][1]}
    stats["functions"] = ida_funcs.get_func_qty()
    rec = recorded()
    done = dict(rec.get("passes", {}))
    done.update({name: each[name][0] for name in todo})
    merged = {**rec.get("stats", {}), **stats}
    merged["pass_seconds"] = {**rec.get("stats", {}).get("pass_seconds", {}), **stats["pass_seconds"]}  # a rerun's few
    if "functions_before" in rec.get("stats", {}):  # before the first passes, not this rerun
        merged["functions_before"] = rec["stats"]["functions_before"]
    failed = {**{k: v for k, v in rec.get("failed", {}).items() if k not in todo}, **failed}
    left = {"declined": True} if rec.get("declined") and len(todo) < len(every) else {}  # `--btf` alone: still so
    _record({"passes": done, "stats": merged, **({"failed": failed} if failed else {}), **left})
    return {"data": {}}
