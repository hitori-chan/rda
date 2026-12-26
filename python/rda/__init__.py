"""rda's package inside IDA.

The rda binary installs it as `rda_<hash>` and imports it once per IDA
process; `call(request)` runs one command. The reply is a dict:

- `rows` (+ `total`, `truncated`) for lists, `data` for one object, `text`
  for text;
- `notes`: what the answer guessed or cannot see (the CLI prints them on
  stderr);
- `recover_first` (+ `due_seconds`, what they took last): instead of an
  answer, the recovery passes it rests on that the database has yet to
  run (a newer rda changed them): the CLI runs them as `rda open` does,
  then sends the command again;
- `due` (+ `due_seconds`): those passes, in a GUI's process (the CLI
  names the `rda open` that runs them, once);
- `error` `{code, msg, hint}` instead, on failure;
- `continue` (+ `progress`): a long command did one slice; call again with
  the `continue` fields merged into its args.

A request is `{cmd, args, keeper, write, timing, record, origin, op}`;
`write` (the CLI's session WRITES) waits for what the command queued in
IDA's analysis; `record`, `origin` (the client's pid and command line, and
`background` for a build going on in the background) and `op` (its
operation id) are for `worker.py`'s record of the call.

Addresses and 64-bit values are strings; numbers are counts and sizes.
"""

import contextlib
import json
import time
import traceback

# Importing a module registers its commands.
from . import (  # noqa: F401
    annot,
    asm,
    builds,
    classes,
    code,
    ctext,
    ctx,
    data,
    dec,
    decomp,
    dsc,
    edit,
    err,
    export,
    funcs,
    guard,
    hooks,
    ida,
    info,
    kc,
    keeper,
    linux,
    ltypes,
    lvars,
    origin,
    patch,
    pyexec,
    recover,
    reftree,
    search,
    syms,
    tags,
    worker,
    xrefs,
)
from .registry import COMMANDS

_QUIET = {"recover", "status", "py", "keeper_stop", "keeper_leave", "keeper_saved", "kc_load", "dsc_load"}
_OWN_ANALYSIS = {
    "recover",
    "status",
    "keeper_stop",
    "keeper_leave",
    "keeper_saved",
    "kc_load",
    "dsc_load",
    "sym_unrecorded",  # asked just before `export`
    "export",  # the database as saved: what IDA's queued analysis would change is not the user's, but a script's
    "baseline_dump",
}  # they wait for it, or need none
_DRAIN = 2.0  # seconds of IDA's queued analysis a command runs before it answers anyway
_ROOTLESS = {"keeper_stop", "export", "sym_unrecorded"}  # what a process whose database has no root node still does
_checked: list = []  # the recovery passes were checked in this process
READS = {  # what a command's answer rests on, of what recovery passes change (recover.changes()); others: all
    **dict.fromkeys(("fn_ls", "fn_gaps"), {"functions"}),
    "fn_get": {"functions", "refs"},  # its references and calls, counted
    **dict.fromkeys(("dis", "find_insn", "find_sysreg"), {"code"}),
    **dict.fromkeys(("dec", "fn_mem", "find_c", "lvar_ls"), {"c"}),
    **dict.fromkeys(("xref_to", "xref_from", "xref_keys", "xref_in", "find_calls"), {"refs"}),
    **dict.fromkeys(("cg_callers", "cg_callees"), {"functions", "refs"}),
    **dict.fromkeys(("type_ls", "type_get", "class_ls", "class_get", "class_slots"), {"types"}),
    "class_fields": {"types", "c"},
    "find_const": {"refs", "bytes"},  # a data hit's references; its bytes (`fixups`)
    **dict.fromkeys(("find_str", "str_ls"), {"strings", "refs"}),  # strings, and their references
    "mem_map": {"segments"},
    "sym_ext": {"segments"},  # the noreturn pass's EXTERN_CALLS names
    "sym_names": set(),
    "info": set(),
    **dict.fromkeys(("mem_read", "find_bytes", "addr"), {"bytes"}),  # the pointers `fixups` writes
    **dict.fromkeys(("sym_ls", "cmt_ls", "tag_ls", "patch_ls", "patch_runs"), set()),
    # what passes change moves the baseline with them: the user's differences are the same before
    # and after (with `baseline_file`, a fresh analysis's, which ran them: all)
    **dict.fromkeys(("export", "baseline_dump", "sym_unrecorded"), set()),
    "revision": set(),  # of the database as it is
    **dict.fromkeys(("places", "placed"), {"functions", "refs"}),
    **dict.fromkeys(("fingerprints", "fingerprints_out"), {"functions", "refs"}),
}


# Commands that change nothing a save keeps; any other may change what IDA's
# events don't tell (the keeper saves at its idle exit what changed)
_READ_ONLY = {
    *READS,
    "status",
    "keeper_stop",
    "keeper_leave",
    "keeper_saved",
    "export",
    "baseline_dump",
    "find_crypto",
}


def retire() -> None:
    """This copy is being replaced by a newer one in the same IDA."""
    hooks.uninstall()
    linux.unhook()
    keeper.stop()


def _retire_older() -> None:
    import sys

    for name, mod in list(sys.modules.items()):
        if not name.startswith("rda_") or "." in name or name == __name__:
            continue
        try:
            keeper.take_over(getattr(mod, "keeper", None))
            mod.retire()
        except Exception:  # noqa: BLE001 - an old copy must not break the new one
            pass
        for sub in [n for n in sys.modules if n == name or n.startswith(name + ".")]:
            del sys.modules[sub]


_retire_older()
annot.begin()


def _root_lost() -> dict:
    import os

    return err.Err(
        "root_lost",
        f"this database has no root node (input file, processor, hashes) in this process (pid {os.getpid()}), so IDA "
        "cannot open what it saves",
        "`rda export --out FILE` keeps the work done in it; then `rda close --no-save`, and the next command "
        "opens the last save",
    ).as_dict()


def _analysed() -> bool:
    import ida_auto

    return ida_auto.auto_is_ok()


def _images(args: dict) -> dict:
    """`image_like` (`-f 'image ~ X'`): the images whose name contains X,
    any case, as `image`; a note when no image has it (or is the one
    `-f 'image = X'` names)."""
    like, image = args.get("image_like"), args.get("image")
    if like is None and image is None:
        return args
    have = ida.images()
    if like is not None:
        args = {**args, "image": tuple(i for i in have if like.lower() in i.lower())}
        del args["image_like"]
    if not args["image"] or args["image"] not in have and not isinstance(args["image"], tuple):
        what = f"has {like!r} in its name" if like is not None else f"is {image!r}"
        listed = ", ".join(have[:8]) + (", …" if len(have) > 8 else "")
        ctx.note(
            f"-f: no image here {what}: {listed}"
            if have
            else "-f: this database has no images (a kernelcache's or a dyld shared cache's has)"
        )
    return args


def call(request: str) -> dict:
    guard.install()  # before anything ida-nexus could interrupt
    try:
        return _call(request)
    finally:
        guard.done()


def _call(request: str) -> dict:
    t0 = time.monotonic()
    req = json.loads(request)
    cmd = req.get("cmd", "")
    if cmd not in _ROOTLESS and ida.root_lost():  # no keeper either: its idle exit would save
        return {"error": _root_lost()}
    keeper.touch(req.get("keeper"))
    writes = cmd not in _READ_ONLY or bool(req.get("write"))
    if writes:
        keeper.changed()
    worker.begin(req)
    c = ctx.begin(req.get("limits") or {})
    background = bool((req.get("origin") or {}).get("background"))
    due, made, args = [], len(edit.HISTORY), {}
    try:
        handler = COMMANDS.get(cmd)
        if handler is None:
            raise err.Err(
                "unknown_cmd", f"no command {cmd!r} in the IDA package", "rda and its package disagree: reinstall rda"
            )
        args = _images(req.get("args") or {})
        spent = float(args.get("_drained") or 0)
        t1 = time.monotonic()
        scripts = cmd == "export" and origin.by_script()  # a person's: all of it, first
        if (scripts or cmd not in _OWN_ANALYSIS and spent < _DRAIN) and not recover.drain(c.over):
            spent += time.monotonic() - t1
            reply = {"continue": {"_drained": spent}, "progress": "IDA's analysis of what earlier commands changed"}
        elif (due := _due(cmd, req)) and _analysed() and not decomp.gui():
            reply = {"recover_first": due, **_took(due)}  # the CLI runs them as `rda open` does, then asks again
        else:
            if writes:
                hooks.others_queue()  # what it queues is its own (what was queued before: drained above)
                if cmd not in _OWN_ANALYSIS:
                    annot.before_write()
            with hooks.writing() if writes else contextlib.nullcontext():
                reply = handler(args)
                if cmd == "recover" and args.get("final") and background:
                    recover.ENDED.add(req["origin"]["pid"])
                if req.get("write"):
                    worker.doing("IDA's analysis of what the command changed")
                    hooks.analyse()  # what the write queued (a new prototype: reanalysis)
    except err.Err as e:
        reply = {"error": e.as_dict()}
    except Exception as e:  # noqa: BLE001 - every failure becomes a reply
        tb = traceback.format_exc(limit=-4)
        if req.get("write"):
            edit.take_back(made)
        reply = {"error": {"code": "internal", "msg": f"{type(e).__name__}: {e}", "trace": tb}}
    except BaseException:  # cancelled, or out of time
        if req.get("write"):
            edit.take_back(made)
        raise
    finally:
        ctx.end()
        worker.end()
        keeper.done()
    if "recover_first" in reply:
        return reply
    queued = not _analysed() and "continue" not in reply
    if cmd not in _QUIET and (c.analysed_first or (queued and not recover.recorded().get("passes"))):
        if c.analysed_first:
            c.notes.append(
                "IDA's analysis of other code goes on: the functions decompiled here were analysed first "
                "(types the rest gets may still change their C)"
            )
        else:
            c.notes.append("IDA is still analysing this database: answers may be incomplete (`rda open` waits for it)")
    elif cmd not in _QUIET and queued and spent >= _DRAIN:
        c.notes.append(
            f"IDA has more analysis queued than a command runs first ({_DRAIN:.0f} s): this answer may miss what "
            "it finds (`rda open` runs all of it)"
        )
    elif due:  # a GUI's: its user runs them, told once
        _checked.append(True)
        reply.update(due=due, **_took(due))
    if cmd == "recover" and (background or args.get("final")):
        recover.tell_later(c.notes if background else [], ended=bool(args.get("final")))
    elif cmd not in _QUIET and not background and not req.get("quiet"):
        c.notes[:0] = recover.untold()
    if c.notes:
        reply["notes"] = c.notes
    if req.get("timing"):
        reply["ms"] = round((time.monotonic() - t0) * 1000, 2)
    return reply


def _took(due: list[str]) -> dict:
    """`due_seconds`: what the passes took when they last ran here, if all did."""
    took = recover.recorded().get("stats", {}).get("pass_seconds", {})
    return {"due_seconds": round(sum(took[p] for p in due))} if all(p in took for p in due) else {}


def _due(cmd: str, req: dict) -> list[str]:
    """The recovery passes still to run that this command's answer rests
    on, checked until a process's first command that any could change
    (they run, or a GUI's user is told)."""
    if cmd in _QUIET or _checked or req.get("write"):
        return []
    todo = recover.due()
    if not todo:
        _checked.append(True)
        return []
    reads = READS.get(cmd)
    if cmd in ("find_str", "str_ls") and not (req.get("args") or {}).get("refs"):
        reads = {"strings"}
    if cmd == "export" and (req.get("args") or {}).get("baseline_file"):
        reads = None
    changes = recover.changes()
    return [p for p in todo if reads is None or changes.get(p, set()) & reads]
