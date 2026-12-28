"""Writes: names (`sym rename`, `sym rm`), functions (`fn create`, `fn rm`),
comments (`cmt set`, `cmt rm`, `cmt ls`), and `undo`.

Every write takes its target exactly (no guessing: a near miss changes
nothing and suggests names), makes one undo point labelled with what it
does, and replies with the object as it is now. `undo` reverts the last
write (rda's or the GUI's), `undo --redo` brings it back; the history
lives in the IDA process, so a restarted one has none."""

import re

import ida_bytes
import ida_funcs
import ida_hexrays
import ida_idp
import ida_nalt
import ida_name
import ida_netnode
import ida_typeinf
import ida_ua
import ida_undo
import ida_xref

from . import ctx, decomp, err, fmt, hooks, ida, names, origin, printed, target, unsaved
from .cxx import mangle
from .registry import command

HISTORY: list[str] = []  # rda's writes in this process, oldest first


def point(label: str) -> None:
    """An undo point for one write: `rda undo` reverts what follows.
    Hex-Rays' decompiled functions go first: an undo can give back those
    it held at the point, out of `clear_cached_cfuncs`'s reach, and then
    their C stays as it was, whatever changes after."""
    decomp.forget()
    if not ida_undo.create_undo_point("rda", label):
        ctx.note("IDA keeps no undo history here: `rda undo` cannot revert this")
    HISTORY.append(label)
    unsaved.add(label)


def take_back(writes: int) -> None:
    """Undoes what came after the first `writes` of HISTORY: a write that was
    cut short leaves nothing."""
    while len(HISTORY) > writes:
        unsaved.take_back()
        if ida_undo.get_undo_action_label() == HISTORY.pop():
            ida_undo.perform_undo()
            hooks.put_back()


def refused(msg: str) -> err.Err:
    """The error for the write just begun (`point`), which IDA refused: it
    is taken back."""
    take_back(len(HISTORY) - 1)
    return err.Err("rejected", msg)


def exact(t: str) -> int:
    """A write's target: exactly what `t` names, mapped."""
    return target.must_map(target.resolve(t, fuzzy=False), t)


def _meant(ea: int) -> int:
    """`ea`, or the function a pointer of that value is to: Thumb code's
    has its lowest bit set."""
    to = ida.code_at(ea)
    return to if ida.func_start(to) == to else ea


@command("undo")
def undo(args: dict) -> dict:
    if args.get("list"):
        rows = [{"write": w} for w in reversed(HISTORY)]
        nxt = ida_undo.get_undo_action_label()
        if nxt and (not HISTORY or nxt != HISTORY[-1]):
            rows.insert(0, {"write": nxt, "not_rda": True})
        return fmt.rows([fmt.row(r) for r in rows], args, field="write")
    n = int(args.get("n") or 1)
    done = []
    for _ in range(n):
        if args.get("redo"):
            label = ida_undo.get_redo_action_label()
            if not label or not ida_undo.perform_redo():
                break
            HISTORY.append(label)
            unsaved.add(label)
        else:
            label = ida_undo.get_undo_action_label()
            if not label or not ida_undo.perform_undo():
                break
            if HISTORY and HISTORY[-1] == label:
                HISTORY.pop()
            unsaved.undone(label)
        done.append(label)
    if not done:
        if args.get("redo"):
            raise err.Err("nothing_to_redo", "nothing to redo")
        raise err.Err(
            "nothing_to_undo",
            "nothing to undo",
            "IDA keeps the history in its process: a restarted one has none" if not HISTORY else None,
        )
    hooks.put_back()
    if len(done) < n:
        ctx.note(f"{'redid' if args.get('redo') else 'undid'} {len(done)} of {n}: there were no more")
    key = "redone" if args.get("redo") else "undone"
    return {"data": {key: done[0] if n == 1 else done}}


# -- names


def _check_name(name: str) -> str:
    name = name.strip()
    if not name:
        raise err.bad_args("empty name", "`rda sym rm TARGET` removes a name")
    if any(c.isspace() for c in name):
        raise err.bad_args(f"{name!r}: a name has no spaces")
    return name


@command("sym_rename")
def sym_rename(args: dict) -> dict:
    """Name an address: a function, a global, a label; one IDA made up
    (`sub_401000`) or none yet. `Class::vtable` names a vtable: rda stores
    its symbol (`_ZTV…`), and reads the class's slots from it. A name
    another address holds is refused, but for an import's on an `ext_…`
    address (`_alias`)."""
    t, new = args["target"], _check_name(args["name"])
    ea = _meant(exact(t))
    if new.endswith("::vtable"):
        new = _vtable_symbol(ea, new)
    old = names.qualified(ea)
    other = ida_name.get_name_ea(ida.BADADDR, new)
    if other == ida.BADADDR and not names.mangled(new):  # a name rda prints for a mangled one: `Foo::bar`
        other = next((o for o in names.by_name(names.display(new)) if o != ea), ida.BADADDR)
    if other != ida.BADADDR and other != ea:
        if _alias_of(ea, other):
            return _alias(ea, other, old)
        raise err.Err(
            "name_taken",
            f"{new} already names {fmt.addr(other)} ({names.loc(other)})",
            f"`rda sym rm {fmt.addr(other)}` frees it",
        )
    raw = names.raw(ea)
    point(f"sym rename {old or fmt.addr(ea)} {new}")
    if not ida_name.set_name(ea, new, ida_name.SN_NOWARN | ida_name.SN_NOCHECK):
        raise refused(f"IDA refused the name {new!r} for {fmt.addr(ea)}")
    stored = names.raw(ea)
    if stored != new and names.display(stored) != names.display(new):
        ctx.note(
            f"IDA stored the name as {names.display(stored)}: a database made before IDA 9.5 "
            "replaces characters names once could not have"
        )
    if raw and names.mangled(raw) and not names.mangled(new):
        ctx.note(
            f"{old} had a mangled name ({raw}): rda read its class, parameters and the PAC hash of its "
            "virtual calls from it, and IDA keeps no copy; `rda undo` brings it back"
        )
    return {"data": fmt.row({"address": fmt.addr(ea), "name": names.qualified(ea), "old": old})}


def _alias_of(ea: int, other: int) -> bool:
    """`ea` is where this image calls another's code (EXTERN_CALLS), and
    `other` an import: the same function, by its symbol."""
    si, held = ida.seg(ea), ida.seg(other)
    return (
        si is not None
        and si.get_name() == ida.EXTERN_CALLS
        and held is not None
        and ida.is_extern(held)
        and held.get_name() != ida.EXTERN_CALLS
    )


def _alias(ea: int, imp: int, old: str | None) -> dict:
    """`ea` named as the import `imp` is. IDA keeps one address per name and
    adds `_0`, which Hex-Rays leaves out of the calls it prints (typed from
    the mangled name, as `sym copy` names them)."""
    raw = names.raw(imp)
    point(f"sym rename {old or fmt.addr(ea)} {names.display(raw)}")
    if not ida_name.set_name(ea, raw, ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE):
        raise refused(f"IDA refused the name {raw!r} for {fmt.addr(ea)}")
    ctx.note(
        f"{names.display(raw)} names the import at {fmt.addr(imp)}: this address is {names.qualified(ea)}, "
        f"which Hex-Rays prints as {names.display(raw)}"
    )
    return {"data": fmt.row({"address": fmt.addr(ea), "name": names.qualified(ea), "old": old})}


def _vtable_symbol(ea: int, name: str) -> str:
    """The symbol for `name` (`A::B::vtable`) at `ea`, which must be a
    vtable's start: the offset-to-top and RTTI words before slot 0."""
    sym = mangle.vtable_symbol(name.removesuffix("::vtable"))
    if sym is None:
        raise err.bad_args(
            f"{name}: rda writes the vtable symbol of a class named `A::B`",
            "`rda sym rename ADDR _ZTV…` takes the mangled symbol",
        )
    v, w = ida.word(ea), ida.width()
    if v != 0 and (si := ida.seg(v)) is not None and ida.is_code_seg(si):
        raise err.bad_args(
            f"{fmt.addr(ea)} holds a function ({names.loc(v)}): a vtable's name is {fmt.hx(2 * w)} before "
            "its address point (slot 0, what an object's vptr holds)",
            f"`rda sym rename {fmt.addr(ea - 2 * w)} {fmt.word(name)}`",
        )
    return sym


@command("sym_rm")
def sym_rm(args: dict) -> dict:
    t = args["target"]
    ea = exact(t)
    old = names.raw(ea)
    if not old or not names.has_symbol(ea):
        raise err.not_found(f"{target.shown(t, ea)} has no name to remove")
    point(f"sym rm {names.display(old)}")
    ida_name.set_name(ea, "", ida_name.SN_NOWARN)
    origin.claim("names", f"{ea:x}")
    return {"data": fmt.row({"address": fmt.addr(ea), "removed": names.display(old), "name": names.qualified(ea)})}


# -- functions


@command("fn_create")
def fn_create(args: dict) -> dict:
    """A function at each of `targets` (`end`: one's last address), one
    undo point, every target checked first (`funcs.make`: the highest
    first)."""
    from . import fact
    from .funcs import fn_row, make

    eas = list(dict.fromkeys(exact(t) for t in args["targets"]))
    end = exact(args["end"]) + 1 if args.get("end") else None
    for ea in eas:
        f = ida.func_start(ea)
        if f is not None:
            raise err.Err("exists", f"{fmt.addr(ea)} is in {names.loc(f)} already", f"`rda fn rm {fmt.addr(f)}` first")
        if not ida_bytes.is_code(ida_bytes.get_flags(ea)) and not ida_bytes.is_unknown(ida_bytes.get_flags(ea)):
            raise err.Err(
                "not_code", f"{fmt.addr(ea)} is data, not code", f"`rda addr {fmt.addr(ea)}` says what is there"
            )
    point(
        f"fn create {' '.join(fmt.addr(ea) for ea in eas[:3])}{f' (and {len(eas) - 3} more)' if len(eas) > 3 else ''}"
    )
    typed = {ea for ea in eas if ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), ea)}
    if refused := make(eas, end):
        shown = ", ".join(fmt.addr(ea) for ea in refused[:8]) + (", …" if len(refused) > 8 else "")
        raise err.Err(
            "rejected",
            f"IDA could not make a function at {shown}",
            "`rda dis` one to see the code"
            + (f"; `rda undo` takes back the {len(eas) - len(refused)} made" if len(refused) < len(eas) else ""),
        )
    hooks.analyse()
    for ea in eas:
        if ea not in typed and ida.func_start(ea) == ea:
            fact.copied(ea)
    if len(eas) == 1:
        return {"data": fn_row(eas[0], full=True)}
    rows = [fn_row(ea, full=True) for ea in eas]
    return {"rows": rows, "total": len(rows)}


@command("fn_rm")
def fn_rm(args: dict) -> dict:
    t = args["target"]
    ea = _meant(exact(t))
    f = ida.func_start(ea)
    if f is None:
        raise err.not_found(f"{target.shown(t, ea)} is in no function")
    name = names.qualified(f)
    if f != ea:  # its own: an address of a part, as an older export may have, is no order to delete the whole
        raise err.bad_args(
            f"{target.shown(t, ea)} is in {name}, not its start", f"`rda fn rm {fmt.word(name)}` deletes that"
        )
    point(f"fn rm {name}")
    ida_funcs.del_func(f)
    return {"data": fmt.row({"address": fmt.addr(f), "removed": name})}


# -- comments

_KINDS = ("line", "repeatable", "func", "dec")
_CMTS = "$ rda comments"  # the items `cmt set` wrote on: never IDA's comment on an argument (`_argument`)


def _dec_loc(ea: int):
    """Where a decompiled-C comment at `ea` goes: after the statement."""
    loc = ida_hexrays.treeloc_t()
    loc.ea = ea
    loc.itp = ida_hexrays.ITP_SEMI
    return loc


def comments(ea: int) -> dict:
    """The comments at `ea`, by kind."""
    out = {
        "line": ida_bytes.get_cmt(ea, False),
        "repeatable": ida_bytes.get_cmt(ea, True),
    }
    if ida.func_start(ea) == ea:
        out["func"] = ida_funcs.get_func_cmt_ea(ea, False) or ida_funcs.get_func_cmt_ea(ea, True)
    f = ida.func_start(ea)
    if f is not None:
        cm = ida_hexrays.restore_user_cmts(f)
        if cm is not None:
            it = ida_hexrays.user_cmts_begin(cm)
            while it != ida_hexrays.user_cmts_end(cm):
                loc = ida_hexrays.user_cmts_first(it)
                if loc.ea == ea:
                    out["dec"] = str(ida_hexrays.user_cmts_second(it))
                it = ida_hexrays.user_cmts_next(it)
            ida_hexrays.user_cmts_free(cm)
    return {k: fmt.text(v) for k, v in out.items() if v}


@command("cmt_set")
def cmt_set(args: dict) -> dict:
    t, text, kind = args["target"], args["text"], args.get("kind") or "line"
    if kind not in _KINDS:
        raise err.bad_args(f"--kind {kind}: expected {', '.join(_KINDS)}")
    ea = exact(t)
    at = _place(ea, kind)
    point(f"cmt set {names.loc(ea)} ({kind})")
    _set(at, kind, text)
    return {"data": fmt.row({"address": fmt.addr(at), "loc": names.loc(at), **comments(at)})}


def _place(ea: int, kind: str) -> int:
    """Where a comment of this kind on `ea` goes: on the instruction or the
    data that holds it, a decompiled-C comment on the statement; a
    function's only at its start."""
    if kind in ("line", "repeatable"):
        return ida_bytes.get_item_head(ea)  # IDA takes one inside it and keeps nothing
    f = ida.func_start(ea)
    if f is None:
        raise err.not_found(f"{fmt.addr(ea)} is in no function", f"a {kind} comment needs one")
    if kind == "func":
        if f != _meant(ea):
            name = names.qualified(f)
            raise err.bad_args(
                f"{fmt.addr(ea)} is in {name}, not its start",
                f"`rda cmt set {fmt.word(name)} TEXT --kind func` comments on that",
            )
        return f
    at = printed.statement(decomp.decompile(f), ea)
    if at is None:
        raise err.not_found(
            f"no statement of {names.qualified(f)}'s decompiled C holds {fmt.addr(ea)}",
            f"`rda dec {fmt.word(names.qualified(f))} --addr` gives each line's address",
        )
    return at


def _set(at: int, kind: str, text: str) -> None:
    """Set (or with "" clear) the comment at a `_place`."""
    if kind in ("line", "repeatable"):
        ida_bytes.set_cmt(at, text, kind == "repeatable")
        n = ida.node(_CMTS, create=True)
        if text:
            n.altset(at, 1, "K")
        elif not (ida_bytes.get_cmt(at, False) or ida_bytes.get_cmt(at, True)):
            n.altdel(at, "K")
        return
    f = ida.func_start(at)
    if kind == "func":  # the C's first lines
        ida_funcs.set_func_cmt_ea(f, text, False)
        ida_funcs.set_func_cmt_ea(f, "", True)  # the other kind (the GUI's `;`), which this one replaces
    else:
        cf = decomp.decompile(f)
        cf.set_user_cmt(_dec_loc(at), text)
        cf.save_user_cmts()
    decomp.changed(f)


@command("cmt_rm")
def cmt_rm(args: dict) -> dict:
    t, kind = args["target"], args.get("kind")
    ea = exact(t)
    have = comments(ea)
    kinds = [kind] if kind else list(have)
    if not any(k in have for k in kinds):
        raise err.not_found(f"no {kind + ' ' if kind else ''}comment at {names.loc(ea)}")
    places = {k: _place(ea, k) for k in kinds if k in have}
    point(f"cmt rm {names.loc(ea)}")
    for k, at in places.items():
        _set(at, k, "")
    return {
        "data": fmt.row({"address": fmt.addr(ea), "loc": names.loc(ea), "removed": [k for k in kinds if k in have]})
    }


def item_comments():
    """(address, kind, text) of every comment on an address or a function."""
    for ea in recorded():
        yield from comments_at(ea)
    yield from function_comments()


def recorded():
    """Every address IDA keeps something of: the items alone leave out a
    byte in none and one inside another."""
    for si in ida.segments():
        n = ida_netnode.netnode(ida_nalt.ea2node(si.start_ea))
        more = True
        while more and si.start_ea <= (ea := ida_nalt.node2ea(n.index())) < si.end_ea:
            yield ea
            more = n.next()


def comments_at(h: int):
    """(address, kind, text) of the comments at `h`, its own: IDA gives an
    instruction's for the bytes inside it too."""
    if not ida_bytes.has_cmt(ida_bytes.get_flags(h)):
        return
    for rep in (False, True):
        c = ida_bytes.get_cmt(h, rep)
        if c:
            yield h, "repeatable" if rep else "line", c


def function_comments():
    """(address, kind, text) of every comment on a function."""
    for f in ida.functions():
        for rep in (False, True):
            c = ida_funcs.get_func_cmt_ea(f, rep)
            if c:
                yield f, "func", c


def loader_comments(record: bool = False) -> int | set:
    """The comments IDA's loader and analysis left, as (address, kind,
    crc32 of the text): recorded once (`record`), else read back."""
    import json

    from .recover import node

    blob = node().getblob(0, "C")
    if record:  # once: later the comments are the user's
        if blob is not None:
            return len(json.loads(blob))
        found = [[h, k, origin.crc(c)] for h, k, c in item_comments()]
        node().setblob(json.dumps(found).encode(), 0, "C")
        return len(found)
    try:
        return {tuple(x) for x in json.loads(blob)} if blob else set()
    except ValueError:
        return set()


@command("cmt_ls")
def cmt_ls(args: dict) -> dict:
    """Every comment: on items (line, repeatable), on functions, in the
    decompiled C; not those IDA left (unless `all`)."""

    rows = sorted((_cmt_row(*c) for c in user_comments(bool(args.get("all")))), key=lambda r: r["address"])
    return fmt.rows(rows, args, field="text")


def user_comments(everything: bool = False, items: list | None = None, unsure: list | None = None):
    """(address, kind, text) of the comments people added: on items, on
    functions, in the decompiled C (`everything`: IDA's own too). `items`:
    the item comments, read already; `unsure`: as `peoples` has it."""
    items = item_comments() if items is None else items
    yield from items if everything else peoples(items, unsure)
    if not ida_hexrays.init_hexrays_plugin():
        return
    for f in ida.functions():
        cm = ida_hexrays.restore_user_cmts(f)
        if cm is not None:
            it = ida_hexrays.user_cmts_begin(cm)
            while it != ida_hexrays.user_cmts_end(cm):
                yield ida_hexrays.user_cmts_first(it).ea, "dec", str(ida_hexrays.user_cmts_second(it))
                it = ida_hexrays.user_cmts_next(it)
            ida_hexrays.user_cmts_free(cm)


def peoples(items, unsure: list | None = None):
    """Those of the comments `items` (address, kind, text) that people
    wrote, not IDA. In a database rda didn't watch whole (`origin.seen`),
    one that reads as IDA's on a call's argument is taken for IDA's;
    `unsure` gets those made since IDA's window had it."""
    from .annot import ida_comments, loaders

    told = ida_comments()
    if told is None:  # a database without rda's baseline: the comments pass's record
        left = loader_comments()
        told = (lambda h, kind, c: (h, kind, origin.crc(c)) in left), loaders
    given, since = told
    ours = ida.node(_CMTS)
    by_form = None if origin.seen() == origin.WHOLE else origin.seen() or True
    for h, kind, c in items:
        if given(h, kind, c):
            continue
        if ours is None or not ours.altval(h, "K"):  # `cmt set` didn't write it
            if since(h, kind, c):
                continue
            if by_form and _argument(h, c):
                if unsure is not None and by_form == origin.WINDOW:
                    unsure.append(h)
                continue
        yield h, kind, c


_IDENT = re.compile(r"^[A-Za-z_]\w*$")


_DEFAULT_NAME = re.compile(r"^(?:this|a\d+)$")  # the names IDA and Hex-Rays give parameters


def _argument(ea: int, text: str) -> bool:
    """IDA's comment on an instruction setting up a call's argument (`mov
    esi, 0x15 ; y`, `mov x0, x19 ; this`): the parameter's name, or its type
    when it has none (`unsigned int`, `void *` for a `const void *`), before
    a call or a tail jump (into another image too: `b OSNumber::withNumber`).
    The call may be a few calls on (`this` kept in a register), or past a
    branch inside the function (a path ends at a call that doesn't return:
    a panic); a parameter named as IDA names them (`a5`)
    counts whatever the callee's prototype says now (one set since leaves
    the old comments)."""
    if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
        return False
    if not _IDENT.match(text):
        probe = ida_typeinf.tinfo_t()  # a type, as IDA names an unnamed parameter
        if ida_typeinf.parse_decl(probe, None, f"{text} __rda_probe;", ida_typeinf.PT_SIL) is None:
            return False
    want = _bare_type(text)
    here = ida.func_start(ea)
    insn = ida_ua.insn_t()
    todo, seen = [ea], {ea}
    for _ in range(256):  # instructions, over every path (unrolled checks of 64 words: 133, 198)
        if not todo:
            return False
        cur = todo.pop(0)
        if not ida_ua.decode_insn(insn, cur):
            continue
        callee = ida_xref.get_first_fcref_from(cur)
        call = ida_idp.is_call_insn(insn)
        out = callee != ida.BADADDR and ida.func_start(callee) != here  # another function's, or image's
        if cur != ea and ida_idp.is_indirect_jump_insn(insn):
            return True  # a tail call through a register: its type is the call's
        if cur != ea and (call or out):
            t = ida_typeinf.tinfo_t()
            ftd = ida_typeinf.func_type_data_t()
            if (
                callee == ida.BADADDR
                or not ida_nalt.get_tinfo(t, callee)
                or not t.get_func_details(ftd, ida_typeinf.GTD_NO_ARGLOCS)
            ):
                return True  # an indirect call: its type is the call's, not a function's
            if _DEFAULT_NAME.match(text) or any(a.name == text or _bare_type(str(a.type)) == want for a in ftd):
                return True
            if not call or not ida_funcs.func_does_return(callee):
                continue  # a tail jump for other arguments, a panic: this path ends
        elif cur != ea and ida_idp.is_ret_insn(insn):
            continue
        nxt = ida_bytes.next_head(cur, ida.BADADDR)
        follow = [callee] if callee != ida.BADADDR and not call and not out else []  # a branch here
        if nxt != ida.BADADDR and ida_bytes.is_flow(ida_bytes.get_flags(nxt)):
            follow.append(nxt)
        for n in follow:
            if n not in seen:
                seen.add(n)
                todo.append(n)
    return False


def _bare_type(t: str) -> str:
    """A type as IDA's comment prints a parameter's: no const or volatile,
    no spaces (`const void *` → `void*`)."""
    return re.sub(r"\b(?:const|volatile)\b|\s+", "", t)


def _cmt_row(ea: int, kind: str, text: str) -> dict:
    return fmt.row({"address": fmt.addr(ea), "loc": names.loc(ea), "kind": kind, "text": fmt.text(text)})
