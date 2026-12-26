"""A function's local variables in the decompiled C: `lvar ls`, `lvar
rename`, `lvar retype`, `lvar cmt`. A variable is named as `dec` prints it; renaming
or retyping one decompiles the function again, so the next `dec` shows it.
An argument's name and type are its function's prototype's too, so the
callers' C and `fn get` show them."""

import contextlib
import difflib
import re

import ida_hexrays
import ida_typeinf

from . import ctx, err, fmt, names, target, variadic
from .decomp import changed, decompile
from .edit import point
from .ltypes import parse_type
from .registry import command


def _location(lv, width: int = 0) -> str | None:
    """Its register or place on the stack; `xmm0:rdi`, the registers of one
    in several (a structure passed so). `width`: as if it had that one."""
    loc, width = lv.location, width or lv.width
    if loc.is_stkoff():
        return f"stack {fmt.hx(loc.stkoff())}"
    if loc.is_reg1():
        return _register(loc.reg1(), width)
    if loc.is_reg2():
        return ":".join(_register(r, width // 2) for r in (loc.reg1(), loc.reg2()))
    if loc.is_scattered():
        parts = [(p, p.size) for p in loc.scattered()]
        return ":".join(_register(p.reg1(), n) if p.is_reg1() else f"stack {fmt.hx(p.stkoff())}" for p, n in parts)
    return None


def _register(mreg: int, width: int) -> str:
    return (ida_hexrays.get_mreg_name(mreg, width) or str(mreg)).lower()


def _row(lv, i: int) -> dict:
    return fmt.row(
        {
            "name": lv.name,
            "type": fmt.text(str(lv.type())),
            "arg": lv.is_arg_var,
            "index": i,
            "location": _location(lv),
            "size": lv.width,
            "comment": lv.cmt or None,
        }
    )


def locator(lv) -> str:
    """Where a variable lives, as a name that holds before and after it is
    renamed: `x20@fffffe0008e2d7a4` (location @ where it is first set)."""
    return f"{_location(lv)}@{fmt.addr(lv.defea)}"


def _find(cf, var: str):
    """The variable `var` names: by its name, where it lives (`locator`), or
    as `aN` the Nth argument, the name Hex-Rays gives it by default (so
    `a1` still names the first once a prototype calls it `this`)."""
    lvars = cf.get_lvars()
    for i, lv in enumerate(lvars):
        if lv.name == var or ("@" in var and locator(lv) == var):
            return i, lv
    place, _, first = var.rpartition("@")
    for i, lv in enumerate(lvars) if place else ():  # `ecx@…` is `rcx@…` too: a type of another size gives it that name
        if fmt.addr(lv.defea) == first and place in {_location(lv, width) for width in (1, 2, 4, 8, 16, 32)}:
            return i, lv
    args = list(cf.argidx)
    if (m := re.fullmatch(r"a([1-9]\d*)", var)) is not None and int(m[1]) <= len(args):
        i = args[int(m[1]) - 1]
        return i, lvars[i]
    close = difflib.get_close_matches(var, [lv.name for lv in lvars], n=3, cutoff=0.5)
    raise err.not_found(
        f"{names.qualified(cf.entry_ea)} has no variable {var!r}",
        f"did you mean {', '.join(close)}?"
        if close
        else f"`rda lvar ls {fmt.word(names.qualified(cf.entry_ea))}` lists them",
    )


def _in_prototype(f: int, cf, i: int, name: str | None = None, tif=None) -> None:
    """Argument `i` (an lvar index) renamed or retyped in `f`'s prototype,
    the one the decompiler used."""
    argidx = list(cf.argidx)
    ftd = ida_typeinf.func_type_data_t()
    if i not in argidx or not cf.type.get_func_details(ftd) or argidx.index(i) >= ftd.size():
        return
    at = argidx.index(i)
    if (theirs := variadic.for_callers(f)) is not None:  # `...`, which its own C doesn't have
        same = [k for k, a in enumerate(theirs) if a.argloc.compare(ftd[at].argloc) == 0]
        if same:
            ftd, at = theirs, same[0]
        else:
            ctx.note(
                f"{names.qualified(f)} takes a variable number of arguments, of which it names {len(theirs)}: with a "
                f"prototype that names this one too, its callers pass it {ftd.size()}, always"
            )
    a = ftd[at]
    if name is not None:
        a.name = name
    if tif is not None:
        a.type = ida_typeinf.tinfo_t(tif)
        a.name = a.name or cf.get_lvars()[i].name
    t = ida_typeinf.tinfo_t()
    if not t.create_func(ftd) or not ida_typeinf.apply_tinfo(f, t, ida_typeinf.TINFO_DEFINITE):
        raise err.Err("rejected", f"IDA would not take {names.qualified(f)}'s prototype with that argument")


@command("lvar_ls")
def lvar_ls(args: dict) -> dict:
    cf = decompile(target.function(args["target"]))
    return fmt.rows((_row(lv, i) for i, lv in enumerate(cf.get_lvars()) if lv.name), args)


@command("lvar_rename")
def lvar_rename(args: dict) -> dict:
    f = target.function(args["target"], fuzzy=False)
    old, new = args["var"], args["name"].strip()
    if not new:
        raise err.bad_args("empty name")
    cf = decompile(f)
    i, lv = _find(cf, old)
    old = lv.name  # a locator (x20@…) names it too
    if any(lv.name == new for lv in cf.get_lvars()):
        raise err.Err("name_taken", f"{names.qualified(f)} has a variable {new} already")
    point(f"lvar rename {names.qualified(f)} {old} {new}")
    if lv.is_arg_var:  # the prototype names it: Hex-Rays has no `old` then
        _in_prototype(f, cf, i, name=new)
    elif not ida_hexrays.rename_lvar(f, old, new):
        raise err.Err("rejected", f"Hex-Rays would not rename {old} to {new!r}")
    changed(f)
    i, lv = _find(decompile(f), new)
    return {"data": {**_row(lv, i), "old": old}}


@command("lvar_retype")
def lvar_retype(args: dict) -> dict:
    f = target.function(args["target"], fuzzy=False)
    var, decl = args["var"], args["type"]
    tif = parse_type(decl)
    if tif.get_size() in (0, ida_typeinf.BADSIZE):
        raise err.bad_args(f"{decl!r} has no size: a variable needs one")
    cf = decompile(f)
    i, lv = _find(cf, var)
    where = locator(lv)
    info = ida_hexrays.lvar_saved_info_t()
    info.ll = lv
    info.type = ida_typeinf.tinfo_t(tif)
    point(f"lvar retype {names.qualified(f)} {var} {decl}")
    if lv.is_arg_var:
        _in_prototype(f, cf, i, tif=tif)
    if not ida_hexrays.modify_user_lvar_info(f, ida_hexrays.MLI_TYPE, info):
        raise err.Err("rejected", f"Hex-Rays would not make {var} a {decl}")
    changed(f)
    return {"data": _now(f, cf, i, where, var, decl)}


def _now(f: int, was, i: int, where: str, var: str, decl: str) -> dict:
    """The variable, number `i` in the C that `was`, as it is with its new
    type: Hex-Rays may call it something else now (`i`, no longer an index)."""
    cf = decompile(f)
    if i in (args := list(was.argidx)):
        n = args.index(i)
        if n < len(now := list(cf.argidx)):
            return _row(cf.get_lvars()[now[n]], now[n])
    else:
        with contextlib.suppress(err.Err):
            i, lv = _find(cf, where)
            return _row(lv, i)
    ctx.note(f"{var} is a {decl} now, and the C has no variable at its place: `rda dec` shows what became of it")
    return fmt.row({"name": var, "type": decl})


@command("lvar_cmt")
def lvar_cmt(args: dict) -> dict:
    """A variable's comment, which its declaration shows in the C; none
    with an empty text."""
    f = target.function(args["target"], fuzzy=False)
    var, text = args["var"], " ".join(args["text"].split())
    _, lv = _find(decompile(f), var)
    where = locator(lv)
    info = ida_hexrays.lvar_saved_info_t()
    info.ll = lv
    info.cmt = text
    point(f"lvar cmt {names.qualified(f)} {var}")
    if not ida_hexrays.modify_user_lvar_info(f, ida_hexrays.MLI_CMT, info):
        raise err.Err("rejected", f"Hex-Rays would not comment {var}")
    changed(f)
    i, lv = _find(decompile(f), where)
    return {"data": _row(lv, i)}
