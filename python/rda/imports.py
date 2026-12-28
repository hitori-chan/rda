"""Another image's code as this database knows it: the addresses it calls
there (`ext_…`, which rda's noreturn and imports passes give a segment,
EXTERN_CALLS), the stubs that jump to them, and their names (`sym copy`).

A thinned kext has hundreds, and `sym copy` names them all from the
kernelcache's symbols. Their names, and the prototypes IDA gives them by
name, are the other image's: nothing learned here (`origin.copied`)."""

import re

import ida_bytes
import ida_nalt
import ida_name
import ida_typeinf
import ida_xref

from . import ctx, fmt, ida, names, origin
from .registry import command


def unnamed() -> list[int]:
    """The addresses this database calls in other images, as the noreturn
    pass named them (`ext_…`, in its EXTERN_CALLS segments)."""
    out = []
    for i in range(ida_name.get_nlist_size()):
        ea = ida_name.get_nlist_ea(i)
        si = ida.seg(ea)
        if si is not None and si.get_name() == ida.EXTERN_CALLS and ida_name.get_nlist_name(i) == f"ext_{ea:x}":
            out.append(ea)
    return sorted(out)


def _unrecorded() -> list[int]:
    """Those addresses with a name nothing says is `sym copy`'s: a
    person's, or one it gave before rda 0.42 kept that."""
    out = []
    for i in range(ida_name.get_nlist_size()):
        ea, raw = ida_name.get_nlist_ea(i), ida_name.get_nlist_name(i)
        si = ida.seg(ea)
        if si is not None and si.get_name() == ida.EXTERN_CALLS and raw != f"ext_{ea:x}":
            if not origin.is_copied(ea, origin.crc(raw)):
                out.append(ea)
    return out


@command("sym_ext")
def sym_ext(args: dict) -> dict:
    """`named`: with those whose name `sym copy` may have given too."""
    eas = unnamed() + (_unrecorded() if args.get("named") else [])
    return {"data": {"addresses": [fmt.addr(ea) for ea in sorted(eas)]}}


@command("sym_unrecorded")
def sym_unrecorded(args: dict) -> dict:
    """The addresses `export` holds to the kernelcaches' symbols (its
    `images`). As `export`, it waits for no pass."""
    return {"data": {"addresses": [fmt.addr(ea) for ea in sorted(_unrecorded())]}}


@command("sym_names")
def sym_names(args: dict) -> dict:
    """The names this database gives `addresses`, for another's `sym copy`:
    its symbols and the names people gave, not IDA's made-up ones."""
    out = {}
    for a in args.get("addresses") or []:
        ea = int(a, 16)
        raw = ida_name.get_name(ea)
        if raw and not ida_bytes.has_dummy_name(ida_bytes.get_flags(ea)) and raw != f"ext_{ea:x}":
            out[a] = raw
    return {"data": out}


def stubs() -> dict[int, list[int]]:
    """The stubs (thunks) here by the address they jump to: a thinned
    kext's calls into the kernel go through them."""
    out: dict[int, list[int]] = {}
    for f in ida.functions():
        if (t := ida.thunk_target(f)) is not None:
            out.setdefault(t, []).append(f)
    return out


def others(ea: int) -> list[int]:
    """The other addresses the symbol at `ea` has here. An import is the
    symbol its pointer is bound to and each stub that jumps through the
    pointer: code calls either, and a name is one's alone (`puts` and
    `.puts` in an ELF, `__imp__puts` and `_puts` in a Mach-O). A function
    an ELF library exports has a stub too, which the library itself calls,
    so that another may take its place (`tbl` and `.tbl`)."""
    if ida.func_start(ea) == ea:
        t = ida.thunk_target(ea)
        if t is None:
            return stubs_of(ea)
        si = ida.seg(t)
        if si is None or not (_is_stub(ea, t) if ida.is_extern(si) else own_target(ea) == t):
            return []
        return [t, *(s for s in stubs_of(t) if s != ea)]
    si = ida.seg(ea)
    return stubs_of(ea) if si is not None and ida.is_extern(si) else []


def own_target(f: int | None) -> int | None:
    """The function of this image a linker's stub `f` jumps to: `tbl` of
    `.tbl`. None: `f` is no such stub."""
    if f is None or ida.func_start(f) != f or not _in_stubs(f):
        return None
    t = ida.thunk_target(f)
    return t if t is not None and ida.func_start(t) == t and not ida.is_extern(ida.seg(t)) else None


def share_type(f: int, given: bool = False) -> None:
    """Give the prototype of `f` to its stubs: Hex-Rays takes a stub's from
    the first call it sees, whatever the function's is. Called for each
    function decompiled: its stubs are found from what refers to it. An
    import's when a person gave it one (`given`): IDA has marked its stub's,
    from a type library, as given too."""
    si = ida.seg(f)
    if si is None or ida.is_extern(si) != given or ida.thunk_target(f) is not None:
        return
    stubs = stubs_of(f)
    t, had = ida_typeinf.tinfo_t(), ida_typeinf.tinfo_t()
    if not stubs or not ida_nalt.get_tinfo(t, f) or not t.is_func():
        return
    for s in stubs:
        if (given or not ida_nalt.is_userti(s)) and not (ida_nalt.get_tinfo(had, s) and had.equals_to(t)):
            ida_typeinf.apply_tinfo(s, t, ida_typeinf.TINFO_DEFINITE if given else ida_typeinf.TINFO_GUESSED)


_GOT = re.compile(r"(?:^|[.:_])(?:auth_)?got(?:$|\.)")  # `.got.plt`, `__auth_got`


def cells(ea: int) -> list[int]:
    """The linker's pointers to the symbol at `ea` (`g_table_ptr`, in a
    global offset table): code that may run at any address, or that
    another library may give another variable, gets it from there."""
    out = set()
    for x in ida.refs_to(ea, ida_xref.XREF_DATA):
        si = ida.seg(x.frm)
        if si is not None and _GOT.search(si.get_name() or ""):
            out.add(x.frm)
    return sorted(out)


_STUBS = re.compile(r"(?:^|[.:_])(?:plt|(?:auth_|symbol_)?stubs)", re.IGNORECASE)  # `.plt.sec`, `__auth_stubs`


def _is_stub(f: int, t: int) -> bool:
    """The thunk `f` is the import `t`'s stub: a linker's section of them
    holds it, or it has the import's name. One with a name of its own (a
    method that only calls its base's) is the program's."""
    return _in_stubs(f) or _ida_named(f) or _symbol(f) == _symbol(t)


def imported(f: int) -> int | None:
    """The import the function `f` is a stub of (None: it is none)."""
    t = ida.thunk_target(f)
    if t is None or ida.foreign(t) or not ida.is_extern(ida.seg(t)) or not _is_stub(f, t):
        return None
    return t


def _in_stubs(f: int) -> bool:
    si = ida.seg(f)
    return si is not None and bool(_STUBS.search(si.get_name() or ""))


def _symbol(ea: int) -> str:
    """The symbol in a name of an import's or its stub's: `puts` of
    `__imp__puts`, `_puts` and `.puts_0`."""
    return names.undeduplicated(names.raw(ea) or "").removeprefix("__imp_").lstrip("._")


def stubs_of(t: int) -> list[int]:
    """The stubs of the symbol at `t`, an import or a function of this
    image: those that refer to it, or to a pointer holding it. A thunk of
    this image's own to its own function (`j_free`, whose address the
    program takes) is no stub: it is one of the function's users."""
    out = set()
    for x in ida.refs_to(t):
        if x.iscode and x.type in (ida_xref.fl_CF, ida_xref.fl_CN):
            continue  # a stub jumps
        f = ida.func_start(x.frm)
        out.update([f] if f is not None else [ida.func_start(y.frm) for y in ida.refs_to(x.frm)])
    mine = not ida.is_extern(ida.seg(t))
    return sorted(
        f
        for f in out
        if f is not None and ida.thunk_target(f) == t and (own_target(f) == t if mine else _is_stub(f, t))
    )


def theirs(given: list[dict]) -> list[int]:
    """The addresses here whose name one of `given` ({address: name}, of
    another image each) has too, so it is that image's whoever gave it,
    and the stubs that jump to one and have its name as the C prints it:
    those nothing recorded so."""
    same = lambda ea, name: names.undeduplicated(names.raw(ea) or "") == names.undeduplicated(name)  # noqa: E731
    out = [ea for ea in _unrecorded() if any((n := g.get(fmt.addr(ea))) and same(ea, n) for g in given)]
    sure = set(out)
    for t, ss in stubs().items():
        if ida.foreign(t) and (t in sure or origin.is_copied(t, origin.crc(names.raw(t) or ""))):
            printed = _printed(t)
            out += [s for s in ss if same(s, printed) and not origin.is_copied(s, origin.crc(names.raw(s) or ""))]
    return out


def from_library(ea: int, t: ida_typeinf.tinfo_t) -> bool:
    """`t` is the prototype IDA's type libraries have for the symbol at
    `ea`, another image's: IDA gave it by the name (`__fastcall`, which it
    may add, aside)."""
    plain = lambda t: str(t).replace("__fastcall", "").replace(" ", "")  # noqa: E731
    symbol = names.undeduplicated(names.raw(ea) or "")
    for n in (symbol, f"_{symbol}"):  # a stub's has no underscore
        if known := ida_typeinf.get_named_type(None, n, ida_typeinf.NTF_SYMU):
            lib = ida_typeinf.tinfo_t()
            return lib.deserialize(None, known[1], known[2], known[3]) and plain(lib) == plain(t)
    return False


def _confirm(given: dict) -> int:
    """What `given` names here is the other image's: recorded so, how many
    were not."""
    eas = theirs([given])
    for ea in eas:
        origin.copied(ea)
    return len(eas)


def _ida_named(ea: int) -> bool:
    """IDA made the name at `ea`: `sub_…`, or a thunk's `j_…` (which it
    flags as a user's)."""
    f = ida_bytes.get_flags(ea)
    return not ida_bytes.has_user_name(f) or ida_bytes.has_dummy_name(f) or names.raw(ea).startswith("j_")


@command("sym_copy")
def sym_copy(args: dict) -> dict:
    """`names` {address: name} on this database's `ext_…` addresses; then
    each stub IDA named (`sub_…`, `j_…`) that jumps to a named address of
    another image gets its name as the C prints it (`IOLog` for `_IOLog`,
    `_ZN…` for `__ZN…`): the symbol itself may be held already, by an
    import the thinning left unbound, and IDA's `_0` after a C name shows
    in the C. One undo takes it all back."""
    from .edit import point

    names_given = args.get("names") or {}
    wanted = unnamed()
    todo = [(ea, raw) for ea in wanted if (raw := names_given.get(fmt.addr(ea)))]
    jumping = {t: [s for s in ss if _ida_named(s)] for t, ss in stubs().items() if ida.foreign(t)}
    user = ida_bytes.has_user_name
    if names_given or any(jumping.values()):
        point(f"sym copy {args.get('from', 'OTHER')}")
    flags = ida_name.SN_NOCHECK | ida_name.SN_NOWARN | ida_name.SN_FORCE
    stubbed = []
    with origin.watching():  # the prototypes IDA gives by name
        named = [ea for ea, raw in todo if ida_name.set_name(ea, raw, flags)]
        for t, ss in jumping.items():
            if not user(ida_bytes.get_flags(t)):
                continue
            printed = _printed(t)
            stubbed += [
                s
                for s in ss
                if ida_name.set_name(s, printed, ida_name.SN_NOCHECK | ida_name.SN_NOWARN)
                or ida_name.set_name(s, printed, flags)
            ]
    for ea in (*named, *stubbed):
        origin.copied(ea)
    confirmed = _confirm(names_given)
    named = len(named)
    if named < len(wanted):
        ctx.note(
            f"{args.get('from', 'OTHER')} names {named} of the {len(wanted)} addresses this database uses in other "
            "images: the others stay ext_… (a kext it does not load, code it has no name for)"
        )
    return {
        "data": {
            "named": named,
            "stubs": len(stubbed),
            "addresses": len(wanted),
            "confirmed": confirmed,
            "from": args.get("from"),
        }
    }


def _printed(ea: int) -> str:
    """The name at `ea` as the C prints it: `IOLog` for `_IOLog_0`."""
    raw = names.undeduplicated(names.raw(ea))
    return raw[1:] if raw.startswith("_") else raw
