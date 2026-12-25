"""References: `xref to`, `xref from`. Ordinary flow from one instruction
to the next is left out.

Virtual calls count as calls: a call whose arm64e discriminator names the
method (cxx/) is a reference to every implementation it may reach (the
recovery passes add them to the database; rda shows them either way), its
row naming the `slot`, the `disc` and the `method`. `xref from` shows a
call that reaches none here, or more than cxx.model.MAX_TARGETS, as one
row without `to` (`targets`: how many). A call through a slot
holding the function that no discriminator settles (none, or one naming no
method known here) is a row with `maybe`. `xref to Class::method` for a
method no function is named for (pure virtual) lists the calls of it.

An import has two addresses here, or more: the symbol its pointer is
bound to, and each stub jumping through it. `xref to` either lists what
refers to any (`via`: which, when not the one asked for).

Data: also the accesses whose address the code computes from a global
below (addrs.py), as rows with `size`, `expr` (`base + off +
stride*k`) and `k`; `xref to 'G[0x2D*$k + 0x50]'`, those to a field of
every element of a table; `xref to '*($p + 0x280)'`, those at an offset
from any pointer (`base`: where it came from). `all`: any index, every
function."""

import bisect
import re
from typing import NamedTuple

import ida_allins
import ida_bytes
import ida_idp
import ida_name
import ida_ua
import ida_xref

from . import addrs, ctx, derefs, err, fmt, ida, imports, lang, names, target
from .registry import command

_TYPES = {
    ida_xref.fl_CF: "call",
    ida_xref.fl_CN: "call",
    ida_xref.fl_JF: "jump",
    ida_xref.fl_JN: "jump",
    ida_xref.dr_O: "offset",
    ida_xref.dr_W: "write",
    ida_xref.dr_R: "read",
    ida_xref.dr_T: "text",
    ida_xref.dr_I: "info",
    ida_xref.dr_S: "symbolic",
}


_CODE = (ida_xref.fl_CF, ida_xref.fl_CN, ida_xref.fl_JF, ida_xref.fl_JN)


class Via(NamedTuple):
    """A reference to a symbol through another of its addresses: its stub,
    or the pointer to it in a global offset table."""

    name: str


class Part(NamedTuple):
    """A reference to a place in the variable asked for."""

    expr: str


_VTABLE_PLUS = re.compile(r"::vtable\s*\+\s*(0x[0-9A-Fa-f]+|\d+)\s*$")


def _slots(items: list, ea: int) -> list:
    """A reference from a vtable IDA typed (`ApplePMGR_vtbl`) comes from
    its address point, whatever slot holds `ea`: from each such slot
    instead."""
    w = ida.width()
    out = []
    for frm, ty, c in items:
        data = not ida_bytes.is_code(ida_bytes.get_flags(frm))  # a slot is data: an instruction is none
        v = names.vtable_of(frm) if data and ida.word(frm) != ea and names.vtable_slot(frm) is not None else None
        cells = [a for a in range(v[1], v[2], w) if ida.word(a) == ea] if v is not None else []
        out += [(a, ty, c) for a in cells] or [(frm, ty, c)]
    return out


def kind(t: int) -> str:
    return _TYPES.get(t & ida_xref.XREF_MASK, str(t))


def in_vtable(ea: int) -> bool:
    """Some vtable slot holds `ea` (the pointer pass made it a reference)."""
    for x in ida.refs_to(ea, ida_xref.XREF_DATA):
        if names.vtable_slot(x.frm) is not None:
            return True
    return False


def virtual_fields(m, s, decl) -> dict:
    """A virtual call's fields: the qualified call's vtable, the slot, the
    discriminator, the method (or `maybe`)."""
    return {
        "vtable": m.vtable_name(s.vtable) if s.vtable is not None else None,
        "slot": fmt.hx(s.slot),
        "disc": fmt.hx(s.disc) if s.disc is not None else None,
        "method": decl.method if decl is not None else None,
        "maybe": decl is None and s.vtable is None and m.signed(s) is None,
    }


def site_row(m, s, decl) -> dict:
    f = ida.func_start(s.call)
    return {
        "from": fmt.addr(s.call),
        "image": ida.image(s.call),
        "function": names.qualified(f) if f is not None else None,
        "loc": names.loc(s.call),
        "kind": "jump" if s.jump else "call",
        **virtual_fields(m, s, decl),
    }


def notes(calls, what: str) -> None:
    """What `calls` left out or could not settle."""
    n = sum(calls.dropped.values())
    cls, _, member = what.rpartition("::")
    if calls.guessed:  # a class no vtable here shows, named by the user
        ctx.note(
            f"{cls} is no class here: these are the calls whose PAC discriminator is {what}'s "
            f"({n} more through the same slots name other methods)"
            if calls.calls
            else f"no call has the PAC discriminator of {what}: {cls} is no class here, and the {n} "
            f"call{'s' if n != 1 else ''} through the slots holding a {member} name other methods"
        )
        return
    if n:
        ctx.note(
            f"{n} call{'s' if n > 1 else ''} through the same slot left out: "
            f"{'their' if n > 1 else 'its'} PAC discriminator names another method"
        )
    tries = f" (`rda xref to BASE::{member}` tries one)" if member.isidentifier() else ""
    for slot, count in sorted(calls.unnamed.items()):
        ctx.note(
            f"no call through slot {fmt.hx(slot)} has a discriminator of {what}: "
            f"{'the call' if count == 1 else f'the {count} calls'} there (maybe) call another method, "
            f"unless it was first declared in another image or in a base this database shows no trace of{tries}"
        )
    maybes = sum(1 for c in calls.calls if c.decl is None and c.site.vtable is None and c.site.disc is None)
    if maybes:
        ctx.note(
            f"{maybes} virtual call{'s' if maybes > 1 else ''} (maybe) through its slot: no discriminator says which method"
        )


def elsewhere(what: list[str], held: bool = True) -> None:
    """The note for virtual methods no call here reaches: another image's
    calls are in its database. `held`: functions a vtable holds."""
    shown = ", ".join(what[:3]) + (f" and {len(what) - 3} more" if len(what) > 3 else "")
    ctx.note(
        f"no call here reaches {shown}"
        + (f", but a vtable holds {'them' if len(what) > 1 else 'it'}" if held else "")
        + f"; a call from another image is in that image's database: `rda xref to {fmt.word(what[0])} --in OTHER`"
    )


def _refs_to(ea: int) -> list[tuple[int, int]]:
    """(from, type) of every reference to `ea` but ordinary flow."""
    out = []
    for x in ida.refs_to(ea):
        out.append((x.frm, x.type))
    return out


def _by_pointer(ea: int, items: list, stubs: set) -> list:
    """The code that loads the address `ea` from the linker's pointer to it
    (imports.cells), as `items`: a call or a jump through the pointer, else
    the address taken. Not what `items` has (a call right after the load
    too), nor the symbol's `stubs`."""
    have = {it[0] for it in items}
    calls = sorted(frm for frm, ty, _ in items if ty is not None and ty & ida_xref.XREF_MASK in _CODE)
    out = []
    for cell in imports.cells(ea):
        via = Via(names.loc(cell))
        for frm, ty in _refs_to(cell):
            insn = ida_ua.insn_t()
            if ty & ida_xref.XREF_MASK != ida_xref.dr_R or frm in have or not ida_ua.decode_insn(insn, frm):
                continue
            f = ida.func_start(frm)
            i = bisect.bisect_right(calls, frm)
            if f in stubs or i < len(calls) and calls[i] - frm <= _LOADED and ida.func_start(calls[i]) == f:
                continue
            jump = insn.get_canon_feature() & ida_idp.CF_JUMP
            ty = ida_xref.fl_CN if ida_idp.is_call_insn(insn) else ida_xref.fl_JN if jump else ida_xref.dr_O
            have.add(frm)
            out.append((frm, ty, via))
    return out


_LOADED = 16  # bytes from the load of a pointer to the call through it


def _halves(items: list) -> set[int]:
    """The arm64 ADRPs whose reference to the target is the first half of
    an access or an address the next instructions complete (`ADRP X8,
    g@PAGE` then `LDR W0, [X8,#g@PAGEOFF]` or `ADD X8, X8, #g@PAGEOFF`, which
    IDA merges only for an address in the database): that row stands for
    both. An address taken (`ADRL`, an ADRP whose register goes elsewhere)
    keeps its row."""
    if ida_idp.ph_get_id() != ida_idp.PLFM_ARM:
        return set()
    near = sorted(frm for frm, ty, _ in items if ty is not None)
    out = set()
    for frm, ty, _ in items:
        if ty is None or ty & ida_xref.XREF_MASK != ida_xref.dr_O:
            continue
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, frm) or insn.itype != ida_allins.ARM_adrp:
            continue
        reg, f = insn.ops[0].reg, ida.func_start(frm)
        for b in near[bisect.bisect_right(near, frm) : bisect.bisect_right(near, frm + 64)]:
            use = ida_ua.insn_t()
            if ida.func_start(b) == f and ida_ua.decode_insn(use, b) and _completes(use, reg):
                out.add(frm)
                break
    return out


def _completes(use, reg: int) -> bool:
    """`use` adds the low bits to the page in `reg`: a load or a store
    through it, or an `ADD` of it."""
    if use.itype == ida_allins.ARM_add:
        return use.ops[1].type == ida_ua.o_reg and use.ops[1].reg == reg
    return any(op.type in (ida_ua.o_displ, ida_ua.o_phrase) and op.reg == reg for op in use.ops)


_NEAR = 32  # how far below data nothing refers to the nearest address something does is named (an LDP Q's reach)
_HOW = {"read": "read", "write": "written", "offset": "taken"}


def near_below(ea: int) -> str | None:
    """For data at `ea` nothing refers to: the nearest address in the
    _NEAR bytes below that something reads, writes or takes, and where
    (`010835d4, 4 bytes below, is read at pmp_main+0x68`), since code
    stepping a register from it (a post-index, a loop, a copy) reaches
    `ea` with no reference of its own; None when there is none."""
    head = ida_bytes.get_item_head(ea) if ida.mapped(ea) else None
    if head is None or ida_bytes.is_code(ida_bytes.get_flags(head)) or ida.is_extern(ida.seg(ea)):
        return None
    for a in range(ea - 1, max(0, ea - _NEAR) - 1, -1):
        items = [(frm, ty, None) for frm, ty in _refs_to(a) if ty & ida_xref.XREF_MASK not in _CODE]
        if not items:
            continue
        halves = _halves(items)
        items = sorted(  # an access first, then an address taken; an ADRP's whole pair as one
            (it for it in items if it[0] not in halves),
            key=lambda it: (it[1] & ida_xref.XREF_MASK not in (ida_xref.dr_R, ida_xref.dr_W), it[0]),
        )
        frm, ty, _ = items[0]
        more = f" (and {len(items) - 1} more)" if len(items) > 1 else ""
        what = "the start of the item holding it" if a == head else f"{ea - a} byte{'s' if ea - a > 1 else ''} below"
        return (
            f"{fmt.addr(a)}, {what}, is {_HOW.get(kind(ty), kind(ty))} at {names.loc(frm)}{more}: a register "
            f"stepped from there (a post-index, a loop) may reach {fmt.addr(ea)} with no reference "
            f"(`rda xref to {fmt.addr(a)}`)"
        )
    return None


def addressed(ea: int) -> list[int]:
    """The instructions that read, write or take the address `ea` in two
    halves, which no operand holds whole; each pair's second."""
    items = [(frm, ty, None) for frm, ty in _refs_to(ea) if ty & ida_xref.XREF_MASK not in _CODE]
    halves = _halves(items)
    return [frm for frm, _, _ in items if frm not in halves and ida_bytes.is_code(ida_bytes.get_flags(frm))]


def _ref_row(frm: int, t: int) -> dict:
    f = ida.func_start(frm)
    slot = names.vtable_slot(frm) if f is None else None
    return {
        "from": fmt.addr(frm),
        "image": ida.image(frm),
        "function": names.qualified(f) if f is not None else None,
        "loc": names.loc(frm),
        "kind": kind(t),
        "vtable": slot[0] if slot else None,
        "slot": fmt.hx(slot[1]) if slot else None,
    }


@command("find_calls")
def find_calls(args: dict) -> dict:
    """`xref to`'s calls alone; with `args`, each call's arguments
    (callargs)."""
    return xref_to({**args, "calls": True})


@command("xref_to")
def xref_to(args: dict) -> dict:
    from . import cxx

    t = args["target"]
    calls_only = bool(args.get("calls"))  # find calls: the call sites, no data references
    if not calls_only and (of := target.in_undefined(t)):
        return _field_of_every(t, sum(of), 1, 0, of[1], args)
    ea = target.lookup(t)
    if ea is None and (found := lang.named(t)) is not None:  # a selector: its message sends
        return _reply([(c.ea, None, c) for c in found.calls], args, None, None, found.what)
    if ea is None and derefs.wanted(t):  # memory through a global pointer: *(g_pb_block + 0x7a8)
        root, steps, strides, size, table = derefs.parse(t)
        if calls_only:
            raise err.bad_args(f"{t} is memory: it is read and written, not called", f"`rda xref to {fmt.word(t)}`")
        if root == derefs.ANY:
            return _through_pointers(t, steps, size, args)
        if strides:
            return _field_of_every(t, root, size, strides[0], root - table, args)
        if steps:
            return derefs.xref_to((root, steps), args)
        if root != table and ida.is_extern(ida.seg(table)):
            return _field_of_every(t, root, size, 0, root - table, args)
        ea = root  # a global itself (&g + 8): IDA's references
    if ea is None and "." in t:  # a structure's member: AGXAccelerator.fw
        from . import fields

        spec = fields.parse(t)
        if spec is not None and calls_only:
            raise err.bad_args(f"{t} is a member: it is read and written, not called", f"`rda xref to {fmt.word(t)}`")
        if spec is not None:
            return fields.xref_to(spec, args)
    if ea is None:
        calls = cxx.current().method_calls(t.strip()) if "::" in t else None
        if calls is not None:
            notes(calls, t.strip())
            if not calls.calls and not calls.guessed:
                elsewhere([t.strip()], held=False)
            return _reply([(c.site.call, None, c) for c in calls.calls], args, cxx.current(), None, t.strip())
        ea = target.resolve(t)
    if not ida.mapped(ea):  # IDA keeps what the code says of an address no segment maps
        if not _refs_to(ea):
            target.must_map(ea, t)
        ctx.note(
            f"{fmt.addr(ea)} is not in the database: these are the references IDA read from the code, "
            "without the accesses computed from an address near it"
        )
    computed = None
    if not calls_only and addrs.wanted(ea):
        computed = addrs.hits(ea, addrs.width(ea), 0, args)
        if isinstance(computed, dict):
            return computed  # a slice: the functions are being read
    # (from, xref type or None, virtual call or None); rows only for the page
    items = _slots([(frm, ty, None) for frm, ty in _refs_to(ea)], ea)
    room = ida.room(ea)
    if room and room[0] == ea:  # another file's variable, whole: IDA's references to one elsewhere are too
        items += [(frm, ty, Part(names.loc(a))) for a in range(ea + 1, room[1]) for frm, ty in _refs_to(a)]
    halves = _halves(items)
    items = [it for it in items if it[0] not in halves]
    if not args.get("all"):
        items = [it for it in lang.leave_out(items, ea) if not ida.in_loader_table(it[0])]  # lang: Go's tables
    if computed is not None:
        found, over, out, _ = computed
        known = {frm for frm, ty, _ in items if ty & ida_xref.XREF_MASK in (ida_xref.dr_R, ida_xref.dr_W)}
        items += [(h.ea, None, h) for h in found if h.ea not in known]
        addrs.note_over(over, names.loc(ea))
        addrs.note_out(out, names.loc(ea))
    calls = None
    if ida.func_start(ea) == ea and in_vtable(ea):
        calls = cxx.current().function_calls(ea)
    else:
        m0 = cxx.current() if names.vtable_slot(ea) is not None else None
        if m0 is not None and ea in m0.cells:
            calls = m0.slot_calls(ea)
    same = imports.others(ea)  # the symbol's other addresses here: what goes through its stub, or straight to it
    if same:
        stubs = {a for a in (ea, *same) if ida.thunk_target(a) is not None}  # not the function: it may call itself
        items = [it for it in items if ida.func_start(it[0]) not in stubs]
        at_import = ida.func_start(ea) != ea
        for o in same:
            via = Via(names.loc(o))
            items += [
                (frm, ty, via)
                for frm, ty in _refs_to(o)
                if ida.func_start(frm) not in stubs and (at_import or ty & ida_xref.XREF_MASK in _CODE)
            ]
    items += _by_pointer(ea, items, {a for a in (ea, *same) if ida.thunk_target(a) is not None})
    if more := lang.calls(ea, note=True):  # an Objective-C method: the sends of its selector
        have = {it[0] for it in items}
        items += [(c.ea, None, c) for c in more if c.ea not in have]
    m = None
    callee = next((f for f in (ea, *same) if ida.func_start(f) == f), None)  # an import's: its stub
    if callee is None and names.vtable_slot(ea) is not None:  # a slot: the function it holds
        held = ida.word(ea)
        callee = held if ida.func_start(held) == held else None
    if calls is not None:
        m = cxx.current()
        at = {frm: i for i, (frm, _, _) in enumerate(items)}
        for c in calls.calls:
            i = at.get(c.site.call)
            if i is not None:  # a reference the recovery passes added
                items[i] = (items[i][0], items[i][1], c)
            else:
                items.append((c.site.call, None, c))
        what = names.distinct(callee) if callee is not None else None
        notes(calls, names.unclone(what) if what else names.loc(ea))

    cell = names.vtable_slot(ea)
    held = ida.word(ea) if cell is not None else None
    held = names.distinct(held) if held is not None and ida.func_start(held) == held else None
    if cell is not None and _VTABLE_PLUS.search(t):
        sym, point, _ = names.vtable_of(ea)
        if point != sym:  # the symbol's offset is more than the slot's
            ctx.note(
                f"{t.strip()} is slot {fmt.hx(cell[1])}{f' ({held})' if held else ''}: a slot counts from the "
                f"address point, {fmt.hx(point - sym)} past the symbol"
            )
    if not items and cell is not None:
        ctx.note(
            f"no call through {cell[0]}'s slot {fmt.hx(cell[1])}"
            + (f" ({held})" if held else "")
            + " in this database, and nothing refers to the slot itself"
            + (f": `rda xref to {fmt.word(held)} --in OTHER` looks in another image's database" if held else "")
        )
    elif (
        calls is not None
        and not calls.calls
        and not any(ty is not None and (ty & ida_xref.XREF_MASK) in _CODE for _, ty, _ in items)
    ):
        elsewhere([t.strip()])
    if calls_only:
        items = [it for it in items if it[1] is None or (it[1] & ida_xref.XREF_MASK) in _CODE]
    elif not items and calls is None and callee is None and cell is None and (near := near_below(ea)):
        ctx.note(f"nothing refers to {fmt.addr(ea)}, but {near}")
    return _reply(items, args, m, callee, names.qualified(callee) if callee is not None else names.loc(ea))


def _reply(items: list, args: dict, m, callee: int | None, what: str) -> dict:
    """Rows of `items` (from, xref type or None, virtual call or None), in
    address order, made only for the page; `-f 'function ~ X'` keeps the
    references from those functions alone (the CLI filters them too). With
    `args` (find calls), each call's arguments: the page's calls' functions
    decompiled first, a slice at a time."""
    if args.get("function"):
        want = str(args["function"]).lower()
        items = [it for it in items if want in _function_name(it[0]).lower()]
    items.sort(key=lambda it: it[0])

    def key(it):
        return names.loc(it[0])

    fd = None
    if args.get("args"):
        from . import callargs

        sites = [it[0] for it in fmt.page(items, args, key)]
        going = callargs.prepare(sites, callee, not args.get("decompiling"))
        if going is not None:
            return {"continue": {"decompiling": True}, "progress": going}
        fd = callargs.prototype(callee)
        callargs.notes(sites, fd, what)

    def make(item) -> dict:
        frm, ty, c = item
        if isinstance(c, addrs.Hit):
            return c.row()
        if isinstance(c, lang.Call):
            r = c.row()
        elif ty is None:
            r = site_row(m, c.site, c.decl)
        else:
            r = _ref_row(frm, ty)
            if isinstance(c, Via):
                r["via"] = c.name
            elif isinstance(c, Part):
                r["expr"] = c.expr
            elif c is not None:
                r.update(virtual_fields(m, c.site, c.decl))
        if args.get("args"):
            from . import callargs

            r.update(callargs.fields(frm, fd))
        return fmt.row(r)

    return fmt.rows(items, args, field="loc", key=key, make=make)


def _readable(t: str, else_: str) -> None:
    if addrs.reader() is None:
        raise err.Err(
            "no_decompiler",
            f"{t} is read from Hex-Rays' microcode, and there is no decompiler for this processor",
            else_,
        )


def _field_of_every(t: str, root: int, size: int, period: int, field: int, args: dict) -> dict:
    """`xref to 'G[0x2D*$k + 0x50]'`: the accesses to that field of any
    element, `k` the element when the access names one. Without a `period`,
    to `field` bytes into an object file's undefined symbol."""
    _readable(t, f"`rda xref to {fmt.word(t.replace('$k', '0'))}`")
    got = addrs.hits(root, size, period, args, field)
    if isinstance(got, dict):
        return got
    found, over, out, views = got
    addrs.note_over(over, t)
    addrs.note_out(out, t)
    if period:
        addrs.note_over(
            views, t, f"in steps of another size than {period:#x} (the table's words one by one, most likely)"
        )
    found.sort(key=lambda h: h.ea)
    return fmt.rows(found, args, field="loc", key=lambda h: names.loc(h.ea), make=lambda h: h.row())


def _through_pointers(t: str, steps: tuple, size: int, args: dict) -> dict:
    """`xref to '*($p + 0x280)'`: the accesses at that offset from any
    pointer, in every function's instructions."""
    if len(steps) != 1:
        raise err.bad_args(f"{t}: `$p` takes one offset, as `*($p + 0x280)`")
    _readable(t, "`rda find const OFFSET -f 'kind = displacement'`")
    got = addrs.through(steps[0], size, args)
    if isinstance(got, dict):
        return got
    found, over, fills, slots = got
    addrs.note_over(over, t, "only through an index (an array in a structure, most likely)")
    addrs.note_over(
        fills, t, "only inside what a memset, bzero, memcpy or memmove from a lower offset covers (any structure's)"
    )
    addrs.note_over(slots, t, "through a signed pointer (a vtable's slot, most likely)")
    found.sort(key=lambda h: h.ea)
    return fmt.rows(found, args, field="loc", key=lambda h: names.loc(h.ea), make=lambda h: h.row())


def _function_name(ea: int) -> str:
    f = ida.func_start(ea)
    return (names.qualified(f) or "") if f is not None else ""


@command("xref_keys")
def xref_keys(args: dict) -> dict:
    """What `xref to TARGET --in OTHER` looks for in OTHER (`xref_in`): the
    target's address and name, its first bytes, whether it is a stand-in
    for another image's (an import, an EXTERN_CALLS address), and for a
    virtual method what another image's calls of it carry
    (cxx.Model.keys)."""
    from . import cxx

    t = args["target"].strip()
    ea = target.lookup(t)
    if ea is None and derefs.wanted(t):
        root, steps, strides, _, _ = derefs.parse(t)
        if steps or strides or root == derefs.ANY:
            raise err.bad_args(
                f"{t}: --in OTHER looks for a function, a method or an address there", f"`rda xref to {fmt.word(t)}`"
            )
        ea = root
    if ea is None and "::" in t and (keys := cxx.current().keys(None, t)) is not None:
        return {"data": {"what": t, "virtual": keys}}  # a method no function has: its calls
    if ea is None:
        ea = target.resolve(t)
    target.must_map(ea, t)
    if names.vtable_slot(ea) is not None and ida.func_start(held := ida.word(ea)) == held:
        ea = held  # a slot: the function it holds
    si = ida.seg(ea)
    stub = si.get_name() == ida.EXTERN_CALLS  # another image's address: a kernelcache's kexts call one another so
    imported = not stub and ida.is_extern(si)  # an import's address is the loader's: its name alone
    f = ida.func_start(ea) == ea
    if f:
        n = next((e for s, e in ida.chunks(ea) if s == ea), ea + 16) - ea
    else:
        n = ida_bytes.get_item_size(ea)
    return {
        "data": {
            "what": names.qualified(ea) if f and names.qualified(ea) else names.loc(ea),
            "address": None if imported else ea,
            "name": names.raw(ea) if names.has_symbol(ea) else None,
            "bytes": None if stub or imported else (ida_bytes.get_bytes(ea, min(n, 16)) or b"").hex() or None,
            "foreign": stub or imported,
            "virtual": cxx.current().keys(ea) if f and in_vtable(ea) else None,
        }
    }


@command("xref_in")
def xref_in(args: dict) -> dict:
    """`xref to TARGET --in OTHER`, run in OTHER with what `xref_keys`
    found in the target's database: the references to it as `xref to`
    lists them. By its address where this image calls another's
    (EXTERN_CALLS: a kernelcache's kexts) or holds the same code or
    variable (a kernelcache's database, the target's kext in it); by its
    name where this image imports it; and the virtual calls of it
    (cxx.Model.calls_of)."""
    from . import cxx

    keys, db = args["keys"], args.get("db") or "OTHER"
    what = keys["what"]
    places = []
    if keys.get("address") is not None and _same(keys["address"], keys, by_name=False):
        places.append(keys["address"])
    if keys.get("name"):
        g = ida_name.get_name_ea(ida.BADADDR, keys["name"])
        if g != ida.BADADDR and g not in places and _same(g, keys, by_name=True):
            places.append(g)
    items = [(frm, ty, None) for p in places for frm, ty in _refs_to(p)]
    halves = _halves(items)
    items = [it for it in items if it[0] not in halves]
    m, v = None, keys.get("virtual")
    if v is not None:
        m = cxx.current()
        calls, plain, alike = m.calls_of(v)
        at = {frm: i for i, (frm, _, _) in enumerate(items)}
        for c in calls.calls:
            i = at.get(c.site.call)
            if i is not None:  # a reference this database's recovery passes added
                items[i] = (items[i][0], items[i][1], c)
            else:
                items.append((c.site.call, None, c))
        _notes_in(calls, plain, alike, v["class"], db)
    if not items:
        why = []
        slots = sorted({slot for slot, _, _ in v["slots"]}) if v is not None else []
        if slots and not m.through(slots):
            why.append(f"no virtual call goes through slot {', '.join(map(fmt.hx, slots))}")
        if not places:
            why.append("nothing there has its address" + (" or its name" if keys.get("name") else ""))
        ctx.note(f"nothing in {db} calls or refers to {what}" + (": " + "; ".join(why) if why else ""))
    return _reply(items, args, m, None, what)


def _same(ea: int, keys: dict, by_name: bool) -> bool:
    """`ea` here is the target `keys` describes: by address, a stand-in for
    another image's this image calls (EXTERN_CALLS); by name, an import;
    either way, the same code or variable (this database holds the
    target's image too), or the one the target stands in for there."""
    si = ida.seg(ea)
    if si is None or not ida.mapped(ea):
        return False
    if si.get_name() == ida.EXTERN_CALLS:
        return not by_name
    if ida.is_extern(si):
        return by_name
    if keys.get("foreign"):
        return True
    b = keys.get("bytes")
    if b and ida_bytes.get_bytes(ea, len(b) // 2) == bytes.fromhex(b):
        return True
    return not by_name and keys.get("name") is not None and names.raw(ea) == keys["name"]


def _notes_in(calls, plain: dict[int, int], alike: dict[str, int], cls: str, db: str) -> None:
    """What `xref_in`'s virtual calls left out, or could not settle."""

    def n_calls(n: int) -> str:
        return f"{n} call{'s' if n > 1 else ''}"

    for slot in sorted(calls.dropped.keys() | calls.unnamed.keys()):
        n, unknown = calls.dropped.get(slot, 0) + calls.unnamed.get(slot, 0), calls.unnamed.get(slot, 0)
        ctx.note(
            f"{n_calls(n)} through slot {fmt.hx(slot)} in {db} left out: "
            f"{'their' if n > 1 else 'its'} PAC discriminator names another method"
            + (f" ({'one' if unknown == 1 else unknown} neither database knows)" if unknown else "")
        )
    for method, n in sorted(alike.items()):
        ctx.note(
            f"{n_calls(n)} in {db} call{'' if n > 1 else 's'} {method}: the same name and slot, "
            f"in a class {db} shows is no base of {cls}"
        )
    for slot, n in sorted(plain.items()):
        ctx.note(
            f"{n_calls(n)} through slot {fmt.hx(slot)} in {db} {'have' if n > 1 else 'has'} no PAC discriminator: "
            "across images a slot alone doesn't say whose method a call is"
        )


@command("xref_from")
def xref_from(args: dict) -> dict:
    t = args["target"]
    ea = target.must_map(target.resolve(t), t)
    f = ida.func_start(ea)
    if f == ea:  # a function's entry, by name or address: all of it
        heads = [h for s, e in sorted(ida.chunks(f)) for h in ida.heads(s, e)]
    else:
        heads = [ida_bytes.get_item_head(ea)]

    def gen():
        for h in heads:
            site = _site(h)
            extra = virtual_fields(*site) if site is not None else {}
            seen = set()
            for x in ida.refs_from(h):
                to = x.to
                g = ida.func_start(to)
                same = f is not None and g == f and x.iscode and x.type in (ida_xref.fl_JF, ida_xref.fl_JN)
                if not same:  # a branch inside the function is its control flow
                    seen.add(to)
                    yield _to_row(h, to, kind(x.type), extra if x.iscode else {})
            if site is not None:  # what the call may reach, the recovery passes not run
                m, s, d = site
                targets, n = m.reach(s, d)
                for t in targets:
                    if t not in seen:
                        yield _to_row(h, t, "jump" if s.jump else "call", extra)
                if not targets:  # the method's: in another image, or too many to list
                    yield fmt.row(
                        {"from": fmt.addr(h), "kind": "jump" if s.jump else "call", **extra, "targets": n or None}
                    )

    return fmt.rows(gen(), args, field="loc")


def _to_row(h: int, to: int, k: str, extra: dict) -> dict:
    """A reference from `h`: where it goes (`loc` names it; `function` in
    `xref to` is the side the row comes from, so it isn't here)."""
    g = ida.func_start(to)
    return fmt.row(
        {
            "from": fmt.addr(h),
            "to": fmt.addr(to),
            "image": ida.image(to),
            "loc": names.loc(to),
            "string": ida.string_at(to) if g is None else None,
            "kind": k,
            **extra,
        }
    )


def _site(h: int):
    """(model, site, declaration) when `h` is a virtual call."""
    from . import cxx
    from .code import indirect_call

    if not indirect_call(h):
        return None
    m = cxx.current()
    s = m.site(h)
    return (m, s, m.name(s)) if s is not None else None
