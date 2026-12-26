"""Names from dispatch tables: a stripped driver's handlers are named by
the tables that hold them. IOKit's external methods:

- a user client's `externalMethod` hands
  `IOUserClient2022::dispatchExternalMethod` its table of
  `IOExternalMethodDispatch2022` (0x28 bytes: the handler, the scalar and
  structure sizes it checks, whether it may run async, the entitlement it
  needs) in X3 and their number in X4 (X3 one of several: IOSurface's
  `CSEL`s its restricted table);
- an older one hands its base's `externalMethod` (`IOUserClient`'s, which
  takes an `IOExternalMethodDispatch`: 0x18 bytes, the handler and the
  sizes) the selector's entry in X3: `&table[selector]` (`UMADDL`), or one
  of its own for a selector it compares with (`CMP W1, #0x107`, then a
  branch or a `CSEL`). Each path from the function's start to the call is
  followed, the selector's comparisons on it kept (paths no selector takes
  dropped), to what X3 holds at the call: a table's selectors are those
  below its bound (`CMP W1, #0x35; B.HI`).

Each handler IDA has no name for is named `Class::externalMethod_N` (N its
selector; `_A_B` for one several selectors share, XNU's
`externalMethodDispatched`), its comment saying the table and what the
entries check, and typed as an `IOExternalMethodAction` where it has no
prototype. A table whose class is unknown (the function handing it over
has IDA's name) gets the comments alone."""

from dataclasses import dataclass, field

import ida_allins
import ida_bytes
import ida_funcs
import ida_ida
import ida_idp
import ida_nalt
import ida_name
import ida_offset
import ida_regfinder
import ida_typeinf
import ida_ua
import ida_xref

from .. import fmt, ida, names

ENTRY = 0x28  # sizeof(IOExternalMethodDispatch2022)
LEGACY = 0x18  # sizeof(IOExternalMethodDispatch)
_EXTERNAL = "14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv"
_PATHS, _STEPS = 512, 256  # paths followed through a function, instructions on each
MAX = 8192  # selectors a table is read for, at most (IOUserServer's start at 0x1000)
_ACTION = "int {name}({cls} *target, void *reference, {args} *arguments);"


def _dispatchers() -> list[int]:
    """`IOUserClient2022::dispatchExternalMethod` where this database has
    it: the kernel's function, a kext's stub or its extern item."""
    out = []
    for i in range(ida_name.get_nlist_size()):
        n = ida_name.get_nlist_name(i)
        if "dispatchExternalMethod" in n and "IOExternalMethodDispatch2022" in n:
            out.append(ida_name.get_nlist_ea(i))
    return out


def _calls(callee: int) -> list[int]:
    """The calls and tail jumps to `callee` (a stub's callers too)."""
    out = []
    for x in ida.refs_to(callee, ida_xref.XREF_FAR):
        if x.iscode and x.type in (ida_xref.fl_CN, ida_xref.fl_CF, ida_xref.fl_JN, ida_xref.fl_JF):
            out.append(x.frm)
    return out


def _values(site: int, reg: str, depth: int = 0) -> set[int]:
    """The constants IDA's register tracker finds `reg` may hold at `site`;
    through a `CSEL` it doesn't follow (IOSurface's choice of tables), both
    of its registers'."""
    ri = ida_idp.reg_info_t()
    if not ida_idp.parse_reg_name(ri, reg):
        return set()
    rvi = ida_regfinder.reg_value_info_t()
    if not ida_regfinder.find_reg_value_info(rvi, site, ri.reg):
        return set()
    if rvi.is_num():
        return {rvi[i].val for i in range(len(rvi))}
    sel = _csel(site, ri.reg) if rvi.is_unkinsn() and depth < 2 else None
    if sel is None:
        return set()
    insn, regs = sel
    return set().union(*(_values(insn, r, depth + 1) for r in regs))


def _csel(site: int, reg: int) -> tuple[int, list[str]] | None:
    """The `CSEL reg, Xn, Xm` setting `reg` in the few instructions before
    `site`, and its two registers."""
    f = ida.func_start(site)
    insn = ida_ua.insn_t()
    ea = site
    for _ in range(16):
        ea = ida_bytes.prev_head(ea, f if f is not None else site - 0x40)
        if ea == ida.BADADDR or not ida_ua.decode_insn(insn, ea):
            return None
        if insn.Op1.type == ida_ua.o_reg and insn.Op1.reg == reg:
            if insn.itype != ida_allins.ARM_csel:
                return None
            return ea, [ida_idp.get_reg_name(o.reg, 8) for o in (insn.Op2, insn.Op3)]
    return None


def _class(f: int | None) -> str | None:
    """The class of the method making the call (`AGXUserClient` of
    `AGXUserClient::externalMethod`, `RootDomainUserClient::vf990`); None
    for a function IDA named or one of no class."""
    if f is None or ida_bytes.has_dummy_name(ida_bytes.get_flags(f)):
        return None
    cls, sep, _ = (names.qualified(f) or "").rpartition("::")
    return cls if sep else None


def _selectors(sel: list[int]) -> str:
    """`0–15`, `1, 3–5`."""
    runs: list[list[int]] = []
    for i in sel:
        if runs and i == runs[-1][1] + 1:
            runs[-1][1] = i
        else:
            runs.append([i, i])
    return ", ".join(f"{a}" if a == b else f"{a}–{b}" for a, b in runs)


def _checks(entry: int, legacy: bool = False) -> str:
    """What an entry checks, as its comment says it."""
    sin, ssize, sout, osize = (ida_bytes.get_dword(entry + o) for o in (8, 0xC, 0x10, 0x14))
    asyn = 0 if legacy else ida_bytes.get_byte(entry + 0x18)
    ent = 0 if legacy else ida.word(entry + 0x20)

    def side(scalars: int, size: int) -> str:
        what = []
        if scalars == 0xFFFFFFFF:
            what.append("any scalars")
        elif scalars:
            what.append(f"{scalars} scalar{'s' if scalars != 1 else ''}")
        if size == 0xFFFFFFFF:
            what.append("a structure of any size")
        elif size:
            what.append(f"a {size:#x}-byte structure")
        return " and ".join(what) or "nothing"

    parts = [f"in {side(sin, ssize)}, out {side(sout, osize)}"]
    if asyn:
        parts.append("may run async")
    text = ida.string_at(ent, 120) if ent else None
    if text:
        parts.append(f"entitlement {text!r}")
    return "; ".join(parts)


def _pointers(entry: int, legacy: bool = False) -> None:
    """The entry's handler and entitlement as offsets: `xref to` the
    handler finds its table."""
    for o in (0,) if legacy else (0, 0x20):
        ea = entry + o
        to = ida.word(ea)
        if not to or _refers(ea, to):
            continue
        if not ida_bytes.is_off0(ida_bytes.get_flags(ea)):
            ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, 8)
            ida_bytes.create_qword(ea, 8)
            ida_offset.op_plain_offset(ea, 0, 0)
        if not _refers(ea, to):  # an object file's offset refers to its relocation's symbol (`sym+0x20`)
            ida_xref.add_dref(ea, to, ida_xref.dr_O)


def _refers(ea: int, to: int) -> bool:
    for x in ida.refs_from(ea, ida_xref.XREF_DATA):
        if x.to == to:
            return True
    return False


def _action(cls: str | None) -> ida_typeinf.tinfo_t | None:
    """`IOExternalMethodAction` with the class's `this`, where the types
    are known; `void *` where not."""
    have = ida_typeinf.tinfo_t()
    c = cls if cls and have.get_named_type(None, cls) else "void"
    a = "IOExternalMethodArguments" if have.get_named_type(None, "IOExternalMethodArguments") else "void"
    t = ida_typeinf.tinfo_t()
    if ida_typeinf.parse_decl(t, None, _ACTION.format(name="action", cls=c, args=a), ida_typeinf.PT_SIL) is None:
        return None
    return t


def _handler(ea: int) -> int | None:
    """The function at a table's handler: made if IDA has none."""
    if ea == 0 or ida.seg(ea) is None or not ida.is_code_seg(ida.seg(ea)):
        return None
    f = ida.func_start(ea)
    if f is not None:
        return f if f == ea else None
    if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
        ida_ua.create_insn(ea)
    from .. import annot

    return ea if not annot.removed(ea) and ida_funcs.add_func(ea) else None


def _tables() -> dict[int, tuple[int, int | None]]:
    """Each table handed to `dispatchExternalMethod`: the call, and the
    number of entries when known."""
    out: dict[int, tuple[int, int | None]] = {}
    for d in _dispatchers():
        for site in _calls(d):
            counts = _values(site, "X4")
            count = min(counts.pop(), MAX) if len(counts) == 1 else None
            for table in sorted(_values(site, "X3")):
                if ida.seg(table) is not None and table not in out:
                    out[table] = (site, count)
    return out


@dataclass
class _Held:
    """A table's (or a lone entry's) handlers, each with the selectors
    whose entries hold it, and each selector's entry."""

    what: str  # `IOExternalMethodDispatch2022 table at 0x98`, as the comments say it
    legacy: bool
    handlers: dict[int, list[int]] = field(default_factory=dict)
    entries: dict[int, int] = field(default_factory=dict)

    def add(self, sel: int, entry: int) -> bool:
        h = _handler(ida.word(entry))
        if h is None:
            return False
        _pointers(entry, self.legacy)
        if sel not in self.entries:
            self.entries[sel] = entry
            self.handlers.setdefault(h, []).append(sel)
        return True


def _held(table: int, count: int | None) -> _Held:
    """Each handler of a table, with the selectors whose entries hold it;
    with no count, the entries up to the first holding no function."""
    si = ida.seg(table)
    held = _Held(f"IOExternalMethodDispatch2022 table at {table:#x}", False)
    for i in range(count if count is not None else MAX):
        entry = table + i * ENTRY
        if entry + ENTRY > si.end_ea:
            break
        if not held.add(i, entry) and count is None:
            break
    return held


# -- the older IOExternalMethodDispatch, handed to IOUserClient::externalMethod


def _legacy_calls() -> dict[int, set[int]]:
    """The functions handing a user client's `externalMethod` (the one
    taking an `IOExternalMethodDispatch`) a dispatch, with their calls:
    virtual ones whose discriminator or vtable names it, and calls of a
    function or an import of that name."""
    from .. import cxx

    out: dict[int, set[int]] = {}

    def add(site: int) -> None:
        if (f := ida.func_start(site)) is not None:
            out.setdefault(f, set()).add(site)

    m = cxx.current()
    for s in m.sites:
        d = m.name(s)
        r = m.reached(s) if s.vtable is not None else None
        if (d is not None and _EXTERNAL in d.mangled) or (r is not None and _EXTERNAL in names.raw(r)):
            add(s.call)
    for i in range(ida_name.get_nlist_size()):
        if _EXTERNAL in ida_name.get_nlist_name(i):
            for site in _calls(ida_name.get_nlist_ea(i)):
                add(site)
    return out


_CONDS = {0: "==", 1: "!=", 2: ">=", 3: "<", 8: ">", 9: "<=", 10: ">=", 11: "<", 12: ">", 13: "<="}
_NOT = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}
_FLAGS = {"CMN", "TST", "CCMP", "CCMN", "FCMP", "FCMPE", "ADDS", "SUBS", "ANDS", "BICS", "ADCS", "SBCS", "NEGS"}
_ANY = (
    0,
    None,
    None,
    frozenset(),
)  # the selector's range: low, high (past it), the values it is one of, those it isn't


def _constrain(c: tuple, op: str, k: int) -> tuple | None:
    """The range `c` with `selector op k` too; None when no selector is in it."""
    lo, hi, eq, ne = c
    if op == "==":
        eq = frozenset({k}) if eq is None else eq & {k}
    elif op == "!=":
        ne = ne | {k}
    elif op in ("<", "<="):
        k += op == "<="
        hi = k if hi is None else min(hi, k)
    else:
        k += op == ">"
        lo = max(lo, k)
    if eq is not None:
        eq = frozenset(v for v in eq if lo <= v and (hi is None or v < hi) and v not in ne)
        if not eq:
            return None
    elif hi is not None and lo >= hi:
        return None
    return lo, hi, eq, ne


def _solved(c: tuple) -> list[int] | None:
    """The selectors in range `c`; None when it has no bound."""
    lo, hi, eq, ne = c
    if eq is not None:
        return sorted(eq)
    if hi is None:
        return None
    return [v for v in range(lo, min(hi, lo + MAX)) if v not in ne]


def _paths(f: int, sites: set[int]) -> list[tuple]:
    """What X1 and X3 hold at each of `sites`, on each path to it from
    `f`'s start (at most _PATHS), with the selector's range there. A value
    is ("sel",) (W1 at the start), ("arg", n) (Xn there), ("k", constant),
    ("mul", n) (the selector times n), ("tab", base, n) (base plus that),
    or None (unknown)."""
    start = {f"X{n}": ("sel",) if n == 1 else ("arg", n) for n in range(8)}
    todo = [(f, start, None, _ANY, 0)]
    out = []
    insn = ida_ua.insn_t()
    budget = _PATHS * _STEPS
    while todo and budget > 0:
        ea, regs, flags, c, steps = todo.pop()  # flags: the constant the selector was last compared with
        while budget > 0:
            budget -= 1
            if ea in sites:
                out.append((ea, regs.get("X1"), regs.get("X3"), c))
                break
            if steps >= _STEPS or ida.func_start(ea) != f or not ida_ua.decode_insn(insn, ea):
                break
            steps += 1
            it, ops, nxt = insn.itype, insn.ops, ea + insn.size
            ways = None  # a fork: (where, registers it sets, the selector's comparison that holds there)
            k = flags
            if it == ida_allins.ARM_cmp:
                a, b = _val(regs, ops[0]), _val(regs, ops[1])
                flags = b[1] if a == ("sel",) and b is not None and b[0] == "k" else None
            elif it == ida_allins.ARM_b and insn.segpref != 14:  # B.cond
                op = _CONDS.get(insn.segpref) if flags is not None else None
                ways = [(ops[0].addr, {}, op), (nxt, {}, _NOT.get(op))]
            elif it == ida_allins.ARM_b:
                ea = ops[0].addr
                continue
            elif it in (ida_allins.ARM_cbz, ida_allins.ARM_cbnz):
                op = ("==" if it == ida_allins.ARM_cbz else "!=") if _val(regs, ops[0]) == ("sel",) else None
                k = 0
                ways = [(ops[1].addr, {}, op), (nxt, {}, _NOT.get(op))]
            elif it in (ida_allins.ARM_tbz, ida_allins.ARM_tbnz):
                ways = [(ops[2].addr, {}, None), (nxt, {}, None)]
            elif it == ida_allins.ARM_csel:
                op = _CONDS.get(ops[3].value) if flags is not None else None
                d = _reg(ops[0])
                ways = [(nxt, {d: _val(regs, ops[1])}, op), (nxt, {d: _val(regs, ops[2])}, _NOT.get(op))]
            elif ida_idp.is_ret_insn(insn) or it == ida_allins.ARM_br:
                break
            elif ida_idp.is_call_insn(insn):
                regs = {**regs, **{f"X{n}": None for n in range(19)}}
                flags = None
            else:
                regs = dict(regs)
                _step(insn, regs)
                if ida_ua.print_insn_mnem(ea).upper() in _FLAGS:
                    flags = None
            if ways is not None:
                for to, sets, op in ways:
                    cc = c if op is None else _constrain(c, op, k)
                    if cc is not None and len(todo) < _PATHS:
                        todo.append((to, {**regs, **sets}, flags, cc, steps))
                break
            ea = nxt
    return out


def _reg(o) -> str:
    return (ida_idp.get_reg_name(o.reg, 8) or "").upper()


def _val(regs: dict, o):
    if o.type == ida_ua.o_imm:
        return ("k", o.value)
    if o.type != ida_ua.o_reg:
        return None
    r = _reg(o)
    return ("k", 0) if r in ("XZR", "WZR") else regs.get(r)


def _step(insn, regs: dict) -> None:
    """What `insn` leaves in the registers it writes."""
    it, ops = insn.itype, insn.ops
    if ops[0].type != ida_ua.o_reg:
        return
    a, b = _val(regs, ops[1]), _val(regs, ops[2])
    new = None
    if it in (ida_allins.ARM_mov, ida_allins.ARM_adrl, ida_allins.ARM_adr, ida_allins.ARM_adrp) and not ops[2].type:
        new = a
    elif it == ida_allins.ARM_add and not ops[3].type and a is not None and b is not None:
        if ops[2].type == ida_ua.o_imm and ops[2].specval == 12:
            b = ("k", b[1] << 12)
        if a[0] == "k" and b[0] == "k":
            new = ("k", (a[1] + b[1]) & ((1 << 64) - 1))
        elif {a[0], b[0]} == {"k", "mul"}:
            k, m = (a, b) if a[0] == "k" else (b, a)
            new = ("tab", k[1], m[1])
    elif it in (ida_allins.ARM_mul, ida_allins.ARM_umull, ida_allins.ARM_smull) and not ops[3].type:
        new = _times(a, b)
    elif it in (ida_allins.ARM_madd, ida_allins.ARM_umaddl, ida_allins.ARM_smaddl):
        m, base = _times(a, b), _val(regs, ops[3])
        if m is not None and base is not None and base[0] == "k":
            new = ("tab", base[1], m[1])
    else:
        feature = insn.get_canon_feature()
        for i, chg in enumerate((ida_idp.CF_CHG1, ida_idp.CF_CHG2)):
            if feature & chg and ops[i].type == ida_ua.o_reg:
                regs[_reg(ops[i])] = None
        return
    regs[_reg(ops[0])] = new


def _times(a, b):
    """The selector times a constant: ("mul", n)."""
    if a is None or b is None:
        return None
    if a == ("sel",) and b[0] == "k":
        return ("mul", b[1])
    if b == ("sel",) and a[0] == "k":
        return ("mul", a[1])
    return None


def _legacy_ok(entry: int) -> bool:
    """`entry` reads as an IOExternalMethodDispatch: a handler or none, and
    sizes a method may check (0xFFFFFFFF: any)."""
    si = ida.seg(entry)
    if si is None or entry + LEGACY > si.end_ea:
        return False
    h = ida.word(entry)
    if h and _handler(h) is None:
        return False
    return all(v <= 0x100000 or v == 0xFFFFFFFF for v in (ida_bytes.get_dword(entry + o) for o in (8, 0xC, 0x10, 0x14)))


def _legacy() -> list[tuple[int, int, _Held]]:
    """Each table or lone entry a function hands `externalMethod`, with
    the selectors it serves: (the function, its call, the handlers)."""
    found: dict[int, tuple[int, int, _Held]] = {}
    for f, sites in sorted(_legacy_calls().items()):
        for site, x1, x3, c in _paths(f, sites):
            if x1 != ("sel",) or x3 is None or x3[0] not in ("k", "tab"):
                continue
            sel = _solved(c)
            if x3[0] == "k":
                if sel is None or not _legacy_ok(x3[1]):
                    continue
                key, what = x3[1], f"IOExternalMethodDispatch at {x3[1]:#x}"
            else:
                if x3[2] != LEGACY or not _legacy_ok(x3[1]):
                    continue
                key, what = x3[1], f"IOExternalMethodDispatch table at {x3[1]:#x}"
            held = found.setdefault(key, (f, site, _Held(what, True)))[2]
            for i in sel if sel is not None else range(MAX):
                entry = x3[1] if x3[0] == "k" else x3[1] + i * LEGACY
                if not _legacy_ok(entry):
                    if sel is None:
                        break
                    continue
                held.add(i, entry)
    return [v for v in found.values() if v[2].handlers]


def _comment(cls: str | None, held: "_Held", where: str, sel: list[int]) -> str:
    """A handler's comment: its selectors, the table, what each entry
    checks (alike ones together)."""
    checks: dict[str, list[int]] = {}
    for i in sel:
        checks.setdefault(_checks(held.entries[i], held.legacy), []).append(i)
    what = next(iter(checks)) if len(checks) == 1 else "; ".join(f"{_selectors(v)}: {k}" for k, v in checks.items())
    many = len(sel) > 1
    return (
        f"external method{'s' if many else ''} {_selectors(sel)}{f' of {cls}' if cls else ''} "
        f"(the {held.what}, which {where} dispatches): {what}"
    )


def run() -> dict:
    """The recovery pass (`dispatch`)."""
    if ida_ida.inf_get_procname() != "ARM" or ida.width() != 8:
        return {"dispatch_tables": 0}
    found = named = 0
    tables = [(ida.func_start(site), site, _held(table, count)) for table, (site, count) in sorted(_tables().items())]
    for caller, site, held in tables + _legacy():
        if not held.handlers:
            continue
        found += 1
        cls = _class(caller)
        proto = _action(cls)
        where = (names.qualified(caller) if caller is not None else None) or ida_name.get_name(site) or fmt.addr(site)
        for h, sel in held.handlers.items():
            fl = ida_bytes.get_flags(h)
            name = f"{cls}::externalMethod_{sel[0]}" + (f"_{sel[-1]}" if len(sel) > 1 else "")
            if (
                cls
                and (not ida_bytes.has_name(fl) or ida_bytes.has_dummy_name(fl))
                and ida_name.set_name(h, name, ida_name.SN_NOCHECK | ida_name.SN_NOWARN)
            ):
                named += 1
            if not ida_funcs.get_func_cmt_ea(h, True):
                ida_funcs.set_func_cmt_ea(h, _comment(cls, held, where, sel), True)
            if proto is not None and not ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), h):
                ida_typeinf.apply_tinfo(h, proto, ida_typeinf.TINFO_DEFINITE)
    return {"dispatch_tables": found, "external_methods_named": named}
