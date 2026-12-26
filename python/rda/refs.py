"""`fn mem`: one row per memory access the decompiled C makes, from
Hex-Rays' ctree. Fields:

    address, line      the instruction, and the line in the printed C
    kind, size         load or store, bytes
    base, offset       the root pointer (`this`, `a2`, a global, `ret:callee`)
                       and the byte offset, through casts and pointer
                       arithmetic
    index, scale       a variable array index
    field              `Struct.field` when the pointer is to a struct, through
                       nested members (`box.w.half.hi`)
    expr               all of it: `this+0x230`
    value              a store's: what it writes, as the C prints it
    use                the whole expression it is in: where a load's value
                       goes (`v5 = *(this+0x10)`, `if (… == 3)`); a store's
                       when its assignment is inside more (`if ((*p = v))`)
    to                 the global a load's value is copied to (`G = *(p+8)`,
                       or through a local set once: a snapshot's copies)
    cond               what it runs under, outermost first: `if (a2 & 1)`,
                       an else's `if (!(…))`, a loop's header, a switch's
                       `case N` (an access in a condition has it in `use`)

A system register's read or write (MRS, MSR) is a row too: `base` is
`sysreg`, `expr` the register as `dis` prints it.
"""

import itertools
import re

import ida_hexrays as hx
import ida_idaapi
import ida_typeinf

from . import ctx, fmt, ida, names

BADADDR = ida_idaapi.BADADDR

_ASSIGN = {
    hx.cot_asg,
    hx.cot_asgbor,
    hx.cot_asgxor,
    hx.cot_asgband,
    hx.cot_asgadd,
    hx.cot_asgsub,
    hx.cot_asgmul,
    hx.cot_asgsshr,
    hx.cot_asgushr,
    hx.cot_asgshl,
    hx.cot_asgsdiv,
    hx.cot_asgudiv,
    hx.cot_asgsmod,
    hx.cot_asgumod,
}


_COMPOUND = {
    hx.cot_asgbor: "|=",
    hx.cot_asgxor: "^=",
    hx.cot_asgband: "&=",
    hx.cot_asgadd: "+=",
    hx.cot_asgsub: "-=",
    hx.cot_asgmul: "*=",
    hx.cot_asgsshr: ">>=",
    hx.cot_asgushr: ">>=",
    hx.cot_asgshl: "<<=",
    hx.cot_asgsdiv: "/=",
    hx.cot_asgudiv: "/=",
    hx.cot_asgsmod: "%=",
    hx.cot_asgumod: "%=",
}


_STEP = {hx.cot_preinc: "++", hx.cot_postinc: "++", hx.cot_predec: "--", hx.cot_postdec: "--"}

_PART = re.compile(r"^S?(?:(?:LO|HI)(?:BYTE|WORD|DWORD)|(?:BYTE|WORD|DWORD)\d+)$")  # Hex-Rays' `LOWORD(x)`…

_STATEMENT = {
    hx.cit_if: "if ({})",
    hx.cit_while: "while ({})",
    hx.cit_do: "while ({})",
    hx.cit_switch: "switch ({})",
    hx.cit_return: "return {}",
}


def _text(e, cf) -> str:
    """An expression as `dec` prints it (names demangled, a C symbol's
    without its `_`)."""
    from .printed import expr_text as printed

    return printed(cf, e)


def _clip(s: str) -> str:
    return fmt.text(s if len(s) <= 120 else s[:119] + "…")


def _pointee_size(e) -> int:
    t = e.type
    if t.is_ptr():
        n = t.get_ptrarr_objsize()
        return n if n and n > 0 else 1
    return 1


class _Base:
    """A pointer expression split into its root and a byte offset."""

    def __init__(self, cf):
        self.cf = cf
        self.through: list = []
        self.element: int | None = None

    def split(self, e, place: bool = False):
        """The pointer `e` (`place`: the address of what the lvalue `e`
        names) as (root, byte offset, index, scale): through casts, pointer
        arithmetic, members and elements, nested in any order. One variable
        index has a field; at a second one, the root is what it indexes
        (`d->in[i]`). `through`: the members gone through, the innermost
        first. `element`: which one from the pointer they are a member of,
        where that isn't its own (`p[-1].m`)."""
        through = []
        nth = None
        off = 0
        index = scale = None
        while True:
            if place:
                if e.op == hx.cot_ptr:  # *p
                    place = False
                elif e.op in (hx.cot_memptr, hx.cot_memref):  # p->m, x.m
                    through.append(e)
                    off += _moff(e)
                    place = e.op == hx.cot_memref
                elif e.op == hx.cot_idx:  # a[i]
                    element = _size(e.type) or 1
                    if e.y.op == hx.cot_num:
                        n = _num(e.y)
                        off += n * element
                        if n and through and not e.x.type.is_array():
                            nth = n
                    elif index is None:
                        index, n = self.index(e.y)
                        off, scale = off + n * element, element
                    else:
                        break
                    place = e.x.type.is_array()
                else:
                    break
                e = e.x
            elif e.op == hx.cot_cast:
                e = e.x
            elif e.op in (hx.cot_add, hx.cot_sub) and e.y.op == hx.cot_num:
                n = _num(e.y) * _pointee_size(e.x)
                off += n if e.op == hx.cot_add else -n
                e = e.x
            elif e.op == hx.cot_add and e.x.op == hx.cot_num:
                off += e.x.numval() * _pointee_size(e.y)
                e = e.y
            elif e.op == hx.cot_add and index is None:
                index, n = self.index(e.y)
                scale = _pointee_size(e.x)
                off += n * scale
                e = e.x
            elif e.op == hx.cot_ref and e.x.op in _PLACES:  # &p->m, &a[i]: an address, nothing loaded
                e, place = e.x, True
            elif e.op in _PLACES and e.type.is_array():  # p->arr: the same
                place = True
            else:
                break
        whole = place and e.op == hx.cot_idx
        root = _text(e, self.cf) if whole else self.root(e)
        self.through = through + (_members(e) if whole else [])  # after root, which may split another
        self.element = nth
        return root, off, index, scale

    def index(self, e) -> tuple[str, int]:
        """An index as (its text, the constant added to it): `0x18 * i + 2`
        is (`0x18 * i`, 2)."""
        n = 0
        while e.op in (hx.cot_add, hx.cot_sub) and e.y.op == hx.cot_num:
            n += _num(e.y) if e.op == hx.cot_add else -_num(e.y)
            e = e.x
        return _text(e, self.cf), n

    def root(self, e) -> str:
        if e.op == hx.cot_var:
            return self.cf.get_lvars()[e.v.idx].name
        if e.op == hx.cot_obj:
            return names.loc(e.obj_ea)
        if e.op == hx.cot_call and e.x.op == hx.cot_obj:
            return "ret:" + (names.qualified(e.x.obj_ea) or fmt.addr(e.x.obj_ea))
        if e.op == hx.cot_ref and e.x.op == hx.cot_obj:
            return names.loc(e.x.obj_ea)
        if e.op in _PLACES and not _local(e):  # a pointer loaded from memory: `*(this+0x15f8)`
            return "*(" + expr_text(*self.split(e, place=True)) + ")"
        return _text(e, self.cf)


PATH = "_path"  # a row's address as a path, with table(cf, paths=True)
THROUGH = "_through"  # the members a row's access goes through, with table(cf, through=True)


class _Paths:
    """Addresses as paths from a global: (root, offsets), the address the
    root names, then for each offset the pointer loaded from where it got
    to, plus the offset. `*(g_pb_block + 0x7a8)` is (&g_pb_block,
    (0x7a8,)); `*(*(qword_X + 0x2208) + 4)` is (&qword_X, (0x2208, 4)); a
    global itself is (&g, ()). A local variable set once is what it is set
    to. None: not from a global, or through a variable index."""

    def __init__(self, cf, defs: dict):
        self.cf = cf
        self.defs = defs  # _single_defs(cf)
        self.busy: set[int] = set()

    def address(self, e):
        """The path of the address the lvalue `e` names."""
        if e.op == hx.cot_obj:
            return (e.obj_ea, ())
        if e.op == hx.cot_ptr:
            return self.value(e.x)
        if e.op == hx.cot_idx:
            if e.y.op != hx.cot_num:
                return None
            return _plus(self.value(e.x), e.y.numval() * (_size(e.type) or 1))
        if e.op == hx.cot_memptr:
            return _plus(self.value(e.x), _moff(e))
        if e.op == hx.cot_memref:
            return _plus(self.address(e.x), _moff(e))
        return None

    def value(self, e):
        """The path of the address the pointer `e` holds."""
        while e.op == hx.cot_cast:
            e = e.x
        if e.op == hx.cot_num:
            return (e.numval(), ())
        if e.op in (hx.cot_add, hx.cot_sub) and e.y.op == hx.cot_num:
            n = e.y.numval() * _pointee_size(e.x)
            return _plus(self.value(e.x), n if e.op == hx.cot_add else -n)
        if e.op == hx.cot_add and e.x.op == hx.cot_num:
            return _plus(self.value(e.y), e.x.numval() * _pointee_size(e.y))
        if e.op == hx.cot_ref:
            return self.address(e.x)
        if e.op == hx.cot_var:
            d = self.defs.get(e.v.idx)
            if d is None or e.v.idx in self.busy:
                return None
            self.busy.add(e.v.idx)
            try:
                return self.value(d)
            finally:
                self.busy.discard(e.v.idx)
        if e.type.is_array() or e.type.is_func():  # an address, nothing loaded
            return self.address(e)
        p = self.address(e)  # a pointer loaded from there
        return (p[0], (*p[1], 0)) if p is not None else None


def _plus(p, n: int):
    if p is None:
        return None
    root, steps = p
    return (root, (*steps[:-1], steps[-1] + n)) if steps else (root + n, ())


class _Defs(hx.ctree_visitor_t):
    """Each local variable's writes: its assignments, and whether anything
    else writes it or takes its address."""

    def __init__(self):
        super().__init__(hx.CV_FAST)
        self.sets: dict[int, list] = {}
        self.other: set[int] = set()

    def visit_expr(self, e):
        if e.op == hx.cot_asg and e.x.op == hx.cot_var:
            self.sets.setdefault(e.x.v.idx, []).append(e.y)
        elif e.op in _ASSIGN and e.x.op == hx.cot_var or e.op == hx.cot_ref and e.x.op == hx.cot_var:
            self.other.add(e.x.v.idx)
        elif e.op in (hx.cot_preinc, hx.cot_predec, hx.cot_postinc, hx.cot_postdec) and e.x.op == hx.cot_var:
            self.other.add(e.x.v.idx)
        return 0


class _Copies(hx.ctree_visitor_t):
    """The globals each local variable is copied to: `G = v`."""

    def __init__(self):
        super().__init__(hx.CV_FAST)
        self.into: dict[int, set] = {}

    def visit_expr(self, e):
        if e.op == hx.cot_asg and e.x.op == hx.cot_obj:
            y = e.y
            while y.op == hx.cot_cast:
                y = y.x
            if y.op == hx.cot_var:
                self.into.setdefault(y.v.idx, set()).add(e.x.obj_ea)
        return 0


def _copies(cf) -> dict:
    v = _Copies()
    v.apply_to(cf.body, None)
    return v.into


def _single_defs(cf) -> dict:
    """Local variables (not arguments) set once, to what."""
    v = _Defs()
    v.apply_to(cf.body, None)
    lvars = cf.get_lvars()
    return {i: ys[0] for i, ys in v.sets.items() if len(ys) == 1 and i not in v.other and not lvars[i].is_arg_var}


def _under(s, c, cf) -> str | None:
    """What the statement `s`'s part `c` runs under: an if's branch, a
    loop's body, a switch's case."""
    if s.op == hx.cit_if:
        x = s.cif
        if c.obj_id == x.ithen.obj_id:
            return f"if ({_clip(_text(x.expr, cf))})"
        if x.ielse is not None and c.obj_id == x.ielse.obj_id:
            return f"if (!({_clip(_text(x.expr, cf))}))"
    elif s.op == hx.cit_while and c.obj_id == s.cwhile.body.obj_id:
        return f"while ({_clip(_text(s.cwhile.expr, cf))})"
    elif s.op == hx.cit_do and c.obj_id == s.cdo.body.obj_id:
        return f"do while ({_clip(_text(s.cdo.expr, cf))})"
    elif s.op == hx.cit_for and c.obj_id == s.cfor.body.obj_id:
        x = s.cfor
        return f"for ({_clip(_text(x.init, cf))}; {_clip(_text(x.expr, cf))}; {_clip(_text(x.step, cf))})"
    elif s.op == hx.cit_switch:
        for case in s.cswitch.cases:
            if case.obj_id == c.obj_id:
                values = ", ".join(fmt.hx(v) for v in case.values)
                return f"switch ({_clip(_text(s.cswitch.expr, cf))}) " + (f"case {values}" if values else "default")
    return None


_SYSREG = {"_ReadStatusReg": False, "_WriteStatusReg": True}  # Hex-Rays' MRS and MSR: written?


_ACCESSES = frozenset({hx.cot_ptr, hx.cot_memptr, hx.cot_memref, hx.cot_idx, hx.cot_obj})  # what _expr reads


class _Visitor(hx.ctree_visitor_t):
    def __init__(self, cf, paths: bool = False, through: bool = False):
        super().__init__(hx.CV_PARENTS)
        self.through = through
        self.cf = cf
        self.base = _Base(cf)
        self.defs = _single_defs(cf)
        self.copies = _copies(cf)
        self.paths = _Paths(cf, self.defs) if paths else None
        self.rows = []
        self.unders: dict = {}  # (statement, part) → _under's
        self.lines: dict[int, int] | None = None  # item index → its line (_line)
        self.lost = 0  # expressions that couldn't be read

    def walk(self) -> None:
        """Visit the function; a note says when its rows lack some."""
        self.apply_to(self.cf.body, None)
        if self.lost:
            ctx.note(
                f"{self.lost} expression{'s' if self.lost > 1 else ''} of {names.qualified(self.cf.entry_ea)} "
                "can't be read: the accesses there are missing"
            )

    def visit_expr(self, e):
        try:
            if e.op == hx.cot_call and e.x.op == hx.cot_helper and e.x.helper in _SYSREG:
                self._sysreg(e, _SYSREG[e.x.helper])
            else:
                self._expr(e)
        except Exception:  # noqa: BLE001 - one odd expression must not lose the table
            self.lost += 1
        return 0

    def visit_insn(self, i):
        try:
            if i.op == hx.cit_asm:
                for ea in i.casm:
                    self._asm(i, ea)
        except Exception:  # noqa: BLE001
            self.lost += 1
        return 0

    def cond(self, item) -> str | None:
        """What `item` runs under (_under), outermost first."""
        chain = [p for p in self.parents if p is not None] + [item]
        out = []
        for p, c in itertools.pairwise(chain):
            if p.is_expr():
                continue
            k = (p.obj_id, c.obj_id)
            if k not in self.unders:
                self.unders[k] = _under(p.to_specific_type, c, self.cf)
            if self.unders[k]:
                out.append(self.unders[k])
        return "; ".join(out) or None

    def polled(self, e) -> str | None:
        """The loop whose condition `e` is in: `while (…)`, as `cond` prints it."""
        child = e
        for p in reversed(list(self.parents)):
            if p is None:
                return None
            if not p.is_expr():
                s = p.to_specific_type
                loop = {hx.cit_while: "cwhile", hx.cit_do: "cdo", hx.cit_for: "cfor"}.get(s.op)
                if loop is None or getattr(s, loop).expr.obj_id != child.obj_id:
                    return None
                return _under(s, getattr(s, loop).body, self.cf)
            child = p
        return None

    def _line(self, item) -> int | None:
        """The pseudocode's line (from 1) printing `item`. An expression's
        anchor is on one line: the lines are read once for them all
        (find_item_coords reads them all for each, a millisecond); a
        statement's on several, of which it picks one."""
        if item.is_expr():
            if self.lines is None:
                from .printed import item_lines

                self.lines = item_lines(self.cf)
            return self.lines.get(item.index)
        _, y = self.cf.find_item_coords(item)
        return y + 1 if y is not None else None  # not printed

    def _sysreg(self, e, write: bool):
        """`_ReadStatusReg(REG)`, `_WriteStatusReg(REG, v)`: the register as
        dis prints it at the instruction."""
        from .search import named_sysreg

        ea = self._ea(e)
        reg = named_sysreg(ea) if ea != BADADDR else None
        kind = "store" if write else "load"
        self.rows.append(
            fmt.row(
                {
                    "address": fmt.addr(ea) if ea != BADADDR else None,
                    "line": self._line(e),
                    "kind": kind,
                    "size": 8,
                    "base": "sysreg",
                    "expr": reg[0] if reg else _text(e.a[0], self.cf),
                    "value": _clip(_text(e.a[1], self.cf)) if write and len(e.a) > 1 else None,
                    "use": None if write else self._use(e, kind),
                    "cond": self.cond(e),
                }
            )
        )

    def _asm(self, i, ea: int):
        """An MRS or MSR Hex-Rays left as assembly (`__asm { MSR PAN, #0 }`)."""
        from .search import named_sysreg

        reg = named_sysreg(ea)
        if reg is None:
            return
        name, write, value = reg
        self.rows.append(
            fmt.row(
                {
                    "address": fmt.addr(ea),
                    "line": self._line(i),
                    "kind": "store" if write else "load",
                    "size": 8,
                    "base": "sysreg",
                    "expr": name,
                    "value": value,
                    "cond": self.cond(i),
                }
            )
        )

    def _assigned(self, e):
        """The assignment or `++`/`--` storing to `e`, also to a part of it
        Hex-Rays names with a helper (`LOWORD(x) &= ~1u`), else None."""
        p = self.parent_expr()
        if p is not None and p.op == hx.cot_call and p.x.op == hx.cot_helper and _PART.match(p.x.helper):
            n = len(self.parents)
            g = self.parents[n - 2].to_specific_type if n >= 2 else None
            e, p = p, g if g is not None and g.is_expr() else None
        if p is not None and (p.op in _ASSIGN or p.op in _STEP) and p.x.obj_id == e.obj_id:
            return p
        return None

    def _kind(self, e) -> str:
        return "store" if self._assigned(e) is not None else "load"

    def _value(self, e) -> str | None:
        """What a store writes: the assignment's right side as the C prints
        it (`a2 + 1`; `|= 4` for a compound one)."""
        p = self._assigned(e)
        if p is None:
            return None
        if p.op in _STEP:
            return _STEP[p.op]
        v = _text(p.y, self.cf)
        if p.op != hx.cot_asg:
            v = f"{_COMPOUND.get(p.op, '?=')} {v}"
        return _clip(v)

    def _to(self, e) -> str | None:
        """The global a load's value is stored in: `G = *(p + 8)`, or a local
        set only to it that one global is set to (`v0 = *(p + 8); … G =
        v0`), as a snapshot of a structure copies its fields."""
        child = e
        for p in reversed(list(self.parents)):
            if not p.is_expr():
                return None
            p = p.to_specific_type
            if p.op == hx.cot_cast:
                child = p
                continue
            if p.op != hx.cot_asg or p.y.obj_id != child.obj_id:
                return None
            if p.x.op == hx.cot_obj:
                return names.loc(p.x.obj_ea)
            if p.x.op == hx.cot_var:
                d = self.defs.get(p.x.v.idx)
                into = self.copies.get(p.x.v.idx, set())
                if d is not None and d.obj_id == p.y.obj_id and len(into) == 1:
                    return names.loc(next(iter(into)))
            return None
        return None

    def _use(self, e, kind: str) -> str | None:
        """The whole expression the access is in, as the C prints it, in
        its `if (…)`, `return …`: where a load's value goes. None for a
        store that is its statement (`expr` and `value` say it all)."""
        top, form = e, "{}"
        for p in reversed(list(self.parents)):
            if not p.is_expr():
                form = _STATEMENT.get(p.op, "{}")
                break
            top = p.to_specific_type
        if kind == "store" and form == "{}" and top.obj_id == self.parent_expr().obj_id:
            return None
        return _clip(form.format(_text(top, self.cf)))

    def _ea(self, e) -> int:
        """The expression's instruction, else its nearest parent's."""
        if e.ea != BADADDR:
            return e.ea
        for p in reversed(list(self.parents)):
            if p.ea != BADADDR:
                return p.ea
        return BADADDR

    def _expr(self, e):
        op = e.op
        if op not in _ACCESSES:
            return
        field = element = None
        if op == hx.cot_obj:
            if e.type.is_func() or not self._direct(e):
                return
            base, off, index, scale = names.loc(e.obj_ea), 0, None, None
        else:
            p = self.parent_expr()
            if e.type.is_array():
                return  # an array is an address: its element's access is the row
            if p is not None and (p.op == hx.cot_ref or p.op == hx.cot_memref and p.x.obj_id == e.obj_id):
                return  # only its address, or a member of it read: that is the row
            if _local(e):
                return  # a local variable's member or element: no memory access
            base, off, index, scale = self.base.split(e, place=True)
            through, element = self.base.through, self.base.element
            m = e if op in (hx.cot_memptr, hx.cot_memref) else _member(e.x) if op == hx.cot_idx else None
            field = _field(m) if m is not None else None
        ea = self._ea(e)
        expr = expr_text(base, off, index, scale)
        kind = self._kind(e)
        row = fmt.row(
            {
                "address": fmt.addr(ea) if ea != BADADDR else None,
                "line": self._line(e),
                "kind": kind,
                "size": _size(e.type),
                "base": base,
                "offset": fmt.hx(off),
                "index": index,
                "scale": scale if index is not None else None,
                "field": field,
                "element": element,
                "expr": expr,
                "value": self._value(e),
                "use": self._use(e, kind),
                "to": self._to(e) if kind == "load" else None,
                "cond": self.cond(e),
            }
        )
        if self.paths is not None:
            row[PATH] = self.paths.address(e)
        if self.through and op != hx.cot_obj:
            row[THROUGH] = [f for m in through if (f := _field(m)) is not None]
        self.rows.append(row)

    def _direct(self, e) -> bool:
        """A global read or written by value (not its address taken)."""
        p = self.parent_expr()
        if p is not None and p.op == hx.cot_call:  # an argument: no array's or function's address
            si = ida.seg(e.obj_ea)
            code = ida.func_start(e.obj_ea) is not None or si is None or ida.is_extern(si)
            return not (code or e.type.is_array())
        return p is None or p.op not in (hx.cot_ref, hx.cot_idx, hx.cot_memref)


def _num(e) -> int:
    """The number `e` an index or an offset adds, one with the top bit set
    as negative: Hex-Rays has `p[-2]` as `p[0xFFFFFFFE]`."""
    v, bits = e.numval(), 8 * e.type.get_size()
    return v - (1 << bits) if bits in (32, 64) and v >> (bits - 1) == 1 else v


def _members(e) -> list:
    """The members the place `e` is in, the innermost first, to the first
    pointer: `d->in[i].b` of `d->in[i].b[j]`, then `d->in`."""
    out = []
    while True:
        if e.op == hx.cot_memref or e.op == hx.cot_memptr:
            out.append(e)
        if e.op == hx.cot_memref or e.op == hx.cot_idx and e.x.type.is_array():
            e = e.x
        else:
            return out


def _member(e):
    """The array member `e` indexes (`p->arr`), through casts."""
    while e.op == hx.cot_cast:
        e = e.x
    return e if e.op in (hx.cot_memptr, hx.cot_memref) and e.type.is_array() else None


def _udt(e):
    """The struct or union whose member `e` (`p->m`, `x.m`) is, else None."""
    t = e.x.type
    if e.op == hx.cot_memptr:
        t = t.get_pointed_object() if t.is_ptr() else None
    return t if t is not None and (t.is_struct() or t.is_union()) else None


def _moff(e) -> int:
    """The byte offset of the member `e` in its struct: a bitfield's first
    byte's, 0 in a union. `e.m` is a union member's index, and a
    bitfield's bit offset."""
    t = _udt(e)
    return 0 if t is not None and t.is_union() else e.memref_byteoff()


_PLACES = frozenset({hx.cot_ptr, hx.cot_memptr, hx.cot_memref, hx.cot_idx})  # lvalues with an address split() finds


def _local(e) -> bool:
    """The place `e` is in no memory of a pointer's or a global's: part of a
    local variable, or of a structure a call returns."""
    while e.op == hx.cot_memref or e.op == hx.cot_idx and e.x.type.is_array():
        e = e.x
    return e.op not in (hx.cot_ptr, hx.cot_memptr, hx.cot_idx, hx.cot_obj)


def _field(e) -> str | None:
    """`Struct.member`, through nested members (`box.w.half.hi`)."""
    from .ltypes import member_at

    parts = []
    owner = None
    while True:
        t = _udt(e)
        if t is None:
            return None
        udm = ida_typeinf.udm_t()
        if t.is_union():
            udm.offset = e.m
            if t.find_udm(udm, ida_typeinf.STRMEM_INDEX) < 0:
                return None
            name, owner = udm.name, t.get_type_name()
        else:
            udm.offset = e.memref_bitoff()
            if t.find_udm(udm, ida_typeinf.STRMEM_OFFSET) >= 0 and udm.is_baseclass() and e.type == udm.type:
                name = None  # the base's part of the object (`struct D : B`), no member of it
            else:  # a base's member is B's
                found = member_at(t, e.memref_bitoff())
                if found is None:
                    return None
                owner, name = found[0], found[1]
        if name is not None:
            if _GAP.match(name):
                return None  # IDA's filler between members names nothing
            parts.append(name)
        if e.op != hx.cot_memref or e.x.op not in (hx.cot_memref, hx.cot_memptr):
            return ".".join([owner or t.get_type_name() or "?", *reversed(parts)]) if parts else None
        e = e.x


_GAP = re.compile(r"^gap[0-9A-Fa-f]+$")


def expr_text(base: str, off: int, index: str | None, scale: int | None) -> str:
    """An address as rows print it: `this+0x10`, `G+(v3)*8`."""
    out = base
    if off:
        out += f"+{off:#x}" if off > 0 else f"-{-off:#x}"
    if index is not None:
        scaled = scale and scale != 1
        term = f"({index})" if scaled and not _ATOM.match(index) else index
        out += f"+{term}" + (f"*{scale}" if scaled else "")
    return out


_ATOM = re.compile(r"^[\w.]+$")  # an index needing no parentheses before `*scale`


def _size(t) -> int | None:
    n = t.get_size()
    return n if 0 < n < BADADDR else None


def table(cf, paths: bool = False, through: bool = False) -> list[dict]:
    """The rows; with `paths`, each with its address as a path (PATH); with
    `through`, each with every member its access goes through (THROUGH):
    `dev.rows` too in a read of `d->rows[i].tag`, whose field is `row.tag`."""
    v = _Visitor(cf, paths, through)
    v.walk()
    v.rows.sort(key=lambda r: (r.get("address", ""), r.get("line", 0)))
    return dedup(v.rows)


def compound(r: dict) -> bool:
    """The row is a store that reads first: `++`, `|= 4`."""
    v = r.get("value", "") if r["kind"] == "store" else ""
    return v in ("++", "--") or v.split(" ", 1)[0] in _COMPOUND.values()


def dedup(rows: list[dict]) -> list[dict]:
    """One row per access: the C may print one load twice."""
    seen, out = set(), []
    for r in rows:
        k = (r.get("address"), r["kind"], r["expr"])
        if k not in seen:
            seen.add(k)
            out.append(r)
    return out
