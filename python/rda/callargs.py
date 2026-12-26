"""Each call's arguments as the decompiler shows them: `find calls FUNC
--args`, `arg0` the first. The functions making the calls are decompiled
once, a slice at a time, and what their calls pass is kept while their C
stays (decomp.OfC):

- a constant, as a value (`0x2b`, `-0x1`);
- a choice between constants (`a1 ? 0x904 : 0x905`), or a local
  variable whose every assignment is a constant or such a choice, those
  values (`v121`, set to 0x904 on one path and 0x905 on another: both);
- anything else, the expression as the C prints it (`*(a1 + 0x10)`).

Hex-Rays may copy a call into the branches leading to it, each copy with
its branch's constants (`if (a1) trace(0x904, …) else trace(0x905, …)`)
and an address in its branch: a copy stands for the call control reaches
first from it, and a call's arguments are its copies' together. A call
Hex-Rays cannot show (its function does not decompile, or the C has no
such call) gets the constants IDA's register tracker finds in the
registers the callee's prototype passes its arguments in, one per path
into the call when they differ."""

import collections
import contextlib
import re
import time
from dataclasses import dataclass, field

import ida_hexrays as hx
import ida_nalt
import ida_regfinder
import ida_typeinf
import ida_xref

from . import ctx, decomp, err, fmt, ida, names, printed

_CLIP = 120
_REACH = 10000  # instructions a copy's call is looked for in
_VALUE = re.compile(r"-?0x[0-9a-f]+$")
_WRITES = {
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
    hx.cot_preinc,
    hx.cot_predec,
    hx.cot_postinc,
    hx.cot_postdec,
}


@dataclass
class _Function:
    """What a function's C says of its calls: site → {"how": "c" | "lost"
    (no such call in the C) | "failed" (it does not decompile), "args":
    [...]}; why Hex-Rays failed; the command's time (s) it ran out of,
    tried again with more."""

    sites: dict[int, dict] = field(default_factory=dict)
    failed: str | None = None
    timed: float | None = None


_made: dict[int, _Function] = decomp.OfC()
_clock: dict = {}
_run: dict = {}  # the command's calls by function, and the functions' sizes (kept across its slices)


def prepare(sites: list[int], callee: int | None, first: bool) -> str | None:
    """Decompile the functions making the calls at `sites` (of `callee`,
    when it is a function) that aren't yet, until the slice's time is up:
    None once all are, else the progress so far (the command replies
    `continue`). `first`: the command's first slice (the time left is
    reckoned from it)."""
    if first:
        _clock.clear()
        _prototype_first(callee)
    if not _made.current(not first):
        first = True
    key = (tuple(sites), callee)
    if first or _run.get("key") != key:
        by_func: dict[int, list[int]] = {}
        for s in sites:
            if (f := ida.func_start(s)) is not None:
                by_func.setdefault(f, []).append(s)
        _run.update(key=key, by_func=by_func, size={f: ida.func_size(f) for f in by_func})
    by_func = _run["by_func"]
    now = ctx.current()

    def wanted(f: int, ss: list[int]) -> bool:
        of = _made.get(f)
        if of is None or any(s not in of.sites for s in ss):
            return True
        return of.timed is not None and now.timeout > of.timed

    todo = sorted(f for f, ss in by_func.items() if wanted(f, ss))
    over = now.over
    for i, f in enumerate(todo):
        if i and over():  # one function at least each slice: one may take seconds
            return _progress(by_func, todo[i:])
        _decompile(f, by_func[f], callee)
    return None


def _prototype_first(callee: int | None) -> None:
    """Have the callee's parameters read from its own code, by decompiling
    it: until then Hex-Rays takes them from each call (two 4-byte arguments
    on an arm64 Mach-O's stack: one of 8), and the callers' C would change
    with the callee's."""
    _own.current()
    if callee is None or callee in _own or ida_nalt.is_userti(callee):
        return
    si = ida.seg(callee)
    if si is None or ida.is_extern(si):
        return
    with contextlib.suppress(err.Err):  # no C: its prototype stays what it is
        decomp.decompile(callee, cache=False)
    _own[callee] = True


_own: dict[int, bool] = decomp.OfC()  # the callees _prototype_first decompiled


def _progress(by_func: dict, rest: list[int]) -> str:
    """The share decompiled, by the functions' sizes; the time left, from
    the rate since the first slice."""
    size = _run["size"]
    total = sum(size.values())
    done = 1 - sum(size[f] for f in rest) / max(1, total)
    now = time.monotonic()
    if not _clock:
        _clock.update(t0=now, f0=done)
    msg = f"decompiling the {len(by_func)} functions making the calls: {done:.0%}"
    spent, gained = now - _clock["t0"], done - _clock["f0"]
    if spent >= 3 and gained > 0.01:
        left = spent / gained * (1 - done)
        msg += f", about {round(left)} s left" if left < 90 else f", about {round(left / 60)} min left"
    return msg


def _decompile(f: int, sites: list[int], callee: int | None) -> None:
    of = _Function(dict(_made[f].sites) if f in _made else {})
    try:
        cf = decomp.decompile(f, cache=False)  # a pass over many: Hex-Rays keeps none
    except err.Err as e:  # no C (no decompiler here, or it failed): the registers say what they can
        of.failed = e.msg.removeprefix(f"{names.qualified(f)}: ")
        if e.code == "decompile_timeout":
            of.timed = ctx.current().timeout
        of.sites.update((s, {"how": "failed"}) for s in sites)
        _made[f] = of
        return
    real = set(sites) | _calls_of(callee, f)
    v = _Calls(cf, set(sites), callee, real)
    v.apply_to(cf.body, None)
    for ea, args in v.copies:
        s = _reached(ea, f, real)
        if s in v.want:
            v.at.setdefault(s, []).append(args)
    for s in sites:
        copies = v.at.get(s)
        of.sites[s] = {"how": "c", "args": _merge(copies)} if copies else {"how": "lost"}
    _made[f] = of


def _known(site: int) -> dict:
    """What the C says of the call at `site`; "none": it is in no function."""
    of = _made.get(ida.func_start(site))
    return (of.sites.get(site) if of is not None else None) or {"how": "none"}


def _calls_of(callee: int | None, f: int) -> set[int]:
    """The instructions of `f` calling (or jumping to) `callee`."""
    out = set()
    if callee is None:
        return out
    for x in ida.refs_to(callee):
        if x.iscode and ida.func_start(x.frm) == f:
            out.add(x.frm)
    return out


def _reached(ea: int, f: int, real: set[int]) -> int | None:
    """The first instruction of `real` control reaches from `ea` in `f`."""
    seen, todo = {ea}, collections.deque([ea])
    while todo and len(seen) < _REACH:
        for x in ida.refs_from(todo.popleft(), ida_xref.XREF_FLOW):
            to = x.to
            if x.iscode and x.type in (ida_xref.fl_F, ida_xref.fl_JN, ida_xref.fl_JF) and to not in seen:
                if to in real:
                    return to
                if ida.func_start(to) == f:
                    seen.add(to)
                    todo.append(to)
    return None


def _merge(copies: list[list]) -> list:
    """Each argument's values in all copies of a call."""
    out = []
    for i in range(max(len(c) for c in copies)):
        vs = []
        for c in copies:
            if i < len(c):
                vs.extend(c[i] if isinstance(c[i], list) else [c[i]])
        out.append(_one(vs))
    return out


def _one(vs: list[str]):
    """Values, the constants first in order: one alone, else the list."""
    vs = list(dict.fromkeys(vs))
    vs = sorted((v for v in vs if _VALUE.match(v)), key=lambda v: int(v, 16)) + [v for v in vs if not _VALUE.match(v)]
    return vs[0] if len(vs) == 1 else vs


class _Calls(hx.ctree_visitor_t):
    """The arguments of the calls at `want`, each call's copies' (a call
    of `callee` at an address `real` lacks) apart."""

    def __init__(self, cf, want: set[int], callee: int | None, real: set[int]):
        super().__init__(hx.CV_FAST)
        self.cf, self.want, self.callee, self.real = cf, want, callee, real
        self.at: dict[int, list] = {}
        self.copies: list[tuple[int, list]] = []
        self._writes = None

    def visit_expr(self, e):
        if e.op != hx.cot_call:
            return 0
        if e.ea in self.want:
            self.at.setdefault(e.ea, []).append(self._args(e))
        elif self.callee is not None and e.ea != ida.BADADDR and e.ea not in self.real:
            x = _bare(e.x)
            if x.op == hx.cot_obj and x.obj_ea == self.callee:
                self.copies.append((e.ea, self._args(e)))
        return 0

    def _args(self, e) -> list:
        return [self._value(e.a[i]) for i in range(e.a.size())]

    def _value(self, a):
        e = _bare(a)
        vs = _choice(e)
        if vs is None and e.op == hx.cot_var and not self.cf.lvars[e.v.idx].is_arg_var:
            if self._writes is None:  # a parameter's value is its callers'
                self._writes = _constants(self.cf)
            vs = self._writes.get(e.v.idx)
        if vs:
            return _one(list(vs))
        s = printed.expr_text(self.cf, e)
        return s if len(s) <= _CLIP else s[: _CLIP - 1] + "…"


def _bare(e):
    while e.op == hx.cot_cast:
        e = e.x
    return e


def _choice(e) -> list[str] | None:
    """The constants `e` is one of: a number, or a choice between such
    (`a1 ? 0x904 : 0x905`)."""
    e = _bare(e)
    if e.op == hx.cot_num:
        return [_number(e.numval(), e.type)]
    if e.op == hx.cot_tern:
        y, z = _choice(e.y), _choice(e.z)
        return y + z if y is not None and z is not None else None
    return None


def _number(v: int, t) -> str:
    """A constant as rows print values: `0x2b`; `-0x1` when its type is
    signed."""
    n = t.get_size()
    if 0 < n <= 8:
        v &= (1 << 8 * n) - 1
        if t.is_signed() and v >> (8 * n - 1):
            v -= 1 << 8 * n
    return fmt.hx(v)


def _constants(cf) -> dict[int, set[str]]:
    """The local variables only ever assigned constants (or choices
    between them): index → those values. Any other write, an increment, a
    part written, its address taken: not one of them."""
    v = _Writes()
    v.apply_to(cf.body, None)
    return {i: s for i, s in v.values.items() if s}


def written(cf) -> set[int]:
    """The local variables something writes, all or a part, or takes the
    address of."""
    v = _Writes()
    v.apply_to(cf.body, None)
    return set(v.values)


class _Writes(hx.ctree_visitor_t):
    def __init__(self):
        super().__init__(hx.CV_FAST)
        self.values: dict[int, set | None] = {}

    def visit_expr(self, e):
        if e.op in _WRITES:
            x = e.x
            if x.op == hx.cot_var:
                i = x.v.idx
                vs = _choice(e.y) if e.op == hx.cot_asg else None
                if vs is not None and self.values.get(i, set()) is not None:
                    self.values.setdefault(i, set()).update(vs)
                else:
                    self.values[i] = None
            else:  # `*(v5 + 8) = …`, `LODWORD(v5) = …`
                for i in _vars(x):
                    self.values[i] = None
        elif e.op == hx.cot_ref:
            for i in _vars(e.x):
                self.values[i] = None
        return 0


class _Vars(hx.ctree_visitor_t):
    def __init__(self):
        super().__init__(hx.CV_FAST)
        self.found: list[int] = []

    def visit_expr(self, e):
        if e.op == hx.cot_var:
            self.found.append(e.v.idx)
        return 0


def _vars(e) -> list[int]:
    v = _Vars()
    v.apply_to(e, None)
    return v.found


def prototype(f: int | None):
    """The arguments of `f`'s prototype (set, else IDA's guess), where they
    are passed; None without one."""
    if f is None:
        return None
    t = ida_typeinf.tinfo_t()
    if not ida_nalt.get_tinfo(t, f) and ida_typeinf.guess_tinfo(t, f) != ida_typeinf.GUESS_FUNC_OK:
        return None
    fd = ida_typeinf.func_type_data_t()
    return fd if t.is_func() and t.get_func_details(fd) else None


def fields(site: int, fd) -> dict:
    """The row's `arg0`, `arg1`…: from the C, else the constants the
    register tracker finds in the registers of `fd` (the callee's
    prototype)."""
    k = _known(site)
    if k["how"] == "c":
        vals = k["args"]
    elif fd is None:
        return {}
    else:
        vals = []
        for a in fd:
            rs = _tracked(site, a.argloc.reg1()) if a.argloc.is_reg1() else []
            vals.append(_one([_constant(r, a.type) for r in rs]) if rs else None)
    return {f"arg{i}": v for i, v in enumerate(vals) if v is not None}


def _tracked(site: int, reg: int) -> list[int]:
    """The constants IDA's register tracker finds in `reg` at `site`: one,
    or one per path into it; none when a path's isn't one."""
    rvi = ida_regfinder.reg_value_info_t()
    if not ida_regfinder.find_reg_value_info(rvi, site, reg) or not rvi.is_num():
        return []
    return [rvi[i].val for i in range(len(rvi))]


def _constant(v: int, t) -> str:
    """A register's value as the C would show it: a string literal it points to, else the number."""
    text = ida.string_at(v, _CLIP) if t.is_ptr() else None
    return _string(text) if text is not None else _number(v, t)


def _string(text: str) -> str:
    """A string literal as the C prints it."""
    for a, b in (("\\", "\\\\"), ('"', '\\"'), ("\n", "\\n"), ("\t", "\\t"), ("\r", "\\r")):
        text = text.replace(a, b)
    return f'"{text}"'


def notes(sites: list[int], fd, what: str) -> None:
    """What the arguments of the calls at `sites` could not show."""
    pairs = [(s, _known(s)) for s in sites]
    ks = [k for _, k in pairs]
    regs = "only the constants IDA's register tracker finds" if fd is not None else "no arguments"
    failed = sorted({ida.func_start(s) for s, k in pairs if k["how"] == "failed"})
    if failed:
        n = sum(k["how"] == "failed" for k in ks)
        why = "; ".join(f"{names.qualified(f)}: {_made[f].failed or '?'}" for f in failed[:3])
        more = f"; {len(failed) - 3} more" if len(failed) > 3 else ""
        fix = " (`rda dec` on one says what fixes it)" if fd is not None else f" ({what} has no prototype)"
        if any(_made[f].timed is not None for f in failed):
            fix += (
                f"; `--timeout SECONDS` gives Hex-Rays up to {decomp.EACH // 1000} s a function "
                "(`rda dec F --timeout SECONDS`, longer)"
            )
        ctx.note(
            f"{n} call{'s' if n > 1 else ''} in functions Hex-Rays cannot decompile ({why}{more}) show {regs}{fix}"
        )
    lost = sum(k["how"] == "lost" for k in ks)
    if lost:
        ctx.note(
            f"{lost} call{'s are' if lost > 1 else ' is'} not in the C of {'their' if lost > 1 else 'its'} "
            f"function (Hex-Rays merged or dropped {'them' if lost > 1 else 'it'}): {regs}"
        )
    outside = sum(k["how"] == "none" for k in ks)
    if outside:
        ctx.note(f"{outside} call{'s are' if outside > 1 else ' is'} in no function: no C, {regs}")
