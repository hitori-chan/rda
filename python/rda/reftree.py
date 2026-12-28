"""`fn mem FUNC`: a row per load and store of its C (refs.py). With `--depth
N [--via ACCESSOR]`, those of what it calls too, N calls deep, in the order
the C states them (by line), each callee's rows where it is called: what a
function and its helpers do to memory and system registers, in order.

A callee's rows have the caller's argument put in for a parameter the
argument is known for: a constant, a global, a string, or an expression of
the caller's own parameters (themselves put in, down the tree), so `*(a1 +
0x8114) = a2` of `write(this->regs, 1)` reads `*(this+0x10)+0x8114 = 1`;
a local variable only ever set to constants, as them (`0x1f or 0x3f`:
Hex-Rays puts in one constant itself). Another local's value isn't known:
its parameter stays. A callee's
`cond` has the call's in front. A call followed has no row of its own; a
call of an ACCESSOR is a row (`kind` call, `expr` the accessor and its
arguments), and isn't followed.

Calls are followed into this database's functions, direct or virtual (a
call site the recovery passes settled on one method), not into those that
don't return (panic) nor back up the tree. Each function is decompiled
once per types revision, a slice at a time."""

import collections
import re
from dataclasses import dataclass

import ida_bytes
import ida_hexrays as hx
import ida_xref

from . import ctx, dec, decomp, err, fmt, ida, names, refs, target
from .callargs import _bare, _constants, _vars
from .registry import command

_fns = decomp.OfC()  # function → its _Fn, or why Hex-Rays failed
_walk: dict = {}  # the command's trees: the walk so far, its ACCESSORs' sites (kept across its slices)


@dataclass(frozen=True)
class _Arg:
    """A call's argument: its text, the caller's parameters it is made of
    (None: a local variable too), and the root and offset of the address it
    is, when it is one (`this + 0x10`: this, 0x10)."""

    text: str
    params: frozenset | None
    root: str | None
    off: int


@dataclass(frozen=True)
class _Call:
    ea: int
    line: int
    target: int | None
    args: tuple
    cond: str | None
    alone: bool  # the target is the only method here a virtual call may reach


@dataclass(frozen=True)
class _Fn:
    """A function's parameters, in order, and its rows and calls in the C's
    order."""

    params: tuple
    items: tuple


@dataclass(frozen=True)
class _Put:
    """What a parameter is: as the C prints it (`c`), and as an address
    root and offset when it is one (rows print `root+0x10`)."""

    c: str
    root: str | None = None
    off: int = 0

    @property
    def ref(self) -> str:
        return refs.expr_text(self.root, self.off, None, None) if self.root is not None else self.c


class _Tree(refs._Visitor):
    """refs' rows, and the calls."""

    def __init__(self, cf):
        super().__init__(cf)
        self.calls: list[_Call] = []
        self.lvars = cf.get_lvars()
        self._constants: dict | None = None

    def visit_expr(self, e):
        super().visit_expr(e)
        if e.op == hx.cot_call and e.x.op != hx.cot_helper:
            try:
                self._call(e)
            except Exception:  # noqa: BLE001 - one odd call must not lose the tree
                self.lost += 1
        return 0

    def _call(self, e):
        x = e.x
        while x.op == hx.cot_cast:
            x = x.x
        ea = self._ea(e)
        to, alone = (x.obj_ea, False) if x.op == hx.cot_obj and not _slot(x.obj_ea) else _settled(ea)
        args = []
        for a in e.a:
            if (k := self._constant(a)) is not None:
                args.append(k)
                continue
            vs = _vars(a)
            params = frozenset(self.lvars[i].name for i in vs) if all(self.lvars[i].is_arg_var for i in vs) else None
            root, off, index, _ = self.base.split(a)
            text = refs._clip(refs._text(a, self.cf))
            m = _NUMBER.match(text)
            args.append(_Arg(m[1] if m else text, params, _number(root) if index is None else None, off))
        cond = "; ".join(c for c in (self.cond(e), self.polled(e)) if c) or None
        self.calls.append(_Call(ea, self._line(e) or 0, to, tuple(args), cond, alone))

    def _constant(self, a) -> _Arg | None:
        """A local variable only ever set to constants, as them."""
        b = _bare(a)
        if b.op != hx.cot_var or self.lvars[b.v.idx].is_arg_var:
            return None
        if self._constants is None:
            self._constants = _constants(self.cf)
        vs = sorted(self._constants.get(b.v.idx) or (), key=lambda v: int(v, 16))
        if not vs:
            return None
        return _Arg(" or ".join(vs), frozenset(), vs[0] if len(vs) == 1 else None, 0)


_NUMBER = re.compile(r"^(-?(?:0x[0-9A-Fa-f]+|\d+))(?:[uU]?(?:i\d+|[lL]{0,2}))$")  # Hex-Rays' 1u, 0x10LL, 5ui64


def _number(text: str) -> str:
    """A number as rows print one (`0x23b100000`, not `0x23B100000LL`)."""
    m = _NUMBER.match(text)
    return fmt.hx(int(m[1], 0)) if m else text


def _slot(ea: int) -> bool:
    """`ea` holds a pointer to call through, not an import's: it is no code."""
    si = ida.seg(ea)
    if si is None or ida.is_extern(si) or ida.func_start(ea) is not None or ida_bytes.is_code(ida_bytes.get_flags(ea)):
        return False
    outside = (ida.seg(x.to) for x in ida.refs_from(ea, ida_xref.XREF_DATA))
    return not any(s is not None and ida.is_extern(s) for s in outside)


def _settled(ea: int) -> tuple[int | None, bool]:
    """The one function a call site's references go to (a tail call's too),
    else None; whether it is only the one method here that a virtual call
    may reach, by its name or discriminator, not by a vtable the code
    names."""
    from . import cxx

    out, named = set(), False
    for x in ida.refs_from(ea, ida_xref.XREF_CODE):
        if x.type in (ida_xref.fl_CN, ida_xref.fl_CF, ida_xref.fl_JN, ida_xref.fl_JF):
            out.add(x.to)
            named |= bool(x.user)
    if len(out) != 1 or ida.func_start(to := out.pop()) != to:
        return None, False
    return to, named and ((s := cxx.current().site(ea)) is None or s.vtable is None)


def _followed(f: int | None) -> int | None:
    """The function a call of `f` goes on into (through a thunk), when it
    is one of this database's that returns."""
    if f is None:
        return None
    if ida.is_thunk(f):
        f = ida.thunk_target(f)
    if f is None or ida.func_start(f) != f or ida.is_noret(f):
        return None
    si = ida.seg(f)
    if si is None or ida.is_extern(si) or ida.foreign(f):
        return None
    return f


def _summary(f: int, keep: bool) -> _Fn:
    cf = decomp.decompile(f, cache=keep)
    v = _Tree(cf)
    v.walk()
    lvars = cf.get_lvars()
    items = [(r.get("line", 0), int(r["address"], 16) if "address" in r else 0, r) for r in refs.dedup(v.rows)]
    items += [(c.line, c.ea, c) for c in v.calls]
    items.sort(key=lambda it: (it[0], it[1], isinstance(it[2], _Call)))
    return _Fn(tuple(lvars[i].name for i in cf.argidx), tuple(it[2] for it in items))


def prepare(roots: list[int], depth: int, via: dict, first: bool = True) -> str | set[int]:
    """Decompile the trees' functions (breadth first) that aren't yet, until
    the slice's time is up: the progress (the command replies `continue`),
    else the trees' functions. The walk goes on where the last slice of
    the command (not `first`) left it."""
    if not _fns.current(not first):
        first = True
    key = (tuple(roots), depth, frozenset(via))
    if first or _walk.get("key") != key:
        _walk.update(key=key, seen=set(), blind={}, alone={}, todo=collections.deque((f, 0) for f in roots))
    seen: set[int] = _walk["seen"]
    todo: collections.deque = _walk["todo"]
    over = ctx.current().over
    made = 0
    while todo:
        f, d = todo.popleft()
        if f in seen:
            continue
        fn = _fns.get(f)
        if fn is None:
            if made and over():  # one function at least each slice: one may take seconds
                todo.appendleft((f, d))
                more = len({g for g, _ in todo} - seen)
                return f"decompiling the call tree's functions: {len(seen)} done, {more} more found so far"
            try:
                fn = _fns[f] = _summary(f, f in roots)
            except err.Err as e:
                fn = e.msg.removeprefix(f"{names.qualified(f)}: ")
                _fns.failed(f, fn, e)
            made += 1
        seen.add(f)
        if isinstance(fn, str) or d >= depth:
            continue
        for c in fn.items:
            if isinstance(c, _Call) and c.ea not in via:
                if c.target is None:
                    _walk["blind"].setdefault(f, set()).add(c.ea)
                g = _followed(c.target)
                if c.alone and g is not None:
                    _walk["alone"][f, c.ea] = g
                if g is not None and g not in seen:
                    todo.append((g, d + 1))
    return seen


def _put(text: str, subst: dict[str, str]) -> str:
    """`text` with each parameter of `subst` replaced."""
    if not subst or not text:
        return text
    rx = re.compile(r"(?<![\w.:>])(" + "|".join(re.escape(k) for k in subst) + r")(?!\w)")
    return rx.sub(lambda m: subst[m[1]], text)


_SUM = re.compile(r"(?<![\w.])(0x[0-9A-Fa-f]+)((?:[+-]0x[0-9A-Fa-f]+)+)(?!\w)")
_TERMS = re.compile(r"((?:[+-]0x[0-9A-Fa-f]+){2,})(?!\w)")
_TERM = re.compile(r"[+-]0x[0-9A-Fa-f]+")


def _fold(text: str) -> str:
    """Offsets added up as rows print them: `this+0x10+0x8` as `this+0x18`,
    `0x1000+0x8` as `0x1008`."""

    def total(terms: str) -> int:
        return sum(int(t, 16) for t in _TERM.findall(terms))

    text = _SUM.sub(lambda m: fmt.hx(int(m[1], 16) + total(m[2])), text)
    return _TERMS.sub(lambda m: "" if not total(m[1]) else f"{total(m[1]):+#x}".replace("+-", "-"), text)


def _known(a: _Arg, have: dict[str, _Put]) -> _Put | None:
    """The argument with the caller's parameters put in; None when it rests
    on a local variable, or on a parameter not known."""
    if a.params is None or not a.params <= have.keys():
        return None
    c = have[a.text].c if a.text in a.params else _put(a.text, {p: _paren(have[p].c) for p in a.params})
    if a.root is None:
        return _Put(c)
    if a.root in have and have[a.root].root is not None:  # a parameter that is an address: offsets add
        return _Put(c, have[a.root].root, have[a.root].off + a.off)
    return _Put(c, _fold(_put(a.root, {p: have[p].ref for p in a.params})), a.off)


def _arg(a: _Arg, have: dict[str, _Put]) -> str:
    """An accessor's argument as rows print it: `*(a1+0x10)`, `0x8114`."""
    k = _known(a, have)
    if k is None:
        return a.text
    return k.ref if k.root is not None and not _NUMBER.match(k.root) else k.c


def _paren(text: str) -> str:
    """`text` as one term of an expression."""
    if re.fullmatch(r"[\w.:]+|\"(?:[^\"\\]|\\.)*\"", text):
        return text
    if text[:1] == "(" or text[:2] == "*(":
        depth = 0
        for i, ch in enumerate(text):
            depth += (ch == "(") - (ch == ")")
            if depth == 0 and ch == ")":
                if i == len(text) - 1:
                    return text
                break
    return f"({text})"


def _row(r: dict, put: dict[str, _Put], cond: str | None, f: int, depth: int) -> dict:
    """A row of `f`, its parameters put in."""
    out = {"function": names.qualified(f), "depth": depth, **r}
    if put:
        base = r.get("base")
        p = put.get(base)
        if p is not None and p.root is not None:  # the base is an address: its root, the offsets added
            n = int(r.get("offset", "0x0"), 16) + p.off
            index, scale = r.get("index"), r.get("scale")
            if index is not None:
                index = _put(index, {k: _paren(v.c) for k, v in put.items()})
                if (m := _NUMBER.match(index)) is not None:  # a constant index: an offset
                    n += int(m[1], 0) * (scale or 1)
                    index = scale = None
                    out.pop("index", None)
                    out.pop("scale", None)
            out.update(base=p.root, offset=fmt.hx(n), expr=refs.expr_text(p.root, n, index, scale))
        else:
            refd = {k: v.ref for k, v in put.items()}
            for k in ("base", "expr"):
                if k in r:
                    out[k] = _fold(_put(r[k], refd))
        c = {k: _paren(v.c) for k, v in put.items()}
        for k in ("index", "value", "use", "cond"):
            if k in out:
                out[k] = put[r[k]].c if r[k] in put else _put(r[k], c)  # the whole field: no parentheses
    if cond:
        out["cond"] = f"{cond}; {out['cond']}" if out.get("cond") else cond
    return fmt.row(out)


def walk(f: int, depth: int, via: dict, path: tuple = (), put: dict | None = None, cond: str | None = None):
    """`f`'s rows (its parameters `put` in) and, `depth` deep, its callees'
    at their calls."""
    fn = _fns.get(f)
    if not isinstance(fn, _Fn):
        return
    put = put or {}
    # the caller's parameters, for its calls' arguments: at the top, themselves
    have = put if path else {p: _Put(p, p) for p in fn.params}
    c = {k: _paren(v.c) for k, v in put.items()}
    for it in fn.items:
        if not isinstance(it, _Call):
            yield _row(it, put, cond, f, len(path))
            continue
        here = "; ".join(x for x in (cond, _put(it.cond, c) if it.cond else None) if x) or None
        if it.ea in via:
            args = ", ".join(_arg(a, have) for a in it.args)
            yield fmt.row(
                {
                    "function": names.qualified(f),
                    "depth": len(path),
                    "address": fmt.addr(it.ea),
                    "line": it.line or None,
                    "kind": "call",
                    "expr": f"{via[it.ea]}({args})",
                    "cond": here,
                }
            )
            continue
        g = _followed(it.target)
        if g is None or len(path) >= depth or g == f or g in path or not isinstance(callee := _fns.get(g), _Fn):
            continue
        known = {p: k for p, a in zip(callee.params, it.args, strict=False) if (k := _known(a, have)) is not None}
        yield from walk(g, depth, via, (*path, f), known, here)


def via_sites(accessors: list[str]) -> dict[int, str]:
    """The call sites of each ACCESSOR, as `find calls` finds them (direct,
    tail jumps, virtual by PAC hash), and the accessor each calls."""
    from . import xrefs

    out = {}
    for a in accessors:
        r = xrefs.find_calls({"target": a, "limit": 0})
        for row in r.get("rows", []):
            if "from" in row:
                out.setdefault(int(row["from"], 16), row.get("method") or a)
    return out


@command("fn_mem")
def fn_mem(args: dict) -> dict:
    """The accesses of each of `targets`, as many functions as the slice's
    time allows (`decomp.each`); with `depth` or `via`, of what they call
    too: one walk from them all."""
    if args.get("depth") or args.get("via"):
        return tree(args)
    out, done = [], 0
    several = (args.get("nth") or (1, len(args["targets"])))[1] > 1
    for r, _, cf in dec.each(args):
        done += 1
        if cf is None:
            out.append(r)
        else:
            out.extend({"function": r["name"], **row} if several else row for row in refs.table(cf))
    return dec.reply(out, args, done)


def tree(args: dict) -> dict:
    """`fn mem`'s reply with --depth or --via."""
    depth = int(args.get("depth") or 0)
    first = not args.get("decompiling")
    accessors = tuple(args.get("via") or ())
    if first or _walk.get("accessors") != accessors:  # each a `find calls`: once a command
        _walk.update(accessors=accessors, via=via_sites(list(accessors)))
    via = _walk["via"]
    out, roots = [], []
    for t in args["targets"]:
        try:
            roots.append(target.function(t))
        except err.Err as e:
            out.append({"name": t, "error": e.msg + (f" ({e.hint})" if e.hint else "")})
    walked = prepare(roots, depth, via, first)
    if isinstance(walked, str):
        return {"continue": {"decompiling": True}, "progress": walked}
    for f in roots:
        if isinstance(why := _fns.get(f), str):
            out.append({"name": names.qualified(f), "address": fmt.addr(f), "error": why})
        else:
            out.extend(walk(f, depth, via))
    lost = sorted(g for g in walked if isinstance(_fns.get(g), str) and g not in roots)
    if lost:
        ctx.note(
            f"{len(lost)} of the tree's functions didn't decompile, so their rows aren't here: "
            + ", ".join(names.qualified(g) or fmt.addr(g) for g in lost[:5])
            + (f" and {len(lost) - 5} more" if len(lost) > 5 else "")
        )
    if alone := _walk["alone"]:
        n, to = len(alone), sorted(set(alone.values()))
        ctx.note(
            f"{n} virtual call{'s' if n > 1 else ''} went on into the only method here that "
            f"{'each' if n > 1 else 'it'} may reach ({', '.join(map(names.qualified, to[:5]))}"
            f"{f' and {len(to) - 5} more' if len(to) > 5 else ''}): a class in another image may have its own"
        )
    if blind := _walk["blind"]:
        n = sum(map(len, blind.values()))
        most = sorted(blind, key=lambda g: (-len(blind[g]), g))
        ctx.note(
            f"{n} call{'s' if n > 1 else ''} through a pointer {'were' if n > 1 else 'was'} not followed, so what "
            f"{'they reach' if n > 1 else 'it reaches'} isn't here: "
            + ", ".join(f"{names.qualified(g)} ({len(blind[g])})" for g in most[:5])
            + (f" and {len(most) - 5} more functions" if len(most) > 5 else "")
            + f"; `rda cg callees {fmt.word(names.qualified(most[0]))}` lists the methods known for its calls"
        )
    return {"rows": out, "total": len(out)}
