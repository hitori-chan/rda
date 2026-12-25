"""`xref to '*(BASE+OFF)'`: the decompiled C's reads and writes of memory
reached through a global pointer, at a fixed offset (`*(g_pb_block +
0x7a8)`), through more pointers too (`*(*(qword_X + 0x2208) + 4)`): the
structures a firmware reaches through its globals, untyped. The target is
C as `dec` prints it (casts don't matter, offsets are bytes, `G[N]`
indexes as G's type says). An index `$k` (`G[0x2D*$k + 0x50]`) names a
field of every element of a table in the global itself, and `$p` any
pointer (`*($p + 0x280)`): addrs.py answers those, from the instructions.

Only the functions that refer to the root global are read (each
decompiled once per types revision, slices of a quarter second, a
progress line): a pointer one of them passes on to another function is
not followed. A local variable set once is what it is set to."""

import ida_bytes
import ida_nalt
import ida_typeinf

from . import ctx, err, fmt, fold, ida, names, target
from .decomp import OfC, decompile
from .refs import PATH, table

_rows = OfC()  # function entry → its fn mem rows, with paths
ANY = -1  # the root `$p` names: any pointer


def wanted(t: str) -> bool:
    """`t` is a memory access through a pointer: `*(…)`, or `G[N]`."""
    t = t.strip()
    return t.startswith("*") or (t.endswith("]") and "[" in t and "::" not in t)


def parse(t: str):
    """The address `t` accesses: (root address, offsets, strides, bytes,
    the global's address).
    The offsets are a path as refs._Paths makes them, from ANY for `$p`;
    `strides` (a `$k` index's) step the address, the root's when the path
    is empty; `bytes` is an element's for `G[…]`, else 1."""
    toks = [x[1] for x in fold.tokens([t], pattern=True)]
    p = _Parser(toks, t)
    node = p.expr()
    if p.i != len(toks):
        raise p.bad()
    if node[0] == "deref":
        root, steps, strides = _split(_value(node[1], t), t)
        return root, steps, strides, 1, _named(node, t)
    if node[0] == "index":
        n = _element(node[1], t)
        root, steps, strides = _split(_value(("add", node[1], _scale(node[2], n)), t), t)
        return root, steps, strides, n, _named(node, t)
    raise err.bad_args(
        f"{t!r} is no memory access: write one as dec prints it, *(BASE + OFFSET)",
        "`rda xref to NAME` lists the references to a global itself",
    )


def _named(node, t: str) -> int:
    """The address of the global an access starts from."""
    while node[0] not in ("name", "addr", "any"):
        node = node[1]
    return ANY if node[0] == "any" else _global(node[1], t)


def _split(v, t: str):
    (root, steps), ks = v
    if "$p" in ks:
        raise err.bad_args(f"{t!r}: `$p` is any pointer, as `*($p + 0x280)`; an index is `$k`, as `G[0x2D*$k + 0x50]`")
    if len(ks) > 1:
        raise err.bad_args(f"{t!r}: one `$` index, as `G[0x2D*$k + 0x50]`")
    strides = tuple(abs(c) for c in ks.values() if c)
    if strides and root == ANY:
        raise err.bad_args(
            f"{t!r}: `$p` takes one offset, as `*($p + 0x280)`",
            "`rda xref to '*($p + 0x280)' --all` adds those an index reaches",
        )
    if strides and steps:
        raise err.bad_args(
            f"{t!r}: a `$k` index steps through a table in a global itself, not one a pointer leads to",
            "`rda xref to '*(G + OFFSET)'` takes one element's",
        )
    return root, steps, strides


def _scale(aff, n: int):
    c, ks = aff
    return c * n, {k: v * n for k, v in ks.items()}


class _Parser:
    """`*`, `&`, `+`/`-` a number, casts, parentheses, `NAME[N]`; a number
    may be an index `$k` times one."""

    def __init__(self, toks: list[str], t: str):
        self.toks, self.i, self.t = toks, 0, t

    def bad(self):
        return err.bad_args(
            f"{self.t!r}: write the access as dec prints it: *(BASE + OFFSET), *(*(BASE + O1) + O2), BASE[N]"
        )

    def peek(self) -> str | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self) -> str:
        if self.i >= len(self.toks):
            raise self.bad()
        self.i += 1
        return self.toks[self.i - 1]

    def expr(self):
        node = self.term()
        while self.peek() in ("+", "-"):
            sign = -1 if self.take() == "-" else 1
            node = ("add", node, _scale(self.addend(), sign))
        return node

    def affine(self):
        """`0x2D * $k + 0x50`: (constant, {index: stride})."""
        sign = -1 if self.peek() == "-" and self.take() else 1
        c, ks = _scale(self.addend(), sign)
        while self.peek() in ("+", "-"):
            sign = -1 if self.take() == "-" else 1
            c2, k2 = _scale(self.addend(), sign)
            c += c2
            for k, v in k2.items():
                ks[k] = ks.get(k, 0) + v
        return c, ks

    def addend(self):
        """A number, an index `$k`, or their product."""
        n, var = 1, None
        while True:
            tok = self.take()
            if tok.startswith("$") and var is None:
                var = tok
            else:
                n *= self.number(tok)
            if self.peek() != "*":
                break
            self.take()
        return (0, {var: n}) if var else (n, {})

    def number(self, tok: str | None = None) -> int:
        n = (tok if tok is not None else self.take()).rstrip("uUlL")
        try:
            return int(n, 0)
        except ValueError:
            raise self.bad() from None

    def term(self):
        tok = self.take()
        if tok == "*":
            return ("deref", self.term())
        if tok == "&":
            return ("addr", self.take())
        if tok == "(":
            close = self._close()
            inner = self.toks[self.i : close]
            if inner and inner[-1] == "*" or all(x.isidentifier() for x in inner) and self._starts(close + 1):
                self.i = close + 1  # a cast: offsets are bytes whatever it says
                return self.term()
            node = self.expr()
            if self.take() != ")":
                raise self.bad()
            return node
        if tok.startswith("$"):
            return ("any", tok)  # `$p`: any pointer
        if tok.isidentifier() or "::" in tok:
            if self.peek() == "[":
                self.take()
                n = self.affine()
                if self.take() != "]":
                    raise self.bad()
                return ("index", ("name", tok), n)
            return ("name", tok)
        raise self.bad()

    def _close(self) -> int:
        depth = 1
        for k in range(self.i, len(self.toks)):
            depth += {"(": 1, ")": -1}.get(self.toks[k], 0)
            if depth == 0:
                return k
        raise self.bad()

    def _starts(self, k: int) -> bool:
        return k < len(self.toks) and (self.toks[k] in ("*", "(", "&") or self.toks[k].isidentifier())


def _global(name: str, t: str) -> int:
    ea = target.lookup(name)
    if ea is None:
        raise err.not_found(f"{t}: no global is {name}", "`rda sym ls PATTERN` lists names")
    return ea


def _tinfo(ea: int):
    ti = ida_typeinf.tinfo_t()
    return ti if ida_nalt.get_tinfo(ti, ea) else None


def _element(node, t: str) -> int:
    """The size of what NAME[N] indexes, from NAME's type."""
    ti = _tinfo(_global(node[1], t)) if node[0] == "name" else None
    if ti is not None and (ti.is_array() or ti.is_ptr()):
        n = ti.get_ptrarr_objsize()
        if n and n > 0:
            return n
    raise err.bad_args(f"{t!r}: {node[1]} is no typed array or pointer: write *(BASE + OFFSET), in bytes")


def _value(node, t: str):
    """The path of the address the pointer expression `node` holds, and
    the `$` indexes stepping it: ((root, offsets), {index: stride})."""
    kind = node[0]
    if kind == "any":
        return (ANY, (0,)), {}
    if kind == "name":
        ea = _global(node[1], t)
        ti = _tinfo(ea)
        if ti is not None and (ti.is_array() or ti.is_func()):
            return (ea, ()), {}
        return (ea, (0,)), {}
    if kind == "addr":
        return (_global(node[1], t), ()), {}
    if kind == "add":
        (root, steps), ks = _value(node[1], t)
        c, more = node[2]
        ks = {**ks, **{k: ks.get(k, 0) + v for k, v in more.items()}}
        return ((root, (*steps[:-1], steps[-1] + c)) if steps else (root + c, ())), ks
    if kind == "deref":
        (root, steps), ks = _value(node[1], t)
        if any(ks.values()):
            raise err.bad_args(
                f"{t!r}: a `$k` index steps through a table in a global itself, not one a pointer in it leads to"
            )
        return (root, (*steps, 0)), {}
    if kind == "index":
        return _value(("deref", ("add", node[1], _scale(node[2], _element(node[1], t)))), t)
    raise err.bad_args(f"{t!r}: write the access as *(BASE + OFFSET)")


def _candidates(root: int, image: str | None) -> list[int]:
    """The functions referring to the global holding `root`."""
    head = ida_bytes.get_item_head(root)
    size = max(1, ida_bytes.get_item_size(head))
    found = set()
    for ea in range(head, head + min(size, 1 << 20)):
        for x in ida.refs_to(ea):
            f = ida.func_start(x.frm)
            if f is not None and ida.in_image(ida.image(f), image):
                found.add(f)
    return sorted(found)


def _refs(f: int) -> list[dict]:
    got = _rows.get(f)
    if got is None:
        try:
            got = _rows[f] = table(decompile(f, cache=False), paths=True)
        except err.Err as e:
            got = []
            _rows.failed(f, got, e)
    return got


def xref_to(path, args: dict) -> dict:
    """The accesses to the address `path` (offsets after its root) names."""
    cands = args.get("deref_cands")
    if not _rows.current(cands is not None) or cands is None:
        cands = _candidates(path[0], args.get("image"))
    want = (args.get("function") or "").lower()
    if want:
        cands = [f for f in cands if want in (names.qualified(f) or "").lower()]
    c = ctx.current()
    for f in cands:
        if f in _rows:
            continue
        if c.over():
            done = sum(1 for g in cands if g in _rows)
            return {
                "continue": {"deref_cands": cands},
                "progress": f"decompiling the {len(cands)} functions that refer to {names.loc(path[0])}: {done} done",
            }
        _refs(f)
    _rows.note_failed(cands)
    key = [path[0], list(path[1])]
    rows = []
    for f in cands:
        for r in _refs(f):
            p = r.get(PATH)
            if p is None or [p[0], list(p[1])] != key or not r.get("address"):
                continue
            ea = int(r["address"], 16)
            rows.append(
                fmt.row(
                    {
                        "from": r["address"],
                        "image": ida.image(ea),
                        "function": names.qualified(f),
                        "loc": names.loc(ea),
                        "kind": "write" if r.get("kind") == "store" else "read",
                        "line": r.get("line"),
                        "size": r.get("size"),
                        "value": r.get("value"),
                        "use": r.get("use"),
                    }
                )
            )
    rows.sort(key=lambda r: r["from"])
    return fmt.rows(rows, args, field="loc")
