"""C++ classes: `class ls`, `class get`, `class slots`, `class fields`.
Classes come from vtable symbols, IOKit's OSMetaClass registrations, RTTI,
and the methods vtables hold of bases with no vtable here (cxx/)."""

import difflib

import ida_typeinf

from . import ctx, err, fmt, hooks, ida, names
from .cxx import classes as reg_mod
from .cxx import current, rtti, types, vtables
from .decomp import OfC
from .registry import command


class _Class:
    """A class as the commands show it: its name, vtable (None: an abstract
    class whose vtable the compiler left out), registration (None: not an
    IOKit class) and metaclass vtable's address point."""

    def __init__(self, name, key, vt, reg, ti, metaclass):
        self.name, self.key, self.vt, self.reg, self.ti, self.metaclass = name, key, vt, reg, ti, metaclass


def _all(m) -> list[_Class]:
    """Every class, by name: from vtables, registrations and RTTI, and the
    bases known by the methods vtables hold of them. A registered class's
    `C::MetaClass` is its `metaclass`, not a class of its own."""
    metas = m.metaclasses()
    out, seen = [], set()
    for vt in m.vtables:
        key = vt.key or ""
        outer = key.removesuffix("9MetaClass")
        if outer != key and outer in m.regs:
            continue
        seen.add(key)
        out.append(_Class(vt.cls, key, vt, m.regs.get(key), m.rtti.get(key), metas.get(key)))
    for key in [*m.regs, *m.rtti, *sorted(m.lin.inherited_classes())]:
        if key not in seen:
            seen.add(key)
            out.append(_Class(reg_mod.printed(key), key, None, m.regs.get(key), m.rtti.get(key), metas.get(key)))
    out.sort(key=lambda c: c.name)
    return out


def _bases(c: _Class) -> list[str] | None:
    if c.reg is not None and c.reg.base is not None:
        return [reg_mod.printed(c.reg.base)]
    if c.ti is not None and c.ti.bases:
        return [reg_mod.printed(b) for b in c.ti.bases]
    return None


def _row(m, c: _Class) -> dict:
    return fmt.row(
        {
            "class": c.name,
            "image": ida.image(c.vt.start) if c.vt is not None else None,
            "bases": _bases(c),
            # registered with a base the database can't name: another image's (the kernel's)
            "foreign_base": c.reg is not None and c.reg.base is None and c.reg.external,
            "size": m.size(c.key, c.name),
            "vtable": fmt.addr(c.vt.point) if c.vt is not None else None,
            "slots": len(c.vt.entries) if c.vt is not None else None,
            "metaclass": fmt.addr(c.metaclass) if c.metaclass is not None else None,
            "typeinfo": fmt.addr(c.ti.ea) if c.ti is not None else None,
        }
    )


def find(m, t: str) -> _Class:
    """The class named `t` exactly, else the only one whose name contains
    it (a note says so)."""
    t = t.strip().removesuffix("::vtable")
    every = _all(m)
    for c in every:
        if c.name == t:
            return c
    low = t.lower()
    hits = [c for c in every if low in c.name.lower()]
    if len(hits) == 1:
        ctx.note(f"no class is named {t!r}: took {hits[0].name}, the only one whose name contains it")
        return hits[0]
    if hits:
        shown = ", ".join(c.name for c in hits[:5]) + (", …" if len(hits) > 5 else "")
        raise err.not_found(f"no class is named {t!r}; {len(hits)} contain it: {shown}", "give the full name")
    close = difflib.get_close_matches(t, [c.name for c in every], n=3, cutoff=0.6)
    if not every:
        raise err.not_found(f"no class {t!r}: the database has no vtable symbols or OSMetaClass registrations")
    raise err.not_found(
        f"no class {t!r}", f"did you mean {', '.join(close)}?" if close else "`rda class ls PATTERN` lists them"
    )


@command("class_ls")
def class_ls(args: dict) -> dict:
    m = current()
    return fmt.rows((_row(m, c) for c in _all(m)), args, field="class")


@command("class_get")
def class_get(args: dict) -> dict:
    m = current()
    c = find(m, args["target"])
    d = _row(m, c)
    tree = m.lin.regs  # registrations, and RTTI's primary bases
    chain = reg_mod.ancestors(tree, c.key) if c.key in tree else [c.key]
    if len(chain) > 2:
        d["ancestors"] = [reg_mod.printed(k) for k in chain[1:]]
    derived = sorted(reg_mod.printed(k) for k, r in tree.items() if r.base == c.key)
    derived += sorted(reg_mod.printed(k) for k, ti in m.rtti.items() if c.key in ti.bases[1:])
    if c.vt is None and c.key in m.lin.inherited_classes():  # known by the vtables holding its methods
        derived += sorted({vt.cls for vt in m.lin.heirs(c.key)} - set(derived))
    if derived:
        d["derived"] = derived
    if c.vt is not None:
        d["pure"] = sum(1 for e in c.vt.entries if vtables.pure(e)) or None
    t = ida_typeinf.tinfo_t()
    if t.get_named_type(None, c.name) and not t.is_forward_decl():
        d["type"] = c.name
    return {"data": fmt.row(d)}


@command("class_slots")
def class_slots(args: dict) -> dict:
    m = current()
    c = find(m, args["target"])
    if c.vt is not None:
        rows = _slots(m, c.name, c.vt)
        have = {vt.key for vt in m.vtables}
        for vt in vtables.others(c.vt):  # its other bases'
            base = rtti.base_at(m.rtti, c.key, vt.offset, have)
            of = {"base": base and reg_mod.printed(base), "offset": fmt.hx(vt.offset)}
            rows += [fmt.row({**r, **of}) for r in _slots(m, c.name, vt, first=False)]
        return fmt.rows(rows, args, field="target")
    holders = _holders(m, c)
    if not holders:
        raise err.not_found(
            f"{c.name} has no vtable here (an abstract class: the compiler left it out), nor does a class "
            "deriving from it",
            f"`rda class get {fmt.word(c.name)}` shows the classes deriving from it",
        )
    shown = ", ".join(vt.cls for vt in holders[:5]) + (f" and {len(holders) - 5} more" if len(holders) > 5 else "")
    ctx.note(
        f"{c.name} has no vtable here (an abstract class: the compiler left it out): its slots as the vtables "
        f"of the classes nearest it that have one hold them ({shown}), theirs after its"
    )
    rows = [{"class": vt.cls, **r} for vt in holders for r in _slots(m, vt.cls, vt)]
    return fmt.rows(rows, args, field="target")


def _slots(m, name: str, vt, first: bool = True) -> list[dict]:
    """The rows of vtable `vt`, class `name`'s (`first`: its first base's,
    whose open slots the classes deriving from it tell)."""
    w = ida.width()
    out = []
    member = dict(enumerate(types.members(m, vt))) if first else {}
    for i, e in enumerate(vt.entries):
        r = {"slot": fmt.hx(i * w), "loc": names.loc(e.cell), "address": fmt.addr(e.cell), "target": vtables.held(e)}
        if vtables.pure(e):
            r["pure"] = True
        elif e.target is not None and ida.foreign(e.target):
            r["foreign"] = True
        if first and vtables.open_slot(e):
            _, src = member[i]
            if src is not e:  # the method as the classes deriving from it hold it
                r["method"] = f"{name}::{types.method_name(vtables.held(src))}"
        out.append(fmt.row(r))
    return out


def _holders(m, c: _Class) -> list:
    """The vtables of the classes nearest `c` among those deriving from it
    that have one: down the class tree (registrations, RTTI's primary
    bases), else the vtables holding its methods. Their slots begin with
    its."""
    kids: dict[str, list[str]] = {}
    for k, r in m.lin.regs.items():
        if r.base is not None:
            kids.setdefault(r.base, []).append(k)
    out, todo, seen = [], [c.key], {c.key}
    while todo:
        k = todo.pop(0)
        for kid in sorted(kids.get(k, [])):
            if kid in seen:
                continue
            seen.add(kid)
            vt = m.by_class.get(reg_mod.printed(kid))
            if vt is not None:
                out.append(vt)
            else:
                todo.append(kid)
    if not out and c.key in m.lin.inherited_classes():
        out = list(m.lin.heirs(c.key))
    return sorted(out, key=lambda vt: vt.cls)


# -- class fields

_named: dict = {"rev": None, "methods": {}}  # class → its methods, by name
_made = OfC()  # method → its accesses of `this`


def _methods(m, c: _Class) -> tuple[list[int], int]:
    """The functions named as `c`'s methods (`Class::name`, not a nested
    class's). Of classes that share a name, those its vtables hold, and how
    many none does: any of them may have those."""
    if _named["rev"] != hooks.revision():
        _named.update(rev=hooks.revision(), methods={})
    got = _named["methods"].get(c.name)
    if got is None:
        shared = m.lin.sharing(c.key)
        prefix = (c.name if shared is None else reg_mod.printed(shared)) + "::"
        fs = [
            f
            for f in ida.functions()
            if (n := names.qualified(f) or "").startswith(prefix) and "::" not in n[len(prefix) :]
        ]
        held = m.lin.alike.get(shared)
        got = (fs, 0) if held is None else ([f for f in fs if held.get(f) == {c.key}], sum(f not in held for f in fs))
        _named["methods"][c.name] = got
    return got


def _accesses(f: int) -> list[tuple]:
    """What `f`'s C reads and writes at a fixed offset from its first
    parameter (`this`): (offset, size, kind, field, whether a store reads
    too)."""
    from . import refs
    from .decomp import decompile

    cf = decompile(f, cache=False)
    if not len(cf.argidx):
        return []
    this = cf.get_lvars()[cf.argidx[0]].name
    return [
        (int(r["offset"], 16), r.get("size"), r["kind"], r.get("field"), refs.compound(r))
        for r in refs.table(cf)
        if r.get("base") == this and "index" not in r and "offset" in r
    ]


def _member_at(name: str, off: int) -> str | None:
    """The member of type `name` at byte `off`: `Class.member`, a base's as
    `Base.member`."""
    from .ltypes import member_at

    t = ida_typeinf.tinfo_t()
    if not t.get_named_type(None, name) or not t.is_struct():
        return None
    found = member_at(t, off * 8)
    if found is None:
        return None
    owner, member, start, at = found
    if start != at or member.startswith("gap"):
        return None
    return f"{owner or name}.{member}"


@command("vtable_keys")
def vtable_keys(args: dict) -> dict:
    """Each function a vtable here holds, with its class and its slot's
    discriminator: [[function, class, discriminator], …]. The
    discriminator is the authenticated pointer's diversity as linked
    (vtables.discriminators), the hash of the method's mangled name as
    first declared, which stays when the slot moves: `export --for`
    matches a virtual method by them."""
    m = current()
    discs = m.discriminators
    out = []
    for vt in m.vtables:
        for e in vt.entries:
            t = e.target
            if t is None or vtables.pure(e) or ida.foreign(t) or ida.func_start(t) != t:
                continue
            if (k := discs.get(e.cell)) is not None:
                out.append([t, vt.cls, k])
    return {"data": out}


@command("class_fields")
def class_fields(args: dict) -> dict:
    """The members a class's methods read and write, as `this + offset`
    in their C: one row per offset (its widest access, reads and writes,
    the methods), named where the class's type has a member there. The
    methods are decompiled once while their C stays, a slice at a time."""
    m = current()
    c = find(m, args["target"])
    _made.current(bool(args.get("decompiling")))
    fs, unsure = _methods(m, c)
    if unsure:
        ctx.note(
            f"{unsure} more method{'s' * (unsure > 1)} may be {c.name}'s or another class's of that name: not read here"
        )
    if not fs:
        raise err.not_found(
            f"no function here is named as a method of {c.name} ({c.name}::…)",
            f"`rda class slots {fmt.word(c.name)}` lists what its vtable holds",
        )
    todo = [f for f in fs if f not in _made]
    over = ctx.current().over
    for i, f in enumerate(todo):
        if i and over():  # one method at least each slice: one may take seconds
            done = len(fs) - len(todo) + i
            return {
                "continue": {"decompiling": True},
                "progress": f"decompiling {c.name}'s methods: {done} of {len(fs)}",
            }
        try:
            _made[f] = _accesses(f)
        except err.Err as e:
            _made.failed(f, None, e)
    at: dict[int, dict] = {}
    for f in fs:
        for off, size, kind, field, both in _made.get(f) or ():
            e = at.setdefault(off, {"sizes": set(), "reads": 0, "writes": 0, "in": [], "field": None})
            if size:
                e["sizes"].add(size)
            e["reads"] += kind == "load" or both
            e["writes"] += kind == "store"
            if f not in e["in"]:
                e["in"].append(f)
            e["field"] = e["field"] or field
    failed = [f for f in fs if _made.get(f) is None]
    if failed:
        ctx.note(
            f"{len(failed)} of {c.name}'s {len(fs)} methods didn't decompile: "
            + ", ".join(names.qualified(f) for f in failed[:3])
            + (" …" if len(failed) > 3 else "")
        )
    rows = []
    for off in sorted(at):
        e = at[off]
        sizes = sorted(e["sizes"])
        rows.append(
            fmt.row(
                {
                    "offset": fmt.hx(off),
                    "size": sizes[-1] if sizes else None,
                    "sizes": sizes if len(sizes) > 1 else None,
                    "reads": e["reads"],
                    "writes": e["writes"],
                    "member": e["field"] or _member_at(c.name, off),
                    "methods": len(e["in"]),
                    "in": [names.distinct(f) for f in e["in"][:3]]
                    + ([f"… {len(e['in']) - 3} more"] if len(e["in"]) > 3 else []),
                }
            )
        )
    return fmt.rows(rows, args, field="member")
