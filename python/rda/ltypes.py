"""The database's types: `type ls`, `type get`, `type create`, `type rm`,
`type field` (a structure's member at an offset: field maps), `type apply`
(what the data at an address is, or a function's prototype)."""

import contextlib
import difflib
import re

import ida_bytes
import ida_ida
import ida_nalt
import ida_typeinf
import ida_undo

from . import ctx, err, fmt, hooks, ida, imports, names, origin, target, templates
from .edit import HISTORY, exact, point
from .registry import command

_PRINT = ida_typeinf.PRTYPE_MULTI | ida_typeinf.PRTYPE_TYPE | ida_typeinf.PRTYPE_DEF | ida_typeinf.PRTYPE_SEMI


def member_at(t: ida_typeinf.tinfo_t, bit_off: int) -> tuple[str, str, int, int] | None:
    """The member of structure `t` that bit `bit_off` is in, through its
    bases (`struct D : B`: B's members are B's): the name of the structure
    declaring it, its name, its bit offset there and the bit offset asked
    for there; None for none."""
    t = ida_typeinf.tinfo_t(t)
    while True:
        udm = ida_typeinf.udm_t()
        udm.offset = bit_off
        if t.find_udm(udm, ida_typeinf.STRMEM_OFFSET) < 0:
            return None
        size = udm.type.get_size() * 8 if udm.is_baseclass() else udm.size
        if not udm.offset <= bit_off < udm.offset + max(size, 1):
            return None
        if not udm.is_baseclass():
            return t.get_type_name() or "", udm.name, udm.offset, bit_off
        bit_off -= udm.offset
        t = ida_typeinf.tinfo_t(udm.type)


def bases(t: ida_typeinf.tinfo_t) -> list[tuple[str, int, int]]:
    """`t`'s bases (`struct D : B`): name, bit offset, bit size."""
    udt = ida_typeinf.udt_type_data_t()
    if not t.get_udt_details(udt):
        return []
    return [(m.type.get_type_name() or "", m.offset, m.type.get_size() * 8) for m in udt if m.is_baseclass()]


def member_names(t: ida_typeinf.tinfo_t) -> list[str]:
    """The names of `t`'s members, its bases' first."""
    out = []
    for b, _, _ in bases(t):
        bt = ida_typeinf.tinfo_t()
        if bt.get_named_type(None, b):
            out += member_names(bt)
    udt = ida_typeinf.udt_type_data_t()
    if t.get_udt_details(udt):
        out += [m.name for m in udt if m.name and not m.is_baseclass()]
    return out


def member_named(t: ida_typeinf.tinfo_t, name: str, at: int = 0) -> tuple[str, int] | None:
    """The member of structure `t` named `name`, its own or a base's: the
    name of the structure declaring it and its bit offset in `t`."""
    udm = ida_typeinf.udm_t()
    udm.name = name
    if t.find_udm(udm, ida_typeinf.STRMEM_NAME) >= 0 and not udm.is_baseclass():
        return t.get_type_name() or "", at + udm.offset
    for b, off, _ in bases(t):
        bt = ida_typeinf.tinfo_t()
        if bt.get_named_type(None, b) and (found := member_named(bt, name, at + off)) is not None:
            return found
    return None


def _kind(t: ida_typeinf.tinfo_t) -> str:
    for test, kind in (
        (t.is_typedef, "typedef"),
        (t.is_struct, "struct"),
        (t.is_union, "union"),
        (t.is_enum, "enum"),
        (t.is_func, "func"),
        (t.is_forward_struct, "struct"),
        (t.is_forward_union, "union"),
        (t.is_forward_enum, "enum"),
    ):
        if test():
            return kind
    return "type"


def _types():
    """(name, tinfo) of every local type."""
    for i in range(1, ida_typeinf.get_ordinal_limit()):
        name = ida_typeinf.get_numbered_type_name(None, i)
        t = ida_typeinf.tinfo_t()
        if name and t.get_numbered_type(None, i):
            yield name, t


def find(name: str) -> ida_typeinf.tinfo_t:
    """The local type `name` (`named`); else an error with close names."""
    t = ida_typeinf.tinfo_t()
    bare = re.sub(r"^(struct|union|enum|class)\s+", "", name.strip())
    n = named(bare)
    if n is not None and t.get_named_type(None, n):
        return t
    close = difflib.get_close_matches(bare, [n for n, _ in _types()], n=3, cutoff=0.6)
    raise err.not_found(
        f"no type {name!r}", f"did you mean {', '.join(close)}?" if close else "`rda type ls PATTERN` lists them"
    )


class _Member:
    """A structure member, copied out of IDA's list (its items die with it)."""

    def __init__(self, m):
        self.offset, self.size, self.name = m.offset, m.size, m.name
        self.type, self.cmt = str(m.type), m.cmt
        self.gap, self.bitfield = m.is_gap(), m.is_bitfield()


def _members(t: ida_typeinf.tinfo_t) -> list[_Member]:
    udt = ida_typeinf.udt_type_data_t()
    return [_Member(m) for m in udt] if t.get_udt_details(udt) else []


def c_text(name: str, t: ida_typeinf.tinfo_t) -> str:
    """`t` as C that `type create` takes back: members indented, each
    structure member's offset in a comment (a fixed layout's `__at(…)`
    says it already)."""
    lines = (t._print(name, _PRINT) or "").splitlines()
    members = _members(t) if t.is_udt() else []
    out, depth, i = [], 0, 0
    inside = [j for j, s in enumerate(lines) if s.strip() not in ("{", "}", "};") and 0 < j < len(lines)]
    fixed = t.is_struct() and t.is_fixed_struct()
    numbered = t.is_udt() and not fixed and len(inside) == len(members)
    for j, line in enumerate(lines):
        s = line.strip()
        if s.startswith("}"):
            depth = max(0, depth - 1)
        prefix = ""
        if numbered and j in inside and depth == 1:
            m = members[i]
            prefix = f"/* {fmt.hx(m.offset // 8)} */ "
            i += 1
        out.append("  " * depth + prefix + s)
        if s.endswith("{"):
            depth += 1
    return fmt.text("\n".join(out))


def _row(name: str, t: ida_typeinf.tinfo_t) -> dict:
    size = t.get_size()
    n = t.get_udt_nmembers() if t.is_udt() else t.get_enum_nmembers() if t.is_enum() else -1
    return fmt.row(
        {
            "name": name,
            "kind": _kind(t),
            "size": size if 0 <= size < ida.BADADDR else None,
            "members": n if n >= 0 else None,
            "fixed": t.is_struct() and t.is_fixed_struct(),
            "declared": t.is_forward_decl(),  # only declared (`struct IOGPUTask;`): no members, no size
        }
    )


@command("type_ls")
def type_ls(args: dict) -> dict:
    return fmt.rows((_row(n, t) for n, t in _types()), args)


def describe(name: str, t: ida_typeinf.tinfo_t) -> dict:
    """A type's row, its C (`code`), and its fields or enumerators."""
    r = _row(name, t)
    if t.is_udt():
        r["fields"] = [
            fmt.row(
                {
                    "offset": fmt.hx(m.offset // 8),
                    "name": m.name,
                    "type": fmt.text(m.type),
                    "size": m.size // 8 if not m.bitfield else None,
                    "bits": m.size if m.bitfield else None,
                    "gap": m.gap,
                    "comment": m.cmt or None,  # a Go field's tag (`json:"id"`)
                }
            )
            for m in _members(t)
        ]
    elif t.is_enum():
        edt = ida_typeinf.enum_type_data_t()
        t.get_enum_details(edt)
        r["values"] = [{"name": e.name, "value": fmt.hx(e.value)} for e in edt]
    r["code"] = c_text(name, t)
    return r


@command("type_get")
def type_get(args: dict) -> dict:
    out = []
    for n in args["targets"]:
        t = find(n)
        out.append(describe(t.get_type_name() or n.strip(), t))
    return {"rows": out, "total": len(out)}


# -- names with template arguments


_KEYS: dict = {"revision": None, "names": {}}


def named(name: str) -> str | None:
    """The local type's name `name` stands for: itself, else one spelt the
    same but for spaces (`Ring<A, B>` for `Ring<A,B>`); None without one."""
    if ida_typeinf.tinfo_t().get_named_type(None, name):
        return name
    if "<" not in name:
        return None
    if _KEYS["revision"] != hooks.local_types_revision():  # every type's name read again: once per change
        every = (ida_typeinf.get_numbered_type_name(None, i) for i in range(1, ida_typeinf.get_ordinal_limit()))
        _KEYS["names"] = {templates.key(n): n for n in every if n and "<" in n}
        _KEYS["revision"] = hooks.local_types_revision()
    return _KEYS["names"].get(templates.key(name))


def hidden(text: str) -> tuple[str, dict[str, str]]:
    """`text` with a placeholder word for each name with template
    arguments, and placeholder → the name (an existing type's spelling)."""
    out, found = templates.hide(text)
    return out, {ph: named(n) or n for ph, n in found.items()}


@contextlib.contextmanager
def placeholders(found: dict[str, str]):
    """The existing types of these names renamed to their placeholders
    meanwhile, so IDA's parser finds them; then every placeholder type,
    made meanwhile too, renamed back. IDA's references follow a rename:
    what was parsed names the real types."""
    for ph, n in found.items():
        t = ida_typeinf.tinfo_t()
        if t.get_named_type(None, n):
            t.rename_type(ph)
    try:
        yield
    finally:
        for ph, n in found.items():
            t = ida_typeinf.tinfo_t()
            if t.get_named_type(None, ph):
                t.rename_type(n)


# -- create


def _declarations(text: str) -> list[str]:
    """Top-level declarations: split at `;` outside braces and parentheses."""
    out, depth, cur = [], 0, []
    for c in text:
        cur.append(c)
        if c in "{(":
            depth += 1
        elif c in "})":
            depth -= 1
        elif c == ";" and depth == 0:
            if "".join(cur).strip(" \n\t;"):
                out.append("".join(cur).strip())
            cur = []
    if "".join(cur).strip():
        out.append("".join(cur).strip() + ";")
    return out


_DECLARED = re.compile(
    r"^\s*(?:typedef\b.*?\b(\w+(?:::\w+)*)\s*(?:\[[^]]*\])*\s*;\s*$"
    r"|(?:struct|union|enum|class)\s+(?:__\w+(?:\([^)]*\))?\s+)*(\w+(?:::\w+)*))",
    re.S,
)


def _name_of(decl: str) -> str | None:
    m = _DECLARED.match(decl)
    return (m.group(1) or m.group(2)) if m else None


def _parses(text: str) -> bool:
    """`text` parses, tried under an undo point and reverted."""
    ida_undo.create_undo_point("rda", "probe")
    try:
        return ida_typeinf.parse_decls(None, text, None, ida_typeinf.HTI_DCL) == 0
    finally:
        ida_undo.perform_undo()


_KEYWORDS = frozenset(
    "struct union enum class typedef const volatile unsigned signed char short int long float double void "
    "bool _Bool __int8 __int16 __int32 __int64 __int128 __fastcall __cdecl __stdcall __thiscall __usercall "
    "__hidden __fixed __at __attribute__ __packed __unaligned __ptr32 __ptr64 __cppobj".split()
)


def why(decl: str, member: bool = False) -> str:
    """What IDA rejects in a declaration: the member that doesn't parse, and
    the unknown types in it."""
    body = re.search(r"\{(.*)\}", decl, re.S)
    culprit = decl
    if body is not None:
        for m in _declarations(body.group(1)):
            probe = ida_typeinf.tinfo_t()
            if ida_typeinf.parse_decl(probe, None, f"struct __rda_probe {{ {m} }};", ida_typeinf.PT_SIL) is None:
                culprit, member = m, True
                break
    unknown = []
    if body is not None and not member:
        # Every member parses: the words around them are names, not types.
        shown = culprit if len(culprit) < 120 else culprit[:117] + "…"
        return f"`{shown}`"
    bare = re.sub(r"/\*.*?\*/|__\w+\([^)]*\)", " ", culprit, flags=re.S)  # comments, `__at(0x10)`
    for word in re.findall(r"\b[A-Za-z_]\w*", bare):
        if word in _KEYWORDS or ida_typeinf.tinfo_t().get_named_type(None, word) or word in unknown:
            continue
        probe = ida_typeinf.tinfo_t()
        if ida_typeinf.parse_decl(probe, None, f"{word} __rda_probe;", ida_typeinf.PT_SIL) is None:
            unknown.append(word)
    if member and unknown:
        unknown = unknown[:-1]  # the last word is the member's own name
    shown = culprit if len(culprit) < 120 else culprit[:117] + "…"
    return f"`{shown}`" + (f": unknown type {', '.join(unknown)}" if unknown else "")


_FIXED = re.compile(r"\b__fixed\s*\(\s*([^)]*?)\s*\)\s*")


def _unfixed(decls: list[str]) -> dict[str, int]:
    """`struct __fixed(N) X { int a; … };` with no member at an `__at`
    (which IDA's parser wants on each): the members in order, the size set
    after. Rewrites those declarations without `__fixed`; their names and
    sizes."""
    out = {}
    for k, d in enumerate(decls):
        head, brace, body = d.partition("{")
        m = _FIXED.search(head)
        if m is None or not brace or not re.match(r"\s*struct\b", head):
            continue
        members = _declarations(body.rpartition("}")[0])
        at = sum(1 for x in members if "__at" in x)
        name = _name_of(d) or "?"
        if at and at < len(members):
            raise err.bad_args(
                f"struct {name} is __fixed: give every member an __at(OFFSET), or none (they are laid out in order)"
            )
        if at:
            continue
        try:
            out[name] = int(m.group(1), 0)
        except ValueError:
            raise err.bad_args(f"__fixed({m.group(1)}) in struct {name}: a size, 0xC8 or 200") from None
        decls[k] = head[: m.start()] + " " + head[m.end() :] + brace + body
    return out


def _fix_sizes(sizes: dict[str, int]) -> None:
    """The structures `_unfixed` took apart: fixed, that size."""
    for name, size in sizes.items():
        t = ida_typeinf.tinfo_t()
        if not t.get_named_type(None, name):
            continue
        if t.get_size() > size:
            raise err.bad_args(f"struct {name}'s members take {fmt.hx(t.get_size())} bytes: more than __fixed")
        if t.set_fixed_struct(True) != ida_typeinf.TERR_OK or t.set_struct_size(size) != ida_typeinf.TERR_OK:
            raise err.Err("rejected", f"IDA would not make struct {name} {fmt.hx(size)} bytes long")
        t.set_named_type(None, name, ida_typeinf.NTF_REPLACE)


@command("type_create")
def type_create(args: dict) -> dict:
    """Types from C declarations; a type of the same name is replaced. IDA's
    extensions work: `struct __fixed(0x1e58) X { __at(0x550) Y *p; };` (or
    with no `__at`: the members in order, the structure that big), and
    names with template arguments (`struct Ring<Entry> {…}`), which IDA's
    parser reads as placeholders. Nothing changes when any declaration
    fails."""
    if not _declarations(args["c"]):
        raise err.bad_args("no declaration in the text")
    text, found = hidden(args["c"])
    decls = _declarations(text)
    sizes = _unfixed(decls)
    text = "\n".join(decls)  # each ends in `;`, the last one too
    made = [(n, named(n) is not None) for d in decls if (n := templates.show(_name_of(d) or "", found))]
    point("type create " + ", ".join(n for n, _ in made))
    with placeholders(found):
        bad = None
        if ida_typeinf.parse_decls(None, text, None, ida_typeinf.HTI_DCL) > 0:
            bad = next((d for k, d in enumerate(decls) if not _parses("\n".join(decls[: k + 1]))), decls[-1])
            bad = templates.show(why(bad), found)
    if bad is not None:
        ida_undo.perform_undo()
        HISTORY.pop()
        raise err.bad_args(f"IDA cannot parse {bad}", "nothing changed")
    try:
        _fix_sizes({templates.show(n, found): s for n, s in sizes.items()})
    except err.Err:
        ida_undo.perform_undo()
        HISTORY.pop()
        raise
    _forget()
    rows = []
    for name, _ in made:
        origin.claim("types", name)
    for name, existed in made:
        t = ida_typeinf.tinfo_t()
        if t.get_named_type(None, name):
            rows.append(fmt.row({**_row(name, t), "replaced": existed}))
    return {"rows": rows, "total": len(rows)}


@command("type_rm")
def type_rm(args: dict) -> dict:
    targets = [find(n).get_type_name() or n.strip() for n in args["targets"]]  # as IDA spells each
    point("type rm " + ", ".join(targets))
    for n in targets:
        if not ida_typeinf.del_named_type(None, n, ida_typeinf.NTF_TYPE):
            raise err.Err("rejected", f"IDA would not delete {n}", "`rda undo` reverts the others")
    _forget()
    return {"rows": [{"removed": n} for n in targets], "total": len(targets)}


# -- fields


def _offset(v) -> int:
    s = str(v).strip()
    try:
        off = int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    except ValueError:
        raise err.bad_args(f"bad offset {v!r}", "0x550 or 1360") from None
    if not 0 <= off < 1 << 60:  # in bits, 64 of them
        raise err.bad_args(f"no structure has an offset {s}")
    return off


def parse_type(decl: str) -> ida_typeinf.tinfo_t:
    """A type as written: a name (`AGXFirmware`), or C (`AGXFirmware *`,
    `unsigned int[4]`)."""
    t = ida_typeinf.tinfo_t()
    d = decl.strip().rstrip(";")
    if t.get_named_type(None, d):
        return t
    if ida_typeinf.parse_decl(t, None, d + ";", ida_typeinf.PT_SIL | ida_typeinf.PT_TYP) is not None:
        return t
    simple = _decorated(d)  # `Ring<Entry> *`, `Ring<Entry>[4]`: no renames (the C++ pass's parameters)
    if simple is not None:
        return simple
    text, found = hidden(d)
    with placeholders(found):
        if found and ida_typeinf.parse_decl(t, None, text + ";", ida_typeinf.PT_SIL | ida_typeinf.PT_TYP) is not None:
            return t
        raise err.bad_args(f"IDA cannot parse the type {templates.show(why(text), found)}")


_DECOR = re.compile(r"^(?P<name>.*?[^\s*&\[\]])\s*(?P<deco>(?:\*|\[\s*(?:0x[0-9a-fA-F]+|\d+)\s*\]|\s)*)$")


def _decorated(d: str) -> ida_typeinf.tinfo_t | None:
    """A named type (any spelling: templates, `::`) with pointers and array
    sizes after it, built without IDA's parser."""
    m = _DECOR.match(d)
    base = ida_typeinf.tinfo_t()
    n = named(re.sub(r"^(struct|union|enum|class)\s+", "", m["name"].strip())) if m is not None else None
    if n is None or not base.get_named_type(None, n):
        return None
    t = base
    for _ in re.findall(r"\*", m["deco"]):
        ptr = ida_typeinf.tinfo_t()
        ptr.create_ptr(t)
        t = ptr
    for n in reversed(re.findall(r"\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]", m["deco"])):
        arr = ida_typeinf.tinfo_t()
        arr.create_array(t, int(n, 0))
        t = arr
    return t


def _defined(name: str) -> ida_typeinf.tinfo_t:
    """`struct name;` made a structure: empty, as big as the class's
    objects when its registration or kalloc_type view says (cxx.sizes)."""
    from .cxx import classes, current

    m = current()
    size = m.size(next((k for k in m.regs if classes.printed(k) == name), None), name)
    t = ida_typeinf.tinfo_t()
    t.create_udt(ida_typeinf.udt_type_data_t(), ida_typeinf.BTF_STRUCT)
    if size:
        t.set_fixed_struct(True)
        t.set_struct_size(size)
    t.set_named_type(None, name, ida_typeinf.NTF_REPLACE)
    return find(name)


@command("type_field")
def type_field(args: dict) -> dict:
    """The member at an offset of a structure: set it (`name`, `type`),
    replacing the members it overlaps (past the end, the structure grows),
    or remove it (`rm`)."""
    t = find(args["struct"])
    sname = t.get_type_name() or args["struct"].strip()  # as IDA spells it
    if t.is_forward_decl() and not t.is_union():  # only declared: a class's, defined now
        t = _defined(sname)
    if not t.is_struct():
        raise err.bad_args(f"{sname} is a {_kind(t)}, not a structure")
    off = _offset(args["offset"])
    members = [m for m in _members(t) if not m.gap]
    if args.get("rm"):
        at = next((m.offset for m in members if m.offset // 8 == off), None)  # a byte's bit fields: the first
        if at is None:
            raise err.not_found(
                f"no member of {sname} at {fmt.hx(off)}", f"`rda type get {fmt.word(sname)}` lists them"
            )
        point(f"type field {sname} {fmt.hx(off)} rm")
        if t.del_udm(t.find_udm(at)) != ida_typeinf.TERR_OK:
            raise err.Err("rejected", f"IDA would not remove {sname}'s member at {fmt.hx(off)}")
        origin.claim("types", sname)
        _forget()
        return {"data": describe(sname, find(sname))}
    name, tdecl = args["name"].strip(), args["type"]
    mt = parse_type(tdecl)
    size = mt.get_size()
    if size <= 0 or size >= ida.BADADDR:
        raise err.bad_args(f"{tdecl!r} has no size: a member needs one")
    if any(m.name == name and m.offset != off * 8 for m in members):
        raise err.Err("name_taken", f"{sname} has a member {name} at another offset", "pick another name")
    base = next(((b, o) for b, o, n in bases(t) if o < (off + size) * 8 and off * 8 < o + n), None)
    if base is not None:  # replacing it would drop every member it brings
        bname, bat = base
        raise err.bad_args(
            f"{fmt.hx(off)} of {sname} is in its base {bname}",
            f"`rda type field {fmt.word(bname)} {fmt.hx(off - bat // 8)} {name} {fmt.word(tdecl)}`: {sname}'s methods see it too",
        )
    over = [m.name for m in members if m.offset < (off + size) * 8 and off * 8 < m.offset + m.size]
    cmt = next((m.cmt for m in members if m.offset == off * 8), "")
    point(f"type field {sname} {fmt.hx(off)} {name} {tdecl}")
    try:
        t.add_udm(name, mt, off * 8, ida_typeinf.ETF_MAY_DESTROY)
        if cmt:  # what was said of the member there
            t.set_udm_cmt(t.find_udm(off * 8), cmt)
    except ValueError as e:
        ida_undo.perform_undo()
        HISTORY.pop()
        raise err.Err("rejected", f"IDA would not put {name} at {fmt.hx(off)} of {sname}: {e}") from None
    origin.claim("types", sname)
    _forget()
    if over:
        ctx.note(f"replaced {', '.join(over)}")
    _unsized_elements(mt)
    return {"data": describe(sname, find(sname))}


def _unsized_elements(t: ida_typeinf.tinfo_t) -> None:
    """An array of a class rda knows no size for (only its `__vftable`):
    its elements are 8 bytes here, which is wrong."""
    if not t.is_array():
        return
    e = t.get_array_element()
    if e.is_struct() and not e.is_fixed_struct() and e.get_udt_nmembers() == 1:
        n = e.get_type_name()
        ctx.note(
            f"{n} is {e.get_size()} bytes here (rda knows no size for it): a member at its end sizes it "
            f"(`rda type field {fmt.word(n)} OFFSET tail __int64`)"
        )


# -- apply


def _named_proto(decl: str) -> str:
    """`int (char *)` with a name, `int f(char *)`: not the function's, which
    may be a word of IDA's C (`__pure`)."""
    i = decl.find("(")
    return f"{decl[:i].rstrip()} f{decl[i:]}"


def _prototype(tif: ida_typeinf.tinfo_t, decl: str, t_: str) -> None:
    """`decl` parsed into `tif` as a function's prototype, its name optional.
    Named first: IDA 9.5 drops the parameters' names from a prototype
    without one (`int (int x)` reads as `int (int)`)."""
    text, found = hidden(decl)
    with placeholders(found):
        if any(
            ida_typeinf.parse_decl(tif, None, d + ";", ida_typeinf.PT_SIL) is not None and tif.is_func()
            for d in (_named_proto(text), text)
        ):
            return
        wrong = templates.show(why(_named_proto(text) + ";"), found)
    raise err.bad_args(
        f"{t_} is a function: its type is a prototype (`int f(char *s)`); IDA cannot parse {decl!r}",
        f"what is wrong: {wrong}",
    )


def _as_declared(tif: ida_typeinf.tinfo_t, ea: int, t_: str) -> None:
    """A prototype with fewer parameters than the function's mangled name
    declares (or more, `this` aside) is refused: the decompiler would make
    the others locals."""
    from .cxx import types

    d = types.declared(ea)
    if d is None:
        return
    params, member = d
    n, k = tif.get_nargs(), len(params)
    if k <= n <= k + member:
        return
    besides = " besides this" if member else ""
    listed = f": {', '.join(params)}" if params else ""
    raise err.bad_args(
        f"{target.shown(t_, ea)} takes {k} parameters{besides} (its mangled name{listed}); this prototype has {n}",
        f"a prototype names every parameter{', `this` first' if member else ''}; "
        f"`rda lvar retype {fmt.addr(ea)} VAR TYPE` retypes one",
    )


@command("type_apply")
def type_apply(args: dict) -> dict:
    """What an address is: a function's prototype (`int __fastcall
    f(AGXFoo *this, int n)`, the name optional), or the type of the data
    there (a type's name, or C: `AGXFoo`, `unsigned int[4]`). An import takes
    a prototype too."""
    t_, decl = args["target"], args["type"].strip().rstrip(";")
    ea = exact(t_)
    is_func = ida.func_start(ea) == ea
    tif = ida_typeinf.tinfo_t()
    had = None
    if is_func:
        if not (tif.get_named_type(None, decl) and tif.is_func()):
            _prototype(tif, decl, t_)
        _as_declared(tif, ea, t_)
        cur = ida_typeinf.tinfo_t()
        if ida_nalt.get_tinfo(cur, ea) and cur.is_func():
            had = cur.get_nargs()
    else:
        tif = parse_type(decl)
        if tif.is_func():
            if not ida.is_extern(ida.seg(ea)):
                raise err.bad_args(f"{target.shown(t_, ea)} is no function's start: a prototype goes on a function")
            if tif.get_type_name() is None:
                _prototype(tif, decl, t_)
            if ida_ida.inf_get_filetype() == ida_ida.f_PE:  # there an import is a pointer to the function
                to = ida_typeinf.tinfo_t()
                to.create_ptr(tif)
                tif = to
    size = tif.get_size() if not is_func else 0
    if not 0 < size < ida.BADADDR:
        size = 0
    if size:  # IDA won't swallow a symbol, and code is no data
        code = next((h for h in ida.heads(ea + 1, ea + size) if ida_bytes.is_code(ida_bytes.get_flags(h))), None)
        if code is not None:
            raise err.bad_args(f"{decl} is {size} bytes: from {fmt.addr(ea)} it would cover code at {names.loc(code)}")
        sym = next(iter(names.INDEX.get().symbols_in(ea + 1, ea + size)), None)
        if sym is not None:
            raise err.bad_args(
                f"{decl} is {size} bytes: from {fmt.addr(ea)} it would cover {names.qualified(sym)} at {fmt.addr(sym)}",
                f"a smaller type, or `rda sym rm {fmt.addr(sym)}` if that name is wrong",
            )
    point(f"type apply {names.loc(ea)} {decl}")
    if size:
        ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, size)
    if not ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.TINFO_DEFINITE):
        ida_undo.perform_undo()
        HISTORY.pop()
        raise err.Err("rejected", f"IDA would not give {fmt.addr(ea)} the type {decl!r}")
    origin.claim("protos" if is_func else "data", f"{ea:x}")
    if is_func:
        imports.share_type(ea)
    _forget()
    if had is not None and tif.get_nargs() < had:
        ctx.note(
            f"{names.qualified(ea)} had {had} parameters, this prototype {tif.get_nargs()}: the rest are locals in "
            f"its C now (`rda undo` brings them back; `rda lvar retype {fmt.addr(ea)} VAR TYPE` retypes one)"
        )
    from .funcs import signature

    if is_func:
        text = signature(ea)
    else:
        got = ida_typeinf.tinfo_t()
        ida_nalt.get_tinfo(got, ea)
        text = fmt.text(
            ida_typeinf.print_tinfo("", 0, 0, ida_typeinf.PRTYPE_1LINE, got, names.qualified(ea) or "", "") or ""
        )
    return {"data": fmt.row({"address": fmt.addr(ea), "loc": names.loc(ea), "type": text or ""})}


def _forget() -> None:
    from .decomp import forget

    forget()
