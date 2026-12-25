"""Vtable types, so the decompiler prints a virtual call as
`this->__vftable->bootFirmware(this)`, not `(*(_QWORD *)this + 0x190)(this)`,
and each method's `this` typed as its class.

Each class gets a `Class_vtbl` structure marked as a virtual function table
(one member per slot, typed from the function there; a pure virtual slot
named and typed as the classes deriving from it hold it), linked to the
vtable's address point; the class's structure gets `__vftable` at offset 0.
A structure made here holds only that member, and the class's size when
its OSMetaClass registration or a kalloc_type view gives one (sizes.py; a
fixed layout): an access then prints as `*((_DWORD *)&accel->__vftable +
0xA1)`, never as indexing an array of 8-byte objects
(`HIDWORD(accel[0x50].__vftable)`), and a member `type field` adds lands
at its offset with nothing repacked. An existing
structure keeps its members; one rda made gets the size too. A class with
no vtable here (an abstract base known by the methods a vtable holds) is
declared (`struct Fend;`) until `type field` defines it.
"""

import json
import re

import ida_ida
import ida_idp
import ida_nalt
import ida_name
import ida_typeinf

from .. import err, fmt, ida, names
from . import insn, mangle, vtables
from .lineage import Declaration
from .vtables import Entry, Vtable


def method_name(target: str) -> str:
    """A method's own name from its printed name (`AGXFirmware::bootFirmware`
    → `bootFirmware`, `Foo<A::B>::~Foo` → `~Foo`)."""
    depth, cut = 0, 0
    for i, c in enumerate(target):
        if c == "<":
            depth += 1
        elif c == ">":
            depth -= 1
        elif depth == 0 and target.startswith("::", i):
            cut = i + 2
    return target[cut:]


def members(model, vt: Vtable) -> list[tuple[str, Entry]]:
    """One member per slot: its name and the slot whose function types it.
    An open slot (pure virtual, or another image's) takes the method a
    class deriving from this one holds there."""
    w = ida.width()
    seen: dict[str, int] = {}
    out = []
    derived = None
    for i, e in enumerate(vt.entries):
        src = e
        if model.lin.open(e) and model.lin.method(e) is None:
            if derived is None:
                derived = model.lin.derived(vt)
            src = next(
                (d.entries[i] for d in derived if i < len(d.entries) and model.lin.method(d.entries[i]) is not None),
                e,
            )
        m = model.lin.method(src)
        base = _identifier(method_name(names.display(m.name))) if m is not None else f"slot_{i * w:x}"
        n = seen.get(base, 0)
        seen[base] = n + 1
        out.append((base if n == 0 else f"{base}_{n}", src))
    return out


def _identifier(name: str) -> str:
    if name.startswith("~"):
        name = "dtor_" + name[1:]
    return re.sub(r"\W", "_", name) or "slot"


def _pointer(e: Entry, cls: str) -> ida_typeinf.tinfo_t:
    """A pointer to the slot's function type when the database has or can
    guess one, its `this` made a `cls *` (a call through this vtable passes
    one: no cast in the C), else `void *` (an open slot's: the kernel's own
    `__cxa_pure_virtual` is no method's, and doesn't return)."""
    t = ida_typeinf.tinfo_t()
    p = ida_typeinf.tinfo_t()
    known = e.target is not None and not vtables.open_slot(e)
    if (
        known
        and (ida_nalt.get_tinfo(t, e.target) or ida_typeinf.guess_tinfo(t, e.target) == ida_typeinf.GUESS_FUNC_OK)
        and t.is_func()
    ):
        p.create_ptr(_with_this(t, cls))
        return p
    ida_typeinf.parse_decl(p, None, "void *;", ida_typeinf.PT_SIL)
    return p


def _with_this(t: ida_typeinf.tinfo_t, cls: str) -> ida_typeinf.tinfo_t:
    """`t` with its first argument a `cls *` when it is a pointer to a class
    (a method's `this`)."""
    ftd = ida_typeinf.func_type_data_t()
    if not t.get_func_details(ftd, ida_typeinf.GTD_NO_ARGLOCS) or ftd.size() == 0:
        return t
    first = ftd[0].type
    if not first.is_ptr() or not _a_class(first.get_pointed_object()):
        return t
    own = ida_typeinf.tinfo_t()
    if not own.get_named_type(None, cls):
        return t
    ftd[0].type = _ptr(own)
    out = ida_typeinf.tinfo_t()
    return out if out.create_func(ftd) else t


def _a_class(t: ida_typeinf.tinfo_t) -> bool:
    """A structure, or one only declared (`struct Fend;`)."""
    return t.is_udt() or t.is_forward_decl()


def _ptr(t: ida_typeinf.tinfo_t) -> ida_typeinf.tinfo_t:
    p = ida_typeinf.tinfo_t()
    p.create_ptr(t)
    return p


def _class_type(cls: str) -> bool:
    """A declaration of the class's structure, when there is none, for the
    members' `this` (apply() or `type field` defines it). Whether the class
    has a type now."""
    if ida_typeinf.tinfo_t().get_named_type(None, cls):
        return True
    ida_typeinf.tinfo_t().create_forward_decl(None, ida_typeinf.BTF_STRUCT, cls)
    return ida_typeinf.tinfo_t().get_named_type(None, cls)


def made() -> set[str]:
    """The vtable types, and class structures, rda made in this database
    (it replaces only those: IDA's own, from its type libraries, are
    better)."""
    from .. import recover

    blob = recover._node().getblob(0, "V")
    return set(json.loads(blob)) if blob else set()


def remember(names_made: set[str]) -> None:
    from .. import recover

    recover._node().setblob(json.dumps(sorted(names_made)).encode(), 0, "V")


def apply(model, vt: Vtable, mine: set[str]) -> str:
    """Makes `vt`'s class's vtable type and links it; says what became of
    the class's `__vftable`: created, added, retyped, or kept (why). A
    vtable type IDA made (a kernelcache's kernel classes) stays; `mine`
    gets the names rda made. A structure IDA can't lay out with the member
    (its API raises) is the one the class had."""
    try:
        return _apply(model, vt, mine)
    except ValueError as e:
        return f"{REFUSED}{e}"


REFUSED = "kept: IDA refused: "


def _apply(model, vt: Vtable, mine: set[str]) -> str:
    w = ida.width()
    name = vt.cls + ida_typeinf.VTBL_SUFFIX
    if name not in mine and ida_typeinf.tinfo_t().get_named_type(None, name):
        return "kept: IDA's own"
    mine.add(name)
    udt = ida_typeinf.udt_type_data_t()
    udt.taudt_bits |= ida_typeinf.TAUDT_VFTABLE
    _class_type(vt.cls)
    for i, (n, e) in enumerate(members(model, vt)):
        m = ida_typeinf.udm_t()
        m.name, m.type, m.offset, m.size = n, _pointer(e, vt.cls), i * w * 8, w * 8
        udt.push_back(m)
    vtbl = ida_typeinf.tinfo_t()
    if (
        not vtbl.create_udt(udt, ida_typeinf.BTF_STRUCT)
        or vtbl.set_named_type(None, name, ida_typeinf.NTF_REPLACE) != 0
    ):
        return f"{REFUSED}{name}"
    vtbl.get_named_type(None, name)
    ida_typeinf.set_vftable_ea(vtbl.get_ordinal(), vt.point)
    if vt.offset:
        return f"kept: the pointer to its vtable is at {fmt.hx(vt.offset)}, a virtual base's"
    ptr = ida_typeinf.tinfo_t()
    ptr.create_ptr(vtbl)
    size = model.size(vt.key, vt.cls)
    cls = ida_typeinf.tinfo_t()
    if cls.get_named_type(None, vt.cls) and not cls.is_forward_decl():
        if not cls.is_struct():
            return "kept: the class's type is not a structure"
        idx, udm = cls.get_udm_by_offset(0)
        if idx < 0:
            cls.add_udm(ida_typeinf.VTBL_MEMNAME, ptr, 0)
            return "added"
        if udm.is_baseclass():
            return "kept: derived from its base"
        if udm.name == ida_typeinf.VTBL_MEMNAME:
            cls.set_udm_type(idx, ptr)
            if vt.cls in mine or cls.get_udt_nmembers() == 1:  # rda's: __vftable alone
                mine.add(vt.cls)
                _sized(cls, vt.cls, size)
            return "retyped"
        return f"kept: offset 0 holds {udm.name}"
    cls = ida_typeinf.tinfo_t()  # none, or only declared (`struct Dev;`)
    cls.create_udt(ida_typeinf.udt_type_data_t(), ida_typeinf.BTF_STRUCT)
    cls.add_udm(ida_typeinf.VTBL_MEMNAME, ptr, 0)
    cls.set_named_type(None, vt.cls, ida_typeinf.NTF_REPLACE)
    mine.add(vt.cls)
    _sized(cls, vt.cls, size)
    return "created"


def size_abstract(model, mine: set[str]) -> int:
    """A structure for each registered class without a vtable here (an
    abstract one: the compiler left its vtable out), as big as its objects,
    so `type field` has one to add to. How many were made."""
    from . import classes

    tabled = {vt.key for vt in model.vtables}
    n = 0
    for key, reg in model.lin.regs.items():
        if key in tabled or not reg.size:
            continue
        name = classes.printed(key)
        t = ida_typeinf.tinfo_t()
        if t.get_named_type(None, name) and not t.is_forward_decl():
            continue
        t = ida_typeinf.tinfo_t()
        t.create_udt(ida_typeinf.udt_type_data_t(), ida_typeinf.BTF_STRUCT)
        if t.set_named_type(None, name, ida_typeinf.NTF_REPLACE) == ida_typeinf.TERR_OK:
            _sized(t, name, reg.size)
            mine.add(name)
            n += 1
    return n


def define(model, mine: set[str]) -> int:
    """A structure for each class rda knows that is only declared still
    (an abstract base known by the methods it implements, a registration
    without a size): the decompiler takes a pointer to a declared-only
    structure for a number, `this` too, and keeps its own guess in the
    prototype. Empty, or as big as a kalloc_type view says; `type field`
    adds to it. How many were made."""
    n = 0
    for name in sorted(known(model)):
        t = ida_typeinf.tinfo_t()
        if not t.get_named_type(None, name) or not t.is_forward_decl():
            continue
        u = ida_typeinf.tinfo_t()
        u.create_udt(ida_typeinf.udt_type_data_t(), ida_typeinf.BTF_STRUCT)
        if u.set_named_type(None, name, ida_typeinf.NTF_REPLACE) == ida_typeinf.TERR_OK:
            _sized(u, name, model.size(None, name))
            mine.add(name)
            n += 1
    return n


def derive(model, mine: set[str]) -> int:
    """Each class structure rda made, holding nothing but its `__vftable`,
    made its base's derived structure (`struct D : B`), as big as before (as
    the base, if unsized): a member set on a base shows in its derived
    classes' methods. Hex-Rays maps a base's members through it, and finds
    `D_vtbl` by D's name. A class with no `D_vtbl` (an abstract one), a base
    with no structure, none starting with a `__vftable`, or bigger than the
    class, leaves it. How many were made."""
    from . import classes as reg_mod

    base_of: dict[str, str] = {}
    for key, r in model.lin.regs.items():
        ti = model.rtti.get(key)
        if r.base is not None and not (ti and r.base in ti.virtual):  # a virtual base is not at offset 0
            base_of[reg_mod.printed(key)] = reg_mod.printed(r.base)
    for key, ti in model.rtti.items():
        if len(ti.bases) == 1 and not ti.virtual:
            base_of.setdefault(reg_mod.printed(key), reg_mod.printed(ti.bases[0]))

    def depth(c: str) -> int:
        seen = {c}
        while (c := base_of.get(c)) is not None and c not in seen:
            seen.add(c)
        return len(seen)

    return sum(1 for c in sorted(base_of, key=depth) if c in mine and _derive(c, base_of[c]))


def _vftable_first(t: ida_typeinf.tinfo_t) -> bool:
    """`t` starts with a `__vftable`, its own or a base's."""
    idx, udm = t.get_udm_by_offset(0)
    if idx < 0:
        return False
    return udm.name == ida_typeinf.VTBL_MEMNAME or (udm.is_baseclass() and _vftable_first(udm.type))


def _derive(name: str, base: str) -> bool:
    t = ida_typeinf.tinfo_t()
    b = ida_typeinf.tinfo_t()
    if not t.get_named_type(None, name) or not t.is_struct() or not b.get_named_type(None, base):
        return False
    if not b.is_struct() or b.is_forward_decl() or not _vftable_first(b):
        return False
    udt = ida_typeinf.udt_type_data_t()
    t.get_udt_details(udt)
    own = list(udt)
    if len(own) > 1 or (own and (own[0].name != ida_typeinf.VTBL_MEMNAME or own[0].offset != 0)):
        return False  # members someone set, or IDA's
    if not ida_typeinf.tinfo_t().get_named_type(None, name + ida_typeinf.VTBL_SUFFIX):
        return False  # its calls would read the base's vtable, which may be shorter (`__vftable[1].x`)
    size, bsize = t.get_size(), b.get_size()
    fixed = t.is_fixed_struct()
    if bsize <= 0 or (fixed and bsize > size):
        return False
    d = ida_typeinf.udt_type_data_t()
    m = ida_typeinf.udm_t()
    m.type, m.offset, m.size = b, 0, bsize * 8
    m.set_baseclass()
    d.push_back(m)
    d.taudt_bits |= ida_typeinf.TAUDT_CPPOBJ
    nt = ida_typeinf.tinfo_t()
    if not nt.create_udt(d, ida_typeinf.BTF_STRUCT) or nt.set_named_type(None, name, ida_typeinf.NTF_REPLACE) != 0:
        return False
    if fixed and size > bsize:
        _sized(nt, name, size)
    return True


def _sized(cls: ida_typeinf.tinfo_t, name: str, size: int | None) -> None:
    """The class's structure laid out fixed, `size` bytes long."""
    if not size or not cls.get_named_type(None, name) or cls.get_size() > size:
        return
    if cls.set_fixed_struct(True) == ida_typeinf.TERR_OK and cls.set_struct_size(size) == ida_typeinf.TERR_OK:
        cls.set_named_type(None, name, ida_typeinf.NTF_REPLACE)


def known(model) -> set[str]:
    """The classes rda knows here, as it prints them: those with a vtable or
    an OSMetaClass registration, and abstract bases known by the methods a
    vtable holds (lineage.Lineage.inherited)."""
    from . import classes as reg_mod

    return (
        {vt.cls for vt in model.vtables}
        | {reg_mod.printed(k) for k in model.regs}
        | {reg_mod.printed(k) for k in model.lin.inherited_classes()}
    )


def fix_this(model) -> int:
    """Each method's `this` a pointer to its own class. A method is told by
    its mangled name, of a class rda knows (`known`); Itanium mangling
    doesn't say static, so each one takes a `this`, as IDA has it in the
    prototypes it makes from such names.

    - No prototype, or a guess (IDA's, the decompiler's) with another
      number of parameters than the name declares: the prototype the name
      declares (`prototype`), or IDA's guess when that has the `this`.
    - Another prototype whose first parameter is no pointer to the class (a
      kernelcache's analysis types a kext's methods with the nearest class
      its type library knows, `IOService *`): that parameter made one,
      unless someone set the prototype (`type apply`, the GUI) and the
      method is no virtual one: it may be static.

    How many prototypes changed."""
    from . import classes as reg_mod

    fixed = 0
    classes = known(model)
    virtual = set(model.holders)
    for f in ida.functions():
        m = mangle.method(names.raw(f))
        if m is None:
            continue
        cls = reg_mod.printed(m.cls)
        if cls not in classes or not _class_type(cls):
            continue
        new = _this_prototype(f, cls, f in virtual, classes)
        if new is not None and ida_typeinf.apply_tinfo(f, new, ida_typeinf.TINFO_DEFINITE):
            fixed += 1
    return fixed


def _this_prototype(f: int, cls: str, virtual: bool, classes: set[str]) -> ida_typeinf.tinfo_t | None:
    """The prototype fix_this gives `f`, a method of `cls`; None to leave
    the one it has."""
    t = ida_typeinf.tinfo_t()
    ftd = ida_typeinf.func_type_data_t()
    has = bool(ida_nalt.get_tinfo(t, f)) and t.get_func_details(ftd, ida_typeinf.GTD_NO_ARGLOCS)
    if has and ftd.size() > 0 and _points_to(ftd[0].type, cls):
        return None
    user = has and ida_nalt.is_userti(f)
    d = declared(f)
    if not user and (not has or d is None or ftd.size() != len(d[0]) + 1):
        new = _guessed(f, cls) or prototype(f, cls, ftd.rettype if has else None)
        if new is not None:
            return new
    if not has or ftd.size() == 0:
        return None
    first = ftd[0].type
    pointee = first.get_pointed_object() if first.is_ptr() else None
    other = pointee is not None and _a_class(pointee) and pointee.get_type_name() in classes
    if user and not (other or virtual):
        return None
    own = ida_typeinf.tinfo_t()
    if not own.get_named_type(None, cls):
        return None
    ftd[0].type = _ptr(own)
    ftd[0].name = "this"
    nt = ida_typeinf.tinfo_t()
    return nt if nt.create_func(ftd) else None


def _points_to(t: ida_typeinf.tinfo_t, cls: str) -> bool:
    return t.is_ptr() and t.get_pointed_object().get_type_name() == cls


def _guessed(f: int, cls: str) -> ida_typeinf.tinfo_t | None:
    """IDA's guess at `f`'s prototype when its first parameter is a `cls *`
    (it read the mangled name, with the types it knows)."""
    g = ida_typeinf.tinfo_t()
    ftd = ida_typeinf.func_type_data_t()
    if ida_typeinf.guess_tinfo(g, f) != ida_typeinf.GUESS_FUNC_OK or not g.get_func_details(ftd) or ftd.size() == 0:
        return None
    return g if _points_to(ftd[0].type, cls) else None


def prototype(f: int, cls: str, rettype: ida_typeinf.tinfo_t | None = None) -> ida_typeinf.tinfo_t | None:
    """`f(cls *this, …)` with the parameters `f`'s mangled name declares (a
    clone's, `….3011`: its name's without the suffix). It returns what a
    template function's name says, else `rettype`, else `__int64`. None
    when the name declares nothing to read (none, a variadic method, a form
    not read)."""
    d = declared(f)
    own = ida_typeinf.tinfo_t()
    if d is None or not own.get_named_type(None, cls):
        return None
    ftd = ida_typeinf.func_type_data_t()
    ret = _returns(f)
    if ret is None:
        ret = rettype if rettype is not None and not rettype.empty() else ida_typeinf.tinfo_t(ida_typeinf.BT_INT64)
    ftd.rettype = ret
    ftd.set_cc(ida_typeinf.CM_CC_FASTCALL)
    this = ida_typeinf.funcarg_t()
    this.name = "this"
    this.type = _ptr(own)
    ftd.push_back(this)
    for p in d[0]:
        for pt in param_types(p):
            a = ida_typeinf.funcarg_t()
            a.type = pt
            ftd.push_back(a)
    t = ida_typeinf.tinfo_t()
    return t if t.create_func(ftd) else None


def _returns(f: int) -> ida_typeinf.tinfo_t | None:
    """A template function's return type, which its mangled name spells
    (`bool Foo::get<4u>(int)`); None for any other function, or a type IDA
    can't read."""
    raw = names.raw(f)
    m = mangle.method(raw)
    core = mangle.itanium(raw)
    if m is None or not m.template or not core:
        return None
    d = ida_name.demangle_name(core, 0) or ""
    params = mangle.unqualified_params(d)
    head = d[: len(d) - len(params)] if params else ""
    depth = 0
    for i in range(len(head) - 1, -1, -1):  # the last space outside `<…>`: before the name
        c = head[i]
        depth += c == ">"
        depth -= c == "<"
        if c == " " and depth == 0:
            ret = head[:i].strip()
            return ida_typeinf.tinfo_t(ida_typeinf.BT_VOID) if ret == "void" else _read_type(ret)
    return None


_POINTER = re.compile(r"(?:const\s+)?(?P<name>[A-Za-z_][\w:]*(?:<.*>)?)\s*(?:const\s*)?[*&][*&\s]*(?:const)?")
_MEMBER_FUNCTION = re.compile(r"\(\s*[\w:<>, ]+::\*\s*\)\s*\(")


def param_types(p: str) -> list[ida_typeinf.tinfo_t]:
    """The types a parameter takes as a demangled name spells it (`IOGPU *`,
    `char const*`; a reference is a pointer): one, or two words for a
    pointer to a member function (two registers). Anything IDA can't read
    is a register's worth (`__int64`)."""
    if _MEMBER_FUNCTION.search(p):
        return [ida_typeinf.tinfo_t(ida_typeinf.BT_INT64), ida_typeinf.tinfo_t(ida_typeinf.BT_INT64)]
    t = _read_type(p)
    return [t if t is not None else ida_typeinf.tinfo_t(ida_typeinf.BT_INT64)]


def _read_type(p: str) -> ida_typeinf.tinfo_t | None:
    """A type as a demangled name spells it; a pointer or reference to a
    type the database lacks points to a declaration of it made here
    (`struct IOGPUTask;`), so the prototype still names it. None when IDA
    can't read it, or for a value of no known size (a type only declared:
    IDA can't pass it)."""
    from ..ltypes import parse_type

    try:
        t = parse_type(p)
    except err.Err:
        m = _POINTER.fullmatch(p.strip())
        if m is None or not _class_type(m["name"]):
            return None
        try:
            t = parse_type(p)
        except err.Err:
            return None
    return t if t.is_ptr() or 0 < t.get_size() < ida.BADADDR else None


def declared(f: int) -> tuple[list[str], bool] | None:
    """The parameters `f`'s mangled name declares, `this` aside, and
    whether it is a class's (then it may take a `this`: Itanium mangling
    doesn't say static). None without a mangled name, or for a variadic
    function."""
    raw = names.raw(f)
    params = _name_params(raw)
    return None if params is None else (params, mangle.method(raw) is not None)


def _name_params(raw: str | None) -> list[str] | None:
    core = (mangle.itanium(raw) or "").removesuffix("_vfpthunk_")  # a virtual call's thunk: the method's parameters
    if not core.startswith("_Z"):
        return None
    d = re.sub(r"\)[\s\w&]*$", ")", ida_name.demangle_name(core, 0) or "")  # `) const`, `) &&`
    params = _params(d) if d.endswith(")") and "(" in d else None
    return None if params is None or "..." in params else params


_FREE = re.compile(r"_ZL?\d")  # `_Z3fooi`, `_ZL3fooi`: a function outside any class or namespace
_STRUCTORS = re.compile(r"C[123I]|D[012]")


def from_names(model) -> int:
    """A prototype from its mangled name for each function IDA made none
    for (a parameter of a type it lacks: `clpc::array<…> &`) or Hex-Rays
    guessed too few parameters for: without one, each call's arguments are
    what Hex-Rays guesses from the registers it sees set, and its guess at
    a callee, saved when it decompiles a caller, may drop some
    (`sample(this + 0x722)` for three).

    Only where the name says the whole prototype: every parameter of a
    type IDA reads (one passed by value of a type the database lacks, an
    enum or a structure, may take any number of registers), no clone or
    `.cold` part (one may have lost parameters), and a nested name only
    when `_method` can tell whether it takes a `this`. How many prototypes
    changed."""
    from . import classes as reg_mod

    shown: list[set[str]] = []  # _classes, read once if needed

    def proven() -> set[str]:
        if not shown:
            shown.append(_classes(model))
        return shown[0]

    decode = insn.Decoder() if _aarch64() else None
    fixed = 0
    for f in ida.functions():
        raw = names.raw(f)
        core = mangle.itanium(raw)
        if not core or core not in (raw, raw[1:]):
            continue
        t = ida_typeinf.tinfo_t()
        ftd = ida_typeinf.func_type_data_t()
        has = bool(ida_nalt.get_tinfo(t, f)) and t.get_func_details(ftd, ida_typeinf.GTD_NO_ARGLOCS)
        if has and ida_nalt.is_userti(f):
            continue
        params = _name_params(raw)
        if params is None or (has and ftd.size() >= len(params)):
            continue
        m = mangle.method(raw)
        if m is None and not _FREE.match(core):
            continue
        types = []
        for p in params:
            if _MEMBER_FUNCTION.search(p):
                types += [ida_typeinf.tinfo_t(ida_typeinf.BT_INT64)] * 2
            elif (pt := _read_type(p)) is not None:
                types.append(pt)
            else:
                break
        else:
            cls = reg_mod.printed(m.cls) if m is not None else None
            if cls is not None and not _method(f, m, cls, types, decode, proven):
                continue
            new = _named_prototype(f, cls, types, ftd.rettype if has else None)
            if new is not None and ida_typeinf.apply_tinfo(f, new, ida_typeinf.TINFO_DEFINITE):
                fixed += 1
    return fixed


def _method(f: int, m: mangle.Method, cls: str, params: list[ida_typeinf.tinfo_t], decode, proven) -> bool:
    """Whether `f`, of a nested name, is a method that takes a `this`:
    Itanium mangling spells a namespace's function and a static method as
    a method's. A `const` (`volatile`, `&`) method, a constructor or a
    destructor does; else one whose code reads the register a `this` adds
    past its parameters (AArch64, each parameter in one general register;
    a register it does not read says nothing: it may pass it on to a call
    untouched, so that function is left as it is); else, where the code
    cannot say, one of a class something shows is one (`_classes`)."""
    if m.head != "_ZN" or _STRUCTORS.match(m.rest):
        return True
    general = len(params) < len(insn.ARGUMENTS) and all(
        t.is_ptr() or (t.is_integral() or t.is_enum() or t.is_bool()) and t.get_size() <= 8 for t in params
    )
    if decode is not None and general:
        return insn.ARGUMENTS[len(params)] in insn.arguments(f, decode)
    return cls in proven()


def _aarch64() -> bool:
    return ida_idp.ph_get_id() == ida_idp.PLFM_ARM and ida_ida.inf_is_64bit()


def _classes(model) -> set[str]:
    """The nested names something shows are classes, as rda prints them:
    the classes rda knows; one with a vtable or typeinfo symbol, a
    constructor or destructor, a `const` (or `volatile`, `&`) method, or
    template arguments; one a name takes a parameter of; one with a
    structure here."""
    from . import classes as reg_mod

    out = known(model)
    for i in range(ida_name.get_nlist_size()):
        raw = ida_name.get_nlist_name(i)
        s = mangle.itanium(raw)
        if not s:
            continue
        if s[:4] in ("_ZTV", "_ZTI", "_ZTS"):
            if (c := mangle.vtable_class("_ZTV" + s[4:])) is not None:
                out.add(reg_mod.printed(c))
            continue
        m = mangle.method(raw)
        if m is not None:
            cls = reg_mod.printed(m.cls)
            if m.head != "_ZN" or _STRUCTORS.match(m.rest) or cls.endswith(">"):
                out.add(cls)
        for p in _name_params(raw) or ():
            out.add(re.sub(r"\b(?:const|volatile)\b|[*&]", "", p).strip())
    t = ida_typeinf.tinfo_t()
    for i in range(1, ida_typeinf.get_ordinal_limit()):
        if t.get_numbered_type(None, i) and t.is_udt() and not t.is_forward_decl():
            out.add(t.get_type_name())
    return out


def _named_prototype(
    f: int, cls: str | None, params: list[ida_typeinf.tinfo_t], rettype: ida_typeinf.tinfo_t | None
) -> ida_typeinf.tinfo_t | None:
    """`f`'s prototype from its name: `this` (a `cls *`, a declaration
    of `cls` made when the database has no type of that name) and
    `params`; it returns what a template function's name says, else
    `rettype`, else `__int64`."""
    ftd = ida_typeinf.func_type_data_t()
    ret = _returns(f)
    if ret is None:
        ret = rettype if rettype is not None and not rettype.empty() else ida_typeinf.tinfo_t(ida_typeinf.BT_INT64)
    ftd.rettype = ret
    ftd.set_cc(ida_typeinf.CM_CC_FASTCALL)
    if cls is not None:
        own = ida_typeinf.tinfo_t()
        if not _class_type(cls) or not own.get_named_type(None, cls):
            return None
        this = ida_typeinf.funcarg_t()
        this.name = "this"
        this.type = _ptr(own)
        ftd.push_back(this)
    for pt in params:
        a = ida_typeinf.funcarg_t()
        a.type = pt
        ftd.push_back(a)
    t = ida_typeinf.tinfo_t()
    return t if t.create_func(ftd) else None


def _params(demangled: str) -> list[str] | None:
    """The parameters of a demangled prototype, split at its top-level
    commas: `F(uint, Ring<A, B> *)` → `uint`, `Ring<A, B> *`."""
    depth, start, out = 0, None, []
    close = len(demangled) - 1
    for i in range(close, -1, -1):  # the parameter list's opening paren
        c = demangled[i]
        depth += c == ")"
        depth -= c == "("
        if depth == 0:
            start = i
            break
    if start is None:
        return None
    body, depth, cur = demangled[start + 1 : close], 0, ""
    for c in body:
        if c in "<(":
            depth += 1
        elif c in ">)":
            depth -= 1
        if c == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += c
    if cur.strip() and cur.strip() != "void":
        out.append(cur.strip())
    return out


def call_types(model) -> int:
    """Each virtual call whose method is known typed with that method's
    prototype (`set_op_tinfo` on the call, which Hex-Rays reads for an
    indirect call), so its C has the arguments: Hex-Rays' guess at an
    untyped one loses them, after arm64e's check of the vtable pointer
    (`(*(__int64 (**)(void))(**(this + 0x15) + 0x2D8))()`). The method: the
    one its discriminator names; for a call through a vtable the code names
    (a super call, `vtable for'ApplePMGR[0x20F]`), the function at that slot
    with its own prototype, else the discriminator's method, else the
    function's mangled name's; for a call whose discriminator names no
    method, what the slots signed with it hold (`_held_type`). A call
    already typed (by hand, or by a run before) is left."""
    typed = 0
    protos: dict[str, ida_typeinf.tinfo_t | None] = {}
    signed: dict[tuple[int, ...], ida_typeinf.tinfo_t | None] = {}
    t = ida_typeinf.tinfo_t()
    for s in model.sites:
        if ida_nalt.get_op_tinfo(t, s.call, 0):
            continue
        d = model.name(s)
        p = None
        if s.vtable is not None and (r := model.reached(s)) is not None:
            own = ida_typeinf.tinfo_t()
            if ida_nalt.get_tinfo(own, r) and own.is_func():
                p = own
            elif d is None and mangle.method(ida_name.get_name(r) or "") is not None:
                d = Declaration(ida_name.get_name(r), None)
        if p is None and d is None and (held := model.signed(s)) is not None:
            if held not in signed:
                signed[held] = _held_type(held)
            p = signed[held]
        if p is None and d is not None:
            if d.mangled not in protos:
                protos[d.mangled] = _call_type(model, s, d)
            p = protos[d.mangled]
        if p is not None and ida_nalt.set_op_tinfo(s.call, 0, p):
            typed += 1
    return typed


def _held_type(fs: tuple[int, ...]) -> ida_typeinf.tinfo_t | None:
    """The prototype of the functions a call reaches by its discriminator
    alone (Model.signed): one's own; several's where they agree but for
    `this`, with a `void *this`. None where one has none."""
    out, key = None, None
    for f in fs:
        t = ida_typeinf.tinfo_t()
        ftd = ida_typeinf.func_type_data_t()
        if not (ida_nalt.get_tinfo(t, f) and t.is_func() and t.get_func_details(ftd)):
            return None
        if len(fs) == 1:
            return t
        k = (ftd.get_cc(), ftd.rettype.dstr(), tuple(ftd[i].type.dstr() for i in range(1, ftd.size())))
        if key is None:
            out, key = ftd, k
        elif k != key or not ftd.size():
            return None
    if out is None or not out.size():
        return None
    out[0].type = ida_typeinf.tinfo_t()
    out[0].type.create_ptr(ida_typeinf.tinfo_t(ida_typeinf.BT_VOID))
    t = ida_typeinf.tinfo_t()
    return t if t.create_func(out) else None


def _call_type(model, s, d) -> ida_typeinf.tinfo_t | None:
    """The prototype a call of method `d` has: `this` a pointer to its
    declaring class, the parameters its mangled name declares, the return
    type of an implementation here (else `__int64`). None for a name with
    no parameters to read (variadic, not a method)."""
    from . import classes

    m = mangle.method(d.mangled)
    params = _name_params(d.mangled)
    if m is None or params is None:
        return None
    ftd = ida_typeinf.func_type_data_t()
    ftd.rettype = ida_typeinf.tinfo_t(ida_typeinf.BT_INT64)
    ft = ida_typeinf.tinfo_t()
    for f in model.targets(s, d):
        if ida_nalt.get_tinfo(ft, f) and ft.is_func():
            ftd.rettype = ft.get_rettype()
            break
    ftd.set_cc(ida_typeinf.CM_CC_FASTCALL)
    cls = classes.printed(m.cls)
    own = ida_typeinf.tinfo_t()
    this = ida_typeinf.funcarg_t()
    this.name = "this"
    if _class_type(cls) and own.get_named_type(None, cls):
        this.type = _ptr(own)
    else:
        this.type = ida_typeinf.tinfo_t()
        this.type.create_ptr(ida_typeinf.tinfo_t(ida_typeinf.BT_VOID))
    ftd.push_back(this)
    for p in params:
        for pt in param_types(p):
            a = ida_typeinf.funcarg_t()
            a.type = pt
            ftd.push_back(a)
    out = ida_typeinf.tinfo_t()
    return out if out.create_func(ftd) else None
