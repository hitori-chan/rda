"""Go binaries: what IDA's golang plugin leaves for rda to do.

IDA names a Go binary's functions and types from its runtime tables
(pclntab, the type descriptors it names `RTYPE_…`), and types some
methods. rda adds:

- the stack check's callee as what it is: `runtime.morestack_noctxt`
  takes nothing, where IDA passes it four registers and so gives every
  function a parameter too many (`pass_go`);
- each struct field's tag (`json:"id"`), the wire format of a Go program
  speaking JSON, as the member's comment (`pass_go`);
- no function comment repeating the function's name, which IDA's plugin
  sets and Hex-Rays prints under `dec`'s header (`pass_go`);
- a `(*T).m` method's receiver typed `*T` as it is decompiled, the rest of
  its prototype Hex-Rays' (`receiver`);
- a number in the C that reads as a duration followed by it as Go prints
  one (`durations`);
- the references Go's own tables make to a function, left out of `xref
  to` (`metadata`).
"""

import collections
import re
import struct

import ida_auto
import ida_bytes
import ida_funcs
import ida_hexrays
import ida_idaapi
import ida_idp
import ida_nalt
import ida_name
import ida_typeinf
import ida_ua
import ida_xref

from . import ctx, fold, ida, lang, names

BADADDR = ida_idaapi.BADADDR
_STACK = ("runtime.morestack", "runtime.morestack_noctxt")
_METHOD = re.compile(r"^(?P<pkg>.+)\.\(\*(?P<type>[^()]+)\)\.(?P<method>[^.()]+)$")
_PCLNTAB = re.compile(r"gopclntab", re.I)
# What Go's compiler ends a block at (ssagen/ssa.go): the code behind the
# call is another block's. IDA lists some of them, and none added since.
STOPS = frozenset(
    "runtime." + name
    for name in (
        "throw throwinit gopanic panicwrap block panicmakeslicelen panicmakeslicecap panicunsafeslicelen"
        " panicunsafeslicenilptr panicunsafestringlen panicunsafestringnilptr panicrangestate panicBounds"
        " panicExtend panicdivide panicdottypeE panicdottypeI panicnildottype panicoverflow panicshift panicSimdImm"
    ).split()
)
_state: dict = {}


def _named(name: str) -> int:
    """The address named `name`, or `_name` (a Mach-O symbol); BADADDR."""
    ea = ida_name.get_name_ea(BADADDR, name)
    return ea if ea != BADADDR else ida_name.get_name_ea(BADADDR, "_" + name)


def is_go() -> bool:
    """A Go program's database: the runtime's stack check is there, or its
    function table."""
    key = ida_nalt.get_root_filename()
    if _state.get("for") != key:
        _state["for"] = key
        _state["go"] = any(_named(n) != BADADDR for n in _STACK) or any(
            _PCLNTAB.search(si.get_name()) for si in ida.segments()
        )
    return _state["go"]


def runtime_name(name: str) -> str | None:
    """`name`, of a function of Go's runtime, as its source has it: without
    a Mach-O symbol's `_`, and the calling convention behind it."""
    name = name.removeprefix("_").removesuffix(".abi0").removesuffix(".abiinternal")
    return name if name.startswith("runtime.") else None


# -- the pass


def pass_go() -> dict:
    """What a Go program's database gets once (`Go.passes`)."""
    if not is_go():
        return {}
    checks = _stack_checks()
    ida_auto.auto_wait()  # what morestack's new prototype queued at its callers
    return {
        "go_stack_checks": checks,
        "go_prototypes": _prototypes(),
        "go_tags": _tags(),
        "go_comments_dropped": _comments(),
    }


def _stack_checks() -> int:
    """`void runtime.morestack_noctxt()`: it reads no argument (it saves the
    caller's registers itself), so a caller's registers aren't its
    parameters; IDA's `(_QWORD, _QWORD, _QWORD, _QWORD)` made every
    function take x0..x3 (rax… on x86-64)."""
    n = 0
    for name in _STACK:
        ea = _named(name)
        if ea == BADADDR or ida.func_start(ea) != ea:
            continue
        ftd = ida_typeinf.func_type_data_t()
        ftd.rettype = ida_typeinf.tinfo_t(ida_typeinf.BT_VOID)
        ftd.set_cc(ida_typeinf.CM_CC_GOLANG)
        t = ida_typeinf.tinfo_t()
        if t.create_func(ftd) and ida_typeinf.apply_tinfo(ea, t, ida_typeinf.TINFO_DEFINITE):
            n += 1
    return n


# the stores before a stack check's call: (mnemonic, operands before the memory one)
_ARM_STORES = {"str": 1, "stur": 1, "stp": 2}
_X86_STORES = {"mov", "movq", "movsd", "movss", "movups", "movaps"}
_INTS = {1: ida_typeinf.BT_INT8, 2: ida_typeinf.BT_INT16, 4: ida_typeinf.BT_INT32, 8: ida_typeinf.BT_INT64}


def _prototypes() -> int:
    """Each function's parameters as many as the registers its stack check
    spills (`_exact`): a guessed prototype of that many words (a `double`
    for a float register), a `pkg.(*T).m` method's first its receiver,
    `__int64` returned (results leave no trace): Hex-Rays reads exactly
    the arguments, where it guessed from the registers a function reads,
    up to 16, and a caller then passed all 16 on. Not where someone set a
    prototype, nor where the one there takes as many registers (IDA's
    plugin's, typed from a method table); none for a function without a
    stack check (NOSPLIT): Hex-Rays guesses, and `fit` caps the guess."""
    return sum(_fit(f) for f in _checks())


def fit(f: int) -> None:
    """Before Hex-Rays decompiles `f`: its prototype's and its callees'
    parameters back to the registers their stack checks spill (`_fit`),
    or, where those aren't known, cut to the words their records count
    (`_cap`).
    Hex-Rays keeps a guess of its own after each function it decompiles
    and widens a guess to the registers a callee's takes: one function
    without a stack check guessed at 16 (runtime.throw, from the
    closure systemstack calls) spread to every caller decompiled after."""
    _fit(f) or _cap(f)
    x, seen = ida_xref.xrefblk_t(), {f}
    for item in (ea for s, e in ida.chunks(f) for ea in ida.heads(s, e)):
        ok = x.first_from(item, ida_xref.XREF_FAR)
        while ok:
            if x.iscode and x.to not in seen and ida.func_start(x.to) == x.to:
                seen.add(x.to)
                _fit(x.to) or _cap(x.to)
            ok = x.next_from()


def _fit(f: int) -> bool:
    """`f`'s prototype rebuilt to what its stack check spills, where one
    there takes other registers: the parameters whose registers match
    kept (their names, Hex-Rays' types), the return kept. Whether it
    changed."""
    exact = _exact(f)
    if exact is None or ida_nalt.is_userti(f):
        return False
    m = _METHOD.match(names.raw(f) or "")
    recv = _receiver_type(f"{m['pkg']}.{m['type']}") if m else None
    t = ida_typeinf.tinfo_t()
    old = ida_typeinf.func_type_data_t()
    had = ida_nalt.get_tinfo(t, f) and t.get_func_details(old)
    if had and _regs(old) == len(exact):
        return False
    ftd = ida_typeinf.func_type_data_t()
    ftd.rettype = old.rettype if had else ida_typeinf.tinfo_t(ida_typeinf.BT_INT64)  # unknown: Hex-Rays finds it
    ftd.set_cc(ida_typeinf.CM_CC_GOLANG)
    w = ida.width()
    for i, (size, real) in enumerate(exact):
        a = ida_typeinf.funcarg_t()
        if (
            had
            and i < old.size()
            and old[i].argloc.is_reg1()
            and old[i].type.get_size() == size
            and old[i].type.is_floating() == real
        ):
            a.name, a.type = old[i].name, old[i].type
        elif i == 0 and recv is not None and size == w and not real:
            a.type = recv
        elif real:
            a.type = ida_typeinf.tinfo_t(ida_typeinf.BTF_DOUBLE if size == 8 else ida_typeinf.BTF_FLOAT)
        else:
            a.type = ida_typeinf.tinfo_t(_INTS.get(size, ida_typeinf.BT_INT64))
        ftd.push_back(a)
    nt = ida_typeinf.tinfo_t()
    return bool(nt.create_func(ftd) and ida_typeinf.apply_tinfo(f, nt, ida_typeinf.TINFO_GUESSED))


def _cap(f: int) -> bool:
    """A guessed prototype of `f`, one whose registers `_exact` doesn't
    know (no stack check, stack arguments, assembly), cut to as many words
    as its record's `args` (the bytes its arguments' slots and stack
    results take): never more registers than that. Without one, a guess
    of that many words: Hex-Rays would pass the registers set before the
    call. Whether it changed."""
    args = _records().get(f)
    if args is None or ida_nalt.is_userti(f) or _exact(f) is not None:
        return False
    w = ida.width()
    most = (args + w - 1) // w
    t = ida_typeinf.tinfo_t()
    ftd = ida_typeinf.func_type_data_t()
    if not ida_nalt.get_tinfo(t, f):
        ftd.rettype = ida_typeinf.tinfo_t(ida_typeinf.BT_INT64)  # unknown
        ftd.set_cc(ida_typeinf.CM_CC_GOLANG)
        for _ in range(most):
            a = ida_typeinf.funcarg_t()
            a.type = ida_typeinf.tinfo_t(ida_typeinf.BT_INT64)
            ftd.push_back(a)
    elif not t.get_func_details(ftd) or _regs(ftd) <= most:
        return False
    while ftd.size() and _regs(ftd) > most:
        ftd.pop_back()
    nt = ida_typeinf.tinfo_t()
    return bool(nt.create_func(ftd) and ida_typeinf.apply_tinfo(f, nt, ida_typeinf.TINFO_GUESSED))


def _regs(ftd: ida_typeinf.func_type_data_t) -> int:
    """How many registers (a stack slot as one) a prototype's parameters
    take: a Go string's two, a slice's three."""
    n = 0
    for a in ftd:
        loc = a.argloc
        n += 2 if loc.is_reg2() else loc.scattered().size() if loc.is_scattered() else 1
    return n


def _exact(f: int) -> list[tuple[int, bool]] | None:
    """(size, a float register's) of each register argument of `f`, all of
    them: before it calls runtime.morestack, a Go function stores its
    register arguments to their slots above the frame, in the parameters'
    order (the register ABI: Go 1.17 on x86-64, 1.18 on arm64). None:
    - without a stack check, or a run of stores before it (`_spills`);
    - where an argument or a result is on the stack: their slots come
      before the spills', or the function's record (`_records`) counts
      more bytes than the spills' (one the compiler doesn't spill, an
      assembly function's);
    - in a program no function spills in: its arguments are on the stack
      (an older Go)."""
    key = ("exact", ida_nalt.get_root_filename())
    known = _state.setdefault(key, {})
    if f in known:
        return known[f]
    call = _checks().get(f)
    spilled = _spills(call, f) if call is not None else None
    got = None
    if spilled is not None and _register_abi():
        w, records = ida.width(), _records()
        end = max((off + size for off, size, _ in spilled), default=w) - w
        args = records.get(f)
        if (not spilled or spilled[0][0] == w) and not (records and (args is None or args > (end + w - 1) // w * w)):
            got = [(size, real) for _, size, real in spilled]
    known[f] = got
    return got


def _register_abi() -> bool:
    """Whether a function spills before its stack check anywhere: Go's
    register ABI's (Go 1.17 on), not a stack-only program's."""
    key = ("register abi", ida_nalt.get_root_filename())
    if key not in _state:
        _state[key] = any(_spills(call, f) for f, call in list(_checks().items())[:400])
    return _state[key]


def _records() -> dict[int, int]:
    """Each function's `args` in its pclntab record (Go 1.18 on): the bytes
    its register arguments' spill slots, its stack arguments and its stack
    results take; not an assembly function's that doesn't say. {} for
    another layout. The records count from the header's textStart, or (a
    linker that leaves it 0) from where the first record IDA has a name
    for starts."""
    key = ("records", ida_nalt.get_root_filename())
    if key in _state:
        return _state[key]
    out: dict[int, int] = {}
    lo, hi = _pclntab()
    blob = (ida_bytes.get_bytes(lo, hi - lo) if hi > lo else None) or b""
    w = ida.width()
    try:
        u32 = lambda o: struct.unpack_from("<I", blob, o)[0]  # noqa: E731
        i32 = lambda o: struct.unpack_from("<i", blob, o)[0]  # noqa: E731
        word = lambda o: int.from_bytes(blob[o : o + w], "little")  # noqa: E731
        if len(blob) > 8 + 8 * w and u32(0) in (0xFFFFFFF0, 0xFFFFFFF1):
            nfunc, text, names_at, pcln = word(8), word(8 + 2 * w), word(8 + 3 * w), word(8 + 7 * w)
            recs = [(u32(pcln + 8 * i), pcln + u32(pcln + 8 * i + 4)) for i in range(nfunc)]
            for eoff, rec in recs[:64] if not text else ():
                at = names_at + i32(rec + 4)
                ea = _named(blob[at : blob.index(b"\0", at)].decode("utf-8", "replace"))
                if ea != BADADDR:
                    text = ea - eoff
                    break
            if text:
                out = {text + eoff: i32(rec + 8) for eoff, rec in recs if i32(rec + 8) >= 0}  # < 0: unknown (assembly)
    except (struct.error, ValueError, IndexError):
        out = {}
    _state[key] = out
    return out


def _checks() -> dict[int, int]:
    """Each function with a stack check: the call of runtime.morestack in it."""
    key = ("checks", ida_nalt.get_root_filename(), ida_funcs.get_func_qty())
    if _state.get("checks for") == key:
        return _state["checks"]
    out: dict[int, int] = {}
    for name in _STACK:
        ea = _named(name)
        if ea == BADADDR:
            continue
        for x in ida.refs_to(ea, ida_xref.XREF_CODE):
            f = ida.func_start(x.frm)
            if x.iscode and f is not None and f != ea:
                out.setdefault(f, x.frm)
    _state["checks for"], _state["checks"] = key, out
    _state.pop(("exact", ida_nalt.get_root_filename()), None)
    return out


def _spills(call: int, f: int) -> list[tuple[int, int, bool]] | None:
    """(offset, size, a float register's) of each register the stores
    before `call` spill, in their slots' order: the run of stores (and the
    padding between) back from the call, from the first instruction of it
    the prologue's check jumps to. None when none is: not the block the
    check jumps to. The block is reached by a jump alone, after padding
    (arm64: data, x86-64: `nop`, `xchg ax, ax`)."""
    arm = ida_idp.ph_get_id() == ida_idp.PLFM_ARM
    run: list[tuple[int, list]] = []  # backwards: (address, its stores' (offset, size, float))
    insn, at = ida_ua.insn_t(), call
    for _ in range(48):  # 16 registers in pairs, and the moves between
        at = ida_bytes.prev_head(at, f)
        if at == BADADDR or not ida_bytes.is_code(ida_bytes.get_flags(at)) or not ida_ua.decode_insn(insn, at):
            break  # an alignment's padding is data
        mn = insn.get_canon_mnem().lower()
        pad = mn == "xchg" and insn.ops[0].type == ida_ua.o_reg and insn.ops[0].reg == insn.ops[1].reg
        if mn == "nop" or pad or (arm and mn == "mov"):  # arm64: the link register to x3 for morestack
            run.append((at, []))
            continue
        stored = _ARM_STORES.get(mn) if arm else (1 if mn in _X86_STORES else None)
        if stored is None:
            break
        regs = [insn.ops[i] for i in range(stored)] if arm else [insn.ops[1]]
        mem = insn.ops[stored] if arm else insn.ops[0]
        if mem.type != ida_ua.o_displ or any(r.type != ida_ua.o_reg for r in regs):
            break
        off, stores = mem.addr, []
        for r in regs:
            size = ida_ua.get_dtype_size(r.dtype if arm else mem.dtype)  # x86: movsd stores 8 of xmm's 16
            name = ida_idp.get_reg_name(r.reg, size) or ""
            real = name.lower().startswith("xmm") if not arm else name[:1].upper() in "BHSDQV"
            stores.append((off, size, real))
            off += size
        run.append((at, stores))
    start = next((ea for ea, _ in reversed(run) if _jumped_to(ea)), call if _jumped_to(call) else None)
    if start is None:  # not the block the prologue's check jumps to
        return None
    return sorted(st for ea, stores in run if ea >= start for st in stores)


def _jumped_to(ea: int) -> bool:
    for x in ida.refs_to(ea, ida_xref.XREF_CODE):
        if x.type in (ida_xref.fl_JN, ida_xref.fl_JF):
            return True
    return False


def _comments() -> int:
    """The function comments IDA's golang plugin sets to the function's own
    name, which Hex-Rays prints as the C's first line: gone."""
    n = 0
    for f in ida.functions():
        c = ida_funcs.get_func_cmt_ea(f, False)
        if c and c.strip() in (names.raw(f), names.qualified(f)):
            ida_funcs.set_func_cmt_ea(f, "", False)
            n += 1
    return n


def _tags() -> int:
    """Each struct field's tag as its member's comment, read from the type
    descriptor IDA named `RTYPE_<type>`: how many fields got one."""
    n = 0
    til = ida_typeinf.get_idati()
    for ordinal in range(1, ida_typeinf.get_ordinal_limit(til)):
        t = ida_typeinf.tinfo_t()
        if not t.get_numbered_type(til, ordinal) or not t.is_struct():
            continue
        name = t.get_type_name()
        ea = _named("RTYPE_" + name) if name else BADADDR
        if ea == BADADDR:
            continue
        fields = struct_fields(ea)
        udt = ida_typeinf.udt_type_data_t()
        if not fields or not t.get_udt_details(udt):
            continue
        members = {udt[i].name: i for i in range(udt.size())}
        if sum(f in members for f, _, _ in fields) * 2 < len(fields):
            continue  # not the type IDA made from it: leave it
        for field, tag, _ in fields:
            i = members.get(field)
            if tag and i is not None and udt[i].cmt != tag and t.set_udm_cmt(i, tag) == ida_typeinf.TERR_OK:
                n += 1
    return n


def struct_fields(ea: int) -> list[tuple[str, str, bool]] | None:
    """A struct type descriptor's fields at `ea` (`abi.StructType`): (name,
    tag, embedded) each; None when it is none (another kind, or bytes that
    don't read as one)."""
    w = ida.width()
    if ida_bytes.get_byte(ea + 2 * w + 7) & 0x1F != 25:  # Kind_: Struct
        return None
    base = ea + 4 * w + 16  # past abi.Type
    fields, count = ida.word(base + w), ida.word(base + 2 * w)
    if not ida.mapped(fields) or not 0 < count <= 4096:
        return None
    out = []
    for i in range(count):
        got = _name(ida.word(fields + 3 * w * i))
        if got is None:
            return None
        if got[0] != "_":  # a blank field: no name to find it by
            out.append(got)
    return out


def _name(p: int) -> tuple[str, str, bool] | None:
    """An `abi.Name` at `p`: (name, tag, embedded). Go 1.17 on writes the
    lengths as varints; before, as two big-endian bytes: the name read must
    be an identifier either way."""
    if not ida.mapped(p):
        return None
    flags = ida_bytes.get_byte(p)
    for varint in (True, False):
        n, k = _length(p + 1, varint)
        if n > 1024:  # not a field's name: bytes read as a length
            continue
        name = (ida_bytes.get_bytes(p + 1 + k, n) or b"").decode(errors="replace") if n else ""
        if not re.fullmatch(r"[\w.]+", name or "-"):
            continue
        tag = ""
        if flags & 2:
            tl, k2 = _length(p + 1 + k + n, varint)
            tag = (ida_bytes.get_bytes(p + 1 + k + n + k2, min(tl, 4096)) or b"").decode(errors="replace")
        return name, tag, bool(flags & 8)
    return None


def _length(ea: int, varint: bool) -> tuple[int, int]:
    """A length at `ea` and the bytes it took."""
    if not varint:
        return ida_bytes.get_byte(ea) << 8 | ida_bytes.get_byte(ea + 1), 2
    v = shift = k = 0
    while k < 4:
        b = ida_bytes.get_byte(ea + k)
        v |= (b & 0x7F) << shift
        k += 1
        if not b & 0x80:
            break
        shift += 7
    return v, k


# -- as functions are decompiled


def receiver(f: int):
    """Before Hex-Rays decompiles `f`, a `pkg.(*T).m` method: its receiver
    as a `*pkg.T`, IDA's pointer type (the struct's pointer if IDA made
    none), the first parameter of the guessed prototype there (the go
    pass's of every parameter, or Hex-Rays'), or of a guess of that one
    parameter: Hex-Rays adds the others and the return as it finds them,
    and keeps its own guess after, which callers decompiled later see.
    And the receiver's variable typed so while Hex-Rays decompiles (a
    variable setting, taken back after): it retypes a guessed parameter
    the method passes on as the callee's (`c.mu.RLock()`: `&c.mu` is
    `c`, a `*sync.RWMutex`). Not where someone set the prototype, nor
    the receiver's variable's type. What to do after Hex-Rays, told
    whether it decompiled (`_after`), or None."""
    if not is_go():
        return None
    m = _METHOD.match(names.raw(f) or "")
    if m is None:
        return None
    recv = _receiver_type(f"{m['pkg']}.{m['type']}")
    if recv is None:
        return None
    t = ida_typeinf.tinfo_t()
    had = ida_nalt.get_tinfo(t, f)
    if had and ida_nalt.is_userti(f):
        return None
    ftd = ida_typeinf.func_type_data_t()
    if had and t.get_func_details(ftd) and ftd.size() and ftd[0].type.equals_to(recv):
        old = False  # the receiver there already
    else:
        if had and ftd.size():
            ftd[0].type = recv
        else:
            ftd = ida_typeinf.func_type_data_t()
            ftd.rettype = ida_typeinf.tinfo_t(ida_typeinf.BT_INT64)  # unknown: Hex-Rays finds the return
            ftd.set_cc(ida_typeinf.CM_CC_GOLANG)
            a = ida_typeinf.funcarg_t()
            a.type = recv
            ftd.push_back(a)
        nt = ida_typeinf.tinfo_t()
        if not (nt.create_func(ftd) and ida_typeinf.apply_tinfo(f, nt, ida_typeinf.TINFO_GUESSED)):
            return None
        old = t if had else None
    mine = _receiver_variable(f, recv)
    if old is False and mine is None:
        return None
    return lambda ok: _after(f, ok, old, mine)


def _receiver_variable(f: int, recv: ida_typeinf.tinfo_t):
    """The variable setting that types the receiver's variable (the first
    parameter's register, from the entry), or None: where it isn't in one
    register, or someone set that variable's."""
    t = ida_typeinf.tinfo_t()
    ftd = ida_typeinf.func_type_data_t()
    if not (ida_nalt.get_tinfo(t, f) and t.get_func_details(ftd)) or not ftd.size() or not ftd[0].argloc.is_reg1():
        return None
    mr = ida_hexrays.reg2mreg(ftd[0].argloc.reg1())
    if mr == ida_hexrays.mr_none:
        return None
    info = ida_hexrays.lvar_saved_info_t()
    info.ll.defea = f
    info.ll.location.set_reg1(mr)
    info.type = recv
    if _setting(f, info.ll) is not None or not ida_hexrays.modify_user_lvar_info(f, ida_hexrays.MLI_TYPE, info):
        return None
    return info


def _setting(f: int, ll, settings=None) -> int | None:
    """Where in `f`'s variable settings the variable at `ll` is, or None."""
    if settings is None:
        settings = ida_hexrays.lvar_uservec_t()
        if not ida_hexrays.restore_user_lvar_settings(settings, f):
            return None
    v = settings.lvvec
    return next(
        (i for i in range(v.size()) if v[i].ll.defea == ll.defea and v[i].ll.location.compare(ll.location) == 0), None
    )


def _after(f: int, ok: bool, old, mine) -> None:
    """After Hex-Rays decompiled `f` (`ok`) or failed: the receiver's
    variable setting taken back (the C keeps the type; Hex-Rays' guess of
    the prototype the receiver), and if it failed, the prototype
    `receiver` replaced (`old`: None for none, False for kept): a guess
    of the receiver alone would cut callers' arguments."""
    if mine is not None:
        settings = ida_hexrays.lvar_uservec_t()
        if ida_hexrays.restore_user_lvar_settings(settings, f) and (i := _setting(f, mine.ll, settings)) is not None:
            v = settings.lvvec
            if i != v.size() - 1:
                v[i] = v[v.size() - 1]
            v.pop_back()
            ida_hexrays.save_user_lvar_settings(f, settings)
    if not ok and old is not False:
        if old is None:
            ida_nalt.del_tinfo(f)
        else:
            ida_typeinf.apply_tinfo(f, old, ida_typeinf.TINFO_GUESSED)


def _receiver_type(name: str) -> ida_typeinf.tinfo_t | None:
    """`*name` as IDA's golang plugin spells it (its typedef), else a
    pointer to the type `name`; None when the database has neither."""
    t = ida_typeinf.tinfo_t()
    if t.get_named_type(None, "*" + name) and t.is_ptr():
        return t
    if t.get_named_type(None, name):
        p = ida_typeinf.tinfo_t()
        p.create_ptr(t)
        return p
    return None


# -- in the C


_NUMBER = re.compile("(\x01\\(([0-9A-F]{16})\x01(.)(0x[0-9A-F]+|\\d+)(?:[uU]?(?:[lL]{1,2}|i64))?\x02\\3)")
_MS = 1_000_000
_LEAST, _MOST = 1000 * _MS, 366 * 86400 * 1000 * _MS  # 1e8 under it divides decimal digits (strconv)


def durations(tagged: str, items) -> str:
    """A Go program's line of C with each number that reads as a duration
    (`time.Duration`: nanoseconds, a whole number of milliseconds from a
    second to a year) followed by it as Go prints one: `0x1176592E000LL
    /* 20m0s */`. IDA types no parameter `time.Duration`, so the value
    alone says so."""

    def one(m):
        i, v = int(m.group(2), 16), int(m.group(4), 0)
        if v % _MS or not _LEAST <= v <= _MOST or i & 0xC0000000 or i >= len(items):
            return m.group(0)
        if items[i].op != ida_hexrays.cot_num:
            return m.group(0)
        return f"{m.group(1)} /* {go_duration(v)} */"

    return _NUMBER.sub(one, tagged) if "\x01(" in tagged else tagged


def go_duration(ns: int) -> str:
    """`time.Duration(ns).String()`: 1h2m3.5s, 20m0s, 500ms."""
    if ns < 1_000_000_000:
        return f"{ns // _MS}ms" if not ns % _MS else f"{ns / _MS:g}ms"
    s, frac = divmod(ns, 1_000_000_000)
    h, rest = divmod(s, 3600)
    m, sec = divmod(rest, 60)
    text = f"{sec}" + (f".{frac:09d}".rstrip("0") if frac else "") + "s"
    if h or m:
        text = f"{m}m" + text
    if h:
        text = f"{h}h" + text
    return text


# -- xref to


def _pclntab() -> tuple[int, int]:
    """Where the function table and the functions' records are: their
    section (`.gopclntab`), else from `runtime_pclntab` (a PE's, which
    IDA's plugin names in .rdata) as far as the last record its header
    leads to. (0, 0) when there is none."""
    key = ("pclntab", ida_nalt.get_root_filename())
    if key in _state:
        return _state[key]
    got = (0, 0)
    for si in ida.segments():
        if _PCLNTAB.search(si.get_name()):
            got = (si.start_ea, si.end_ea)
            break
    else:
        lo = next((ea for n in ("runtime_pclntab", "runtime.pclntab") if (ea := _named(n)) != BADADDR), None)
        if lo is not None:
            got = (lo, lo + (_records_end(lo) or 1))
    _state[key] = got
    return got


def _records_end(lo: int) -> int | None:
    """How far past `lo` the pclntab whose header is there reaches: to the
    last function's record (Go 1.16 on: offsets of 32 bits after
    `pclnOffset`; before: of a word after the header)."""
    w, magic = ida.width(), ida_bytes.get_dword(lo)
    nfunc = ida.word(lo + 8)
    if not 0 < nfunc < 1 << 22:
        return None
    if magic in (0xFFFFFFF0, 0xFFFFFFF1, 0xFFFFFFFA):  # Go 1.18 on, 1.16
        base = ida.word(lo + 8 + (7 if magic != 0xFFFFFFFA else 6) * w)
        b = ida_bytes.get_bytes(lo + base, 8 * (nfunc + 1)) or b""
        offs = [int.from_bytes(b[i + 4 : i + 8], "little") for i in range(0, len(b) - 7, 8)]
        return base + max(offs, default=0) + 0x40 if offs else None
    if magic == 0xFFFFFFFB:  # Go 1.2 to 1.15
        b = ida_bytes.get_bytes(lo + 8 + w, 2 * w * (nfunc + 1)) or b""
        offs = [int.from_bytes(b[i + w : i + 2 * w], "little") for i in range(0, len(b) - 2 * w + 1, 2 * w)]
        return max(offs, default=0) + 0x40 if offs else None
    return None


def metadata(frm: int, target: int) -> str | None:
    """What a reference from `frm` to the function `target` is when Go's own
    tables make it, not the program: `pclntab` (the function table, the
    function's record), `type` (a method table, after the type descriptor
    IDA names `RTYPE_…`), `stack check` (the function's jump back to its
    start after runtime.morestack grew the stack); None otherwise."""
    if not is_go():
        return None
    lo, hi = _pclntab()
    if lo <= frm < hi:
        return "pclntab"
    if not ida_bytes.is_code(ida_bytes.get_flags(frm)):
        base = names.loc(frm).split("+", 1)[0]
        return "type" if base.lstrip("_").startswith("RTYPE_") else None
    if ida.func_start(frm) != target:
        return None
    insn, at = ida_ua.insn_t(), frm
    for _ in range(16):  # back over the registers' reloads to the call
        at = ida_bytes.prev_head(at, target)
        if at == BADADDR or not ida_ua.decode_insn(insn, at):
            return None
        if ida_idp.is_call_insn(insn):
            callee = insn.Op1.addr if insn.Op1.type in (ida_ua.o_near, ida_ua.o_far) else BADADDR
            return "stack check" if callee != BADADDR and names.raw(callee) in _STACK else None
        if ida_idp.is_basic_block_end(insn, False):
            return None
    return None


# -- the language


class Go(lang.Language):
    name = "go"
    # changes prototypes, function comments, members' comments
    # 2: each function's parameters from its stack check's spills (`_exact`)
    passes = (("go", 2, "Go's stack checks, parameters, struct tags", pass_go, {"code", "c", "types"}),)
    shown = ("go_prototypes", "go_tags")

    def present(self) -> bool:
        return is_go()

    def prepare(self, f: int):
        if not is_go():
            return None
        fit(f)
        return receiver(f)

    def annotate(self, tagged: str, items) -> str:
        return durations(tagged, items)

    def folds(self, texts: list[str]) -> dict | None:
        return fold.go(texts)

    def leave_out(self, items: list, ea: int) -> list:
        """The references Go's own tables make to the function `ea`
        (`metadata`) left out, with a note of them."""
        if ida.func_start(ea) != ea:
            return items
        kept, left = [], collections.Counter()
        for it in items:
            why = metadata(it[0], ea) if it[1] is not None else None
            if why:
                left[why] += 1
            else:
                kept.append(it)
        if left:
            n = sum(left.values())
            each = ", ".join(f"{v} {k}" for k, v in left.items())
            ctx.note(
                f"{n} reference{'s' if n > 1 else ''} Go's own tables make ({each}) left out: "
                "the runtime's, not the program's; --all shows them"
            )
        return kept


language = Go()
