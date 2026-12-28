"""Functions that take a variable number of arguments: the `variadic`
recovery pass, and what keeps the prototypes it gives.

Hex-Rays knows such a function by the SSE or SIMD registers it keeps, and
only once it has decompiled it. A caller it decompiles before that passes
all six registers, takes those it doesn't set from its own caller, and so do
the callers of that one: one `fail(format, ...)` gives a fifth of a library's
functions parameters they don't have. A kernel, or firmware, keeps no such
register, and Hex-Rays never knows: it counts up to 26 parameters on x86-64,
where it then finds no C for a function that gives fewer; on AArch64 nine,
or eight `double` before the `...`.

A function that calls `va_start` keeps the registers of the arguments it
doesn't name side by side, and fills a `va_list`: 8 times the registers it
names, where the arguments on the stack are, and where the registers are.
How many `double` it names, the same way: 48 and 16 times those. A compiler
leaves that out where the function reads no other `double`; its C has them
then. AArch64's are read by `variadic_arm64.py`.
"""

import contextlib
import itertools
import json
import re

import ida_bytes
import ida_frame
import ida_funcs
import ida_hexrays
import ida_ida
import ida_idp
import ida_nalt
import ida_netnode
import ida_segment
import ida_typeinf
import ida_ua
import ida_xref

from . import ctx, err, hooks, ida, names, variadic_arm64

_NAMED = re.compile(  # 8 * the registers named: mov dword [rsp or rbp + N] or [rax], or with the next field, 48 or more, to a register
    rb"(?:\xc7(?:\x04\x24|\x44\x24.|\x84\x24.{4}|\x45.|\x85.{4}|[\0-\x03\x06\x07])[\x08\x10\x18\x20\x28\x30]"
    rb"|[\x48\x49][\xb8-\xbf][\x08\x10\x18\x20\x28\x30]\0\0\0[\x30\x40\x50\x60\x70\x80\x90\xa0\xb0])\0\0\0",
    re.S,
)
_ARGUMENTS = 7, 6, 2, 1, 8, 9  # rdi, rsi, rdx, rcx, r8, r9, as IDA counts registers
_SP = 4
_LOST = 0, 1, 2, 6, 7, 8, 9, 10, 11  # by a call
_IMPLIED = dict.fromkeys(("movs", "stos", "lods", "scas", "cmps"), (1, 6, 7))  # what else these change
_IMPLIED |= dict.fromkeys(("mul", "imul", "div", "idiv", "cdq", "cqo", "cwd", "rdtsc", "rdmsr", "cmpxchg"), (0, 2))
_IMPLIED |= {"cpuid": (0, 1, 2, 3), "xgetbv": (0, 2), "xchg": (0, 1, 2, 6, 7, 8, 9)}
_SSE = re.compile(rb"\x0f\x29|\xc5[\x78\xf8]\x29")  # movaps, vmovaps to memory
_MOST = 600  # instructions looked at of one function
_AFTER = 40  # of those behind a `va_list` that says nothing of `double`
_NODE = "$ rda variadic"
_BLOBS = {"pass": "V", "warnings": "W"}  # who gave a prototype


def run():
    """The pass, a step a decompile."""
    from . import decomp, linux

    if not arm64() and not _system_v():
        return {}
    decomp.forget()  # C kept from before has none of this
    found = {f: Named([takes_text(f, i) for i in range(n)], simd) for f, (n, simd) in find(linux.tracer()).items()}
    found = {f: named for f, named in found.items() if keep(f, named.c())}
    record("pass", {})  # Hex-Rays is asked for its own: none is held
    forget_guesses(list(found))
    known, late = set(), []
    for f, named in found.items():
        yield
        if _known_to_hexrays(f, named, late):
            known.add(f)
    alone, ours = set(), {f: named for f, named in found.items() if f not in known}
    record("pass", {f: named.c() for f, named in ours.items()})
    for f, named in ours.items():
        yield
        reads, simd = _read_as_they_came(f, named, late)
        if reads:
            alone.add(f)
        if named.simd is None and simd and not ida_nalt.is_userti(f):
            named.simd = simd
            ida_nalt.del_tinfo(f)
            keep(f, named.c())
    given = {f: named.c() for f, named in ours.items()}
    record("pass", given, alone)
    for f in list(alone):
        yield
        if not _counted_well(f, ours[f]):
            alone.discard(f)
    record("pass", given, alone)
    _looked[0] = False  # another command may have decompiled one between two steps
    decomp.forget()
    if late:
        some = ", ".join(names.qualified(f) for f in late[:3]) + (f" and {len(late) - 3} more" if len(late) > 3 else "")
        ctx.note(
            f"Hex-Rays gave up on {some}, {decomp.EACH // 1000} s each: the prototypes have `...`, but no types of its"
        )
    return {"variadic": len(found)} if found else {}


class Named:
    """The arguments a function names: those in general registers, or behind
    them on the stack, and whether each is text; then those in SSE or SIMD
    registers (None: the code doesn't say). In what order they are, no code
    says: so does Hex-Rays."""

    def __init__(self, texts: list[bool], simd: int | None):
        self.texts, self.simd = texts, simd

    def c(self) -> str:
        kinds = ["const char *" if text else "__int64" for text in self.texts] + ["double"] * (self.simd or 0)
        return f"__int64 f({', '.join(f'{kind} a{i}' for i, kind in enumerate(kinds, 1))}, ...);"


def arm64() -> bool:
    """AArch64, but for Windows and Apple, whose `va_list` is a pointer."""
    kind = ida_idp.ph_get_id() == ida_idp.PLFM_ARM and ida.width() == 8 and not ida_ida.inf_is_be()
    return kind and ida_ida.inf_get_filetype() not in (*_WINDOWS, ida_ida.f_MACHO)


def _system_v() -> bool:
    """x86-64, but for Windows, whose functions keep such arguments where
    their caller left room for them."""
    x86_64 = ida_idp.ph_get_id() == ida_idp.PLFM_386 and ida.width() == 8
    return x86_64 and ida_ida.inf_get_filetype() not in _WINDOWS


_WINDOWS = (ida_ida.f_PE, ida_ida.f_COFF)


def _given(f: int) -> ida_typeinf.tinfo_t | None:
    """The prototype `f` has, if it is one with `...`."""
    t = ida_typeinf.tinfo_t()
    return t if ida_nalt.get_tinfo(t, f) and ida_typeinf.is_vararg_cc(t.get_cc()) else None


def keep(f: int, c: str) -> bool:
    """`f` has the prototype `c`, or another with `...`; not so if a person
    gave it one."""
    if ida_nalt.is_userti(f):
        return False
    if _given(f) is None:
        t = ida_typeinf.tinfo_t()
        if ida_typeinf.parse_decl(t, None, c, ida_typeinf.PT_SIL) is None:
            return False
        _give(f, t)
    return True


def _give(f: int, t: ida_typeinf.tinfo_t) -> None:
    from . import imports

    ida_typeinf.apply_tinfo(f, t, ida_typeinf.TINFO_GUESSED)
    imports.share_type(f)


def _c(f: int, late: list[int] | None = None):
    """The C of `f`, made anew; None: it has none, or not in time (`late`)."""
    from . import decomp

    ida_hexrays.mark_cfunc_dirty(f)
    try:
        return decomp.decompile(f, cache=False)
    except err.Err as e:
        if late is not None and e.code == "decompile_timeout" and f not in late:
            late.append(f)
        return None


def _known_to_hexrays(f: int, named: Named, late: list[int]) -> bool:
    """Hex-Rays, asked for the C of `f`, gives it a prototype with `...`
    after as many: that stays, with those that `named` says are text. Ours
    is put back otherwise."""
    if not _keeps_simd(f):
        return False
    ida_nalt.del_tinfo(f)  # it would keep to ours
    _c(f, late)
    t, details = _given(f), ida_typeinf.func_type_data_t()
    if t is None or not t.get_func_details(details):
        same = False
    else:
        simd = {i for i, a in enumerate(details) if a.argloc.is_reg1() and a.argloc.reg1() not in _registers()}
        others = [i for i in range(len(details)) if i not in simd]
        same = len(others) == len(named.texts) and named.simd in (None, len(simd))
        same &= all(details[i].type.is_double() or details[i].type.is_float() for i in simd)  # not `__m128d`
    if not same:
        ida_nalt.del_tinfo(f)
        keep(f, named.c())
        return False
    text = ida_typeinf.tinfo_t()
    ida_typeinf.parse_decl(text, None, "const char *a;", ida_typeinf.PT_SIL)
    for i, is_text in zip(others, named.texts, strict=True):
        if is_text and details[i].type.is_integral():
            details[i].type = text
    if t.create_func(details):
        _give(f, t)
    return True


def _read_as_they_came(f: int, named: Named, late: list[int]) -> tuple[bool, int]:
    """Of the C of `f`, with its prototype with `...`, whose variables are
    set as the function starts and are no parameters: whether one is an
    argument it doesn't name (`open`'s third), read where it came in, not
    from the `va_list`; and how many `double` there are, which it names."""
    from . import callargs

    if (cf := _c(f, late)) is None:
        return False, 0
    wrote = callargs.written(cf)
    came = {
        v.get_reg1()
        for i, v in enumerate(cf.get_lvars())
        if v.defblk == 0 and v.used and not v.is_arg_var and v.is_reg_var() and i not in wrote
    }
    general = {ida_hexrays.reg2mreg(r) for r in _registers()[len(named.texts) :]}
    simd = [ida_hexrays.reg2mreg(ida_idp.str2reg(f"{'V' if arm64() else 'xmm'}{i}")) for i in range(8)]
    return bool(came & general), max((i for i, r in enumerate(simd, 1) if r in came), default=0)


def _registers() -> list[int]:
    """Where the arguments are, first to last."""
    return [ida_idp.str2reg(f"X{i}") for i in range(8)] if arm64() else list(_ARGUMENTS)


def _counted_well(f: int, named: Named) -> bool:
    """`f` by itself is to Hex-Rays a function of what comes in registers
    (`open`, of three) and, if not of all of them, of where the arguments on
    the stack start; not of the 26 parameters it counts in others, nor of a
    `double` it makes up."""
    t, details = ida_typeinf.tinfo_t(), ida_typeinf.func_type_data_t()
    if (cf := _c(f)) is None or not cf.get_func_type(t) or not t.get_func_details(details) or details.is_vararg_cc():
        return False
    regs = [a.argloc.reg1() for a in details if a.argloc.is_reg1()]
    simd = sum(r not in _registers() for r in regs)
    beside = len(details) - len(regs) + max(simd - (named.simd or 0), 0)
    return beside == 0 or beside == 1 and len(regs) - simd < len(_registers())


def _keeps_simd(f: int) -> bool:
    """`f` keeps the SSE or SIMD registers of its arguments, near its start:
    `movaps [rsp+N], xmm7`."""
    kept = variadic_arm64.keeps_simd if arm64() else _SSE.search
    return any(kept(ida.read(s, min(e - s, 512))) for s, e in ida.chunks(f))


def forget_guesses(functions: list[int]) -> None:
    """The prototypes Hex-Rays guessed for the callers of `functions`, and
    for theirs, before it knew these: it would keep to them."""
    from . import fact, imports

    todo, seen = list(functions), set(functions)
    while todo:
        f = todo.pop()
        callers = {ida.func_start(x.frm) for x in ida.refs_to(f) if x.iscode}
        for c in {*callers, *imports.stubs_of(f)} - {None, *seen}:
            seen.add(c)
            if fact.guessed(c) or ida.is_thunk(c) and not ida_nalt.is_userti(c):
                ida_nalt.del_tinfo(c)
                todo.append(c)


def record(who: str, given: dict[int, str], alone: set[int] = frozenset()) -> None:
    """The prototypes a decompile of their functions leaves (`held`): of
    those in `alone`, their own is without it."""
    base, node = ida_nalt.get_imagebase(), ida_netnode.netnode(_NODE, 0, True)
    node.delblob(0, _BLOBS[who])
    if given:
        rows = [(f - base, c, f in alone) for f, c in given.items()]
        node.setblob(json.dumps(rows).encode(), 0, _BLOBS[who])
    _known.clear()


_known: dict[tuple[int, int], dict[int, tuple[str, bool]]] = {}  # (undos, image base) → what `record` keeps
_looked = [False]


def _held() -> dict[int, tuple[str, bool]]:
    base = ida_nalt.get_imagebase()
    if (at := (hooks.undos(), base)) not in _known:
        blobs = [n.getblob(0, tag) for tag in _BLOBS.values()] if (n := ida.node(_NODE)) is not None else []
        _known.clear()
        _known[at] = {f + base: (c, alone) for b in blobs if b for f, c, alone in json.loads(b)}
    return _known[at]


@contextlib.contextmanager
def held(functions: list[int]):
    """Around a decompile of `functions`: those `record` has keep their
    prototype, over which Hex-Rays saves a guess of its own unless it is a
    person's. One that reads an argument it doesn't name from its register
    has it as a parameter in its own C, and `...` for its callers."""
    if not _looked[0]:  # IDA's window may have decompiled one since
        _looked[0] = True
        with hooks.hexrays():
            for f, (c, _) in _held().items():
                keep(f, c)
    mine = {f: _held()[f] for f in functions if f in _held() and keep(f, _held()[f][0])}
    mine |= {f: ("", False) for f in functions if f not in mine and _as_its_function(f)}
    for f, (_, alone) in mine.items():
        if not alone:
            ida_nalt.set_userti(f)
        elif not ida_hexrays.has_cached_cfunc(f):
            ida_nalt.del_tinfo(f)
    try:
        yield
    finally:
        for f, (c, alone) in mine.items():
            if not alone:
                ida_nalt.clr_userti(f)
            else:
                keep(f, c)


def _as_its_function(f: int) -> bool:
    """`f` is a stub of a function with `...`, and has its prototype. Its
    callers call it by the stub, to which Hex-Rays gives one without, also
    where it knows the function's."""
    t = ida.thunk_target(f)
    if t is None or ida_nalt.is_userti(f) or (its := _given(t)) is None or not its.is_func():
        return False
    had = _given(f)
    return had is not None and had.equals_to(its) or ida_typeinf.apply_tinfo(f, its, ida_typeinf.TINFO_GUESSED)


def for_callers(f: int) -> ida_typeinf.func_type_data_t | None:
    """The prototype the callers of `f` have it by, where its own C has
    another."""
    details = ida_typeinf.func_type_data_t()
    alone = _held().get(f, ("", False))[1] and not ida_nalt.is_userti(f)
    return details if alone and (t := _given(f)) is not None and t.get_func_details(details) else None


def note(f: int) -> str | None:
    """What the C of `f` alone doesn't say."""
    c, alone = _held().get(f, ("", False))
    if alone and ida_nalt.is_userti(f) and _given(f) is not None:
        return f"{names.qualified(f)} reads an argument it doesn't name from its register: a variable that nothing sets"
    if not alone or ida_nalt.is_userti(f):
        return None
    named = c.count(" a")
    return (
        f"{names.qualified(f)} takes a variable number of arguments after the first{f' {named}' if named > 1 else ''}, "
        "and its callers' C has it so; the other parameters in its own are those it reads itself"
    )


def find(tracer: int | None) -> dict[int, tuple[int, int | None]]:
    """Each such function → how many arguments it names in general registers
    or on the stack, and in SSE or SIMD registers (None: not said).
    `tracer`: `__fentry__`, which changes no register."""
    if arm64():
        constant, named = variadic_arm64.CONSTANT, variadic_arm64.named
    else:
        constant, named = _NAMED, lambda f, part: _named(f, part, tracer)
    wanted = {}  # in order, each once
    for si in ida.segments():
        if si.get_type() != ida_segment.SEG_CODE or not (code := ida.read(si.start_ea, si.end_ea - si.start_ea)):
            continue
        for m in constant.finditer(code):
            if (f := ida.func_start(si.start_ea + m.start())) is not None:
                wanted[f] = True
    out = {}
    for f in wanted:
        of, n = f, named(f, None)
        if n is None and (of := _parent(f)) is not None:
            n = named(of, f)
        if n is not None:
            out[of] = n
    return out


def takes_text(f: int, i: int) -> bool:
    """One of its first few calls has text for argument `i`, from 0: a format
    most likely."""
    from . import imports

    if i >= len(_ARGUMENTS) and not arm64():
        return False
    ways = [f, *imports.stubs_of(f)]
    calls = itertools.islice((x.frm for to in ways for x in ida.refs_to(to) if x.iscode and x.frm not in ways), 8)
    if arm64():
        return any(variadic_arm64.is_text(c, i) for c in calls)
    return any(_text(c, _ARGUMENTS[i]) for c in calls)


def _text(call: int, reg: int) -> bool:
    insn, ea, start = ida_ua.insn_t(), call, ida.func_start(call)
    for _ in range(12):
        if ea == start or not ida_bytes.is_flow(ida_bytes.get_flags(ea)):
            return False  # what lies before it doesn't lead here
        ea = ida_bytes.prev_head(ea, ea - 16)
        if ea == ida.BADADDR or not ida_ua.decode_insn(insn, ea) or insn.get_canon_mnem() == "call":
            return False
        to, of = insn.ops[0], insn.ops[1]
        if to.type == ida_ua.o_reg and to.reg == reg:
            kinds = {("mov", ida_ua.o_imm): of.value, ("lea", ida_ua.o_mem): of.addr}
            at = kinds.get((insn.get_canon_mnem(), of.type))
            return at is not None and ida_bytes.is_strlit(ida_bytes.get_flags(at))
    return False


def _parent(part: int) -> int | None:
    """The function whose rarely run part `part` is: the only one to jump
    there."""
    of = {ida.func_start(x.frm) for x in ida.refs_to(part) if x.iscode and x.type in (ida_xref.fl_JN, ida_xref.fl_JF)}
    return of.pop() if len(of) == 1 else None


def _named(f: int, part: int | None, tracer: int | None) -> tuple[int, int | None] | None:
    """How many arguments `f` names before its `...` (`find`), read in the order of
    its code, then in `part`'s from the jump there. None: it has none."""
    regs = {r: ("argument", i) for i, r in enumerate(_ARGUMENTS)}
    frame = _Frame(regs, tracer)
    for start, end in ida.chunks(f):
        if (n := frame.read(f, start, end, 0, part)) is not None:
            return n
    if part is None or frame.there is None:
        return None
    frame.regs, at = frame.there
    for start, end in ida.chunks(part):
        if (n := frame.read(part, start, end, at, None)) is not None:
            return n
    return None


class _Frame:
    """What a function keeps in registers and on its stack: ("argument", i),
    ("stack", where: 0 is the return address) or ("number", n)."""

    def __init__(self, regs: dict, tracer: int | None):
        self.regs, self.slots, self.there, self.left, self.tracer = regs, {}, None, _MOST, tracer
        self.rex = 0
        self.found = None  # but for the `double`

    def read(self, f: int, start: int, end: int, at: int, part: int | None) -> tuple[int, int | None] | None:
        fn, insn, ea = ida_funcs.get_func(f), ida_ua.insn_t(), start
        while ea < end and self.left:
            if not (size := ida_ua.decode_insn(insn, ea)):
                return None
            self.left -= 1
            self.regs[_SP] = "stack", at + ida_frame.get_spd(fn, ea)
            if part is not None and self.there is None and any(x.to == part for x in ida.refs_from(ea) if x.iscode):
                self.there = dict(self.regs), self.regs[_SP][1]
            if (where := self._step(insn)) is not None and (n := self._list(where)) is not None:
                if n[1] is not None:
                    return n
                if self.found is None:
                    self.found, self.left = n, min(self.left, _AFTER)
            if self.found and insn.get_canon_mnem() == "call":  # it has the `va_list`
                break
            ea += size
        return self.found

    def _step(self, insn) -> int | None:
        """What the instruction changes; where on the stack it wrote."""
        to, of, name = insn.ops[0], insn.ops[1], insn.get_canon_mnem()
        wrote, self.rex = None, insn.insnpref
        if name == "call":
            for r in _LOST if to.addr != self.tracer or to.type != ida_ua.o_near else ():
                self.regs.pop(r, None)
        elif name in ("mov", "lea"):
            what = self._value(of, name == "lea")
            if to.type == ida_ua.o_reg:
                if what is not None and to.dtype == ida_ua.dt_qword:
                    self.regs[to.reg] = what
                else:
                    self.regs.pop(to.reg, None)
            elif (wrote := self._place(to)) is not None:
                self.slots[wrote] = what
        elif name != "pop":  # what a way out restores: the code behind it goes on from before
            alone = name != "imul" or of.type == ida_ua.o_void  # `imul ebp, edx` changes no other
            for r in _IMPLIED.get(name, ()) if alone else ():
                self.regs.pop(r, None)
            if to.type == ida_ua.o_reg and insn.get_canon_feature() & ida_idp.CF_CHG1:
                self.regs.pop(to.reg, None)
        return wrote

    def _value(self, o, address: bool):
        if address:
            where = self._place(o)
            return None if where is None else ("stack", where)
        if o.type == ida_ua.o_imm:
            return "number", o.value
        if o.dtype != ida_ua.dt_qword:
            return None
        return self.regs.get(o.reg) if o.type == ida_ua.o_reg else self.slots.get(self._place(o))

    def _place(self, o) -> int | None:
        """Where on the stack the operand is."""
        if o.type not in (ida_ua.o_displ, ida_ua.o_phrase):
            return None
        reg = o.reg
        if o.specflag1:  # a SIB byte: `rsp` or `r12`, or with an index
            reg = o.specflag2 & 7 | (self.rex & 1) << 3
            if o.specflag2 >> 3 & 7 | (self.rex & 2) << 2 != 4:
                return None
        kind, base = self.regs.get(reg) or ("", 0)
        if kind != "stack":
            return None
        by = o.addr if o.type == ida_ua.o_displ else 0
        return base + ((by & 0xFFFFFFFF) ^ 0x80000000) - 0x80000000

    def _list(self, wrote: int) -> tuple[int, int | None] | None:
        """The arguments named by the `va_list` that is whole with what was
        written at `wrote`, if only for its field for the SSE registers."""
        for at in (wrote, wrote - 4, wrote - 8, wrote - 16):
            (a, n), (d, simd), (b, stack), (c, saved) = (self.slots.get(at + i) or ("", 0) for i in (0, 4, 8, 16))
            if a == "number" and n >> 32:  # both fields at once
                d, n, simd = a, n & 0xFFFFFFFF, n >> 32
            if (a, b, c) != ("number", "stack", "stack") or n % 8 or not 8 <= n <= 48 or stack < 8 or stack % 8:
                continue
            named = n // 8
            kept = [self.slots.get(saved + 8 * i, "never") for i in range(named, 6)]
            if any(what not in (("argument", i), "never") for i, what in enumerate(kept, named)):
                continue
            if kept and kept[0] == "never":  # a compiler leaves out what nothing reads, not the first
                continue
            if named == 6 or stack == 8:
                doubles = simd - 48 if d == "number" else -1
                return named + stack // 8 - 1, doubles // 16 if doubles in range(0, 129, 16) else None
        return None
