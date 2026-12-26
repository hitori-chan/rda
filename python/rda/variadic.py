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
AArch64's are read by `variadic_arm64.py`.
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

from . import err, hooks, ida, names, variadic_arm64

_NAMED = re.compile(  # 8 * the registers named: mov dword [rsp or rbp + N], or with the next field, 48, to a register
    rb"(?:\xc7(?:\x04\x24|\x44\x24.|\x84\x24.{4}|\x45.|\x85.{4})[\x08\x10\x18\x20\x28\x30]"
    rb"|[\x48\x49][\xb8-\xbf][\x08\x10\x18\x20\x28\x30]\0\0\0\x30)\0\0\0",
    re.S,
)
_ARGUMENTS = 7, 6, 2, 1, 8, 9  # rdi, rsi, rdx, rcx, r8, r9, as IDA counts registers
_SP = 4
_LOST = 0, 1, 2, 6, 7, 8, 9, 10, 11  # by a call
_IMPLIED = dict.fromkeys(("movs", "stos", "lods", "scas", "cmps"), (1, 6, 7))  # what else these change
_IMPLIED |= dict.fromkeys(("mul", "imul", "div", "idiv", "cdq", "cqo", "cwd", "rdtsc", "rdmsr", "cmpxchg"), (0, 2))
_IMPLIED |= {"cpuid": (0, 1, 2, 3), "xgetbv": (0, 2), "xchg": (0, 1, 2, 6, 7, 8, 9)}
_MOST = 600  # instructions looked at of one function
_NODE = "$ rda variadic"
_BLOBS = {"pass": "V", "warnings": "W"}  # who gave a prototype


def run() -> dict:
    from . import linux

    if not arm64() and not _system_v():
        return {}
    given, texts = {}, {}
    for f, n in find(linux.tracer()).items():
        texts[f] = [takes_text(f, i) for i in range(n)]
        kinds = [f"{'const char *' if text else '__int64'} a{i}" for i, text in enumerate(texts[f], 1)]
        given[f] = f"__int64 f({', '.join(kinds)}, ...);"
        keep(f, given[f])
    record("pass", {})  # Hex-Rays is asked for its own: none is held
    _forget_guesses(list(given))
    ours = {f: c for f, c in given.items() if not _known_to_hexrays(f, texts[f], c)}
    record("pass", ours)
    alone = {f for f in ours if _reads_its_registers(f, len(texts[f]))}
    record("pass", ours, alone)
    record("pass", ours, {f for f in alone if _counted_well(f)})
    return {"variadic": len(given)} if given else {}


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


def _known_to_hexrays(f: int, texts: list[bool], c: str) -> bool:
    """Hex-Rays, asked for the C of `f`, gives it a prototype with `...`
    after as many: that stays, with those that `texts` says are text. `c`
    is put back otherwise."""
    from . import decomp

    if not _keeps_simd(f) or ida_nalt.is_userti(f):
        return False
    ida_nalt.del_tinfo(f)  # it would keep to ours
    with contextlib.suppress(err.Err):
        decomp.decompile(f, cache=False)
    t, details, text = _given(f), ida_typeinf.func_type_data_t(), ida_typeinf.tinfo_t()
    ida_typeinf.parse_decl(text, None, "const char *a;", ida_typeinf.PT_SIL)
    if t is None or not t.get_func_details(details) or len(details) != len(texts):
        ida_nalt.del_tinfo(f)
        keep(f, c)
        return False
    for i in (i for i, is_text in enumerate(texts) if is_text and details[i].type.is_integral()):
        details[i].type = text
    if t.create_func(details):
        _give(f, t)
    return True


def _reads_its_registers(f: int, named: int) -> bool:
    """The C of `f`, with its prototype with `...`, has a variable that is
    set as the function starts and is no parameter: an argument it doesn't
    name (`open`'s third), read where it came in, not from the `va_list`."""
    from . import callargs, decomp

    try:
        cf = decomp.decompile(f, cache=False)
    except err.Err:
        return False
    wrote, regs = callargs.written(cf), {ida_hexrays.reg2mreg(r) for r in _registers()[named:]}
    return any(
        v.defblk == 0 and v.used and not v.is_arg_var and v.is_reg_var() and v.get_reg1() in regs and i not in wrote
        for i, v in enumerate(cf.get_lvars())
    )


def _registers() -> list[int]:
    """Where the arguments are, first to last."""
    return [ida_idp.str2reg(f"X{i}") for i in range(8)] if arm64() else list(_ARGUMENTS)


def _counted_well(f: int) -> bool:
    """`f` by itself is to Hex-Rays a function of what comes in registers
    (`open`, of three) and, at most, of where the arguments on the stack
    start; not of the 26 parameters it counts in others."""
    from . import decomp

    t, details = ida_typeinf.tinfo_t(), ida_typeinf.func_type_data_t()
    try:
        known = decomp.decompile(f, cache=False).get_func_type(t) and t.get_func_details(details)
    except err.Err:
        return False
    if not known or details.is_vararg_cc():
        return False
    ways, simd = _registers(), _keeps_simd(f)  # without: a `double` it makes up, and a result it loses
    return sum(not a.argloc.is_reg1() or a.argloc.reg1() not in ways and not simd for a in details) <= 1


def _keeps_simd(f: int) -> bool:
    """`f` keeps the SSE or SIMD registers of its arguments, near its start:
    `movaps [rsp+N], xmm7`."""
    return not arm64() and any(b"\x0f\x29" in ida.read(s, min(e - s, 512)) for s, e in ida.chunks(f))


def _forget_guesses(functions: list[int]) -> None:
    """The prototypes Hex-Rays guessed for the callers of `functions`, and
    for theirs, before it knew these: it would keep to them."""
    from . import before, imports

    todo, seen = list(functions), set(functions)
    while todo:
        f = todo.pop()
        callers = {ida.func_start(x.frm) for x in ida.refs_to(f) if x.iscode}
        for c in {*callers, *imports.stubs_of(f)} - {None, *seen}:
            seen.add(c)
            if before.guessed(c) or ida.is_thunk(c) and not ida_nalt.is_userti(c):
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


def note(f: int) -> str | None:
    """What the C of `f` alone doesn't say."""
    c, alone = _held().get(f, ("", False))
    if not alone or ida_nalt.is_userti(f):
        return None
    named = c.count(" a")
    return (
        f"{names.qualified(f)} takes a variable number of arguments after the first{f' {named}' if named > 1 else ''}, "
        "and its callers' C has it so; the other parameters in its own are those it reads itself"
    )


def find(tracer: int | None) -> dict[int, int]:
    """Each such function → how many arguments it names. `tracer`:
    `__fentry__`, which changes no register."""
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
    insn, ea = ida_ua.insn_t(), call
    for _ in range(12):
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


def _named(f: int, part: int | None, tracer: int | None) -> int | None:
    """How many arguments `f` names before its `...`, read in the order of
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

    def read(self, f: int, start: int, end: int, at: int, part: int | None) -> int | None:
        fn, insn, ea = ida_funcs.get_func(f), ida_ua.insn_t(), start
        while ea < end and self.left:
            if not (size := ida_ua.decode_insn(insn, ea)):
                return None
            self.left -= 1
            self.regs[_SP] = "stack", at + ida_frame.get_spd(fn, ea)
            if part is not None and self.there is None and any(x.to == part for x in ida.refs_from(ea) if x.iscode):
                self.there = dict(self.regs), self.regs[_SP][1]
            if (where := self._step(insn)) is not None and (n := self._list(where)) is not None:
                return n
            ea += size
        return None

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

    def _list(self, wrote: int) -> int | None:
        """The arguments named by the `va_list` that is whole with what was
        written at `wrote`."""
        for at in (wrote, wrote - 8, wrote - 16):
            (a, n), (b, stack), (c, saved) = (self.slots.get(at + i) or ("", 0) for i in (0, 8, 16))
            n = n & 0xFFFFFFFF if n >> 32 == 48 else n
            if (a, b, c) != ("number", "stack", "stack") or n % 8 or not 8 <= n <= 48 or stack < 8 or stack % 8:
                continue
            named = n // 8
            kept = [self.slots.get(saved + 8 * i, "never") for i in range(named, 6)]
            if any(what not in (("argument", i), "never") for i, what in enumerate(kept, named)):
                continue
            if kept and kept[0] == "never":  # a compiler leaves out what nothing reads, not the first
                continue
            if named == 6 or stack == 8:
                return named + stack // 8 - 1
        return None
