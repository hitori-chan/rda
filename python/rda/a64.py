"""AArch64's instructions, read for the addresses they compute (addrs.py):
`ADRP`/`ADR` a global, `MADD`/`MUL`/`LSL`/`UBFIZ` or a shifted register a
stride, then `[Xn,#off]` or `[Xn,Xm,LSL#s]`, pairs and atomics too; and
the calls of memset, bzero, memcpy and memmove that write (read) a
constant number of bytes there.

A register's value (affine.Form) goes through stack slots (spills); a call
forgets X0–X18. `i & 3`, a bit field and a shift to the right bound an
index; a comparison doesn't (`if (i < 4)`). A value loaded from memory, an
argument, a call's result is opaque (affine's root), but for a pointer IDA
reads in a literal pool. A signed pointer the code checks is the same
one."""

import ida_bytes
import ida_funcs
import ida_gdl
import ida_idp
import ida_ua
import ida_xref

from . import affine, ida, names
from .regflow import AUTH, BULK, CALL, ENTRY, LOAD, Callees, Reader, access, bounded, kind, made, root, run, s64, where

_SCAN = 48  # the instructions after an address is taken where its use is looked for
_reg: dict = {}
_MAXOP = 8  # IDA's UA_MAXOP: an instruction's operand slots

_AUX_WBACK, _AUX_POSTIDX = 0x20, 0x80  # IDA's AArch64 `insn.auxpref`: `[Xn,#i]!`, `[Xn],#i`
_AUX_SIGNED = 0xC00  # `LDRSB`, `LDRSH`, `LDRSW`: its mnemonic for them is LDR
_EITHER = ("CSEL", "CSINC", "CSINV", "CSNEG", "CINC", "CINV", "CNEG", "CSET", "CSETM")
_SHIFTS = ("ASR", "LSR", "SBFX", "UBFX")
_SHIFT_NOT_SCALING = (1, 2, 3)  # a shifted operand's `specflag2`: LSR, ASR, ROR
_EXTENDS = {6: (8, False), 7: (16, False), 10: (8, True), 11: (16, True), 12: (32, True)}  # UXTB … SXTW: bits, signed
_BR = frozenset(("BR", "BRAA", "BRAB", "BRAAZ", "BRABZ"))  # a jump by a register
_ATOMIC = ("LDADD", "LDCLR", "LDEOR", "LDSET", "LDSMAX", "LDSMIN", "LDUMAX", "LDUMIN", "SWP", "CAS")
_CHANGES = tuple(at + m[2:] for m in _ATOMIC if m.startswith("LD") for at in ("LD", "ST"))  # `STADD W8, [X0]`
_EXCLUSIVE = ("STXR", "STLXR", "STXP", "STLXP")  # stores whose first register gets the status
_PAIRS = ("STP", "LDP", "STNP", "LDNP", "LDPSW", "STXP", "STLXP", "LDXP", "LDAXP", "CASP")


_COMPARES = ("CMP", "CMN", "CCMP", "CCMN", "TST", "CB", "TB")  # they change no register
_COMPOUND = {"ORR": "|=", "AND": "&=", "EOR": "^=", "ADD": "+=", "SUB": "-="}


def stored(ea: int) -> str | None:
    """What the store at `ea` changes, by the instruction a few before it in
    its block that set its register: `|= 0x8` (`ORR W8, W8, #8`); None for
    anything else."""
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea) or not insn.get_canon_mnem().startswith(("STR", "STUR", "STLR")):
        return None
    if insn.ops[0].type != ida_ua.o_reg:
        return None
    reg = _xreg(insn.ops[0].reg)
    start = ida.func_start(ea)
    cur = ea
    for _ in range(8):
        if start is None or cur == start or _joined(cur):
            return None
        cur = ida_bytes.prev_head(cur, start)
        if cur == ida.BADADDR or not ida_ua.decode_insn(insn, cur):
            return None
        m = insn.get_canon_mnem()
        if ida_idp.is_call_insn(insn) or ida_idp.is_basic_block_end(insn, True):
            return None
        feature = insn.get_canon_feature()
        if not any(
            o.type == ida_ua.o_reg and ida_idp.has_cf_chg(feature, n) and _xreg(o.reg) == reg
            for n, o in enumerate(insn.ops)
        ):
            continue
        a, b = insn.ops[1], insn.ops[2]
        if m in _COMPOUND and a.type == ida_ua.o_reg and _xreg(a.reg) == reg and b.type == ida_ua.o_imm:
            return f"{_COMPOUND[m]} {hex(b.value)}"
        return None
    return None


def _xreg(reg: int) -> str:
    """A register's 64-bit name: `W8` and `X8` alike."""
    return ida_idp.get_reg_name(reg, 8) or ""


def _joined(ea: int) -> bool:
    """A jump or another path lands on `ea`: its registers may come from there."""
    for x in ida.refs_to(ea, ida_xref.XREF_ALL):
        if x.iscode and x.type != ida_xref.fl_F:
            return True
    return False


def _regs() -> dict:
    if not _reg:
        r = {n: ida_idp.str2reg(n) for n in ("X0", "X7", "X18", "X29", "X30", "XZR", "SP")}
        _reg.update(r)
        _reg["calls"] = {*range(r["X0"], r["X18"] + 1), r["X30"]}
        _reg["args"] = range(r["X0"], r["X7"] + 1)
        _reg["saved"] = range(r["X0"] + 19, r["X29"])
    return _reg


def reg_name(r: int) -> str:
    """The register a root (regflow.root) came in."""
    return ida_idp.get_reg_name(r & 0xFF, 8) or f"r{r & 0xFF}"


class _Op:
    """An operand as IDA decoded it: the fields its type uses, read once."""

    reg = value = addr = dtype = index = ext = specval = 0
    off = False  # shown as an offset: `#g@PAGEOFF`

    def __init__(self, o, flags: int, n: int):
        t = self.type = o.type
        if t == ida_ua.o_reg:
            self.reg, self.dtype = o.reg, o.dtype
        elif t == ida_ua.o_imm:
            self.specval, self.off = o.specval, ida_bytes.is_off(flags, n)
            self.value = o.value << 12 if o.specval == 12 else o.value  # `#0x10,LSL#12`; a MOVK's shift is its own
        elif t == ida_ua.o_displ:
            self.reg, self.addr, self.dtype, self.off = o.reg, o.addr, o.dtype, ida_bytes.is_off(flags, n)
        elif t == ida_ua.o_phrase:
            self.reg, self.dtype, self.index, self.ext, self.value = o.reg, o.dtype, o.specflag1, o.specflag2, o.value
        elif t == ida_ua.o_idpspec0:
            self.reg, self.ext, self.value = o.reg, o.specflag2, o.value
        elif t == ida_ua.o_idpspec4:  # a list of NEON registers: how many, the element
            self.value, self.dtype, self.specval = o.value, o.dtype, o.specflag3
        elif t in (ida_ua.o_mem, ida_ua.o_near, ida_ua.o_far):
            self.addr = o.addr


_MNEM: dict[int, tuple[str, int]] = {}  # itype → canonical mnemonic, feature


class _Insn:
    """An instruction, decoded once: its operands up to the first void,
    whether it calls."""

    __slots__ = ("ea", "mnem", "ops", "mem", "aux", "call", "tail", "lit", "feat", "_chg")

    def __init__(self, insn):
        self.ea, self.aux, self._chg = insn.ea, insn.auxpref, None
        t = insn.itype
        got = _MNEM.get(t)
        if got is None:
            got = _MNEM[t] = (insn.get_canon_mnem().upper(), insn.get_canon_feature())
        m, self.feat = got
        self.mnem = m
        flags = ida_bytes.get_flags(self.ea)
        slots, ops = insn.ops, []
        for n in range(_MAXOP):
            o = slots[n]
            if o.type == ida_ua.o_void:
                break
            ops.append(_Op(o, flags, n))
        self.ops = ops
        self.mem = next((n for n, o in enumerate(ops) if o.type in (ida_ua.o_displ, ida_ua.o_phrase)), None)
        self.call = m.startswith("BL") and ida_idp.is_call_insn(insn)
        self.tail = m == "B" and _tail(insn, m)
        self.lit = len(ops) > 1 and ops[1].type == ida_ua.o_mem and ops[0].type == ida_ua.o_reg

    def chg(self) -> list[int]:
        """The operands it changes."""
        if self._chg is None:
            self._chg = [n for n in range(len(self.ops)) if ida_idp.has_cf_chg(self.feat, n)]
        return self._chg


class _Fn(Reader):
    """One function's accesses: a forward pass over its blocks."""

    def __init__(self, f: int, callees: Callees):
        self.r, self.callees = _regs(), callees
        super().__init__(f, 8, self.r["SP"])
        self.ea = 0  # the instruction's
        self.extends: set[int] = set()  # the registers whose sign-extended low bits a value is known for

    def calls(self, i) -> bool:
        return i.call

    def jumps(self, i) -> bool:
        return i.mnem in _BR and not ida.tables(i.ea)

    def at(self, i) -> int:
        return i.ea

    def val(self, st: dict, o):
        """An operand's value: a register's, a number, a shifted register."""
        t = o.type
        if t == ida_ua.o_reg:
            return affine.const(0) if o.reg == self.r["XZR"] else st.get(o.reg)
        if t == ida_ua.o_imm:
            return affine.const(s64(o.value))
        if t == ida_ua.o_idpspec0:  # `X9, LSL#3`, `W0, UXTW#4`
            if o.ext in _SHIFT_NOT_SCALING:
                return None
            return affine.times(self.extended(st, o.reg, o.ext), 1 << o.value)
        return None

    def extended(self, st: dict, reg: int, ext: int):
        """A register as `LSL`, `SXTW` or the like makes an index of it."""
        v = affine.const(0) if reg == self.r["XZR"] else st.get(reg)
        bits, sign = _EXTENDS.get(ext, (64, False))
        if affine.is_const(v) and bits < 64:
            return affine.const(affine.signed(v.off, bits) if sign else v.off & ((1 << bits) - 1))
        if bits < 32:
            return self.narrow(st, reg, bits) if sign else affine.masked(_number(v), (1 << bits) - 1)
        return v

    def narrow(self, st: dict, reg: int, bits: int):
        """A register's low 8 or 16 bits, sign-extended: one number wherever
        it is made (`SXTB W8, W0`, `ADD W8, W8, W0,SXTB#2`: five times it)."""
        k = "x", reg, bits
        if k not in st:
            st[k] = made(affine.extended(_number(st.get(reg)), bits), self.ea, k)
            self.extends.add(reg)
        return st[k]

    def multiplied(self, st: dict, i: _Insn):
        """`Wn * Wm`: a number in one is signed (`i * -24`), but for what
        UMULL makes of it."""
        x, y = self.val(st, i.ops[1]), self.val(st, i.ops[2])
        if i.ops[1].dtype != ida_ua.dt_qword and not i.mnem.startswith("U"):
            x, y = (affine.wrapped(v, 32) if affine.is_const(v) else v for v in (x, y))
        return affine.product(x, y)

    def put(self, st: dict, o, v) -> None:
        if o.type != ida_ua.o_reg or o.reg == self.r["XZR"]:
            return
        if v is not None and o.dtype != ida_ua.dt_qword:
            if v.base or v.frame or v.root:
                v = None  # a 32-bit register holds no address
            else:
                v = affine.const(v.off & 0xFFFFFFFF) if affine.is_const(v) else affine.wrapped(v, 32)
        self.set(st, o.reg, made(v, self.ea, o.reg))

    def set(self, st: dict, reg: int, v) -> None:
        if reg == self.r["SP"]:
            if v is None or not v.frame:
                v = affine.STACK  # made room by a register, realigned
        elif v is not None and v.frame and reg != self.r["X29"]:
            self.gives(v)
        self.drop(st, reg)
        if v is not None:
            st[reg] = v

    def drop(self, st: dict, reg: int) -> None:
        """What a register held is gone."""
        st.pop(reg, None)
        if reg in self.extends:
            st.pop(("x", reg, 8), None)
            st.pop(("x", reg, 16), None)

    def forget(self, st: dict, reg) -> None:
        self.set(st, reg, None)

    def step(self, i: _Insn, st: dict, out: list) -> None:
        self.out, self.ea, ops, m = out, i.ea, i.ops, i.mnem
        if not ops:
            return
        if i.lit:
            self.literal(i, st)
            return
        if i.mem is not None:
            self.memory(i, st)
            return
        d, n = ops[0], len(ops)
        if m in ("ADRP", "ADR", "ADRL") and n > 1:
            self.put(st, d, affine.named(ops[1].value))
        elif m == "MOV" and n > 1:
            self.put(st, d, self.val(st, ops[1]))
        elif m == "SXTW" and n > 1:
            v = self.extended(st, ops[1].reg, 12)
            self.put(st, d, None if v is not None and (v.base or v.frame or v.root) else v)
        elif m == "MOVK" and n > 1:
            v = st.get(d.reg)
            if affine.is_const(v):
                shift = ops[1].specval
                self.put(st, d, affine.const(v.off & ~(0xFFFF << shift) | (ops[1].value & 0xFFFF) << shift))
            else:
                # over a pointer's top: what a PAC is made with, or a pointer
                # past its bounds, so that following it traps
                self.put(st, d, affine.opaque(affine.TRAP) if ops[1].specval == 48 else None)
        elif m == "AUT":  # a signed pointer, checked: the same one
            v = st.get(d.reg)
            if v is None or v.root:
                r = root(i.ea, AUTH, d.reg)
                v = v or affine.const(0)
                self.put(st, d, affine.lift(lambda w: w._replace(root=r, number=False), v))
        elif m in ("ADD", "ADDS", "SUB", "SUBS") and n > 2:
            x, o = st.get(ops[1].reg), ops[2]
            if o.type == ida_ua.o_imm and m.startswith("ADD") and o.off:
                v = affine.symbol(x, o.value)  # `#g@PAGEOFF`
            else:
                y = self.val(st, o)
                if m.startswith("ADD"):
                    v = _sum(x, y)
                else:
                    v = affine.less(x, y)
            self.put(st, d, v)
        elif m in ("MADD", "UMADDL", "SMADDL", "MSUB", "UMSUBL", "SMSUBL") and n > 3:
            p, x = self.multiplied(st, i), self.val(st, ops[3])
            self.put(st, d, affine.less(x, p) if "SUB" in m else _sum(x, p))
        elif m == "ORR" and n > 2 and ops[2].type == ida_ua.o_imm:  # `i*64 | 0x20`
            v = ops[2].value if d.dtype == ida_ua.dt_qword else affine.signed(ops[2].value, 32)
            self.put(st, d, affine.either(self.val(st, ops[1]), s64(v)))
        elif m in _EITHER and n > 1:  # one or the other: as two ways in
            self.put(st, d, self.chosen(st, i))
        elif m in ("MUL", "UMULL", "SMULL") and n > 2:
            self.put(st, d, self.multiplied(st, i))
        elif m in ("NEG", "NEGS") and n > 1:
            self.put(st, d, affine.minus(affine.const(0), self.val(st, ops[1])))
        elif m in ("SXTB", "SXTH") and n > 1:
            self.put(st, d, self.narrow(st, ops[1].reg, 8 if m == "SXTB" else 16))
        elif m in _SHIFTS and n > 2 and ops[2].type == ida_ua.o_imm:
            v, bits = _number(self.val(st, ops[1])), 64 if d.dtype == ida_ua.dt_qword else 32
            by, sign = ops[2].value, m in ("ASR", "SBFX")
            if n > 3:  # `UBFX W8, W0, #2, #4`: moved up, then down
                up = bits - by - ops[3].value
                v, by = affine.times(v, 1 << up), by + up
            self.put(st, d, affine.shifted(v, by, bits, sign))
        elif m in ("AND", "ANDS") and (low := _floor(i)):
            self.put(st, d, affine.floored(self.val(st, ops[1]), low))
        elif m == "LSL" and n > 2 and ops[2].type == ida_ua.o_imm:
            self.put(st, d, affine.times(self.val(st, ops[1]), 1 << ops[2].value))
        elif m == "UBFIZ" and n > 3:
            v = affine.masked(self.val(st, ops[1]), (1 << ops[3].value) - 1)
            self.put(st, d, affine.times(v, 1 << ops[2].value))
        elif m == "SBFIZ" and n > 3:
            v, bits = self.val(st, ops[1]), ops[3].value
            if bits in (8, 16) and ops[1].reg != self.r["XZR"]:
                v = self.narrow(st, ops[1].reg, bits)
            elif affine.is_const(v) or bits <= affine.FEW:
                v = affine.extended(_number(v), bits)
            elif v is not None and (v.base or v.frame):
                v = None
            self.put(st, d, affine.times(v, 1 << ops[2].value))
        elif (mask := _mask(i)) is not None:
            self.put(st, d, affine.masked(self.val(st, ops[1]), mask))
        elif i.call or i.tail:
            if self.probes(i, st):
                return
            self.bulk(i, st)
            self.called(st, [st.get(r) for r in (*self.r["args"], self.r["X0"] + 8)])  # X8: where a structure goes
            for r in self.r["calls"]:
                self.drop(st, r)
            st[self.r["X0"]] = affine.opaque(root(i.ea, CALL, self.r["X0"]))  # what it returns
        else:
            self.changes(i, st)

    def chosen(self, st: dict, i: _Insn):
        """What `CSEL` and the like put in a register: one value, or another,
        negated (`CNEG`), inverted or plus 1; `CSET`'s 1 or 0."""
        m, regs = i.mnem, [self.val(st, o) for o in i.ops[1:] if o.type == ida_ua.o_reg]
        if m in ("CSET", "CSETM"):
            return affine.masked(None, 1) if m == "CSET" else affine.minus(affine.const(0), affine.masked(None, 1))
        x, y = regs[0], regs[-1]
        if m != "CSEL" and y is not None and (y.base or y.frame or y.root) and m not in ("CSINC", "CINC"):
            return None
        if m in ("CSINC", "CINC"):
            y = affine.plus(y, affine.const(1))
        elif m in ("CSNEG", "CNEG", "CSINV", "CINV"):
            y = affine.minus(affine.const(-(m in ("CSINV", "CINV"))), y)
        return affine.join(x, y)

    def changes(self, i: _Insn, st: dict) -> None:
        """The registers the instruction writes are unknown."""
        for n in i.chg():
            o = i.ops[n]
            if o.type == ida_ua.o_reg:
                self.set(st, o.reg, None)

    def loaded(self, i: _Insn, o, v=None) -> affine.Form:
        """What a load puts in the register `o`: `v`, where that is known to
        be there, or a value of its own; of one or two bytes, a number they
        hold (`LDRSH X8, [X0]`)."""
        size = ida_ua.get_dtype_size(i.ops[i.mem].dtype) if i.mem is not None else 8
        if size < 4 <= ida_ua.get_dtype_size(o.dtype):
            if i.aux & _AUX_SIGNED:
                return affine.extended(_number(v), 8 * size)
            return affine.masked(_number(v), (1 << 8 * size) - 1)
        return v if v is not None else affine.opaque(root(i.ea, LOAD, o.reg))

    def memory(self, i: _Insn, st: dict) -> None:
        ops, m, mem = i.ops, i.mnem, i.mem
        o = ops[mem]
        b = st.get(o.reg)
        p = b or affine.opaque(affine.LOST)  # a pointer all the same, and this its offset
        if o.type == ida_ua.o_displ:
            disp = s64(o.addr)
            post, wback = i.aux & _AUX_POSTIDX, i.aux & _AUX_WBACK
            if post:
                at = p
            elif o.off:
                at = affine.symbol(b, disp)  # `[X8,#g@PAGEOFF]`
            else:
                at = affine.plus(p, affine.const(disp))
        elif i.aux & _AUX_POSTIDX:  # NEON's `[Xn],Xm`
            at, post, wback = p, True, 0
        else:  # `[Xn,Xm,LSL#s]`
            x = self.extended(st, o.index, o.ext)
            at = None if o.ext in _SHIFT_NOT_SCALING else affine.plus(p, affine.times(x, 1 << o.value))
            post = wback = 0
        prefetch = m.startswith("PRF")
        atomic = m.startswith(_ATOMIC)
        write = m.startswith("ST") or atomic
        size = ida_ua.get_dtype_size(o.dtype) * (2 if m.startswith(_PAIRS) else 1)
        if mem and ops[0].type == ida_ua.o_idpspec4:  # `{V0.4S-V3.4S}`: whole registers, or an element of each
            size = ops[0].value * (size if ops[0].specval or m.endswith("R") else ida_ua.get_dtype_size(ops[0].dtype))
        value = self.writes(i, st) if write else None
        for v in dict.fromkeys(at.each()) if at is not None and not prefetch else ():
            says = (v.root or affine.is_address(v)) and v.root != affine.TRAP
            if says and not (v.root == affine.LOST and v.strides):
                self.out.append(access(i.ea, v, size, write, value=value))
        if write:
            whole = size == 8 and len(regs := [n for n in range(mem) if ops[n].type == ida_ua.o_reg]) == 1
            self.wrote(st, at, size, st.get(ops[regs[0]].reg) if whole and not atomic else None)
            for n in range(mem):
                self.gives(st.get(ops[n].reg) if ops[n].type == ida_ua.o_reg else None)
        # the registers it loads (a spill's value from its slot), then its base's writeback
        slot = at is not None and at.frame and not at.strides
        regs = [n for n in range(mem) if ops[n].type == ida_ua.o_reg]
        if write and slot and not atomic:
            width = ida_ua.get_dtype_size(ops[regs[-1]].dtype) if regs else 8
            stored = regs[-2:] if m.startswith(_PAIRS) else regs[-1:]
            for j, n in enumerate(stored):
                v = st.get(ops[n].reg) if ops[n].dtype == ida_ua.dt_qword else None
                if v is not None:
                    st["s", at.off + j * width] = v
        elif not write and not prefetch:
            for j, n in enumerate(regs[:2] if m.startswith(_PAIRS) else regs[:1]):
                width = ida_ua.get_dtype_size(ops[n].dtype)
                v = st.get(("s", at.off + j * width)) if slot else self.pointed(at, j * width) if width == 8 else None
                self.put(st, ops[n], self.loaded(i, ops[n], v))
        elif atomic:
            for n in regs:  # the old value, the status
                self.drop(st, ops[n].reg)
        if m.startswith(_EXCLUSIVE) and regs:
            self.drop(st, ops[regs[0]].reg)  # the status register
        if post or wback:
            by = affine.const(s64(o.addr)) if o.type == ida_ua.o_displ else affine.times(st.get(o.index), 1)
            self.set(st, o.reg, affine.plus(b, by))

    def writes(self, i: _Insn, st: dict):
        """The number a store writes, as text; two of a pair's, or None for
        either; None for an atomic that makes it of what was there."""
        m, regs = i.mnem, [o for o in i.ops[: i.mem] if o.type == ida_ua.o_reg]
        if m.startswith(("CASP", *_CHANGES)):
            return None
        regs = regs[1:] if m.startswith((*_EXCLUSIVE, "CAS")) else regs[:1] if m.startswith("SWP") else regs
        bits, out = 8 * ida_ua.get_dtype_size(i.ops[i.mem].dtype), []
        for o in regs:
            v = self.val(st, o)
            out.append((hex(n) if (n := v.off & ((1 << bits) - 1)) else "0") if affine.is_const(v) else None)
        return (tuple(out) if len(out) > 1 and any(out) else out[0]) if out else None

    def pointed(self, at, off: int):
        """The address in the global offset table's cell at `at`, plus
        `off`."""
        if at is not None and at.also:  # one table or another: `(c ? a : b)[i]`
            return affine.lift(lambda v: self.pointed(v, off), at)
        if at is None or not affine.is_address(at) or at.strides:
            return None
        v = ida.pointed(at.base + at.off + off)
        return affine.named(v) if v is not None and v not in self.callees.probes else None

    def literal(self, i: _Insn, st: dict) -> None:
        """`LDR Xd, =g`: the pointer IDA reads in a literal pool; another
        value loaded from there (a variable's)."""
        d, o = i.ops[0], i.ops[1]
        v = None
        if d.dtype == ida_ua.dt_qword and ida_bytes.is_off0(ida_bytes.get_flags(o.addr)):
            v = affine.named(ida_bytes.get_qword(o.addr))
        self.put(st, d, v if v is not None else self.loaded(i, d))

    def probes(self, i: _Insn, st: dict) -> bool:
        """The call that checks there is room for a large frame (Apple's
        `___chkstk_darwin`, direct or through its GOT cell; Windows'
        `__chkstk`), given its size: it changes no register in use."""
        if not i.ops or not any(affine.is_const(st.get(self.r["X0"] + n)) for n in (9, 15)):
            return False
        o = i.ops[0]
        if o.type in (ida_ua.o_near, ida_ua.o_far):
            return o.addr in self.callees.probes
        v = st.get(o.reg) if o.type == ida_ua.o_reg else None
        if v is None or v.root <= 0 or kind(v.root) != LOAD:
            return False
        return any(x.to in self.callees.probes for x in ida.refs_from(where(v.root)) if not x.iscode)

    def bulk(self, i: _Insn, st: dict) -> None:
        o = i.ops[0] if i.ops else None
        if o is None or o.type not in (ida_ua.o_near, ida_ua.o_far):
            return
        n = self.callees.bulk.get(o.addr)
        for ptr, size, write in BULK.get(n, ()):
            at, z = st.get(self.r["X0"] + ptr), st.get(self.r["X0"] + size)
            if at is None or not affine.is_const(z) or z.off <= 0:
                continue
            for v in at.each():
                if v.root or affine.is_address(v):
                    self.out.append(access(i.ea, v, z.off, write, n))


def _sum(x, y):
    """`x + y`: an address and a number nothing is known of, or an argument,
    is that address and an index."""
    v = affine.plus(x, y)
    for at, by in ((x, y), (y, x)) if v is None else ():
        if at is not None and all(map(affine.is_address, at.each())):
            v = v or affine.plus(at, affine.times(by, 1))
    return v


def _number(v):
    """A value but for a pointer's: those bits of one say nothing."""
    return v if v is None or not (v.base or v.frame or v.root) else None


def _mask(i: _Insn) -> int | None:
    """What bounds the number an instruction makes: `AND W8, W0, #3`, `UXTB
    W8, W0`. None: nothing does."""
    m, ops, n = i.mnem, i.ops, len(i.ops)
    if n < 2 or ops[0].type != ida_ua.o_reg or ops[1].type != ida_ua.o_reg:
        return None
    if m in ("UXTB", "UXTH"):
        return 0xFF if m == "UXTB" else 0xFFFF
    if n < 3 or ops[2].type != ida_ua.o_imm or m not in ("AND", "ANDS"):
        return None
    bits = 64 if ops[0].dtype == ida_ua.dt_qword else 32
    v = ops[2].value & ((1 << bits) - 1)
    return None if v >> (bits - 1) else v  # one that clears low bits keeps an address


def _floor(i: _Insn) -> int:
    """16 for `AND W8, W0, #0xFFFFFFF0`, which rounds down to that; else 0."""
    ops = i.ops
    if len(ops) < 3 or ops[0].type != ida_ua.o_reg or ops[2].type != ida_ua.o_imm:
        return 0
    bits = 64 if ops[0].dtype == ida_ua.dt_qword else 32
    low = -ops[2].value & ((1 << bits) - 1)
    return low if low & (low - 1) == 0 and low < 1 << (bits - 1) else 0


def _tail(insn, mnem: str) -> bool:
    """`B f`: a call returning to the caller's caller."""
    o = insn.ops[0]
    if mnem != "B" or o.type != ida_ua.o_near:
        return False
    f = ida.func_start(o.addr)
    return f == o.addr != ida.func_start(insn.ea) or f is None and ida.is_extern(ida.seg(o.addr))


def analyse(f: int, callees: Callees) -> list[tuple]:
    """Each access `f` makes to an address it computes (regflow.py): from a
    global's (`base`), or from an opaque value's (`root`)."""
    fn = ida_funcs.get_func(f)
    if fn is None:
        return []
    a = _Fn(fn.start_ea, callees)
    blocks = [b for b in ida_gdl.FlowChart(fn, None, ida_gdl.FC_NOEXT)]
    code = {}
    insn = ida_ua.insn_t()
    for b in blocks:
        code[b.id] = [_Insn(insn) for h in ida.heads(b.start_ea, b.end_ea) if ida_ua.decode_insn(insn, h)]
    entry = next((b for b in blocks if b.start_ea == fn.start_ea), blocks[0] if blocks else None)
    if entry is None:
        return []
    succs = {b.id: [s.id for s in b.succs()] for b in blocks}
    sp = a.r["SP"]
    start = {sp: affine.Form(0, 0, (), True)}
    start.update({r: affine.opaque(root(fn.start_ea, ENTRY, r)) for r in a.r["args"]})
    # its caller's, which it saves; followed only where nothing else set them (Swift's `self` is X20)
    start.update({r: affine.opaque(-root(fn.start_ea, ENTRY, r)) for r in a.r["saved"]})
    out = run(a, entry.id, succs, code, start)
    accs = [acc for b in blocks for acc in out.get(b.id, ())]
    return bounded(accs, [t for c in code.values() if c and c[-1].mnem.startswith("BR") for t in ida.tables(c[-1].ea)])


def takes(frm: int, _to: int) -> bool:
    """Whether the code at `frm` takes an address the code then uses as one
    on some path within _SCAN instructions: the base of an access, an index
    added, a spill, memset's or memcpy's pointer; a literal pool's pointer
    too. Not an access at a fixed address (IDA's own reference, an `adrp`
    it completes), nor an address only passed to a call or stored."""
    if not ida_bytes.is_code(ida_bytes.get_flags(frm)):
        return True  # a literal pool's pointer
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, frm):
        return True
    if any(o.type in (ida_ua.o_displ, ida_ua.o_phrase, ida_ua.o_mem) for o in insn.ops):
        return False
    if insn.ops[0].type != ida_ua.o_reg:
        return True
    f, r = ida.func_start(frm), _regs()
    work = [(n, frozenset((insn.ops[0].reg,))) for n in _next(frm, f)]
    seen: set = set()
    while work:
        ea, live = work.pop()
        if (ea, live) in seen:
            continue
        seen.add((ea, live))
        if len(seen) > _SCAN:
            return True  # too far to tell
        u = ida_ua.insn_t()
        if not ida_ua.decode_insn(u, ea):
            return True
        live, used = _use(u, ea, live, r)
        if used:
            return True
        if live:
            work += [(n, live) for n in _next(ea, f)]
    return False


def _next(ea: int, f: int | None) -> list[int]:
    """The instructions of `f` that may run after `ea` (not a call's)."""
    out = []
    for x in ida.refs_from(ea, ida_xref.XREF_ALL):
        if x.iscode and x.type in (ida_xref.fl_F, ida_xref.fl_JN, ida_xref.fl_JF) and ida.func_start(x.to) == f:
            out.append(x.to)
    return out


def _use(u, ea: int, live: frozenset, r: dict) -> tuple[frozenset, bool]:
    """The registers still holding the address after `u`, and whether `u`
    uses it as one."""
    m = u.get_canon_mnem().upper()
    flags = ida_bytes.get_flags(ea)
    ops = []
    for o in u.ops:
        if o.type == ida_ua.o_void:
            break
        ops.append(o)
    if ida_idp.is_call_insn(u) or _tail(u, m):
        o = ops[0] if ops else None
        callee = (names.qualified(o.addr) or "") if o is not None and o.type in (ida_ua.o_near, ida_ua.o_far) else ""
        if callee.removeprefix("j_").lstrip("_") in BULK and live & {r["X0"], r["X0"] + 1}:
            return live, True
        return live - r["calls"], False
    mem = next((n for n, o in enumerate(ops) if o.type in (ida_ua.o_displ, ida_ua.o_phrase)), None)
    if mem is not None:
        o = ops[mem]
        regs = {ops[n].reg for n in range(mem) if ops[n].type == ida_ua.o_reg}
        if o.reg in live or o.type == ida_ua.o_phrase and o.specflag1 in live:
            if o.type == ida_ua.o_displ and ida_bytes.is_off(flags, mem):
                live = live - {o.reg}  # `[X8,#g@PAGEOFF]`: a fixed address, IDA's
            else:
                return live, True
        write = m.startswith("ST") or m.startswith(_ATOMIC)
        if write and regs & live and o.reg in (r["SP"], r["X29"]):
            return live, True  # spilled: read back through its slot
        return (live if write else live - regs), False
    d = ops[0].reg if ops and ops[0].type == ida_ua.o_reg else None
    if any(o.type in (ida_ua.o_reg, ida_ua.o_idpspec0) and o.reg in live for o in ops[1:]):
        if m == "MOV" or m in ("ADD", "ADDS", "SUB", "SUBS") and len(ops) > 2 and ops[2].type == ida_ua.o_imm:
            return (live | {d}) if d is not None else live, False  # a copy, a field's address
        if m.startswith(_COMPARES):
            return live, False
        return live, True  # an index added, or anything else
    if d is not None and d in live and not m.startswith(_COMPARES):
        return live - {d}, False
    return live, False
