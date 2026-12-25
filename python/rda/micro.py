"""Hex-Rays' microcode, read for the addresses code computes (addrs.py), on
every processor it decompiles but AArch64 (a64.py): x86, ARM, MIPS,
PowerPC, RISC-V, ….

The microcode is read as Hex-Rays first makes it (MMAT_GENERATED): one
form for all, each access an `ldx` or an `stx` whose address is computed
in steps, each step with its instruction's address, and nothing left out
yet, as a read nothing uses is later. What it has beside the code is put
right here: the load it adds to a store it makes in parts (x86's `movss
[rdi+8], xmm0`), by what IDA says the instruction does; an atomic, a call
of a helper with the pointer (`__strex`); the stack pointer after a call,
by IDA's, as in the first block, whose `sub rsp, 0x28` it leaves out; a
switch in a function that has made no frame, which it has as a call.

A register is (its number in microcode, its size). A number narrower than
a pointer is no pointer: added to one, it is an index."""

import re

import ida_allins
import ida_bytes
import ida_fixup
import ida_frame
import ida_funcs
import ida_hexrays as hr
import ida_ida
import ida_idp
import ida_loader
import ida_name
import ida_range
import ida_segment
import ida_typeinf
import ida_ua

from . import affine, err, ida
from .regflow import BULK, CALL, ENTRY, LOAD, Access, Callees, Reader, access, bounded, made, root, run, where

_SP = {ida_idp.PLFM_386: 4, ida_idp.PLFM_ARM: 13, ida_idp.PLFM_MIPS: 29, ida_idp.PLFM_PPC: 1, ida_idp.PLFM_RISCV: 2}
# those a function keeps its frame's address in: no variable's
_FRAME = {ida_idp.PLFM_386: (5,), ida_idp.PLFM_ARM: (7, 11), ida_idp.PLFM_MIPS: (30,), ida_idp.PLFM_PPC: (31,)}
_FRAME[ida_idp.PLFM_RISCV] = (8,)
_ARG = 0x80  # a root's register from here on: an argument on the stack, its number
_WHERE = 0xFF  # one the instruction names: the loaded register
_SYNC = -1  # a step before an instruction: the stack pointer IDA has there
_GONE = -2  # one after it: the registers it changes that are not its `d`, a pair's or a structure's
_FLAGS = 8  # the first register that is no flag
LOW = 0x10000  # a number below is no address by itself
BELOW = 0x610  # how far below a table x86's code starts: `table[c - 'a']`, of 16 bytes each
GOT = "_GLOBAL_OFFSET_TABLE_"  # what 32-bit x86's code counts its data from
_FAR = 256  # two instructions of a block are no further apart

_MAXOP = 8  # IDA's UA_MAXOP: an instruction's operand slots
_SKIPPED = {op for op in range(hr.m_nop, hr.m_ext + 1) if hr.is_mcode_jcond(op)}  # what changes no register
_SKIPPED |= {hr.m_nop, hr.m_ijmp, hr.m_jtbl, hr.m_ret}
# an operand's kind and register, by the getters its properties call: this is the loop the time goes to
_type, _reg = hr._ida_hexrays.mop_t__get_t, hr._ida_hexrays.mop_t__get_r

_INDEX = affine.times(None, 1)  # a number, nothing more known of it
_BIT = affine.Form(0, 0, (1,), most=(1,))
_LOST = affine.opaque(affine.LOST)

# helpers that only read, or only write, what their pointer leads to; the other atomics do both
_READS = re.compile(r"ldrex|ldaex|lda[bh]?$|^_*lld?$|^_*l[bhwdq]arx|^_*lr_|load|stream_si")
_WRITES = re.compile(r"strex|stlex|stl[bh]?$|^_*scd?$|^_*st[bhwdq]cx|^_*sc_|store")
_RESERVE = re.compile(r"^__(l|st)([bhwdq])(?:arx|cx)")
_VECTOR = re.compile(r"^_*(l|st)(?:x?v|xs)\w*x$")  # PowerPC's `lxvd2x vs0, r3, r5`
_NEON = re.compile(r"^v(?:ld|st)(\d)(q?)_(dup_|lane_)?[a-z]+(\d+)(?:_x(\d))?$")  # ARM's: `vld4_s8`
_ELEMENTS = re.compile(r"(gather|scatter)_(epi32|epi64|ps|pd)$")  # x86's, one for each index of a register
_SIZES = {"b": 1, "h": 2, "w": 4, "d": 8, "q": 16}
_NEITHER = re.compile(r"prefetch|_dcb|_icb|flush|cache|invlpg|^_*pld|clwb|clevict|cldemote")
_COMPOUND = {"or": "|=", "and": "&=", "xor": "^=", "add": "+=", "sub": "-="}

_GET_PC = re.compile(rb"\x8b([\x04\x0c\x14\x1c\x24\x2c\x34\x3c])\x24\xc3")  # `mov reg, [esp]`, `ret`

# before a program's own data, no tables of it: "LOAD" is what IDA has no section of (`.dynamic`)
_LINKERS = (".got", ".dynamic", ".init_array", ".fini_array", ".plt", "LOAD")
_NUMBERS = ("lui", "c.lui", "lis", "mov", "movw", "movt")
_usable: list = []
_loaded: list = []  # moves, once
_abis: dict = {}  # `_Abi`, once for a processor and a pointer's size
_thunks: dict = {}  # a function's address → the register it returns its caller's address in


def supported() -> bool:
    """Whether Hex-Rays decompiles this processor's code here."""
    if not _usable:
        _usable.append(bool(hr.init_hexrays_plugin() and hr.is_decompiler_usable()))
    return _usable[0]


class _Abi:
    """The registers a call uses here, as microcode numbers them."""

    def __init__(self):
        self.ptr = p = 8 if ida_ida.inf_is_64bit() else 4
        self.x86 = ida_idp.ph_get_id() == ida_idp.PLFM_386
        t, fd = ida_typeinf.tinfo_t(), ida_typeinf.func_type_data_t()
        decl = "void *f(void *, void *, void *, void *, void *, void *, void *, void *);"
        ida_typeinf.parse_decl(t, None, decl, ida_typeinf.PT_SIL)
        t.get_func_details(fd)
        self.args = []  # a register's key, or an offset from the stack pointer
        for a in fd:
            loc = a.argloc
            if loc.is_reg1():
                self.args.append((hr.reg2mreg(loc.reg1()), p))
            elif loc.is_stkoff():
                self.args.append(loc.stkoff())
        self.ret = fd.retloc.reg1() if fd.retloc.is_reg1() else 0
        self.ret_key = (hr.reg2mreg(self.ret), p)
        sp = _SP.get(ida_idp.ph_get_id()) if ida_idp.ph_get_id() != ida_idp.PLFM_ARM or p == 4 else None
        if sp is None:
            sp = max(ida_idp.str2reg("SP"), 0)
        self.sp = (hr.reg2mreg(sp), p)
        self.frames = {self.sp, *((hr.reg2mreg(r), p) for r in _FRAME.get(ida_idp.ph_get_id(), ()))}
        self.small = p == 8 and ida_ida.inf_get_max_ea() <= 1 << 32  # 4 bytes hold an address: `mov ebx, offset g`
        self.first = p if self.x86 else 0  # where the arguments on the stack start, on entry: past the return address
        self.far = {hr.reg2mreg(ida_idp.str2reg(n)) for n in ("fs", "gs")} if self.x86 else set()
        self.near = {hr.reg2mreg(ida_idp.str2reg(n)) for n in ("cs", "ds", "es", "ss")} if self.x86 else set()


def _abi() -> _Abi:
    key = ida_idp.ph_get_id(), ida_ida.inf_is_64bit()
    if key not in _abis:
        _abis[key] = _Abi()
    return _abis[key]


def _signed(v: int, size: int) -> int:
    return affine.signed(v, 8 * size)


def _pointer(v) -> bool:
    return bool(v.base or v.frame or v.root)


class _Fn(Reader):
    """One function's microcode as short tuples, (opcode, address, left,
    right, destination, size), and the steps that follow its registers. An
    operand is a register's key, a value (affine.Form), a step nested in
    this one, or None."""

    def __init__(self, f: int, callees: Callees):
        self.abi, self.callees = _abi(), callees
        self.ptr = self.abi.ptr
        super().__init__(f, self.ptr, self.abi.sp)
        self.ea = 0  # the instruction's, read or followed
        self.keys: set = {self.sp, self.abi.ret_key, *(a for a in self.abi.args if isinstance(a, tuple))}
        self.known: set = set()  # those `key` looked up
        self.real: set = set()  # the registers the processor has: a value lost on the way isn't kept there
        self.spoiled: list = []  # those a call changes
        self.spoiler = None  # a call, and its block
        self.tables: list[tuple] = []  # its switches'
        self.stores: set[int] = set()  # the instructions with an `stx`, and with an `ldx`
        self.loads: set[int] = set()
        self.atomic: set[int] = set()  # those a helper does
        self.quiet: set[int] = set()  # those whose `ldx` is no read
        x86 = self.abi.x86 and self.ptr == 4
        self.got = ida_name.get_name_ea(ida.BADADDR, GOT) if x86 else ida.BADADDR
        self.has: dict[int, set[int]] = {}  # an instruction → the addresses in it (places)
        self.named: dict[int, list] = {}  # an instruction → the data it refers to, as IDA has it
        self.far = False  # the segment the next access is in is a thread's
        self.slots: set[int] = set()  # the stack's slots written so far
        self.gone: list = []  # what an instruction changes beside its `d`, to look up once `keys` is whole
        self.over: dict = {}
        self.wider: dict = {}

    # ── from microcode ──

    def read(self, parts: list) -> tuple[dict, dict]:
        """Each block's steps, and the blocks after it: the function's own
        microcode, then that of the parts it leaves out, numbered on."""
        fn = ida_funcs.get_func(self.f)
        code, succs, starts, tails, jumps = {}, {}, {}, {}, {}
        blocks, away = [], {}
        for mba, s, e in parts:
            first = len(blocks)
            for n in range(mba.qty):
                b, i = mba.get_mblock(n), len(blocks)
                succs[i] = [first + b.succ(k) for k in range(b.nsucc())]
                blocks.append(b)
                if s <= b.start < b.end <= e:
                    starts.setdefault(b.start, i)
                elif s and b.start != b.end:
                    away[i] = b.start  # stands for the code a jump out of the part leads to
        for n, b in enumerate(blocks):
            if n in away:
                code[n], succs[n] = [], [starts[away[n]]] if away[n] in starts else []
                continue
            tails[n] = b.tail
            steps, ea, sp, end, nop = [], None, None, b.start, False
            done = set()  # the addresses with microcode: MIPS's delay slot comes before its jump
            x = b.head
            while x is not None:
                if x.ea != ea:
                    steps += self.unread(fn, b, end, x.ea, done)
                    ea = x.ea
                    done.add(ea)
                    end = ida_bytes.get_item_end(ea)
                    nop = self.abi.x86 and 1 < end - ea < 5 and _nop(ida_bytes.get_bytes(ea, end - ea))
                    if (now := ida_frame.get_spd(fn, ea)) != sp:
                        sp = now
                        steps.append((_SYNC, ea, None, None, None, sp))
                if nop:
                    pass
                elif x.opcode in (hr.m_icall, hr.m_ijmp, hr.m_jtbl) and (tables := ida.tables(ea)):
                    jumps[n] = ea  # a switch
                    self.tables += tables
                elif x.opcode == hr.m_ijmp:
                    steps.append((x.opcode, ea, None, None, None, 0))
                elif (i := self.step_of(x, b)) is not None:
                    steps.append(i)
                if _type(x.d) in (hr.mop_p, hr.mop_sc):  # `LDREXD R2, R3, [R0]`, `VLD4.8 {D0-D3}, [R0]`
                    self.gone.append((b, x, gone := []))
                    steps.append((_GONE, ea, gone, None, None, 0))
                x = x.next
            code[n] = steps + self.unread(fn, b, end, b.end, done)
        for n, x in tails.items():
            to: set = set()
            if x is None:
                continue
            if n in jumps or x.opcode in (hr.m_ijmp, hr.m_jtbl):  # a switch's cases, as IDA has them: not linked yet
                to = {starts.get(r.to) for r in ida.refs_from(jumps.get(n, x.ea)) if r.iscode}
            elif x.opcode == hr.m_goto or hr.is_mcode_jcond(x.opcode):  # from a part left out, back
                o = x.l if x.opcode == hr.m_goto else x.d
                to = {starts.get(o.g)} if _type(o) == hr.mop_v else to
            succs[n] += sorted(to - {None, *succs[n]})
        for ea in self.loads & (self.stores | self.atomic):
            if ea in self.atomic or (seen := _memory(ea)) and not seen[1]:
                self.quiet.add(ea)
        if self.spoiler is not None:
            spoils = self.spoiler[0].build_def_list(self.spoiler[1], hr.MAY_ACCESS)  # kept: `reg` is a part of it
            self.spoiled = [k for k in self.keys if k != self.sp and spoils.reg.has(k[0])]
        for b, x, gone in self.gone:
            changed = b.build_def_list(x, hr.MUST_ACCESS)  # kept: `reg` is a part of it
            gone += [k for k in self.keys if k != self.sp and changed.reg.has(k[0])]
        self._overlaps()
        return code, succs

    def unread(self, fn, b, at: int, to: int, done: set) -> list[tuple]:
        """The block's instructions from `at` to `to` but for those `done`,
        which have no microcode at all (AVX-512's compares into a mask), as
        `untranslated` has them."""
        out = []
        for h in ida.heads(at, to) if 0 < to - at < _FAR else ():
            follows = h == b.start or ida_bytes.is_flow(ida_bytes.get_flags(h))
            if not follows or not ida_funcs.func_contains(fn, h):
                break  # past a jump, another function's
            if h not in done and (i := self.untranslated(h)) is not None:
                out.append(i)
        return out

    def key(self, reg: int, size: int) -> tuple:
        k = (reg, size)
        if k not in self.known:
            self.known.add(k)
            self.keys.add(k)
            if hr.mreg2reg(reg, size) >= 0:
                self.real.add(k)
        return k

    def step_of(self, x, b):
        op = x.opcode
        if op in _SKIPPED:
            return None
        d = x.d
        to = _reg(d) if _type(d) == hr.mop_r else None
        if to is not None and to < _FLAGS and _type(x.l) != hr.mop_d:
            return None
        ea = self.ea = x.ea
        if op == hr.m_ldx:
            self.loads.add(ea)
            k = self.key(to, d.size) if to is not None else None
            return op, ea, self.operand(x.r, b), self.far, k, d.size
        if op == hr.m_stx:
            self.stores.add(ea)
            return op, ea, self.operand(d, b), self.operand(x.l, b), None, 0 if self.far else x.l.size
        if op in (hr.m_call, hr.m_icall, hr.m_goto):
            at = affine.named(x.l.g) if _type(x.l) == hr.mop_v else None
            if op == hr.m_goto:  # to another function: a call that returns to the caller's caller
                away = at is not None and (x.l.g == self.f or ida.func_start(x.l.g) != self.f)
                return (hr.m_call, ea, at, None, None, self.abi.first) if away else None
            if _type(x.l) == hr.mop_h:
                return self.helper(x, b)
            if op == hr.m_icall and ida_idp.is_ret_insn(ea):
                return None  # ARM's `POP {R4,PC}`
            self.spoiler = self.spoiler or (b, x)
            jumps = self.abi.x86 and self.ptr == 4 and ida_ua.ua_mnem(ea) == "jmp"  # a stub's `jmp .memset`
            return hr.m_call, ea, at or self.operand(x.r, b), None, None, self.abi.first if jumps else 0
        if op == hr.m_ext:
            return self.untranslated(ea)
        if to is None:
            if op == hr.m_push:
                return op, ea, self.operand(x.l, b), None, None, x.l.size
            return (hr.m_mov, ea, self.operand(x.l, b), None, None, 0) if _type(x.l) == hr.mop_d else None
        size, left = d.size, self.operand(x.l, b)
        if size == 2 and op == hr.m_mov and type(left) is tuple and len(left) == 2:  # `mov fs.2, seg.2`
            if left[0] in self.abi.far:
                self.far = True
            elif left[0] in self.abi.near:
                self.far = False
        return op, ea, left, self.operand(x.r, b), self.key(to, size), size

    def operand(self, o, b):
        t = _type(o)
        if t == hr.mop_r:
            return _BIT if _reg(o) < _FLAGS else self.key(_reg(o), o.size)
        if t == hr.mop_n:
            return affine.const(_signed(o.nnn.value, o.size))
        if t == hr.mop_d:
            x = o.d
            if x.opcode in (hr.m_low, hr.m_high) and _type(x.l) == hr.mop_a and x.l.a.t == hr.mop_v:  # `%lo(g)`
                return affine.const(_signed(x.l.a.g >> 8 * (x.l.size - o.size) * (x.opcode == hr.m_high), o.size))
            i = self.step_of(x, b) or (x.opcode, x.ea, self.operand(x.l, b), self.operand(x.r, b))
            return (*i[:4], None, o.size)
        if t == hr.mop_a:
            a = o.a
            if a.t == hr.mop_v:
                if _distance(self.ea, a.g) or self.plain(self.ea, a.g):
                    return affine.const(a.g)
                v = self.symbol(self.ea, affine.const(a.g))
                return affine.named(a.g) if not v.base and _symbol(a.g) else v
        return None

    def helper(self, x, b):
        """A helper's call: what its pointers lead to, `(value, size, reads,
        writes)` each."""
        name, got = x.l.helper or "", []
        args = x.d.f.args if x.d.t == hr.mop_f else ()
        none = hr.m_call, x.ea, None, (), None, 0
        if _NEITHER.search(name):
            self.quiet.add(x.ea)
            return none
        if name == "__ldrt":  # its load is there too; the call, after the base's writeback
            return none
        if _VECTOR.match(name) and ida_idp.ph_get_id() == ida_idp.PLFM_PPC:
            return self.untranslated(x.ea) or none
        if m := _RESERVE.match(name):  # PowerPC's: `__stwcx(value, 0, r4)`
            base, index = (self.operand(args[len(args) - n], b) for n in (2, 1))
            at = hr.m_add, x.ea, base, index, None, self.ptr
            got.append((at, _SIZES[m[2]], m[1] == "l", m[1] == "st"))
            args = ()
        for a in args:
            t = a.type
            if not t.is_ptr() or a.t == hr.mop_a and a.a.t != hr.mop_v:  # `&eax`: a register's, to put a result in
                continue
            if m := _ELEMENTS.search(name):  # `[rdi+ymm1*4+0x150]`
                scale = next((v.nnn.value for v in reversed(args) if v.t == hr.mop_n), 1)
                at = hr.m_add, x.ea, self.operand(a, b), affine.times(None, scale), None, self.ptr
                got.append((at, 8 if m[2] in ("epi64", "pd") else 4, m[1] == "gather", m[1] == "scatter"))
                continue
            if m := _NEON.match(name):
                registers = int(m[1]) * int(m[5] or 1)
                size = registers * (int(m[4]) // 8 if m[3] else 16 if m[2] else 8)
                reads, writes = name[1] == "l", name[1] == "s"
            elif (self.abi.x86 or name == "__strt") and (seen := _memory(x.ea)):
                size, reads, writes = seen
            else:
                size = t.get_pointed_object().get_size()
                reads, writes = bool(_READS.search(name)), bool(_WRITES.search(name))
                if reads == writes:
                    reads = writes = True
            if 0 < size < 1 << 16:
                got.append((self.operand(a, b), size, reads, writes))
        if not got:
            return none
        self.atomic.add(x.ea)
        return hr.m_call, x.ea, None, tuple(got), None, 0

    def untranslated(self, ea: int):
        """An instruction Hex-Rays leaves as it is (PowerPC's `lxvd2x`): the
        memory IDA's operands name, as `helper` has it."""
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, ea):
            return None
        ops, feature = [o for o in insn.ops if o.type != ida_ua.o_void], insn.get_canon_feature()
        name = insn.get_canon_mnem().lower()
        if _NEITHER.search(name):
            self.quiet.add(ea)
            return None
        if m := _VECTOR.match(name) if ida_idp.ph_get_id() == ida_idp.PLFM_PPC and len(ops) == 3 else None:
            base = self.register(ops[1].reg) if ops[1].reg else affine.const(0)  # `r0` there is 0
            at = hr.m_add, ea, base, self.register(ops[2].reg), None, self.ptr
            small = _SIZES.get(name[-2]) if name[-3:-1] in ("eb", "eh", "ew") else None  # `lvewx`
            size = 8 if name.startswith(("lxsd", "stxsd", "lxvdsx")) else 4 if "xss" in name or "xsiw" in name else 16
            size = small or size
            return hr.m_call, ea, None, ((at, size, m[1] == "l", m[1] == "st"),), None, 0
        for n, o in enumerate(ops):
            if o.type not in (ida_ua.o_displ, ida_ua.o_phrase):
                continue
            if self.abi.x86:
                if insn.itype in (ida_allins.NN_lea, ida_allins.NN_nop):
                    return None
                at = self.sib(ea, o, insn.insnpref)
            else:
                at = self.register(o.reg)
            if o.type == ida_ua.o_displ:
                at = hr.m_add, ea, at, affine.const(_signed(o.addr, 8)), None, self.ptr
            elif not self.abi.x86 and o.specflag1 != o.reg:
                at = hr.m_add, ea, at, self.register(o.specflag1), None, self.ptr
            size = max(ida_ua.get_dtype_size(o.dtype), 1)
            self.quiet.discard(ea)
            writes = ida_idp.has_cf_chg(feature, n) or name.startswith(("st", "vst"))
            return hr.m_call, ea, None, ((at, size, not writes, writes),), None, 0
        return None

    def sib(self, ea: int, o, rex: int):
        """An x86 operand's base and its index times a scale."""
        if not o.specflag1:
            return self.register(o.reg)
        sib = o.specflag2
        base, index = sib & 7 | (rex & 1) << 3, sib >> 3 & 7 | (rex & 2) << 2
        at = self.register(base) if sib & 7 != 5 or o.type != ida_ua.o_mem else affine.const(0)
        if index == 4:
            return at
        scaled = hr.m_mul, ea, self.register(index), affine.const(1 << (sib >> 6)), None, self.ptr
        return hr.m_add, ea, at, scaled, None, self.ptr

    def register(self, reg: int) -> tuple:
        k = (hr.reg2mreg(reg), self.ptr)
        self.keys.add(k)
        self.real.add(k)
        return k

    def _overlaps(self) -> None:
        """Which registers share bytes: what a write of one ends, and those
        that start where it does and hold more."""
        at: dict[int, list] = {}
        for k in self.keys:
            for byte in range(k[0], k[0] + k[1]):
                at.setdefault(byte, []).append(k)
        for k in self.keys:
            shared = {o for byte in range(k[0], k[0] + k[1]) for o in at[byte]} - {k}
            self.over[k] = tuple(shared)
            self.wider[k] = tuple(sorted((o for o in shared if o[0] == k[0] and o[1] > k[1]), key=lambda o: o[1]))

    # ── the steps ──

    def calls(self, i: tuple) -> bool:
        return i[0] == hr.m_call and i[3] is None

    def jumps(self, i: tuple) -> bool:
        return i[0] == hr.m_ijmp

    def at(self, i: tuple) -> int:
        return i[1]

    def step(self, i: tuple, st: dict, out: list) -> None:
        self.out, self.ea = out, i[1]
        if i[0] == _GONE:
            for k in i[2]:
                st.pop(k, None)
            return
        v = self.value(i, st)
        if i[4] is not None:
            self.put(st, i[4], made(v, i[1], i[4]))

    def forget(self, st: dict, k: tuple) -> None:
        if k[0] == "s":  # a slot
            st.pop(k, None)
        else:
            self.put(st, k, None)

    def put(self, st: dict, k: tuple, v) -> None:
        for o in self.over[k]:
            was = st.pop(o, None)
            if was is None or v is None or k[1] >= o[1] or k[0] < o[0]:
                continue
            if affine.is_const(v) and affine.is_const(was):
                st[o] = self.halves(was.off, v.off, k, o)  # `movt r3, #:upper16:g`
            elif affine.is_const(v) and affine.is_address(was) and not (was.strides or was.also):
                # an object file's `movw` has the whole address
                at = was.base + was.off
                now = self.halves(at, v.off, k, o)
                st[o] = was if now is not None and now.base + now.off == at else now
            elif k[0] == o[0] and affine.is_const(was) and not was.off >> 8 * k[1] and not _pointer(v):
                st[o] = affine.masked(v, (1 << 8 * k[1]) - 1)  # `xor eax, eax`, `setnz al`
        if v is not None and _pointer(v):
            if k[1] != self.ptr and not self.small(v, k[1]) or v.root == affine.LOST and k in self.real:
                v = None
            elif k in self.real and k not in self.abi.frames:
                self.gives(v)
        if k == self.sp and (v is None or not v.frame):
            v = affine.STACK  # made room by a register, realigned
        if v is None:
            st.pop(k, None)
        else:
            st[k] = v

    def small(self, v, size: int) -> bool:
        """Whether `size` bytes, fewer than a pointer's, hold the address."""
        return self.abi.small and size >= 4 and all(w.base and not (w.frame or w.root) for w in v.each())

    def halves(self, was: int, v: int, k: tuple, o: tuple):
        """The number in register `o` once `v` is in the part `k` of it: an
        address, where that makes one."""
        if k[0] + k[1] > o[0] + o[1]:
            return None
        by, mask = 8 * (k[0] - o[0]), (1 << 8 * k[1]) - 1
        n = affine.const(_signed(was & ~(mask << by) | (v & mask) << by, o[1]))
        at = n.off & ((1 << 8 * o[1]) - 1)
        if o[1] != self.ptr or ida.seg(at) is None:
            return n
        n = self.symbol(self.ea, n)
        return affine.named(at) if not n.base and _symbol(at) else n

    def get(self, st: dict, o):
        """An operand's value."""
        if o is None or isinstance(o, affine.Form):
            return o
        if len(o) > 2:
            return self.value(o, st)
        v = st.get(o)
        if v is not None:
            return v
        for k in self.wider[o]:
            v = st.get(k)
            if v is not None:
                return self.narrow(v, o[1])
        return None

    def narrow(self, v, size: int):
        """The low `size` bytes of a value."""
        if v is not None and v.also:
            return affine.lift(lambda x: self.narrow(x, size), v)
        if v is None or _pointer(v):
            if v is None or size < 4:
                return None
            return v if self.small(v, size) else affine.low(v, where(abs(v.root)), size)
        if affine.is_const(v):
            return affine.const(_signed(v.off, size))
        return v if size >= 4 else affine.masked(v, (1 << 8 * size) - 1)

    def value(self, i: tuple, st: dict):
        op, ea, left, right, _, n = i
        if op == hr.m_mov:
            v = self.get(st, left)
            if n == self.ptr and self.abi.x86 and affine.is_const(v) and v.off in self.places(ea):
                v = self.symbol(ea, v)  # `vmovdqu [g+28h], ymm1`: the address first
            return self.address(ea, v)
        if op == hr.m_ldx:
            at = self.whole(ea, self.get(st, left))
            if not right and ea not in self.quiet:
                self.access(ea, at, n, False)
            return self.loaded(ea, at, n, st, i[4])
        if op == hr.m_stx:
            self.store(ea, self.whole(ea, self.get(st, left)), right, n, st)
            return None
        if op in (hr.m_add, hr.m_sub):
            a, b = self.get(st, left), self.get(st, right)
            if op == hr.m_add and n == self.ptr:  # `[rcx+g]`
                if affine.is_const(b) and not affine.is_const(a) and (a is None or not _pointer(a)):
                    b = self.symbol(ea, b, a is None)
                elif affine.is_const(a) and not affine.is_const(b) and (b is None or not _pointer(b)):
                    a = self.symbol(ea, a, b is None)
                a, b = (v if affine.is_const(w) else self.address(ea, v) for v, w in ((a, b), (b, a)))
            how = self.add if op == hr.m_add else self.sub
            if a is not None and a.also or b is not None and b.also:
                return affine.lift(lambda x, y: how(x, y, n), a or _LOST, b or _LOST)
            v = how(a, b, n)
            if v is None or v.frame or v.root:
                if v is not None and v.strides and i[4] in self.real and (a is None or b is None):
                    return None  # a pointer and a number nothing is known of, in a register: a new one from here on
                return v
            return self.symbol(ea, v) if affine.is_const(a) or affine.is_const(b) else v
        if op in (hr.m_xdu, hr.m_xds):
            v, size = self.get(st, left), _size(left, self.ptr)
            if v is not None and v.also:
                return affine.lift(lambda x: self.extend(x, size, n, op == hr.m_xds), v)
            return self.extend(v, size, n, op == hr.m_xds)
        if op == hr.m_call:
            return self.call(ea, left, right, st, n)
        if op == _SYNC:
            sp = st.get(self.sp)
            if sp is not None and not sp.strides:
                st[self.sp] = affine.Form(0, n, (), True)
            return None
        if op == hr.m_push:
            sp = affine.plus(st.get(self.sp), affine.const(-n))
            st[self.sp] = sp or affine.STACK
            self.spill(sp, self.get(st, left), n, st)
            return None
        if op == hr.m_pop:
            sp = st.get(self.sp)
            v = self.loaded(ea, sp, n, st)
            st[self.sp] = affine.plus(sp, affine.const(n)) or affine.STACK
            return v
        if op == hr.m_mul:
            return affine.product(self.get(st, left), self.get(st, right))
        if op in (hr.m_shl, hr.m_shr, hr.m_sar):
            by = self.get(st, right)
            if not affine.is_const(by) or not 0 <= by.off < 8 * n:
                return None
            v = self.get(st, left)
            if op == hr.m_shl:
                return affine.times(v, 1 << by.off)
            return affine.shifted(v, by.off, 8 * n, op == hr.m_sar)
        if op in (hr.m_neg, hr.m_bnot):
            return self.sub(affine.const(-(op == hr.m_bnot)), self.get(st, left), n)
        if op == hr.m_and:
            return self.both(self.get(st, left), self.get(st, right), n)
        if op == hr.m_or:
            a, b = self.get(st, left), self.get(st, right)
            if left == right:
                return a
            if affine.is_const(a):
                a, b = b, a
            return affine.either(a, b.off) if affine.is_const(b) and b.off else a if affine.is_const(b) else None
        if op == hr.m_low:
            return self.narrow(self.get(st, left), n)
        if op == hr.m_xor:
            a, b = self.get(st, left), self.get(st, right)
            return affine.const(a.off ^ b.off) if affine.is_const(a) and affine.is_const(b) else None
        for o in (left, right):  # `lnot (_BitScanForward(…))`: what it does in there
            if type(o) is tuple and len(o) > 2:
                self.value(o, st)
        return _BIT if hr.is_mcode_set(op) else None

    def address(self, ea: int, v):
        """A number that is where something with a name is (`mov edi,
        403940h`, `add rax, 403940h`), or that a relocation makes an
        address: x86's, where IDA may leave it a number."""
        fits = affine.is_const(v) and self.abi.x86 and v.off >= LOW and v.off in self.places(ea)
        return affine.named(v.off) if fits and (moves() or _symbol(v.off)) else v

    def places(self, ea: int) -> set[int]:
        """The addresses the x86 instruction at `ea` has in it (`addresses`)."""
        got = self.has.get(ea)
        if got is None:
            insn = ida_ua.insn_t()
            got = self.has[ea] = addresses(insn, self.ptr) if ida_ua.decode_insn(insn, ea) else set()
        return got

    def plain(self, ea: int, to: int | None = None) -> bool:
        """Whether `to`, an address IDA has at `ea` (None: any), is a number
        in the code of a program that moves: a structure's offset, x86's
        `mov eax, [rdi+18040h]`, another's `lui a1, 3`."""
        if not moves() or any(ida.counts_from(ea, n) for n in range(3)):
            return False
        if self.abi.x86:
            return not self.places(ea) if to is None else to not in self.places(ea)
        return _number(ea)

    def whole(self, ea: int, at):
        """The address of an access, a number: from what IDA names there
        (`lw a0, two+8`: not the symbol 8 bytes after it)."""
        return self.symbol(ea, at) if affine.is_const(at) else at

    def symbol(self, ea: int, v, whole: bool = False):
        """An address as IDA names it in the instruction at `ea` that
        completes it: the second half of one (`lui`, `addiu`), an array's,
        or (not `whole`) a place in what it names (`gr+4`)."""
        at = (v.base + v.off) & ((1 << 8 * self.ptr) - 1)
        if (refs := self.named.get(ea)) is None:
            refs = sorted({x.to for x in ida.refs_from(ea) if not x.iscode}, reverse=True)
            refs = [] if refs and self.plain(ea) else refs
            self.named[ea] = refs
        near = next((r for r in refs if r <= at), None)
        if near is None:  # `theirs-104h`, of `theirs[c - 'A']`
            near = next((r for r in refs if (si := ida.seg(r)) is not None and ida.is_extern(si)), None)
        if near is None or near != at and (whole or v.base or not _together(near, at)):
            return v
        return v._replace(base=near, off=at - near)

    def add(self, a, b, n: int):
        """`a + b`: a pointer and what isn't one, an index of it; two that may
        be pointers, the one with an offset of its own and an index."""
        if n != self.ptr:
            return affine.wrapped(affine.plus(a, b), 8 * n)
        if a is None or b is None:
            v = b if a is None else a
            if v is None:
                return None
            if affine.is_const(v) or not _pointer(v):
                return affine.plus(_LOST, v)  # an instruction's own offset (`[rax+rcx+8]`): `put` keeps no other
            return affine.plus(v, _INDEX)
        if not (_pointer(a) and _pointer(b)):
            return affine.plus(a, b)
        if a.base and b.base:  # `g - GOT`, and the GOT's address
            at = (a.base + a.off + b.base + b.off) & ((1 << 8 * n) - 1)
            near = min((a.base, b.base), key=lambda s: abs(at - s))
            both = affine.plus(*(v._replace(base=0, off=0) for v in (a, b)))
            return affine.plus(affine.Form(near, at - near), both) if ida.seg(at) is not None else None
        if a.root and (b.base or b.frame) or a.root and b.root and (b.off or b.strides) and not (a.off or a.strides):
            a, b = b, a
        return affine.plus(a, affine.times(b, 1) if b.root and not b.frame else None)

    def sub(self, a, b, n: int):
        if a is not None and b is not None and a.base and b.base and not (a.strides or b.strides):
            return affine.const(a.base + a.off - b.base - b.off)
        if a is not None and b is not None and a.frame and b.frame and not (a.strides or b.strides):
            return affine.const(a.off - b.off)
        if a is None and affine.is_const(b) and n == self.ptr:
            return affine.plus(_LOST, affine.const(-b.off))
        v = affine.less(a, b)
        return v if n == self.ptr else affine.wrapped(v, 8 * n)

    def extend(self, v, size: int, n: int, signed: bool):
        if affine.is_const(v):
            return v if signed else affine.const(v.off & ((1 << 8 * size) - 1))
        if v is not None and _pointer(v):
            if self.small(v, size):
                return v
            v = None
        if size < 4:
            return affine.extended(v, 8 * size) if signed else affine.masked(v, (1 << 8 * size) - 1)
        return _INDEX if v is None and n == self.ptr else v

    def both(self, a, b, n: int):
        """`a & b`."""
        if affine.is_const(a):
            a, b = b, a
        if not affine.is_const(b):
            return None
        mask = b.off & ((1 << 8 * n) - 1)
        if affine.is_const(a):
            return affine.const(_signed(a.off & mask, n))
        if mask >> (8 * n - 1):  # one that clears low bits keeps an address
            low = -mask & ((1 << 8 * n) - 1)
            return (
                affine.STACK if a is not None and a.frame else affine.floored(a, low) if low & (low - 1) == 0 else None
            )
        top, low = 8 * n - mask.bit_length(), mask & -mask
        if 0 < top <= 3 and mask + low == 1 << mask.bit_length() and a is not None and not _pointer(a):
            least, most = affine.span(a)
            if -(1 << 8 * n - top - 1) <= least < 0 and most < 1 << 8 * n - top - 1:
                return affine.floored(a, low)  # `and eax, 3FFFFFFCh`, `[eax*4]`: the scale shifts those bits out
        return affine.masked(a, mask)

    # ── memory ──

    def access(self, ea: int, at, size: int, write: bool, value=None, call=None, nth: int = 0) -> None:
        """An access to `at`, the `nth` of the places it may be."""
        at = at or _LOST  # a pointer all the same, and this its first field
        if at.frame or size <= 0:
            return
        if size == 16 and self.abi.x86 and (seen := _memory(ea)):
            size = seen[0]  # `fld tbyte ptr [rdi]`: 10
        if at.also:
            for nth, v in enumerate(at.each()):
                self.access(ea, v, size, write, value, call, nth)
            return
        if at.strides and not (at.base or at.root):
            to = at.off & ((1 << 8 * self.ptr) - 1)
            known = not self.abi.x86 or not moves() or to in self.places(ea)
            if known and to >= LOW and self.after(to) is not None:  # `[rax+4035F4h]`, where IDA names nothing
                at = at._replace(base=to, off=0)
            else:
                at = at._replace(root=affine.LOST)  # a pointer made of numbers
        if at.root == affine.LOST and at.strides and not at.off:
            return  # nothing is known of it
        if not at.root:
            if at.base == self.got and at.off:  # `[ebp+90Ch]`, `ebp` the table's
                at = at._replace(base=at.base + at.off, off=0)
            if not at.base:  # an address the instruction has as a number
                at = at._replace(base=at.off & ((1 << 8 * self.ptr) - 1), off=0)
            if (start := self.after(at.base)) is None:
                return
            at = at._replace(base=start, off=at.off + at.base - start)
        self.out.append(access(ea, at, size, write, call, value)._replace(nth=nth))

    def after(self, at: int) -> int | None:
        """Where the program's data at `at` is: there, or, for x86's
        `table[c - 'a']`, in the first segment after the gap it is in.
        None: nothing is."""
        if ida.seg(at) is not None or not self.abi.x86:
            return at if ida.seg(at) is not None else None
        near = [si for si in ida.segments() if at < si.start_ea <= at + BELOW]
        near.sort(key=lambda si: si.get_name().startswith(_LINKERS))  # those only where nothing else is
        return near[0].start_ea if near else None

    def loaded(self, ea: int, at, n: int, st: dict, to: tuple | None = None):
        """What a load of `n` bytes at `at` gives, to the register `to` where
        that is one of the processor's (`LDM R0, {R1-R3}`)."""
        if n != self.ptr:
            return None
        v = None
        if at is not None and at.also:  # `(c ? a : b)[i]`, each address from the global offset table
            v = affine.lift(lambda w: self.cell(ea, w), at)
        elif at is not None and not at.strides:
            if at.frame:
                v = st.get(("s", at.off))
                if v is None and at.off >= self.abi.first and at.off not in self.slots:
                    arg = (at.off - self.abi.first) // self.ptr
                    if arg < _WHERE - _ARG:
                        return affine.opaque(root(self.f, ENTRY, _ARG + arg))
            else:
                v = self.cell(ea, at)
        if v is not None:
            return v
        reg = hr.mreg2reg(*to) if to in self.real else _WHERE
        return affine.opaque(root(ea, LOAD, reg if 0 <= reg < _ARG else _WHERE))

    def cell(self, ea: int, at):
        """What is at `at`, an address in the program, if its code says."""
        return None if at.frame or at.root or at.strides else self.fixed(ea, at.base + at.off & (1 << 8 * self.ptr) - 1)

    def fixed(self, ea: int, cell: int):
        """What a cell that is part of the code holds, for the instruction
        at `ea`: a literal pool's number, the address in a global offset
        table. Any other's is a value the program loaded."""
        si = ida.seg(cell)
        if si is None:
            return None
        if ida.is_extern(si):
            return affine.named(cell)  # the loader's: the import itself
        if ida.is_got(si):
            return affine.named(v) if (v := ida.pointed(cell)) is not None else None
        pool = si.get_perm() & (ida_segment.SEGPERM_WRITE | ida_segment.SEGPERM_EXEC) == ida_segment.SEGPERM_EXEC
        if not (pool or _literal(ea, cell)) or not ida_bytes.is_loaded(cell):
            return None
        v = ida.word(cell)
        if ida_bytes.is_off0(ida_bytes.get_flags(cell)) and ida.counts_from(cell) is None:
            return affine.named(v) if v and ida.seg(v) is not None else None
        return affine.const(_signed(v, self.ptr))

    def store(self, ea: int, at, what, n: int, st: dict) -> None:
        v = self.get(st, what)
        if n:
            number = None
            if affine.is_const(v) and n <= 8:
                number = v.off & ((1 << 8 * n) - 1)
            self.access(ea, at, n, True, None if number is None else hex(number) if number else "0")
        self.spill(at, self.address(ea, v), n, st)

    def spill(self, at, v, n: int, st: dict) -> None:
        """A value put in the stack, to be read back."""
        self.wrote(st, at, n, v)
        self.gives(v)
        if at is None or not at.frame or at.strides:
            return
        self.slots.update(range(at.off, at.off + n, 4))
        if v is not None and n == self.ptr:
            st["s", at.off] = v

    def call(self, ea: int, to, helper, st: dict, n: int):
        if helper is not None:
            for at, size, reads, writes in helper:
                v = self.get(st, at)
                if reads:
                    self.access(ea, v, size, False)
                if writes:
                    self.access(ea, v, size, True)
                    self.wrote(st, v, size)
            return affine.opaque(root(ea, LOAD, _WHERE)) if helper and n == self.ptr else None
        v = self.get(st, to)
        f = v.base + v.off if v is not None and v.base and not v.strides and not v.also else None
        if f is not None:
            if f in self.callees.probes:
                return None
            r = _returns_pc(f) if self.abi.x86 and self.ptr == 4 else None
            if r is not None:
                self.put(st, (hr.reg2mreg(r), 4), affine.const(ea + 5))
                return None
            self.bulk(ea, f, st, n)
        for o in self.called(st, [self.argument(k, st, n) for k in range(len(self.abi.args))]):
            if o >= self.abi.first:  # an argument's own slot: it holds no argument from here on
                st["s", o] = affine.opaque(root(ea, LOAD, _WHERE))
        for k in self.spoiled:
            st.pop(k, None)
        self.put(st, self.abi.ret_key, affine.opaque(root(ea, CALL, self.abi.ret)))
        return None

    def bulk(self, ea: int, f: int, st: dict, past: int) -> None:
        name = self.callees.bulk.get(f)
        for ptr, size, write in BULK.get(name, ()):
            at, z = self.argument(ptr, st, past), self.argument(size, st, past)
            if affine.is_const(z) and z.off > 0:
                self.access(ea, at, z.off, write, call=name)

    def argument(self, n: int, st: dict, past: int):
        """An argument of a call; of a function jumped to, `past` its
        caller's return address."""
        a = self.abi.args[n] if n < len(self.abi.args) else None
        if isinstance(a, int):
            sp = st.get(self.sp)
            return st.get(("s", sp.off + past + a)) if sp is not None and not sp.strides else None
        return self.get(st, a) if a is not None else None


def addresses(insn, ptr: int) -> set[int]:
    """The addresses an x86 instruction has in it: a memory operand's; a
    number's or a displacement's (`mov edi, 403940h`) only in a program
    that is always loaded at one place, or where a relocation is."""
    out, mask, fixed = set(), (1 << 8 * ptr) - 1, not moves()
    for o in insn.ops:
        if o.type == ida_ua.o_void:
            break
        if o.type == ida_ua.o_mem:
            out.add(o.addr & mask)
        elif o.type in (ida_ua.o_displ, ida_ua.o_imm) and (
            fixed or o.offb and ida_fixup.exists_fixup(insn.ea + o.offb)
        ):
            out.add((o.value if o.type == ida_ua.o_imm else o.addr) & mask)
    return out


def moves() -> bool:
    """Whether the program may be loaded at another place than here: a PIE,
    a library, an object file, a Windows program with relocations."""
    if not _loaded:
        if ida_ida.inf_get_filetype() == ida_ida.f_ELF:
            _loaded.append("(Executable)" not in ida_loader.get_file_type_name())
        else:
            code = [s for s in ida.segments() if ida.is_code_seg(s)]
            _loaded.append(any(ida_fixup.contains_fixups(s.start_ea, s.end_ea - s.start_ea) for s in code))
    return _loaded[0]


def _number(ea: int) -> bool:
    """Whether a RISC processor's instruction puts a number in a register,
    or its upper half, and no relocation makes it an address."""
    insn = ida_ua.insn_t()
    size = ida_ua.decode_insn(insn, ea)
    return insn.get_canon_mnem().lower() in _NUMBERS and not ida_fixup.contains_fixups(ea, size)


def _nop(code: bytes) -> bool:
    """`66 90`, `xchg ax, ax`: what compilers align a loop with, which
    changes no register."""
    return code.lstrip(b"\x66") == b"\x90"


def _size(o, ptr: int) -> int:
    """An operand's size: a register's, a nested step's."""
    if o is None or isinstance(o, affine.Form):
        return ptr
    return o[1] if len(o) == 2 else o[5]


def _symbol(ea: int) -> bool:
    """Whether the address Hex-Rays reads in a number is one: something is
    there with a name (PowerPC's `lis r4, 1` is no address)."""
    return ida_bytes.has_any_name(ida_bytes.get_flags(ea))


def _distance(ea: int, v: int) -> bool:
    """Whether the instruction at `ea` has `v` as the distance between two
    addresses, `#(g - table)`: Hex-Rays reads a small one as the address of
    what lies there."""
    of = {at + v for n in range(_MAXOP) if (at := ida.counts_from(ea, n)) is not None}
    return bool(of) and any(x.to in of for x in ida.refs_from(ea))


def _literal(ea: int, cell: int) -> bool:
    """Whether 32-bit ARM's instruction at `ea` reads the cell by its own
    place (`LDR R3, =g`): a literal pool's, whatever the segment allows."""
    insn = ida_ua.insn_t()
    if ida_idp.ph_get_id() != ida_idp.PLFM_ARM or not ida_ua.decode_insn(insn, ea):
        return False
    return any(o.type == ida_ua.o_mem and o.addr == cell for o in insn.ops)


def _together(name: int, at: int) -> bool:
    """Whether `at` may be a part of what IDA names in the same instruction:
    `gr+4`, where it refers to `gr`; any place, for an object file's
    undefined symbol, which IDA gives 8 bytes."""
    si = ida.seg(name)
    return si is not None and (si.start_ea <= at < si.end_ea or ida.is_extern(si))


def _memory(ea: int) -> tuple[int, bool, bool] | None:
    """What IDA has of the memory the instruction at `ea` names, where it
    names one: its size, whether it is read, whether written."""
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea):
        return None
    mem = [n for n, o in enumerate(insn.ops) if o.type in (ida_ua.o_mem, ida_ua.o_displ, ida_ua.o_phrase)]
    if len(mem) != 1:  # `movsb` has two
        return None
    n, feature = mem[0], insn.get_canon_feature()
    reads, writes = ida_idp.has_cf_use(feature, n), ida_idp.has_cf_chg(feature, n)
    name = insn.get_canon_mnem()
    if n == 0 and name.startswith(("mov", "vmov", "vpcompress", "vcompress")):
        reads = False  # `movss [rdi], xmm0`: IDA has it as one that keeps a part of what was there
    size = ida_ua.get_dtype_size(insn.ops[n].dtype)
    return 512 if name.startswith(("fxsave", "fxrstor")) else size, reads, writes


def _returns_pc(f: int) -> int | None:
    """The register `f` returns its caller's address in: 32-bit x86's
    `__x86.get_pc_thunk.bx`, `mov ebx, [esp]` and `ret`."""
    if f not in _thunks:
        m = _GET_PC.match(ida_bytes.get_bytes(f, 4) or b"")
        _thunks[f] = m[1][0] >> 3 if m else None
    return _thunks[f]


def analyse(f: int, callees: Callees) -> list[tuple]:
    """Each access `f` makes to an address it computes (regflow.py): from a
    global's (`base`), or from an opaque value's (`root`). A function
    Hex-Rays makes no microcode of is an error."""
    fn = ida_funcs.get_func(f)
    if fn is None or ida.is_extern(ida.seg(f)):
        return []
    from . import decomp, hooks, linux

    decomp.ready()
    linux.before(f)
    why = hr.hexrays_failure_t()
    with hooks.hexrays():  # it may add its types (`__m128i`)
        mba = _generated(hr.mba_ranges_t(fn), why)
        if mba is None:
            raise err.Err("undecompilable", why.desc())
        parts = [(mba, 0, ida.BADADDR), *_left_out(f, mba)]
    a = _Fn(f, callees)
    code, succs = a.read(parts)
    abi = a.abi
    start = {a.sp: affine.Form(0, 0, (), True)}
    for k in a.keys & a.real:
        if k[1] == abi.ptr and k != a.sp:
            n = root(f, ENTRY, hr.mreg2reg(*k))
            # one no argument comes in: its caller's; followed only where nothing else set it
            start[k] = affine.opaque(n if k in abi.args else -n)
    found = run(a, 0, succs, code, start)
    return bounded(_whole([acc for n in sorted(found) for acc in found[n]]), a.tables)


def _generated(ranges, why):
    mba = hr.gen_microcode(ranges, why, None, hr.DECOMP_WARNINGS | hr.DECOMP_NO_WAIT, hr.MMAT_GENERATED)
    if mba is not None:
        mba.build_graph()
    return mba


def _left_out(f: int, mba) -> list[tuple]:
    """The code no way leads to, which the function's own microcode leaves
    out (C++'s handlers of exceptions), in parts: its microcode, start and
    end. A part leaves out what no way leads to in it: that is one more."""
    out: list[tuple] = []
    todo = [(s, e, mba) for s, e in ida.chunks(f)]
    while todo:
        for s, e in _gaps(*todo.pop()):
            ranges = ida_range.rangevec_t()
            ranges.push_back(ida_range.range_t(s, e))
            named = ida_name.get_name(s)
            got = _generated(hr.mba_ranges_t(ranges), hr.hexrays_failure_t())
            if not named and ida_name.get_name(s):  # it labels where the part starts
                ida_name.set_name(s, "", ida_name.SN_NOCHECK | ida_name.SN_NOWARN)
            if got is not None and any(got.get_mblock(n).start == s for n in range(1, got.qty)):
                out.append((got, s, e))
                todo.append((s, e, got))
    return out


def _gaps(s: int, e: int, mba) -> list[tuple[int, int]]:
    """The code from `s` to `e` that is in no block of `mba`."""
    blocks = sorted((b.start, b.end) for b in map(mba.get_mblock, range(mba.qty)) if s <= b.start < b.end <= e)
    out, at = [], s
    for start, end in [*blocks, (e, e)]:
        if at < start:
            code = [h for h in ida.heads(at, start) if ida_bytes.is_code(ida_bytes.get_flags(h))]
            if code and not _aside(code):  # not the padding, nor a switch's table, around it
                out.append((code[0], ida_bytes.get_item_end(code[-1])))
        at = max(at, end)
    return out


def _aside(code: list[int]) -> bool:
    """Whether it is a jump over padding nothing leads to (32-bit GCC's,
    before a loop): it says nothing of what the registers hold there."""
    insn = ida_ua.insn_t()
    jump = len(code) == 1 and ida_ua.decode_insn(insn, code[0]) and insn.ops[0].type == ida_ua.o_near
    return bool(jump) and not ida_idp.is_call_insn(insn) and not any(ida.refs_to(code[0]))


def _whole(accs: list[Access]) -> list[Access]:
    """An instruction's accesses side by side as one (`LDM`), each once."""
    out: dict[tuple, dict] = {}
    for a in accs:
        out.setdefault(a._replace(off=0, size=0, value=None), {}).setdefault((a.off, a.size), a._replace(nth=0))
    done: dict[Access, None] = {}
    for spans in out.values():
        last = None
        for _, a in sorted(spans.items(), key=lambda s: s[0]):
            if last is not None and a.off <= last.off + last.size:
                last = last._replace(size=max(last.size, a.off + a.size - last.off), value=None)
                continue
            if last is not None:
                done[last] = None
            last = a
        done[last] = None
    return list(done)


def takes(frm: int, to: int) -> bool:
    """Whether the code at `frm` takes the address `to`, to compute another
    from, rather than reads or writes there (IDA's own reference). In a
    relocatable file one to `g+0x10` is to `g`."""
    if not _abi().x86:
        return True
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, frm):
        return True
    for o in insn.ops:
        if o.type in (ida_ua.o_displ, ida_ua.o_phrase):
            return True
        if o.type == ida_ua.o_mem and insn.itype != ida_allins.NN_lea:
            return o.addr != to or bool(o.specflag1) and o.specflag2 >> 3 & 7 != 4  # `g[rax*4]`: an index
    return True


def reg_name(r: int) -> str:
    """The register a root (regflow.root) came in, or the argument."""
    size, n = _abi().ptr, r & 0xFF
    if n == _WHERE:
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, where(r)) or insn.ops[0].type != ida_ua.o_reg:
            return "p"
        n = insn.ops[0].reg
    elif n >= _ARG:
        return f"arg_{(n - _ARG) * size:X}"
    return ida_idp.get_reg_name(n, size) or f"r{n}"


def stored(ea: int) -> str | None:
    """What an instruction that changes memory in place does to it: `|= 0x8`."""
    if not _abi().x86:
        return None
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea) or insn.ops[1].type != ida_ua.o_imm:
        return None
    how = _COMPOUND.get(insn.get_canon_mnem())
    size = ida_ua.get_dtype_size(insn.ops[0].dtype)
    return f"{how} {hex(insn.ops[1].value & ((1 << 8 * size) - 1))}" if how else None
