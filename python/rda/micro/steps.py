"""A function's microcode as short tuples, its steps: (opcode, address, left,
right, destination, size). An operand is a register's key, a value
(`affine.Form`), a step nested in this one, or None."""

import re

import ida_allins
import ida_bytes
import ida_frame
import ida_funcs
import ida_hexrays as hr
import ida_idp
import ida_ua

from .. import affine, ida
from .abi import Abi
from .insn import Names, has_name, is_distance, memory

SYNC = -1  # a step before an instruction: the stack pointer IDA has there
GONE = -2  # one after it: the registers it changes that are not its `d`, a pair's or a structure's
_FLAGS = 8  # the first register that is no flag
_FAR = 256  # two instructions of a block are no further apart

_SKIPPED = {op for op in range(hr.m_nop, hr.m_ext + 1) if hr.is_mcode_jcond(op)}  # what changes no register
_SKIPPED |= {hr.m_nop, hr.m_ijmp, hr.m_jtbl, hr.m_ret}
# an operand's kind and register, by the getters its properties call: this is the loop the time goes to
_type, _reg = hr._ida_hexrays.mop_t__get_t, hr._ida_hexrays.mop_t__get_r

BIT = affine.Form(0, 0, (1,), most=(1,))

# helpers that only read, or only write, what their pointer leads to; the other atomics do both
_READS = re.compile(r"ldrex|ldaex|lda[bh]?$|^_*lld?$|^_*l[bhwdq]arx|^_*lr_|load|stream_si")
_WRITES = re.compile(r"strex|stlex|stl[bh]?$|^_*scd?$|^_*st[bhwdq]cx|^_*sc_|store")
_RESERVE = re.compile(r"^__(l|st)([bhwdq])(?:arx|cx)")
_VECTOR = re.compile(r"^_*(l|st)(?:x?v|xs)\w*x$")  # PowerPC's `lxvd2x vs0, r3, r5`
_NEON = re.compile(r"^v(?:ld|st)(\d)(q?)_(dup_|lane_)?[a-z]+(\d+)(?:_x(\d))?$")  # ARM's: `vld4_s8`
_ELEMENTS = re.compile(r"(gather|scatter)_(epi32|epi64|ps|pd)$")  # x86's, one for each index of a register
_SIZES = {"b": 1, "h": 2, "w": 4, "d": 8, "q": 16}
_NEITHER = re.compile(r"prefetch|_dcb|_icb|flush|cache|invlpg|^_*pld|clwb|clevict|cldemote")


class Steps:
    """The steps of the function at `f`, in blocks, and what they say of its
    registers. `parts`: its own microcode, then that of the code it leaves
    out, each with that code's start and end."""

    def __init__(self, f: int, abi: Abi, names: Names, parts: list):
        self.f, self.abi, self.ptr, self.names = f, abi, abi.ptr, names
        self.fn = ida_funcs.get_func(f)
        self.ea = 0  # the instruction's that is read
        self.keys: set = {abi.sp, abi.ret_key, *(a for a in abi.args if isinstance(a, tuple))}
        self.known: set = set()  # those `key` looked up
        self.real: set = set()  # the registers the processor has: a value lost on the way isn't kept there
        self.spoiled: list = []  # those a call changes
        self.spoiler = None  # a call, and its block
        self.gone: list = []  # what an instruction changes beside its `d`, to look up once `keys` is whole
        self.over: dict = {}  # a register → those it shares bytes with
        self.wider: dict = {}  # and → those that start where it does and hold more
        self.stores: set[int] = set()  # the instructions with an `stx`, and with an `ldx`
        self.loads: set[int] = set()
        self.atomic: set[int] = set()  # those a helper does
        self.quiet: set[int] = set()  # those whose `ldx` is no read
        self.far = False  # the segment the next access is in is a thread's
        self.tables: list[tuple] = []  # its switches'
        self.switches: dict[int, int] = {}  # a block → the jump of its switch
        self.code: dict[int, list] = {}  # a block → its steps
        self.succs: dict[int, list] = {}  # and → the blocks after it, numbered on from part to part
        self._read(parts)

    def _read(self, parts: list) -> None:
        blocks, starts, away = [], {}, {}
        for mba, s, e in parts:
            first = len(blocks)
            for n in range(mba.qty):
                b, i = mba.get_mblock(n), len(blocks)
                self.succs[i] = [first + b.succ(k) for k in range(b.nsucc())]
                blocks.append(b)
                if s <= b.start < b.end <= e:
                    starts.setdefault(b.start, i)
                elif s and b.start != b.end:
                    away[i] = b.start  # stands for the code a jump out of the part leads to
        for n, b in enumerate(blocks):
            if n not in away:
                self.code[n] = self._block(n, b)
                continue
            self.code[n], self.succs[n] = [], [starts[away[n]]] if away[n] in starts else []
        for n, b in enumerate(blocks):
            if n not in away and b.tail is not None:
                self._link(n, b.tail, starts)
        for ea in self.loads & (self.stores | self.atomic):
            if ea in self.atomic or (seen := memory(ea)) and not seen[1]:
                self.quiet.add(ea)
        if self.spoiler is not None:
            spoils = self.spoiler[0].build_def_list(self.spoiler[1], hr.MAY_ACCESS)  # kept: `reg` is a part of it
            self.spoiled = [k for k in self.keys if k != self.abi.sp and spoils.reg.has(k[0])]
        for b, x, gone in self.gone:
            changed = b.build_def_list(x, hr.MUST_ACCESS)  # kept: `reg` is a part of it
            gone += [k for k in self.keys if k != self.abi.sp and changed.reg.has(k[0])]
        self._overlaps()

    def _block(self, n: int, b) -> list[tuple]:
        """The steps of block `n`."""
        steps, ea, sp, end, nop = [], None, None, b.start, False
        done = set()  # the addresses with microcode: MIPS's delay slot comes before its jump
        x = b.head
        while x is not None:
            if x.ea != ea:
                steps += self._unread(b, end, x.ea, done)
                ea = x.ea
                done.add(ea)
                end = ida_bytes.get_item_end(ea)
                nop = self.abi.x86 and 1 < end - ea < 5 and _nop(ida_bytes.get_bytes(ea, end - ea))
                if (now := ida_frame.get_spd(self.fn, ea)) != sp:
                    sp = now
                    steps.append((SYNC, ea, None, None, None, sp))
            if nop:
                pass
            elif x.opcode in (hr.m_icall, hr.m_ijmp, hr.m_jtbl) and (tables := ida.tables(ea)):
                self.switches[n] = ea
                self.tables += tables
            elif x.opcode == hr.m_ijmp:
                steps.append((x.opcode, ea, None, None, None, 0))
            elif (i := self._step(x, b)) is not None:
                steps.append(i)
            if _type(x.d) in (hr.mop_p, hr.mop_sc):  # `LDREXD R2, R3, [R0]`, `VLD4.8 {D0-D3}, [R0]`
                self.gone.append((b, x, gone := []))
                steps.append((GONE, ea, gone, None, None, 0))
            x = x.next
        return steps + self._unread(b, end, b.end, done)

    def _unread(self, b, at: int, to: int, done: set) -> list[tuple]:
        """The block's instructions from `at` to `to` but for those `done`,
        which have no microcode at all (AVX-512's compares into a mask), as
        `_untranslated` has them."""
        out = []
        for h in ida.heads(at, to) if 0 < to - at < _FAR else ():
            follows = h == b.start or ida_bytes.is_flow(ida_bytes.get_flags(h))
            if not follows or not ida_funcs.func_contains(self.fn, h):
                break  # past a jump, another function's
            if h not in done and (i := self._untranslated(h)) is not None:
                out.append(i)
        return out

    def _link(self, n: int, x, starts: dict[int, int]) -> None:
        """The blocks after block `n`, which ends with `x`, that microcode
        doesn't link yet."""
        to: set = set()
        if n in self.switches or x.opcode in (hr.m_ijmp, hr.m_jtbl):  # a switch's cases, as IDA has them
            to = {starts.get(r.to) for r in ida.refs_from(self.switches.get(n, x.ea)) if r.iscode}
        elif x.opcode == hr.m_goto or hr.is_mcode_jcond(x.opcode):  # from a part left out, back
            o = x.l if x.opcode == hr.m_goto else x.d
            to = {starts.get(o.g)} if _type(o) == hr.mop_v else to
        self.succs[n] += sorted(to - {None, *self.succs[n]})

    def _overlaps(self) -> None:
        """Which registers share bytes: what a write of one ends."""
        at: dict[int, list] = {}
        for k in self.keys:
            for byte in range(k[0], k[0] + k[1]):
                at.setdefault(byte, []).append(k)
        for k in self.keys:
            shared = {o for byte in range(k[0], k[0] + k[1]) for o in at[byte]} - {k}
            self.over[k] = tuple(shared)
            self.wider[k] = tuple(sorted((o for o in shared if o[0] == k[0] and o[1] > k[1]), key=lambda o: o[1]))

    # ── an instruction of microcode ──

    def _key(self, reg: int, size: int) -> tuple:
        k = (reg, size)
        if k not in self.known:
            self.known.add(k)
            self.keys.add(k)
            if hr.mreg2reg(reg, size) >= 0:
                self.real.add(k)
        return k

    def _step(self, x, b):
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
            k = self._key(to, d.size) if to is not None else None
            return op, ea, self._operand(x.r, b), self.far, k, d.size
        if op == hr.m_stx:
            self.stores.add(ea)
            return op, ea, self._operand(d, b), self._operand(x.l, b), None, 0 if self.far else x.l.size
        if op in (hr.m_call, hr.m_icall, hr.m_goto):
            return self._call(x, b)
        if op == hr.m_ext:
            return self._untranslated(ea)
        if to is None:
            if op == hr.m_push:
                return op, ea, self._operand(x.l, b), None, None, x.l.size
            return (hr.m_mov, ea, self._operand(x.l, b), None, None, 0) if _type(x.l) == hr.mop_d else None
        size, left = d.size, self._operand(x.l, b)
        if size == 2 and op == hr.m_mov and type(left) is tuple and len(left) == 2:  # `mov fs.2, seg.2`
            if left[0] in self.abi.far:
                self.far = True
            elif left[0] in self.abi.near:
                self.far = False
        return op, ea, left, self._operand(x.r, b), self._key(to, size), size

    def _operand(self, o, b):
        t = _type(o)
        if t == hr.mop_r:
            return BIT if _reg(o) < _FLAGS else self._key(_reg(o), o.size)
        if t == hr.mop_n:
            return affine.const(affine.signed(o.nnn.value, 8 * o.size))
        if t == hr.mop_d:
            x = o.d
            if x.opcode in (hr.m_low, hr.m_high) and _type(x.l) == hr.mop_a and x.l.a.t == hr.mop_v:  # `%lo(g)`
                half = x.l.a.g >> 8 * (x.l.size - o.size) * (x.opcode == hr.m_high)
                return affine.const(affine.signed(half, 8 * o.size))
            i = self._step(x, b) or (x.opcode, x.ea, self._operand(x.l, b), self._operand(x.r, b))
            return (*i[:4], None, o.size)
        if t == hr.mop_a:
            a = o.a
            if a.t == hr.mop_v:
                if is_distance(self.ea, a.g) or self.names.plain(self.ea, a.g):
                    return affine.const(a.g)
                v = self.names.symbol(self.ea, affine.const(a.g))
                return affine.named(a.g) if not v.base and has_name(a.g) else v
        return None

    # ── calls, and what Hex-Rays has as one ──

    def _call(self, x, b):
        op, ea = x.opcode, x.ea
        at = affine.named(x.l.g) if _type(x.l) == hr.mop_v else None
        if op == hr.m_goto:  # to another function: a call that returns to the caller's caller
            away = at is not None and (x.l.g == self.f or ida.func_start(x.l.g) != self.f)
            return (hr.m_call, ea, at, None, None, self.abi.first) if away else None
        if _type(x.l) == hr.mop_h:
            return self._helper(x, b)
        if op == hr.m_icall and ida_idp.is_ret_insn(ea):
            return None  # ARM's `POP {R4,PC}`
        self.spoiler = self.spoiler or (b, x)
        jumps = self.abi.x86 and self.ptr == 4 and ida_ua.ua_mnem(ea) == "jmp"  # a stub's `jmp .memset`
        return hr.m_call, ea, at or self._operand(x.r, b), None, None, self.abi.first if jumps else 0

    def _helper(self, x, b):
        """A helper's call: what its pointers lead to, `(value, size, reads,
        writes)` each."""
        name, ea = x.l.helper or "", x.ea
        args = x.d.f.args if x.d.t == hr.mop_f else ()
        none = hr.m_call, ea, None, (), None, 0
        if _NEITHER.search(name):
            self.quiet.add(ea)
            return none
        if name == "__ldrt":  # its load is there too; the call, after the base's writeback
            return none
        if _VECTOR.match(name) and ida_idp.ph_get_id() == ida_idp.PLFM_PPC:
            return self._untranslated(ea) or none
        if m := _RESERVE.match(name):  # PowerPC's: `__stwcx(value, 0, r4)`
            base, index = (self._operand(args[len(args) - n], b) for n in (2, 1))
            at = hr.m_add, ea, base, index, None, self.ptr
            got = [(at, _SIZES[m[2]], m[1] == "l", m[1] == "st")]
        else:
            got = [to for a in args if (to := self._led_to(name, ea, a, args, b)) is not None]
        if not got:
            return none
        self.atomic.add(ea)
        return hr.m_call, ea, None, tuple(got), None, 0

    def _led_to(self, name: str, ea: int, a, args, b) -> tuple | None:
        """What the argument `a` of a helper leads to, if it is a pointer."""
        t = a.type
        if not t.is_ptr() or a.t == hr.mop_a and a.a.t != hr.mop_v:  # `&eax`: a register's, to put a result in
            return None
        if m := _ELEMENTS.search(name):  # `[rdi+ymm1*4+0x150]`
            scale = next((v.nnn.value for v in reversed(args) if v.t == hr.mop_n), 1)
            at = hr.m_add, ea, self._operand(a, b), affine.times(None, scale), None, self.ptr
            return at, 8 if m[2] in ("epi64", "pd") else 4, m[1] == "gather", m[1] == "scatter"
        if m := _NEON.match(name):
            registers = int(m[1]) * int(m[5] or 1)
            size = registers * (int(m[4]) // 8 if m[3] else 16 if m[2] else 8)
            reads, writes = name[1] == "l", name[1] == "s"
        elif (self.abi.x86 or name == "__strt") and (seen := memory(ea)):
            size, reads, writes = seen
        else:
            size = t.get_pointed_object().get_size()
            reads, writes = bool(_READS.search(name)), bool(_WRITES.search(name))
            if reads == writes:
                reads = writes = True
        return (self._operand(a, b), size, reads, writes) if 0 < size < 1 << 16 else None

    # ── an instruction Hex-Rays leaves as it is ──

    def _untranslated(self, ea: int):
        """The memory IDA's operands name (PowerPC's `lxvd2x`), as `_helper`
        has it."""
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, ea):
            return None
        name = insn.get_canon_mnem().lower()
        if _NEITHER.search(name):
            self.quiet.add(ea)
            return None
        ops = [o for o in insn.ops if o.type != ida_ua.o_void]
        if ida_idp.ph_get_id() == ida_idp.PLFM_PPC and len(ops) == 3 and (m := _VECTOR.match(name)):
            base = self._register(ops[1].reg) if ops[1].reg else affine.const(0)  # `r0` there is 0
            at = hr.m_add, ea, base, self._register(ops[2].reg), None, self.ptr
            small = _SIZES.get(name[-2]) if name[-3:-1] in ("eb", "eh", "ew") else None  # `lvewx`
            size = 8 if name.startswith(("lxsd", "stxsd", "lxvdsx")) else 4 if "xss" in name or "xsiw" in name else 16
            return hr.m_call, ea, None, ((at, small or size, m[1] == "l", m[1] == "st"),), None, 0
        for n, o in enumerate(ops):
            if o.type not in (ida_ua.o_displ, ida_ua.o_phrase):
                continue
            if self.abi.x86:
                if insn.itype in (ida_allins.NN_lea, ida_allins.NN_nop):
                    return None
                at = self._sib(ea, o, insn.insnpref)
            else:
                at = self._register(o.reg)
            if o.type == ida_ua.o_displ:
                at = hr.m_add, ea, at, affine.const(affine.signed(o.addr, 64)), None, self.ptr
            elif not self.abi.x86 and o.specflag1 != o.reg:
                at = hr.m_add, ea, at, self._register(o.specflag1), None, self.ptr
            size = max(ida_ua.get_dtype_size(o.dtype), 1)
            self.quiet.discard(ea)
            writes = ida_idp.has_cf_chg(insn.get_canon_feature(), n) or name.startswith(("st", "vst"))
            return hr.m_call, ea, None, ((at, size, not writes, writes),), None, 0
        return None

    def _sib(self, ea: int, o, rex: int):
        """An x86 operand's base and its index times a scale."""
        if not o.specflag1:
            return self._register(o.reg)
        sib = o.specflag2
        base, index = sib & 7 | (rex & 1) << 3, sib >> 3 & 7 | (rex & 2) << 2
        at = self._register(base) if sib & 7 != 5 or o.type != ida_ua.o_mem else affine.const(0)
        if index == 4:
            return at
        scaled = hr.m_mul, ea, self._register(index), affine.const(1 << (sib >> 6)), None, self.ptr
        return hr.m_add, ea, at, scaled, None, self.ptr

    def _register(self, reg: int) -> tuple:
        k = (hr.reg2mreg(reg), self.ptr)
        self.keys.add(k)
        self.real.add(k)
        return k


def _nop(code: bytes) -> bool:
    """`66 90`, `xchg ax, ax`: what compilers align a loop with, which
    changes no register."""
    return code.lstrip(b"\x66") == b"\x90"
