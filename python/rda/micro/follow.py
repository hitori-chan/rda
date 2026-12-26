"""What each step (steps.py) does to the registers and the stack, and what it
accesses: the reader that `regflow.run` drives."""

import ida_hexrays as hr
import ida_name

from .. import affine, ida
from ..regflow import BULK, CALL, ENTRY, LOAD, Callees, Reader, access, made, root
from . import cells
from .insn import GOT, LOW, has_name, memory, moves, returns_pc
from .steps import BIT, GONE, SYNC, Steps
from .sums import LOST, Sums, pointer

ARG = 0x80  # a root's register from here on: an argument on the stack, its number
WHERE = 0xFF  # one the instruction names: the loaded register


class Follow(Reader):
    """The function whose steps `s` are, followed."""

    def __init__(self, s: Steps, callees: Callees):
        super().__init__(s.f, s.ptr, s.abi.sp)
        self.abi, self.ptr, self.callees = s.abi, s.ptr, callees
        self.names, self.sums = s.names, Sums(s.abi)
        self.over, self.wider, self.real, self.spoiled, self.quiet = s.over, s.wider, s.real, s.spoiled, s.quiet
        self.ea = 0  # the step's instruction
        self.got = ida_name.get_name_ea(ida.BADADDR, GOT) if self.abi.x86 and self.ptr == 4 else ida.BADADDR
        self.slots: set[int] = set()  # the stack's slots written so far

    # ── what `regflow.run` asks ──

    def calls(self, i: tuple) -> bool:
        return i[0] == hr.m_call and i[3] is None

    def jumps(self, i: tuple) -> bool:
        return i[0] == hr.m_ijmp

    def at(self, i: tuple) -> int:
        return i[1]

    def step(self, i: tuple, st: dict, out: list) -> None:
        self.out, self.ea = out, i[1]
        v = self.value(i, st)
        if i[4] is not None:
            self.put(st, i[4], made(v, i[1], i[4]))

    def forget(self, st: dict, k: tuple) -> None:
        if k[0] == "s":  # a slot
            st.pop(k, None)
        else:
            self.put(st, k, None)

    # ── registers ──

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
            elif k[0] == o[0] and affine.is_const(was) and not was.off >> 8 * k[1] and not pointer(v):
                st[o] = affine.masked(v, (1 << 8 * k[1]) - 1)  # `xor eax, eax`, `setnz al`
        if v is not None and pointer(v):
            if k[1] != self.ptr and not self.sums.small(v, k[1]) or v.root == affine.LOST and k in self.real:
                v = None
            elif k in self.real and k not in self.abi.frames:
                self.gives(v)
        if k == self.sp and (v is None or not v.frame):
            v = affine.STACK  # made room by a register, realigned
        if v is None:
            st.pop(k, None)
        else:
            st[k] = v

    def halves(self, was: int, v: int, k: tuple, o: tuple):
        """The number in register `o` once `v` is in the part `k` of it: an
        address, where that makes one."""
        if k[0] + k[1] > o[0] + o[1]:
            return None
        by, mask = 8 * (k[0] - o[0]), (1 << 8 * k[1]) - 1
        n = affine.const(affine.signed(was & ~(mask << by) | (v & mask) << by, 8 * o[1]))
        at = n.off & ((1 << 8 * o[1]) - 1)
        if o[1] != self.ptr or ida.seg(at) is None:
            return n
        n = self.names.symbol(self.ea, n)
        return affine.named(at) if not n.base and has_name(at) else n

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
                return self.sums.narrow(v, o[1])
        return None

    # ── a step's value, by its opcode (`_DOES`) ──

    def value(self, i: tuple, st: dict):
        does = _DOES.get(i[0])
        if does is not None:
            return does(self, i, st)
        for o in i[2:4]:  # `lnot (_BitScanForward(…))`: what it does in there
            if type(o) is tuple and len(o) > 2:
                self.value(o, st)
        return BIT if hr.is_mcode_set(i[0]) else None

    def _moved(self, i: tuple, st: dict):
        _, ea, left, _, _, n = i
        v = self.get(st, left)
        if n == self.ptr and self.abi.x86 and affine.is_const(v) and v.off in self.names.places(ea):
            v = self.names.symbol(ea, v)  # `vmovdqu [g+28h], ymm1`: the address first
        return self.names.address(ea, v)

    def _load(self, i: tuple, st: dict):
        _, ea, left, far, to, n = i
        at = self.names.whole(ea, self.get(st, left))
        if not far and ea not in self.quiet:
            self.access(ea, at, n, False)
        return self.loaded(ea, at, n, st, to)

    def _store(self, i: tuple, st: dict) -> None:
        _, ea, left, what, _, n = i
        at, v = self.names.whole(ea, self.get(st, left)), self.get(st, what)
        if n:
            number = None
            if affine.is_const(v) and n <= 8:
                number = v.off & ((1 << 8 * n) - 1)
            self.access(ea, at, n, True, None if number is None else hex(number) if number else "0")
        self.spill(at, self.names.address(ea, v), n, st)

    def _sum(self, i: tuple, st: dict):
        op, ea, left, right, to, n = i
        a, b, names = self.get(st, left), self.get(st, right), self.names
        if op == hr.m_add and n == self.ptr:  # `[rcx+g]`
            if affine.is_const(b) and not affine.is_const(a) and (a is None or not pointer(a)):
                b = names.symbol(ea, b, a is None)
            elif affine.is_const(a) and not affine.is_const(b) and (b is None or not pointer(b)):
                a = names.symbol(ea, a, b is None)
            a, b = (v if affine.is_const(w) else names.address(ea, v) for v, w in ((a, b), (b, a)))
        how = self.sums.add if op == hr.m_add else self.sums.sub
        if a is not None and a.also or b is not None and b.also:
            return affine.lift(lambda x, y: how(x, y, n), a or LOST, b or LOST)
        v = how(a, b, n)
        if v is None or v.frame or v.root:
            if v is not None and v.strides and to in self.real and (a is None or b is None):
                return None  # a pointer and a number nothing is known of, in a register: a new one from here on
            return v
        return names.symbol(ea, v) if affine.is_const(a) or affine.is_const(b) else v

    def _extended(self, i: tuple, st: dict):
        op, _, left, _, _, n = i
        v, size = self.get(st, left), _size(left, self.ptr)
        if v is not None and v.also:
            return affine.lift(lambda x: self.sums.extend(x, size, n, op == hr.m_xds), v)
        return self.sums.extend(v, size, n, op == hr.m_xds)

    def _synced(self, i: tuple, st: dict) -> None:
        sp = st.get(self.sp)
        if sp is not None and not sp.strides:
            st[self.sp] = affine.Form(0, i[5], (), True)

    def _changed(self, i: tuple, st: dict) -> None:
        for k in i[2]:
            st.pop(k, None)

    def _push(self, i: tuple, st: dict) -> None:
        sp = affine.plus(st.get(self.sp), affine.const(-i[5]))
        st[self.sp] = sp or affine.STACK
        self.spill(sp, self.get(st, i[2]), i[5], st)

    def _pop(self, i: tuple, st: dict):
        sp = st.get(self.sp)
        v = self.loaded(i[1], sp, i[5], st)
        st[self.sp] = affine.plus(sp, affine.const(i[5])) or affine.STACK
        return v

    def _product(self, i: tuple, st: dict):
        return affine.product(self.get(st, i[2]), self.get(st, i[3]))

    def _shift(self, i: tuple, st: dict):
        op, _, left, right, _, n = i
        by = self.get(st, right)
        if not affine.is_const(by) or not 0 <= by.off < 8 * n:
            return None
        v = self.get(st, left)
        if op == hr.m_shl:
            return affine.times(v, 1 << by.off)
        return affine.shifted(v, by.off, 8 * n, op == hr.m_sar)

    def _negated(self, i: tuple, st: dict):
        return self.sums.sub(affine.const(-(i[0] == hr.m_bnot)), self.get(st, i[2]), i[5])

    def _both(self, i: tuple, st: dict):
        return self.sums.both(self.get(st, i[2]), self.get(st, i[3]), i[5])

    def _either(self, i: tuple, st: dict):
        a, b = self.get(st, i[2]), self.get(st, i[3])
        if i[2] == i[3]:
            return a
        if affine.is_const(a):
            a, b = b, a
        return affine.either(a, b.off) if affine.is_const(b) and b.off else a if affine.is_const(b) else None

    def _low(self, i: tuple, st: dict):
        return self.sums.narrow(self.get(st, i[2]), i[5])

    def _xor(self, i: tuple, st: dict):
        a, b = self.get(st, i[2]), self.get(st, i[3])
        return affine.const(a.off ^ b.off) if affine.is_const(a) and affine.is_const(b) else None

    # ── memory ──

    def access(self, ea: int, at, size: int, write: bool, value=None, call=None, nth: int = 0) -> None:
        """An access to `at`, the `nth` of the places it may be."""
        at = at or LOST  # a pointer all the same, and this its first field
        if at.frame or size <= 0:
            return
        if size == 16 and self.abi.x86 and (seen := memory(ea)):
            size = seen[0]  # `fld tbyte ptr [rdi]`: 10
        if at.also:
            for nth, v in enumerate(at.each()):
                self.access(ea, v, size, write, value, call, nth)
            return
        if at.strides and not (at.base or at.root):
            to = at.off & ((1 << 8 * self.ptr) - 1)
            known = not self.abi.x86 or not moves() or to in self.names.places(ea)
            if known and to >= LOW and cells.after(to) is not None:  # `[rax+4035F4h]`, where IDA names nothing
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
            if (start := cells.after(at.base)) is None:
                return
            at = at._replace(base=start, off=at.off + at.base - start)
        self.out.append(access(ea, at, size, write, call, value)._replace(nth=nth))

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
                    if arg < WHERE - ARG:
                        return affine.opaque(root(self.f, ENTRY, ARG + arg))
            else:
                v = self.cell(ea, at)
        if v is not None:
            return v
        reg = hr.mreg2reg(*to) if to in self.real else WHERE
        return affine.opaque(root(ea, LOAD, reg if 0 <= reg < ARG else WHERE))

    def cell(self, ea: int, at):
        """What is at `at`, an address in the program, if its code says."""
        if at.frame or at.root or at.strides:
            return None
        return cells.fixed(ea, at.base + at.off & (1 << 8 * self.ptr) - 1)

    def spill(self, at, v, n: int, st: dict) -> None:
        """A value put in the stack, to be read back."""
        self.wrote(st, at, n, v)
        self.gives(v)
        if at is None or not at.frame or at.strides:
            return
        self.slots.update(range(at.off, at.off + n, 4))
        if v is not None and n == self.ptr:
            st["s", at.off] = v

    # ── calls ──

    def _call(self, i: tuple, st: dict):
        _, ea, to, helper, _, n = i
        if helper is not None:
            return self._helped(ea, helper, n, st)
        v = self.get(st, to)
        f = v.base + v.off if v is not None and v.base and not v.strides and not v.also else None
        if f is not None:
            if f in self.callees.probes:
                return None
            r = returns_pc(f) if self.abi.x86 and self.ptr == 4 else None
            if r is not None:
                self.put(st, (hr.reg2mreg(r), 4), affine.const(ea + 5))
                return None
            self.bulk(ea, f, st, n)
        for o in self.called(st, [self.argument(k, st, n) for k in range(len(self.abi.args))]):
            if o >= self.abi.first:  # an argument's own slot: it holds no argument from here on
                st["s", o] = affine.opaque(root(ea, LOAD, WHERE))
        for k in self.spoiled:
            st.pop(k, None)
        self.put(st, self.abi.ret_key, affine.opaque(root(ea, CALL, self.abi.ret)))
        return None

    def _helped(self, ea: int, helper: tuple, n: int, st: dict):
        """A helper's: what its pointers lead to, and a value of its own."""
        for at, size, reads, writes in helper:
            v = self.get(st, at)
            if reads:
                self.access(ea, v, size, False)
            if writes:
                self.access(ea, v, size, True)
                self.wrote(st, v, size)
        return affine.opaque(root(ea, LOAD, WHERE)) if helper and n == self.ptr else None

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


def _size(o, ptr: int) -> int:
    """An operand's size: a register's, a nested step's."""
    if o is None or isinstance(o, affine.Form):
        return ptr
    return o[1] if len(o) == 2 else o[5]


_DOES = {
    SYNC: Follow._synced,
    GONE: Follow._changed,
    hr.m_mov: Follow._moved,
    hr.m_ldx: Follow._load,
    hr.m_stx: Follow._store,
    hr.m_add: Follow._sum,
    hr.m_sub: Follow._sum,
    hr.m_xdu: Follow._extended,
    hr.m_xds: Follow._extended,
    hr.m_call: Follow._call,
    hr.m_push: Follow._push,
    hr.m_pop: Follow._pop,
    hr.m_mul: Follow._product,
    hr.m_shl: Follow._shift,
    hr.m_shr: Follow._shift,
    hr.m_sar: Follow._shift,
    hr.m_neg: Follow._negated,
    hr.m_bnot: Follow._negated,
    hr.m_and: Follow._both,
    hr.m_or: Follow._either,
    hr.m_low: Follow._low,
    hr.m_xor: Follow._xor,
}
