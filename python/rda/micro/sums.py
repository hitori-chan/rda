"""What arithmetic in microcode makes of two values (`affine.Form`), of `n`
bytes: of an address and a number, an address."""

from .. import affine, ida
from ..regflow import where
from .abi import Abi

_INDEX = affine.times(None, 1)  # a number, nothing more known of it
LOST = affine.opaque(affine.LOST)


def pointer(v) -> bool:
    return bool(v.base or v.frame or v.root)


class Sums:
    def __init__(self, abi: Abi):
        self.abi, self.ptr = abi, abi.ptr

    def small(self, v, size: int) -> bool:
        """Whether `size` bytes, fewer than a pointer's, hold the address."""
        return self.abi.small and size >= 4 and all(w.base and not (w.frame or w.root) for w in v.each())

    def narrow(self, v, size: int):
        """The low `size` bytes of a value."""
        if v is not None and v.also:
            return affine.lift(lambda x: self.narrow(x, size), v)
        if v is None or pointer(v):
            if v is None or size < 4:
                return None
            return v if self.small(v, size) else affine.low(v, where(abs(v.root)), size)
        if affine.is_const(v):
            return affine.const(affine.signed(v.off, 8 * size))
        return v if size >= 4 else affine.masked(v, (1 << 8 * size) - 1)

    def add(self, a, b, n: int):
        """`a + b`: a pointer and what isn't one, an index of it; two that may
        be pointers, the one with an offset of its own and an index."""
        if n != self.ptr:
            return affine.wrapped(affine.plus(a, b), 8 * n)
        if a is None or b is None:
            v = b if a is None else a
            if v is None:
                return None
            if affine.is_const(v) or not pointer(v):
                return affine.plus(LOST, v)  # an instruction's own offset (`[rax+rcx+8]`): `put` keeps no other
            return affine.plus(v, _INDEX)
        if not (pointer(a) and pointer(b)):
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
            return affine.plus(LOST, affine.const(-b.off))
        v = affine.less(a, b)
        return v if n == self.ptr else affine.wrapped(v, 8 * n)

    def extend(self, v, size: int, n: int, signed: bool):
        if affine.is_const(v):
            return v if signed else affine.const(v.off & ((1 << 8 * size) - 1))
        if v is not None and pointer(v):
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
            return affine.const(affine.signed(a.off & mask, 8 * n))
        if mask >> (8 * n - 1):  # one that clears low bits keeps an address
            low = -mask & ((1 << 8 * n) - 1)
            return (
                affine.STACK if a is not None and a.frame else affine.floored(a, low) if low & (low - 1) == 0 else None
            )
        top, low = 8 * n - mask.bit_length(), mask & -mask
        if 0 < top <= 3 and mask + low == 1 << mask.bit_length() and a is not None and not pointer(a):
            least, most = affine.span(a)
            if -(1 << 8 * n - top - 1) <= least < 0 and most < 1 << 8 * n - top - 1:
                return affine.floored(a, low)  # `and eax, 3FFFFFFCh`, `[eax*4]`: the scale shifts those bits out
        return affine.masked(a, mask)
