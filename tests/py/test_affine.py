"""Computed addresses and what they reach (python/rda/affine.py)."""

import random
import unittest

from load import module

affine = module("affine.py")
Form, plus, minus, times = affine.Form, affine.plus, affine.minus, affine.times
meet, reach, every, ANY = affine.meet, affine.reach, affine.reach_every, affine.ANY

TABLE = 0xFFFFFC00000C3368  # a firmware's engine records: 0x168 bytes each


class Forms(unittest.TestCase):
    def test_a_table_entry(self):
        # adrp; add @PAGEOFF; mov w21, #0x168; madd x9, x22, x21, x20; ldr [x9,#0x280]
        base = affine.symbol(affine.named(TABLE & ~0xFFF), TABLE & 0xFFF)
        self.assertEqual(base, Form(TABLE, 0))
        entry = plus(base, affine.product(None, affine.const(0x168)))
        self.assertEqual(plus(entry, affine.const(0x280)), Form(TABLE, 0x280, (0x168,)))

    def test_what_says_nothing(self):
        a = affine.named(TABLE)
        self.assertIsNone(plus(a, a))  # two addresses
        self.assertIsNone(times(a, 8))  # an address scaled
        self.assertIsNone(affine.product(None, None))  # two unknowns
        self.assertIsNone(plus(a, None))

    def test_three_indexes(self):
        cube = affine.named(TABLE)  # int cube[8][16][32]: the smaller two as one
        for stride in (4, 0x80, 0x800):
            cube = plus(cube, times(None, stride))
        self.assertEqual(cube, Form(TABLE, 0, (4, 0x800)))
        self.assertEqual(reach(TABLE, cube.strides, 4, TABLE + 0x884, 4, 64), ("hit", (33, 1)))
        self.assertEqual(reach(TABLE, cube.strides, 4, TABLE + 0x7FC, 4, 64), ("over", (511, 0)))
        sums = plus(plus(affine.opaque(7), times(None, 8)), times(None, 16))
        self.assertEqual(plus(plus(affine.opaque(7), plus(times(None, 8), times(None, 12))), times(None, 5)).root, 7)
        self.assertEqual(plus(sums, times(None, 24)).strides, (8, 24))

    def test_a_far_field_takes_no_time(self):
        self.assertIsNone(reach(0, (0x18, 0x30), 4, 0x70000005, 1, ANY))
        self.assertEqual(reach(0, (6, 0x20), 1, 0x70000006, 1, ANY)[0], "hit")

    def test_one_of_several(self):
        p = affine.opaque(7)
        a, b = plus(p, affine.const(0x10)), plus(p, affine.const(0x30))
        v = affine.join(a, b)
        self.assertEqual(v.each(), [a, b])
        self.assertEqual([w.off for w in plus(v, affine.const(4)).each()], [0x14, 0x34])
        self.assertEqual(affine.join(v, a), v)
        self.assertEqual(meet(v, a), meet(a, b))  # around a loop: a stride
        self.assertEqual(affine.join(a, None), None)
        self.assertFalse(affine.is_const(affine.join(affine.const(1), affine.const(9))))
        many = a
        for n in range(affine.MAX_ALSO + 2):
            many = affine.join(many, plus(p, affine.const(0x100 * n)))
        self.assertEqual(len(many.each()), 1)  # past MAX_ALSO, what they have in common
        self.assertEqual((many.root, many.strides), (7, (0x10,)))

    def test_all_bits(self):
        self.assertEqual(affine.either(None, -1), affine.const(-1))  # `last = -1`

    def test_a_few_bits(self):
        """Every way to keep the low bits of `i*4 - 0x20`, by brute force."""
        for size in (4, 8, 12):
            for by in (0, 2, 3):
                for sign in (False, True):
                    for x in (None, plus(times(None, 4), affine.const(-0x20)), times(None, 0x11), affine.const(-4)):
                        up = 32 - size
                        got = affine.shifted(times(x, 1 << up), up - by, 32, sign)
                        if got is None:
                            continue
                        for i in range(-300, 300, 7):
                            n = i if x is None else x.off + sum(s * i for s in x.strides)
                            v = affine.signed(n << up, 32) >> up - by if sign else (n << up & 0xFFFFFFFF) >> up - by
                            at = affine.reach(got.off, got.strides, 1, v, 1, 1 << 20, got.most, got.least)
                            self.assertIsNotNone(at, (size, by, sign, x, i, v, got))
        char = affine.shifted(times(plus(times(None, 1), affine.const(-8)), 1 << 24), 22, 32, True)
        self.assertEqual(char, Form(0, 0, (4,), most=(127,), least=(-128,)))

    def test_bits_kept_of_a_number(self):
        """`&`, a sign extension and a shift of numbers in steps, bounded and
        not: each value a processor makes is one the form has, and of a
        bounded number's few more."""
        i, few = times(None, 1), affine.masked(None, 15)
        char = affine.extended(None, 8)
        numbers = [(x, r) for x, r in ((i, range(0, 600, 7)), (few, range(16)), (char, range(-128, 128)))]
        ways = {
            "mask": lambda v, n: (affine.masked(v, n), lambda x: x & n),
            "floor": lambda v, n: (affine.floored(v, n + 1), lambda x: x & ~n) if n & (n + 1) == 0 else (None, None),
            "extend": lambda v, n: (affine.extended(v, 8), lambda x: affine.signed(x, 8)),
            "sar": lambda v, n: (affine.shifted(v, n % 7 + 1, 32, True), lambda x: affine.signed(x, 32) >> n % 7 + 1),
            "shr": lambda v, n: (affine.shifted(v, n % 7 + 1, 32, False), lambda x: (x & 0xFFFFFFFF) >> n % 7 + 1),
        }
        for way, f in ways.items():
            for x, r in numbers:
                for by in (1, 4, 6, 16, 0x30, -12):
                    for off in (0, 4, 5, 0x20, -64):
                        for n in (0xFF, 0x1F8, 3, 15, 0x50, 1, 2, 6):
                            got, true = f(plus(times(x, by), affine.const(off)), n)
                            if got is None:
                                continue
                            values = {true(k * by + off) for k in r}
                            least, most = affine.ranges(len(got.strides), got.most, got.least)
                            case = way, by, off, hex(n), got
                            for v in values:
                                self.assertTrue(
                                    affine.reach(got.off, got.strides, 1, v, 1, 1 << 40, most, least), (v, case)
                                )
                            if way == "floor" and x is not i:  # nothing below or above them
                                self.assertEqual(affine.span(got), (min(values), max(values)), case)
        self.assertEqual(affine.masked(times(i, 16), 0xFF), Form(0, 0, (16,), most=(15,)))
        self.assertEqual(affine.masked(plus(times(i, 16), affine.const(4)), 0xFF), Form(0, 4, (16,), most=(15,)))
        self.assertEqual(affine.floored(char, 16), Form(0, 0, (16,), most=(7,), least=(-8,)))
        self.assertEqual(affine.shifted(char, 2, 32, True), Form(0, 0, (1,), most=(31,), least=(-32,)))

    def test_numbers_by_random_expressions(self):
        """Operations one after another on two bytes: each value a processor
        makes is one the form has, as the number it is, below 0 too."""
        number, sign = affine.const, affine.signed
        byte = Form(0, 0, (1,), most=(255,))
        inputs = [(byte, lambda x, y: x), (byte, lambda x, y: y), (affine.extended(byte, 8), lambda x, y: sign(x, 8))]
        shift = lambda f, up, down: affine.shifted(times(f, 1 << up), down, 64, True)  # noqa: E731

        def made(r, depth):
            """A form, what computes its value, and the expression."""
            if not depth:
                n = r.randrange(3)
                return *inputs[n], ("x", "y", "(char)x")[n]
            f, g, s = made(r, depth - 1)
            h, j, t = made(r, r.randrange(depth))
            n, k = r.choice((1, 3, 4, 7, 12, 32, 100, 0xF8)), r.randrange(1, 6)
            return r.choice(
                (
                    (plus(f, h), lambda x, y: g(x, y) + j(x, y), f"({s} + {t})"),
                    (minus(f, h), lambda x, y: g(x, y) - j(x, y), f"({s} - {t})"),
                    (affine.join(f, h), lambda x, y: (g if x > y else j)(x, y), f"(x > y ? {s} : {t})"),
                    (minus(number(n), f), lambda x, y: n - g(x, y), f"({n} - {s})"),
                    (times(f, n), lambda x, y: g(x, y) * n, f"({s} * {n})"),
                    (affine.masked(f, n), lambda x, y: g(x, y) & n, f"({s} & {n})"),
                    (affine.floored(f, 1 << k), lambda x, y: g(x, y) & -1 << k, f"({s} & {-1 << k})"),
                    (affine.either(f, n), lambda x, y: g(x, y) | n, f"({s} | {n})"),
                    (affine.either(f, -n), lambda x, y: g(x, y) | -n, f"({s} | {-n})"),
                    (affine.shifted(f, k, 32, True), lambda x, y: g(x, y) >> k, f"({s} >> {k})"),
                    (affine.extended(f, 8), lambda x, y: sign(g(x, y), 8), f"(char){s}"),
                    (shift(f, 48, 48 - k), lambda x, y: sign(g(x, y), 16) << k, f"((short){s} << {k})"),
                )
            )

        r = random.Random(1)
        for _ in range(700):
            f, g, s = made(r, r.randrange(1, 5))
            for x, y in ((0, 0), (1, 255), (127, 128), (128, 3), (200, 15), (255, 64)):
                v = g(x, y)
                if abs(v) >> 31:
                    break  # past 32 bits: no index
                ranges = lambda w: affine.ranges(len(w.strides), w.most, w.least)[::-1]  # noqa: E731
                has = any(affine.reach(w.off, w.strides, 1, v, 1, affine.ANY, *ranges(w)) for w in f.each())
                self.assertTrue(has, (s, x, y, v, f))

    def test_values_of_one_choice(self):
        """`x*8 - x`, x one of three numbers: 7 of each."""
        x = affine.join(affine.join(affine.const(0), affine.const(1)), affine.const(3))
        off = lambda v: sorted({w.off for w in v.each()})  # noqa: E731
        self.assertEqual(minus(times(x, 8), x), Form(0, -3, (1,), begins=True))  # each with each: 9 numbers
        x = x._replace(alt=(0x40, 1))  # regflow.made's
        self.assertEqual(off(minus(times(x, 8), x)), [0, 7, 21])
        self.assertEqual(off(plus(plus(x, affine.const(1)), affine.named(8))), [1, 2, 4])
        self.assertEqual(minus(x, x), affine.const(0))
        other = affine.join(affine.const(0), affine.const(2))._replace(alt=(0x44, 1))
        self.assertEqual(off(plus(x, other)), [0, 1, 2, 3, 5])

    def test_steps_in_any_order(self):
        p = affine.opaque(7)
        for steps, start, least, most in (
            (range(0, 0x90, 0x10), 0, (), ()),
            (range(0x80, -1, -0x10), 0x80, (-ANY,), (0,)),  # down from there
            ((0x80, 0x30, 0, 0x50, 0x10), 0x80, (-ANY,), (0,)),
            ((0x30, 0x20, 0x50, 0x10), 0x30, (-ANY,), ()),  # either way
        ):
            v = None
            for n in steps:
                w = plus(p, affine.const(n))
                v = w if v is None else meet(v, w)
            self.assertEqual((v.root, v.off, v.strides, v.least, v.most), (7, start, (0x10,), least, most))
            self.assertTrue(v.begins)
        # two steps nothing has in common stay two
        self.assertEqual(meet(meet(p, plus(p, affine.const(8))), plus(p, affine.const(12))).strides, (8, 12))

    def test_two_pointers_one_offset(self):
        a, b = plus(affine.opaque(7), affine.const(8)), plus(affine.opaque(9), affine.const(8))
        v = affine.join(a, b)
        self.assertEqual((v.off, v.also), (8, ()))

    def test_null_is_no_pointer(self):
        p = affine.opaque(7)
        q = plus(p, affine.const(0x280))
        either = q._replace(number=True)
        self.assertEqual((meet(q, affine.const(0)), meet(either, q)), (either, either))
        self.assertEqual(meet(affine.const(0), affine.named(TABLE)), affine.named(TABLE))
        trap = plus(affine.opaque(affine.TRAP), affine.const(8))
        self.assertEqual((meet(q, trap), meet(trap, q)), (q, q))
        self.assertEqual(meet(plus(times(None, 1), affine.const(1)), q), either)  # nor is a counter
        held = affine.opaque(affine.LOST - 5)  # what the caller had there
        self.assertEqual((meet(q, held), meet(held, q), meet(trap, held)), (q, q, held))
        self.assertIsNone(meet(affine.opaque(8), q))
        self.assertEqual(meet(affine.const(0), affine.const(4)), Form(0, 0, (4,), begins=True))  # a counter's start

    def test_or_adds_bits_the_value_lacks(self):
        k = times(None, 0x40)
        self.assertEqual(affine.either(k, 0x20), Form(0, 0x20, (0x40,)))
        self.assertEqual(affine.either(k, 0x40), k._replace(off=0x40))  # one element on, and further
        self.assertEqual(affine.either(times(None, 0x20), 0x80), Form(0, 0x80, (0x20,)))  # `(i | 4) * 0x20`
        self.assertEqual(affine.either(plus(k, affine.const(8)), 8), Form(0, 8, (8,)))
        self.assertEqual(affine.either(times(None, 96), 72), Form(0, 72, (8,)))  # 96 | 72 is 104
        self.assertIsNone(affine.either(affine.opaque(7), 1))  # a pointer tagged
        self.assertEqual(affine.either(affine.const(9), 3), affine.const(11))

    def test_meet_widens_a_walk(self):
        start, step = Form(TABLE, 0x8), Form(TABLE, 0x8 + 0x168)
        walk = meet(start, step)
        self.assertEqual(walk, Form(TABLE, 0x8, (0x168,), begins=True))
        self.assertEqual(meet(start, plus(walk, affine.const(0x168))), walk)  # stable
        self.assertIsNone(meet(Form(TABLE, 0), Form(TABLE + 8, 0)))  # other symbols
        self.assertEqual(meet(affine.const(0), affine.const(1)), Form(0, 0, (1,), begins=True))  # a counter
        last = meet(affine.const(0xFFFFFFFF), affine.const(0))  # from -1, as 32 bits have it
        self.assertEqual(plus(last, affine.const(1)), Form(0, 0, (1,), begins=True))
        self.assertEqual(meet(affine.const(0xFFFFFFFF), last), last)
        either = affine.join(times(None, 1), affine.const(0xFFFFFFFF))  # `found ? i : -1`
        self.assertEqual((either.off, either.strides, either.least), (-1, (1,), ()))
        self.assertIsNone(meet(Form(0, 0, frame=True), Form(0, 0)))
        turn = affine.join(affine.const(0), affine.const(-1 << 32))  # `i << 32`, one less: no number of 32 bits
        self.assertEqual([v.off for v in turn.each()], [0, -1 << 32])

    def test_a_bound(self):
        a = affine.named(TABLE)
        three = affine.masked(None, 3)  # `i & 3`
        self.assertEqual(plus(a, times(three, 4)), Form(TABLE, 0, (4,), most=(3,)))
        self.assertEqual(affine.masked(None, 0x38), Form(0, 0, (8,), most=(7,)))
        self.assertEqual(affine.masked(affine.const(0x1234), 0xFF), affine.const(0x34))
        self.assertEqual(affine.masked(three, 0xFF), three)  # it keeps every bit
        self.assertEqual(affine.masked(times(three, 4), 7), Form(0, 0, (4,), most=(1,)))
        both = plus(times(three, 8), times(affine.masked(None, 1), 8))
        self.assertEqual(both, Form(0, 0, (8,), most=(4,)))  # 8*(i & 3) + 8*(j & 1)
        self.assertEqual(times(three, -8), Form(0, 0, (8,), most=(0,), least=(-3,)))  # counting down
        self.assertEqual(affine.masked(plus(times(three, -1), affine.const(3)), 0xFF).least, (-3,))
        self.assertEqual(affine.masked(times(three, -1), 0xFF), affine.masked(None, 0xFF))  # -1 is 0xff
        self.assertEqual(affine.symbol(plus(affine.named(TABLE & ~0xFFF), three), TABLE & 0xFFF).most, (3,))

    def test_a_step_past_a_bound(self):
        """for (i…) t[i].arr[j & 3]: two indexes, not one of any word."""
        first = Form(TABLE, 4, (4,), most=(3,))
        walk = meet(first, plus(first, affine.const(0x14)))
        self.assertEqual((walk.off, walk.strides, walk.most), (4, (4, 0x14), (3, ANY)))
        self.assertEqual(meet(first, plus(walk, affine.const(0x14))), walk)

    def test_a_bound_on_two_ways(self):
        a, three = affine.named(TABLE), affine.masked(None, 3)
        x = plus(a, times(three, 8))
        self.assertEqual(meet(x, x), x)
        # `p += n & 3` in a loop: the way in has no index, the way back a larger one each time
        self.assertEqual(meet(a, x), Form(TABLE, 0, (8,), begins=True))
        self.assertEqual(meet(meet(a, x), plus(x, times(three, 8))), Form(TABLE, 0, (8,), begins=True))
        self.assertEqual(meet(x, plus(x, affine.const(8))), Form(TABLE, 0, (8,)))  # a walk from there
        self.assertEqual(meet(x, plus(a, times(affine.masked(None, 7), 8))), Form(TABLE, 0, (8,)))

    def test_more_indexes_than_two(self):
        # grid[r][(y & 3) * 3 + (x & 3)]: the bounded ones are one
        a, three = affine.named(TABLE), affine.masked(None, 3)
        row = plus(a, times(None, 0x40))
        inner = plus(times(three, 12), times(three, 4))
        self.assertEqual(plus(row, inner), Form(TABLE, 0, (4, 0x40), most=(12, affine.ANY)))
        # grid[r][c * 3 + (x & 3)]: with one that has no bound, none
        self.assertEqual(plus(row, plus(times(None, 12), times(three, 4))), Form(TABLE, 0, (4, 0x40)))

    def test_an_index_less_something(self):
        # table[(c & 0xff) - 65]: from its first element on
        settled = affine.settled
        self.assertEqual(settled(-0x104, (4,), (255,)), (0, (190,), ()))
        self.assertEqual(settled(-6, (4,), (2,)), (2, (0,), ()))
        self.assertEqual(settled(-6, (4,), ()), (2, (), ()))
        self.assertEqual(settled(8, (4,), (3,)), (8, (3,), ()))
        self.assertEqual(settled(-8, (4,), (1,)), (-8, (1,), ()))  # it never gets there
        self.assertEqual(settled(-8, (4,), (0,), (-ANY,)), (-8, (0,), (-ANY,)))  # `table[-2 - i]`
        self.assertEqual(settled(-0x44, (4, 0x40), ()), (0, (), ()))  # grid[r - 1][c - 1]
        # grid[r - 1][c & 3].b: that one reaches each `b`, whatever bounds `c`
        at, most, least = settled(-0x3C, (0x10, 0x40), (3, ANY))
        for row in range(3):
            for c in range(4):
                b = TABLE + 0x40 * row + 0x10 * c + 4
                self.assertEqual(reach(TABLE + at, (0x10, 0x40), 4, b, 4, 3, most, least), ("hit", (c, row)))
        self.assertEqual(reach(TABLE + at, (0x10, 0x40), 4, TABLE + 0x144, 4, 3, most, least), ("over", (0, 5)))


class Reach(unittest.TestCase):
    def test_a_bounded_index(self):
        # u32 table[4], then a pointer: `table[i & 3]` never reads it
        four = (TABLE, (4,), 4)
        self.assertEqual(reach(*four, TABLE + 0xC, 4, 64, (3,)), ("hit", (3,)))
        self.assertIsNone(reach(*four, TABLE + 0x10, 8, 64, (3,)))
        self.assertEqual(reach(*four, TABLE + 0x10, 8, 64), ("hit", (4,)))
        self.assertIsNone(reach(TABLE, (4, 0x20), 4, TABLE + 0x30, 4, 64, (3, 1)))
        self.assertEqual(reach(TABLE, (4, 0x20), 4, TABLE + 0x2C, 4, 64, (3, 1)), ("hit", (3, 1)))
        # a field of every element: only the elements it gets to
        self.assertIsNone(every(TABLE, (0x10,), 4, TABLE + 0x80, 4, 0x10, 64, (7,)))
        self.assertEqual(every(TABLE, (0x10,), 4, TABLE + 0x70, 4, 0x10, 64, (7,)), ("hit", None))

    def test_an_address(self):
        hit = reach(TABLE + 0x280, (0x168,), 8, TABLE + 0x3E8, 8, 64)
        self.assertEqual(hit, ("hit", (1,)))
        self.assertIsNone(reach(TABLE + 0x278, (0x168,), 2, TABLE + 0x3E8, 8, 64))  # another field
        self.assertEqual(reach(TABLE + 0x3E4, (), 8, TABLE + 0x3E8, 8, 64), ("hit", None))  # overlaps
        self.assertIsNone(reach(TABLE + 0x3E0, (), 8, TABLE + 0x3E8, 8, 64))
        # a table of qwords from 0x38: entry 118, past the cap
        self.assertEqual(reach(TABLE + 0x38, (8,), 8, TABLE + 0x3E8, 8, 64), ("over", (118,)))
        self.assertIsNone(reach(TABLE + 0x400, (8,), 8, TABLE + 0x3E8, 8, 64))  # starts past it
        self.assertEqual(reach(TABLE, (8, 0x200), 1, TABLE + 0x410, 1, 64), ("hit", (2, 2)))

    def test_down(self):
        # for (p = recs + 16; p != recs;) (--p)->b
        down = (TABLE + 0xF4, (0x10,), 4)
        way = {"most": (0,), "least": (-ANY,)}
        self.assertEqual(reach(*down, TABLE + 0x14, 4, 64, **way), ("hit", (-14,)))
        self.assertIsNone(reach(*down, TABLE + 0x104, 4, 64, **way))  # what lies behind
        self.assertEqual(reach(*down, TABLE - 0x40C, 4, 64, **way), ("over", (-80,)))
        self.assertEqual(every(*down, TABLE + 4, 4, 0x10, 64, **way), ("hit", None))
        self.assertIsNone(every(*down, TABLE + 0x104, 4, 0x10, 64, **way))

    def test_a_field_of_every_element(self):
        field = (TABLE + 0x280, 8, 0x168)  # qword_C3368[0x2D*$k + 0x50]
        self.assertEqual(every(TABLE + 0x280, (0x168,), 8, *field, 64), ("hit", None))
        self.assertEqual(every(TABLE + 0x3E8, (), 8, *field, 64), ("hit", (1,)))  # element 1's
        self.assertEqual(every(TABLE + 0x3EC, (), 4, *field, 64), ("hit", (1,)))  # its upper half
        self.assertIsNone(every(TABLE + 0x3F0, (), 8, *field, 64))  # the next field
        self.assertIsNone(every(TABLE + 0x278, (0x168,), 2, *field, 64))
        self.assertEqual(every(TABLE + 0x38, (8,), 8, *field, 64), ("view", None))  # a table of another stride
        self.assertEqual(every(TABLE + 0x280, (0x2D0,), 8, *field, 64), ("hit", None))  # every other
        self.assertEqual(every(TABLE + 0x280 + 0x168 * 70, (), 8, *field, 64), ("over", (70,)))
        self.assertIsNone(every(TABLE + 0x270, (), 8, *field, 64))  # before element 0's

    def test_an_array_in_every_element(self):
        # struct { u32 id, arr[4]; } t[16]: `t[i].arr[j]`
        inner = (TABLE + 4, (4, 0x14), 4)
        for field, want in ((0, None), (4, "hit"), (8, "hit"), (0x10, "hit")):  # not the next's `id`
            got = every(*inner, TABLE + field, 4, 0x14, 64, field=field)
            self.assertEqual(got and got[0], want, field)
        self.assertIsNone(every(*inner, TABLE + 0x10, 4, 0x14, 64, (1, ANY), field=0x10))  # arr[j & 1]
        self.assertEqual(every(TABLE + 0x2C, (4,), 4, TABLE + 0x10, 4, 0x14, 64, (3,), field=0x10), ("hit", (2,)))
        self.assertEqual(every(TABLE, (4,), 4, TABLE + 8, 4, 0x14, 64, field=8), ("view", None))  # its words
        self.assertIsNone(every(TABLE, (4,), 2, TABLE + 0xA, 2, 0x14, 64, field=0xA))  # the half they leave

    def test_against_each_index(self):
        """What the arithmetic says, by trying every index there is."""
        rnd = random.Random(1)
        for _ in range(6000):
            n = rnd.choice((0, 1, 1, 2, 2))
            strides = tuple(sorted(rnd.sample((1, 2, 3, 4, 6, 8, 12, 16, 20, 24, 40), n)))
            of = [(-rnd.choice((0, 0, 2, 5)), rnd.choice((0, 3, 9))) for _ in strides]
            most, least = affine.bounds(of) if of else ((), ())
            at, size, target, width = (
                rnd.randrange(-90, 90),
                rnd.choice((1, 2, 4, 8)),
                rnd.randrange(90),
                rnd.choice((1, 4, 8)),
            )
            places = {(): at}
            for s, (lo, hi) in zip(strides, of, strict=True):
                places = {(*k, i): a + s * i for k, a in places.items() for i in range(lo, hi + 1)}
            here = {k for k, a in places.items() if a < target + width and target < a + size}
            what = (at, strides, size, target, width, most, least)
            got = reach(at, strides, size, target, width, ANY, most, least)
            self.assertEqual(got is not None, bool(here), what)
            if got and strides:
                self.assertIn(got[1], here, what)
            period, width = rnd.choice((8, 12, 20, 24)), rnd.choice((1, 4))
            got = every(at, strides, size, target, width, period, ANY, most, least, target % period)
            tab = [target + period * j for j in range(60)]
            touched = {j for a in places.values() for j, t in enumerate(tab) if a < t + width and t < a + size}
            if got is None:  # an index in a record's array stays in the record
                inner = len(strides) == 2 and sum(s % period > 0 for s in strides) == 1
                self.assertTrue(not touched or inner, (what, period))
            elif got[0] == "hit":
                self.assertTrue(touched if got[1] is None else got[1][0] in touched, (what, period, got))

    def test_the_way_of_a_step(self):
        """A loop's values, each turn's in what the pass says of all."""
        rnd = random.Random(2)
        for _ in range(700):
            start, steps = rnd.randrange(-20, 20), rnd.sample((-24, -8, -6, 1, 4, 8, 12, 24), rnd.choice((1, 1, 2)))
            v = affine.const(start)
            for _ in range(6):  # as regflow.run: the way in, then each way back
                w = affine.const(start)
                for d in steps:
                    w = w and meet(w, v and plus(v, affine.const(d)))
                if w == v:
                    break
                v = w
            self.assertEqual(w, v, (start, steps))
            at = start
            for _ in range(8):
                got = reach(v.off, v.strides, 1, at, 1, ANY, v.most, v.least)
                self.assertIsNotNone(got, (start, steps, at, v))
                at += rnd.choice(steps)
            if len(steps) == 1:
                self.assertIsNone(reach(v.off, v.strides, 1, start - steps[0], 1, ANY, v.most, v.least))


class Roots(unittest.TestCase):
    def test_a_pointer_the_code_got(self):
        p = affine.opaque(7)  # an argument, a value loaded, a call's result
        self.assertFalse(affine.is_const(p) or affine.is_address(p))
        field = plus(p, affine.const(0x280))
        self.assertEqual(field, Form(0, 0x280, (), False, 7))
        self.assertEqual(plus(field, times(None, 8)), Form(0, 0x280, (8,), False, 7))  # an array in it
        self.assertIsNone(plus(p, affine.opaque(8)))  # two pointers
        self.assertIsNone(plus(p, affine.named(TABLE)))
        self.assertEqual(meet(field, plus(affine.opaque(8), affine.const(0x280))), Form(0, 0x280, (), False, -1))
        self.assertIsNone(meet(p, plus(affine.opaque(8), affine.const(8))))  # two pointers, two offsets
        self.assertEqual(meet(field, plus(field, affine.const(0x38)))[:5], (0, 0x280, (0x38,), False, 7))  # a walk

    def test_an_unknown_added_to_itself(self):
        """A record's size as compilers multiply by it: `(i + i*2) * 8`."""
        n, table = affine.opaque(7), affine.named(TABLE)
        thrice = plus(n, times(n, 2))
        self.assertEqual(thrice, Form(0, 0, (3,), who=(7,)))  # an index, no pointer
        self.assertEqual(plus(table, times(thrice, 8)).strides, (24,))
        self.assertEqual(minus(times(n, 8), n).strides, (7,))
        self.assertEqual(plus(n, n).strides, (2,))
        self.assertEqual(minus(n, n), affine.const(0))
        less = minus(times(n, 4), times(n, 32))  # `i*128 + (i*4 - i*32)`: down
        self.assertEqual((less.least, less.most), ((-ANY,), (0,)))
        self.assertEqual(less.strides, (28,))
        self.assertEqual(plus(times(n, 128), less).strides, (100,))
        self.assertEqual(minus(less, times(n, 2)).strides, (30,))
        fields = plus(plus(thrice, affine.const(1)), times(plus(thrice, affine.const(1)), 4))
        self.assertEqual((fields.off, fields.strides), (5, (15,)))
        i = Form(0, 0, (1,), most=(9,), who=("i",))  # any other unknown, by its name
        self.assertEqual(plus(i, times(i, 2)), Form(0, 0, (3,), most=(9,), who=("i",)))
        # two that aren't the same, or may not be: two strides, or what they have in common
        self.assertEqual(plus(i, times(Form(0, 0, (1,), who=("j",)), 2)).strides, (1, 2))
        self.assertEqual(plus(times(None, 1), times(None, 2)).strides, (1, 2))
        self.assertEqual(
            affine.nameless(minus(times(n, 8), affine.opaque(8))), Form(0, 0, (1, 8), most=(0, ANY), least=(-ANY, 0))
        )
        self.assertEqual(meet(i, i._replace(who=("j",))).who, ())

    def test_a_number_loaded_is_an_index(self):
        n = affine.opaque(7)
        self.assertEqual(times(n, 0x168), Form(0, 0, (0x168,), who=(7,)))
        self.assertEqual(times(plus(n, affine.const(1)), 8), Form(0, 8, (8,), who=(7,)))
        self.assertEqual(times(n, 0), affine.const(0))
        entry = plus(affine.named(TABLE), affine.product(n, affine.const(0x168)))
        self.assertEqual(entry, Form(TABLE, 0, (0x168,), who=(7,)))
        again = meet(affine.const(0), plus(n, affine.const(1)))  # `i + 1 == n ? 0 : i + 1`
        self.assertEqual(times(plus(again, affine.const(2)), 8)[:3], (0, 0, (8,)))
        n = again._replace(number=(0x40, 1))  # told apart by where the two met (regflow.made)
        self.assertEqual(plus(n, times(n, 2))[:3], (0, 0, (3,)))  # not from 1 on: `recs[j].b`
        self.assertEqual(plus(times(n, 2), n)[:3], (0, 0, (3,)))
        self.assertEqual(minus(times(n, 8), n)[:3], (0, 0, (7,)))
        self.assertEqual(plus(times(affine.opaque(7), 2), n).strides, (1, 2))  # `i*2 + (i + 1 or 0)`: not one

    def test_an_index_counted_down(self):
        i, table = affine.opaque(7), affine.named(TABLE)
        down = {"most": (0,), "least": (-ANY,)}
        back = minus(plus(table, affine.const(0x3C)), times(i, 8))  # `&g[7].b - i*8`
        self.assertEqual(affine.nameless(back), Form(TABLE, 0x3C, (8,), **down))
        self.assertEqual(plus(back, times(i, 8)), plus(table, affine.const(0x3C)))
        rows = plus(minus(table, times(i, 0x80)), times(i, 0x20))  # `g - i*0x80 + i*0x20`
        self.assertEqual(affine.nameless(rows), Form(TABLE, 0, (0x60,), **down))
        self.assertEqual(affine.nameless(minus(affine.opaque(8), times(i, 8))), Form(0, 0, (8,), root=8, **down))
        left = minus(affine.const(7), i)  # `7 - i`, by 0x1c in steps: `(j + j*8) * 3 + j`
        self.assertEqual(plus(times(plus(left, times(left, 8)), 3), left), times(left, 28))
        self.assertEqual(affine.nameless(plus(table, times(left, 28))), Form(TABLE, 7 * 28, (28,), **down))
        bit = Form(0, 0, (1,), most=(1,), who=(7,))  # one that is bounded: `4 - (c == 0)`
        self.assertEqual(affine.nameless(minus(affine.const(4), bit)), Form(0, 4, (1,), most=(0,), least=(-1,)))
        self.assertIsNone(minus(affine.opaque(8), i))  # one pointer less another: a number
        self.assertIsNone(minus(table, None))
        self.assertEqual(affine.less(plus(table, affine.const(5)), None), Form(TABLE, 5, (1,), **down))
        self.assertIsNone(minus(Form(0, 0x40, (), True), times(i, 8)))  # the stack's: made room
        ways = meet(back, plus(back, affine.const(0x40)))  # counted from another place
        self.assertEqual((ways.off, ways.strides, ways.least, ways.most), (0x3C, (8,), (-ANY,), ()))
        self.assertFalse(ways.begins)
        both = plus(minus(table, times(None, 8)), times(None, 8))  # `g[i - j]`
        self.assertEqual(both, Form(TABLE, 0, (8,), least=(-ANY,)))

    def test_a_value_from_an_earlier_turn(self):
        now, before = affine.opaque(7), affine.opaque(7 | affine.OLDER)
        self.assertIsNone(minus(now, before))  # `cur - prev`: any number
        self.assertIsNone(plus(now, before))
        self.assertIsNone(minus(before, before))  # nor are two of them one
        self.assertEqual(plus(before, affine.const(8)).off, 8)
        self.assertEqual(meet(now, before).root, affine.MERGED)
