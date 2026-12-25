"""The pass over a function's blocks (python/rda/regflow.py)."""

import unittest

from load import module

regflow = module("regflow.py")
affine = regflow.affine
Form, const, opaque = affine.Form, affine.const, affine.opaque

SP, P, Q = "sp", "p", "q"
POINTER = opaque(5)


class Reader(regflow.Reader):
    """`set K V`, `add K N`, `drop K`, `call`, `use K N`: an access at `K +
    N`; `index K EA`: a number unknown but for where it is made; `copy K
    J`; `sum K (A, B)`: `A + B*2`; `less K (A, B)`: `A - B`; `store K N`:
    `N` bytes at `K`; `load K OFF`: the slot at OFF."""

    def __init__(self):
        super().__init__(0, 8, SP)

    def variables(self):
        return [(0x30, 0x10), (0x18, 0x10), (0x40, 0x10)]

    def forget(self, st, k):
        st.pop(k, None)

    def at(self, i):
        return i[2] if i[0] == "index" else i[3] if i[0] == "set" and len(i) > 3 else id(i)

    def calls(self, i):
        return i[0] == "call"

    def jumps(self, i):
        return i[0] == "jump"

    def step(self, i, st, out):
        step(self, i, st, out)


def step(r, i, st, out):
    op, k, v = (*i, None, None)[:3]
    if op == "set":
        st[k] = v
    elif op == "add":
        v = affine.plus(st.get(k), const(v))
        if v is None:
            st.pop(k, None)
        else:
            st[k] = v
    elif op == "drop":
        st.pop(k, None)
    elif op == "index":
        st[k] = regflow.made(affine.times(None, 1), v, k)
    elif op == "copy":
        st[k] = st[v]
    elif op == "sum":
        st[k] = affine.plus(st[v[0]], affine.times(st[v[1]], 2))
    elif op == "less":
        st[k] = affine.minus(st[v[0]], st[v[1]])
    elif op == "give":
        r.gives(frame(v))
    elif op == "call":
        r.called(st, [st[k]] if k else [])
    elif op == "store":
        r.wrote(st, k, v)
    elif op == "load":
        st.pop(k, None)
        if ("s", v) in st:
            st[k] = st["s", v]
    elif op == "use":
        v = affine.plus(st.get(k) or opaque(affine.LOST), const(v))
        out.append(regflow.access(0, v, 0, False, value=v))


def frame(off, *strides):
    return Form(0, off, strides, True)


def run(succs, code, start=None):
    found = regflow.run(Reader(), 0, succs, code, {SP: frame(0), P: POINTER} | (start or {}))
    return {b: [a.value for a in accs] for b, accs in found.items()}


class Blocks(unittest.TestCase):
    def test_either_of_two(self):
        # p += c ? 0x10 : 0x30; *p
        code = {0: [], 1: [("add", P, 0x10)], 2: [("add", P, 0x30)], 3: [("use", P, 4)]}
        (at,) = run({0: [1, 2], 1: [3], 2: [3], 3: []}, code)[3]
        self.assertEqual({v.off for v in at.each()}, {0x14, 0x34})

    def test_a_value_or_a_number(self):
        """`m = v > 2 ? 2 : v`: `m*3` is of one unknown, `v + m*2` of two."""
        code = {
            0: [("set", "v", opaque(9)), ("copy", "m", "v")],
            1: [("set", "m", const(2))],
            2: [("sum", "r", ("m", "m")), ("sum", "s", ("v", "m")), ("use", "r", 0), ("use", "s", 0)],
        }
        same, two = run({0: [1, 2], 1: [2], 2: []}, code)[2]
        self.assertEqual((same.strides, two.strides), ((3,), (2,)))
        self.assertEqual(two.root, 9)

    def test_a_loop_steps(self):
        # for (; ; p += 0x20) *(p + 8)
        (at,) = run({0: [1], 1: [2], 2: [1]}, {0: [], 1: [("use", P, 8)], 2: [("add", P, 0x20)]})[1]
        self.assertEqual((at.root, at.off, at.strides, at.least, at.also), (5, 8, (0x20,), (), ()))
        (at,) = run({0: [1], 1: [2], 2: [1]}, {0: [], 1: [("use", P, 8)], 2: [("add", P, -0x20)]})[1]
        self.assertEqual((at.off, at.strides, at.least, at.most), (8, (0x20,), (-affine.ANY,), (0,)))

    def test_an_index_of_another_turn(self):
        """What makes an index makes another when it runs again: the one a
        loop keeps from the turn before is no part of it."""
        load = ("index", Q, 0x40)
        body = [
            ("copy", "old", Q),
            load,
            ("sum", "r", (Q, Q)),
            ("sum", "s", (Q, "old")),
            ("use", "r", 0),
            ("use", "s", 0),
        ]
        same, other = run({0: [1], 1: [1]}, {0: [load], 1: body})[1]
        self.assertEqual(same.strides, (3,))
        self.assertEqual(other.strides, (1, 2))

    def test_a_value_of_another_turn(self):
        """`cur = *q; use(cur - prev); prev = cur`: not one value less itself."""
        load = ("set", Q, opaque(regflow.root(0x40, regflow.LOAD, 1)), 0x40)
        body = [load, ("less", "d", (Q, "prev")), ("use", "d", 0), ("use", "prev", 8), ("copy", "prev", Q)]
        d, prev = run({0: [1], 1: [1]}, {0: [("set", "prev", opaque(9))], 1: body})[1]
        self.assertEqual(d.root, affine.LOST)
        self.assertEqual((prev.root, prev.off), (affine.MERGED, 8))

    def test_an_older_value_has_its_name(self):
        r = regflow.root(0x40, regflow.LOAD, 1)
        load = ("set", Q, opaque(r), 0x40)
        body = [("copy", "prev", Q), load, ("use", "prev", 8)]
        found = regflow.run(Reader(), 0, {0: [1], 1: [1]}, {0: [load], 1: body}, {SP: frame(0)})
        self.assertEqual(found[1][0].root, r)  # what is said of it: where it was loaded

    def slot(self, *code, stored=2):
        """What is left of the number at 0x20 in the stack after `code`."""
        start = {("s", 0x20): const(stored), "a": frame(0x20), "b": frame(0x40), "e": frame(0x10, 8)}
        (v,) = run({0: []}, {0: [*code, ("load", "r", 0x20), ("use", "r", 0)]}, start)[0]
        return None if v.root == affine.LOST else v.off

    def test_what_a_call_changes(self):
        self.assertEqual(self.slot(("call",)), 2)
        self.assertIsNone(self.slot(("call", "a")))
        self.assertEqual(self.slot(("call", "b")), 2)  # below what it is given
        self.assertIsNone(self.slot(("give", None, 0x20), ("call",)))  # a closure has its address
        self.assertIsNone(self.slot(("give", None, 0x18), ("call",)))  # the same variable
        self.assertEqual(self.slot(("give", None, 0x30), ("call",)), 2)
        self.assertEqual(self.slot(("call",), ("give", None, 0x20)), 2)

    def test_a_pointer_a_call_may_change(self):
        """`p = q + 0x10; c = {&p}; put(&c); *p`: whatever `put` left there."""
        start = {("s", 0x20): affine.plus(POINTER, const(0x10))}
        read = [("load", "r", 0x20), ("use", "r", 0x40)]
        given = ("give", None, 0x20)
        for code, off in (([("call",)], 0x50), ([given, ("call",)], 0x40), ([("give", None, 0x40), ("call",)], 0x50)):
            (v,) = run({0: []}, {0: code + read}, start)[0]
            self.assertEqual((v.off, v.root == affine.LOST), (off, off == 0x40))

    def test_what_a_store_changes(self):
        for at, n, left in (
            (frame(0x20), 1, None),
            (frame(0x27), 1, None),  # one byte of it
            (frame(0x18), 16, None),
            (frame(0x18), 8, 2),
            (frame(0x10, 8), 8, None),  # by an index
            (Form(0, 0x10, (8,), True, most=(1,)), 8, 2),  # one that doesn't reach it
            (POINTER, 8, 2),
            (opaque(regflow.root(0x40, regflow.LOAD, 1)), 8, 2),
        ):
            self.assertEqual(self.slot(("store", at, n)), left, (at, n))
        # through a pointer that may be to it
        given = ("give", None, 0x20)
        self.assertIsNone(self.slot(given, ("store", opaque(regflow.root(0x40, regflow.LOAD, 1)), 8)))
        self.assertEqual(self.slot(given, ("store", POINTER, 8)), 2)  # an argument isn't

    def test_an_address_given_on_one_way(self):
        """Made in a loop after the call: the next turn's call has it."""
        start = {("s", 0x20): const(2)}
        keep = [("load", "r", 0x20), ("use", "r", 0)]
        code = {0: [], 1: [("call",), *keep], 2: [("give", None, 0x20)], 3: []}
        (v,) = run({0: [1], 1: [2, 3], 2: [1], 3: []}, code, start)[1]
        self.assertEqual(v.root, affine.LOST)
        (v,) = run({0: [1], 1: [3], 3: []}, code, start)[1]
        self.assertEqual(v.off, 2)

    def test_a_jump_nothing_resolves(self):
        """Its cases have no way in, and what holds there: not only what
        held at the calls."""
        code = {0: [("call",), ("set", Q, const(0x40)), ("set", SP, frame(-8)), ("jump",)], 1: [("use", Q, 4)]}
        (v,) = run({0: [], 1: []}, code, {Q: opaque(7)})[1]
        self.assertEqual((v.root, v.off), (affine.LOST, 4))
        code[0][2] = ("set", SP, frame(0))  # another function's call in the place of this one
        (v,) = run({0: [], 1: []}, code, {Q: opaque(7)})[1]
        self.assertEqual((v.root, v.off), (7, 4))

    def test_no_way_in(self):
        """An exception's handler: a call leads there, whichever it is."""
        code = {
            0: [("set", Q, opaque(7)), ("call",), ("set", Q, opaque(8)), ("call",)],
            1: [("use", P, 0x18), ("use", Q, 0x20)],
        }
        p, q = run({0: [], 1: []}, code)[1]
        self.assertEqual((p.root, p.off), (5, 0x18))  # the same at both calls
        self.assertEqual((q.root, q.off), (affine.LOST, 0x20))  # not the same

    def test_a_handler_leads_back(self):
        code = {0: [("call",)], 1: [("use", P, 8)], 2: [("set", P, opaque(9))]}
        (at,) = run({0: [1], 1: [], 2: [1]}, code)[1]
        self.assertEqual(at.off, 8)
        self.assertLess(at.root, 0)  # one pointer or the other

    def test_it_ends(self):
        """A pointer that grows two ways at once is forgotten, not followed for ever."""
        code = {0: [], 1: [("use", P, 0)], 2: [("add", P, 8)], 3: [("add", P, 0x31)]}
        found = run({0: [1], 1: [2, 3], 2: [1], 3: [1]}, code)
        self.assertEqual(len(found[1]), 1)

    def test_a_switchs_table(self):
        def access(base, off, strides=(4,)):
            return regflow.access(0x10, Form(base, off, strides), 4, False)

        tables = [(0x4000, 4, 9)]
        most = lambda a: regflow.bounded([a], tables)[0].most  # noqa: E731
        self.assertEqual(most(access(0x4000, 0)), (8,))
        self.assertEqual(most(access(0x4000, -4)), (9,))  # table[c - 1]
        self.assertEqual(most(access(0x1000, 0x3000)), (8,))  # from the image's base
        self.assertEqual(most(access(0x4000, 0, (8,))), ())  # not its entries
        self.assertEqual(most(access(0x5000, 0)), ())


if __name__ == "__main__":
    unittest.main()
