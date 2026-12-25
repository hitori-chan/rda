"""A Linux kernel's own types (python/rda/btf.py)."""

import pathlib
import struct
import unittest

from load import module

btf, elf = module("btf.py"), module("elf.py")
FIXTURES = pathlib.Path(__file__).resolve().parents[1] / "fixtures"


def section(name, of=".BTF"):
    return elf.section((FIXTURES / name).read_bytes(), of)


def made(*types, order="<"):
    """BTF of `(kind, what it is of)`, each named `a`."""
    t = b"".join(struct.pack(order + "III", 1, kind << 24, of) for kind, of in types)
    return struct.pack(order + "HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(t), len(t), 3) + t + b"\0a\0"


class Reads(unittest.TestCase):
    def named(self, b, kind, name):
        return next(b.type(i) for i in b.own() if b.kind(i) == kind and b.type(i).name == name)

    def test_a_module_goes_on_from_its_kernel(self):
        kernel = btf.Btf((FIXTURES / "btf_kernel.btf").read_bytes())
        self.assertTrue(kernel.whole())
        own = section("btf_module.o")
        self.assertFalse(btf.Btf(own).whole())
        self.assertFalse(btf.Btf(own, btf.Btf(section("btf_arm64.o"))).whole())
        b = btf.Btf(own, kernel)
        self.assertTrue(b.whole())
        proto = b.type(b.functions()["card_start"])
        self.assertEqual([name for name, _ in proto.parts], ["o", "flags"])
        dev = self.named(b, btf.STRUCT, "own").parts[0]
        self.assertLess(dev.type, b.first)  # a pointer to a structure of the kernel's
        self.assertEqual((dev.name, b.type(b.type(dev.type).to).name), ("dev", "device"))

    def test_a_module_built_outside_its_kernels_tree(self):
        kernel = btf.Btf((FIXTURES / "btf_kernel.btf").read_bytes())
        own, few = section("btf_outside.o"), section("btf_outside.o", ".BTF.base")
        b, same = btf.rebased(own, few, kernel), btf.Btf(section("btf_module.o"), kernel)
        self.assertTrue(b.whole())
        self.assertEqual(b.functions().keys(), same.functions().keys())
        for name, i in b.functions().items():
            self.assertEqual(self.said(b, i), self.said(same, same.functions()[name]), name)
        for other in "btf_arm64.o", "btf_big.o":  # `device` is there, of another size, or the bytes the other way round
            with self.assertRaises(ValueError):
                btf.rebased(own, few, btf.Btf(section(other)))
        self.assertNotEqual(kernel.crc(), btf.Btf(section("btf_arm64.o")).crc())

    def said(self, b, i, deep=5):
        """The type `i` and those it leads to, without their numbers."""
        d = b.type(i) if i else None
        if d is None or not deep:
            return d and d.name
        if d.kind in (btf.STRUCT, btf.UNION):
            return *d[:4], [(m.name, m.at, m.bits, self.said(b, m.type, deep - 1)) for m in d.parts]
        if d.kind == btf.FUNC_PROTO:
            return self.said(b, d.to, deep - 1), [(n, self.said(b, t, deep - 1)) for n, t in d.parts]
        if d.kind == btf.ARRAY:
            return self.said(b, d.parts[0], deep - 1), d.parts[2]
        return (
            d if d.kind in (btf.INT, btf.ENUM, btf.ENUM64, btf.FWD) else (d.kind, d.name, self.said(b, d.to, deep - 1))
        )

    def test_members_are_the_same_in_either_byte_order(self):
        for file, big in ("btf_arm64.o", False), ("btf_big.o", True):
            b = btf.Btf(section(file))
            self.assertEqual((b.whole(), b.big), (True, big))
            bits = {m.name: m.bits for m in self.named(b, btf.STRUCT, "device").parts if m.bits}
            self.assertEqual(bits, {"ready": 1, "mode": 5, "errors": 12})
            state = self.named(b, btf.ENUM, "state")
            self.assertEqual(state.parts, (("STOPPED", 0), ("RUNNING", 5), ("BROKEN", -1)))
            self.assertIn(("HIGH", 1 << 32), self.named(b, btf.ENUM64, "wide").parts)
            self.assertEqual(b.type(b.functions()["device_print"]).parts[-1], ("", 0))  # `...`

    def test_what_is_no_btf(self):
        whole = made((btf.TYPEDEF, 0))
        self.assertTrue(btf.Btf(whole).whole())
        self.assertTrue(btf.Btf(made((btf.TYPEDEF, 0), order=">")).whole())
        for b in b"", b"\x9f\xeb", whole[:-1], whole[:30], b"\x7fELF" + whole, made((20, 0)), made((btf.INT, 0)):
            with self.assertRaises(ValueError):
                btf.Btf(b)
        self.assertFalse(btf.Btf(made((btf.TYPEDEF, 2))).whole())

    def test_a_type_that_is_a_name_for_itself(self):
        typedef, const, ptr = btf.TYPEDEF, btf.CONST, btf.PTR
        self.assertFalse(btf.Btf(made((typedef, 1))).whole())
        self.assertFalse(btf.Btf(made((typedef, 2), (const, 1))).whole())
        self.assertFalse(btf.Btf(made((typedef, 2), (typedef, 3), (typedef, 3))).whole())
        self.assertTrue(btf.Btf(made((typedef, 2), (ptr, 1))).whole())  # `typedef a *a`

    def test_types_that_cant_be_made(self):
        """`extent`: one that is part of itself; those that multiply."""
        self.assertEqual(btf.Btf(made((btf.PTR, 0))).extent([1]), 1)
        for types in [(btf.PTR, 1)], [(btf.PTR, 2), (btf.CONST, 1)]:
            with self.assertRaisesRegex(ValueError, "part of itself"):
                btf.Btf(made(*types)).extent([1])
        # structures without a name, each with the one before twice
        for levels, fits in (10, True), (15, True), (16, False), (90, False):
            t = struct.pack("<3I", 1, btf.INT << 24, 4) + struct.pack("<I", 32)
            for k in range(1, levels + 1):
                t += struct.pack("<3I", 0, btf.STRUCT << 24 | 2, 8) + struct.pack("<6I", 0, k, 0, 0, k, 32)
            b = btf.Btf(struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(t), len(t), 3) + t + b"\0a\0")
            self.assertTrue(b.whole())
            if fits:
                self.assertGreater(b.extent([levels + 1]), 2**levels)
            else:
                with self.assertRaisesRegex(ValueError, "too many times"):
                    b.extent([levels + 1])
        kernel = btf.Btf((FIXTURES / "btf_kernel.btf").read_bytes())
        self.assertGreater(kernel.extent(kernel.own()), kernel.end // 2)


if __name__ == "__main__":
    unittest.main()
