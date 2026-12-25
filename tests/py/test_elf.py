"""An object file's symbols and relocations (python/rda/elf.py)."""

import pathlib
import unittest

from load import module

elf = module("elf.py")
FIXTURES = pathlib.Path(__file__).resolve().parents[1] / "fixtures"


class Jumps(unittest.TestCase):
    def test_as_an_assembler_writes_them(self):
        for kind, word, by in (
            (elf.BRANCH, 0x7EB50F63, 0x7FE),  # beq a0, a1
            (elf.BRANCH, 0x80B56063, -0x1000),  # bltu a0, a1
            (elf.BRANCH, 0x2A0455E3, 0xAAA),  # bge s0, zero
            (elf.JAL, 0x2ABAA0EF, 0xAAAAA),  # jal ra
            (elf.JAL, 0x8000006F, -0x100000),
            (elf.JAL, 0x5545506F, 0x55554),
            (elf.RVC_BRANCH, 0xC54D, 0xAA),  # c.beqz a0
            (elf.RVC_BRANCH, 0xF181, -0x100),  # c.bnez a1
            (elf.RVC_BRANCH, 0xCBB1, 0x54),  # c.beqz a5
            (elf.RVC_JUMP, 0xA46D, 0x2AA),
            (elf.RVC_JUMP, 0xB001, -0x800),
            (elf.RVC_JUMP, 0xAB91, 0x554),
        ):
            n = elf.JUMPS[kind]
            done = word.to_bytes(n, "little")
            itself = elf.jump(kind, done, 0)  # as in an object file
            self.assertEqual(elf.jump(kind, itself, by), done, f"{word:x}")
            self.assertEqual(elf.jump(kind, done, by), done, f"{word:x} again")

    def test_too_far(self):
        for kind, far in ((elf.BRANCH, 0x1000), (elf.JAL, 0x100000), (elf.RVC_BRANCH, 0x100), (elf.RVC_JUMP, 0x800)):
            was = bytes(elf.JUMPS[kind])
            self.assertIsNone(elf.jump(kind, was, far))
            self.assertIsNone(elf.jump(kind, was, -far - 2))
            self.assertIsNone(elf.jump(kind, was, 3))
            self.assertIsNotNone(elf.jump(kind, was, far - 2))
            self.assertIsNotNone(elf.jump(kind, was, -far))

    def test_an_address_for_its_load(self):
        self.assertEqual(elf.address_of(0x00053503), 0x00050513)  # ld a0, 0(a0): addi a0, a0, 0
        self.assertEqual(elf.address_of(0x4245A583), 0x42458593)  # lw a1, 0x424(a1)
        self.assertIsNone(elf.address_of(0x00050513))  # done already
        self.assertIsNone(elf.address_of(0x00054503))  # lbu: no address


class Files(unittest.TestCase):
    def read(self, name):
        return elf.read((FIXTURES / name).read_bytes())

    def test_an_object_file(self):
        o = self.read("theirs_riscv64.o")
        self.assertEqual(o.machine, elf.RISCV)
        functions = {s.name: s for s in o.symbols if s.function}
        self.assertLessEqual({"both", "in_third", "total", "fails", "tail"}, functions.keys())
        self.assertTrue(all(f.size and o.sections[f.section].held for f in functions.values()))
        third = [s for s in o.sites if s.symbol.name == "third"]
        self.assertEqual({s.addend for s in third}, {0x18})
        self.assertEqual({s.symbol.section for s in third}, {0})
        self.assertTrue(any(s.type in elf.JUMPS for s in o.sites))

    def test_32_bits(self):
        o = self.read("reach_armv7.o")
        self.assertEqual(o.machine, elf.ARM)
        self.assertTrue(any(s.function and s.size for s in o.symbols))
        self.assertEqual(o.sites, [])  # their addends are in the code

    def test_no_object_file(self):
        self.assertIsNone(self.read("hello"))
        self.assertIsNone(self.read("objc.o"))
        self.assertIsNone(elf.read(b""))

    def test_where_a_symbol_is(self):
        b = (FIXTURES / "linux_linked").read_bytes()
        at = {s.name: (at, s.value) for at, s in elf.symbols(b)}
        self.assertEqual(at["key_a"], (None, 0x10408))  # .bss: no bytes in the file
        self.assertEqual(at["key_b"][1], 0x10340)
        self.assertIsNotNone(at["key_b"][0])

    def test_between_two_symbols(self):
        b = (FIXTURES / "linux_linked").read_bytes()
        keys = elf.between(b, "__start___jump_table", "__stop___jump_table")
        self.assertEqual(keys, (0x1360, 6 * 16))  # the end of .data, by its place in the file
        self.assertIsNone(elf.between(b, "__start___jump_table", "nowhere"))
        self.assertIsNone(elf.between(b, "__stop___jump_table", "__start___jump_table"))

    def test_between_in_a_broken_file(self):
        b = (FIXTURES / "linux_linked").read_bytes()
        for n in range(0, len(b), 7):
            elf.between(b[:n], "__start___jump_table", "__stop___jump_table")
        for at in (40, 41, 47, 58, 60, 62):  # the header's: where the sections are, how many
            broken = bytearray(b)
            broken[at] ^= 0x5A
            elf.between(bytes(broken), "__start___jump_table", "__stop___jump_table")
        self.assertIsNone(elf.between(b"", "a", "b"))

    def test_a_name_beyond_the_file(self):
        b = bytearray((FIXTURES / "linux_x86_64.o").read_bytes())
        whole = elf.read(bytes(b))
        at = int.from_bytes(b[40:48], "little")  # the second section's name
        b[at + 64 : at + 68] = b"\xff\xff\xff\x7f"
        broken = elf.read(bytes(b))
        self.assertEqual(len(broken.sites), len(whole.sites))
        self.assertEqual(broken.sections[1].name, "")
        self.assertIn(".bss", [s.name for s in broken.sections])
