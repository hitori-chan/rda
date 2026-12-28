"""Which code is a part a compiler outlined (python/rda/recover/proof.py)."""

import unittest

from load import module

a64 = module("recover/a64.py")
proof = module("recover/proof.py")

WHOLE = {
    "getpid": [0xD2801588, 0xD4000001, 0xD65F03C0],  # mov x8, #172; svc #0; ret
    "per_ten": [
        0x529999A9,
        0x72B99989,
        0x9BA97C48,
        0xF8617809,
        0x8B488D20,
        0xD65F03C0,
    ],  # mov w9, #52429; movk w9, #52428, lsl #16; umull x8, w2, w9; ldr x9, [x0, x1, lsl #3]; add x0, x9, x8, lsr #35; ret
    "snap": [
        0xF9000100,
        0xF8617909,
        0xF9000509,
        0xD65F03C0,
    ],  # str x0, [x8]; ldr x9, [x8, x1, lsl #3]; str x9, [x8, #8]; ret
    "is_null": [
        0xD10043FF,
        0xF90007E0,
        0xF94007E8,
        0xF9400109,
        0xEB090108,
        0x1A9F17E0,
        0x910043FF,
        0xD65F03C0,
    ],  # sub sp, sp, #16; str x0, [sp, #8]; ldr x8, [sp, #8]; ldr x9, [x8]; subs x8, x8, x9; cset w0, eq; add sp, sp, #16; ret
    "setjmp": [
        0xA9005013,
        0xA9015815,
        0x910003E9,
        0xF9001009,
        0x52800000,
        0xD65F03C0,
    ],  # stp x19, x20, [x0]; stp x21, x22, [x0, #16]; mov x9, sp; str x9, [x0, #32]; mov w0, #0; ret
    "fetch_or": [0xF8E13008, 0xD65F03C0],  # ldsetal x1, x8, [x0]; ret
    "stub": [
        0x90000010,
        0xF9400611,
        0x91002210,
        0xD61F0220,
    ],  # adrp x16, #0; ldr x17, [x16, #8]; add x16, x16, #8; br x17
    "saves": [
        0xA9BF4FF4,
        0xAA0003F3,
        0xA8C14FF4,
        0xD65F03C0,
    ],  # stp x20, x19, [sp, #-16]!; mov x19, x0; ldp x20, x19, [sp], #16; ret
    "smull": [
        0x78E17808,
        0x9B227D08,
        0x934FFD00,
        0xD65F03C0,
    ],  # ldrsh w8, [x0, x1, lsl #1]; smull x8, w8, w2; asr x0, x8, #15; ret
    "stolen": [0xF94001E9, 0x8B000120, 0xD65F03C0],  # ldr x9, [x15]; add x0, x9, x0; ret
    "zero": [0x6F00E400, 0x3D800100, 0xD65F03C0],  # movi v0.2d, #0; str q0, [x8]; ret
    # ldr w9, [x8]; bfxil w9, w0, #0, #6; stp x1, x10, [x8, #8]; str w9, [x8]; ret
    "bit field": [0xB9400109, 0x33001409, 0xA900A901, 0xB9000109, 0xD65F03C0],
    "gate": [0xD280028F, 0x17FFCA6C],  # mov x15, #20; b …: assembly
    "enter": [0xD10D43FF, 0xA90087E0, 0x14001000],  # sub sp, sp, #848; stp x0, x1, [sp, #8]; b …: assembly
    "pick": [0x910003E8, 0xB8605900, 0xD65F03C0],  # mov x8, sp; ldr w0, [x8, w0, uxtw #2]; ret
    "ninth": [0xF94003E0, 0x14001000],  # ldr x0, [sp]; b …
}
PARTS = {
    "x9": [0xAA1303E0, 0xF94006A9, 0xD65F03C0],  # mov x0, x19; ldr x9, [x21, #8]; ret
    "frame": [0xA9BE7BFD, 0xA9014FF4, 0xD65F03C0],  # stp x29, x30, [sp, #-32]!; stp x20, x19, [sp, #16]; ret
    "sets": [0xAA0103F4, 0xAA0003F3, 0xD65F03C0],  # mov x20, x1; mov x19, x0; ret
    "leaves": [0xF9400008, 0x91002109, 0xD65F03C0],  # ldr x8, [x0]; add x9, x8, #8; ret
    "flags": [0x1A9F17E0, 0xD65F03C0],  # cset w0, eq; ret
    "cmp": [0xB9400008, 0x71000D1F, 0xD65F03C0],  # ldr w8, [x0]; cmp w8, #3; ret
    "tables": [0xF9400901, 0xD2800022, 0xD65F03C0],  # ldr x1, [x8, #16]; mov x2, #1; ret
    "keeps": [0xF90007F3, 0xD65F03C0],  # str x19, [sp, #8]; ret
    "passes": [0xA90023E9, 0x14001000],  # stp x9, x8, [sp]; b …
    "epilogue": [0xA8C17BFD, 0x14001000],  # ldp x29, x30, [sp], #16; b …
}
LENDS = {
    "address": [0x910043E0, 0x52800401, 0x14001000],  # add x0, sp, #16; mov w1, #32; b …
    "store": [0xF90007E0, 0xD65F03C0],  # str x0, [sp, #8]; ret
}
HINTS = {
    "stack": [0xF94003E0, 0x14001000],  # ldr x0, [sp]; b …
    "loads": [0xF9400408, 0xD65F03C0],  # ldr x8, [x0, #8]; ret
}
# how functions begin where x27 and x28 are the language's own, and in C
OCAML = [0xF9400790, 0xD100437B, 0xEB10037F, 0x54000043]  # ldr x16, [x28, #8]; sub x27, x27, #16; cmp x27, x16; b.lo #8
C = [0xA9BF7BFD, 0x910003FD, 0xF9400008, 0xB4000048]  # stp x29, x30, [sp, #-16]!; mov x29, sp; ldr x8, [x0]; cbz x8, #8


class Proof(unittest.TestCase):
    def test_whole_functions(self):
        for name, code in WHOLE.items():
            with self.subTest(name):
                self.assertNotEqual(proof.sign(code, 0, False), proof.PROVED)

    def test_parts(self):
        for name, code in PARTS.items():
            with self.subTest(name):
                self.assertTrue(proof.proved(code, 0, False))

    def test_the_stack_of_a_caller(self):
        for name, code in LENDS.items():
            with self.subTest(name):
                self.assertFalse(proof.proved(code, 0, False))
                self.assertEqual(proof.sign(code, 0, False), proof.PROVED)

    def test_what_few_functions_do(self):
        for name, code in HINTS.items():
            with self.subTest(name):
                self.assertEqual(proof.sign(code, 0, False), proof.HINTED)
        for name in ("getpid", "per_ten", "is_null", "saves", "smull", "gate", "pick"):
            with self.subTest(name):
                self.assertEqual(proof.sign(WHOLE[name], 0, False), proof.PLAIN)
        pair = [0xAA0003E1, 0xD2800020, 0xD65F03C0]  # mov x1, x0; mov x0, #1; ret
        self.assertEqual(proof.sign(pair, 0, False), proof.PLAIN)
        three = [0xAA1F03E2, 0xD65F03C0]  # mov x2, xzr; ret
        self.assertEqual(proof.sign(three, 0, False), proof.HINTED)
        self.assertEqual(proof.sign(three, a64.bits(20, 21, 22), False), proof.PLAIN)  # Swift returns four
        adds = [0x52800028, 0xB8280008, 0xD65F03C0]  # mov w8, #1; ldadd w8, w8, [x0]; ret
        self.assertEqual(proof.sign(adds, 0, False), proof.PLAIN)
        stack = [0x910003E0, 0xD65F03C0]  # mov x0, sp; ret: where the stack is
        self.assertEqual(proof.sign(stack, 0, False), proof.PLAIN)
        field = [0xF9400A80, 0xD65F03C0]  # ldr x0, [x20, #16]; ret: Swift's, in a program of C
        self.assertEqual(proof.sign(field, 0, False), proof.SWIFTS)
        self.assertEqual(proof.sign([0xF9400A60, 0xD65F03C0], 0, False), proof.PROVED)  # x19

    def test_a_part_may_look_at_what_is_left(self):
        self.assertFalse(proof.proved(PARTS["leaves"], 0, True))
        self.assertTrue(proof.proved(PARTS["x9"], 0, True))

    def test_registers_of_a_language(self):
        own = proof.carried([OCAML] * 10 + [C] * 90)
        self.assertEqual(own & a64.bits(9, 15, 19, 28, 29), a64.bits(9, 19, 28, 29))
        self.assertEqual(proof.carried([OCAML] * 3 + [C] * 97), 0)
        self.assertEqual(proof.carried([OCAML] * 2), 0)  # too few to tell
        first = [0xF9400380, 0xD65F03C0]  # ldr x0, [x28]; ret
        self.assertTrue(proof.proved(first, 0, False))
        self.assertFalse(proof.proved(first, own, False))


class Among(unittest.TestCase):
    def among(self, signs):
        """`signs`: a whole function (.), a part proved (P), hinted at (h), like Swift's (s), or none of these (-); those found, by place."""
        sign = {".": None, "P": proof.PROVED, "h": proof.HINTED, "s": proof.SWIFTS, "-": proof.PLAIN}
        found = proof.among([(i * 16, sign[c]) for i, c in enumerate(signs, 1)])
        return "".join("x" if i * 16 in found else "." for i in range(1, len(signs) + 1))

    def test_between_two(self):
        self.assertEqual(self.among(".P-P-.P"), ".xxx..x")

    def test_a_hint_counts_with_a_part(self):
        self.assertEqual(self.among("-h-P-h-."), ".xxxxx..")
        self.assertEqual(self.among(".h-h..P."), "......x.")

    def test_one_like_swifts_counts_right_beside(self):
        self.assertEqual(self.among(".ssPs-s."), ".xxxx...")
        self.assertEqual(self.among(".s.sh-s."), "........")


if __name__ == "__main__":
    unittest.main()
