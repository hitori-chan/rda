"""What AArch64 instructions do with registers (python/rda/recover/a64.py).

The words are llvm-mc's. `uses` was held to LLVM's disassembler too: what it
knows of 400,000 random words names the registers their text does."""

import unittest

from load import module

a64 = module("recover/a64.py")

# the word, what it is, and what it reads, sets, and does with the flags
WORDS = [
    (0x90000003, "adrp x3, #0", ((), (3,), 0)),
    (0x910043E1, "add x1, sp, #16", ((), (1,), 0)),
    (0xF100105F, "cmp x2, #4", ((2,), (), 2)),
    (0x720000A4, "ands w4, w5, #1", ((5,), (4,), 2)),
    (0xF2800026, "movk x6, #1", ((6,), (6,), 0)),
    (0xD2800026, "mov x6, #1", ((), (6,), 0)),
    (0x331D0C41, "bfi w1, w2, #3, #4", ((1, 2), (1,), 0)),
    (0x53031841, "ubfx w1, w2, #3, #4", ((2,), (1,), 0)),
    (0x93C31C41, "extr x1, x2, x3, #7", ((2, 3), (1,), 0)),
    (0x9BA97D08, "umull x8, w8, w9", ((8, 9), (8,), 0)),
    (0x9B437C41, "smulh x1, x2, x3", ((2, 3), (1,), 0)),
    (0x9B031041, "madd x1, x2, x3, x4", ((2, 3, 4), (1,), 0)),
    (0x1AC30841, "udiv w1, w2, w3", ((2, 3), (1,), 0)),
    (0x9AC33041, "pacga x1, x2, x3", ((2, 3), (1,), 0)),
    (0xDAC10041, "pacia x1, x2", ((1, 2), (1,), 0)),
    (0x9A030041, "adc x1, x2, x3", ((2, 3), (1,), 1)),
    (0xFA420020, "ccmp x1, x2, #0, eq", ((1, 2), (), 3)),
    (0xFA420820, "ccmp x1, #2, #0, eq", ((1,), (), 3)),
    (0x9A830041, "csel x1, x2, x3, eq", ((2, 3), (1,), 1)),
    (0xDAC00C41, "rev x1, x2", ((2,), (1,), 0)),
    (0xF8636841, "ldr x1, [x2, x3]", ((2, 3), (1,), 0)),
    (0xF8408441, "ldr x1, [x2], #8", ((2,), (1, 2), 0)),
    (0xF8008C41, "str x1, [x2, #8]!", ((1, 2), (2,), 0)),
    (0xA8C10861, "ldp x1, x2, [x3], #16", ((3,), (1, 2, 3), 0)),
    (0xA9BF0BE1, "stp x1, x2, [sp, #-16]!", ((1, 2), (), 0)),
    (0xF9800020, "prfm pldl1keep, [x1]", ((1,), (), 0)),
    (0xC85F7C41, "ldxr x1, [x2]", ((2,), (1,), 0)),
    (0xC8037C41, "stxr w3, x1, [x2]", ((1, 2), (3,), 0)),
    (0xC87F8861, "ldaxp x1, x2, [x3]", ((3,), (1, 2), 0)),
    (0xC89FFC41, "stlr x1, [x2]", ((1, 2), (), 0)),
    (0xC8A17C62, "cas x1, x2, [x3]", ((1, 2, 3), (1,), 0)),
    (0xF8210062, "ldadd x1, x2, [x3]", ((1, 3), (2,), 0)),
    (0xF8E18062, "swpal x1, x2, [x3]", ((1, 3), (2,), 0)),
    (0xF8BFC041, "ldapr x1, [x2]", ((2,), (1,), 0)),
    (0x4CC27020, "ld1 {v0.16b}, [x1], x2", ((1, 2), (1,), 0)),
    (0x3CC10420, "ldr q0, [x1], #16", ((1,), (1,), 0)),
    (0x9E660001, "fmov x1, d0", ((), (1,), 0)),
    (0x9E670020, "fmov d0, x1", ((1,), (), 0)),
    (0x9E620020, "scvtf d0, x1", ((1,), (), 0)),
    (0x1E18F001, "fcvtzs w1, s0, #4", ((), (1,), 0)),
    (0x4E040C20, "dup v0.4s, w1", ((1,), (), 0)),
    (0x0E0C3C01, "umov w1, v0.s[1]", ((), (1,), 0)),
    (0x1E612000, "fcmp d0, d1", ((), (), 2)),
    (0x1E620C20, "fcsel d0, d1, d2, eq", ((), (), 1)),
    (0x4E22D420, "fadd v0.4s, v1.4s, v2.4s", ((), (), 0)),
    (0xD53BD041, "mrs x1, tpidr_el0", ((), (1,), 0)),
    (0xD51BD041, "msr tpidr_el0, x1", ((1,), (), 0)),
    (0xD50B7E21, "dc civac, x1", ((1,), (), 0)),
    (0xD503233F, "paciasp", ((30,), (30,), 0)),
    (0xD503245F, "bti c", ((), (), 0)),
    (0xD5033BBF, "dmb ish", ((), (), 0)),
    (0xD65F03C0, "ret", ((30,), (), 0)),
    (0xD71F0822, "braa x1, x2", ((1, 2), (), 0)),
    (0xD4000001, "svc #0", None),
    (0xD4000002, "hvc #0", None),
    (0xD53B4201, "mrs x1, nzcv", None),
    (0x48207C82, "casp x0, x1, x2, x3, [x4]", None),
    (0xF83FD100, "ld64b x0, [x8]", None),
    (0x04215020, "addvl x0, x1, #1", None),
    (0x91810420, "addg x0, x1, #16, #1", None),
]


class Uses(unittest.TestCase):
    def test_registers_and_flags(self):
        for word, text, want in WORDS:
            with self.subTest(text):
                self.assertEqual(a64.uses(word), want and (a64.bits(*want[0]), a64.bits(*want[1]), want[2]))

    def test_loads(self):
        for word, load in [
            (0x3D800100, False),  # str q0, [x8]
            (0x3DC00100, True),  # ldr q0, [x8]
            (0x4C007100, False),  # st1 {v0.16b}, [x8]
            (0x889FFD00, False),  # stlr w0, [x8]
            (0x885FFD00, True),  # ldaxr w0, [x8]
            (0xF8E13008, True),  # ldsetal x1, x8, [x0]
            (0xF8216802, False),  # str x2, [x0, x1]
            (0xF93B0379, False),  # str x25, [x27, #30208]
            (0x58000008, True),  # ldr x8, #0
        ]:
            self.assertEqual(a64.is_load(word), load, f"{word:08X}")

    def test_stack(self):
        for word, by in [
            (0xD10043FF, -16),  # sub sp, sp, #16
            (0xA8C14FF4, 16),  # ldp x20, x19, [sp], #16
            (0xF81F0FFE, -16),  # str x30, [sp, #-16]!
            (0xA9BE7BFD, -32),  # stp x29, x30, [sp, #-32]!
            (0xF94007E8, 0),  # ldr x8, [sp, #8]
            (0x910003BF, None),  # mov sp, x29
        ]:
            self.assertEqual(a64.moves(word), by, f"{word:08X}")


if __name__ == "__main__":
    unittest.main()
