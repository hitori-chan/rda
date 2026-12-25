"""The functions an `.eh_frame` describes (python/rda/ehframe.py)."""

import struct
import unittest

from load import module

ehframe = module("ehframe.py")


def record(body: bytes) -> bytes:
    body += b"\0" * (-len(body) % 4)
    return struct.pack("<I", len(body)) + body


def cie(aug: bytes, data: bytes) -> bytes:
    """Version 1, alignments 1 and -8, the return address in register 16."""
    return record(struct.pack("<I", 0) + b"\1" + aug + b"\0" + b"\1\x78\x10" + bytes([len(data)]) + data)


class Unwind(unittest.TestCase):
    def table(self, encoding: int, start: bytes, aug=b"zR", before=b""):
        """A CIE, one function whose address is written as `start`, the end."""
        c = cie(aug, before + bytes([encoding]))
        f = record(struct.pack("<I", len(c) + 4) + start + struct.pack("<I", 0x20))
        return c + f + b"\0\0\0\0", len(c) + 8  # where the address is

    def test_relative(self):
        at = self.table(0x1B, b"\0" * 4)[1]
        b, _ = self.table(0x1B, struct.pack("<i", 0x1000 - (0x5000 + at)))
        self.assertEqual(ehframe.functions(b, 0x5000, 8), [(0x1000, 0x20, False)])

    def test_personality_and_absolute(self):
        # C++: the personality's pointer (encoded in 4 bytes) and the LSDA's encoding come first
        b, _ = self.table(0x00, struct.pack("<Q", 0x401000), aug=b"zPLR", before=b"\x9b\1\2\3\4\x1b")
        self.assertEqual(ehframe.functions(b, 0x5000, 8), [(0x401000, 0x20, False)])
        b, _ = self.table(0x00, struct.pack("<I", 0x401000))
        self.assertEqual(ehframe.functions(b, 0x5000, 4), [(0x401000, 0x20, False)])

    def test_moved(self):
        """GCC's `f.cold`: its record starts with the frame `f` has by then."""
        c = cie(b"zR", b"\0")  # absolute, 8 bytes; no more data
        f = lambda rules: struct.pack("<I", len(c) + 4) + struct.pack("<QQ", 0x1000, 0x20) + b"\0" + rules  # noqa: E731
        for rules, moved in ((b"\x0e\x30", True), (b"\x0c\x06\x10", True), (b"\x41\x0e\x10", False), (b"\0", False)):
            self.assertEqual(ehframe.functions(c + record(f(rules)), 0x5000, 8), [(0x1000, 0x20, moved)])

    def test_unreadable(self):
        b, _ = self.table(0x1B, struct.pack("<i", 0x100))
        self.assertEqual(ehframe.functions(b[:-8], 0, 8), [])  # cut short
        self.assertEqual(ehframe.functions(b"\xff" * 64, 0, 8), [])
        # a CIE too short to have a version ends nothing
        at = self.table(0x1B, b"\0" * 4)[1]
        b, _ = self.table(0x1B, struct.pack("<i", 0x1000 - at))
        self.assertEqual(ehframe.functions(b[:-4] + struct.pack("<II", 4, 0), 0, 8), [(0x1000, 0x20, False)])
        self.assertEqual(ehframe.functions(self.table(0x9B, b"\0" * 4)[0], 0, 8), [])  # through a pointer


if __name__ == "__main__":
    unittest.main()
