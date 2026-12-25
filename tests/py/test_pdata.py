"""The functions a Windows unwind table describes (python/rda/pdata.py)."""

import struct
import unittest

from load import module

pdata = module("pdata.py")


def image(pieces: dict[int, bytes]):
    """`read(at, size)` of a program with these bytes at these places."""

    def read(at: int, size: int) -> bytes:
        for start, b in pieces.items():
            if start <= at < start + len(b):
                return b[at - start :][:size]
        return b""

    return read


def x64(*rows) -> bytes:
    return b"".join(struct.pack("<III", *r) for r in rows)


class Place(unittest.TestCase):
    def test_the_headers(self):
        def header(machine: int, start: int) -> bytes:
            return struct.pack("<4sH", b"PE", machine).ljust(144, b"\0") + struct.pack("<II", start, 0x50).ljust(
                104, b"\0"
            )

        self.assertEqual(pdata.place(header(0x8664, 0x3000), False), (0x3000, 0x50))
        self.assertEqual(pdata.place(header(0xAA64, 0x3000), True), (0x3000, 0x50))
        self.assertIsNone(pdata.place(header(0x8664, 0x3000), True))  # ARM64EC
        self.assertIsNone(pdata.place(header(0x8664, 0), False))
        self.assertIsNone(pdata.place(b"", False))


class X64(unittest.TestCase):
    def test_functions_and_their_parts(self):
        info = {
            0x9000: bytes([1, 0, 0, 0]),
            # a part's: three codes, one more to make them even, its function's record
            0x9100: bytes([1 | 4 << 3, 0, 3, 0]) + b"\0" * 8 + x64((0x1000, 0x1040, 0x9000)),
            # a part of that part
            0x9200: bytes([1 | 4 << 3, 0, 0, 0]) + x64((0x5000, 0x5010, 0x9100)),
        }
        table = x64((0x1000, 0x1040, 0x9000), (0x5000, 0x5010, 0x9100), (0x6000, 0x6020, 0x9200), (0, 0, 0))
        want = [(0x1000, 0x40, None), (0x5000, 0x10, 0x1000), (0x6000, 0x20, 0x1000)]
        self.assertEqual(pdata.x64(table, image(info)), want)

    def test_a_record_for_another(self):
        info = {0x9000: bytes([1, 0, 0, 0]), 0xA000: x64((0x1000, 0x1040, 0x9000))}
        self.assertEqual(pdata.x64(x64((0x5000, 0x5010, 0xA001)), image(info)), [(0x5000, 0x10, 0x1000)])

    def test_damaged(self):
        self.assertEqual(pdata.x64(x64((0x2000, 0x1000, 0x9000)), image({})), [])
        # information that isn't there, and a chain that leads to itself
        self.assertEqual(pdata.x64(x64((0x1000, 0x1010, 0x9000)), image({})), [(0x1000, 0x10, None)])
        loop = {0x9000: bytes([1 | 4 << 3, 0, 0, 0]) + x64((0x1000, 0x1010, 0x9000))}
        self.assertEqual(pdata.x64(x64((0x1000, 0x1010, 0x9000))[:-1], image(loop)), [])
        self.assertEqual(pdata.x64(x64((0x1000, 0x1010, 0x9000)), image(loop)), [(0x1000, 0x10, None)])


def arm64(*rows) -> bytes:
    return b"".join(struct.pack("<II", *r) for r in rows)


class Arm64(unittest.TestCase):
    def one(self, header: int, codes: bytes):
        return pdata.arm64(arm64((0x1000, 0x9000)), image({0x9000: struct.pack("<I", header) + codes}))

    def test_packed(self):
        table = arm64((0x1000, 1 | 8 << 2), (0x2000, 2 | 3 << 2), (0x3000, 0x9000 | 3), (0, 0))
        self.assertEqual(pdata.arm64(table, image({})), [(0x1000, 32, False), (0x2000, 12, True)])
        self.assertEqual(pdata.veneers(table), [0x3000])

    def test_codes(self):
        one = 1 << 21 | 1 << 27  # its one epilogue in the header, a word of codes
        self.assertEqual(self.one(16 | one, b"\xe1\x81\xe4\xe3"), [(0x1000, 64, False)])
        self.assertEqual(self.one(16 | one, b"\xe5\xe1\x81\xe4"), [(0x1000, 64, True)])
        # its own share of the frame first; and an 0xE5 that is a code's second byte
        self.assertEqual(self.one(16 | one, b"\x01\xe5\x81\xe4"), [(0x1000, 64, True)])
        self.assertEqual(self.one(16 | one, b"\xc8\xe5\x81\xe4"), [(0x1000, 64, False)])
        # after the words of two epilogues, and with more than the header can say
        self.assertEqual(self.one(16 | 2 << 22 | 1 << 27, b"\xe5" * 8 + b"\xe4\xe3\xe3\xe3"), [(0x1000, 64, False)])
        self.assertEqual(
            self.one(16, struct.pack("<I", 1 | 1 << 16) + b"\0" * 4 + b"\xe5\xe4\0\0"), [(0x1000, 64, True)]
        )

    def test_damaged(self):
        self.assertEqual(pdata.arm64(arm64((0x1000, 0x9000))[:-1], image({})), [])
        self.assertEqual(pdata.arm64(arm64((0x1000, 0x9000)), image({})), [])


if __name__ == "__main__":
    unittest.main()
