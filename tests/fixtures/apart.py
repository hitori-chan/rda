"""rda e2e fixture `apart`: an x86-64 program with two segments that meet in
memory, at 0x10010, and not in the file, where a third's bytes are between
them.
    python apart.py > apart"""

import struct
import sys

PARTS = [  # address, flags (read 4, execute 1), bytes
    (0x10000, 5, bytes.fromhex("31c0" + "90" * 13 + "c3")),  # xor eax, eax; nop …; ret
    (0x20000, 4, b"neither of them."),
    (0x10010, 5, bytes.fromhex("b801000000c3" + "cc" * 10)),  # mov eax, 1; ret; int3 …
]
at = 64 + 56 * len(PARTS)
heads = body = b""
for address, flags, data in PARTS:
    heads += struct.pack("<IIQQQQQQ", 1, flags, at + len(body), address, address, len(data), len(data), 1)
    body += data
ident = b"\x7fELF\x02\x01\x01" + bytes(9)
head = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 62, 1, PARTS[0][0], 64, 0, 0, 64, 56, len(PARTS), 0, 0, 0)
sys.stdout.buffer.write(head + heads + body)
