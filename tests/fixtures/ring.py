"""rda test fixture: one class's vtable in two builds of a stripped arm64e
firmware (an MH_PRELOAD Mach-O, as tests/fixtures/firmware.py links one).

`__ZTV4Ring` is the vtable's symbol; its methods have none. Each slot is an
authenticated pointer, a chained fixup of DYLD_CHAINED_PTR_ARM64E_KERNEL
listed in `__TEXT,__chain_starts`, signed with its method's discriminator
(the hash of its mangled name as first declared): submit 0x5A17, reset
0x7C03. Build 2 adds flush (0x1E2D) before submit, which moves submit's
slot, and rewrites submit as a loop over the ring; reset is the same.

Build 3 is build 1 with two more classes: `__ZTV3Sub` overrides submit
and holds Ring's reset; `__ZTV5Other`'s slot 0 holds poll (0x31C4). Three
virtual calls (tail calls, `o->m()`) go through slot 0 with submit's
discriminator (`_call_submit`), with poll's (`_call_poll`), and through
slot 8 with one no slot is signed with (`_call_other`, 0x2222). No name
says which method a call is: only the slots' signatures do.

Build 4 is build 3 as a kext taken out of a kernelcache has it: at a
kernel address, its slots the plain pointers the cache's chained fixups
resolve to (no `__chain_starts`), so no signature is left.

Built with: python tests/fixtures/ring.py tests/fixtures/ring 1
            python tests/fixtures/ring.py tests/fixtures/ring2 2
            python tests/fixtures/ring.py tests/fixtures/ring3 3
            python tests/fixtures/ring.py tests/fixtures/ring4 4
"""

import struct
import sys

TEXT, DATA, LINKEDIT = 0x0, 0x4000, 0x8000  # from the vm base; the file has the header first
FILE = 0x1000  # file offset of the vm base
KERNEL = 0xFFFFFE0007004000  # build 4's vm base
RET = 0xD65F03C0


def movz_w(rd: int, n: int) -> int:
    return 0x52800000 | (n << 5) | rd


def ldr_w(rt: int, rn: int, off: int) -> int:
    return 0xB9400000 | ((off // 4) << 10) | (rn << 5) | rt


def ldr_x(rt: int, rn: int, off: int) -> int:
    return 0xF9400000 | ((off // 8) << 10) | (rn << 5) | rt


def str_w(rt: int, rn: int, off: int) -> int:
    return 0xB9000000 | ((off // 4) << 10) | (rn << 5) | rt


def add_w(rd: int, rn: int, imm: int) -> int:
    return 0x11000000 | (imm << 10) | (rn << 5) | rd


SUBMIT = [ldr_w(8, 0, 8), add_w(8, 8, 1), str_w(8, 0, 8), RET]
SUBMIT2 = [
    ldr_w(8, 0, 8),
    ldr_w(9, 0, 12),
    movz_w(10, 0),
    0x6B09015F,  # 1: CMP W10, W9
    0x540000A2,  # B.HS 2f
    ldr_x(11, 0, 16),
    0xB82A596A,  # STR W10, [X11, W10, UXTW #2]
    add_w(10, 10, 1),
    0x17FFFFFB,  # B 1b
    0x0B090108,  # 2: ADD W8, W8, W9
    str_w(8, 0, 8),
    0x2A0803E0,  # MOV W0, W8
    RET,
]
RESET = [str_w(31, 0, 8), str_w(31, 0, 12), movz_w(0, 0), RET]
FLUSH = [movz_w(0, 0), RET]
SUBMIT_SUB = [ldr_w(8, 0, 8), add_w(8, 8, 2), str_w(8, 0, 8), RET]
POLL = [ldr_w(0, 0, 8), RET]


def call(slot: int, disc: int) -> list[int]:
    """A virtual call through `slot`, the pointer authenticated with `disc`
    blended with the slot's address: LDR X16, [X0]; ADD X8, X16, #slot;
    LDR X9, [X16, #slot]; MOV X17, X8; MOVK X17, #disc, LSL #48; BRAA X9, X17."""
    return [
        0xF9400010,
        0x91000208 | (slot << 10),
        0xF9400209 | ((slot // 8) << 10),
        0xAA0803F1,
        0xF2E00011 | (disc << 5),
        0xD71F0931,
    ]


def auth(target: int, div: int, nxt: int) -> int:
    """An authenticated rebase: target offset, discriminator, address
    diversity, key IA, the next pointer's distance in 4-byte strides."""
    return target | (div << 32) | (1 << 48) | (nxt << 51) | (1 << 63)


def segment(name: str, off: int, size: int, prot: int, sects: list, base: int) -> bytes:
    filesize = size if name != "__LINKEDIT" else sects.pop()
    cmd = struct.pack(
        "<II16sQQQQIIII", 0x19, 72 + 80 * len(sects), name.encode(), base + off, 0x4000, FILE + off, filesize, prot,
        prot, len(sects), 0,
    )  # fmt: skip
    for sname, addr, body, align, flags in sects:
        cmd += struct.pack(
            "<16s16sQQIIIIIIII", sname.encode(), name.encode(), base + addr, len(body), FILE + addr, align, 0, 0,
            flags, 0, 0, 0,
        )  # fmt: skip
    return cmd


def build(n: int) -> bytes:
    methods = [("submit", 0x5A17, SUBMIT), ("reset", 0x7C03, RESET)]
    if n == 2:
        methods = [("flush", 0x1E2D, FLUSH), ("submit", 0x5A17, SUBMIT2), ("reset", 0x7C03, RESET)]
    base = KERNEL if n == 4 else 0
    classes = [("__ZTV4Ring", methods)]
    if n >= 3:  # a method without a body is one a class before holds
        classes += [
            ("__ZTV3Sub", [("submit_sub", 0x5A17, SUBMIT_SUB), ("reset", 0x7C03, None)]),
            ("__ZTV5Other", [("poll", 0x31C4, POLL)]),
        ]
    calls = [("_call_submit", 0, 0x5A17), ("_call_poll", 0, 0x31C4), ("_call_other", 8, 0x2222)] if n >= 3 else []
    words, at = [RET], {}  # _start
    for _, ms in classes:
        for name, _, body in ms:
            if body is not None:
                at[name] = TEXT + 4 * len(words)
                words.extend(body)
    for name, slot, disc in calls:
        at[name] = TEXT + 4 * len(words)
        words.extend(call(slot, disc))
    text = b"".join(struct.pack("<I", w) for w in words)
    chain_starts = TEXT + len(text)
    starts = struct.pack("<III", 7, 1, DATA + 0x10 - TEXT)  # format, count, the chain's start: the first slot
    slots, data, vts = [], b"", []  # each slot: its address, method, discriminator; each vtable: symbol, address
    for sym, ms in classes:
        vts.append((sym, DATA + len(data)))
        for i, (m, d, _) in enumerate(ms):
            slots.append((DATA + len(data) + 16 + 8 * i, m, d))
        data += b"\0" * (16 + 8 * len(ms))
    vtable = bytearray(data)
    for i, (a, m, d) in enumerate(slots):
        nxt = (slots[i + 1][0] - a) // 4 if i + 1 < len(slots) else 0  # the next slot, in 4-byte strides
        w = base + at[m] if base else auth(at[m], d, nxt)
        vtable[a - DATA : a - DATA + 8] = struct.pack("<Q", w)
    sects = {
        "__TEXT": [("__text", TEXT, text, 2, 0x80000400)]
        + ([("__chain_starts", chain_starts, starts, 2, 0)] if not base else []),
        "__DATA": [("__const", DATA, bytes(vtable), 3, 0)],
    }
    syms = [("_start", TEXT, 1)] + [(sym, a, 3) for sym, a in vts] + [(c, at[c], 1) for c, _, _ in calls]
    strtab, nlist = b"\0", b""
    for name, v, sect in syms:
        nlist += struct.pack("<IBBHQ", len(strtab), 0x0F, sect, 0, base + v)
        strtab += name.encode() + b"\0"
    linkedit = nlist + strtab
    cmds = [
        segment("__TEXT", TEXT, 0x4000, 5, sects["__TEXT"], base),
        segment("__DATA", DATA, 0x4000, 3, sects["__DATA"], base),
        segment("__LINKEDIT", LINKEDIT, 0, 1, [len(linkedit)], base),
        struct.pack("<IIIIII", 0x2, 24, FILE + LINKEDIT, len(syms), FILE + LINKEDIT + len(nlist), len(strtab)),
        # LC_UNIXTHREAD, ARM_THREAD_STATE64: x0-x28, fp, lr, sp, pc, cpsr
        struct.pack("<IIII", 0x5, 288, 6, 68) + b"\0" * (8 * 32) + struct.pack("<QII", base + TEXT, 0, 0),
    ]
    lc = b"".join(cmds)
    # arm64e (CPU_SUBTYPE_ARM64E with the kernel ABI bit), MH_PRELOAD, MH_NOUNDEFS
    header = struct.pack("<IiIIIIII", 0xFEEDFACF, 0x0100000C, 0x80000002, 5, len(cmds), len(lc), 1, 0)
    out = bytearray(FILE + LINKEDIT + len(linkedit))
    out[: len(header) + len(lc)] = header + lc
    for ss in sects.values():
        for _, addr, body, _, _ in ss:
            out[FILE + addr : FILE + addr + len(body)] = body
    out[FILE + LINKEDIT :] = linkedit
    return bytes(out)


if __name__ == "__main__":
    with open(sys.argv[1], "wb") as f:
        f.write(build(int(sys.argv[2])))
