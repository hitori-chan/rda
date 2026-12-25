"""rda test fixture: an arm64e firmware image as Apple's RTKit firmwares
(macOS 27's DCP) are linked, an MH_PRELOAD Mach-O.

- Its pointers are chained fixups listed in `__TEXT,__chain_starts`,
  which IDA's loader leaves as they are. `__DATA,__const` holds a table of
  three authenticated pointers to methods (a vtable's slots, each signed
  with its own discriminator) and a plain pointer to a string, one chain
  of DYLD_CHAINED_PTR_ARM64E_KERNEL (format 7: a 4-byte stride, targets as
  offsets from the image's base, 0). `_start` calls the second slot; the
  third method has no symbol, so only its slot leads to it.
- `_boot_mode`, in the read-only `__DATA_CONST`, is 0xFFFFFFFF in the file
  and written by `_boot`, as XNU writes its late constants. `_check`
  stops (`_stop`, a trap) unless it is below 0x40, and goes on with eight
  additions: taking the file's value, Hex-Rays leaves them out.

Built with: python tests/fixtures/firmware.py tests/fixtures/firmware
"""

import struct
import sys

TEXT, DATA, CONST, LINKEDIT = 0x0, 0x4000, 0x8000, 0xC000  # vm addresses; the file has the header first
FILE = 0x1000  # file offset of vm 0

RET = 0xD65F03C0
PROLOGUE = [0xA9BF7BFD, 0x910003FD]  # STP X29, X30, [SP,#-0x10]!; MOV X29, SP
EPILOGUE = [0xA8C17BFD, RET]  # LDP X29, X30, [SP],#0x10; RET


def movz_w(rd: int, n: int) -> int:
    return 0x52800000 | (n << 5) | rd


def adrp(rd: int, pc: int, target: int) -> int:
    imm = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    return 0x90000000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7FFFF) << 5) | rd


def ldr_x(rt: int, rn: int, off: int) -> int:
    return 0xF9400000 | ((off // 8) << 10) | (rn << 5) | rt


def ldr_w(rt: int, rn: int, off: int) -> int:
    return 0xB9400000 | ((off // 4) << 10) | (rn << 5) | rt


def str_w(rt: int, rn: int, off: int) -> int:
    return 0xB9000000 | ((off // 4) << 10) | (rn << 5) | rt


def add_w(rd: int, rn: int, imm: int) -> int:
    return 0x11000000 | (imm << 10) | (rn << 5) | rd


def code() -> tuple[bytes, dict[str, int]]:
    words, syms = [], {}

    def here() -> int:
        return TEXT + 4 * len(words)

    def fn(name: str, body) -> None:
        syms[name] = here()
        words.extend(body(here()) if callable(body) else body)

    table, mode = DATA, CONST
    fn(
        "_start",
        lambda pc: [
            *PROLOGUE,
            adrp(8, pc + 8, table),
            ldr_x(9, 8, (table & 0xFFF) + 8),  # the second slot
            0xD63F0120,  # BLR X9
            *EPILOGUE,
        ],
    )
    for i in range(3):
        fn(f"_method{i}", [movz_w(0, 0x10 + i), RET])
    fn("_stop", [0xD4200020])  # BRK #1
    fn("_boot", lambda pc: [adrp(8, pc, mode), movz_w(9, 3), str_w(9, 8, mode & 0xFFF), RET])
    fn(
        "_check",
        lambda pc: [
            *PROLOGUE,
            adrp(8, pc + 8, mode),
            ldr_w(8, 8, mode & 0xFFF),
            0x7101011F,  # CMP W8, #0x40
            0x54000043,  # B.CC +8: past the call
            0x94000000 | (((syms["_stop"] - (pc + 24)) >> 2) & 0x3FFFFFF),  # BL _stop
            add_w(0, 8, 1),
            *(add_w(0, 0, i) for i in range(2, 9)),
            *EPILOGUE,
        ],
    )
    return b"".join(struct.pack("<I", w) for w in words), syms


def auth(target: int, div: int, nxt: int) -> int:
    """An authenticated rebase: target offset, discriminator, address
    diversity, key IA, the next pointer's distance in 4-byte strides."""
    return target | (div << 32) | (1 << 48) | (0 << 49) | (nxt << 51) | (1 << 63)


def plain(target: int, nxt: int) -> int:
    return target | (nxt << 51)


def segment(name: str, vm: int, size: int, prot: int, sects: list) -> bytes:
    filesize = size if name != "__LINKEDIT" else sects.pop()
    cmd = struct.pack(
        "<II16sQQQQIIII", 0x19, 72 + 80 * len(sects), name.encode(), vm, 0x4000, FILE + vm, filesize, prot, prot,
        len(sects), 0,
    )  # fmt: skip
    for sname, addr, body, align, flags in sects:
        cmd += struct.pack(
            "<16s16sQQIIIIIIII", sname.encode(), name.encode(), addr, len(body), FILE + addr, align, 0, 0, flags,
            0, 0, 0,
        )  # fmt: skip
    return cmd


def build() -> bytes:
    text, syms = code()
    chain_starts = TEXT + len(text)
    starts = struct.pack("<III", 7, 1, DATA - TEXT)  # format, count, the chain's start
    cstring = (chain_starts + len(starts) + 3) & ~3
    syms.update(_msg=cstring, _table=DATA, _boot_mode=CONST)
    cells = [
        auth(syms["_method0"], 0x1A2B, 2),
        auth(syms["_method1"], 0x3C4D, 2),
        auth(syms["_method2"], 0x5E6F, 2),
        plain(syms["_msg"], 0),
    ]
    sects = {
        "__TEXT": [
            ("__text", TEXT, text, 2, 0x80000400),
            ("__chain_starts", chain_starts, starts, 2, 0),
            ("__cstring", cstring, b"firmware fixture\0", 0, 2),
        ],
        "__DATA": [("__const", DATA, b"".join(struct.pack("<Q", c) for c in cells), 3, 0)],
        "__DATA_CONST": [("__const", CONST, struct.pack("<I", 0xFFFFFFFF), 2, 0)],
    }
    flat = [s for ss in sects.values() for s in ss]

    names = sorted((n for n in syms if n != "_method2"), key=syms.get)
    strtab, nlist = b"\0", b""
    for n in names:
        v = syms[n]
        sect = next(i for i, s in enumerate(flat, 1) if s[1] <= v < s[1] + max(len(s[2]), 1))
        nlist += struct.pack("<IBBHQ", len(strtab), 0x0F, sect, 0, v)
        strtab += n.encode() + b"\0"
    linkedit = nlist + strtab

    cmds = [
        segment("__TEXT", TEXT, 0x4000, 5, sects["__TEXT"]),
        segment("__DATA", DATA, 0x4000, 3, sects["__DATA"]),
        segment("__DATA_CONST", CONST, 0x4000, 1, sects["__DATA_CONST"]),
        segment("__LINKEDIT", LINKEDIT, 0, 1, [len(linkedit)]),
        struct.pack("<IIIIII", 0x2, 24, FILE + LINKEDIT, len(names), FILE + LINKEDIT + len(nlist), len(strtab)),
        # LC_UNIXTHREAD, ARM_THREAD_STATE64: x0-x28, fp, lr, sp, pc, cpsr
        struct.pack("<IIII", 0x5, 288, 6, 68) + b"\0" * (8 * 32) + struct.pack("<QII", syms["_start"], 0, 0),
    ]
    lc = b"".join(cmds)
    # arm64e (CPU_SUBTYPE_ARM64E with the kernel ABI bit), MH_PRELOAD, MH_NOUNDEFS
    header = struct.pack("<IiIIIIII", 0xFEEDFACF, 0x0100000C, 0x80000002, 5, len(cmds), len(lc), 1, 0)
    out = bytearray(FILE + LINKEDIT + len(linkedit))
    out[: len(header) + len(lc)] = header + lc
    for _, addr, body, _, _ in flat:
        out[FILE + addr : FILE + addr + len(body)] = body
    out[FILE + LINKEDIT :] = linkedit
    return bytes(out)


if __name__ == "__main__":
    with open(sys.argv[1], "wb") as f:
        f.write(build())
