"""rda test fixture: two builds of a kernelcache for `diff images`, arm64e
MH_FILESETs of a kernel and four kexts. `com.test.one` has a function for
each way to differ, or not to, `com.test.two` is the same code elsewhere,
`com.test.bare` has functions without symbols, changed and in another
order, and each build has a kext of its own.

Built with: python tests/fixtures/kcs.py tests/fixtures/kc_old tests/fixtures/kc_new
"""

import collections
import functools
import struct
import sys

BASE = 0xFFFFFE0007004000
RET, NOP, BR_X9 = 0xD65F03C0, 0xD503201F, 0xD61F0120


def bl(at, to):
    return 0x94000000 | (to - at) // 4 & 0x3FFFFFF


def adrp(reg, at, to):
    pages = (to >> 12) - (at >> 12)
    return 0x90000000 | (pages & 3) << 29 | (pages >> 2 & 0x7FFFF) << 5 | reg


def ldr(reg, base, offset):  # LDR X
    return 0xF9400000 | offset // 8 << 10 | base << 5 | reg


def movz(reg, value):
    return 0x52800000 | value << 5 | reg


def add(reg, base, value):  # ADD X
    return 0x91000000 | value << 10 | base << 5 | reg


def cbz(reg, words):
    return 0xB4000000 | (words & 0x7FFFF) << 5 | reg


def one(new, data, stub):
    """`com.test.one`'s functions: (symbol, words) in order."""
    glob = data + (0x128 if new else 0x40)  # a global the link placed

    def paged(a):  # X20 holds its page in one block, and is read in others
        return [adrp(20, a, glob), cbz(0, 3), ldr(1, 20, glob & 0xFFF), RET, movz(20, 5), RET, NOP]

    def switched(a):  # the page crosses a jump table's BR
        return [adrp(19, a, glob), BR_X9, ldr(1, 19, glob & 0xFFF), RET, ldr(2, 19, glob & 0xFFF), RET]

    out = [("_paged", paged), ("_switched", switched)]
    if not new:
        out.append(("_gone", lambda a: [movz(3, 7), movz(4, 8), RET]))
    out += [
        ("_line", lambda a: [movz(0, 103 if new else 100), bl(a + 4, stub), RET]),
        ("_field", lambda a: [ldr(0, 0, 0x48 if new else 0x40), RET]),  # an object's, not an address
        ("_callee", lambda a: [bl(a, stub + (16 if new else 0)), RET]),
        ("_copy.40" if new else "_copy.12", lambda a: [movz(5, 1), RET]),
        (None, lambda a: [movz(6, 2), movz(7, 3), RET]),
        ("__ZN3Foo3barEi", lambda a: [movz(0, 1), RET, *([movz(1, 1)] if new else [])]),
        ("_f.cold.1", lambda a: [movz(0, 11), bl(a + 4, stub), RET]),
        ("_f.cold.2", lambda a: [movz(0, 24 if new else 22), bl(a + 4, stub), RET]),
    ]
    if new:
        out.append(("__ZN3Foo5addedEv", lambda a: [movz(8, 9), RET]))
    return out


TEXTS = [b"the queue is full", b"no memory for a ring"]


def bare(new, data, code):
    """`com.test.bare`'s functions, whose labels start with `-`: no
    symbols. What tells each in the other build, where its code is another
    and its place too: a text it alone has, the slot of a vtable its
    discriminator signs, the one that calls it."""
    text = data - 0x1000 + 0x800

    def body(seed, more, *calls, says=None):
        """Code of its own, `more` of it in the new build."""

        def make(a, at):
            out = [add(i % 7, (seed + i) % 5, seed * 16 + i) for i in range(8)]
            if says is not None:
                address = text + 32 * says
                out += [adrp(0, a + 4 * len(out), address), add(0, 0, address & 0xFFF)]
            for i, to in enumerate(calls):
                out += [bl(a + 4 * len(out), at[to]), add(9, 9, seed + i)]
            return out + [ldr(8, 8, 8 * (seed + i)) for i in range(more if new else 1)] + [RET]

        return make

    out = [
        ("-full", body(1, 3, says=0)),
        ("-caller", body(3, 4, "-called", "-full")),
        ("-called", body(5, 6)),
        ("-reset", body(7, 5)),
        ("-start", body(9, 7)),
        ("-ring", body(11, 5, says=1)),
    ]
    if new:
        return [("-added", lambda a, _: [movz(i, 0x700 + i) for i in range(9)] + [RET]), *reversed(out)]
    return [*out, ("-gone", lambda a, _: [0xCB000000 | i << 16 | i for i in range(9)] + [RET])]


def image(at, functions, slots, texts=(), vtable=()) -> tuple[bytes, dict[str, int]]:
    """An image at file offset `at`: a header page (`texts` in it), a page
    of data (its stubs' slots first, then a `vtable`: functions' labels and
    their discriminators), a page of code (its stubs first)."""
    data, code = BASE + at + 0x1000, BASE + at + 0x2000
    words, symbols, starts = [], [], []
    for i in range(len(slots)):  # ADRP X17; ADD X17, X17, #slot; LDR X16, [X17]; BRAA X16, X17
        words += [adrp(17, code + 16 * i, data), 0x91000000 | 8 * i << 10 | 17 << 5 | 17, 0xF9400230, 0xD71F0A11]
    stubs = 4 * len(words)
    made, labels = functions(data, code), {}
    for sized in (True, False):  # how long each is, then what it calls
        del words[stubs // 4 :]
        for name, make in made:
            a = labels[name] = code + 4 * len(words)
            words += make(a, collections.defaultdict(lambda: code) if sized else labels) if vtable else make(a)
            if sized:
                starts.append(a)
                if name and name[0] != "-":
                    symbols.append((name, a))
    if vtable:
        symbols.append(("__ZTV3Dev", data + 0x100))
    code_bytes = struct.pack(f"<{len(words)}I", *words)

    strtab, nlist = b"\0", b""
    for name, a in symbols:
        nlist += struct.pack("<IBBHQ", len(strtab), 0x0F, 2, 0, a)
        strtab += name.encode() + b"\0"
    uleb, last = b"", BASE + at
    for a in starts:
        v, last = a - last, a
        while v > 0x7F:
            uleb += bytes([v & 0x7F | 0x80])
            v >>= 7
        uleb += bytes([v])
    uleb += b"\0"
    linkedit = nlist + strtab + uleb

    def segment(name, address, offset, sections=()):
        body = b"".join(
            struct.pack("<16s16sQQIIIIIIII", s.encode(), name.encode(), a, n, o, 2, 0, 0, flags, 0, 0, 0)
            for s, a, n, o, flags in sections
        )
        head = struct.pack(
            "<II16sQQQQiiII",
            0x19,
            72 + len(body),
            name.encode(),
            address,
            0x1000,
            offset,
            0x1000,
            7,
            5,
            len(sections),
            0,
        )
        return head + body

    consts = []
    if vtable:
        consts = [("__const", data + 0x100, 16 + 8 * len(vtable), at + 0x1100, 0)]
    header = [("__cstring", BASE + at + 0x800, 32 * len(texts), at + 0x800, 2)] if texts else []
    text = [("__text", code + stubs, len(code_bytes) - stubs, at + 0x2000 + stubs, 0x80000400)]
    if stubs:
        text.append(("__auth_stubs", code, stubs, at + 0x2000, 0x80000408))
    link = at + 0x3000
    commands = [
        segment("__TEXT", BASE + at, at, header),
        segment("__DATA_CONST", data, at + 0x1000, consts),
        segment("__TEXT_EXEC", code, at + 0x2000, text),
        struct.pack("<IIIIII", 0x2, 24, link, len(symbols), link + len(nlist), len(strtab)),
        struct.pack("<IIII", 0x26, 16, link + len(nlist) + len(strtab), len(uleb)),
    ]
    out = bytearray(0x4000)
    head = struct.pack("<IiIIIIII", 0xFEEDFACF, 0x0100000C, 2, 0xB, len(commands), sum(map(len, commands)), 0, 0)
    out[: len(head)] = head
    out[len(head) : len(head) + sum(map(len, commands))] = b"".join(commands)
    for i, target in enumerate(slots):  # a chained pointer: 30 bits past the base, authenticated
        struct.pack_into("<Q", out, 0x1000 + 8 * i, 0x8011000000000000 | target - BASE)
    for i, (label, disc) in enumerate(vtable):
        struct.pack_into("<Q", out, 0x1110 + 8 * i, 0x8001000000000000 | disc << 32 | labels[label] - BASE)
    for i, t in enumerate(texts):
        out[0x800 + 32 * i : 0x800 + 32 * i + len(t)] = t
    out[0x2000 : 0x2000 + len(code_bytes)] = code_bytes
    out[0x3000 : 0x3000 + len(linkedit)] = linkedit
    return bytes(out), dict(symbols)


def kernel(data, code):
    return [("_panic", lambda a: [movz(0, 1), RET]), ("_IOLog", lambda a: [movz(0, 2), RET])]


def two(data, code):
    return [("_two", lambda a: [adrp(0, a, data), ldr(0, 0, 0x80), RET])]


def own(data, code):
    return [("_own", lambda a: [RET])]


def build(new) -> bytes:
    order = ["com.apple.kernel", "com.test.one", "com.test.two", "com.test.bare"]
    if new:
        order[1:3] = order[2:0:-1]  # another place for each
    order.append("com.test.new" if new else "com.test.old")
    images, at, known = [], 0x4000, {}
    for name in order:
        slots, make = [], {"com.apple.kernel": kernel, "com.test.two": two}.get(name, own)
        if name == "com.test.one":
            slots, make = [known["_IOLog"], known["_panic"]], functools.partial(one, new)
        more = ()
        if name == "com.test.bare":
            make = functools.partial(bare, new)
            methods = [("-reset", 0x5A17), ("-start", 0xB2C6)]
            # in the new build a slot of its own comes first
            more = TEXTS, [("-added", 0x1111), *methods] if new else methods
        body, symbols = image(at, make, slots, *more)
        known |= symbols
        images.append((name, at, body))
        at += len(body)
    commands = [
        struct.pack("<II16sQQQQiiII", 0x19, 72, b"__TEXT", BASE, 0x4000, 0, 0x4000, 7, 5, 0, 0),
    ]
    for name, offset, _ in images:
        entry = name.encode() + b"\0"
        entry += b"\0" * (-len(entry) % 8)
        commands.append(struct.pack("<IIQQII", 0x80000035, 32 + len(entry), BASE + offset, offset, 32, 0) + entry)
    out = struct.pack("<IiIIIIII", 0xFEEDFACF, 0x0100000C, 2, 0xC, len(commands), sum(map(len, commands)), 0, 0)
    out += b"".join(commands)
    return out.ljust(0x4000, b"\0") + b"".join(body for _, _, body in images)


if __name__ == "__main__":
    for path, new in ((sys.argv[1], False), (sys.argv[2], True)):
        with open(path, "wb") as f:
            f.write(build(new))
