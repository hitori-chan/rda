"""The functions an ELF file's (or an old Mach-O's) unwind table describes:
`.eh_frame`, one record a function, a stripped file's too.

A record is its length, then 0 for a CIE (what several functions share: how
their addresses are written) or how far back its CIE is for an FDE, which
goes on with the function's address and size, and how its frame grows. Pure
Python: no IDA needed (tests/py)."""

_PCREL = 0x10
_FRAMES = (0x0C, 0x0E)  # DW_CFA_def_cfa, DW_CFA_def_cfa_offset
_SIZES = {2: 2, 3: 4, 4: 8, 10: 2, 11: 4, 12: 8}  # DW_EH_PE_udata2 … sdata8


def functions(b: bytes, at: int, width: int, big: bool = False) -> list[tuple[int, int, bool]]:
    """(address, size, moved) of what the `.eh_frame` `b`, loaded at `at`,
    describes: `size` to the end of its last instruction, without what a
    linker fills up to the next. `moved`: a part the compiler put elsewhere (GCC's
    `f.cold`), entered with the frame its function has by then, so its
    record starts with one. It stops at a record it can't read."""
    order = "big" if big else "little"
    out, encodings, i = [], {}, 0
    while i + 8 <= len(b):
        n, body = int.from_bytes(b[i : i + 4], order), i + 4
        if n == 0:  # the end of one object file's part, or padding
            i += 4
            continue
        if n == 0xFFFFFFFF:
            n, body = int.from_bytes(b[i + 4 : i + 12], order), i + 12
        end = body + n
        if n < 4 or end > len(b):
            break
        back = int.from_bytes(b[body : body + 4], order)
        if back == 0:
            enc, extra = _encoding(b, body + 4, end, width), b[body + 5 : body + 6] == b"z"
            encodings[i] = None if enc is None else (enc, extra)
        elif (cie := encodings.get(body - back)) is not None:
            enc, extra = cie
            size = _SIZES.get(enc & 0xF, width)
            v = int.from_bytes(b[body + 4 : body + 4 + size], order, signed=enc & 8 != 0)
            if v or enc & 0x70 == 0:
                rule = rule_at = body + 4 + 2 * size
                if extra and rule < end:  # past what the handlers' table is found by
                    rule = _leb(b, rule) + b[rule]  # shorter than 128 bytes
                moved = rule < end and b[rule] in _FRAMES
                address = v + (at + body + 4 if enc & 0x70 == _PCREL else 0)
                length = int.from_bytes(b[body + 4 + size : rule_at], order)
                out.append((address & ((1 << 8 * width) - 1), length, moved))
        i = end
    return out


def _encoding(b: bytes, i: int, end: int, width: int) -> int | None:
    """How the CIE whose version is at `i` has its functions' addresses
    written (`R` of its augmentation); None: not in a way read here."""
    if i >= end:
        return None
    version = b[i]
    z = b.find(b"\0", i + 1, end)
    if z < 0:
        return None
    aug = b[i + 1 : z].decode("ascii", "replace")
    if not aug.startswith("z"):
        return None if aug else 0  # absolute
    i = _leb(b, _leb(b, z + 1))  # the alignments
    i = i + 1 if version == 1 else _leb(b, i)  # the return address's register
    i = _leb(b, i)
    for c in aug[1:]:
        if i >= end:
            return None
        if c == "R":
            return b[i] if b[i] & 0x70 in (0, _PCREL) and not b[i] & 0x80 else None
        if c == "L":
            i += 1
        elif c == "P":
            if b[i] & 0x70 == 0x50:  # aligned
                return None
            i += 1 + _SIZES.get(b[i] & 0xF, width)
        elif c not in "SBG":
            return None
    return 0


def _leb(b: bytes, i: int) -> int:
    """Past the LEB128 number at `i`."""
    while i < len(b) and b[i] & 0x80:
        i += 1
    return i + 1
