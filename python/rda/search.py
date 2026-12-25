"""Searches: `find str`, `find bytes`, `find const`, `find insn`, `find
sysreg`, `find crypto`. Each lists hits in address order; a search that
may go on for long stops when the page is full (fmt.rows `scan`)."""

import bisect
import heapq
import itertools
import re

import ida_bytes
import ida_ida
import ida_idaapi
import ida_range

from . import codeindex, ctx, err, fmt, ida, names, target
from .registry import command

BADADDR = ida_idaapi.BADADDR


# -- byte searches


def _searchable(image: str | None = None):
    """Segments with bytes: not extern, not uninitialised."""
    import ida_segment

    for si in ida.segments(image):
        if ida.is_extern(si) or si.get_type() == ida_segment.SEG_BSS:
            continue
        yield si


def search(
    pattern: bytes,
    mask: bytes | None = None,
    start: int | None = None,
    end: int | None = None,
    image: str | None = None,
    nocase: bool = False,
):
    """Every address where `pattern` is (`mask`: the bits that must match;
    `nocase`: its letters in any case), in address order."""
    p = ida_bytes.compiled_binpat_t()
    p.bytes = pattern
    if mask is not None:
        p.mask = mask
    if nocase:  # bin_search folds case only in a pattern's string literals
        p.strlits.push_back(ida_range.range_t(0, len(pattern)))
    patterns = ida_bytes.compiled_binpat_vec_t()
    patterns.push_back(p)
    flags = ida_bytes.BIN_SEARCH_FORWARD | ida_bytes.BIN_SEARCH_NOSHOW
    if mask is not None:
        flags |= ida_bytes.BIN_SEARCH_BITMASK
    for si in _searchable(image):
        ea, stop = max(si.start_ea, start or 0), min(si.end_ea, end if end is not None else BADADDR)
        while ea < stop:
            ea = ida_bytes.bin_search(ea, stop, patterns, flags)[0]
            if ea == BADADDR:
                break
            yield ea
            ea += 1


def refs_into(ea: int, size: int, n: int = 16) -> list[str]:
    """Where the references into [ea, ea+size) come from, as locs (at most
    `n`, then how many more)."""
    out = []
    more = 0
    for a in range(ea, ea + max(size, 1)):
        for x in ida.refs_to(a):
            if len(out) < n:
                out.append(names.loc(x.frm))
            else:
                more += 1
    if more:
        out.append(f"… {more} more")
    return out


def parse_hex(text: str) -> tuple[bytes, bytes]:
    """`"48 8b ?? 05"`, `"488b??05"`, `"e8 ? ? ? ?"`, `"4? 8b"`: the bytes
    and the mask of the bits that must match."""
    tokens = text.split() if " " in text.strip() else [text[i : i + 2] for i in range(0, len(text.strip()), 2)]
    data, mask = bytearray(), bytearray()
    for t in tokens:
        t = t.strip()
        if t in ("?", "??"):
            data.append(0)
            mask.append(0)
            continue
        if len(t) != 2 or not all(c in "0123456789abcdefABCDEF?" for c in t):
            raise err.bad_args(f"bad byte {t!r} in {text!r}", 'hex bytes, `??` for any byte: "48 8b ?? 05"')
        hi, lo = t[0], t[1]
        data.append((0 if hi == "?" else int(hi, 16)) << 4 | (0 if lo == "?" else int(lo, 16)))
        mask.append((0 if hi == "?" else 0xF0) | (0 if lo == "?" else 0x0F))
    if not data or not any(mask):
        raise err.bad_args(f"{text!r} has no bytes to look for")
    return bytes(data), bytes(mask)


@command("find_bytes")
def find_bytes(args: dict) -> dict:
    data, mask = parse_hex(args["hex"])
    full = all(m == 0xFF for m in mask)

    def gen():
        for ea in search(data, None if full else mask, image=args.get("image")):
            b = ida.read(ea, len(data)) or b""
            f = ida.func_start(ea)
            yield fmt.row(
                {
                    "address": fmt.addr(ea),
                    "image": ida.image(ea),
                    "bytes": b.hex(),
                    "loc": names.loc(ea),
                    "function": names.qualified(f) if f is not None else None,
                }
            )

    return fmt.rows(gen(), args, field="loc", scan=True)


# -- strings


_WIDE = {2: "utf-16", 4: "utf-32"}


def _printable(c: int, width: int = 1) -> bool:
    """A character of text: ASCII's printable ones, and for a wide string
    any but the controls, the surrogates and U+FFFF, which is no character
    (erased flash is full of it)."""
    if c in (9, 10, 13) or 0x20 <= c < 0x7F:
        return True
    return width > 1 and c >= 0xA0 and not 0xD800 <= c < 0xE000 and c < 0x110000 and c & 0xFFFE != 0xFFFE


def _unit(ea: int, width: int, be: bool) -> int | None:
    b = ida.read(ea, width)
    return int.from_bytes(b, "big" if be else "little") if b and len(b) == width else None


def _edges(ea: int, end: int) -> tuple[int, int]:
    """How far the text around [ea, end) may be read: to the ends of the
    defined strings it is in, and not into one it is no part of. Rust's
    literals lie side by side, with no NUL to stop at."""

    def literal(head: int) -> bool:
        return head != BADADDR and ida_bytes.is_strlit(ida_bytes.get_flags(head))

    lo, hi = 0, BADADDR
    head = ida_bytes.get_item_head(ea)
    if literal(head):
        lo = head
    elif literal(head := ida_bytes.prev_head(ea, 0)):
        lo = head + ida_bytes.get_item_size(head)
    head = ida_bytes.get_item_head(end - 1)
    if literal(head):
        hi = head + ida_bytes.get_item_size(head)
    elif literal(head := ida_bytes.next_head(end - 1, BADADDR)):
        hi = head
    return lo, hi


@command("find_str")
def find_str(args: dict) -> dict:
    """Defined strings containing the text, then the text in raw memory
    where no defined string holds it, with the printable run around it, in
    8-bit, UTF-16 and UTF-32 (the database's byte order); both in any
    case. The memory's text is read once, in slices (`rawtext`)."""
    from . import rawtext
    from .syms import strings

    text = args["text"]
    if not text:
        raise err.bad_args("empty text")
    low = text.lower()
    with_refs = bool(args.get("refs"))
    segs = list(_searchable(args.get("image")))
    indexed = rawtext.holds(text)
    hits: list | None = None  # the defined strings': (start, end, row)

    def in_strings():
        nonlocal hits
        hits = []
        for a, r in strings(args.get("image")):
            if low in r["value"].lower():
                if with_refs:
                    r["refs"] = refs_into(a, r["size"])
                hits.append((a, a + r["size"], r))
                yield fmt.row(dict(r))

    def gen():
        if hits is None:
            yield from in_strings()
        else:
            yield from (fmt.row(dict(r)) for _, _, r in hits)
        defined = [(a, b) for a, b, _ in hits]
        # a raw hit inside a string listed above, or inside the last run of
        # text read below (the hits come in address order), is one of those:
        # found by bisection, not by a scan of every span per hit
        defined.sort()
        starts = [a for a, _ in defined]
        reach = list(itertools.accumulate((b for _, b in defined), max))
        be = ida_ida.inf_is_be()
        for width, enc in (
            (1, "utf-8"),
            (2, "utf-16-be" if be else "utf-16-le"),
            (4, "utf-32-be" if be else "utf-32-le"),
        ):
            run_end = -1
            for ea in (
                rawtext.find(segs, text, width)
                if indexed
                else search(text.encode(enc), image=args.get("image"), nocase=True)
            ):
                i = bisect.bisect_right(starts, ea) - 1
                if ea < run_end or (i >= 0 and ea < reach[i]):
                    continue
                lo = ea
                first, last = _edges(ea, ea + len(text.encode(enc)))
                for _ in range(256):
                    if lo - width < first:
                        break
                    u = _unit(lo - width, width, be)
                    if u is None or not _printable(u, width):
                        break
                    lo -= width
                units = []
                while len(units) < 1024 and lo + (len(units) + 1) * width <= last:
                    u = _unit(lo + len(units) * width, width, be)
                    if u is None or not _printable(u, width):
                        break
                    units.append(u)
                run_end = lo + len(units) * width
                r = {
                    "address": fmt.addr(lo),
                    "value": fmt.text(bytes(units).decode("latin-1") if width == 1 else "".join(map(chr, units))),
                    "size": len(units) * width,
                    "encoding": _WIDE.get(width),
                    "undefined": True,
                }
                if with_refs:
                    r["refs"] = refs_into(lo, run_end - lo)
                yield fmt.row(r)

    if indexed:
        if not args.get("reading"):  # a page the defined strings fill needs no more
            reply = fmt.rows(in_strings(), args, field="value", scan=True)
            if reply.get("truncated"):
                return reply
        going = rawtext.build(segs, ctx.current().over, bool(args.get("reading")))
        if going is not None:
            return {"continue": {"reading": True}, "progress": going}
    return fmt.rows(gen(), args, field="value", scan=True)


# -- constants


def _value(text: str) -> int:
    t = text.strip().replace("_", "")
    try:
        neg = t.startswith("-")
        v = int(t.lstrip("-"), 16) if t.lstrip("-").lower().startswith("0x") else int(t.lstrip("-"), 10)
    except ValueError:
        raise err.bad_args(f"bad value {text!r}", "hex (0x85930c04) or decimal (-8)") from None
    v = -v if neg else v
    if not -(1 << 63) <= v < (1 << 64):
        raise err.bad_args(f"{text.strip()} does not fit in 64 bits")
    return v


def _size(value: int, given) -> int:
    if given:
        size = int(given)
        if size not in (1, 2, 4, 8):
            raise err.bad_args("--size must be 1, 2, 4 or 8")
        if not -(1 << (8 * size - 1)) <= value < (1 << (8 * size)):
            raise err.bad_args(f"{value:#x} does not fit in {size} bytes")
        return size
    return 4 if -(1 << 31) <= value < (1 << 32) else 8


def _in_data(value: int, size: int, image: str | None):
    """Where `value`'s bytes are in data (not an instruction's encoding), at
    the addresses a value of `size` bytes takes (a multiple of its size, up
    to 4): bytes across two fields (a pointer's top byte after a zero word)
    are a coincidence."""
    needle = (value & ((1 << (8 * size)) - 1)).to_bytes(size, "big" if ida_ida.inf_is_be() else "little")
    for ea in search(needle, image=image):
        if ida_bytes.is_code(ida_bytes.get_flags(ida_bytes.get_item_head(ea))):
            continue  # an instruction's encoding is not its operand's value
        if ea % min(size, 4):
            ctx.note("its bytes at unaligned addresses in data are left out (`rda find bytes` finds bytes anywhere)")
            continue
        yield ea


def _places(value: int, image: str | None, sps: list) -> tuple[set[int], set[int]]:
    """Where a 32-bit `value` is: the functions using it, its addresses in
    data."""
    funcs = set()
    for sp in sps:
        for ea, *_ in sp.operands.find(value, 4):
            f = ida.func_start(ea)
            if f is not None:
                funcs.add(f)
    return funcs, set(_in_data(value, 4, image))


def _addressed(value: int, sps: list) -> list[tuple[int, str, None, None]]:
    """The instructions of `sps` using `value` as an address built in two
    halves (`ADRP`, then a `@PAGEOFF` load, store or `ADD`), as IDA read
    them. A small value is no address worth listing."""
    from .xrefs import addressed

    v = value & codeindex.M64
    if v < SMALL:
        return []
    ranges = [r for sp in sps for r in sp.ranges]
    return [(ea, "address", None, None) for ea in addressed(v) if any(s <= ea < e for s, e in ranges)]


def _const_rows(
    value: int,
    size: int,
    image: str | None,
    sps: list,
    half: str | None = None,
    near=None,
    data=True,
    address=False,
):
    """(address, row) of `value`'s uses in code (`sps`, their operands
    indexed) and data, in address order; `near` (functions, data
    addresses): only those in one of the functions, or a word from one of
    the addresses. `data`: look in data too. `address`: the instructions
    building it as an address too."""

    def code_rows():
        hits = {h[0]: h for sp in sps for h in sp.operands.find(value, size)}
        for h in _addressed(value, sps) if address else ():
            hits.setdefault(h[0], h)
        for ea, kind, reg, to in (hits[h] for h in sorted(hits)):
            f = ida.func_start(ea)
            if near is not None and f not in near[0]:
                continue
            yield (
                ea,
                {
                    "address": fmt.addr(ea),
                    "image": ida.image(ea),
                    "loc": names.loc(ea),
                    "function": names.qualified(f) if f is not None else None,
                    "kind": kind,
                    "half": half,
                    "register": reg,
                    "to": names.loc(to) if to is not None else None,
                    "text": fmt.text(codeindex.text(ea)),
                },
            )

    def data_rows():
        if not data:
            return
        for ea in _in_data(value, size, image):
            if near is not None and ea - 4 not in near[1] and ea + 4 not in near[1]:
                continue
            yield (
                ea,
                {
                    "address": fmt.addr(ea),
                    "image": ida.image(ea),
                    "loc": names.loc(ea),
                    "kind": "data",
                    "half": half,
                    "refs": refs_into(ea, size, 5),
                },
            )

    return heapq.merge(code_rows(), data_rows(), key=lambda x: x[0])


SMALL = 0x10000
"""A half below this fits one instruction's immediate (`#4`, `#0x15`): it
is in every function, and means something only beside the other half."""


@command("find_const")
def find_const(args: dict) -> dict:
    """In code, an instruction operand equal to the value (an immediate,
    IDA's merged macros whole; a displacement), a register it is built in,
    or an address it is built as in two halves; in data, its bytes in the database's byte order, aligned, with the
    references into each hit (literal pools). `halves`: a 64-bit value's
    two 32-bit halves, each on its own (stored or built apart); a zero half
    is left out, and a small one (below SMALL) counts only near the other:
    in the same function, or the next word in data."""
    value = _value(str(args["value"]))
    image = args.get("image")
    function = args.get("function")  # -f 'function ~ X': only those functions' code, no data
    kinds = args.get("kinds")  # -f 'kind = …': only the rows it can keep
    code = kinds is None or any(k != "data" for k in kinds)
    data = not function and (kinds is None or "data" in kinds)
    sps = codeindex.spans("operands", image, function=function, keep=bool(args.get("indexing"))) if code else []
    going = codeindex.build(sps, "operands")
    if going is not None:
        return {"continue": {"indexing": True}, "progress": going}
    v = value & ((1 << 64) - 1)
    halves = bool(args.get("halves"))
    if halves and not v >> 32:  # one value of a loop's: no reason to stop it
        ctx.note(f"{fmt.hx(value)} fits in 32 bits: it has no halves, so the value itself was looked for")
        halves = False
    if halves:
        lo, hi = v & 0xFFFFFFFF, v >> 32
        halves = [(name, h) for name, h in (("low", lo), ("high", hi)) if h]
        if len(halves) == 1:
            if hi < SMALL:
                raise err.bad_args(
                    f"{fmt.hx(value)}'s halves are 0 and {fmt.hx(hi)}: alone, each is in every function",
                    f"`rda find const {fmt.hx(value)}` finds the whole value",
                )
            ctx.note(f"{fmt.hx(value)}'s low half is 0, which is everywhere: only the high half")
        found = []
        for name, h in halves:
            other = next((o for n, o in halves if n != name), None)
            near = _places(other, image, sps) if h < SMALL and other is not None else None
            found.append(_const_rows(h, 4, image, sps, name, near, data))
        if any(h < SMALL for _, h in halves) and len(halves) == 2:
            ctx.note("a half below 0x10000 counts only near the other: in the same function, or the next word in data")
        hits = heapq.merge(*found, key=lambda x: x[0])
    else:
        hits = _const_rows(value, _size(value, args.get("size")), image, sps, data=data, address=True)
        if not function and kinds is None and v >= SMALL:  # none anywhere: an address may be reached from below
            from .xrefs import near_below

            first = next(hits, None)
            near = near_below(v) if first is None else None
            if near:
                ctx.note(f"no instruction or data holds {fmt.hx(value)}; as an address, {near}")
            hits = itertools.chain([first] if first is not None else [], hits)
    return fmt.rows((fmt.row(r) for _, r in hits), args, field="loc", scan=True)


# -- instructions


_WORD = re.compile(r"(?:0x)?[0-9A-Fa-f]{6,}|[A-Za-z_$][\w$@.]*_[\w$@.]+")  # an address, a name with an _


def _xref_instead(pattern: str) -> str:
    """What answers at once when the pattern names a place: its uses are
    IDA's references (` (`rda xref to X` lists X's uses at once)`)."""
    for w in _WORD.findall(pattern):
        ea = target.lookup(w)
        if ea is not None and ida.seg(ea) is not None:
            return f" (`rda xref to {fmt.word(w)}` lists its uses at once)"
    return ""


@command("find_insn")
def find_insn(args: dict) -> dict:
    """Instructions whose text (as `dis` prints it) contains the pattern:
    case and spacing don't matter (`ldr x8, [x19, #0x550]`); with `regex`,
    a regular expression on the text as printed (case-insensitive)."""
    pattern = args["pattern"]
    if args.get("regex"):
        try:
            rx = re.compile(pattern, re.I | re.M)
        except re.error as e:
            raise err.bad_args(f"bad regex {pattern!r}: {e}") from None

        def lines(seg):
            return seg.texts.matching(rx.search, lambda blob, pos: (m := rx.search(blob, pos)) and m.span())
    else:
        want = codeindex.normal(pattern)
        if not want:
            raise err.bad_args("empty pattern")

        def lines(seg):
            def find(blob, pos):
                i = blob.find(want, pos)
                return (i, i + len(want)) if i >= 0 else None

            return seg.normal.matching(lambda t: want in t, find)

    lo = target.resolve(args["start"]) if args.get("start") else None
    hi = target.resolve(args["end"]) if args.get("end") else None
    sps = codeindex.spans("text", args.get("image"), lo, hi, args.get("function"), keep=bool(args.get("indexing")))
    going = codeindex.build(sps, "text")
    if going is not None:
        return {"continue": {"indexing": True}, "progress": going + _xref_instead(pattern)}

    def gen():
        for seg in sps:
            if not seg.heads:
                continue
            for i in lines(seg):
                ea = seg.heads[i]
                if (lo is not None and ea < lo) or (hi is not None and ea > hi):
                    continue
                f = ida.func_start(ea)
                yield fmt.row(
                    {
                        "address": fmt.addr(ea),
                        "image": ida.image(ea),
                        "loc": names.loc(ea),
                        "function": names.qualified(f) if f is not None else None,
                        "text": fmt.text(seg.texts[i]),
                    }
                )

    return fmt.rows(gen(), args, field="loc", scan=True)


# -- system registers

# An instruction's top two bytes (little-endian: its last two) when it may
# be MRS, MSR or MSR (immediate): 0xd5, then 00LXXXXX
_NEXT = frozenset([*range(0x00, 0x08), *range(0x10, 0x20), *range(0x30, 0x40)])
_SPELLED = re.compile(r"^S([0-3])_([0-7])_C(\d{1,2})_C(\d{1,2})_([0-7])$", re.I)
_CHUNK = 1 << 24


def _access(w: int) -> tuple[tuple, bool] | None:
    """A system register's access: MRS and MSR (1101 0101 00 L 1 o0 op1 CRn
    CRm op2 Rt: the register op0 op1 CRn CRm op2, read when L), MSR
    (immediate) (a PSTATE field: op1, op2, written). The register's key,
    and whether it is a write."""
    if w & 0xFFD00000 == 0xD5100000:
        return (2 + (w >> 19 & 1), w >> 16 & 7, w >> 12 & 15, w >> 8 & 15, w >> 5 & 7), not w >> 21 & 1
    if w & 0xFFF8F01F == 0xD500401F:
        return ("pstate", w >> 16 & 7, w >> 5 & 7), True
    return None


def spelled(key: tuple) -> str | None:
    """A register's encoding as LLVM spells it (`S3_5_C15_C6_2`); none for a
    PSTATE field."""
    return None if key[0] == "pstate" else "S{}_{}_C{}_C{}_{}".format(*key)


def _accesses(ranges):
    """Each system register access in `ranges`, in address order: (ea, key,
    write). The top bytes are found by `bytes.find` (memchr, SIMD): ten
    times a regex's speed over a kernelcache, which tries a byte class at
    every offset."""
    for lo, hi in ranges:
        lo = (lo + 3) & ~3
        for at in range(lo, hi, _CHUNK):
            b = ida_bytes.get_bytes(at, min(_CHUNK, hi - at)) or b""
            find = b.find
            j = find(b"\xd5", 3)
            while j >= 0:
                i = j - 3  # the word's start
                if not i & 3 and b[j - 1] in _NEXT:
                    a = _access(int.from_bytes(b[i : j + 1], "little"))
                    if a is not None and ida_bytes.is_code(ida_bytes.get_flags(at + i)):
                        yield at + i, *a
                j = find(b"\xd5", j + 1)


def _named(ea: int, write: bool) -> str:
    """The register as `dis` prints it at `ea`: `MRS X8, NAME`, `MSR NAME,
    X8`, `MSR DAIFSet, #2`."""
    return _operands(ea, write)[0]


def _operands(ea: int, write: bool) -> tuple[str, str]:
    """The register and the other operand: what is read into, or written."""
    ops = codeindex.text(ea).split(None, 1)[1:]
    parts = ops[0].split(", ", 1) if ops else []
    if len(parts) < 2:
        return (parts[0] if parts else ""), ""
    return (parts[0], parts[1]) if write else (parts[1], parts[0])


def named_sysreg(ea: int) -> tuple[str, bool, str | None] | None:
    """The system register the instruction at `ea` reads or writes, as
    `dis` names it; whether it writes; what (`X8`, `0x1`). None: not MRS
    or MSR."""
    a = _access(ida_bytes.get_dword(ea))
    if a is None:
        return None
    name, other = _operands(ea, a[1])
    if not a[1]:
        return name, False, None
    return name, True, fmt.hx(int(other[1:], 0)) if other.startswith("#") else other


def _names(hits) -> dict:
    """Each register's name as `dis` prints it, at its first access."""
    named = {}
    for ea, k, w in hits:
        if k not in named:
            named[k] = _named(ea, w)
    return named


@command("find_sysreg")
def find_sysreg(args: dict) -> dict:
    """The reads and writes of a system register (MRS, MSR, and MSR
    (immediate) of a PSTATE field), by its encoding (`S3_5_C15_C6_2`) or the
    name `dis` prints for it (IDA's, Apple's): whatever IDA calls it."""
    if ida_ida.inf_get_procname() != "ARM" or not ida_ida.inf_is_64bit():
        raise err.bad_args("find sysreg reads ARM64's MRS and MSR", "find insn searches the instructions' text")
    reg = args["reg"].strip()
    image = args.get("image")
    if args.get("function"):
        ranges = codeindex._functions_named(args["function"], image)
    else:
        ranges = [(si.start_ea, si.end_ea) for si in codeindex.code_segments(image)]
    hits = list(_accesses(ranges))
    m = _SPELLED.match(reg)
    if m:
        k = tuple(int(x) for x in m.groups())
        if k[2] > 15 or k[3] > 15:
            raise err.bad_args(f"{reg!r}: CRn and CRm are 0 to 15")
        keys = {k}
    else:
        named = _names(hits)
        keys = {k for k, n in named.items() if n.upper() == reg.upper()}
        if not keys and (image or args.get("function")):  # none here: the name, from the whole database
            named = _names(_accesses([(si.start_ea, si.end_ea) for si in codeindex.code_segments()]))
            keys = {k for k, n in named.items() if n.upper() == reg.upper()}
        if not keys:
            import difflib

            near = difflib.get_close_matches(reg.upper(), {n.upper() for n in named.values()}, n=4, cutoff=0.6)
            hint = f"names here near it: {', '.join(near)}; " if near else ""
            raise err.not_found(
                f"no MRS or MSR here names {reg}",
                hint + "a register's encoding (S3_5_C15_C6_2) finds it whatever IDA calls it",
            )
    want = {"read": False, "write": True}.get(args.get("access") or "")

    def gen():
        for ea, k, w in hits:
            if k not in keys or (want is not None and w != want):
                continue
            f = ida.func_start(ea)
            yield fmt.row(
                {
                    "address": fmt.addr(ea),
                    "image": ida.image(ea),
                    "loc": names.loc(ea),
                    "function": names.qualified(f) if f is not None else None,
                    "access": "write" if w else "read",
                    "encoding": spelled(k),
                    "text": fmt.text(codeindex.text(ea)),
                }
            )

    return fmt.rows(gen(), args, field="loc", scan=True)


# -- crypto


def _sig(algo: str, width: int, words: str) -> tuple[str, int, bytes]:
    return algo, width, bytes.fromhex(words.replace(" ", ""))


SIGNATURES = [  # big-endian words; each `width` bytes is swapped on a little-endian database
    _sig("SHA-256 round constants", 4, "428a2f98 71374491 b5c0fbcf"),
    _sig("SHA-256 initial hash", 4, "6a09e667 bb67ae85 3c6ef372"),
    _sig("SHA-512 round constants", 8, "428a2f98d728ae22 7137449123ef65cd"),
    _sig("SHA-512 initial hash", 8, "6a09e667f3bcc908 bb67ae8584caa73b"),
    _sig("MD5/SHA-1 initial state", 4, "67452301 efcdab89 98badcfe"),
    _sig("MD5 sine table", 4, "d76aa478 e8c7b756 242070db"),
    _sig("SHA-1 round constant", 4, "5a827999"),
    _sig("AES S-box", 1, "637c777bf26b6fc53001672b"),
    _sig("AES inverse S-box", 1, "52096ad53036a538bf40"),
    _sig("AES T-table (Te0)", 4, "c66363a5 f87c7c84 ee777799"),
    _sig("AES T-table (Td0)", 4, "51f4a750 7e416553 1a17a4c3"),
    _sig("CRC-32 table", 4, "00000000 77073096 ee0e612c"),
    _sig("CRC-32 polynomial (reflected)", 4, "edb88320"),
    _sig("CRC-32 polynomial", 4, "04c11db7"),
    _sig("CRC-32C polynomial (reflected)", 4, "82f63b78"),
    _sig("Blowfish P-array", 4, "243f6a88 85a308d3 13198a2e"),
    _sig("TEA/XTEA delta", 4, "9e3779b9"),
    ("ChaCha/Salsa20 constant", 1, b"expand 32-byte k"),
    ("Base64 alphabet", 1, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
]

NAME_HINTS = (
    "aes", "sha", "md5", "hmac", "des", "cipher", "encrypt", "decrypt", "crypt", "rot13", "rot47",
    "base64", "chacha", "ed25519", "rsa", "ecdh", "ecdsa", "blowfish", "twofish", "tea", "crc",
)  # fmt: skip


def words(name: str) -> list[str]:
    """A name's words, lower case: split at other characters and at
    camelCase humps, digits kept with the word before them (`RSAPublicKey`:
    rsa public key; `SHA256Init`: sha256 init)."""
    out, w = [], ""
    for i, c in enumerate(name):
        prev = name[i - 1] if i else " "
        nxt_lower = i + 1 < len(name) and name[i + 1].islower()
        hump = c.isupper() and (prev.islower() or prev.isdigit() or (prev.isupper() and nxt_lower))
        if not c.isalnum() or hump:
            if w:
                out.append(w.lower())
            w = ""
        if c.isalnum():
            w += c
    if w:
        out.append(w.lower())
    return out


def _hint(name: str) -> str | None:
    """The word of `name` a crypto hint matches: a short hint the word or
    its start before digits (sha256, des3), a long one inside a word."""
    for w in words(name):
        for h in NAME_HINTS:
            if len(h) >= 5 and h in w:
                return w
            if w.startswith(h) and (len(w) == len(h) or w[len(h)].isdigit()):
                return w
    return None


@command("find_crypto")
def find_crypto(args: dict) -> dict:
    """Crypto and checksum constants (in data and in code: an immediate is
    in the instruction's bytes), then functions whose names suggest crypto."""
    be = ida_ida.inf_is_be()

    def gen():
        rows = []
        for algo, width, sig in SIGNATURES:
            needle = sig
            if not be and width > 1:
                needle = b"".join(sig[i : i + width][::-1] for i in range(0, len(sig), width))
            for ea in search(needle, image=args.get("image")):
                f = ida.func_start(ea)
                users = sorted({names.qualified(u) for u in _users(ea, len(needle))} - {None})
                rows.append(
                    (
                        ea,
                        {
                            "address": fmt.addr(ea),
                            "image": ida.image(ea),
                            "loc": names.loc(ea),
                            "algorithm": algo,
                            "kind": "constant",
                            "function": names.qualified(f) if f is not None else None,
                            "used_by": users[:8],
                        },
                    )
                )
        rows.sort(key=lambda x: x[0])
        for _, r in rows:
            yield fmt.row(r)
        for f in ida.functions(image=args.get("image")):
            w = _hint(names.qualified(f) or "")
            if w is not None:
                yield fmt.row(
                    {
                        "address": fmt.addr(f),
                        "loc": names.loc(f),
                        "algorithm": f"name contains '{w}'",
                        "kind": "name",
                        "function": names.qualified(f),
                    }
                )

    return fmt.rows(gen(), args, field="algorithm")


def _users(ea: int, size: int):
    """The functions referring into [ea, ea+size)."""
    for a in range(ea, ea + size):
        for x in ida.refs_to(a):
            f = ida.func_start(x.frm)
            if f is not None:
                yield f
