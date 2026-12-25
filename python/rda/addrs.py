"""`xref to` data: the loads and stores whose address the code computes,
where IDA refers to the base alone: a global, a stride times an index, an
offset, in one instruction or over several; atomics too; and the calls of
memset, bzero, memcpy and memmove that write (read) a constant number of
bytes there. And those at an offset from any pointer (`through`).

What a function accesses comes from one of two readers, the same tuples
(regflow.py) from both: AArch64's instructions (a64.py), and Hex-Rays'
microcode for every other processor it decompiles (micro.py).

A register's value (affine.Form) follows the function's blocks: kept where
every way in agrees, one of several where branches differ, a pointer or a
counter stepping by a constant made a stride; through stack slots
(spills); a call forgets the registers it may change. `i & 3`, a bit field
and a shift to the right bound an index; a comparison doesn't (`if (i <
4)`), so a table's row may be the next variable's. A value loaded from
memory, an argument, a call's result is opaque (affine's root), but for a
pointer IDA reads in a literal pool. A signed pointer the code checks is
the same one; what is read through it is most likely a vtable's slot.

Only the functions using an address in the target's object (_Object), or
right beside it, are read, at most BUDGET of them, the nearest first, each
once per code revision. An access belongs to the object it starts in, not
the one its code names: a loop down an array's end names the next. An
index into the data item holding the target (a typed array) may be any;
elsewhere, one over CAP (another table, most likely) is counted in a note,
not listed, and one taking an access out of a structure or an array
someone typed (annot.applied) is another object's, also in a note. One
starting in another object is left out: `all` lists it."""

import bisect
import re
import sys
import zlib
from typing import NamedTuple

import ida_bytes
import ida_ida
import ida_idp
import ida_name
import ida_typeinf
import ida_ua
import ida_xref

from . import a64, affine, annot, ctx, err, fmt, hooks, ida, micro, names, persist, regflow

WINDOW = 0x10000  # how far from a target a base may be, where nothing says where its object starts and ends
_SCAN = 1 << 20  # the bytes references are looked for at: 0.5 s
_NEAR = 0x100  # how far outside an object code may take an address for it: `a[i - 1]`, an unrolled loop's from its end
_MERGED = 0x1000  # and where compilers reach several variables from one address: not on x86
CAP = 64  # the largest index from another item a row shows
BUDGET = 256  # the functions read for a target, those taking the nearest addresses first
_BEFORE = 2  # the elements below an array at which code may count it from: `a[i - 1]`
_COVER = 32  # the widest access (LDP Q): how far below a target one may start

_cache: dict = {
    "rev": None,
    "callees": regflow.Callees({}, frozenset()),  # the functions the readers know
    "ident": None,
    "funcs": {},  # function entry → its accesses
    "cands": {},  # a target → the functions to read for it
    "parts": [],  # (first function, the next part's, part) an earlier process kept, not read yet (persist.py)
    "stale": set(),  # functions an operand of changed in since: not taken from those
    "edits": 0,  # the changed operands (hooks.op_edits) known here
    "of": None,  # the revision and the edits `cands` are of
    "flags": None,  # the revision `noret` is of
    "noret": frozenset(),  # the functions that never return: code after their calls isn't reached
    "added": 0,  # changes to `funcs`; the one persist wrote
    "written": -1,
    "had": -1,  # and what it was when the parts were found
}
_HOW = {regflow.LOAD: "loaded", regflow.CALL: "returned", regflow.AUTH: "authenticated"}
_ALL = 1 << 62  # `--all`: no cap on an index, no budget on the functions


class Hit:
    """An access reaching the target: where, how, with which indexes."""

    def __init__(self, acc: regflow.Access, k, value=None, other: bool = False):
        self.ea, self.acc, self.k, self.value = acc.ea, acc, k, value
        self.other = other  # an index from another object (`--all` alone lists it)

    def row(self) -> dict:
        a, root, k = self.acc, self.acc.root, self.k
        expr = names.loc(a.base)
        if root:
            expr = "p" if affine.LOST <= root < 0 else reader().reg_name(abs(root))
        if a.off:
            expr += f"+{a.off:#x}" if a.off > 0 else f"-{-a.off:#x}"
        down = [lo < 0 >= hi for lo, hi in zip(*affine.ranges(len(a.strides), a.most, a.least), strict=True)]
        for s, v, neg in zip(a.strides, "kj", down, strict=False):
            expr += f"{'-' if neg else '+'}{s:#x}*{v}"
        if k is not None and len(k) == len(down):
            k = tuple(-n if neg else n for n, neg in zip(k, down, strict=True))
        f = ida.func_start(self.ea)
        return fmt.row(
            {
                "from": fmt.addr(self.ea),
                "image": ida.image(self.ea),
                "function": names.qualified(f) if f is not None else None,
                "loc": names.loc(self.ea),
                "kind": "write" if a.write else "read",
                "size": a.size,
                "expr": expr,
                "base": _origin(root) if root else None,
                "k": (k[0] if len(k) == 1 else list(k)) if k is not None else None,
                "call": a.call,
                "value": (self.value or reader().stored(self.ea)) if a.write else None,
                "other": True if self.other else None,
            }
        )


def _value(acc: regflow.Access, off: int, width: int) -> str | None:
    """What the access writes in `width` bytes, `off` into it: of a pair's
    two numbers, the one there."""
    if type(acc.value) is not tuple:
        return acc.value
    each = acc.size // len(acc.value)
    of = acc.value[max(off, 0) // each : (max(off, 0) + width - 1) // each + 1]
    return None if None in of or not of else of[0] if len(set(of)) == 1 else ", ".join(of)


def _origin(root: int) -> str:
    """Where a root's register got its value: on entry, from a load, from a call."""
    if root < affine.LOST:
        return "on entry"
    if root == affine.MERGED:
        return "from more than one place"
    if root == affine.LOST:
        return "unknown"
    how = _HOW.get(regflow.kind(root))
    return f"{how} at {names.loc(regflow.where(root))}" if how is not None else "on entry"


def reader():
    """What reads this database's code: AArch64's instructions, or Hex-Rays'
    microcode for the processors it decompiles; None: nothing does."""
    if ida_idp.ph_get_id() == ida_idp.PLFM_ARM and ida_ida.inf_is_64bit():
        return a64
    return micro if micro.supported() else None


def _accesses(f: int) -> list[regflow.Access]:
    got = _cache["funcs"].get(f)
    if got and type(got[0]) is tuple:  # from disk
        got = _cache["funcs"][f] = [regflow.Access._make(a) for a in got]
    if got is None:
        try:
            got = reader().analyse(f, _cache["callees"])
        except err.Err as e:
            got = e.msg  # why it can't be read (_note_unread)
        except Exception as e:  # noqa: BLE001 (one function's: the others have their answer, and the note says so)
            got = f"rda failed on it, please report: {type(e).__name__}: {e}"
        _cache["funcs"][f] = got
        _cache["added"] += 1
    return [] if isinstance(got, str) else got


def _note_unread(funcs: list[int]) -> None:
    """The functions that couldn't be read (Hex-Rays makes no microcode of
    them): their accesses are in no answer."""
    unread = [f for f in funcs if isinstance(_cache["funcs"].get(f), str)]
    if unread:
        some = ", ".join(f"{names.loc(f)} ({_cache['funcs'][f]})" for f in unread[:3])
        ctx.note(
            f"{len(unread)} function{'s' if len(unread) > 1 else ''} can't be read, whose accesses are not "
            f"here: {some}{', …' if len(unread) > 3 else ''}"
        )


def _candidates(
    target: int, size: int, period: int, obj: "_Object", lo: int, hi: int, want: str, budget: int
) -> tuple[list[int], bool]:
    """The functions to read for a target in `obj`: those referring to [lo,
    hi) that take an address there and use it as one (`takes`), or access a
    fixed address that may cover the target (a pair, a word in a qword, an
    element's field for `period`; one at the target is IDA's own row), and
    those with an address there in them as a number (_numbers); nearest the
    target first: (at most `budget` of them, whether more were left)."""
    parts = [(lo, hi)] if hi - lo <= _SCAN else [(lo, lo + WINDOW), _around(target, lo, hi)]
    refs = []
    if not obj.extern:
        refs = [(abs(to - target), to, ea, True) for a, b in parts for to, ea in _numbers(a, min(b, obj.end))]
    x = ida_xref.xrefblk_t()
    for ea in (ea for part in parts for ea in range(*part)):
        ok = x.first_to(ea, ida_xref.XREF_NOFLOW)
        while ok:
            if x.iscode == 0:
                refs.append((abs(ea - target), ea, x.frm, obj.extern and ea == obj.start))
            ok = x.next_to()
    # code that reaches it by the address in the global offset table
    refs += [
        (d, ea, r.frm, True)
        for d, ea, cell, _ in refs
        if ida.pointed(cell) == ea
        for r in ida.refs_to(cell, ida_xref.XREF_DATA)
    ]
    refs.sort()
    image = ida.image(target)
    found: list[int] = []
    done: set[int] = set()
    for _, ea, frm, through in refs:
        f = ida.func_start(frm)
        if f is None or f in done:
            continue
        if image is not None and ida.image(f) != image or want and want not in (names.qualified(f) or "").lower():
            done.add(f)
            continue
        if period:
            r = (ea - target) % period
            near = ea >= target - max(_COVER, _BEFORE * period) and (r < size or r >= period - _COVER)
        else:
            near = target - _COVER <= ea < target + size and ea != target
        if not near and not through and not reader().takes(frm, ea):
            continue  # another of the function's references may
        if len(found) == budget:
            return found, True
        found.append(f)
        done.add(f)
    return found, False


def _numbers(start: int, end: int) -> list[tuple[int, int]]:
    """The code that has an address in [start, end) in it as a number IDA
    left one, each with that address: x86's `add rax, 403940h`, and 32-bit
    code's distance from the global offset table (`[ebp+90Ch]`)."""
    if ida_idp.ph_get_id() != ida_idp.PLFM_386 or start >= end:
        return []
    bases = []
    if not micro.moves() and start >= micro.LOW and end <= (1 << 31 if ida.width() == 8 else 1 << 32):
        bases.append(0)
    if ida.width() == 4 and (got := ida_name.get_name_ea(ida.BADADDR, micro.GOT)) != ida.BADADDR:
        bases.append(got)
    out = []
    for si in filter(ida.is_code_seg, ida.segments()) if bases else ():
        code = ida_bytes.get_bytes(si.start_ea, si.end_ea - si.start_ea) or b""
        for base in bases:
            for at in _within(code, start - base, end - base):
                insn = ida_ua.insn_t()
                if not ida_ua.decode_insn(insn, ida_bytes.get_item_head(si.start_ea + at)):
                    continue
                for o in insn.ops:
                    if o.type in (ida_ua.o_imm, ida_ua.o_displ, ida_ua.o_mem):
                        to = (o.value if o.type == ida_ua.o_imm else o.addr) + base & 0xFFFFFFFF
                        if start <= to < end and insn.ea + o.offb == si.start_ea + at:
                            out.append((to, insn.ea))
    return out


def _within(code: bytes, lo: int, hi: int):
    """Where `code` has a 32-bit number in [lo, hi), below 0 or not."""
    last = hi - 1
    for top in range(lo >> 24, (last >> 24) + 1):  # its two upper bytes first: a search for one byte is fast
        a, b = (n >> 16 & 0xFF for n in (max(lo, top << 24), min(last, (top << 24) + 0xFFFFFF)))
        third = b"\\x%02x" % a if a == b else b"[\\x%02x-\\x%02x]" % (a, b)
        upper = third + b"(?=\\x%02x)" % (top & 0xFF)
        for m in re.finditer(upper, code):
            at = m.start() - 2
            if at >= 0 and lo <= int.from_bytes(code[at : at + 4], "little", signed=lo < 0) < hi:
                yield at


def _around(target: int, lo: int, hi: int) -> tuple[int, int]:
    return max(lo + WINDOW, target - WINDOW), min(hi, target + WINDOW)


def wanted(ea: int) -> bool:
    """`xref to ea` reads the computed accesses: data's, where code can be
    read (an import's own address has none)."""
    if reader() is None or names.vtable_slot(ea) is not None:
        return False
    si = ida.seg(ea)
    if si is None:
        return False
    if ida.is_extern(si):  # a place in another file's variable
        return (ida.room(ea) or (ida_bytes.get_item_head(ea),))[0] != ea
    return not ida.is_code_seg(si) or not ida_bytes.is_code(ida_bytes.get_flags(ida_bytes.get_item_head(ea)))


def width(ea: int) -> int:
    """The bytes `xref to ea` covers: the data item it starts, else one."""
    if ida_bytes.get_item_head(ea) == ea and not ida_bytes.is_code(ida_bytes.get_flags(ea)):
        return max(1, ida_bytes.get_item_size(ea))
    return 1


def _named(wanted, ends=("",)) -> dict[int, str]:
    """What has one of the names, as C's or a thunk's, by address."""
    out = {}
    for name in wanted:
        for form in ("", ".", "_", "__", "___", "j_", "j__", "j___", "j____"):  # `.memcpy`: an ELF file's stub
            for end in ends:
                if (ea := ida_name.get_name_ea(ida.BADADDR, form + name + end)) != ida.BADADDR:
                    out[ea] = name
    return out


def _probes() -> frozenset[int]:
    """The functions that check there is room for a large frame, and the
    cells holding one's address."""
    numbered = [f"{of}{n}" for of in ("", "_ptr") for n in ("", "_0", "_1", "_2", "_3")]
    return frozenset(_named(("chkstk", "chkstk_darwin", "thread_chkstk_darwin"), numbered))


def _fresh() -> None:
    """What was read holds for the code as it is now. A changed operand
    has its function read again, and a function that now returns, or no
    longer does, its callers."""
    rev, callees = hooks.flow_revision(), regflow.Callees(_named(regflow.BULK), _probes())
    if _cache["flags"] != hooks.code_revision():
        was, now = _cache["noret"], frozenset(f for f in ida.functions() if ida.is_noret(f))
        _cache.update(flags=hooks.code_revision(), noret=now)
        if _cache["rev"] == rev:
            _forget(_callers(was ^ now))
    if (_cache["rev"], _cache["callees"]) != (rev, callees):
        ident = {
            "package": __name__.split(".")[0],
            "python": list(sys.version_info[:2]),
            "bulk": sorted([ea, n] for ea, n in callees.bulk.items()),
            "probes": sorted(callees.probes),
        }
        _cache.update(rev=rev, callees=callees, ident=ident, funcs={}, cands={}, parts=[], stale=set(), written=-1)
        _cache["added"] += 1
        _cache["edits"] = hooks.op_edits(0)[1]
        if m := persist.kept("accesses", ida.idb_path(), ident):
            first = m["first"]
            _cache["parts"] = list(zip(first, [*first[1:], ida.BADADDR], m["parts"], strict=True))
            _cache["had"] = _cache["added"]
            _forget(m["edits"])
            _forget(_callers(_cache["noret"].symmetric_difference(m["noret"])))
            _cache["edits"] = m["since"]
    edits, _cache["edits"] = hooks.op_edits(_cache["edits"])
    _forget(edits)
    if _cache["of"] != (now := (hooks.revision(), _cache["edits"])):
        _cache.update(of=now, cands={})


def _callers(fs) -> list[int]:
    return [x.frm for f in fs for x in ida.refs_to(f, ida_xref.XREF_CODE)]


def _forget(edits: list[int]) -> None:
    """The functions holding `edits` are read again: each that shares a
    tail, and those that refer to data (a literal)."""
    fs = set()
    for ea in edits:
        at = [ea] if ida.func_start(ea) is not None else [x.frm for x in ida.refs_to(ea, ida_xref.XREF_DATA)]
        fs.update(f for a in at for f in ida.holders(a))
    if fs:
        _cache["stale"] |= fs
        _cache["added"] += 1
    for f in fs:
        _cache["funcs"].pop(f, None)


def _snapshot():
    """For persist: every function read, by this process or the one before,
    if the code is as it was then. Copies, and no IDA API: another thread
    writes them."""
    funcs, rev, parts = _cache["funcs"], _cache["rev"], _cache["parts"]
    if not funcs or rev != hooks.peek("flow"):
        return None
    token = _cache["added"]
    if parts and token == _cache["had"]:
        return None  # nothing the parts don't have
    for p in list(parts):
        for f, v in persist.read(p[2]).items():
            if f not in _cache["stale"]:
                funcs.setdefault(f, v)
    parts.clear()
    items = {f: v if isinstance(v, str) else [tuple(a) for a in v] for f, v in list(funcs.items())}
    edits = hooks.op_edits(_cache["edits"])[0]
    if _cache["funcs"] is not funcs or hooks.peek("flow") != rev:
        return None  # started over meanwhile
    more = {"edits": edits, "noret": sorted(_cache["noret"])}
    return _cache["ident"], items, more, token != _cache["written"], token


def _written(token: int, _parts: dict) -> None:
    _cache["written"] = token


persist.offer("accesses", _snapshot, _written, part=1000)


def _kept(funcs: list[int], over) -> bool:
    """Read what an earlier process kept of `funcs`: False when out of time."""
    read, parts = _cache["funcs"], _cache["parts"]
    missing = sorted(f for f in funcs if f not in read) if parts else []
    made = 0
    for p in list(parts):
        if bisect.bisect_left(missing, p[0]) == bisect.bisect_left(missing, p[1]):
            continue  # none of them is in it
        if made and over():
            return False
        try:
            read.update((f, v) for f, v in persist.read(p[2]).items() if f not in _cache["stale"] and f not in read)
        except (OSError, ValueError, EOFError, TypeError, zlib.error):
            parts.clear()  # the rest is read from the code again
            return True
        if p in parts:  # the keeper's thread may have read the rest (_snapshot)
            parts.remove(p)
        made += 1
    if made and not parts and _cache["added"] == _cache["had"]:
        _cache["written"] = _cache["added"]  # what is on disk
    return True


def _read(funcs: list[int], what: str) -> dict | None:
    """None once every one of `funcs` is read, else a `continue` reply.
    One function at least each slice: finding them may take the slice."""
    c = ctx.current()
    read = _cache["funcs"]
    if not _kept(funcs, c.over):
        return {"continue": {"computing": True}, "progress": f"reading what an earlier IDA process kept {what}"}
    made = 0
    for f in funcs:
        if f in read:
            continue
        if made and c.over():
            done = sum(1 for g in funcs if g in read)
            return {
                "continue": {"computing": True},
                "progress": f"reading the {len(funcs)} functions {what}: {done} done",
            }
        _accesses(f)
        made += 1
    return None


class _Object(NamedTuple):
    """What holds a target, by the symbols the database was opened with
    (_symbol): a table ends where the next object starts."""

    start: int  # its symbol's address; its string's; the section's start
    end: int  # the next symbol's; the section's end
    before: int  # where the object before it starts
    known: bool  # whether a symbol (or a string) says where it starts
    ends: bool  # and one where it ends
    extern: bool  # an object file's undefined symbol: IDA gives it 8 bytes, whatever its size

    def owns(self, a: regflow.Access) -> bool:
        """Whether an access by an index is to this object: it starts in it;
        or, where the code counts from something unknown, a record or two
        before (`table[i - 1]`), if that is nearer than the start of the
        object there, or no two such records fit in that one; or right
        past its end, only going down (`end[-i]`)."""
        if self.extern:
            return a.base == self.start
        at, s = a.base + a.off, a.strides[-1]
        if self.start <= at < self.end:
            return True
        if a.begins:
            return False
        least, most = affine.ranges(len(a.strides), a.most, a.least)
        if at >= self.end:
            return any(least) and not any(most) and at - self.end < s
        n = (self.start - at + s - 1) // s
        near = at < self.before or self.start - self.before < 2 * s or n <= (at - self.before) // s
        return any(most) and n <= _BEFORE and near


def _object(target: int) -> _Object:
    si = ida.seg(target)
    lo, hi = (si.start_ea, si.end_ea) if si is not None else (target, target + 1)
    head = ida_bytes.get_item_head(target)
    if si is not None and ida.is_extern(si):
        if room := ida.room(target):
            return _Object(room[0], room[1], room[0], True, True, True)
        return _Object(head, ida_bytes.get_item_end(head), head, True, True, True)
    if ida_bytes.is_strlit(ida_bytes.get_flags(head)):  # a string is no table's element
        return _Object(head, ida_bytes.get_item_end(head), head, True, True, False)
    first = ida_name.get_nlist_idx(target + 1)
    below = []
    for i in range(first - 1, -1, -1):
        if (ea := ida_name.get_nlist_ea(i)) < lo or len(below) == 2:
            break
        if _symbol(i):
            below.append(ea)
    end, ends = hi, False
    for i in range(first, ida_name.get_nlist_size()):
        if (ea := ida_name.get_nlist_ea(i)) >= hi:
            break
        if ea > target and _symbol(i):
            end, ends = ea, True
            break
    start, before = (*below, lo, lo)[:2]
    past = _switch_end(start)
    if start < past <= target:  # what a stripped program has behind it, unnamed
        start, before = past, start
        while ida_bytes.is_align(ida_bytes.get_flags(start)) and ida_bytes.get_item_end(start) <= target:
            start = ida_bytes.get_item_end(start)
    elif past > target:
        end, ends = min(past, end), True
    return _Object(start, end, before, bool(below), ends, False)


def _switch_end(ea: int) -> int:
    """Where the switch's table at `ea` ends (`jpt_206D0`: of the jump
    there), else 0."""
    m = re.fullmatch("jpt_([0-9A-F]+)", ida_name.get_name(ea) or "")
    return next((at + size * n for at, size, n in ida.tables(int(m[1], 16)) if at == ea), 0) if m else 0


class Found(NamedTuple):
    """The accesses reaching a target, and those left out, each for a note."""

    hits: list[Hit]
    over: list[Hit]  # only an index over CAP reaches it
    out: list[Hit]  # only one out of a typed item (_leaves)
    views: list[Hit]  # only in steps that are no record's (affine.reach_every)


def hits(target: int, size: int, period: int, args: dict, field: int = 0):
    """The accesses reaching `size` bytes at `target` (`period`: at every
    `target + period·j`, `field` bytes from a table's start): Found, or a
    `continue` reply while the functions are read. `all`: any index, every
    function."""
    _fresh()
    every = bool(args.get("all"))
    si = ida.seg(target - field)
    of = target - field if si is not None and ida.is_extern(si) else target  # an undefined table's has no bytes
    obj = _object(of)
    typed = None if obj.extern else _applied(target)
    # where code may take an address it reaches the target from: in its object
    x86 = ida_idp.ph_get_id() == ida_idp.PLFM_386
    lo, hi = obj.start - (_NEAR if x86 else _MERGED), obj.end + _NEAR
    if x86 and si is not None and obj.start == si.start_ea:
        lo = obj.start - micro.BELOW  # the gap before it
    if not obj.known:
        lo = max(lo, min(target - WINDOW, typed[0] if typed else target))
    if not obj.ends:
        hi = min(hi, max(target + WINDOW, typed[1] if typed else target))
    if every:
        lo, hi = min(lo, target - WINDOW), max(hi, target + WINDOW)
    lo = max(lo, 0)
    last = None if every or not period else _last(target, period, obj, typed)
    if period and typed and typed[1] - typed[0] > period:
        field = target - typed[0]
    elif period and obj.known:
        field = target - obj.start
    want = (args.get("function") or "").lower()
    key = (target, size, period, want, every, lo, hi)
    got = _cache["cands"].get(key)
    if got is None:
        got = _cache["cands"][key] = _candidates(target, size, period, obj, lo, hi, want, _ALL if every else BUDGET)
    cands, more = got
    going = _read(cands, f"using addresses near {names.loc(target)}")
    if going is not None:
        return going
    _note_unread(cands)
    found, caps, items, others = Found([], [], [], []), {}, {}, []
    for f in cands:
        for acc in _accesses(f):
            if acc.root or not (lo <= acc.base < hi or obj.start <= acc.base + acc.off < obj.end):
                continue  # through a pointer; a base far away: another table
            inside = obj.start <= acc.base + acc.off and acc.base < obj.end  # `(tab + 8)[i - 8]`
            if acc.off < 0 and not acc.begins and not inside:  # `table[c - 'A']`: from `table` on
                off, most, least = affine.settled(acc.off, acc.strides, acc.most, acc.least)
                acc = acc._replace(off=off, most=most, least=least)
            at = acc.base + acc.off
            if every and not acc.begins and obj.start <= at < obj.end:
                acc = _any_index(acc)
            cap = caps.get(at)
            if cap is None:
                cap = caps[at] = last if last is not None else _ALL if every else _cap(at, target)
            how = at, acc.strides, acc.size, target, size
            if period:
                r = affine.reach_every(*how, period, cap, acc.most, acc.least, field % period)
            else:
                r = affine.reach(*how, cap, acc.most, acc.least)
            if r is None or r[0] == "over" and last is not None:
                continue  # past the table: another object
            other = (bool(acc.strides) or obj.extern) and not obj.owns(acc)
            if other and not every:
                continue
            within = (target - at) % period if period else target - at - _moved(acc, r[1])
            h = Hit(acc, r[1], _value(acc, within, size), other)
            if other:
                others.append(h)
            if every:
                found.hits.append(h)
            elif _leaves(acc, target, items):
                found.out.append(h)
            else:
                {"hit": found.hits, "over": found.over, "view": found.views}[r[0]].append(h)
    if hi - lo > _SCAN:
        near = _around(target, lo, hi)
        ctx.note(
            f"{names.loc(target)} is in {(hi - lo) >> 20} MB of data: the functions read are those using addresses "
            f"in its first {WINDOW >> 10} KB, or from {fmt.addr(near[0])} to {fmt.addr(near[1])}"
        )
    if more:
        ctx.note(
            f"IDA's references to {names.loc(target)} are all here; the accesses computed from an address and an "
            f"index are those of the {BUDGET} functions using addresses nearest it: more use addresses further "
            "away, which --all reads (-f 'function ~ NAME' one function's)"
        )
    if others:
        bases = list(dict.fromkeys(names.loc(h.acc.base) for h in others))
        ctx.note(
            f"{len(others)} of the accesses reach {names.loc(target)} only by an index from another object "
            f"({', '.join(bases[:3])}{', …' if len(bases) > 3 else ''}), marked other: "
            "without --all they are left out, and -f 'NOT other' drops them"
        )
    return found


def _any_index(acc: regflow.Access) -> regflow.Access:
    """The access with each index the code doesn't bound below 0 too, as
    `table[i + 3]`'s may be: down to where its own object starts."""
    least, most = affine.ranges(len(acc.strides), acc.most, acc.least)
    free = [affine.ANY in (-lo, hi) for lo, hi in zip(least, most, strict=True)]
    of = [(-affine.ANY, affine.ANY) if any_ else r for any_, *r in zip(free, least, most, strict=True)]
    return acc._replace(**dict(zip(("most", "least"), affine.bounds(of), strict=True))) if of else acc


def _moved(acc: regflow.Access, k: tuple | None) -> int:
    """How far its indexes `k` take an access."""
    return sum(s * n for s, n in zip(acc.strides, k, strict=True)) if k else 0


def _leaves(acc: regflow.Access, target: int, items: dict) -> bool:
    """Whether the access reaches the target only by an index taking it out
    of a structure or an array someone typed (`items`: their extents, by
    item): where it starts and the address its code named in that item, the
    target not. The named address elsewhere (globals merged, an index less
    one) says nothing, but for a loop's: where that starts is known."""
    at = acc.base + acc.off
    if not acc.strides or at <= target < at + acc.size:
        return False  # no index, or it covers the target without one
    head = ida_bytes.get_item_head(at)
    if not acc.begins and ida_bytes.get_item_head(acc.base) != head:
        return False
    if head not in items:
        items[head] = _applied(head)
    got = items[head]
    return got is not None and not got[0] <= target < got[1]


def _applied(ea: int) -> tuple[int, int, str] | None:
    """(start, end, type) of the data item holding `ea` when someone gave it
    a structure or an array type (annot.applied), not a string, else None."""
    head = ida_bytes.get_item_head(ea)
    flags = ida_bytes.get_flags(head)
    if not ida_bytes.is_data(flags) or ida_bytes.is_strlit(flags):
        return None  # a string is no table
    t = annot.applied(head)
    if t is None or not (t.is_array() or t.is_udt()):
        return None
    return head, head + ida_bytes.get_item_size(head), t._print(None, ida_typeinf.PRTYPE_1LINE) or str(t)


def through(off: int, size: int, args: dict):
    """The accesses reaching `size` bytes at `off` from a pointer the code
    got without naming it (an argument, a value loaded, a call's result),
    in every function (of an image: `-f 'image = X'`): (hits, the ones only
    an index reaches: an array in a structure, most likely; those only a
    memset, bzero, memcpy or memmove from a lower offset covers: any
    structure's; the pointers read through a signed one: a vtable's slots,
    most likely; `all`: hits too), or a `continue` reply while they are
    read."""
    _fresh()
    want, image = (args.get("function") or "").lower(), args.get("image")
    funcs = names.functions(image, want)
    images = not image and funcs and ida.image(funcs[0]) is not None  # a kernelcache's: one is quicker
    fewer = (
        "" if want else " (-f 'function ~ NAME' reads fewer" + (", -f 'image ~ NAME' one image's)" if images else ")")
    )
    going = _read(funcs, "of the database" + fewer)
    if going is not None:
        return going
    _note_unread(funcs)
    every = bool(args.get("all"))
    found, over, fills, slots = [], [], [], []
    for f in funcs:
        for acc in _accesses(f):
            if not acc.root:
                continue
            r = affine.reach(acc.off, acc.strides, acc.size, off, size, _ALL, acc.most, acc.least)
            if r is None:
                continue
            h = Hit(acc, r[1], _value(acc, off - acc.off - _moved(acc, r[1]), size))
            if every:
                found.append(h)
            elif acc.call and acc.off < off:  # a memset from a field below: any structure's
                fills.append(h)
            elif _slot(acc):
                slots.append(h)
            else:  # k=0: the pointer's own field
                (over if any(r[1] or ()) else found).append(h)
    return found, over, fills, slots


def _slot(acc: regflow.Access) -> bool:
    """Whether the access reads a pointer through a signed one, as a
    virtual call reads a vtable."""
    signed = acc.root > 0 and regflow.kind(acc.root) == regflow.AUTH
    return signed and acc.size == 8 and not acc.write and not acc.strides


def _last(target: int, period: int, obj: _Object, typed: tuple | None) -> int | None:
    """The last record of the table holding `target`: of the data item
    someone typed, larger than one record (_applied), else the last before
    the next object. None: that is more than CAP away, or not known."""
    if typed is not None and typed[1] - typed[0] > period:
        return (typed[1] - 1 - target) // period
    n = (obj.end - 1 - target) // period
    return n if n <= CAP and not obj.extern else None


def _symbol(i: int) -> bool:
    """Whether a name of IDA's list is one the database was opened with,
    not IDA's `dword_…`, nor one given since: an element someone named."""
    ea = ida_name.get_nlist_ea(i)
    return ida_bytes.has_user_name(ida_bytes.get_flags(ea)) and annot.given(ea, ida_name.get_nlist_name(i))


def _cap(base: int, target: int) -> int:
    """The largest index of an access that starts at `base`: any (the item's
    size) in the data item holding the target too, else CAP."""
    head = ida_bytes.get_item_head(base)
    end = head + ida_bytes.get_item_size(head)
    if ida_bytes.is_data(ida_bytes.get_flags(head)) and head <= target < end:
        return max(CAP, end - head)
    return CAP


def note_over(over: list, what: str, why: str = f"only through an index over {CAP}") -> None:
    """The accesses only an index over CAP (`why`) reaches: how many, the
    writes among them first."""
    if not over:
        return
    over.sort(key=lambda h: (not h.acc.write, [abs(k) for k in h.k or ()]))
    n, w = len(over), sum(1 for h in over if h.acc.write)
    if n == 1:
        kinds = "a write" if w else "a read"
    else:
        kinds = "all reads" if not w else "all writes" if w == n else f"{w} of them writes"

    def one(h: Hit) -> str:
        if h.acc.call:  # a call's range: memset X0+0x200, 256 bytes
            r = h.row()
            return f"{r['loc']} ({r['call']} {r['expr']}, {r['size']} bytes)"
        return f"{names.loc(h.ea)} (k={h.row()['k']})" if h.k else names.loc(h.ea)

    some = ", ".join(one(h) for h in over[:3])
    ctx.note(
        f"{n} more access{'es' if n > 1 else ''} reach{'' if n > 1 else 'es'} {what} {why}, {kinds}: "
        f"{some}{', …' if n > 3 else ''}; --all lists {'them' if n > 1 else 'it'}"
    )


def note_out(out: list, what: str) -> None:
    """The accesses only an index taking them out of a type someone applied
    reaches (_leaves): how many, the writes first, and the types."""
    if not out:
        return
    seen: dict[int, str] = {}
    for h in out:
        got = _applied(h.acc.base + h.acc.off)
        if got is not None and got[0] not in seen:
            seen[got[0]] = f"{names.loc(got[0])} ({got[2]})"
    typed = ", ".join(seen[a] for a in sorted(seen)[:3]) + (", …" if len(seen) > 3 else "")
    note_over(out, what, f"only past the end of the type{'s' if len(seen) > 1 else ''} applied to {typed}")
