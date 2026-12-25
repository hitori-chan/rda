"""Indexes of the code for `find const`, `find insn` and `xref to
STRUCT.member`: per code segment, built the first time a search reads it,
in steps a sliced command takes one slice at a time (`scan`), and kept for
the IDA process's life, and past it (persist.py) for the save it is of.
Operand values are kept while the instructions don't change
(hooks.insns_revision); the instructions' text, as `dis` prints it, one
block of lines searched at once, while the text doesn't
(hooks.text_revision), the lines a rename, data made or a function's frame
changes redone. A search scoped to an image reads its segments only; one scoped to
an address range or to some functions reads just their instructions
(`Span`) unless their segment is indexed already."""

import bisect
import collections
import functools
import heapq
import itertools
import re
import sys
import time
import zlib
from array import array

import ida_allins
import ida_bytes
import ida_ida
import ida_idp
import ida_kernwin
import ida_lines
import ida_nalt
import ida_segment
import ida_ua
import ida_xref

from . import ctx, hooks, ida, names, persist

M64 = (1 << 64) - 1
_MAXOP = 8  # an instruction's operands (IDA's UA_MAXOP)
_SPACE = re.compile(r"\s+")
_MASM_HEX = re.compile(r"\b([0-9][0-9A-Fa-f]*)h\b")
_STEP = 2048  # items between looks at the slice's clock


def code_segments(image: str | None = None, start: int | None = None, end: int | None = None):
    """The code segments (of `image`; overlapping [start, end])."""
    for si in ida.segments(image):
        if not ida.is_code_seg(si) or ida.is_extern(si):
            continue
        if (start is not None and si.end_ea <= start) or (end is not None and si.start_ea > end):
            continue
        yield si


class Lines:
    """Texts as one block of lines, searched at once; `fixed`: lines
    redone since."""

    def __init__(self, texts: list[str]):
        self.blob = "\n".join(texts)
        self.starts = array("Q", itertools.accumulate((len(t) + 1 for t in texts[:-1]), initial=0))
        self.fixed: dict[int, str] = {}

    def packed(self) -> tuple:
        return self.blob, self.starts.tobytes(), dict(self.fixed)

    @classmethod
    def unpacked(cls, blob: str, starts: bytes, fixed: dict[int, str]) -> "Lines":
        self = cls.__new__(cls)
        self.blob, self.starts, self.fixed = blob, array("Q", starts), fixed
        return self

    def __getitem__(self, i: int) -> str:
        t = self.fixed.get(i)
        if t is not None:
            return t
        end = self.starts[i + 1] - 1 if i + 1 < len(self.starts) else len(self.blob)
        return self.blob[self.starts[i] : end]

    def matching(self, test, find) -> "heapq.merge":
        """The lines `find(blob, pos)` finds a match on, by index: it
        returns (start, end) of the next match from pos, or None."""
        return heapq.merge(self._found(test, find), sorted(i for i, t in self.fixed.items() if test(t)))

    def _found(self, test, find):
        pos, n = 0, len(self.starts)
        while True:
            m = find(self.blob, pos)
            if m is None:
                return
            i = bisect.bisect_right(self.starts, m[0]) - 1
            nxt = self.starts[i + 1] if i + 1 < n else len(self.blob) + 1
            # one that runs past its line's end (`[^_]+$`): the line alone says
            if i not in self.fixed and (m[1] < nxt or test(self[i])):
                yield i
            pos = nxt


class Span:
    """Instructions in address ranges (a code segment's, or a scope's), and
    what was indexed of them. Each index is built in steps (`step`) a sliced
    command takes between its slices, or whole when it is read first."""

    def __init__(self, ranges: list[tuple[int, int]]):
        self.ranges = ranges
        self.start, self.end = ranges[0][0], ranges[-1][1]
        self._heads = array("Q")
        self._at: tuple[int, int] | None = (0, ranges[0][0])  # where reading heads goes on
        self._parts: list[str] | None = None  # texts made so far
        self._texts: Lines | None = None
        self._normal: Lines | None = None
        self._ops: Operands | None = None
        self._ops_at: int | None = 0  # heads the operands took; None: all
        self.parts: dict[str, persist.Part] = {}  # an index → its part on disk, when that is it as it is

    @property
    def heads(self) -> array:
        self._read_heads(None)
        return self._heads

    @property
    def texts(self) -> "Lines":
        """Each instruction as `dis` prints it."""
        self._make_texts(None)
        return self._texts

    @property
    def normal(self) -> "Lines":
        """Each instruction as `find insn` compares it (normal())."""
        if self._normal is None:
            t = self.texts
            lines = t.blob.split("\n") if self._heads else []
            for i, fixed in t.fixed.items():
                lines[i] = fixed
            self._normal = Lines([x.replace(" ", "").lower() for x in lines])  # normal(): text() has single spaces
        return self._normal

    @property
    def operands(self) -> "Operands":
        self._make_ops(None)
        return self._ops

    def ready(self, need: str) -> bool:
        return self._texts is not None if need == "text" else self._ops_at is None and self._ops is not None

    def step(self, need: str, over) -> bool:
        """Build the index `need` ("text", "operands") until `over()`: True
        when it is all there."""
        return self._make_texts(over) if need == "text" else self._make_ops(over)

    @property
    def size(self) -> int:
        return sum(e - s for s, e in self.ranges)

    def read(self) -> int:
        """Bytes whose heads are read."""
        if self._at is None:
            return self.size
        ri, ea = self._at
        return sum(e - s for s, e in self.ranges[:ri]) + max(0, ea - self.ranges[ri][0])

    def made(self, need: str) -> int:
        """Instructions the index `need` has."""
        if self.ready(need):
            return len(self._heads)
        return len(self._parts or ()) if need == "text" else self._ops_at or 0

    def read_heads(self, over) -> bool:
        """Read the instructions' addresses until `over()`: True when all
        are."""
        return self._read_heads(over)

    def _read_heads(self, over) -> bool:
        if self._at is None:
            return True
        is_code, flags = ida_bytes.is_code, ida_bytes.get_flags
        ri, ea = self._at
        del self._heads[bisect.bisect_left(self._heads, ea) :]  # an interrupted slice's, past `_at`
        n = 0
        for i in range(ri, len(self.ranges)):
            start = ea if i == ri else self.ranges[i][0]
            for h in ida.heads(start, self.ranges[i][1]):
                if is_code(flags(h)):
                    self._heads.append(h)
                n += 1
                if n % _STEP == 0 and over is not None and over():
                    self._at = (i, h + 1)
                    return False
        self._at = None
        return True

    def _make_texts(self, over) -> bool:
        if self._texts is not None:
            return True
        if not self._read_heads(over):
            return False
        x86 = ida_ida.inf_get_procname() == "metapc"
        if self._parts is None:
            self._parts = []
        parts, heads = self._parts, self._heads
        while len(parts) < len(heads):
            for h in heads[len(parts) : len(parts) + _STEP]:
                parts.append(text(h, x86))
            if over is not None and len(parts) < len(heads) and over():
                return False
        self._texts = Lines(parts)
        self._parts = None
        return True

    def _make_ops(self, over) -> bool:
        if self.ready("operands"):
            return True
        if not self._read_heads(over):
            return False
        if self._ops is None:
            self._ops = Operands()
        heads = self._heads
        while self._ops_at < len(heads):
            j = min(self._ops_at + _STEP, len(heads))
            try:
                self._ops.add(heads, self._ops_at, j)
                self._ops_at = j
            except BaseException:  # interrupted part way (a deadline, Ctrl-C): from the start again
                self._ops, self._ops_at = None, 0
                raise
            if over is not None and j < len(heads) and over():
                return False
        self._ops_at = None
        return True

    def redo(self, ea: int) -> None:
        """The instruction at `ea` may print differently now."""
        i = bisect.bisect_left(self._heads, ea)
        if i == len(self._heads) or self._heads[i] != ea:
            return
        if self._texts is not None:
            t = text(ea)
            if t != self._texts[i]:
                self._texts.fixed[i] = t
                self.parts.pop("text", None)
                if self._normal is not None:
                    self._normal.fixed[i] = normal(t)
        elif self._parts is not None and i < len(self._parts):
            self._parts[i] = text(ea)

    def redo_operands(self, ea: int) -> None:
        """An operand of the instruction at `ea` has another form, or a
        function starts there now: IDA may have found its switches."""
        i = bisect.bisect_left(self._heads, ea)
        if i == len(self._heads) or self._heads[i] != ea or self._ops is None:
            return
        if (self._ops_at is None or i < self._ops_at) and self._ops.redo(ea):
            self.parts.pop("operands", None)
        if ida.func_start(ea) == ea:
            for s, e in ida.chunks(ea):
                done = self._heads[self._ops_at] if self._ops_at is not None else self.end
                if self._ops.add_switches(max(s, self.start), min(e, done)):
                    self.parts.pop("operands", None)

    def forget_text(self) -> None:
        self._parts = self._texts = self._normal = None
        self.parts.pop("text", None)

    def packed(self, need: str) -> tuple:
        """The index `need`, all there, for the disk (any thread)."""
        what = self._texts if need == "text" else self._ops
        return self.end, self._heads.tobytes(), what.packed()

    def unpack(self, need: str, end: int, heads: bytes, what: tuple) -> bool:
        """The index `need` as `packed` gave it; False: of other code."""
        if end != self.end or (self._at is None and self._heads.tobytes() != heads):
            return False
        if self._at is not None:
            self._heads, self._at = array("Q", heads), None
        if need == "text":
            self._texts, self._parts = Lines.unpacked(*what), None
        else:
            self._ops, self._ops_at = Operands.unpacked(*what), None
        return True


_HEADS_SHARE = 0.1
"""The share of an index's build that reading the heads takes (a kext's, per
instruction: heads 1.1 µs, text 9.4 µs, operands 9.0 µs)."""

_cache: dict = {}
_SPANS = 4  # scopes kept (ranges, functions), the last used


_REDONE = 50000  # lines redone at once (half a second); more, and the text is made again, in slices


def _refresh(keep: bool = False) -> None:
    """Drop what the database's changes made stale. `keep`: a sliced build
    goes on (the command's next slice): IDA's analysis between its slices
    moving the revisions must not start it over, and what was built counts
    as current (`mixed`: not for the disk). A command's write between them
    does start it over."""
    insns, text_rev = hooks.insns_revision(), hooks.text_revision()
    wrote = (hooks.writes("insns"), hooks.writes("text"))
    was = _cache.get("wrote", wrote)
    if _cache.get("insns") != insns:
        if keep and "segs" in _cache and was[0] == wrote[0]:
            _cache.update(insns=insns, mixed={"operands", "text"}, kept={})  # on disk: of the code before
        else:
            _cache.clear()
            _cache.update(insns=insns, text=text_rev, segs={}, spans={}, named={}, mixed=set(), kept=_kept())
            _cache.update(edits=hooks.edits(0)[1], op_edits=hooks.op_edits(0)[1], ident=_ident())
    if _cache["text"] != text_rev:  # every line prints differently: build them again
        if not keep or was[1] != wrote[1]:
            _forget_text()
        else:
            _cache["mixed"].add("text")
            _cache["kept"].pop("text", None)
        _cache.update(text=text_rev, edits=0)
    _cache["wrote"] = wrote
    edits, _cache["edits"] = hooks.edits(_cache["edits"])
    if edits and not _redo_text(list(_all()), edits):
        _forget_text()
    ops, _cache["op_edits"] = hooks.op_edits(_cache["op_edits"])
    for ea in ops:
        for sp in _all():
            sp.redo_operands(ea)


def _forget_text() -> None:
    for sp in _all():
        sp.forget_text()
    _cache["kept"].pop("text", None)
    _cache["mixed"].discard("text")


def _redo_text(spans: list[Span], edits: list) -> bool:
    """The lines `edits` change, redone in `spans`; False: too many."""
    lines = _reprinted(edits)
    if len(lines) > _REDONE:
        return False
    for ea in lines:
        for sp in spans:
            if sp.start <= ea < sp.end:
                sp.redo(ea)
    return True


# -- past the process (persist.py): the segments' indexes


def _ident() -> dict:
    """What an index depends on beside the database: the package and the
    IDA that made it, and the Python that writes it down."""
    return {
        "package": __name__.split(".")[0],
        "ida": ida_kernwin.get_kernel_version(),
        "python": list(sys.version_info[:2]),
    }


def _kept() -> dict:
    """{index: {"at": {a segment's start: its part}, "edits": those the
    parts lack, "since": and those logged after so many}}: what an earlier
    process made of this save, read as a search needs it (`_read`)."""
    out = {}
    for need in ("operands", "text"):
        m = persist.kept(need, ida.idb_path(), _ident())
        if m is not None:
            at = dict(zip(m.get("keys") or (), m["parts"], strict=False))
            out[need] = {"at": at, "edits": m["edits"], "since": m["since"]}
    return out


def _on_disk(si, need: str) -> bool:
    return si.start_ea in _cache["kept"].get(need, {}).get("at", ())


def _read(sp: Span, need: str) -> None:
    """The index `need` of the segment `sp`, from disk; not there, or of
    other code, it is built as any."""
    kept = _cache["kept"][need]
    part = kept["at"].pop(sp.start)
    try:
        if not sp.unpack(need, *persist.read(part)[sp.start]):
            return
    except (OSError, ValueError, EOFError, TypeError, KeyError, zlib.error):
        return
    sp.parts[need] = part
    edits = [*kept["edits"], *hooks.logged(need, kept["since"])]
    if need == "operands":
        for ea in edits:
            sp.redo_operands(ea)
    elif edits and not _redo_text([sp], edits):
        sp.forget_text()


def _snapshot(need: str):
    """For persist: the segments' indexes `need` as they are, those on disk
    as they are there."""
    if not _cache.get("segs") or need in _cache["mixed"]:
        return None
    rev, edits = ("text", "edits") if need == "text" else ("insns", "op_edits")
    if _cache["insns"] != hooks.peek("insns") or _cache[rev] != hooks.peek(rev):
        return None
    token = (_cache["insns"], _cache["text"], _cache[edits])
    items = {start: sp.parts.get(need) or sp.packed(need) for start, sp in _cache["segs"].items() if sp.ready(need)}
    late = hooks.logged(need, token[2])  # those done meanwhile too: once more is no harm
    kept = _cache["kept"].get(need)
    unread = {start: part for start, part in kept["at"].items() if start not in items} if kept else {}
    if unread:  # those on disk lack this process's edits too
        since = [*kept["edits"], *hooks.logged(need, kept["since"])]
        if len(since) <= persist.EDITS:
            items.update(unread)
            late = since
    if not items or token[:2] != (_cache["insns"], _cache["text"]) or _cache[rev] != hooks.peek(rev):
        return None  # started over meanwhile
    return _cache["ident"], items, {"edits": late}, True, (_cache["segs"], *token)


def _written(need: str):
    edits = "edits" if need == "text" else "op_edits"

    def written(token, parts: dict) -> None:
        segs, *at = token
        for start, part in parts.items():
            sp = segs.get(start)
            if sp is None or not sp.ready(need):
                continue
            sp.parts[need] = part
            if at != [_cache["insns"], _cache["text"], _cache[edits]]:  # edited since (another thread wrote it)
                sp.parts.pop(need, None)

    return written


for _need in ("operands", "text"):
    persist.offer(_need, functools.partial(_snapshot, _need), _written(_need), part=1)


def _all():
    yield from _cache["segs"].values()
    yield from _cache["spans"].values()


def segment(si, keep: bool = False) -> Span:
    """The index of the code segment `si`."""
    _refresh(keep)
    segs = _cache["segs"]
    seg = segs.get(si.start_ea)
    if seg is None:
        seg = segs[si.start_ea] = Span([(si.start_ea, si.end_ea)])
    return seg


def _span(key, ranges) -> Span:
    spans = _cache["spans"]
    sp = spans.pop(key, None) or Span(ranges)
    spans[key] = sp  # the last used last
    while len(spans) > _SPANS:
        spans.pop(next(iter(spans)))
    return sp


def _functions_named(text: str, image: str | None) -> list[tuple[int, int]]:
    """The address ranges of the functions whose name (as rows print it)
    contains `text`, any case."""
    want = text.lower()
    ranges = []
    for f in ida.functions(image=image):
        n = names.qualified(f)
        if n and want in n.lower():
            ranges.extend(ida.chunks(f))
    ranges.sort()
    merged: list[tuple[int, int]] = []
    for s, e in ranges:
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def spans(
    need: str,
    image: str | None = None,
    start: int | None = None,
    end: int | None = None,
    function: str | None = None,
    keep: bool = False,
) -> list[Span]:
    """What a search reads for the index `need`: the code segments (of
    `image`, overlapping [start, end]); the instructions of the functions
    whose name contains `function`; the range alone when it is under half
    its segment and the segment is not indexed yet."""
    _refresh(keep)
    if function:
        key = ("function", function.lower(), image)
        rev, ranges = _cache["named"].get(key, (None, None))
        if ranges is None or (rev != hooks.revision() and not keep):  # a rename since: others may match
            ranges = _functions_named(function, image)
            sp = _cache["spans"].get(key)
            if sp is not None and sp.ranges != ranges:
                del _cache["spans"][key]
            _cache["named"][key] = (hooks.revision(), ranges)
        return [_span(key, ranges)] if ranges else []
    out = []
    for si in code_segments(image, start, end):
        seg = segment(si, keep=True)
        lo = si.start_ea if start is None else max(start, si.start_ea)
        hi = si.end_ea if end is None else min(end + 1, si.end_ea)
        if seg.ready(need) or _on_disk(si, need) or 2 * (hi - lo) >= si.end_ea - si.start_ea:
            out.append(seg)
        else:
            out.append(_span(("range", lo, hi), [(lo, hi)]))
    return out


_clock: dict = {}


def build(sps: list[Span], need: str) -> str | None:
    """Build the index `need` of `sps` as far as the slice goes: None when
    all of it is there, else the progress so far (the command replies
    `continue`, and its next slice goes on)."""
    over = ctx.current().over
    segs, read = _cache["segs"], 0
    for sp in sps:
        if segs.get(sp.start) is sp and not sp.ready(need) and sp.start in _cache["kept"].get(need, {}).get("at", ()):
            if read and over():
                return "reading the index an earlier IDA process kept"
            _read(sp, need)
            read += 1
    for sp in sps:  # every span's heads first: then progress counts instructions
        if not sp.read_heads(over):
            return _progress(sps, need)
    for sp in sps:
        if not sp.step(need, over):
            return _progress(sps, need)
    _clock.clear()
    return None


def _progress(sps: list[Span], need: str) -> str:
    """The share built, by bytes while the heads are read (the share of a
    segment that is instructions varies), then by instructions; the time
    left, from the rate since the instructions' count was known."""
    heads = all(sp.read() == sp.size for sp in sps)
    if heads:
        made = sum(sp.made(need) for sp in sps) / max(1, sum(len(sp.heads) for sp in sps))
        f = _HEADS_SHARE + (1 - _HEADS_SHARE) * made
    else:
        f = _HEADS_SHARE * sum(sp.read() for sp in sps) / max(1, sum(sp.size for sp in sps))
    now = time.monotonic()
    key = (need, heads, tuple(sp.start for sp in sps))
    if _clock.get("key") != key:
        _clock.update(key=key, t0=now, f0=f)
    what = "the instructions' text" if need == "text" else "the operands"
    msg = f"indexing {what} (once, until the code changes): {f:.0%}"
    spent, gained = now - _clock["t0"], f - _clock["f0"]
    if heads and spent >= 3 and gained > 0.01:
        left = spent / gained * (1 - f)
        msg += f", about {round(left)} s left" if left < 90 else f", about {round(left / 60)} min left"
    return msg


def _reprinted(edits) -> set[int]:
    """The instructions the edits print anew: those referring to a renamed
    item or data made anew, or into it, the one an operand changed in, a
    function's whose frame changed."""
    out: set[int] = set()
    x = ida_xref.xrefblk_t()
    for kind, ea, n in {tuple(e) for e in edits}:
        if len(out) > _REDONE:
            break
        if kind == "insn":
            out.add(ea)
        elif kind == "func":
            out.update(h for s, e in ida.chunks(ea) for h in ida.heads(s, e))
        else:
            for a in hooks.referred(ea, n):
                ok = x.first_to(a, ida_xref.XREF_ALL)
                while ok:
                    out.add(x.frm)
                    ok = x.next_to()
    return out


# -- operand values


class Operands:
    """Instructions by operand value: immediates (IDA's merged macros
    whole: `MOV X1, #0x4750555F53570000`, `ADRL X2, powerStates`) and
    displacements (`[X19,#0x550]`), AArch64 constants built over a few
    instructions (`_build`), and a switch's case values (`switch_cases`),
    at its jump. Instructions are added in address order, a run at a time
    (`add`)."""

    def __init__(self):
        self.imm: dict[int, list[int]] = collections.defaultdict(list)
        self.disp: dict[int, list[int]] = collections.defaultdict(list)
        self.built: dict[int, list[tuple[int, str]]] = collections.defaultdict(list)
        self.cases: dict[int, list[tuple[int, int]]] = collections.defaultdict(list)  # (switch jump, case's code)
        proc = ida_ida.inf_get_procname()
        self._arm = proc in ("ARM", "ARMB")
        # an instruction may have an empty operand slot before its last (S/390's `mvhi`, Hexagon)
        self._gaps = proc not in ("ARM", "ARMB", "metapc")
        self._regs: dict[int, tuple[bool, int]] = {}  # register → what is being built in it (_build)
        self._prev_end = None

    def packed(self) -> tuple:
        return dict(self.imm), dict(self.disp), dict(self.built), dict(self.cases)

    @classmethod
    def unpacked(cls, *maps: dict) -> "Operands":
        """One that is all there (nothing more to `add`)."""
        self = cls()
        self.imm, self.disp, self.built, self.cases = maps
        return self

    def redo(self, h: int) -> bool:
        """An operand of the instruction at `h` is part of an address now
        (`[X8,#qword_…@PAGEOFF]`), or a displacement again; whether what it
        uses changed."""
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, h):
            return False
        fl, uses = ida_bytes.get_flags(h), {}
        for n in range(_MAXOP):
            o = insn.ops[n]
            if o.type == ida_ua.o_void:
                break
            if o.type == ida_ua.o_displ and o.addr:
                v = o.addr & M64
                uses[v] = uses.get(v, False) or not ida_bytes.is_off(fl, n)
        changed = False
        for v, used in uses.items():
            at = self.disp.setdefault(v, [])
            i = bisect.bisect_left(at, h)
            if (i < len(at) and at[i] == h) != used:
                changed = True
                if used:
                    at.insert(i, h)
                else:
                    del at[i : bisect.bisect_right(at, h)]
        return changed

    def add_switches(self, start: int, end: int) -> bool:
        """The switches with their jump in [start, end), those there already
        but for; whether there were more."""
        more = False
        for h in ida.heads(start, end) if start < end else ():
            if ida_nalt.get_switch_info(h) is None:
                continue
            for v, to in switch_cases(h, self._arm):
                at = self.cases.setdefault(v, [])
                if (h, to) not in at:
                    bisect.insort(at, (h, to))
                    more = True
        return more

    def add(self, heads, i: int, j: int) -> None:
        """The instructions heads[i:j]."""
        insn = ida_ua.insn_t()
        imm, disp, cases, regs, arm = self.imm, self.disp, self.cases, self._regs, self._arm
        o_void, o_imm, o_displ = ida_ua.o_void, ida_ua.o_imm, ida_ua.o_displ
        prev_end, gaps = self._prev_end, self._gaps
        for k in range(i, j):
            h, part = heads[k], False
            if not ida_ua.decode_insn(insn, h):
                continue
            ops = insn.ops
            fl = None
            for n in range(_MAXOP):
                o = ops[n]
                t = o.type
                if t == o_void:
                    if gaps:
                        continue
                    break
                if t == o_imm:
                    v = o.value & M64
                    if arm and insn.itype in _SUMS:
                        if o.specval == 12:  # `#0x12,LSL#12`
                            v <<= 12
                            part = True
                        elif insn.itype == ida_allins.ARM_cmn:  # compares with the negative
                            imm[-v & M64].append(h)
                    imm[v].append(h)
                elif t == o_displ and o.addr:
                    if fl is None:
                        fl = ida_bytes.get_flags(h)
                    if not ida_bytes.is_off(fl, n):  # `[X8,#qword_…@PAGEOFF]`: part of an address
                        disp[o.addr & M64].append(h)
            if insn.get_canon_feature() & ida_idp.CF_JUMP and not ida_idp.is_call_insn(insn):
                for v, to in switch_cases(h, arm):
                    cases[v].append((h, to))
            if arm:
                if regs and (h != prev_end or _joined(h)):
                    regs.clear()
                if regs or part or insn.itype in _MOVS:  # with nothing being built, only these start
                    _build(insn, ops, regs, self.built)
                prev_end = h + insn.size
        self._prev_end = prev_end

    def find(self, value: int, size: int) -> list[tuple[int, str, str | None, int | None]]:
        """(address, kind, register, case's code) of the instructions using
        `value` (`size` bytes wide: zero- or sign-extended alike), in
        address order."""
        out = {}
        for v in forms(value, size):
            for h in self.imm.get(v, ()):
                out.setdefault(h, (h, "operand", None, None))
            for h in self.disp.get(v, ()):
                out.setdefault(h, (h, "displacement", None, None))
            for h, r in self.built.get(v, ()):
                out.setdefault(h, (h, "built", r, None))
            for h, to in self.cases.get(v, ()):
                if ida_nalt.get_switch_info(h) is not None:  # it went with its function
                    out.setdefault(h, (h, "case", None, to))
        return [out[h] for h in sorted(out)]


def forms(value: int, size: int) -> set[int]:
    """`value` as an operand may hold it: as given, and sign-extended from
    `size` bytes to 64 bits."""
    bits = 8 * size
    v = value & ((1 << bits) - 1)
    out = {value & M64, v}
    if v >> (bits - 1):
        out.add((v - (1 << bits)) & M64)
    return out


def _joined(ea: int) -> bool:
    """Control reaches `ea` by a jump: a register's value isn't known."""
    for x in ida.refs_to(ea, ida_xref.XREF_FAR):
        if x.iscode and x.type in (ida_xref.fl_JF, ida_xref.fl_JN):
            return True
    return False


_MOVS = frozenset((ida_allins.ARM_mov, ida_allins.ARM_movl))
_SUMS = frozenset((ida_allins.ARM_add, ida_allins.ARM_sub, ida_allins.ARM_cmp, ida_allins.ARM_cmn))


def _build(insn, ops, regs: dict, built) -> None:
    """A constant over several instructions, kept by register as (whether
    it is added to another value, the constant so far): a `mov`'s, then its
    `movk`s'; or the high part of a sum, too wide for one immediate, that
    the next instruction ends: `ADD W8, W0, #0x12,LSL#12` then `ADD W8,
    W8, #0x345` (W0 + 0x12345), `CMN W8, #0x345` (W0 == -0x12345) or `LDR
    W0, [X8,#0x340]` (at X0 + 0x12340). Anything else writing the register
    forgets it."""
    if ida_idp.is_call_insn(insn):
        regs.clear()
        return
    d, s, it = ops[0], ops[1], insn.itype
    o_reg, o_imm = ida_ua.o_reg, ida_ua.o_imm
    if it in _SUMS:
        compare = it in (ida_allins.ARM_cmp, ida_allins.ARM_cmn)
        src, n = (d, s) if compare else (s, ops[2])
        if src.type == o_reg and n.type == o_imm:
            high = regs.get(src.reg, (False, 0))
            v = n.value << 12 if n.specval == 12 else n.value
            v = -v if it in (ida_allins.ARM_sub, ida_allins.ARM_cmn) else v
            if high[0]:  # x + high, then: compared with v; or v added
                whole = v - high[1] if compare else high[1] + v
                for w in {whole, abs(whole)} if not compare else (whole,):  # `x - 0x12345` holds both, as one SUB does
                    built[w & M64].append((insn.ea, ida_idp.get_reg_name(src.reg, 8).upper()))
            if not compare:
                if n.specval == 12 and not high[0]:
                    regs[d.reg] = (True, v)
                else:
                    regs.pop(d.reg, None)
            return
    if d.type == o_reg and s.type == o_imm and it in _MOVS:
        regs[d.reg] = (False, s.value)
        return
    if d.type == o_reg and s.type == o_imm and it == ida_allins.ARM_movk and not regs.get(d.reg, (True, 0))[0]:
        shift = s.specval
        v = (regs[d.reg][1] & ~(0xFFFF << shift) | (s.value & 0xFFFF) << shift) & M64
        regs[d.reg] = (False, v)
        built[v].append((insn.ea, ida_idp.get_reg_name(d.reg, 8).upper()))
        return
    for o in (s, ops[2]):  # a load, store or pair at the sum
        if o.type == ida_ua.o_displ and o.addr and regs.get(o.reg, (False, 0))[0]:
            v = (regs[o.reg][1] + o.addr) & M64
            built[v].append((insn.ea, ida_idp.get_reg_name(o.reg, 8).upper()))
    if d.type == o_reg and insn.get_canon_feature() & ida_idp.CF_CHG1:
        regs.pop(d.reg, None)


def switch_cases(ea: int, arm: bool) -> list[tuple[int, int]]:
    """(value, case's code) of the switch whose jump is at `ea` (none: no
    switch), the values as the source compares them; a jump table's entry
    for the default is no case. IDA's are the index's after a subtraction
    it read (`SUB W8, W0, #0x41`); on AArch64 the base a compiler adds
    instead, from a register holding a constant (`MOV W8, #0xBECFCCD0`
    then `ADD W8, W23, W8`: the cases 0 to 9 are 0x41303330 to
    0x41303339), is put back (`_base`)."""
    si = ida_nalt.get_switch_info(ea)
    if si is None:
        return []
    got = ida_xref.calc_switch_cases(ea, si)
    if got is None:
        return []
    base, mask = _base(si) if arm and si.lowcase == 0 else (0, M64)
    cases = zip(got.cases, got.targets, strict=False)
    return [((v - base) & mask, to) for vs, to in cases if to != si.defjump for v in vs]


def _base(si) -> tuple[int, int]:
    """What the code added to the value before comparing it as a switch's
    index, and the value's mask: the instruction defining the register the
    switch compares (at IDA's `startea`) is an `ADD` or `SUB` of an
    immediate or of a register holding a constant."""
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, si.startea) or insn.ops[0].type != ida_ua.o_reg:
        return 0, M64
    d = _setting(si.startea, insn.ops[0].reg)
    if d is None or d.itype not in (ida_allins.ARM_add, ida_allins.ARM_sub) or d.ops[3].type != ida_ua.o_void:
        return 0, M64
    a, b = d.ops[1], d.ops[2]
    c = _constant(d, b)
    if c is None and d.itype == ida_allins.ARM_add:  # the constant first: x = c + i
        c = _constant(d, a)
    if c is None:
        return 0, M64
    return (c if d.itype == ida_allins.ARM_add else -c), (1 << 8 * ida_ua.get_dtype_size(d.ops[0].dtype)) - 1


def _constant(at, op) -> int | None:
    """An operand of the instruction `at` as a constant: an immediate, or a
    register a `mov` (and `movk`s) just before set."""
    if op.type == ida_ua.o_imm:
        return op.value
    if op.type != ida_ua.o_reg:
        return None
    value, kept, ea = 0, 0, at.ea  # the bits later `movk`s set, and which
    while (d := _setting(ea, op.reg)) is not None:
        s = d.ops[1]
        if s.type != ida_ua.o_imm:
            return None
        if d.itype in _MOVS:
            return value | s.value & ~kept
        if d.itype != ida_allins.ARM_movk:
            return None
        field = 0xFFFF << s.specval
        value |= (s.value & 0xFFFF) << s.specval & ~kept
        kept |= field
        ea = d.ea
    return None


def _setting(ea: int, reg: int, limit: int = 8):
    """The instruction that last wrote `reg` before control reaches `ea`,
    on the one path there (`_before`), within `limit` instructions and
    with no call between; None if there is none."""
    insn = ida_ua.insn_t()
    for _ in range(limit):
        ea = _before(ea)
        if ea is None or not ida_ua.decode_insn(insn, ea) or ida_idp.is_call_insn(insn):
            return None
        o = insn.ops[0]
        if o.type == ida_ua.o_reg and o.reg == reg and insn.get_canon_feature() & ida_idp.CF_CHG1:
            return insn
    return None


def _before(ea: int) -> int | None:
    """The one instruction control reaches `ea` from: the one before it,
    or a jump to it when that one can't fall through (a compiler's second
    check of a switch's index, reached by the first's `B.LS`). None when
    control comes from more than one."""
    jumps = []
    for x in ida.refs_to(ea, ida_xref.XREF_FAR):
        if x.iscode and x.type in (ida_xref.fl_JF, ida_xref.fl_JN):
            jumps.append(x.frm)
    falls = ida_bytes.is_flow(ida_bytes.get_flags(ea))  # from the instruction before
    if falls and not jumps:
        return ida_bytes.prev_head(ea, 0)
    return jumps[0] if not falls and len(jumps) == 1 else None


# -- instruction text


def normal(t: str) -> str:
    """Text as `find insn` compares it: no spaces (IDA prints `LSL#48` and
    `[X0,#8]` but `X17, #1`), lower case."""
    return _SPACE.sub("", t).lower()


def variable(ea: int, n: int) -> str | None:
    """The variable a load IDA prints as a literal pool's value reads
    (`LDR X8, =0`, a writable global's value in the image), by name: its
    value at run time is not the image's. None for another operand."""
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea) or insn.ops[n].type != ida_ua.o_mem:
        return None
    if not ida_lines.tag_remove(ida_ua.print_operand(ea, n) or "").startswith("="):
        return None
    to = insn.ops[n].addr
    si = ida.seg(to)
    if si is None or not (si.get_perm() & ida_segment.SEGPERM_WRITE or si.get_type() == ida_segment.SEG_BSS):
        return None
    return names.loc(to)


def text(ea: int, x86: bool | None = None) -> str:
    """One instruction's text, as `dis` prints it, spaces single (`x86`:
    the processor's, when the caller knows it)."""
    t = ida_lines.generate_disasm_line(ea, ida_lines.GENDSM_REMOVE_TAGS) or ""
    i = t.find(";")
    t = " ".join((t[:i] if i >= 0 else t).split())
    if ", =" in t:
        for n in range(1, 3):
            v = variable(ea, n)
            if v is not None:
                t = t.replace(ida_lines.tag_remove(ida_ua.print_operand(ea, n) or ""), v, 1)
    if "_Z" in t:
        t = names.unmangled(t)
    if x86 if x86 is not None else ida_ida.inf_get_procname() == "metapc":
        t = _MASM_HEX.sub(lambda m: hex(int(m.group(1), 16)), t)
    elif t.startswith(("MRS ", "MSR ")):
        t = _sysreg(ea, t)
    return t


_SYSREG = re.compile(r"#(\d), c(\d+), c(\d+), #(\d)")


def _sysreg(ea: int, t: str) -> str:
    """A system register IDA has no name for as Linux and LLVM spell it,
    `S3_5_C15_C6_0`, not IDA's `#5, c15, c6, #0` (op0 is left out)."""
    op0 = (ida_bytes.get_dword(ea) >> 19) & 3
    return _SYSREG.sub(lambda m: f"S{op0}_{m[1]}_C{m[2]}_C{m[3]}_{m[4]}", t, count=1)
