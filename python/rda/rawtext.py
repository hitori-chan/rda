"""The text in raw memory, for `find str`: each segment's runs of printable
ASCII, 8-bit, UTF-16 and UTF-32, whether IDA made a string of them or not.
Reading a database's bytes is what a search costs (45 MB/s), so they are
read once, a slice at a time, and the runs kept while the bytes don't
change (hooks: `bytes`), for the IDA process's life."""

import bisect
import re
from array import array

import ida_ida

from . import hooks, ida

SHORT = 4  # units: a shorter run isn't kept (random bytes have too many), nor a shorter text found here
_STEP = 1 << 20  # bytes read at once
WIDTHS = (1, 2, 4)
_TEXT = frozenset((9, 10, 13, *range(0x20, 0x7F)))
_KINDS = bytes(0x70 if c in _TEXT else 0x30 if c == 0 else 0x78 for c in range(256))  # p, 0 or x


def _run(width: int, be: bool) -> re.Pattern:
    """A run in bytes made `_KINDS`: the literal it starts with makes the
    regex skip to one."""
    zeros = b"0" * (width - 1)
    unit = zeros + b"p" if be else b"p" + zeros
    return re.compile(unit * SHORT + b"(?:" + unit + b")*")


class Runs:
    """A segment's runs, by width: their text in lower case, a NUL between
    two, and where each starts (in the segment, in the text)."""

    def __init__(self, start: int, end: int):
        self.start, self.end = start, end
        self.at = start  # the bytes before it are read
        self._parts: dict = {w: [] for w in WIDTHS}
        self._where = {w: array("Q") for w in WIDTHS}
        self._done = dict.fromkeys(WIDTHS, start)  # the last run's end
        self._pos: dict = {}
        self._text: dict = {}

    def step(self, runs: dict, be: bool) -> None:
        """Read on by `_STEP` bytes: more when a run goes on past them."""
        size = _STEP
        while True:
            n = min(size, self.end - self.at)
            b = ida.read(self.at, n) or b""
            last = self.at + n >= self.end
            kinds = b.translate(_KINDS)
            found = {w: [m.span() for m in runs[w].finditer(kinds)] for w in WIDTHS}
            # a run at the end may go on: read again with what follows it
            cut = n if last else n - SHORT * WIDTHS[-1]
            if not last:
                for w, spans in found.items():
                    if spans and spans[-1][1] > n - w:
                        cut = min(cut, spans[-1][0])
            if cut > 0:
                break
            size *= 2
        for w, spans in found.items():
            low = b.lower() if spans else b""
            first = w - 1 if be else 0
            for s, e in spans:
                if s < cut and self.at + s >= self._done[w]:
                    self._parts[w].append(low[s + first : e : w])
                    self._where[w].append(self.at + s - self.start)
                    self._done[w] = self.at + e
        self.at += cut
        if self.at >= self.end:
            for w, parts in self._parts.items():
                pos = self._pos[w] = array("Q")
                n = 0
                for p in parts:
                    pos.append(n)
                    n += len(p) + 1
                self._text[w] = b"\0".join(parts)
            self._parts = {}

    def find(self, low: bytes, width: int):
        """Where `low` is, a unit each `width` bytes."""
        text, pos, where = self._text[width], self._pos[width], self._where[width]
        i = text.find(low)
        while i >= 0:
            k = bisect.bisect_right(pos, i) - 1
            yield self.start + where[k] + (i - pos[k]) * width
            i = text.find(low, i + 1)


_cache: dict = {"rev": None, "wrote": None, "segs": {}}


def holds(text: str) -> bool:
    """Whether `text` is found here: ASCII, and no shorter than the runs."""
    return len(text) >= SHORT and all(ord(c) in _TEXT for c in text)


def build(segs: list, over, keep: bool) -> str | None:
    """Read `segs` until `over()`: how far it is, None when all are read.
    `keep`: the command's next slice, which only a write starts over."""
    rev, wrote = hooks.bytes_revision(), hooks.writes("bytes")
    if _cache["rev"] != rev and not (keep and _cache["wrote"] == wrote):
        _cache["segs"] = {}
    _cache.update(rev=rev, wrote=wrote)
    be = ida_ida.inf_is_be()
    runs = {w: _run(w, be) for w in WIDTHS}
    kept = _cache["segs"]
    for si in segs:
        r = kept.get(si.start_ea)
        if r is None or r.end != si.end_ea:
            r = kept[si.start_ea] = Runs(si.start_ea, si.end_ea)
        while r.at < r.end:
            if over():
                done = sum(kept[s.start_ea].at - s.start_ea for s in segs if s.start_ea in kept)
                total = sum(s.size() for s in segs)
                return f"reading the text in memory: {done >> 20} of {total >> 20} MB"
            try:
                r.step(runs, be)
            except BaseException:  # interrupted part way (a deadline, Ctrl-C): read this segment again
                del kept[si.start_ea]
                raise
    return None


def forget(start: int) -> None:
    """The segment at `start` has bytes it didn't: read it again."""
    _cache["segs"].pop(start, None)


def find(segs: list, text: str, width: int):
    """Where `text` is in `segs` (built), in any case, in address order."""
    low = text.lower().encode()
    for si in segs:
        yield from _cache["segs"][si.start_ea].find(low, width)
