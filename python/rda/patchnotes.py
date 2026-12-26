"""The facts noted of each patch, in the journal's netnode (`patch.py`): as they
were before all patches, and since."""

import bisect
import itertools
import json
import secrets

import ida_idp
import ida_nalt

from . import fact, ida

NODE = "$ rda patches"

Note = list  # [before all patches, since, whether a person's]
_LAST, _STATE = 0, 1  # of a count: the last id; what `_Notes` has
OLD_END = "E"  # 0.56's: where a function ended before a patch


class _Notes:
    """The notes of each patch, or of each function, by its address, kept in
    memory while the database has them: an undo may change them. Tags in the
    netnode: `ids` has where the notes of an address are; `notes` them, at
    that << 24; `count`."""

    def __init__(self, ids: str, notes: str, count: str):
        self.tags = ids, notes, count
        self.of: dict[int, dict[fact.Key, Note]] = {}
        self.at: dict[fact.Key, int] = {}
        self.spans: dict[int, list[tuple[int, int]]] = {}  # of the items that were there: [start, end)
        self.items: list[tuple[int, int]] = []  # these, in order
        self.state = 0

    def read(self) -> None:
        n, (ids, blobs, count) = ida.node(NODE), self.tags
        state = n.altval(_STATE, count) if n is not None else 0
        if state == self.state and state:
            return
        self.of, self.at, self.spans, self.state = {}, {}, {}, state
        patch = n.altfirst(ids) if state else ida.BADADDR
        while patch != ida.BADADDR:
            found = json.loads(n.getblob(n.altval(patch, ids) << 24, blobs) or b"{}")
            self._hold(patch, {(k[0], int(k[1:], 16)): note for k, note in found.items()})
            patch = n.altnext(patch, ids)
        self.items = sorted(itertools.chain(*self.spans.values()))

    def _hold(self, patch: int, notes: dict[fact.Key, Note]) -> None:
        for key in self.of.pop(patch, {}):
            if self.at.get(key) == patch:
                del self.at[key]
        if notes:
            self.of[patch] = notes
            self.at |= dict.fromkeys(notes, patch)
        self.spans[patch] = [(ea, ea + note[0][0]) for (kind, ea), note in notes.items() if kind == fact.ITEM]

    def inside(self, ea: int) -> int | None:
        """Where an item started that `ea` was in before all patches, of the
        noted ones."""
        i = bisect.bisect_right(self.items, (ea, ida.BADADDR))
        return self.items[i - 1][0] if i and self.items[i - 1][1] > ea else None

    def get(self, key: fact.Key) -> Note | None:
        return self.of[self.at[key]][key] if key in self.at else None

    def write(self, new: dict[int, dict[fact.Key, Note]]) -> None:
        """These are the notes of these patches: a patch without any goes."""
        n, (ids, blobs, count) = ida.node(NODE, create=True), self.tags
        for patch, notes in new.items():
            if notes == self.of.get(patch, {}):
                continue
            where = n.altval(patch, ids)
            if where:
                n.delblob(where << 24, blobs)
            if notes:
                if not where:
                    where = n.altval(_LAST, count) + 1
                    n.altset(_LAST, where, count)
                    n.altset(patch, where, ids)
                text = json.dumps({f"{kind}{ea:x}": note for (kind, ea), note in notes.items()}, ensure_ascii=False)
                n.setblob(text.encode(), where << 24, blobs)
            elif where:
                n.altdel(patch, ids)
            self._hold(patch, notes)
        self.state = secrets.randbits(62) + 1  # no count: an undo and another patch come to the same
        n.altset(_STATE, self.state, count)
        self.items = sorted(itertools.chain(*self.spans.values()))


of_patches = _Notes("I", "N", "K")
of_functions = _Notes("L", "M", "Q")  # by function: `later._Later`
now = [None]  # the `before.Before` of the patch being made, or taken back


def within(ea: int) -> bool:
    """Before all patches `ea` was in the middle of an item, one of those noted."""
    return any((start := notes.inside(ea)) is not None and start < ea for notes in (of_patches, of_functions))


def still(key: fact.Key, note: Note, now: object) -> bool:
    """This, as it is `now`, is as the patch left it, or Hex-Rays changed it
    since."""
    kind, ea = key
    if kind == fact.RETURNS:
        return not fact.said_not_to(ea)
    return not ida_nalt.is_userti(ea) if kind == fact.GUESS else fact.same(kind, now, note[1])


def first(seen: list[tuple[int, int]], ea: int, end: int) -> list[tuple[int, int]]:
    """The parts of [ea, end) that are in none of `seen`, sorted; now they
    are."""
    i = bisect.bisect_right(seen, (ea, ida.BADADDR))
    i -= bool(i and seen[i - 1][1] > ea)
    parts, at, j = [], ea, i
    while j < len(seen) and seen[j][0] < end:
        if at < seen[j][0]:
            parts.append((at, seen[j][0]))
        at, j = max(at, seen[j][1]), j + 1
    if at < end:
        parts.append((at, end))
    if parts:
        seen[i:j] = sorted((*seen[i:j], *parts))
    return parts


class Undone(ida_idp.IDP_Hooks):
    """What IDA undoes far from the patch, before it is gone. `whose` (`before.Before`,
    `later._Later`) is told of it."""

    def __init__(self, whose):
        super().__init__()
        self.whose = whose

    def ev_undefine(self, ea):
        self.whose.see(ea)
        return 0
