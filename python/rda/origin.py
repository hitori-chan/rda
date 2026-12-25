"""What IDA changed by itself, told from what people did: `rda export`
lists the second only.

Hex-Rays changes a database as rda decompiles: it types functions and
data, comments a call's arguments, makes local types (`__m128i`, a Go
call's `__tuple`), splits a function; IDA's analysis of what a command
queued makes more. While either runs (`watching`), the events say what
each item was; when it ends, what it became is kept beside it, in the
database: an undo takes both back, and a process that exits unsaved
loses both.

An item is IDA's (`idas`) when it went from what the baseline has to what
it is now in such changes alone. One a person changed before, between or
after is theirs, and so is a change no event told: export lists it. A
type a person gives that is the one IDA had guessed is theirs too
(`claim`), and the names `sym copy` gives are another image's (`copied`).

That holds in a database rda watched since IDA made it (`seen`). In
another (an older rda's, one open in IDA's window since) an item may be
IDA's with no record of it, and is told by what it looks like (annot.py,
edit._argument). What a person changes that `rda export` has no line for
is noted (`untold`): the database holds work all the same."""

import contextlib
import zlib

import ida_bytes
import ida_funcs
import ida_idp
import ida_nalt
import ida_name
import ida_typeinf

from . import cnames, ida

_NODE = "$ rda ida's"
_TAGS = {"names": "n", "funcs": "f", "protos": "t", "data": "t", "line": "c", "repeatable": "r"}
_COPIED = "s"  # an address → the name `sym copy` gave it
_SCRIPTS = "q"  # at 0: a script queued what IDA's analysis has to do
_SEEN = "w"  # at 0: `seen`; at 1: `untold`, a bit each of UNTOLD
WHOLE, WINDOW = 1, 2
UNTOLD = ("operands' forms", "stack variables", "patched bytes")
_CLAIMED = 1 << 32 | 1  # no change of IDA's is this: from a value to the same
_LONGEST = 400  # bytes of a type's name that a netnode's key holds
_depth = [0]
_was: dict[tuple[str, int | str], int | None] = {}  # an item (its tag, where) → what it was, while watching


def crc(s: str) -> int:
    return zlib.crc32(s.encode())


def type_text(t: ida_typeinf.tinfo_t) -> str:
    return t._print(None, ida_typeinf.PRTYPE_1LINE) or str(t)


def c_of(t: ida_typeinf.tinfo_t) -> str:
    """A type as C that IDA reads back whatever the names in it: those that
    aren't C's in backquotes."""
    return cnames.quoted(t._print(None, ida_typeinf.PRTYPE_1LINE | ida_typeinf.PRTYPE_QUOTE_NAMES) or str(t))


def _name(ea: int) -> int | None:
    i = ida_name.get_nlist_idx(ea)
    if ida_name.get_nlist_size() <= i or ida_name.get_nlist_ea(i) != ea:
        return None
    return crc(ida_name.get_nlist_name(i))


def _type(ea: int) -> int | None:
    t = ida_typeinf.tinfo_t()
    return crc(type_text(t)) if ida_nalt.get_tinfo(t, ea) else None


def _comment(ea: int, repeatable: bool) -> int | None:
    c = ida_bytes.get_cmt(ea, repeatable)
    return crc(c) if c else None


def one_line(name: str, t: ida_typeinf.tinfo_t) -> str:
    """The local type `t` as C, on one line."""
    from .ltypes import c_text

    return " ".join(line.strip() for line in c_text(name, t).splitlines())


def _local_type(name: str) -> int | None:
    t = ida_typeinf.tinfo_t()
    return crc(one_line(name, t)) if t.get_named_type(None, name) else None


_NOW = {  # an item's value as the baseline has it (annot.snapshot)
    "n": _name,
    "f": ida.func_end,
    "t": _type,
    "c": lambda ea: _comment(ea, False),
    "r": lambda ea: _comment(ea, True),
    "T": _local_type,
}


class _Watch(ida_idp.IDB_Hooks):
    """What an item was, at its first change."""

    def renamed(self, ea, new_name, local_name, old_name=None):
        named = old_name and ida_name.is_uname(old_name)  # not `unk_…`, which is IDA's for none
        _was.setdefault(("n", ea), crc(old_name) if named else None)
        return 0

    def func_added(self, pfn):
        _was.setdefault(("f", pfn.start_ea), None)
        return 0

    def deleting_func(self, pfn):
        _was.setdefault(("f", pfn.start_ea), pfn.end_ea)
        return 0

    def set_func_end(self, pfn, new_end):
        _was.setdefault(("f", pfn.start_ea), pfn.end_ea)
        return 0

    def set_func_start(self, pfn, new_start):
        _was.setdefault(("f", pfn.start_ea), pfn.end_ea)
        _was.setdefault(("f", new_start), None)
        return 0

    def changing_ti(self, ea, *args):
        if ("t", ea) not in _was:
            _was["t", ea] = _type(ea)
        return 0

    def changing_cmt(self, ea, repeatable, *args):
        tag = "r" if repeatable else "c"
        if (tag, ea) not in _was:
            _was[tag, ea] = _comment(ea, repeatable)
        return 0

    def local_types_changed(self, ltc, ordinal, name):
        if ltc == ida_idp.LTC_ADDED and name:  # an edit's event has no old value
            _was.setdefault(("T", name), None)
        return 0


_watch: list = []


def is_watching() -> bool:
    return bool(_depth[0])


@contextlib.contextmanager
def watching():
    """Around what changes the database for no person: Hex-Rays as rda
    decompiles, IDA's analysis of what a command queued."""
    if not _depth[0]:
        _was.clear()
        if not _watch:
            _watch.append(_Watch())
        _watch[0].hook()
    _depth[0] += 1
    try:
        yield
    finally:
        _depth[0] -= 1
        if not _depth[0]:
            _watch[0].unhook()
            _unmake(_was)
            if _was:
                _keep(_was)


def _unmake(items: dict) -> None:
    """The functions made while watching where a person had removed one go
    again: as Hex-Rays reads a caller, IDA makes one at each call's target."""
    from . import annot

    for tag, at in list(items):
        if tag == "f" and items[tag, at] is None and ida.func_start(at) == at and annot.removed(at):
            ida_funcs.del_func(at)
            del items[tag, at]


class _Comments(ida_idp.IDB_Hooks):
    """What a comment was, at its first change, in `scripts_analysis`."""

    def changing_cmt(self, ea, repeatable, *args):
        tag = "r" if repeatable else "c"
        if (tag, ea) not in _commented:
            _commented[tag, ea] = _comment(ea, repeatable)
        return 0


_commented: dict[tuple[str, int | str], int | None] = {}
_comments: list = []


@contextlib.contextmanager
def scripts_analysis():
    """Around IDA's analysis of what a script queued: what it makes is the
    script's, but the comments it writes are IDA's, on the arguments of
    calls whose function the script gave a type."""
    if _comments:  # one in another
        yield
        return
    _commented.clear()
    _comments.append(_Comments())
    _comments[0].hook()
    try:
        yield
    finally:
        _comments.pop().unhook()
        if _commented:
            _keep(_commented)


def _keep(items: dict) -> None:
    """What the items watched became, kept beside what they were (nothing
    before the database has a baseline, or while passes move it)."""
    from . import annot

    if annot.has_baseline():
        n = ida.node(_NODE, create=True)
        for (tag, at), was in items.items():
            before, after = _code(was), _code(_NOW[tag](at))
            old = _get(n, tag, at)
            if old and old & 0xFFFFFFFF == before:  # IDA's last change left it so: one change, from the first's
                before = old >> 32
            _put(n, tag, at, before << 32 | after if before != after else 0)
    items.clear()


def _code(v: int | None) -> int:
    """A value in 32 bits; 0: none."""
    return 0 if v is None else (v ^ v >> 32) & 0xFFFFFFFF or 1


def _get(n, tag: str, at: int | str) -> int:
    if tag == "T":
        if len(at.encode()) > _LONGEST:
            return 0
        return int.from_bytes(n.hashval(at) or b"", "little")
    return n.altval(at, tag)


def _put(n, tag: str, at: int | str, v: int) -> None:
    if tag == "T":
        if len(at.encode()) > _LONGEST:
            return
        if v:
            n.hashset(at, v.to_bytes(8, "little"))
        else:
            n.hashdel(at)
    elif v:
        n.altset(at, v, tag)
    else:
        n.altdel(at, tag)


def _item(kind: str, key: str) -> tuple[str, int | str]:
    """Where the item `key` of the baseline's `kind` is kept; no tag: a
    kind of comment IDA makes none of."""
    if kind == "types":
        return "T", key
    a, _, what = key.partition(":")
    return _TAGS.get(what or kind, ""), int(a, 16)


def idas(kind: str, key: str, was: int | None, now: int | None) -> bool:
    """IDA alone took the item `key` of the baseline's `kind` from `was`
    to `now`."""
    n = ida.node(_NODE)
    tag, at = _item(kind, key)
    v = _get(n, tag, at) if n is not None and tag else 0
    return v != 0 and v == _code(was) << 32 | _code(now)


def claim(kind: str, key: str) -> None:
    """A person gave the item the value it has, though IDA may have before."""
    tag, at = _item(kind, key)
    _put(ida.node(_NODE, create=True), tag, at, _CLAIMED)


def claimed(kind: str, key: str) -> bool:
    n = ida.node(_NODE)
    return n is not None and _get(n, *_item(kind, key)) == _CLAIMED


def copied(ea: int) -> None:
    """The name `ea` has now is another image's symbol (`sym copy`)."""
    n = ida.node(_NODE, create=True)
    n.altset(ea, _code(_name(ea)), _COPIED)
    n.altdel(ea, _TAGS["names"])


def is_copied(ea: int, now: int | None) -> bool:
    """`now`, the name at `ea`, is the one `sym copy` gave."""
    n = ida.node(_NODE)
    return n is not None and now is not None and n.altval(ea, _COPIED) == _code(now)


def by_script(on: bool | None = None) -> bool:
    """Whether a script (`rda py`) queued what IDA's analysis has to do:
    what comes of it is a person's. Set with `on`; kept in the database, as
    the queue is."""
    n = ida.node(_NODE, create=bool(on))
    if n is None:
        return False
    if on is not None:
        n.altset(0, 1, _SCRIPTS) if on else n.altdel(0, _SCRIPTS)
    return bool(n.altval(0, _SCRIPTS))


def seen(state: int | None = None) -> int:
    """How much of what changed this database since IDA made it rda
    watched: WHOLE; WINDOW, all but Hex-Rays' in IDA's window; 0, unknown.
    Set with `state`."""
    n = ida.node(_NODE, create=state is not None)
    if n is None:
        return 0
    if state is not None:
        n.altset(0, state, _SEEN)
    return n.altval(0, _SEEN)


def note_untold(kind: str) -> None:
    """A script or IDA's window changed what no line of an export tells."""
    n = ida.node(_NODE, create=True)
    had = n.altval(1, _SEEN)
    if not had & (bit := 1 << UNTOLD.index(kind)):
        n.altset(1, had | bit, _SEEN)


def untold() -> list[str]:
    n = ida.node(_NODE)
    had = n.altval(1, _SEEN) if n is not None else 0
    return [k for i, k in enumerate(UNTOLD) if had >> i & 1]


def forget(kind: str, key: str) -> None:
    """The baseline's own value of the item is another now (a pass's): what
    IDA changes next starts from that."""
    n = ida.node(_NODE)
    tag, at = _item(kind, key)
    if n is not None and tag:
        _put(n, tag, at, 0)
