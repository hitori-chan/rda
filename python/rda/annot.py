"""The baseline: what a database had once IDA's analysis and rda's passes were
done, which `rda open` records: names, functions, prototypes, data types,
local types, comments. What differs from it since is a person's, and is what
`rda export` writes (export.py). Passes a newer rda runs move it with them:
what they change is not the user's."""

import json
import os
import re
import zlib
from collections.abc import Callable

import ida_auto
import ida_bytes
import ida_funcs
import ida_hexrays
import ida_nalt
import ida_name
import ida_segment
import ida_typeinf

from . import hooks, ida, origin, tags
from .decomp import gui
from .edit import item_comments
from .fact import in_c
from .origin import crc, one_line, type_text

NODE = "$ rda baseline"
KINDS = ("names", "funcs", "protos", "data", "types", "cmts")
_BASE, BEFORE = (
    "B",
    "P",
)  # blobs in rda's netnode: the baseline; the database before the passes that run (`before_passes`)
_data: dict = {
    "size": None,
    "types": None,
    "names": None,
    "funcs": None,
    "cmts": None,
    "off_items": False,
}  # the baseline's, parsed once per blob (its size)
_retyped: dict = {"size": None, "protos": set()}  # `retyped`, parsed once per `BEFORE` blob
_theirs: dict = {
    "size": None,
    "made": set(),
    "said": set(),
    "removed": set(),
    "any": False,
    "unsure": set(),
}  # `functions`, the same


def snapshot(comments: list | None = None) -> dict:
    """{kind: {key: value}}: keys are addresses in hex, or type names.
    `comments` gets the (address, kind, text) of every comment read."""
    out = {k: {} for k in KINDS}
    for i in range(ida_name.get_nlist_size()):
        out["names"][f"{ida_name.get_nlist_ea(i):x}"] = crc(ida_name.get_nlist_name(i))
    for f in ida.functions():
        out["funcs"][f"{f:x}"] = ida.func_end(f) or 0
        t = ida_typeinf.tinfo_t()
        if ida_nalt.get_tinfo(t, f):
            out["protos"][f"{f:x}"] = crc(type_text(t))
    for name, t in local_types():
        out["types"][name] = crc(one_line(name, t))

    def comment(h: int, kind: str, c: str) -> None:
        out["cmts"][f"{h:x}:{kind}"] = crc(c)
        if comments is not None:
            comments.append((h, kind, c))

    for si in ida.segments():
        typed = si.get_type() != ida_segment.SEG_XTRN
        for h in ida.heads(si.start_ea, si.end_ea):
            flags, key = ida_bytes.get_flags(h), f"{h:x}"
            # an import's is IDA's, from its type libraries, but for one a person gave it (one IDA has as
            # a function, as in an ELF, is among the prototypes)
            if ida_bytes.is_data(flags) if typed else key not in out["funcs"] and origin.claimed("data", key):
                t = ida_typeinf.tinfo_t()
                if ida_nalt.get_tinfo(t, h):
                    out["data"][key] = crc(type_text(t))
    for c in item_comments():
        comment(*c)
    out["off_items"] = True  # the comments on bytes in no item and inside one too (0.56)
    return out


def from_library(name: str, c: str) -> bool:
    """A local type IDA copied from one of its type libraries as something
    came to use it (`semaphore_t` from xnu's): the library's definition."""
    til = ida_typeinf.get_idati()
    mine = ida_typeinf.tinfo_t()
    if not mine.get_named_type(til, name):
        return False
    for i in range(til.nbases):
        t = ida_typeinf.tinfo_t()
        if t.get_named_type(til.base(i), name) and (t.equals_to(mine) or _bare(one_line(name, t)) == _bare(c)):
            return True
    return False


# What Hex-Rays makes as it decompiles, in a database from before origin.py: x86's vectors, a variable
# argument list, atomics' orders, and the types it gives `bool` and `va_list` by a demangled name
_HEXRAYS = re.compile(r"^(?:__m(?:64|128|256|512)[di]?|__va_list_tag|gcc_va_list|memory_order)$")
_IDA_MAKES = {"typedef int BOOL;", "typedef void **va_list;"}
# a Go call's results, its members `_0`, `_1`, …: none named since
_TUPLE = re.compile(r"^__tuple \S+ \{(?:[^;]*\b_\d+(?:\[\d+\])?;)*[^;]*\};?$")
_DECLARED = re.compile(r"^(?:struct|union|enum)\b[^{;]*;$")  # `struct IOReporter;`: it exists, no more


def idas(name: str, c: str, base: dict) -> bool:
    """IDA made the local type `name`, `c`, as it decompiled, by what it is:
    a library's (`from_library`), one of Hex-Rays' own, or a declaration
    alone, as of a class a prototype names (a command that names one makes
    it too). A Go call's tuple: where no record tells."""
    if c in _IDA_MAKES or _HEXRAYS.match(name) or (origin.seen() != origin.WHOLE and _TUPLE.match(c)):
        return True
    return (name not in base and bool(_DECLARED.match(c))) or from_library(name, c)


def was_text(ea: int) -> bool:
    """The name the baseline has at `ea` was IDA's, of a string there: the
    text is other data now, or part of an item, as IDA made one the code
    reads."""
    f = ida_bytes.get_flags(ea)
    if origin.claimed("names", f"{ea:x}"):  # `rda sym rm`
        return False
    if ida_bytes.is_tail(f):
        return True
    text = ida_bytes.get_bytes(ea, 3) or b""
    return not ida_bytes.is_code(f) and not ida_bytes.is_strlit(f) and all(0x20 <= c < 0x7F for c in text)


def _bare(c: str) -> str:
    """C without the tag keywords a local copy adds (`struct semaphore *`
    for the library's `semaphore *`)."""
    return re.sub(r"\b(?:struct|union|enum)\s+", "", c)


def ida_comments() -> tuple[Callable, Callable] | None:
    """Of a comment (address, kind, text): whether it is the baseline's, and
    whether IDA put it there since (origin.py). None without a baseline."""
    base, off_items = (_cached()[k] for k in ("cmts", "off_items"))
    if base is None:
        return None

    def since(ea: int, kind: str, c: str) -> bool:
        if not off_items and loaders(ea, kind, c):
            return True
        return origin.idas("cmts", key := f"{ea:x}:{kind}", base.get(key), crc(c))

    return (lambda ea, kind, c: base.get(f"{ea:x}:{kind}") == crc(c)), since


def loaders(ea: int, kind: str, c: str) -> bool:
    """A comment that a record from before 0.56 lacks, on a byte that was in
    no item then: it still is, or the text is what IDA's ELF loader writes."""
    return not ida_bytes.is_head(ida_bytes.get_flags(ea)) or c.startswith("Alternative name is '")


def local_types():
    for o in range(1, ida_typeinf.get_ordinal_limit(None)):
        t = ida_typeinf.tinfo_t()
        if t.get_numbered_type(None, o):
            name = t.get_type_name()
            if name:
                yield name, t


def _blob(tag: str = _BASE) -> bytes | None:
    n = ida.node(NODE)
    return (n.getblob(0, tag) or None) if n is not None else None


def blob_size(tag: str = _BASE) -> int:
    n = ida.node(NODE)
    return n.blobsize(0, ord(tag)) if n is not None else 0


def _parse(blob: bytes | None) -> dict | None:
    if not blob:
        return None
    try:
        return json.loads(zlib.decompress(blob))
    except (ValueError, zlib.error):
        return None


def baseline() -> dict | None:
    return _parse(_blob())


def has_baseline() -> bool:
    """The database has its baseline, and no passes are moving it."""
    return bool(blob_size()) and not blob_size(BEFORE)


def save(b: dict, tag: str = _BASE) -> None:
    n = ida.node(NODE, create=True)
    n.delblob(0, tag)
    n.setblob(zlib.compress(json.dumps(b, separators=(",", ":")).encode()), 0, tag)
    _data["size"] = None


def applied(ea: int) -> ida_typeinf.tinfo_t | None:
    """The type of the data item at `ea` when someone applied it: not the
    baseline's (IDA's analysis, its loader's and rda's passes' types are
    in it). None without a baseline: who typed what is unknown."""
    t = ida_typeinf.tinfo_t()
    if not ida_nalt.get_tinfo(t, ea):
        return None
    types = _cached()["types"]
    return t if types is not None and a_persons("data", f"{ea:x}", types, crc(type_text(t))) else None


def given(ea: int, name: str) -> bool:
    """Whether `name` at `ea` is the one the baseline has (the loader's,
    IDA's analysis', rda's passes'), not a rename since. True without a
    baseline: who named what is unknown."""
    names = _cached()["names"]
    return names is None or names.get(f"{ea:x}") == crc(name)


def _cached() -> dict:
    size = blob_size()
    if size != _data["size"]:
        b = _parse(_blob())
        _data.update(
            size=size,
            types=b.get("data", {}) if b is not None else None,
            names=b.get("names", {}) if b is not None else None,
            funcs=b.get("funcs", {}) if b is not None else None,
            cmts=b.get("cmts") if b is not None else None,
            off_items=b is not None and "off_items" in b,
        )
    return _data


def begin() -> None:
    """As rda starts in a process: IDA is making this database, no file of
    it is written, so rda sees all that changes it; or it is open in IDA's
    window, where Hex-Rays runs with no rda around it."""
    if ida.root_lost():
        return
    if gui():
        if origin.seen() == origin.WHOLE:
            origin.seen(origin.WINDOW)
    elif not blob_size() and not blob_size(BEFORE) and _unwritten():
        origin.seen(origin.WHOLE)


def built() -> None:
    """rda builds a cache's database of images from a copy of the kernel's
    (the header's): its file is there before rda runs in it, and nobody
    works in it until it is built. One opened by itself too (`rda open
    KC`) has a baseline: what loading the images adds moves it, as the
    passes' changes do."""
    if blob_size():
        before_passes()
    elif not blob_size(BEFORE):
        origin.seen(origin.WHOLE)


def _unwritten() -> bool:
    return not os.path.isfile(ida.idb_path())


def before_passes() -> None:
    """A pass is about to run: keep the database as it is, so what the
    passes change moves the baseline (`settle`). In the database, once until
    then: an `open` that is interrupted, or whose process ends, leaves it
    for the next, whose passes go on from there."""
    if not blob_size(BEFORE):
        now, base = snapshot() if blob_size() else {}, baseline() or {}
        if "theirs" in base:
            now["theirs"] = base["theirs"]
        elif base.get("late") or not blob_size() and origin.seen() != origin.WHOLE and not _unwritten():
            # made elsewhere, in IDA's window: no baseline tells what in it is a person's
            now["theirs"] = [f"{f:x}" for f in ida.functions() if _is_said(f)]
        now["guessed"] = [
            f"{k}:{key}"
            for k in ("protos", "data")
            for key, c in now.get(k, {}).items()
            if base.get(k, {}).get(key) != c and not ida_nalt.is_userti(int(key, 16))
        ]
        save(now, BEFORE)
        _retyped["size"] = _theirs["size"] = None


def is_running() -> bool:
    """Passes ran, and `settle` hasn't yet."""
    return bool(blob_size(BEFORE))


def before_write() -> None:
    """A command is about to change the database: what passes changed so
    far moves the baseline now, or the change would be taken for theirs. A
    database rda made whose `open` was interrupted before them gets its
    baseline, saved since or not."""
    if blob_size(BEFORE) or not blob_size() and (origin.seen() or _unwritten()):
        settle()


def retyped(f: int) -> bool:
    """A person gave the function `f` its prototype, before the passes that
    run now."""
    size = blob_size(BEFORE)
    if size != _retyped["size"]:
        before, base = _parse(_blob(BEFORE)) or {}, (baseline() or {}).get("protos", {})
        old, guessed = before.get("protos", {}), set(before.get("guessed", ()))
        theirs = {k for k, c in old.items() if f"protos:{k}" not in guessed and a_persons("protos", k, base, c)}
        _retyped.update(size=size, protos={int(k, 16) for k in theirs})
    return f in _retyped["protos"]


def unsure(f: int) -> bool:
    """The function `f` was there, with a name or a type, before rda first
    opened the database: nothing it keeps says whose they are."""
    functions()
    return f in _theirs["unsure"]


def had_a_person() -> bool:
    """A person may have worked in the database before the passes that run
    now: it isn't one that rda makes just now."""
    functions()
    return _theirs["any"]


def functions() -> tuple[set[int], set[int]]:
    """The functions a person had, before the passes that run now: those
    they made or gave their bounds, and those they gave a name, a prototype
    or a comment (in a database made elsewhere, each that has one). A pass
    deletes neither (`persons`), and gives the first no other bounds."""
    size = blob_size(BEFORE)
    if size != _theirs["size"]:
        before, base = _parse(_blob(BEFORE)) or {}, baseline() or {}
        guessed = set(before.get("guessed", ()))

        def changed(kind: str) -> set[int]:
            was = base.get(kind, {})
            keys = [k for k, c in before.get(kind, {}).items() if f"{kind}:{k}" not in guessed]
            return {int(k.partition(":")[0], 16) for k in keys if a_persons(kind, k, was, before[kind][k])}

        entries = {int(k, 16) for k in before.get("funcs", ())}
        said = changed("names") | changed("protos") | changed("cmts")
        unsure = {int(k, 16) for k in before.get("theirs", ())}
        said = said & entries | unsure
        was, had = base.get("funcs", {}), before.get("funcs")
        # a record kept as there was no baseline doesn't say which there were
        gone = [k for k in was if k not in had and a_persons("funcs", k, was, None)] if had is not None else []
        _theirs.update(
            size=size,
            made=changed("funcs"),
            said=said,
            unsure=unsure,
            removed={int(k, 16) for k in gone},
            any=bool(base) or "theirs" in before,
        )
    return _theirs["made"], _theirs["said"]


def first_name(ea: int) -> int | None:
    """What `ea` was called in the baseline (`crc`), whoever renamed it since."""
    return (_cached()["names"] or {}).get(f"{ea:x}")


def removed(ea: int) -> bool:
    """A person removed the function at `ea`, which the baseline has: before
    the passes that run now, or, asked of one made just now, before that.
    Neither a pass nor a read makes it again."""
    if is_running():
        functions()
        return ea in _theirs["removed"]
    was = _cached()["funcs"] or {}
    return f"{ea:x}" in was and a_persons("funcs", f"{ea:x}", was, None)


def had_comment(ea: int, kind: str) -> bool:
    """IDA had a comment of this kind at `ea` as the database was new."""
    return f"{ea:x}:{kind}" in (_cached()["cmts"] or {})


def persons(f: int, kept: bool = False) -> bool:
    """A person made the function `f`, or said something of it, its
    variables or its C, before the passes that run now: every pass asks
    before it deletes one. `kept`: the pass makes one again there, which
    has the name, the prototype and the comments, but not what is the C's."""
    made, said = functions()
    if f in made or not kept and (f in said or tags.of(f)):
        return True
    return _theirs["any"] and bool(in_c(f))


def _is_said(f: int) -> bool:
    fl = ida_bytes.get_flags(f)
    noted = ida_bytes.has_cmt(fl) or any(ida_funcs.get_func_cmt_ea(f, rep) for rep in (False, True))
    return ida_bytes.has_user_name(fl) or ida_nalt.is_userti(f) or noted


def _put_back(base: dict, before: dict) -> None:
    """A function a person removed, that the passes or IDA's analysis after
    them made again, goes again; one whose end they gave gets it back."""
    from . import funcs

    if "funcs" not in before:  # kept as there was no baseline: it doesn't say which there were
        return
    was, had = base.get("funcs", {}), before["funcs"]
    ida_auto.auto_wait()
    functions()
    for f in _theirs["removed"]:
        if ida.func_start(f) == f:
            ida_funcs.del_func(f)
    ends = {int(key, 16): end for key, end in had.items() if was.get(key) != end and a_persons("funcs", key, was, end)}
    ends = {f: end for f, end in ends.items() if ida.func_end(f) != end}
    for f, end in ends.items():
        if ida.func_start(f) == f:
            ida_funcs.set_func_end(f, end)
        else:
            funcs.make([f], end)
    if ends:  # its look at the code after each would have them as before
        ida_auto.auto_unmark(0, ida.BADADDR, ida_auto.AU_USED)


def a_persons(kind: str, key: str, base: dict, now: int | None) -> bool:
    """The item `key` differs from the baseline's `kind` (`base`), and not
    by IDA's changes alone."""
    was = base.get(key)
    return was != now and not origin.idas(kind, key, was, now)


def _prime_decompiler() -> None:
    """Hex-Rays adds its own types to a database on its first decompile
    (NEON and SVE vectors on AArch64): made before the baseline, they are
    not taken for the user's."""
    from . import linux

    if not ida_hexrays.init_hexrays_plugin():
        return
    for f in ida.functions():
        try:
            with hooks.hexrays(), linux.held([f]):
                if ida_hexrays.decompile(f) is not None:
                    return
        except ida_hexrays.DecompilationFailure:
            continue


def settle() -> None:
    """After `rda open`'s passes: the first baseline, or the passes' changes
    folded into it."""
    b, before = baseline(), _parse(_blob(BEFORE))
    if b is None:
        late = not (origin.seen() or _unwritten())
        _prime_decompiler()
        b = snapshot()
        if late:  # saved without one, by an older rda or another tool: a person's work may be in it
            b["late"] = True
        if before and "theirs" in before:  # for the passes of a later open
            b["theirs"] = before["theirs"]
        save(b)
    elif before:
        _put_back(b, before)
        after = snapshot()
        guessed = set(before.get("guessed", ()))  # types IDA's guess had changed since the baseline: no one's
        for k in KINDS:
            old, new, base = before.get(k, {}), after[k], b.setdefault(k, {})
            for key in old.keys() | new.keys():
                if old.get(key) != new.get(key):
                    if key in old and f"{k}:{key}" not in guessed and a_persons(k, key, base, old[key]):
                        continue  # the user's before the passes (a prototype whose `this` they retyped): still theirs
                    if key in new:
                        base[key] = new[key]
                    else:
                        base.pop(key, None)
                    origin.forget(k, key)
        if "theirs" in before:
            b["theirs"] = before["theirs"]
        save(b)
    if before is not None:
        ida.node(NODE, create=True).delblob(0, BEFORE)
