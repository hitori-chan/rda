"""What was learned in a database, as rda commands (`rda export`).

`rda open` records a baseline once IDA's analysis and rda's passes are done:
the names, functions, prototypes, data types and local types the database
has then (comments have their own, `edit.loader_comments`). An export is
what differs from it, plus every patched byte, local variable setting and
tag (only people make those), written as the commands that make it, so
`rda batch FILE` on a database of the same binary restores it. Passes a
newer rda runs move the baseline with them: what they change is not the
user's.
"""

import bisect
import json
import os
import re
import time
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

from . import cnames, ctx, err, fmt, hooks, ida, imports, names, origin, tags
from .before import in_c
from .decomp import decompile, gui
from .edit import item_comments, user_comments
from .lvars import locator
from .origin import c_of, crc, one_line, type_text
from .patch import runs
from .registry import command

NODE = "$ rda baseline"
KINDS = ("names", "funcs", "protos", "data", "types", "cmts")
_BASE, _BEFORE = (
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
_retyped: dict = {"size": None, "protos": set()}  # `retyped`, parsed once per `_BEFORE` blob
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
    for name, t in _local_types():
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


def _idas(name: str, c: str, base: dict) -> bool:
    """IDA made the local type `name`, `c`, as it decompiled, by what it is:
    a library's (`from_library`), one of Hex-Rays' own, or a declaration
    alone, as of a class a prototype names (a command that names one makes
    it too). A Go call's tuple: where no record tells."""
    if c in _IDA_MAKES or _HEXRAYS.match(name) or (origin.seen() != origin.WHOLE and _TUPLE.match(c)):
        return True
    return (name not in base and bool(_DECLARED.match(c))) or from_library(name, c)


def _was_text(ea: int) -> bool:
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


def _local_types():
    for o in range(1, ida_typeinf.get_ordinal_limit(None)):
        t = ida_typeinf.tinfo_t()
        if t.get_numbered_type(None, o):
            name = t.get_type_name()
            if name:
                yield name, t


def _blob(tag: str = _BASE) -> bytes | None:
    n = ida.node(NODE)
    return (n.getblob(0, tag) or None) if n is not None else None


def _size(tag: str = _BASE) -> int:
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
    return bool(_size()) and not _size(_BEFORE)


def _save(b: dict, tag: str = _BASE) -> None:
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
    return t if types is not None and _a_persons("data", f"{ea:x}", types, crc(type_text(t))) else None


def given(ea: int, name: str) -> bool:
    """Whether `name` at `ea` is the one the baseline has (the loader's,
    IDA's analysis', rda's passes'), not a rename since. True without a
    baseline: who named what is unknown."""
    names = _cached()["names"]
    return names is None or names.get(f"{ea:x}") == crc(name)


def _cached() -> dict:
    size = _size()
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
    elif not _size() and not _size(_BEFORE) and _unwritten():
        origin.seen(origin.WHOLE)


def built() -> None:
    """rda builds a cache's database of images from a copy of the kernel's
    (the header's): its file is there before rda runs in it, and nobody
    works in it until it is built. One opened by itself too (`rda open
    KC`) has a baseline: what loading the images adds moves it, as the
    passes' changes do."""
    if _size():
        before_passes()
    elif not _size(_BEFORE):
        origin.seen(origin.WHOLE)


def _unwritten() -> bool:
    return not os.path.isfile(ida.idb_path())


def before_passes() -> None:
    """A pass is about to run: keep the database as it is, so what the
    passes change moves the baseline (`settle`). In the database, once until
    then: an `open` that is interrupted, or whose process ends, leaves it
    for the next, whose passes go on from there."""
    if not _size(_BEFORE):
        now, base = snapshot() if _size() else {}, baseline() or {}
        if "theirs" in base:
            now["theirs"] = base["theirs"]
        elif base.get("late") or not _size() and origin.seen() != origin.WHOLE and not _unwritten():
            # made elsewhere, in IDA's window: no baseline tells what in it is a person's
            now["theirs"] = [f"{f:x}" for f in ida.functions() if _is_said(f)]
        now["guessed"] = [
            f"{k}:{key}"
            for k in ("protos", "data")
            for key, c in now.get(k, {}).items()
            if base.get(k, {}).get(key) != c and not ida_nalt.is_userti(int(key, 16))
        ]
        _save(now, _BEFORE)
        _retyped["size"] = _theirs["size"] = None


def is_running() -> bool:
    """Passes ran, and `settle` hasn't yet."""
    return bool(_size(_BEFORE))


def before_write() -> None:
    """A command is about to change the database: what passes changed so
    far moves the baseline now, or the change would be taken for theirs. A
    database rda made whose `open` was interrupted before them gets its
    baseline, saved since or not."""
    if _size(_BEFORE) or not _size() and (origin.seen() or _unwritten()):
        settle()


def retyped(f: int) -> bool:
    """A person gave the function `f` its prototype, before the passes that
    run now."""
    size = _size(_BEFORE)
    if size != _retyped["size"]:
        before, base = _parse(_blob(_BEFORE)) or {}, (baseline() or {}).get("protos", {})
        old, guessed = before.get("protos", {}), set(before.get("guessed", ()))
        theirs = {k for k, c in old.items() if f"protos:{k}" not in guessed and _a_persons("protos", k, base, c)}
        _retyped.update(size=size, protos={int(k, 16) for k in theirs})
    return f in _retyped["protos"]


def unsure(f: int) -> bool:
    """The function `f` was there, with a name or a type, before rda first
    opened the database: nothing it keeps says whose they are."""
    functions()
    return f in _theirs["unsure"]


def functions() -> tuple[set[int], set[int]]:
    """The functions a person had, before the passes that run now: those
    they made or gave their bounds, and those they gave a name, a prototype
    or a comment (in a database made elsewhere, each that has one). A pass
    deletes neither (`persons`), and gives the first no other bounds."""
    size = _size(_BEFORE)
    if size != _theirs["size"]:
        before, base = _parse(_blob(_BEFORE)) or {}, baseline() or {}
        guessed = set(before.get("guessed", ()))

        def changed(kind: str) -> set[int]:
            was = base.get(kind, {})
            keys = [k for k, c in before.get(kind, {}).items() if f"{kind}:{k}" not in guessed]
            return {int(k.partition(":")[0], 16) for k in keys if _a_persons(kind, k, was, before[kind][k])}

        entries = {int(k, 16) for k in before.get("funcs", ())}
        said = changed("names") | changed("protos") | changed("cmts")
        unsure = {int(k, 16) for k in before.get("theirs", ())}
        said = said & entries | unsure
        was, had = base.get("funcs", {}), before.get("funcs")
        # a record kept as there was no baseline doesn't say which there were
        gone = [k for k in was if k not in had and _a_persons("funcs", k, was, None)] if had is not None else []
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
    return f"{ea:x}" in was and _a_persons("funcs", f"{ea:x}", was, None)


def had_comment(ea: int, kind: str) -> bool:
    """IDA had a comment of this kind at `ea` as the database was new."""
    return f"{ea:x}:{kind}" in (_cached()["cmts"] or {})


def persons(f: int, kept: bool = False) -> bool:
    """A person made the function `f`, or said something of it, its
    variables or its C, before the passes that run now: every pass asks
    before it deletes one. `kept`: the pass makes one again there, which
    has the name, the prototype and the comments, but not what is the C's."""
    from . import tags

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
    ends = {int(key, 16): end for key, end in had.items() if was.get(key) != end and _a_persons("funcs", key, was, end)}
    ends = {f: end for f, end in ends.items() if ida.func_end(f) != end}
    for f, end in ends.items():
        if ida.func_start(f) == f:
            ida_funcs.set_func_end(f, end)
        else:
            funcs.make([f], end)
    if ends:  # its look at the code after each would have them as before
        ida_auto.auto_unmark(0, ida.BADADDR, ida_auto.AU_USED)


def _a_persons(kind: str, key: str, base: dict, now: int | None) -> bool:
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
    b, before = baseline(), _parse(_blob(_BEFORE))
    if b is None:
        late = not (origin.seen() or _unwritten())
        _prime_decompiler()
        b = snapshot()
        if late:  # saved without one, by an older rda or another tool: a person's work may be in it
            b["late"] = True
        if before and "theirs" in before:  # for the passes of a later open
            b["theirs"] = before["theirs"]
        _save(b)
    elif before:
        _put_back(b, before)
        after = snapshot()
        guessed = set(before.get("guessed", ()))  # types IDA's guess had changed since the baseline: no one's
        for k in KINDS:
            old, new, base = before.get(k, {}), after[k], b.setdefault(k, {})
            for key in old.keys() | new.keys():
                if old.get(key) != new.get(key):
                    if key in old and f"{k}:{key}" not in guessed and _a_persons(k, key, base, old[key]):
                        continue  # the user's before the passes (a prototype whose `this` they retyped): still theirs
                    if key in new:
                        base[key] = new[key]
                    else:
                        base.pop(key, None)
                    origin.forget(k, key)
        if "theirs" in before:
            b["theirs"] = before["theirs"]
        _save(b)
    if before is not None:
        ida.node(NODE, create=True).delblob(0, _BEFORE)


# -- the commands that make the differences


_SAFE = re.compile(r"(?!~)[\w.:~+\-@/,%]+\Z")  # nothing a shell reads specially: `$`, `<`, `(`, `*`, `[`, a leading `~`


def quote(s: str) -> str:
    """A word as `rda batch` splits it (and a POSIX shell): bare when
    plain, '…' when it holds no control characters, else $'…'."""
    if s and _SAFE.match(s):
        return s
    if not any(ord(c) < 0x20 for c in s):
        return "'" + s.replace("'", "'\\''") + "'"
    esc = {"\n": "\\n", "\t": "\\t", "\r": "\\r", "\\": "\\\\", "'": "\\'"}
    return "$'" + "".join(esc.get(c, f"\\x{ord(c):02x}" if ord(c) < 0x20 else c) for c in s) + "'"


def _line(*words: str, **options: str) -> str:
    """A command, whose first two words are its name. A comment's text or a
    tag may start with `-`, which is no option after a `--`."""
    given = [w for k, v in options.items() for w in (f"--{k}", v)]
    at = next((i for i, w in enumerate(words) if w.startswith("-")), None)
    line = [*words, *given] if at is None else [*words[:at], *given, "--", *words[at:]]
    return " ".join(quote(w) for w in line)


def _held(t: ida_typeinf.tinfo_t, top: bool = True) -> set[str]:
    """The structures and unions that a type holds itself, not through a
    pointer: they come before it."""
    if t.is_array():
        return _held(t.get_array_element(), False)
    if not t.is_udt():
        return set()
    if not top and (name := t.get_final_type_name() or t.get_type_name()):
        return {name}
    udt = ida_typeinf.udt_type_data_t()
    t.get_udt_details(udt)
    return set().union(*(_held(ida_typeinf.tinfo_t(m.type), False) for m in udt))


def _in_order(types: dict[str, str]):
    """(name, C) of each type, after those its own C names. A structure
    that it only points to may come later: declared ahead (`struct b;`),
    unless its line has been."""
    from .ltypes import _kind, find

    kinds = {n: _kind(find(n)) for n in types}
    uses = {n: [w for w in cnames.words(c) if w in types and w != n] for n, c in types.items()}
    order: dict[str, None] = {}
    path: set[str] = set()

    def visit(n: str) -> None:
        if n in order or n in path:
            return
        path.add(n)
        held = _held(find(n)) if kinds[n] in ("struct", "union", "typedef") else set()
        for w in uses[n]:
            if w in held or kinds[w] not in ("struct", "union"):
                visit(w)
        for w in held:
            if w in types:  # by another name of it
                visit(w)
        path.discard(n)
        order[n] = None

    for n in types:
        visit(n)
    told = set()
    for n in order:
        for w in uses[n]:
            if w not in told and kinds[w] in ("struct", "union"):
                told.add(w)
                yield w, cnames.ahead(kinds[w], w)
        told.add(n)
        yield n, types[n]


def _c_settings() -> int:
    """How many functions' C has a setting no line tells, made in IDA's
    window or by a script: how a number, a union or a label reads, blocks
    folded, variables merged or kept apart."""
    return sum(map(_c_setting, ida.functions())) if ida_hexrays.init_hexrays_plugin() else 0


def _c_setting(f: int) -> bool:
    found = False
    for k in ("numforms", "labels", "unions", "iflags"):
        m = getattr(ida_hexrays, f"restore_user_{k}")(f)
        if m is not None:
            found = found or m.size() > 0
            getattr(ida_hexrays, f"user_{k}_free")(m)
    info = ida_hexrays.lvar_uservec_t()
    if found or not ida_hexrays.restore_user_lvar_settings(info, f):
        return found
    # a variable's flags
    apart = ida_hexrays.LVINF_SPLIT | ida_hexrays.LVINF_NOPTR | ida_hexrays.LVINF_NOMAP | ida_hexrays.LVINF_UNUSED
    return info.lmaps.size() > 0 or any(i.flags & apart for i in info.lvvec)


def _untold(base: dict, unsure: int) -> list[str]:
    """What people may have done here that the export has no line for."""
    out = [f"{k} changed by a script or in IDA's window" for k in origin.untold()]
    if n := _c_settings():
        out.append(
            f"how the C of {n} function{'s' if n > 1 else ''} is shown (number formats, labels, merged variables)"
        )
    if unsure:
        out.append(f"{unsure} comment{'s' if unsure > 1 else ''} that read as IDA's on a call's argument")
    if base.get("late"):
        out.append("what was done before it had a baseline (`rda export --fresh` tells)")
    return out


def _lvar_lines(moved=None, told=lambda t, _: c_of(t)) -> tuple[list[str | None], int]:
    """Every local variable setting: names, types and comments, the variable named by
    where it lives (`x20@fffffe0008e2d7a4`), as dec's names may not be the
    same before the rename. `moved`: as another build's (`_Moved`), the
    function by its address there; None for a setting it can't move.
    `told`: a type as C, and where it is; None for one no line can say. And
    how many there are that no line can tell: of functions Hex-Rays gives
    no C now, of variables the C no longer has; without Hex-Rays, which
    alone reads them, 1 if it has worked here."""
    out: list[str | None] = []
    lost = 0
    if not ida_hexrays.init_hexrays_plugin():
        return out, int(ida.node("$ hexrays") is not None)
    for f in ida.functions():
        lvinf = ida_hexrays.lvar_uservec_t()
        if not ida_hexrays.restore_user_lvar_settings(lvinf, f) or lvinf.lvvec.empty():
            continue
        try:
            lvars = list(decompile(f).get_lvars())
        except err.Err:
            lost += sum((not i.type.empty()) + bool(i.name) + bool(i.cmt) for i in lvinf.lvvec)
            continue
        fn = names.qualified(f)
        if fn is None or len(names.by_name(fn)) > 1:  # an overload's name is another's too
            fn = fmt.addr(f)
        if moved is not None:
            to = moved(f)
            fn = fmt.addr(to) if to is not None else None
        for info in lvinf.lvvec:
            lv = next(
                (v for v in lvars if v.defea == info.ll.defea and v.location.compare(info.ll.location) == 0), None
            )
            if lv is None:
                lost += (not info.type.empty()) + bool(info.name) + bool(info.cmt)
                continue
            var = locator(lv)
            if moved is not None:
                at = moved(lv.defea) if fn is not None else None
                if at is None:
                    out.extend([None] * ((not info.type.empty()) + bool(info.name) + bool(info.cmt)))
                    continue
                var = f"{var.rsplit('@', 1)[0]}@{fmt.addr(at)}"
            if not info.type.empty() and (c := told(info.type, f"{var} of {names.loc(f)}")) is not None:
                out.append(_line("lvar", "retype", fn, var, c))
            if info.name:
                out.append(_line("lvar", "rename", fn, var, info.name))
            if info.cmt:
                out.append(_line("lvar", "cmt", fn, var, info.cmt))
    return out, lost


_COMMENT = re.compile(r"^((?:[^`/]|`(?:[^`\\]|\\.)*`|/(?!//))*)///(<?) ?(.*)$")


def _declared(name: str) -> str:
    """The local type `name` as C on one line that IDA reads back whole:
    names that aren't C's in backquotes; a comment of it or of a member,
    which IDA prints to its line's end (`///< …`), closed (`/**< … */`),
    one of several lines made one."""
    from .ltypes import c_text, find, packing

    lines = (
        _COMMENT.sub(lambda m: f"{m[1]}/**{m[2]} {m[3].replace('*/', '* /')} */", s.strip())
        for s in c_text(name, find(name), quoted=True).splitlines()
    )
    c = re.sub(r" \*/ /\*\*<? ", " ", " ".join(lines))
    n = packing(find(name))
    return f'_Pragma("pack(push, {n})") {c} _Pragma("pack(pop)")' if n else c


def _renames(base: dict, new: dict[int, str]) -> list[tuple[int, str]]:
    """The names `new` gives, in an order that works on a database with the
    baseline's: an address giving up a name another one takes goes first; in
    a ring of those (two swapped), one gets a name of its own meanwhile."""
    had = {c: ea for ea in new if (c := base.get(f"{ea:x}")) is not None}
    out: list[tuple[int, str]] = []
    done: set[int] = set()
    for first in sorted(new):
        chain: list[int] = []
        ea: int | None = first
        while ea is not None and ea not in done and ea not in chain:
            chain.append(ea)
            ea = had.get(crc(new[ea]))
        if ea in chain and ea != chain[-1]:
            out.append((ea, f"rda_swap_{ea:x}"))
        for a in reversed(chain):
            out.append((a, new[a]))
            done.add(a)
    return out


class _Moved:
    """Addresses here as another build's, through the functions matched
    (`pairs`: this function's entry, its match's, and when its code is the
    same its instructions as runs: the first and the last here, the first
    there): a function's entry as its match's, an instruction or what lies
    between two as those have it (a jump may be longer there); None
    otherwise. `named`: the symbols of the functions there that have one."""

    def __init__(self, pairs: list, named: list = ()):
        self.to = {a: (b, runs) for a, b, runs in pairs}
        self.named = {b: crc(raw) for b, raw in named}
        self.had = 0  # names left out, as the function there has its own

    def takes(self, ea: int, was: int | None) -> bool:
        """Whether a name given to `ea` here goes to the function there:
        it has none, or the symbol the name replaced here (`was`)."""
        return self.named.get(self(ea), was) == was

    def __call__(self, ea: int) -> int | None:
        f = ida.func_start(ea)
        if f is None or f not in self.to:
            return None
        b, runs = self.to[f]
        if ea == f:
            return b
        i = bisect.bisect_right(runs or (), ea, key=lambda r: r[0])
        if not i:
            return None
        first, last, there = runs[i - 1]
        after = runs[i] if i < len(runs) else None
        if ea >= ida_bytes.get_item_end(last) and (
            after[2] - after[0] != there - first if after else not f <= ea < (ida.func_end(f) or 0)
        ):
            return None
        return there + ea - first


def lines(
    b: dict | None = None, moved: _Moved | None = None, images: list[dict] | None = None
) -> tuple[list[str], dict, dict, int, list[str]]:
    """The commands, how many of each kind, how many were left out, how
    many settings of variables no command can tell (`_lvar_lines`), and
    what else none does (`_untold`) (`b`: the baseline to compare with, else the database's; `moved`: for
    another build's database, where a setting it can't move is left out,
    as are patches and functions made or removed; `images`: other images'
    symbols by address, what names not recorded as theirs are held to)."""
    if b is None and _size(_BEFORE):
        settle()  # an `open` that was interrupted: what its passes changed isn't the user's
    b = b if b is not None else baseline()
    if b is None:
        raise err.Err(
            "no_baseline",
            "this database has no baseline to compare with",
            "`rda export --fresh` compares with a fresh analysis of the input instead, and keeps it",
        )
    without = []  # what has a type that is deleted
    untyped = []  # where that is the type itself

    def told(t: ida_typeinf.tinfo_t, where: str) -> str | None:
        c, part = c_of(t), t
        while part.is_array():
            part = part.get_array_element()
        if cnames.gone(c_of(part)) == "_UNKNOWN":
            untyped.append(where)
            return None
        if (left := cnames.gone(c)) != c:
            without.append(left)
        return left

    settings, lost = _lvar_lines(moved, told)  # first: decompiling may add types
    read: list = []
    cur = snapshot(read)
    bases = {k: b.get(k, {}) for k in KINDS}
    changed = {k: [key for key, v in cur[k].items() if _a_persons(k, key, bases[k], v)] for k in KINDS}
    copied = {ea for key, v in cur["names"].items() if origin.is_copied(ea := int(key, 16), v)}
    if images:
        copied.update(imports.theirs(images))
    gone = {k: [key for key in bases[k] if key not in cur[k] and _a_persons(k, key, bases[k], None)] for k in KINDS}
    sections: dict[str, list[str]] = {k: [] for k in ("patches", "types", "rest", "imports")}
    counts: dict = {}
    left: dict = {}

    def add(kind: str, line: str | None, section: str = "rest") -> None:
        if line is None:
            left[kind] = left.get(kind, 0) + 1
            return
        sections[section].append(line)
        counts[kind] = counts.get(kind, 0) + 1

    def at(ea: int) -> str | None:
        """`ea` as the commands name it: here, or moved (None: it can't be)."""
        if moved is None:
            return fmt.addr(ea)
        to = moved(ea)
        return fmt.addr(to) if to is not None else None

    def line(*words: str | None, **options: str) -> str | None:
        return None if None in words else _line(*words, **options)

    def by_address(keys) -> list[tuple[str, int]]:
        return sorted(((k, int(k, 16)) for k in keys), key=lambda x: x[1])

    for ea, _, now in runs():  # the bytes first: the rest may sit on them
        add("patches", None if moved else _line("patch", "bytes", fmt.addr(ea), now.hex()), "patches")
    for _, ea in by_address(gone["funcs"]):
        add("functions", None if moved else _line("fn", "rm", fmt.addr(ea)))
    for key, ea in by_address(changed["funcs"]):
        if moved:  # another build's analysis has its own
            add("functions", None)
            continue
        if key in bases["funcs"]:  # its bounds changed: made again
            add("functions", _line("fn", "rm", fmt.addr(ea)))
        add("functions", _line("fn", "create", fmt.addr(ea), end=fmt.addr(cur["funcs"][key] - 1)))
    for kind in ("protos", "data"):
        for _, ea in by_address(changed[kind]):
            t = ida_typeinf.tinfo_t()
            # set by someone (rda's type apply, the GUI), not guessed by IDA
            if not ida_nalt.is_userti(ea) or not ida_nalt.get_tinfo(t, ea):
                continue
            if ea in copied and imports.from_library(ea, t):
                continue
            if t.is_funcptr() and ida.is_extern(ida.seg(ea)):  # as a prototype: IDA reads a pointer's without names
                t = t.get_pointed_object()
            if (c := told(t, names.loc(ea))) is not None:
                add("prototypes" if kind == "protos" else "data types", line("type", "apply", at(ea), c))
    for _, ea in by_address(gone["names"]):  # first: another address may have the name now
        if not names.has_symbol(ea) and not _was_text(ea):
            add("names", line("sym", "rm", at(ea)))
    had = bases["names"]
    new = {ea: raw for key, ea in by_address(changed["names"]) if (raw := ida_name.get_name(ea))}
    if moved is not None:
        ours = {ea: raw for ea, raw in new.items() if moved.takes(ea, had.get(f"{ea:x}"))}
        moved.had += len(new) - len(ours)
        new = ours
    given_up, taken = {had.get(f"{ea:x}") for ea in new}, {crc(raw) for raw in new.values()}
    for ea, raw in _renames(had, new):
        ring = crc(raw) in given_up or had.get(f"{ea:x}") in taken  # one of names that change places: in order
        if not ring and ea in copied:
            add("import names", line("sym", "rename", at(ea), raw), "imports")
        else:
            add("names", line("sym", "rename", at(ea), raw))
    unsure: list = []
    for ea, kind, text in user_comments(items=read, unsure=unsure):
        add("comments", line("cmt", "set", at(ea), text, kind=kind))
    for one in settings:
        add("variables", one)
    if lost:
        ctx.note(
            f"{lost} setting{'s' if lost > 1 else ''} of local variables left out: of a variable no longer in its "
            "function's C, or of a function Hex-Rays gives none now (`rda dec F` says why)"
            if ida_hexrays.init_hexrays_plugin()
            else "local variables' names, types and comments are left out: only Hex-Rays, which is not available, reads them"
        )
    for ea, ts in tags.all_tags():
        add("tags", line("tag", "add", at(ea), *ts))

    types, idas = [], {}
    for name, t in _local_types():
        if bases["types"].get(name) != cur["types"][name]:
            c = one_line(name, t)
            theirs = name in changed["types"] and (origin.claimed("types", name) or not _idas(name, c, bases["types"]))
            if theirs:
                types.append(name)
            else:
                idas[name] = c
    made = {n: _declared(n) for n in types}
    from .ltypes import _kind, find, lacks, sizeless

    broken = [n for n in types if _kind(find(n)) in ("struct", "union") and sizeless(n)]
    if whole := [n for n in broken if n in bases["types"]]:
        for n in whole:
            del made[n]
            broken.remove(n)
        some = ", ".join(whole[:3]) + (", …" if len(whole) > 3 else "")
        ctx.note(
            f"{some}: a type that was part of it is deleted; no line here deletes one, and a restore has them as the "
            "file does"
        )
        gone["types"] = []
    if broken:
        made |= {n: cnames.ahead(_kind(find(n)), n) for n in broken}  # IDA reads it back no other way
        some = ", ".join(broken[:3]) + (", …" if len(broken) > 3 else "")
        ctx.note(
            f"{some}: declared only, without members, as a type that was part of it is deleted (`rda type get`: `#N`)"
        )
    without += [n for n in made if n not in broken and lacks(n, find(n))]
    if without:
        some = ", ".join(f"`{x}`" for x in without[:3]) + (", …" if len(without) > 3 else "")
        ctx.note(f"{some}: `void *` or `_UNKNOWN` there is a type that is deleted")
    if untyped:
        some = ", ".join(untyped[:3]) + (", …" if len(untyped) > 3 else "")
        ctx.note(f"{some}: no line gives {'its' if len(untyped) == 1 else 'their'} type, which is deleted")
    typed = [x for x in sections["rest"] if x.startswith(("type apply ", "lvar retype "))]
    needed = _named_in(idas, [*made.values(), *typed])
    for n, c in _in_order({**made, **needed}):
        if n in made and c == made[n]:
            add("types", _line("type", "create", c), "types")
        else:  # IDA's, which a line here names, or one ahead of its members
            sections["types"].append(_line("type", "create", c))
    if gone["types"]:  # in one line: one may be part of another
        add("types", _line("type", "rm", *sorted(gone["types"])), "types")
        counts["types"] += len(gone["types"]) - 1
    if sections["imports"]:
        sections["imports"].insert(0, "# other images' symbols (`rda sym copy`): no work of this database's")
    order = [k for k in _KINDS if k in counts]
    untold = _untold(b, len(unsure))
    if untold:
        ctx.note(f"no line here tells {'; '.join(untold)}: this database alone has it")
    return [x for s in sections.values() for x in s], {k: counts[k] for k in order}, left, lost, untold


_KINDS = (  # what an export counts, in the order its lines come
    "patches",
    "types",
    "functions",
    "prototypes",
    "data types",
    "names",
    "comments",
    "variables",
    "tags",
    "import names",
)


def _named_in(types: dict[str, str], texts: list[str]) -> dict[str, str]:
    """Those of `types` that `texts` name, or one of those does, as
    `_declared`; not one of a library's, which a fresh database has."""
    out: dict[str, str] = {}
    seen: set[str] = set()
    todo = list(texts)
    while todo:
        for w in cnames.words(todo.pop()):
            if w in types and w not in seen:
                seen.add(w)
                if not from_library(w, types[w]):
                    out[w] = _declared(w)
                    todo.append(out[w])
    return out


@command("baseline_dump")
def baseline_dump(args: dict) -> dict:
    """This database's baseline into a file (a fresh analysis's, for `rda
    export --fresh` on another database of the same input)."""
    b = baseline()
    if b is None:
        raise err.Err("no_baseline", "this database has no baseline")
    with open(args["path"], "w") as f:
        json.dump(b, f, separators=(",", ":"))
    return {"data": {"path": args["path"]}}


def _one(kind: str) -> str:
    """`names` as one: `name`, `patch`, `data type`."""
    return kind[:-2] if kind.endswith("ches") else kind[:-1]


def _of(name: str) -> str:
    """A file's name within a comment of the export: on its line."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in name)


@command("export")
def export(args: dict) -> dict:
    """`baseline_file`: compare with that baseline (a fresh analysis of the
    same input) and keep it as this database's. `images`: the symbols the
    kernelcaches rda has give this database's addresses in the kernel."""
    t0 = time.monotonic()
    base = None
    if args.get("baseline_file"):
        with open(args["baseline_file"]) as f:
            base = json.load(f)
        _save(base)
        ida.node(NODE, create=True).delblob(0, _BEFORE)
    other = args.get("for")
    moved = _Moved(args["map"], args.get("named") or ()) if other else None
    out, counts, left, lost, untold = lines(base, moved, args.get("images"))
    path = ida_nalt.get_input_file_path() or ""
    name = path.rsplit("/", 1)[-1]
    sha = ida_nalt.retrieve_input_file_sha256()
    sha = sha.hex() if sha else None
    if other:
        name, sha = other["name"], other.get("sha256")

    def each(c: dict) -> str:
        return ", ".join(f"{n} {_one(k) if n == 1 else k}" for k, n in c.items())

    head = [
        f"# rda export of {_of(name)}" + (f" (sha256 {sha})" if sha else ""),
        f"# {time.strftime('%Y-%m-%d %H:%M')}: " + (each(counts) or "nothing differs from the baseline"),
    ]
    if other:
        head.append(
            f"# from {_of(path.rsplit('/', 1)[-1])}, moved through diff prog's {len(args['map'])} matches"
            + (f" ({args['weak']} matched with confidence < 0.5 left out)" if args.get("weak") else "")
            + (f" ({args['by_slot']} by the slot of a vtable)" if args.get("by_slot") else "")
            + (f"; left out: {each(left)} (not in a function matched, or in one whose code changed)" if left else "")
            + (
                f"; {moved.had} name{'s' if moved.had != 1 else ''} not needed: the function has a symbol there"
                if moved.had
                else ""
            )
        )
        head.append(f"# restore: rda -d {quote(other['db'])} batch FILE --keep-going")
    else:
        head.append("# restore: rda batch FILE --keep-going, on a database of the same binary")
    return {
        "text": "\n".join(head + out) + "\n",
        "data": {
            "counts": counts,
            "left": left,
            "unread": lost,
            "untold": untold,
            "seconds": round(time.monotonic() - t0, 2),
        },
    }
