"""`rda export`: what differs from the baseline (annot.py), plus every patched
byte, local variable setting and tag (only people make those), as the rda
commands that make it, so `rda batch FILE` on a database of the same binary
restores it."""

import bisect
import json
import re
import time

import ida_bytes
import ida_hexrays
import ida_nalt
import ida_name
import ida_typeinf

from . import annot, cnames, ctx, err, fmt, ida, imports, names, origin, tags
from .decomp import decompile
from .edit import user_comments
from .lvars import locator
from .origin import c_of, crc, one_line
from .patch import runs
from .registry import command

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
    if b is None and annot.blob_size(annot.BEFORE):
        annot.settle()  # an `open` that was interrupted: what its passes changed isn't the user's
    b = b if b is not None else annot.baseline()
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
    cur = annot.snapshot(read)
    bases = {k: b.get(k, {}) for k in annot.KINDS}
    changed = {k: [key for key, v in cur[k].items() if annot.a_persons(k, key, bases[k], v)] for k in annot.KINDS}
    copied = {ea for key, v in cur["names"].items() if origin.is_copied(ea := int(key, 16), v)}
    if images:
        copied.update(imports.theirs(images))
    gone = {
        k: [key for key in bases[k] if key not in cur[k] and annot.a_persons(k, key, bases[k], None)]
        for k in annot.KINDS
    }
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
        if not names.has_symbol(ea) and not annot.was_text(ea):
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
    for name, t in annot.local_types():
        if bases["types"].get(name) != cur["types"][name]:
            c = one_line(name, t)
            theirs = name in changed["types"] and (
                origin.claimed("types", name) or not annot.idas(name, c, bases["types"])
            )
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
                if not annot.from_library(w, types[w]):
                    out[w] = _declared(w)
                    todo.append(out[w])
    return out


@command("baseline_dump")
def baseline_dump(args: dict) -> dict:
    """This database's baseline into a file (a fresh analysis's, for `rda
    export --fresh` on another database of the same input)."""
    b = annot.baseline()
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
        annot.save(base)
        ida.node(annot.NODE, create=True).delblob(0, annot.BEFORE)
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
