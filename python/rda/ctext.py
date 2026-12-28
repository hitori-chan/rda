"""`find c`: text (or a regular expression) in the decompiled C of every function
(of an image, `-f 'image ~ X'`, by default in a cache's database the
images it was opened for; of the functions `-f 'function ~ X'` names),
each line a row numbered as `dec F --lines` counts. Each function
is decompiled once per C revision (`hooks.c_revision`: what Hex-Rays
changes as rda decompiles moves none; a write that changes one function's
C alone makes that one's again), a slice at a time with a progress line,
those whose instructions use the pattern's numbers and names first
(`_likely`), and its lines are kept for the IDA process's life: the first search
of the firmware's 879 functions takes about 40 s, the next a moment. A
search stopped before the end (out of time, Ctrl-C, a killed client)
keeps what it decompiled: the next one goes on from there; out of time, the
client asks for the rows so far (`so_far`). The C outlives
the process too (persist.py): written when the database is its save, read
back, a part a slice, by the next process that opens that save."""

import itertools
import re
import sys
import time
import zlib

import ida_name

from . import addrs, codeindex, ctx, decomp, err, fmt, hooks, ida, imports, names, persist, printed
from .registry import command

# function → its lines (address, text); function → why Hex-Rays failed:
# (what it says, the function a call it cannot settle calls), None out of
# time; `parts`: what persist kept, still to read, but for the functions
# `stale`, changed since; `added` counts the functions decompiled, `written`
# what persist has of them; `edits`: the writes to one function's C applied
# (`hooks.c_edits`)
_cache: dict = {
    "rev": None,
    "wrote": 0,  # hooks.writes("c") as the scan began
    "lines": {},
    "failed": {},
    "parts": [],
    "stale": set(),
    "added": 0,
    "written": -1,
    "ident": None,
    "edits": 0,
    "made": {},  # function → hooks.settled_count() as its decompile began (`_settle`)
    "settled": 0,
    "rounds": 0,
}
_clock: dict = {}
_scoped: dict = {}
_first: dict = {}  # search → `_likely`'s answer: (revision, functions, words), or when it began to be made
_REGEXISH = re.compile(r"\\[\\.+*()\[\]|dswbS]|\.\*|\|")  # `\+`, `.*`, `a|b`: written as a regular expression
# `+ 0x678)`, `a1 + 0x678)`: a byte offset from a pointer, as the C may not print it
_OFFSET = re.compile(r"(?:([A-Za-z_$][\w$]*)\s*)?\\?\+\s*(0x[0-9A-Fa-f]+)L*(?:\\?\)|$)")
_ALONE = re.compile(r"\W*(0x[0-9A-Fa-f]+)L*\W*")  # that alone: `0xC060`, `0x19B4) = `
_SYMBOL = re.compile(r"\W*([A-Za-z_][\w$]*)\W*")  # `qword_10071DAC4E8`, `&g_dev`


@command("find_c")
def find_c(args: dict) -> dict:
    pattern = args["pattern"] if args.get("regex") else re.escape(args["pattern"])
    try:
        rx = re.compile(pattern, re.I)
    except re.error as e:
        raise err.bad_args(f"bad regex {args['pattern']!r}: {e}") from None
    if args.get("so_far"):
        return _so_far(args, rx)
    first = not args.get("decompiling")
    if first:
        _clock.clear()
    if first or _cache["wrote"] != hooks.writes("c"):
        if _cache["rev"] != hooks.c_revision():
            # Mid-scan only for a write: IDA's analysis between slices would
            # start it over each time. The revision is the one the scan starts
            # at, so another search meanwhile (a background build's client,
            # another agent's) goes on with it.
            _cache.update(
                wrote=hooks.writes("c"),
                rev=hooks.c_revision(),
                lines={},
                failed={},
                parts=[],
                written=-1,
                made={},
                settled=0,
                rounds=0,
            )
            hooks.hold_c()
            _cache["ident"] = _ident()
            _cache["added"] += 1
            _cache["edits"] = hooks.c_edits(0)[1]
            if m := persist.kept("ctext", ida.idb_path(), _cache["ident"]):
                _cache["stale"] = stale = set(m["edits"])
                _cache["parts"] = m["parts"]
                _cache["failed"] = {f: (why, callee) for f, why, callee in m.get("failed") or [] if f not in stale}
                timeouts = {f: ms for f, ms in m.get("timeouts") or [] if f not in stale}
                _cache["failed"].update(dict.fromkeys(timeouts))
                decomp.gave_up_before(timeouts)
                _cache["edits"] = m["since"]  # what this process changed since its save: after the C kept for it
        else:  # out of time before: tried again with this command's
            _cache["failed"] = {f: why for f, why in _cache["failed"].items() if why is not None}
    known, failed = _cache["lines"], _cache["failed"]
    over = ctx.current().over
    read = 0
    while _cache["parts"]:  # what an earlier process kept, a part at a time
        if read and over():
            return {
                "continue": {"decompiling": True},
                "progress": f"reading the C an earlier IDA process kept: {len(known)} functions",
            }
        try:
            known.update((f, v) for f, v in persist.read(_cache["parts"][0]).items() if f not in _cache["stale"])
        except (OSError, ValueError, EOFError, TypeError, zlib.error):
            _cache["parts"] = []  # the rest is decompiled again
            break
        _cache["parts"].pop(0)
        read += 1
        if not _cache["parts"] and not _cache["stale"]:
            _cache["written"] = _cache["added"]  # what is on disk
    _redo()
    opened = _opened(args)
    if opened:
        args = {**args, "image": opened}
    funcs = _scope(args)
    made = _cache["made"]
    while True:
        todo = [f for f in funcs if f not in known and f not in failed]
        if len(todo) > MANY:
            if first and (note := _elsewhere(args["pattern"], False)):
                ctx.note(note)  # what answers at once, before the wait
            going, likely = _likely(args, set(funcs))
            if going is not None:
                return {"continue": {"decompiling": True, "ordering": True}, "progress": going}
            last = max(likely.values(), default=0) + 1
            todo.sort(key=lambda f: (likely[f], ida.func_size(f)) if f in likely else (last, 0))
        else:
            likely = {}
        for i, f in enumerate(todo):
            if i and over():  # one function at least each slice: one may take seconds
                scoped = bool(args.get("function") or args.get("image"))
                msg, left = _progress(funcs, todo, i, scoped)
                out = {"continue": {"decompiling": True}, "progress": msg}
                # the client stops once it can't end in the command's time, the likely ones read
                if left is not None and (f not in likely or len(likely) > 2 * MANY):
                    out["left"] = round(left, 1)
                    # what most likely has the pattern: no use in waiting on
                    out["likely_read"] = bool(likely) and f not in likely
                    out["left_hint"] = (
                        f"{len(todo) - i} of {len(funcs)} functions are left to decompile, once per IDA process"
                        + ("" if scoped else ": -f 'image ~ NAME' or -f 'function ~ NAME' searches fewer")
                    )
                return out
            made[f] = hooks.settled_count()  # what its own decompile changes shows in it too
            try:
                known[f] = printed.lines(decomp.decompile(f, cache=False))
            except err.Err as e:
                failed[f] = (
                    None if e.code == "decompile_timeout" else (getattr(e, "why", e.msg), getattr(e, "callee", None))
                )
                if getattr(e, "again", False):
                    continue  # given up on as long before: nothing new to keep
            _cache["added"] += 1
        if not _settle(set(funcs)):
            break
    _cache.update(
        rev=hooks.c_revision(), wrote=hooks.writes("c")
    )  # done: what IDA's analysis changed meanwhile counts as current
    _note_missed([f for f in funcs if f in failed], failed)

    if (
        not args.get("regex")
        and _REGEXISH.search(args["pattern"])
        and not any(rx.search(text) for f in funcs for _, text in known.get(f) or ())
    ):
        ctx.note(f"no line contains {args['pattern']!r}: PATTERN is text; a regular expression is --regex")

    if note := _elsewhere(args["pattern"], any(rx.search(text) for f in funcs for _, text in known.get(f) or ())):
        ctx.note(note)

    if opened and not any(rx.search(text) for f in funcs for _, text in known.get(f) or ()):
        ctx.note(
            f"no line of the C of {', '.join(opened)}'s functions, the image{'s' if len(opened) > 1 else ''} this "
            "database was opened for: -f \"image ~ ''\" searches every image's"
        )

    return fmt.rows(_rows(funcs, rx), args, field="function", scan=True)


def _rows(funcs: list[int], rx):
    known = _cache["lines"]
    for f in funcs:
        name = None
        for n, (ea, text) in enumerate(known.get(f) or (), 1):
            if rx.search(text):
                name = name or names.qualified(f) or fmt.addr(f)
                yield fmt.row(
                    {
                        "function": name,
                        "line": n,
                        "address": fmt.addr(ea) if ea is not None else None,
                        "text": text.strip(),
                    }
                )


def _so_far(args: dict, rx) -> dict:
    """The rows in the C there is, decompiling nothing: for a search out of
    its time."""
    if opened := _opened(args):
        args = {**args, "image": opened}
    funcs = _scope(args)
    read = sum(f in _cache["lines"] for f in funcs)
    out = fmt.rows(_rows(funcs, rx), args, field="function", scan=True)
    if read and not args.get("offset"):
        was = _first.get(_search(args))
        words = was[2] if isinstance(was, tuple) else ""
        found = "these rows are from" if out["rows"] else "no match yet in"
        ctx.note(
            f"{found} the {read} of {len(funcs)} functions read so far"
            + (f", those that use {words} first" if words else "")
        )
        if note := _elsewhere(args["pattern"], False):
            ctx.note(note)
    return out


MANY = 200
"""Functions left to decompile (some 10 s) from which their order counts."""
ORDER = 15.0
"""Seconds the order may take: past them what is read by then gives it (the
accesses of a kernel and 9 kexts took 254 s)."""
_NUMBER = re.compile(r"(?<![\w.])(0x[0-9A-Fa-f]+|[1-9][0-9]+)(?:u?LL|u)?(?![\w.\[({?*+])")
_NAME = re.compile(r"[A-Za-z_][\w$]{3,}")


def _search(args: dict) -> tuple:
    return args["pattern"], args.get("image"), args.get("function")


def _likely(args: dict, funcs: set[int]) -> tuple[str | None, dict[int, int]]:
    """Those of `funcs` to decompile first: function → its place (a number as
    it is before a scaled one, then the rarest). They use a number of the
    pattern (as it is, or scaled by a pointer's type), access memory at it
    from a pointer (`+ 0x240`), or refer to a name in it. An order, never a
    filter: the C holds sums no instruction does. First, while the indexes
    are built: their progress."""
    pattern, search = args["pattern"], _search(args)
    was = _first.get(search)
    if isinstance(was, tuple) and was[0] == _cache["rev"]:
        return None, was[1]
    # `ordering`: this command's next slice, so the indexes are its own
    began = was if args.get("ordering") and isinstance(was, float) else time.monotonic()
    late = time.monotonic() - began > ORDER
    found: dict[tuple[str, int], set[int]] = {}
    for word in dict.fromkeys(_NAME.findall(pattern)):
        ea = ida_name.get_name_ea(ida.BADADDR, word)
        if ea != ida.BADADDR:
            # an import's callers call its stub, or by the linker's pointer to it
            at = [ea, *imports.stubs_of(ea), *imports.cells(ea)]
            found[word, ea] = {f for a in at for x in ida.refs_to(a) if (f := ida.func_start(x.frm)) is not None}
    numbers = {m[1]: pattern[: m.start()].rstrip().endswith("+") for m in _NUMBER.finditer(pattern)}
    numbers = {n: offset for n, offset in numbers.items() if int(n, 0) >= 0x10}
    if numbers:
        image, function = args.get("image"), args.get("function")
        sps = codeindex.spans("operands", image, function=function, keep=bool(args.get("ordering")))
        going = None if late else codeindex.build(sps, "operands")
        if going is not None:
            _first[search] = began
            return going, {}
        sps = [sp for sp in sps if sp.ready("operands")]
        for n, offset in numbers.items():
            v = int(n, 0)
            for w in {v * k for k in (1, 2, 4, 8, 16)}:
                hits = [h[0] for sp in sps for h in sp.operands.find(w, 4 if w < 1 << 32 else 8)]
                if w == v and offset and not late and addrs.reader() is not None:
                    got = addrs.through(v, 1, {"image": image, "function": function})
                    if isinstance(got, dict):
                        _first[search] = began
                        return got["progress"], {}
                    hits += [h.ea for h in (*got[0], *got[3])]
                found[n, w] = {f for ea in hits if (f := ida.func_start(ea)) is not None}
    found = {k: fs & funcs for k, fs in found.items()}
    places: dict[int, int] = {}
    ranked = sorted(found, key=lambda k: (k[0] in numbers and k[1] != int(k[0], 0), len(found[k])))
    for place, k in enumerate(ranked):
        for f in found[k]:
            places.setdefault(f, place)
    words = " or ".join(dict.fromkeys(w for (w, _), fs in found.items() if fs))
    if len(_first) > 8:
        _first.clear()
    _first[search] = _cache["rev"], places, words
    return None, places


def _ident() -> dict:
    """What the C depends on beside the database: the package that prints
    it, IDA, Hex-Rays, and the Python that writes it down."""
    import ida_hexrays
    import ida_kernwin

    return {
        "package": __name__.split(".")[0],
        "ida": ida_kernwin.get_kernel_version(),
        "hexrays": ida_hexrays.get_hexrays_version(),
        "python": list(sys.version_info[:2]),
    }


_ROUNDS = 3  # settling rounds a build takes (`_settle`)


def _settle(scope: set) -> bool:
    """Hex-Rays changes, as it decompiles a function, guesses other
    functions' C uses (its own prototype, data it finds: hooks.settling):
    a caller decompiled before shows the guess before. A first build of a
    kext's C and a rebuild differed in 149 of 2,715 functions. Its own
    counts too (`made` is from before its decompile): its C was made with
    the guess before, and differed in 38 more. Drop the C of the functions
    this process decompiled that a later change shows in, to make again, up to `_ROUNDS` times a build: True when some in
    `scope` was (a round is one of those; the rest is made again by a
    search that reads it).
    C read from disk was settled as it was built: a process whose save
    has none of Hex-Rays' guesses (a read-only session saves nothing)
    makes them again as it decompiles, and settling those would make
    most of a kext's C again (1,596 functions after 30 `dec`)."""
    changed, _cache["settled"] = hooks.settling(_cache["settled"])
    if not changed or _cache["rounds"] >= _ROUNDS:
        return False
    known, failed, made = _cache["lines"], _cache["failed"], _cache["made"]
    first = _cache["settled"] - len(changed) + 1  # the count once the first was logged
    stale = set()
    for i, ea in enumerate(changed, start=first):
        for f in hooks.referrers(ea) or ():  # past hooks._SHOWN_MAX: left as it is
            if f in made and made[f] < i and (f in known or failed.get(f) is not None):
                stale.add(f)
    for f in stale:
        known.pop(f, None)
        failed.pop(f, None)
    if stale:
        _cache["added"] += 1  # what persist has differs, though a search out of scope makes none again
    if stale.isdisjoint(scope):
        return False
    _cache["rounds"] += 1
    return True


def _redo() -> None:
    """The functions whose C alone a write changed since: made again by the
    next search (what Hex-Rays gave up on too)."""
    fs, _cache["edits"] = hooks.c_edits(_cache["edits"])
    if fs:
        _cache["rounds"] = 0  # what their C changes settles again
    for f in fs:
        _cache["lines"].pop(f, None)
        _cache["failed"].pop(f, None)
        decomp.forget_gave_up(f)
    if fs:
        _cache["added"] += 1  # what persist has differs


def _snapshot():
    """For persist: the C as it is, if it is of the database as it is (its
    revision current, but the functions a write changed since, left out)
    and complete as far as it goes (no part left to read). Copies: another
    thread writes them."""
    lines, rev = _cache["lines"], _cache["rev"]
    if not lines or _cache["parts"] or _cache["ident"] is None or rev != hooks.peek("c"):
        return None
    token = _cache["added"]
    stale = set(hooks.c_edits(_cache["edits"])[0])
    copy = {f: v for f, v in list(lines.items()) if f not in stale}
    failed = [[f, why[0], why[1]] for f, why in list(_cache["failed"].items()) if why is not None and f not in stale]
    timeouts = [[f, ms] for f, ms in decomp.gave_up().items() if _cache["failed"].get(f, 0) is None and f not in stale]
    if _cache["lines"] is not lines or _cache["rev"] != rev or hooks.peek("c") != rev:
        return None  # started over meanwhile
    extra = {"failed": failed, "timeouts": timeouts}
    return _cache["ident"], copy, extra, token != _cache["written"] or bool(stale), token


def _written(token: int, _parts: dict) -> None:
    _cache["written"] = token


persist.offer("ctext", _snapshot, _written, part=2000)


def _opened(args: dict) -> tuple | None:
    """In a cache's database, with no `-f` naming an image: the images it
    was opened for (`opened`), those it has segments of. Its other images'
    functions (libobjc, stubs, a kext's kernel) are not searched."""
    want = args.get("opened")
    if not want or args.get("image") is not None:
        return None
    return tuple(i for i in ida.images() if i in want) or None


def _scope(args: dict) -> list[int]:
    """The functions searched: `names.functions`'s but imports (an extern
    segment's, with no code to decompile). Kept while that list is: a
    command working in slices asks at each."""
    funcs = names.functions(args.get("image"), args.get("function") or "")
    if _scoped.get("of") is not funcs:
        ext = [(si.start_ea, si.end_ea) for si in ida.segments() if ida.is_extern(si)]
        _scoped.update(of=funcs, code=[f for f in funcs if not any(s <= f < e for s, e in ext)])
    return _scoped["code"]


def _note_missed(missed: list[int], failed: dict) -> None:
    """Why Hex-Rays gave the functions `missed` no C, and what may bring
    them back: functions calling one whose prototype doesn't fit their
    calls share one fix. One line: the causes, the most first (`-v`, or
    one cause: a line for each, naming every function)."""
    groups: dict = {}
    for f in missed:
        groups.setdefault(failed[f], []).append(f)
    ordered = sorted(groups.items(), key=lambda g: -len(g[1]))
    if len(ordered) > 1 and not ctx.current().verbose:
        ctx.note(_missed_line(len(missed), ordered))
        return
    for cause, fs in ordered:
        if cause is None:
            why = (
                f"Hex-Rays gave up in the time {'each' if len(fs) > 1 else 'it'} had, {decomp.EACH // 1000} s at "
                f"most (`rda dec F --timeout SECONDS` gives one longer)"
            )
        elif cause[1] is not None:
            n = _named(cause[1])
            why = (
                f"Hex-Rays cannot match {'their calls' if len(fs) > 1 else 'its call'} of {n} with {n}'s prototype "
                f"(the right one, as `rda type apply {fmt.word(n)} 'int f(int a, ...)'`, brings "
                f"{'them' if len(fs) > 1 else 'it'} back)"
            )
        else:
            why = f"Hex-Rays: {cause[0]} (`rda dec F` says where)"
        listed = ", ".join(_named(f) for f in fs)
        ctx.note(f"{len(fs)} function{'s were' if len(fs) > 1 else ' was'} not searched: {why}: {listed}")


def _missed_line(n: int, ordered: list) -> str:
    """The causes of `n` functions' missing C in a line, by count."""
    calls = [(cause[1], len(fs)) for cause, fs in ordered if cause is not None and cause[1] is not None]
    out = []
    if calls:
        k = sum(c for _, c in calls)
        top = ", ".join(f"{_named(f)} ({c})" for f, c in calls[:3])
        more = f" and {len(calls) - 3} more" if len(calls) > 3 else ""
        out.append(
            f"{k} at calls Hex-Rays cannot match with the prototype of the function called: {top}{more} (the "
            "right one, as `rda type apply F 'int f(int a, ...)'`, brings them back)"
        )
    if timeouts := sum(len(fs) for cause, fs in ordered if cause is None):
        out.append(f"{timeouts} Hex-Rays gave up on in the time each had, {decomp.EACH // 1000} s at most")
    other = [(cause[0], len(fs)) for cause, fs in ordered if cause is not None and cause[1] is None]
    if other:
        whys = "; ".join(f"{why} ({c})" for why, c in other[:2]) + ("; …" if len(other) > 2 else "")
        out.append(f"{sum(c for _, c in other)} it failed on: {whys}")
    return f"{n} functions were not searched: {'; '.join(out)}; -v names each"


def _named(f: int) -> str:
    return names.qualified(f) or fmt.addr(f)


def _elsewhere(pattern: str, found: bool) -> str | None:
    """What finds the offset, the number or the name the pattern is of, from
    the instructions: the last two alone, where the C didn't."""
    if m := _OFFSET.search(pattern):
        return _scaled(m.group(1), int(m.group(2), 16))
    if found:
        return None
    if m := _SYMBOL.fullmatch(pattern):
        ea = ida_name.get_name_ea(ida.BADADDR, m.group(1))
        if ea == ida.BADADDR or ida.func_start(ea) is not None:
            return None
        return f"from the instructions, without the C: `rda xref to {fmt.word(m.group(1))}` lists what uses it"
    if not (m := _ALONE.fullmatch(pattern)):
        return None
    n = fmt.hx(int(m.group(1), 16))
    return (
        f"from the instructions, without the C: `rda find const {n}` finds the number, "
        f"`rda xref to '*($p + {n})'` each access at that offset"
    )


def _scaled(base: str | None, off: int) -> str:
    """How else the C may print `off` from a pointer (scaled by what it
    points to, a field's name), and what finds every access at it: the
    instructions' memory references (`xref to '*($p + OFF)'`, or the
    global's own when `base` is one)."""
    forms = [
        f"`+ 0x{off // k:X}` through a {t} *" for k, t in ((4, "_DWORD"), (8, "_QWORD"), (2, "_WORD")) if off % k == 0
    ]
    how = f"scaled ({', '.join(forms[:2])}) or as a field's name" if forms else "as a field's name"
    ea = ida_name.get_name_ea(ida.BADADDR, base) if base else ida.BADADDR  # a global's (`a1`, `this`: none)
    expr = f"*({base} + {fmt.hx(off)})" if ea != ida.BADADDR and ida.func_start(ea) != ea else f"*($p + {fmt.hx(off)})"
    return f"the C may print +{fmt.hx(off)} {how}: `rda xref to {fmt.word(expr)}` lists every access at it, from the instructions"


FEW = 20
"""Functions decompiled before their rate says how long the rest takes: one
of them may take seconds."""


def _progress(funcs: list[int], todo: list[int], i: int, scoped: bool) -> tuple[str, float | None]:
    """The share decompiled, by the functions' sizes (todo[i:] left); the
    time left, from the rate since the share last fell (and, unscoped, how to
    search fewer), and in seconds (None: too soon to say). The sizes are
    read at the first slice."""
    if _clock.get("funcs") is not funcs:
        _clock.update(funcs=funcs, size={f: ida.func_size(f) for f in funcs})
    size = _clock["size"]
    total = sum(size.values())
    done = 1 - sum(size.get(f, 0) for f in itertools.islice(todo, i, None)) / max(1, total)
    now = time.monotonic()
    read = len(funcs) - len(todo) + i
    if done < _clock.get("done", 1):  # the first slice, or some to make again (`_settle`, a write): their own rate
        _clock.update(t0=now, f0=done, n0=read)
    _clock["done"] = done
    msg = f"decompiling {len(funcs)} functions (once per IDA process): {done:.0%}"
    spent, gained = now - _clock["t0"], done - _clock["f0"]
    rough = spent >= 3 and gained > 0 and read - _clock["n0"] >= FEW
    left = spent / gained * (1 - done) if rough else None  # for hours vs a minute
    if left is not None and gained > 0.01:
        msg += f", about {round(left)} s left" if left < 90 else f", about {round(left / 60)} min left"
    if not scoped:
        msg += " (-f 'function ~ NAME' or 'image ~ NAME' searches fewer)"
    return msg, left
