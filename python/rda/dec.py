"""The `dec` command: functions' C, whole or the lines asked for (`--lines`,
`--grep`, `--at`, `--case`), with `--addr` each line's address in front of it."""

import collections
import re

from . import (
    cases,
    ctx,
    decomp,
    err,
    fmt,
    fold,
    ida,
    lang,
    linux,
    names,
    omitted,
    printed,
    target,
    variadic,
)
from .recover import outlined
from .registry import command


def _units(ls, args) -> tuple[list[tuple], dict]:
    """The C as shown: (numbers of the lines it stands for, address, text,
    the fold rule's name or None); a fold rule's lines are one line,
    numbered as its first (`fold`: the rules, none with --raw), and the
    language's own code is folded (`lang.folds`: Go's stack checks; not
    with `all`). And how many times each rule matched."""
    given = tuple((r["name"], r["match"], r["replace"]) for r in args.get("fold") or [])
    texts = [text for _, text in ls]
    built = lang.folds(texts) if not args.get("raw") else None
    if not given and not built:
        return [((n,), ea, text, None) for n, (ea, text) in enumerate(ls, 1)], {}
    if given not in decomp.rules:
        try:
            decomp.rules[given] = [fold.Rule(*r) for r in given]
        except ValueError as e:
            raise err.bad_args(str(e), "the rule is a [[fold]] in .rda.toml (`rda help workspace`)") from None
    shown, counts = fold.apply(texts, decomp.rules[given], built)
    out = []
    for idx, text, rule in shown:
        if text is None:
            ea, text = ls[idx[0]]
        else:
            ea = next((ls[i][0] for i in idx if ls[i][0] is not None), None)
        out.append((tuple(i + 1 for i in idx), ea, text, rule))
    return out, counts


def _window(units, ls, args, cf, name: str) -> list[tuple]:
    """`--lines A:B` (1-based, inclusive), `--grep RE [-C N]`, `--at ADDR
    [-C N]`, `--case N`: the units shown, each (number, (address, text),
    marked, the numbers it stands for). Lines `--at` points at are marked,
    and `--case`'s labels; `--grep` reads a folded line's own lines too."""
    total = len(ls)

    def shown(u, marked=False):
        return (u[0][0], (u[1], u[2]), marked, u[0])

    if args.get("case") is not None:
        runs, marked = cases.cases(units, args, name, cases.switch_sizes(cf))
        out, prev = [], None
        for j in (j for r in runs for j in r):
            if prev is not None and j != prev + 1:  # runs apart, as grep -C
                out.append((None, (None, "--"), False, ()))
            out.append(shown(units[j], j in marked))
            prev = j
        return out
    if args.get("at"):
        ea = target.resolve(args["at"])
        stmt = printed.statement(cf, ea)
        hits = [i for i, u in enumerate(units) if stmt is not None and any(ls[n - 1][0] == stmt for n in u[0])]
        if not hits:
            ctx.note(f"{fmt.addr(ea)} is in no statement of {name}'s C (Hex-Rays merged or dropped its code)")
            return []
        c = int(args["context"]) if args.get("context") is not None else 3
        i = hits[0]
        return [shown(u, j == i) for j, u in enumerate(units) if i - c <= j <= i + c]
    if args.get("lines"):
        a, _, b = args["lines"].partition(":")
        try:
            lo = int(a) if a else 1
            hi = int(b) if b else total
        except ValueError:
            raise err.bad_args(f"--lines {args['lines']!r}: A:B, 1-based line numbers (A: to the end)") from None
        units = [u for u in units if any(lo <= n <= hi for n in u[0])]
        if not units:
            ctx.note(f"--lines {args['lines']}: {name}'s C has {total} lines")
    if not args.get("grep"):
        return [shown(u) for u in units]
    try:
        rx = re.compile(args["grep"], re.I)
    except re.error as e:
        raise err.bad_args(f"--grep {args['grep']!r}: {e}") from None
    c = int(args.get("context") or 0)
    hits = [
        i
        for i, (ns, _, text, rule) in enumerate(units)
        if rx.search(text) or (rule and any(rx.search(ls[n - 1][1]) for n in ns))
    ]
    if not hits:
        ctx.note(f"--grep {args['grep']!r}: no line of {name}'s C matches")
    keep = sorted({j for i in hits for j in range(max(0, i - c), min(len(units), i + c + 1))})
    out, prev = [], None
    for j in keep:
        if c and prev is not None and j != prev + 1:  # groups of context, as grep -C
            out.append((None, (None, "--"), False, ()))
        out.append(shown(units[j]))
        prev = j
    return out


def _declarations(cf, ls) -> set[int]:
    """The numbers of the local variables' declaration lines, and of the
    blank line after them: Hex-Rays' header is the prototype (a long one
    one parameter a line), `{`, then those (`hdrlines`)."""
    brace = next((i for i, (_, t) in enumerate(ls[: cf.hdrlines]) if t.strip() == "{"), 1)
    out = set(range(brace + 2, cf.hdrlines + 1))
    if out and cf.hdrlines < len(ls) and not ls[cf.hdrlines][1].strip():
        out.add(cf.hdrlines + 1)
    return out


_DECL = re.compile(r"^(?P<spec>.*\s)(?P<decl>\**[A-Za-z_]\w*(?:\[[^\]]*\])*)$")


def _compact(win, decls: set[int], said: dict[str, str]) -> list[tuple]:
    """The window with the local variables' declarations one line per
    type, Hex-Rays' register and stack comments left out (`__int64 v2, v5;
    OSMetaClassBase *v7, *v13;`): a declarator other than a name, its
    pointers and its array bounds (a function pointer) keeps its line, and
    so does a variable with a comment (`said`, by name). The first line
    stands for the numbers of those it replaces."""
    out, groups, taken, at = [], {}, [], None
    for w in win:
        if w[0] not in decls:
            out.append(w)
            continue
        if at is None:
            at = len(out)
        taken.extend(w[3])
        decl = w[1][1].split("; //", 1)[0].strip().removesuffix(";")
        if not decl:
            continue
        m = _DECL.match(decl)
        if said and (own := said.keys() & set(re.findall(r"\w+", m["decl"] if m else decl))):
            groups[f"{decl}; // {said[own.pop()]}"] = []
            continue
        key, part = (m["spec"], m["decl"]) if m else (decl, None)
        groups.setdefault(key, []).append(part)
    if at is None:
        return out
    block = []
    for spec, parts in groups.items():
        if not parts:  # one with a comment
            block.append(f"  {spec}")
        if None in parts:  # one that can't share its line
            block.extend(f"  {spec};" for p in parts if p is None)
            parts = [p for p in parts if p is not None]
        if parts:
            block.append(f"  {spec}{', '.join(parts)};")
    rows = [(None, (None, t), False, ()) for t in block] + [(None, (None, ""), False, ())]
    rows[0] = (None, rows[0][1], False, tuple(taken))
    return out[:at] + rows + out[at:]


def render(ls_window, with_addr: bool, with_numbers: bool) -> str:
    """Lines `(number, (address, text), marked, numbers)`: numbered,
    addressed, a marked one with `>`."""
    out = []
    for n, (ea, s), marked, _ in ls_window:
        prefix = ""
        if with_numbers:
            prefix += (">" if marked else " ") + (f"{n:>4}  " if n is not None else "      ")
        if with_addr:
            prefix += (fmt.addr(ea) if ea is not None else " " * len(fmt.addr(0))) + "  "
        out.append(prefix + s if s != "--" or n is not None else "--")
    return "\n".join(out)


def each(args: dict):
    """(row, entry, C) of each of `targets`: the row has its `name` and
    `address`, or its `error` where there is no C (an `import` has none).
    Once the slice's time is up it stops, for each function has the
    command's time; `nth` is the first target's place in the command's, and
    how many those are."""
    first, total = args.get("nth") or (1, len(args["targets"]))
    for i, t in enumerate(args["targets"]):
        if i and args.get("nth") and ctx.current().over():
            return
        try:
            f = target.function(t)
        except err.Err as e:
            yield {"name": t, "error": e.msg + (f" ({e.hint})" if e.hint else "")}, None, None
            continue
        r = {"name": names.qualified(f), "address": fmt.addr(f)}
        try:
            cf = decomp.decompile(f, mba=bool(args.get("mba")), nth=(first + i, total))
        except err.Err as e:  # the row names the function already
            if e.code == "decompile_timeout" and args.get("at"):
                e.hint += f"; `rda dis {fmt.word(args['at'])} -C 8` reads the instructions there at once"
            r["error"] = e.msg.removeprefix(f"{r['name']}: ") + (f" ({e.hint})" if e.hint else "")
            if (si := ida.seg(f)) is not None and ida.is_extern(si):
                r["import"] = True  # it has none
            yield r, f, None
            continue
        yield r, f, cf


def reply(rows: list[dict], args: dict, done: int) -> dict:
    """The rows of the `done` functions `each` got to, and how many are left
    (`rest`)."""
    out = {"rows": rows, "total": len(rows)}
    if done < len(args["targets"]):
        out["rest"] = len(args["targets"]) - done
    return out


@command("dec")
def dec(args: dict) -> dict:
    """C per function, as many as the slice's time allows (`each`)."""
    from .funcs import inside_note

    out, done = [], 0
    for r, f, cf in each(args):
        done += 1
        out.append(r)
        if cf is None:
            continue
        if note := omitted.left_out(cf):
            ctx.note(note)
        for note in filter(None, (linux.note(f), variadic.note(f), outlined.note(f))):
            ctx.note(note)
        if note := inside_note(f):
            ctx.note(note)
        ls = printed.lines(cf)
        units, counts = _units(ls, args)
        win = _window(units, ls, args, cf, r["name"])
        if args.get("no_locals"):
            drop = _declarations(cf, ls)
            win = [w for w in win if w[0] not in drop]
        elif not args.get("raw"):
            said = {v.name: " ".join(v.cmt.split()) for v in cf.get_lvars() if v.cmt and v.name}
            win = _compact(win, _declarations(cf, ls), said)
        r["code"] = render(win, bool(args.get("addr")), not args.get("plain"))
        if sum(len(w[3]) for w in win) != len(ls):  # some left out: how many there are
            r["lines"] = len(ls)
        folded = counts
        if args.get("lines") or args.get("grep") or args.get("at") or args.get("case") is not None:  # the window's
            rule = {u[0][0]: u[3] for u in units if u[3]}
            folded = collections.Counter(rule[w[0]] for w in win if w[0] in rule)
        if folded:  # each rule, as many times as it matched
            r["folded"] = dict(folded)
    return reply(out, args, done)
