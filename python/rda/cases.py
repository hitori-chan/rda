"""`dec --case N`: the lines of a switch's cases in the C, by their labels."""

import re

import ida_hexrays

from . import ctx, fmt

_CASE = re.compile(r"^( *)(?:case (.+)|default):\s*$")
_LABEL = re.compile(r"^[A-Za-z_]\w*:\s*$")  # a goto's label: Hex-Rays prints it at column 0
_GOTO = re.compile(r"\bgoto ([A-Za-z_]\w*);")
_ENDS = re.compile(r"^(?:return\b|goto |break;|continue;)")
_NUM = re.compile(r"(-?)(0[xX][0-9A-Fa-f]+|\d+)(?:[uU]?(?:[lL]{1,2}|i64|i32|i16|i8)?)")
_MAX_LABELS = 10


def case_value(text: str) -> int | str:
    """A case's value as the C prints it (`0x6D`, `-1`, `'A'`, `5u`) as a
    number; anything else (an enum's member) as its text."""
    t = text.strip()
    if len(t) >= 3 and t[0] == t[-1] == "'":
        try:
            ch = t[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape")
        except (UnicodeDecodeError, UnicodeEncodeError):
            return t
        return ord(ch) if len(ch) == 1 else t
    m = _NUM.fullmatch(t)
    if not m:
        return t
    v = int(m.group(2), 16) if m.group(2).lower().startswith("0x") else int(m.group(2))
    return -v if m.group(1) else v


def _same_case(a: int | str, b: int | str, sizes: tuple[int, ...] = (4, 8)) -> bool:
    """`-7` and `0xFFFFFFF9` are one case in a switch on 4 bytes, `-7` and
    `0xF9` in one on a byte (`sizes`: how many it may be on)."""
    if a == b or isinstance(a, str) or isinstance(b, str):
        return a == b
    lo, hi = sorted((a, b))
    return lo < 0 and any(hi == lo + (1 << 8 * n) for n in sizes)


def switch_sizes(cf) -> list[int]:
    """How many bytes each `switch` is on, in the order the C has them."""
    out = []

    class V(ida_hexrays.ctree_visitor_t):
        def visit_insn(self, i):
            if i.op == ida_hexrays.cit_switch:
                out.append(i.cswitch.expr.type.get_size())
            return 0

    V(ida_hexrays.CV_FAST).apply_to(cf.body, None)
    return out


_EQUALS = re.compile(r"([=!])= (-?(?:0[xX][0-9A-Fa-f]+|\d+)|'(?:[^'\\]|\\.)+')")


_QUOTED = re.compile(r"""\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'""")


def _heads(texts: list[str]) -> list[int]:
    """The line the statement or the condition each line is of starts at:
    Hex-Rays breaks a long one inside its parentheses."""
    out, head, depth = [], 0, 0
    for j, t in enumerate(texts):
        if depth <= 0:
            head, depth = j, 0
        out.append(head)
        bare = _QUOTED.sub("", t)
        depth += bare.count("(") - bare.count(")")
    return out


def _compared(texts: list[str], key) -> tuple[list[list[int]], set[int], str]:
    """The lines comparing with a value no case has, _MAX_LABELS at most: a
    compiler makes `if`s of a sparse switch's cases. As `cases`: each with
    what it governs (for `!=`, what runs when they are equal too: to the
    end of its block or the first `return` there), the lines to mark; and
    what the note says of them."""

    def indent(j: int) -> int:  # a goto's label, at column 0, is of the block around it
        return 1 << 16 if _LABEL.match(texts[j]) else len(texts[j]) - len(texts[j].lstrip(" "))

    heads = _heads(texts)
    runs, marked, more = [], set(), 0
    for j, t in enumerate(texts):
        ops = {op for op, v in _EQUALS.findall(t) if _same_case(case_value(v), key)}
        if not ops:
            continue
        if len(marked) == _MAX_LABELS:
            more += 1
            continue
        marked.add(j)
        a, n = heads[j], len(texts)
        d, b = indent(a), j + 1
        while b < n and heads[b] == a:  # the rest of a condition on several lines
            b += 1
        braces = b < n and texts[b].strip() == "{"
        while b < n and (indent(b) > d or braces and indent(b) == d):
            b += 1
            if braces and texts[b - 1].strip() == "}" and indent(b - 1) == d:
                break
        while "!" in ops and b < n and indent(b) >= d:
            b += 1
            if indent(b - 1) == d and _ENDS.match(texts[b - 1].lstrip()):
                break
        while _LABEL.match(texts[b - 1]):  # of what follows
            b -= 1
        if fresh := [k for k in range(a, b) if not runs or k > runs[-1][-1]]:  # not in the one before
            runs.append(fresh)
    if not marked:
        return [], marked, ""
    return (
        runs,
        marked,
        "; what compares with it" + (f" ({more} more lines do)" if more else "") + ":",
    )


def _shown_value(v: int | str) -> str:
    return fmt.hx(v) if isinstance(v, int) and v >= 0 else str(v)


def cases(units, args, name: str, sizes: list[int]) -> tuple[list[list[int]], set[int]]:
    """`--case N`: each case labelled N, its `switch` line and the labels it
    shares its lines with, to the next label of its switch; then the lines
    of the labels its gotos go to, in the order they are reached, each once:
    to the end of their block or the first `return`, `goto`, `break` or
    `continue` there. Without such a case, the lines comparing with N
    (`_compared`). Runs of units, and the lines to mark. `sizes`:
    the switches' (`switch_sizes`)."""
    want = str(args["case"]).strip()
    key = "default" if want == "default" else case_value(want)
    texts = [u[2] for u in units]

    def indent(j: int) -> int:
        return len(texts[j]) - len(texts[j].lstrip(" "))

    def label(j: int):  # a case label's (indent, value)
        m = _CASE.match(texts[j])
        if m is None:
            return None
        return len(m.group(1)), "default" if m.group(2) is None else case_value(m.group(2))

    def skip(j: int) -> bool:  # a goto's label or a blank line: no statement
        return not texts[j].strip() or bool(_LABEL.match(texts[j]))

    def switch(a: int, d: int) -> int:  # its line, from its first label's or one below: before the `{` they are in
        k = a - 1
        while k >= 0 and (skip(k) or indent(k) >= d):
            k -= 1
        return k - 1 if k > 0 and texts[k - 1].lstrip().startswith("switch") else -1

    lines = [j for j, t in enumerate(texts) if t.lstrip().startswith("switch (")]
    size = dict(zip(lines, sizes, strict=True)) if len(lines) == len(sizes) else {}

    runs, marked, every = [], set(), []
    for j in range(len(units)):
        lab = label(j)
        if lab is None:
            continue
        d, v = lab
        every.append(v)
        if not _same_case(v, key, (1, 2, 4, 8)) or v != key and not _same_case(v, key, (size.get(switch(j, d), 4),)):
            continue
        marked.add(j)
        a = j
        while a > 0 and (up := label(a - 1)) is not None and up[0] == d:
            a -= 1
        if runs and a <= runs[-1][-1]:  # a label of the case just shown
            continue
        b = j + 1
        while b < len(units) and (low := label(b)) is not None and low[0] == d:  # `case 1:` `case 2:`: one body
            b += 1
        while b < len(units) and (skip(b) or indent(b) > d):
            b += 1
        runs.append(([k] if (k := switch(a, d)) >= 0 else []) + list(range(a, b)))
    if not marked:
        runs, marked, compared = _compared(texts, key)
        if every:
            seen = list(dict.fromkeys(_shown_value(v) for v in every))
            more = f" and {len(seen) - 16} more" if len(seen) > 16 else ""
            ctx.note(f"no case {want} in {name}'s C: its switches' cases are {', '.join(seen[:16])}{more}{compared}")
        else:
            ctx.note(f"{name}'s C has no switch{compared}")
        return runs, marked
    at = {texts[j].strip()[:-1]: j for j in range(len(units)) if _LABEL.match(texts[j])}
    shown = {j for r in runs for j in r}
    todo = [g for r in runs for j in r for g in _GOTO.findall(texts[j])]
    done: set[str] = set()
    while todo:
        g = todo.pop(0)
        if g in done or g not in at:
            continue
        done.add(g)
        if at[g] in shown:  # inside what is shown already
            continue
        if len(done) > _MAX_LABELS:
            ctx.note(f"the gotos go on past {_MAX_LABELS} labels: `--grep '^{g}:' -C 20` reads the next")
            break
        p = at[g]
        block = [p]
        s = next((indent(j) for j in range(p + 1, len(units)) if not skip(j)), 0)
        for j in range(p + 1, len(units)):
            if j in shown or (not skip(j) and indent(j) < s):
                break
            block.append(j)
            if not skip(j) and indent(j) == s and _ENDS.match(texts[j].lstrip()):
                break
        runs.append(block)
        shown.update(block)
        todo += [x for j in block for x in _GOTO.findall(texts[j])]
    return runs, marked
