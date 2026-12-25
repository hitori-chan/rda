"""Fold rules (`[[fold]]` in `.rda.toml`, `rda help workspace`): lines of
the C an idiom takes, as one line. A rule's `match` is C as `dec` prints
it, with placeholders: `$name` stands for an expression (the same one
each time it recurs), `$_` for any, `...` for any statements. Spacing and
line breaks don't matter. A match spans whole lines; `replace` is its
line, `$name` there the expression found.

No IDA imports: tests/py runs it."""

import re

_TOKEN = re.compile(
    r"""
    (?P<space>\s+)
    |(?P<comment>//[^\n]*)
    |(?P<str>"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')
    |(?P<var>\$(?:[A-Za-z_]\w*))
    |(?P<word>[A-Za-z_]\w*)
    |(?P<num>0[xX][0-9A-Fa-f]+[uUlLi0-9]*|\d+(?:\.\d+)?(?:[eE][-+]?\d+)?[uUlLfFi0-9]*)
    |(?P<op>\.\.\.|->|\+\+|--|<<=|>>=|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^]=|::|.)
    """,
    re.X,
)
_OPEN, _CLOSE = set("([{"), set(")]}")
_SPAN = 400  # tokens one placeholder may take


class Rule:
    """A rule, its `match` as tokens: ("lit", text), ("var", name) or
    ("any", None)."""

    def __init__(self, name: str, match: str, replace: str):
        self.name, self.replace = name, replace
        self.pattern = []
        for kind, text, _, _, _ in tokens([match], pattern=True):
            if kind == "var":
                self.pattern.append(("var", text[1:]))
            elif text == "...":
                self.pattern.append(("any", None))
            else:
                self.pattern.append(("lit", text))
        if not any(k == "lit" for k, _ in self.pattern):
            raise ValueError(f"fold rule {name}: match has no C of its own, only placeholders")
        if "\n" in replace.strip("\n"):
            raise ValueError(f"fold rule {name}: replace is one line")
        self.replace = replace.strip("\n")
        named = {v for k, v in self.pattern if k == "var" and v != "_"}
        for v in re.findall(r"\$(\w+)", replace):
            if v not in named:
                raise ValueError(f"fold rule {name}: replace has ${v}, which match does not set")


def tokens(lines: list[str], pattern: bool = False):
    """(kind, text, line, start, end) of each token; comments and spacing
    left out. `pattern`: `$name` is a placeholder (in the C, `$` is text)."""
    for i, line in enumerate(lines):
        for m in _TOKEN.finditer(line):
            kind = m.lastgroup
            if kind in ("space", "comment"):
                continue
            if kind == "var" and not pattern:
                yield "op", "$", i, m.start(), m.start() + 1
                yield "word", m.group()[1:], i, m.start() + 1, m.end()
                continue
            yield kind, m.group(), i, m.start(), m.end()


def apply(lines: list[str], rules: list[Rule], fixed: dict | None = None):
    """The lines as shown: (indexes of the lines it stands for, its text, or
    None for the line as it is, the rule's name), and how many times each
    rule matched. An empty `replace` leaves its lines out. `fixed`: folds
    found already (`go`), by first line: (the line after, the units, the
    name)."""
    toks = list(tokens(lines)) if rules else []
    texts = [t[1] for t in toks]
    first: dict[int, int] = {}
    for k, t in enumerate(toks):
        first.setdefault(t[2], k)
    out, counts, i = [], {}, 0
    while i < len(lines):
        if fixed and i in fixed:
            end, shown, name = fixed[i]
            out.extend(shown)
            counts[name] = counts.get(name, 0) + 1
            i = end
            continue
        k = first.get(i)
        hit = None
        if k is not None:
            for r in rules:
                m = _match(r.pattern, 0, toks, texts, k, {})
                if m is not None:
                    hit = (r, *m)
                    break
        if hit is None:
            out.append(((i,), None, None))
            i += 1
            continue
        r, end, binds = hit
        last = toks[end - 1][2]
        indent = lines[i][: len(lines[i]) - len(lines[i].lstrip())]
        text = re.sub(r"\$(\w+)", lambda m, b=binds: _source(lines, toks, *b[m.group(1)]), r.replace)
        if text:
            out.append((tuple(range(i, last + 1)), indent + text, r.name))
        counts[r.name] = counts.get(r.name, 0) + 1
        i = last + 1
    return out, counts


def _match(pat, pi, toks, texts, ti, binds):
    """(end, bindings) of `pat[pi:]` matched from token `ti`, ending at
    the end of a line; None if it can't."""
    n = len(texts)
    while pi < len(pat):
        kind, v = pat[pi]
        if kind == "lit":
            if ti >= n or texts[ti] != v:
                return None
            pi, ti = pi + 1, ti + 1
            continue
        if kind == "var" and v in binds and v != "_":
            a, b = binds[v]
            if texts[ti : ti + (b - a)] != texts[a:b]:
                return None
            pi, ti = pi + 1, ti + (b - a)
            continue
        depth = 0
        for k in range(ti, min(n, ti + _SPAN)):
            t = texts[k]
            if kind == "var" and depth == 0 and t in (";", "{", "}"):
                break  # an expression ends there
            if t in _OPEN:
                depth += 1
            elif t in _CLOSE:
                depth -= 1
                if depth < 0:
                    break
            if depth:
                continue
            more = binds if kind == "any" or v == "_" else {**binds, v: (ti, k + 1)}
            got = _match(pat, pi + 1, toks, texts, k + 1, more)
            if got is not None:
                return got
        return None
    if ti < n and toks[ti][2] == toks[ti - 1][2]:
        return None  # the line goes on
    return ti, binds


def _source(lines, toks, a: int, b: int) -> str:
    """Tokens a..b as the C printed them, on one line."""
    out = []
    for k in range(a, b):
        _, text, line, start, _ = toks[k]
        if k > a:
            pline, pend = toks[k - 1][2], toks[k - 1][4]
            if line == pline:
                out.append(lines[line][pend:start])
            elif not (out and out[-1].endswith("(")) and text not in (")", ",", ";", "]"):
                out.append(" ")
        out.append(text)
    return "".join(out)


# -- Go's own code (`go`)

GO_STACK = "go_stack_check"
GO_ATOMIC = "go_atomic"
_MORESTACK = re.compile(r"^`?runtime\.morestack(?:_noctxt)?`?\([^;]*\);$")  # IDA's prototype: arguments
_ASSIGN = re.compile(r"^[^=;{}]*[^=!<>+\-*/%&|^]=[^=][^;{}]*;$")  # `x = y;`, a spill or a reload
_HAS_LSE = re.compile(r"^if \( (?:\(([\w.`]+) & 1\) != 0|([\w.`]*HasATOMICS`?)) \)$")
_LLSC = re.compile(r"\b__ld[a]?xr[bh]?\b")
_SC = re.compile(r"\b__st[l]?xr[bh]?\b")
_LEAVES = re.compile(r"^(?:return\b|goto |break;|continue;)|^[A-Za-z_]\w*:$")
_ASSIGNED = re.compile(r"^\s*\**\(?([A-Za-z_]\w*)[^=;]*?(?<![=!<>])=(?!=)")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _simple(lines: list[str], i: int) -> int | None:
    """The line after a statement of no block from line `i` (Hex-Rays
    breaks a long one over lines)."""
    while i < len(lines):
        s = lines[i].rstrip()
        if s.endswith(";"):
            return i + 1
        if not s or s.endswith(("{", "}")) or s.lstrip().startswith(("if (", "while (", "for (", "do", "switch")):
            return None
        i += 1
    return None


def _statement(lines: list[str], i: int) -> int | None:
    """The line after the statement that starts at line `i`; None when it
    isn't one Hex-Rays prints as expected."""
    if i >= len(lines):
        return None
    ind, s = _indent(lines[i]), lines[i].strip()
    if s == "do":
        j = _body(lines, i + 1, ind)
        if j is None or j >= len(lines) or _indent(lines[j]) != ind or not lines[j].strip().startswith("while ("):
            return None
        return _simple(lines, j)
    if s.startswith(("if (", "while (", "for (", "switch (")) and not s.endswith(";"):
        j = _body(lines, i + 1, ind)
        if j is not None and s.startswith("if (") and j < len(lines) and lines[j] == " " * ind + "else":
            j = _body(lines, j + 1, ind)
        return j
    if s == "{" or s == "}" or s == "else" or s.endswith(":"):
        return None
    return _simple(lines, i)


def _body(lines: list[str], i: int, ind: int) -> int | None:
    """The line after a statement's body from line `i`: a block, its braces
    at `ind`, or one statement."""
    if i < len(lines) and lines[i] == " " * ind + "{":
        for k in range(i + 1, len(lines)):
            if lines[k] == " " * ind + "}":
                return k + 1
            if lines[k].strip() and _indent(lines[k]) <= ind and not lines[k].rstrip().endswith(":"):
                return None
        return None
    return _statement(lines, i)


def _inside(lines: list[str], i: int, end: int, ind: int) -> list[int]:
    """The lines of a body from `i` to `end`, its braces left out."""
    if lines[i] == " " * ind + "{":
        return list(range(i + 1, end - 1))
    return list(range(i, end))


def _assigned(lines: list[str], idx) -> set[str]:
    return {m[1] for k in idx if (m := _ASSIGNED.match(lines[k]))}


def go(lines: list[str]) -> dict[int, tuple]:
    """Go's own code in a function's C, folded as `apply` takes it: the
    stack check's loop (`while ( sp <= g->stackguard0 ) { spills;
    runtime.morestack_noctxt(); reloads; }`) left out, and an atomic
    operation's two forms (`if ( arm64HasATOMICS ) {LSE} else {LL/SC
    loop}`) as the first's lines alone, each where it is."""
    out: dict[int, tuple] = {}
    i = 0
    while i < len(lines):
        s = lines[i].strip()
        got = None
        if s.startswith("while ( "):
            got = _stack_check(lines, i)
        elif _HAS_LSE.match(s):
            got = _atomic(lines, i)
        if got is not None:
            out[i] = got
            i = got[0]
        else:
            i += 1
    return out


def _stack_check(lines: list[str], i: int):
    end = _statement(lines, i)
    if end is None:
        return None
    ind = _indent(lines[i])
    body = [lines[k].strip() for k in _inside(lines, i + 1, end, ind)]
    calls = [b for b in body if _MORESTACK.match(b)]
    if len(calls) != 1 or not all(b in calls or _ASSIGN.match(b) for b in body):
        return None
    return end, [], GO_STACK


def _atomic(lines: list[str], i: int):
    ind = _indent(lines[i])
    then_end = _body(lines, i + 1, ind)
    if then_end is None:
        return None
    then = _inside(lines, i + 1, then_end, ind)
    if not then or any(_LLSC.search(lines[k]) or _LEAVES.match(lines[k].strip()) for k in then[:-1]):
        return None
    if "atomic_" not in "".join(lines[k] for k in then):
        return None
    if then_end < len(lines) and lines[then_end] == " " * ind + "else":
        end = _body(lines, then_end + 1, ind)
        if end is None:
            return None
        other = _inside(lines, then_end + 1, end, ind)
        text = [lines[k] for k in other]
        if not (any(_LLSC.search(t) for t in text) and any(_SC.search(t) for t in text)):
            return None
        if any(_LEAVES.match(t.strip()) for t in text) or _LEAVES.match(lines[then[-1]].strip()):
            return None
        later = "\n".join(lines[end:])  # what the code after reads of what the loop alone set
        for v in _assigned(lines, other) - _assigned(lines, then):
            if re.search(rf"\b{re.escape(v)}\b", later):
                return None
    else:  # `if ( LSE ) return atomic_…; do … while ( …__stlxr… ); return v; }`
        if len(then) != 1 or not lines[then[0]].strip().startswith("return "):
            return None
        loop_end = _statement(lines, then_end)
        if loop_end is None or lines[then_end].strip() != "do":
            return None
        text = lines[then_end:loop_end]
        if not (any(_LLSC.search(t) for t in text) and any(_SC.search(t) for t in text)):
            return None
        if loop_end + 1 >= len(lines) or not lines[loop_end].strip().startswith("return "):
            return None
        if lines[loop_end + 1].strip() != "}" or _indent(lines[loop_end + 1]) >= ind:
            return None
        end = loop_end + 1
    kept = [k for k in then if lines[k].strip()]
    rest = tuple(k for k in range(i, end) if k not in kept)
    shown = [((kept[0], *rest), lines[kept[0]][2:], GO_ATOMIC)]  # a level out: where the `if` was
    shown += [((k,), lines[k][2:], None) for k in kept[1:]]
    return end, shown, GO_ATOMIC
