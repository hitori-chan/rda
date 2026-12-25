"""Type names IDA's C parser does not read: those with template arguments
(`Ring<Entry>`, `Stack<unsigned long long,Event>::Slot`). C that names
them is parsed with a placeholder word for each (`hide`), and the types
take their names back after (ltypes.hidden, ltypes.placeholders). No IDA
imports."""

import re

_START = re.compile(r"[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*<(?![<=])")
_MORE = re.compile(r"\w+|::[A-Za-z_~]\w*")  # `_vtbl` after the arguments, `::Inner`
_PLACEHOLDER = re.compile(r"\b__rda_t\d+\b")
_WORD = re.compile(r"[A-Za-z_]\w*(?:::[A-Za-z_~]\w*)*")


def _closing(text: str, i: int) -> int:
    """The index past the `>` closing the `<` at `i`, or -1 (a `;` or a
    brace first: a comparison, not template arguments)."""
    depth = 0
    for j in range(i, len(text)):
        c = text[j]
        if c == "<":
            depth += 1
        elif c == ">":
            depth -= 1
            if depth == 0:
                return j + 1
        elif c in ";{}":
            return -1
    return -1


def spans(text: str) -> list[tuple[int, int]]:
    """Where the names with template arguments are, a nested name
    (`A<B>::C<D>`) and a suffixed one (`A<B>_vtbl`) as one."""
    out, i = [], 0
    while (m := _START.search(text, i)) is not None:
        end = _closing(text, m.end() - 1)
        if end < 0 or m.group().endswith("__spoils<"):  # IDA's word for the registers a function changes
            i = m.end()
            continue
        while (more := _MORE.match(text, end)) is not None:
            end = more.end()
            if text.startswith("<", end) and (closed := _closing(text, end)) > 0:
                end = closed
        out.append((m.start(), end))
        i = end
    return out


def key(name: str) -> str:
    """A name without the spaces its spelling may vary in: next to `<`,
    `>`, `,`, `*`, `&` (`Foo<int, Bar *>` and `Foo<int,Bar*>`)."""
    return re.sub(r"\s+(?=[^\w\s])|(?<=[^\w\s])\s+", "", name.strip())


def spelled(name: str) -> str:
    """A name as written, its spaces collapsed."""
    return re.sub(r"\s+", " ", name.strip())


def hide(text: str) -> tuple[str, dict[str, str]]:
    """`text` with each name holding template arguments replaced by a
    placeholder word, and placeholder → name (one placeholder per name,
    however spaced)."""
    names: dict[str, str] = {}
    by_key: dict[str, str] = {}
    out, last = [], 0
    for a, b in spans(text):
        name = spelled(text[a:b])
        ph = by_key.get(key(name))
        if ph is None:
            ph = by_key[key(name)] = f"__rda_t{len(names)}"
            names[ph] = name
        out += [text[last:a], ph]
        last = b
    out.append(text[last:])
    return "".join(out), names


def show(text: str, names: dict[str, str]) -> str:
    """`text` with the placeholders `hide` made back as names."""
    return _PLACEHOLDER.sub(lambda m: names.get(m.group(0), m.group(0)), text)


def words(text: str) -> set[str]:
    """Every name in C text: words, `ns::name`, and names with template
    arguments whole."""
    hidden, names = hide(text)
    return {names.get(w, w) for w in _WORD.findall(hidden)}
