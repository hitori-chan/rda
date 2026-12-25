"""Names in C text. IDA's parser takes one in backquotes whatever is in it
(`` `geo::Circle` ``, `` `Ring<Entry>` ``, `` `main.Hello` ``), and bare only
one of C's; `quoted` puts them where a person or IDA left them out. IDA's
printer quotes all but a plain `ns::Name`, which its parser refuses. No IDA
imports."""

import re

_QUOTED = r"`(?:[^`\\]|\\.)*`" + r'|"(?:[^"\\]|\\.)*"'
_LINE = r"(?m:^[ \t]*#(?:[^\n\\]|\\.)*)"  # `#include <stdint.h>`, a `#define` whole
_COMMENT = rf"/\*.*?\*/|//[^\n]*|{_LINE}"
_CHAR = r"'(?:[^'\\\n]|\\.)+'"
_ASIDE = re.compile(rf"(?P<quoted>{_QUOTED})|(?P<comment>{_COMMENT})|{_CHAR}|.", re.S)
_TOKEN = re.compile(
    rf"(?P<quoted>{_QUOTED})|(?P<comment>{_COMMENT}|{_CHAR})"
    r"|(?<![\w$])(?P<name>(?!\d)[\w$]+(?:(?:::~?|\.)(?!\d)[\w$]+)*)(?P<args><(?![<=]))?",
    re.S,
)
_MORE = re.compile(r"\w+|::~?(?!\d)[\w$]+")  # `_vtbl` after the arguments, `::Inner`
_PLAIN = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_RESERVED = frozenset(
    "alignas alignof asm auto break case catch class const continue default delete do else enum explicit extern for"
    " friend goto if inline mutable namespace new operator private protected public register return sizeof static"
    " struct switch template this throw try typedef typeid typename union using virtual volatile while".split()
)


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


def key(name: str) -> str:
    """A name without the spaces its spelling may vary in: next to `<`,
    `>`, `,`, `*`, `&` (`Foo<int, Bar *>` and `Foo<int,Bar*>`)."""
    return re.sub(r"\s+(?=[^\w\s])|(?<=[^\w\s])\s+", "", name.strip())


def quote(name: str) -> str:
    """A name as C text has it: in backquotes, unless it is one of C's."""
    if _PLAIN.fullmatch(name):
        return name
    return "`" + name.replace("\\", "\\\\").replace("`", "\\`") + "`"


def ahead(kind: str, name: str) -> str:
    """The declaration of a type whose own comes later. IDA's printer quotes
    a name that is a word of C++'s, and its parser wants that."""
    return f"{kind} {f'`{name}`' if name in _RESERVED else quote(name)};"


_GONE = re.compile(
    rf"(?P<aside>{_QUOTED}|/\*.*?\*/|//[^\n]*)|(?<![\w$])(?:(?:struct|union|enum)\s+)?#\d+(?P<to>\s*\*)?", re.S
)


def gone(text: str) -> str:
    """`text` with `void *` for a pointer to a type that was deleted, which
    IDA prints as its number (`#8 *next`), and `_UNKNOWN` for one elsewhere
    (`void (*free)(#8)`)."""
    return _GONE.sub(lambda m: m[0] if m["aside"] else f"void{m['to']}" if m["to"] else "_UNKNOWN", text)


def bare(name: str) -> str:
    """The name that `quote` wrote, or IDA (which has one with a backquote
    in it between double quotes)."""
    if len(name) > 1 and name[0] == name[-1] and name[0] in '`"':
        return re.sub(r"\\(.)", r"\1", name[1:-1], flags=re.S)
    return name


def _tokens(text: str):
    """(kind, start, end) of each quoted name, comment and name; a nested
    name (`A<B>::C<D>`) and a suffixed one (`A<B>_vtbl`) as one."""
    i = 0
    while (m := _TOKEN.search(text, i)) is not None:
        kind, end = m.lastgroup, m.end()
        if kind in ("name", "args"):
            kind, end = "name", m.end("name")
            # IDA's `__spoils<…>` lists the registers a function changes
            if m["args"] and m["name"] != "__spoils" and (closed := _closing(text, end)) > 0:
                end = closed
                while (more := _MORE.match(text, end)) is not None:
                    end = more.end()
                    if text.startswith("<", end) and (closed := _closing(text, end)) > 0:
                        end = closed
        yield kind, m.start(), end
        i = end


def quoted(text: str, spelling=lambda name: name) -> str:
    """`text` with each name that isn't C's in backquotes. `spelling`: a
    name with template arguments → as the type of that name has it."""
    out, last = [], 0
    for kind, a, b in _tokens(text):
        if kind == "name" and not _PLAIN.fullmatch(name := text[a:b]):
            if "<" in name:
                name = spelling(re.sub(r"\s+", " ", name))
            out += [text[last:a], quote(name)]
            last = b
    return "".join(out) + text[last:]


def this_quoted(text: str) -> str:
    """`text` with a parameter `this` in backquotes."""
    for kind, a, b in reversed(list(_tokens(text))):
        if kind == "name" and text[a:b] == "this":
            text = f"{text[:a]}`this`{text[b:]}"
    return text


def unquoted(text: str) -> str:
    """`text` with its names bare, to be read."""
    return _ASIDE.sub(lambda m: bare(m[0]) if m["quoted"] and m[0][0] == "`" else m[0], text)


def words(text: str) -> list[str]:
    """Every name in C text, its keywords among them, in order: each once,
    whole and bare."""
    found = (bare(text[a:b]) for kind, a, b in _tokens(text) if kind != "comment")
    return list(dict.fromkeys(found))


_THEN_TYPE = re.compile(r"(?:^|[^\w$`*&]|\b(?:const|volatile|struct|union|enum|class))$")


def types_in(decl: str) -> list[str]:
    """The words of a declaration in a type's place: not the name it
    declares, a parameter's or a member's (behind a type, and before
    nothing more)."""
    text = uncommented(decl)
    out = []
    for _, a, b in _tokens(text):
        if _THEN_TYPE.search(text[max(0, a - 40) : a].rstrip()) or text[b:].lstrip()[:1] not in tuple("(),[;:="):
            out.append(bare(text[a:b]))
    return list(dict.fromkeys(out))


_ASIDE_OF_TYPE = (  # what says no more of a type's size
    r"(?:\b(?:const|volatile|restrict|__(?:unaligned|restrict|ptr32|ptr64|far|near|high|noreturn|cdecl|stdcall|fastcall"
    r"|thiscall|vectorcall|pascal|usercall|userpurge|golang|swiftcall|swiftasync))\b\s*)*+"
)
_VALUE = re.compile(rf"\s*{_ASIDE_OF_TYPE}(?:[\w`$]|\(\s*{_ASIDE_OF_TYPE}[^*&\s])")  # behind a type: what has its size
_FUNCTION = re.compile(r"\)\s*\(|(?:(?<![\w$])([\w$]+)\s+|[`>*&]\s*)(?:[\w$]+|`[^`\n]*`)\s*\(")  # up to its parameters
_NO_TYPE = {"const", "volatile", "struct", "union", "enum", "class", "typedef"}
_BASES = re.compile(r"(?<!:):(?!:)([^:{};]*(?:::[^:{};]*)*)\{")


def by_value(text: str) -> list[str]:
    """The names in C text that may be those of a member's type, or a
    base's: not what is pointed to, or a function's parameter. All in a
    `#define`."""
    code = _without_parameters(uncommented(text))
    lines = " ".join(m[0] for m in _ASIDE.finditer(text) if m["comment"] and m[0].lstrip().startswith("#"))
    out = [bare(code[a:b]) for kind, a, b in _tokens(code) if kind != "comment" and _VALUE.match(code, b)]
    return list(dict.fromkeys(out + words(" ".join(_BASES.findall(code))) + words(lines.replace("#", " "))))


def _without_parameters(code: str) -> str:
    out, last = [], 0
    for m in _FUNCTION.finditer(code):
        if m.start() < last or m[1] in _NO_TYPE:
            continue
        at, depth = m.end(), 1
        while depth and (p := _PARENS.search(code, at)) is not None:
            depth, at = depth + (1 if p[0] == "(" else -1), p.end()
        if depth:
            break
        out.append(code[last : m.end()])
        last = at - 1
    return "".join(out) + code[last:]


_PARENS = re.compile(r"[()]")
_PRAGMA = re.compile(r'_Pragma\s*\(\s*"((?:[^"\\]|\\.)*)"\s*\)')


def pragmas(text: str) -> str:
    """C's `_Pragma("pack(push, 1)")`, which fits in a line with others, as
    the line `#pragma pack(push, 1)`."""
    return _PRAGMA.sub(lambda m: f"\n#pragma {m[1]}\n", text)


def uncommented(text: str) -> str:
    """`text` with a space for each comment."""
    return _ASIDE.sub(lambda m: " " if m["comment"] else m[0], text)


def find(text: str, c: str) -> int:
    """Where the character `c` is first, outside names and comments; -1."""
    return next((m.start() for m in _ASIDE.finditer(text) if m[0] == c), -1)


def body(decl: str) -> tuple[str, str] | None:
    """What is before a declaration's braces, and what is in them; None for
    one without."""
    i, end = find(decl, "{"), decl.rfind("}")
    return (decl[:i], decl[i + 1 : end]) if 0 <= i < end else None


def declarations(text: str) -> list[str]:
    """Top-level declarations, each with its `;`: split at those outside
    braces and parentheses."""
    out, depth, cur = [], 0, []
    for m in _ASIDE.finditer(text):
        c = m[0]
        cur.append(c)
        if c in ("{", "("):
            depth += 1
        elif c in ("}", ")"):
            depth -= 1
        elif c == ";" and depth == 0:
            if "".join(cur).strip(" \n\t;"):
                out.append("".join(cur).strip())
            cur = []
    if "".join(cur).strip():
        out.append("".join(cur).strip() + ";")
    return out


_AFTER = re.compile(r"\s*(?:/\*\*<|//)")


def spread(text: str) -> str:
    """`text` with each member on a line of its own: IDA gives a comment
    behind one (`int b; /**< its */`) to those before it on the line too."""
    out, depth = [], 0
    for m in _ASIDE.finditer(text):
        c = m[0]
        out.append(c)
        depth += (c == "(") - (c == ")")
        if c.startswith("/**<") or c in (";", ",", "{") and not depth and not _AFTER.match(text, m.end()):
            out.append("\n")
    return "".join(out)


_NAME = rf"{_QUOTED}|[\w$]+"
_DECLARED = re.compile(
    rf"\s*(?:typedef\b.*\(\s*(?:\w+\s+)*\*+\s*({_NAME})\s*(?:\[[^]]*\])*\s*\)\s*\([^()]*(?:\([^()]*\)[^()]*)*\)\s*;\s*$"
    rf"|typedef\b.*?({_NAME})\s*(?:\[[^]]*\])*\s*;\s*$"
    rf"|(?:struct|union|enum|class)\s+(?:__\w+(?:\([^)]*\))?\s+)*({_NAME}))",
    re.S,
)


def declared(decl: str) -> str | None:
    """The name a declaration (`quoted`) gives a type; None where the text
    doesn't show it."""
    m = _DECLARED.match(uncommented(decl))
    return bare(m[1] or m[2] or m[3]) if m else None
