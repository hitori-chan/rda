"""Demangled C++ names as rda prints them. Pure Python: no IDA needed
(tests/py)."""

import re

_QUALIFIERS = re.compile(r"^(?:\s*(?:const|volatile|restrict|noexcept|&&|&))*")
_OPERATOR = re.compile(r"operator(?:\(\)|\[\]|[<>=!+\-*/%^&|~,]+|\s+[\w:]+(?:\s*[*&])*)")


def strip_params(d: str) -> str:
    """A demangled name without its functions' parameter lists (and the
    qualifiers after them): `Foo::bar(int) const` → `Foo::bar`; a function's
    local static keeps its name: `Foo::bar(void)::view` → `Foo::bar::view`.
    Operators, `(anonymous namespace)`, lambdas and the types in template
    arguments stay. A template function's return type, which its name
    spells first, goes: `bool Foo::get<4u>(int)` → `Foo::get<4u>`."""
    return _strip_return(_strip_params(d))


def _strip_return(name: str) -> str:
    """`name` without what precedes it at its outermost level: a template
    function's return type (`bool Foo::get<4u>`), the only demangled name
    with a space there but an operator's (`Foo::operator new`)."""
    if not name.endswith(">") or "operator" in name:
        return name
    depth, cut = 0, -1
    for i, c in enumerate(name):
        if c in "<({":
            depth += 1
        elif c in ">)}":
            depth -= 1
        elif c == " " and depth == 0:
            cut = i
    return name[cut + 1 :] if cut >= 0 else name


def _strip_params(d: str) -> str:
    out, i, depth = [], 0, 0
    while i < len(d):
        c = d[i]
        m = _OPERATOR.match(d, i) if c == "o" and (i == 0 or d[i - 1] == ":") else None
        if m:
            out.append(m.group(0))
            i = m.end()
            continue
        if c in "<{":
            depth += 1
        elif c in ">}" and depth:
            depth -= 1
        elif c == "(" and depth == 0:
            j = _closing(d, i)
            if j < 0:
                break
            group = d[i : j + 1]
            if group == "(anonymous namespace)" or i == 0:
                out.append(group)
            else:  # a parameter list, and its qualifiers
                j += len(_QUALIFIERS.match(d[j + 1 :]).group(0))
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out) or d


def _closing(d: str, i: int) -> int:
    """The `)` closing the `(` at `i`, or -1."""
    depth = 0
    for j in range(i, len(d)):
        if d[j] == "(":
            depth += 1
        elif d[j] == ")":
            depth -= 1
            if depth == 0:
                return j
    return -1


_TICKED = re.compile(r"`([^`']*)'")
_FOR = re.compile(r"\{for ([^{}]*)\}")
_KINDS = {"vftable": "vtable", "RTTI Type Descriptor": "typeinfo", "anonymous namespace": "(anonymous namespace)"}
_ADJUSTS = re.compile(r"`(\w+)\{([-\d,]+)\}' ?")  # a thunk's: `adjustor{16}'
_INITS = re.compile(r"`(dynamic (?:initializer|atexit destructor)) for '([^']*)''")
_NUMBERED = re.compile(r"`([^`']*)'(\{\d+\})'")  # `local static guard'{2}'


def msvc(d: str, params: bool = False) -> str:
    """A Microsoft name as IDA demangles it in short, as rda prints names:
    ``const File::`vftable'{for `Writer'}`` → `File::vtable{Writer}`,
    ``File::`scalar deleting destructor'(uint)`` →
    `File::scalar_deleting_destructor`, ``int `f(void)'::`1'::count`` →
    `f::count`, a thunk's `adjustor{16}' → `{adjustor_16}`. With `params`,
    functions keep their parameters."""
    strip = (lambda x: x) if params else strip_params
    d = d.removeprefix("[thunk]:").strip().removeprefix("const ")
    d = _ADJUSTS.sub(r"{\1_\2}", d)
    d = _INITS.sub(lambda m: f"`{m.group(1)} for {m.group(2)}'", d)
    d = _NUMBERED.sub(r"`\1\2'", d)
    if m := re.search(r" `RTTI Type Descriptor'$", d):
        return d[: m.start()] + "::typeinfo"
    while m := _TICKED.search(d):  # the innermost first
        t = m.group(1)
        if t.isdigit():  # a scope's number in its function
            new = ""
        elif t in _KINDS:
            new = _KINDS[t]
        elif "(" in t:  # the function a local is in
            new = strip(t)
        elif d[: m.start()].endswith("{for "):
            new = t
        else:
            new = t.replace(" ", "_")
        d = d[: m.start()] + new + d[m.end() :]
        if not new:
            d = d.replace("::::", "::")
    return strip(_untyped(_FOR.sub(r"{\1}", d)))


_POINTER = re.compile(r"\(\*+ ?(?:const )?([^()*]+)\)\(")


def _untyped(d: str) -> str:
    """A variable's name without its type, which IDA leaves on Microsoft's:
    `int g_x`, `void (*handler)(int)`."""
    if m := _POINTER.search(d):
        return m.group(1)
    if d.endswith(")") or "operator" in d:
        return d
    depth, cut = 0, 0
    for i, c in enumerate(d):
        depth += (c in "<({") - (c in ">)}")
        if c == " " and depth == 0:
            cut = i + 1
    return d[cut:]
