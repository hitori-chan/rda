"""What a language adds to rda's answers: its recovery passes, its own
steps around Hex-Rays, and the calls of a function its code makes without
a reference IDA records. rda's commands ask the languages here, never a
language's module, so a language is one module with a `language` object:

    cxx       C++: the vtable passes (cxx/passes.py); its class model, the
              virtual calls `xref to` and `cg` follow, is rda's own
    objc      Objective-C: a selector's message sends
    golang    Go: its stack checks, struct tags and receivers; folds and
              durations in the C; the references its tables make

Each hook's default adds nothing; a language overrides the ones it needs."""

from typing import Callable, NamedTuple


class Call:
    """A call of a function its code makes without a reference IDA
    records (a message send): where (`ea`), its form (`cg`'s `virtual`
    column), its `xref to` row."""

    ea: int
    form: object

    def row(self) -> dict:
        raise NotImplementedError


class Found(NamedTuple):
    """A name's calls (`named`): the calls, and what they are of."""

    calls: list
    what: str


class Language:
    name = ""
    # (name, version, what it does (progress), the pass, what it changes of what commands answer
    # (recover.changes)): run in this order, after rda's own passes for code and data
    passes: tuple = ()
    shown: tuple = ()  # what of its passes' stats `rda open` prints (recover.shown)

    def present(self) -> bool:
        """This database's code is in the language (cached by the language:
        asked for every line of C)."""
        return True

    # decompiling
    def prepare(self, f: int) -> Callable[[bool], None] | None:
        """Before Hex-Rays decompiles `f` afresh: what to do after it, told
        whether it decompiled (take back what only the decompile needed,
        undo what a failure leaves wrong), or None."""
        return None

    def annotate(self, tagged: str, items) -> str:
        """A line of `f`'s C, with its color tags (`items`: the ctree's)."""
        return tagged

    def folds(self, texts: list[str]) -> dict | None:
        """The language's own folds of the C's lines (fold.apply's `fixed`)."""
        return None

    # calls and references
    def named(self, t: str) -> Found | None:
        """The calls of a name no function here has (a selector), or None:
        not the language's."""
        return None

    def calls(self, f: int, note: bool = False) -> list:
        """The calls of the function `f` its code makes without a reference
        IDA records; `note`: with a note of what they are (`xref to`)."""
        return []

    def leave_out(self, items: list, ea: int) -> list:
        """`xref to ea`'s items (from, xref type or None, call or None) less
        the references the language's own tables make, with a note."""
        return items

    def final(self) -> dict:
        """After IDA's last analysis of a new database: what changed."""
        return {}


def languages() -> tuple:
    """Every language rda knows, in their passes' order."""
    from . import golang, objc
    from .cxx import passes as cxx

    return (cxx.language, objc.language, golang.language)


def active() -> list:
    """The languages of this database's code."""
    return [la for la in languages() if la.present()]


def passes() -> list:
    """Every language's recovery passes, in order (recover.passes)."""
    return [p for la in languages() for p in la.passes]


def absent() -> set[str]:
    """The passes of the languages this database's code has none of."""
    return {p[0] for la in languages() if not la.present() for p in la.passes}


def prepare(f: int) -> Callable[[bool], None] | None:
    """Each language's step before Hex-Rays decompiles `f`: what to do
    after it, told whether it decompiled, or None."""
    after = [a for la in active() if (a := la.prepare(f)) is not None]
    if not after:
        return None

    def done(ok: bool) -> None:
        for a in reversed(after):
            a(ok)

    return done


def annotators() -> list:
    """The languages that annotate the C (one call a line: asked once a
    function)."""
    return [la for la in active() if type(la).annotate is not Language.annotate]


def folds(texts: list[str]) -> dict | None:
    """The languages' own folds of the C's lines, by first line."""
    out: dict = {}
    for la in active():
        out.update(la.folds(texts) or {})
    return out or None


def named(t: str) -> Found | None:
    """The calls of a name no function has, from the first language that
    knows it."""
    for la in active():
        found = la.named(t)
        if found is not None:
            return found
    return None


def calls(f: int, note: bool = False) -> list:
    """The calls of `f` the languages find that IDA records no reference
    for; `note`: with their notes."""
    return [c for la in active() for c in la.calls(f, note)]


def leave_out(items: list, ea: int) -> list:
    """`xref to ea`'s items less the languages' own tables' references."""
    for la in active():
        items = la.leave_out(items, ea)
    return items


def final() -> dict:
    """What each language changed after IDA's last analysis."""
    out: dict = {}
    for la in languages():
        out.update(la.final())
    return out
