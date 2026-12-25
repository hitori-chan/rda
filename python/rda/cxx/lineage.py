"""Which method an arm64e virtual call names.

A call's discriminator is the hash of the mangled name of the method as
first declared. Its candidates come from the vtables: in each class that
could be a base of one holding the method, its own implementation's name,
or the method's name in that class when its slot is open (pure virtual,
or another image's: an abstract base, or a kernel class's method a kext
inherits), and its name in a registered base whose vtable the compiler
left out. A class could be a base when its OSMetaClass registration says
so (classes.py); for a class without one, when its vtable fits under the
derived one slot by slot.

A method first declared in another image (the kernel, a family kext) has
candidates from what the image knows of it: libkern's root classes'
methods (`OSMetaClassBase::release`), the methods it imports, and its own
methods renamed into a base in the other image.

A base with neither a vtable nor a registration here (an abstract class
the compiler left no vtable for, not an OSObject) shows in the vtables of
the classes deriving from it: they hold the methods it implements
(`AGXFender::release` in `G15::AGXArmFenderChinook`'s). Its name is a
candidate at each of their slots (`Lineage.inherited`).
"""

import re
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import lru_cache

import ida_name

from .. import ida, names
from . import classes, mangle, vtables
from .classes import Registration
from .vtables import Entry, Vtable

LIBKERN = (
    # libkern's root classes' virtual methods, as first declared (xnu's
    # OSMetaClass.h, OSObject.h): every IOKit class has them
    "_ZNK15OSMetaClassBase7releaseEv",
    "_ZNK15OSMetaClassBase6retainEv",
    "_ZNK15OSMetaClassBase7releaseEi",
    "_ZNK15OSMetaClassBase14getRetainCountEv",
    "_ZNK15OSMetaClassBase12getMetaClassEv",
    "_ZNK15OSMetaClassBase9isEqualToEPKS_",
    "_ZNK15OSMetaClassBase9serializeEP11OSSerialize",
    "_ZNK15OSMetaClassBase12taggedRetainEPKv",
    "_ZNK15OSMetaClassBase13taggedReleaseEPKv",
    "_ZNK15OSMetaClassBase13taggedReleaseEPKvi",
    "_ZN8OSObject4initEv",
    "_ZN8OSObject4freeEv",
    "_ZNK11OSMetaClass5allocEv",
)

CERTAIN = sys.maxsize
"""A registered base's evidence: its registration says so."""


@dataclass(frozen=True)
class Declaration:
    """Where a method may have been first declared: its name there,
    mangled (what the calls hash), that class's vtable (the calls reach
    what the classes deriving from it hold; None: a class in another
    image, or one whose vtable the compiler left out), how many slots of
    the candidate base agree with the class holding the method (the
    evidence; CERTAIN for a registered base without a vtable), and the
    class (nested-name components; None: another image's)."""

    mangled: str
    vtable: Vtable | None
    evidence: int = 0
    key: str | None = None

    @property
    def method(self) -> str:
        """The name as rda prints it: `AGXFirmware::bootFirmware`."""
        return declared(self.mangled)


@dataclass
class Lineage:
    """The class tree (registrations), the methods the image imports, the
    classes with a vtable, and caches."""

    regs: dict[str, Registration] = field(default_factory=dict)
    alike: dict[str, dict[int, set[str]]] = field(default_factory=dict)  # `method_at`'s
    imports: dict[str, list[mangle.Method]] = field(default_factory=dict)  # by own name
    parents: tuple[str, ...] = ()  # classes whose gMetaClass is imported: bases in another image
    tabled: frozenset[str] = frozenset()  # classes with a vtable here
    vts: tuple[Vtable, ...] = ()
    methods: dict[int, mangle.Method | None] = field(default_factory=dict)
    params: dict[str, str | None] = field(default_factory=dict)
    opens: dict[tuple[int | None, str | None], bool] = field(default_factory=dict)
    fits: dict[tuple[int, int], int] = field(default_factory=dict)  # evidence() the slots decided
    ancestries: dict[str, frozenset[str]] = field(default_factory=dict)  # ancestry(), by class
    below: dict[int, list[Vtable]] = field(default_factory=dict)  # derived(), by the base's vtable start
    above_of: dict[int, dict[int, int]] = field(default_factory=dict)  # above(), by the vtable's start
    keyed: dict[str, list[Vtable]] | None = None  # every vtable, by class
    abroad: dict[str, list[str]] = field(default_factory=dict)  # foreign()'s libkern and imports, by method
    found: dict[tuple, dict] = field(default_factory=dict)  # candidates(), by method, slot and holders
    bases: dict[int, tuple[str, ...]] | None = None  # inherited(), by vtable start
    bases_all: frozenset[str] | None = None  # inherited_classes()
    heirs_of: dict[str, list[Vtable]] = field(default_factory=dict)

    @classmethod
    def read(cls, vts: list[Vtable], regs: dict[str, Registration]) -> "Lineage":
        imports: dict[str, list[mangle.Method]] = {}
        parents = set()
        for i in range(ida_name.get_nlist_size()):
            ea = ida_name.get_nlist_ea(i)
            si = ida.seg(ea)
            if si is None or not ida.is_extern(si):
                continue
            name = ida_name.get_nlist_name(i)
            if (c := classes.metaclass(name)) is not None:
                parents.add(c)
            elif (m := mangle.method(name)) is not None:
                imports.setdefault(m.own, []).append(m)
        parents |= {r.base for r in regs.values() if r.base is not None and r.base not in regs}
        tabled = frozenset(vt.key for vt in vts if vt.key is not None)
        lin = cls(regs, imports=imports, parents=tuple(sorted(parents)), tabled=tabled, vts=tuple(vts))
        lin.alike = _alike(vts)
        return lin

    def method_at(self, func: int) -> mangle.Method | None:
        """Function `func`'s method by its mangled name. Of classes that share
        a name (two source files' `Impl`, each in an anonymous namespace),
        the class whose vtable holds it."""
        m = mangle.method(names.raw(func))
        if m is None or (holding := self.alike.get(m.cls)) is None:
            return m
        held = holding.get(func, ())
        return m._replace(cls=next(iter(held))) if len(held) == 1 else m

    def sharing(self, key: str) -> str | None:
        """The name several classes share, `key`'s among them, as their
        methods' names spell it; None for a class whose name is its own."""
        return next((k for k, held in self.alike.items() if k == key or {key} in held.values()), None)

    def inherited(self, vt: Vtable) -> tuple[str, ...]:
        """The classes other than its own whose methods `vt` holds and that
        have neither a vtable nor a registration here: bases its class
        inherits those methods from, abstract ones the compiler left no
        vtable for (`AGXFender`, whose `release` `G15::AGXArmFenderChinook`'s
        vtable holds). This image's functions only: an import's class is
        another image's (`foreign`)."""
        return self._inherits().get(vt.start, ())

    def inherited_classes(self) -> frozenset[str]:
        """Every class `inherited` names."""
        if self.bases_all is None:
            self.bases_all = frozenset(k for ks in self._inherits().values() for k in ks)
        return self.bases_all

    def _inherits(self) -> dict[int, tuple[str, ...]]:
        if self.bases is None:
            self.bases = {}
            for vt in self.vts:
                found: list[str] = []
                for e in vt.entries:
                    if e.imported is not None or self.open(e) or (m := self.method(e)) is None:
                        continue
                    k = m.cls
                    if k != vt.key and k not in self.tabled and k not in self.regs and k not in found:
                        found.append(k)
                if found:
                    self.bases[vt.start] = tuple(found)
        return self.bases

    def heirs(self, key: str) -> list[Vtable]:
        """The vtables holding methods of `key`, a class `inherited` names,
        and those of the classes that could derive from theirs."""
        if key not in self.heirs_of:
            direct = [vt for vt in self.vts if key in self.inherited(vt)]
            seen = {vt.start for vt in direct}
            out = list(direct)
            for d in direct:
                for vt in self.derived(d):
                    if vt.start not in seen:
                        seen.add(vt.start)
                        out.append(vt)
            self.heirs_of[key] = out
        return self.heirs_of[key]

    def open(self, e: Entry) -> bool:
        k = (e.target, e.imported)
        if k not in self.opens:
            self.opens[k] = vtables.open_slot(e)
        return self.opens[k]

    def method(self, e: Entry) -> mangle.Method | None:
        """The slot's method by its mangled name: the function's, or the
        import's."""
        if e.imported is not None:
            return None if vtables.pure(e) else mangle.method(e.imported)
        if e.target is None:
            return None
        if e.target not in self.methods:
            foreign = ida.foreign(e.target) or vtables.pure(e)
            self.methods[e.target] = None if foreign else self.method_at(e.target)
        return self.methods[e.target]

    def same(self, a: mangle.Method, b: mangle.Method) -> bool:
        """`a` and `b` name the same method, each in its class: the same name
        and qualifiers, and the same parameters (spelled alike, alike once
        renamed into the other's class: a back-reference to the class
        spells differently, or alike once demangled)."""
        if a.head != b.head:
            return False
        if a.rest == b.rest:
            return True
        if a.own != b.own:
            return False
        if a.renamed(b.cls) == b.name:
            return True
        pa = self._params(a.name)
        return pa is not None and pa == self._params(b.name)

    def _params(self, name: str) -> str | None:
        """The parameters as demangled, without spaces: IDA prints a
        back-reference's type without one (`IOService*`)."""
        if name not in self.params:
            p = mangle.unqualified_params(ida_name.demangle_name(name, 0))
            self.params[name] = "".join(p.split()) if p is not None else None
        return self.params[name]

    def evidence(self, derived: Vtable, base: Vtable) -> int:
        """-1 when `base` cannot be `derived`'s base class, else how many of
        its slots agree in functions of the database (the same, or
        overridden), not open ones. A registered class's bases are known;
        another's could be any whose vtable fits under its own. Only the
        pairs the slots decide are kept: the others take a lookup, and
        would be most of every pair of vtables."""
        known = derived.key
        if known in self.regs:
            if base.key not in self.ancestry(known):
                return -1
        elif len(base.entries) > len(derived.entries):
            return -1
        k = (derived.start, base.start)
        got = self.fits.get(k)
        if got is None:
            got = self.fits[k] = self._evidence(derived, base)
        return got

    def ancestry(self, key: str) -> frozenset[str]:
        """classes.ancestors, as a set."""
        got = self.ancestries.get(key)
        if got is None:
            got = self.ancestries[key] = frozenset(classes.ancestors(self.regs, key))
        return got

    def _evidence(self, derived: Vtable, base: Vtable) -> int:
        """evidence() from the slots."""
        known = derived.key
        d, b = derived.entries, base.entries
        agree = 0
        for be, de in zip(b, d, strict=False):
            if self.open(be):
                continue
            if (be.target, be.imported) != (de.target, de.imported):
                bm, dm = self.method(be), self.method(de)
                if bm is None or dm is None or not self.same(bm, dm):
                    if known in self.regs:
                        continue
                    return -1
            agree += 1
        return agree

    def derived(self, base: Vtable) -> list[Vtable]:
        """The vtables of classes that could derive from `base`'s."""
        got = self.below.get(base.start)
        if got is None:
            got = self.below[base.start] = [vt for vt in self.vts if vt is not base and self.evidence(vt, base) >= 0]
        return list(got)

    def above(self, vt: Vtable) -> dict[int, int]:
        """The vtables of classes `vt`'s could derive from, itself too, with
        the evidence (>= 0), by start: kept, not to be changed. A
        registered class's are its ancestors' (a lookup), another's any
        whose slots fit under its own."""
        got = self.above_of.get(vt.start)
        if got is None:
            if vt.key in self.regs:
                if self.keyed is None:
                    self.keyed = {}
                    for v in self.vts:
                        if v.key is not None:
                            self.keyed.setdefault(v.key, []).append(v)
                maybe = [b for k in self.ancestry(vt.key) for b in self.keyed.get(k, ())]
            else:
                maybe = self.vts
            got = self.above_of[vt.start] = {b.start: ev for b in maybe if (ev := self.evidence(vt, b)) >= 0}
        return got

    def untabled(self, key: str | None) -> list[str]:
        """`key`'s registered bases in this image whose vtable the compiler
        left out (an abstract class's: no constructor of its own kept)."""
        if key is None or key not in self.regs:
            return []
        return [a for a in classes.ancestors(self.regs, key) if a in self.regs and a not in self.tabled]

    def outside(self, key: str | None) -> tuple[str, ...]:
        """The bases of a registered class in another image: the one its
        registration names, or, unnamed, any whose `gMetaClass` the image
        imports."""
        if key is None or key not in self.regs:
            return ()
        last = classes.ancestors(self.regs, key)[-1]
        if last not in self.regs:
            return (last,)
        return self.parents if self.regs[last].external else ()

    def foreign(self, m: mangle.Method, key: str | None) -> list[str]:
        """Names `m` may have been first declared as in another image: a
        libkern root class's method or an import that is the same method,
        or `m` in a base of class `key` there."""
        if not self.regs and not self.parents:
            return []  # not an IOKit image
        same = self.abroad.get(m.name)
        if same is None:  # the same for each class holding it
            same = [r for r in LIBKERN if (rm := mangle.method(r)) is not None and self.same(m, rm)]
            same += [i.name for i in self.imports.get(m.own, []) if self.same(m, i)]
            self.abroad[m.name] = same
        out = list(same)
        for b in self.outside(key):
            n = m.renamed(b)
            if n is not None:
                out.append(n)
        return list(dict.fromkeys(out))


@lru_cache(maxsize=1 << 16)
def declared(mangled: str) -> str:
    """A method's mangled name as rda prints it."""
    return names.display(mangled)


def candidates(
    vts: list[Vtable], lin: Lineage, m: mangle.Method, i: int, holding: list[Vtable]
) -> dict[int, Declaration]:
    """At slot index `i`, the methods `m` may have been first declared as,
    by discriminator: in each class that could be a base of one of
    `holding`, its own implementation's name, or the method's name in that
    class when its slot is open; in a base whose vtable the compiler left
    out (registered, or known by the methods it implements:
    Lineage.inherited); and in another image (Lineage.foreign)."""
    memo = (m, i, tuple(vt.start for vt in holding))
    if memo in lin.found:
        return dict(lin.found[memo])
    by_key = _by_key(vts)
    best: dict[int, int] = {}  # a vtable's best evidence of being a holder's base
    for h in holding:
        for b, ev in lin.above(h).items():
            if ev > best.get(b, -1):
                best[b] = ev
    decl: dict[int, Declaration] = {}
    for vt in vts:
        if i >= len(vt.entries):
            continue
        ev = best.get(vt.start, -1)
        if ev < 0:
            continue
        e = vt.entries[i]
        own = lin.method(e)
        if own is not None and lin.same(m, own):
            # the implementation's own name: its class declared the method
            _put(decl, Declaration(own.name, by_key.get(own.cls), ev, own.cls))
        elif lin.open(e) and vt.key is not None and (n := m.renamed(vt.key)) is not None:
            _put(decl, Declaration(n, vt, ev, vt.key))
        for b in lin.inherited(vt):  # a base without a vtable, known by the methods vt holds of it
            if (n := m.renamed(b)) is not None:
                _put(decl, Declaration(n, None, ev, b))
    for vt in holding:
        for b in lin.untabled(vt.key):
            if (n := m.renamed(b)) is not None:
                _put(decl, Declaration(n, None, CERTAIN, b))
        for n in lin.foreign(m, vt.key):
            decl.setdefault(mangle.disc(n), Declaration(n, None))
    lin.found[memo] = decl
    return dict(decl)


def _alike(vts: list[Vtable]) -> dict[str, dict[int, set[str]]]:
    """The classes of one name with several vtables, by the class their
    methods' names spell: the functions each holds, and in whose vtable."""
    out: dict[str, dict[int, set[str]]] = {}
    for vt in vts:
        if (again := mangle.split_again(vt.symbol)) is not None:
            out.setdefault(mangle.vtable_class(again[0]) or "", {})
    for vt in vts if out else ():
        again = mangle.split_again(vt.symbol)
        name = vt.key if again is None else mangle.vtable_class(again[0])
        if vt.key is not None and name in out:
            for e in vt.entries:
                if e.target is not None:
                    out[name].setdefault(e.target, set()).add(vt.key)
    return out


def declarations(vts: list[Vtable], lin: Lineage, func: int, slots: set[int]) -> dict[int, dict[int, Declaration]]:
    """The methods function `func` may have been first declared as at each
    of `slots`, by discriminator. Empty when it has no mangled name."""
    out: dict[int, dict[int, Declaration]] = {}
    m = lin.method_at(func)
    if m is None:
        return out
    w = ida.width()
    for slot in slots:
        i = slot // w
        holding = [vt for vt in vts if i < len(vt.entries) and vt.entries[i].target == func]
        out[slot] = candidates(vts, lin, m, i, holding)
    return out


def named(vts: list[Vtable], lin: Lineage, qualified: str) -> dict[int, dict[int, Declaration]] | None:
    """The method `Cls::member` where no function has that name (pure
    virtual in Cls, inherited by it, or declared in a registered class
    whose vtable the compiler left out), as `declarations` gives them: at
    each slot where Cls's vtable (without one, a class deriving from it)
    holds a method of that name, or a class deriving from Cls holds one
    where Cls's slot is open. Every method of that name: an overload's slot
    too. Only Cls's declarations and its bases', not a derived class's.
    None when Cls is no class here or has no such method."""
    name, sep, member = qualified.rpartition("::")
    if not sep or not name or not member or "(" in qualified:
        return None
    own = next((vt for vt in vts if vt.cls == name), None)
    key = own.key if own is not None else next((k for k in lin.regs if classes.printed(k) == name), None)
    if key is None:  # a base known by the methods the vtables deriving from it hold
        key = next((k for k in lin.inherited_classes() if classes.printed(k) == name), None)
    if key is None:
        return None
    above = classes.ancestors(lin.regs, key)
    if own is not None:
        derived = lin.derived(own)
    else:
        derived = [vt for vt in vts if key in classes.ancestors(lin.regs, vt.key or "")]
        derived += [vt for vt in lin.heirs(key) if all(vt.start != d.start for d in derived)]
    w = ida.width()
    n = len(own.entries) if own is not None else max((len(d.entries) for d in derived), default=0)
    out: dict[int, dict[int, Declaration]] = {}
    for i in range(n):
        found: dict[str, list[Vtable]] = {}  # the method in Cls, by mangled name: who holds it
        e = own.entries[i] if own is not None else None
        held = lin.method(e) if e is not None else None
        if held is not None:
            if _named(held, member) and (m := held.renamed(key)) is not None:
                found[m] = [own]
        elif e is None or lin.open(e):
            for d in derived:
                dm = lin.method(d.entries[i]) if i < len(d.entries) else None
                if dm is not None and _named(dm, member) and (m := dm.renamed(key)) is not None:
                    found.setdefault(m, []).append(own or d)
        decl: dict[int, Declaration] = {}
        for mm, holding in found.items():
            if (m := mangle.method(mm)) is None:
                continue
            for k, d in candidates(vts, lin, m, i, list({id(h): h for h in holding}.values())).items():
                ours = own is not None or d.key is None or d.key in above
                if ours and (k not in decl or decl[k].evidence < d.evidence):
                    decl[k] = d
            if own is None and key not in lin.regs:  # the method as the base declares it
                decl.setdefault(mangle.disc(mm), Declaration(mm, None, CERTAIN, key))
        if decl:
            out[i * w] = decl
    return out or None


_PLAIN = re.compile(r"[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*")


def guessed(vts: list[Vtable], lin: Lineage, qualified: str) -> dict[int, dict[int, Declaration]] | None:
    """`Class::member` for a class this database shows no trace of (an
    interface whose every method is overridden, another image's), named by
    someone who knows it declares the method: at each slot where a vtable
    holds a method of that name, the method as `Class` would declare it.
    Its discriminator tests the guess (one call in 65535 matches by
    chance). None when no vtable has such a method, or for a name with
    template arguments."""
    name, sep, member = qualified.rpartition("::")
    if not sep or not _PLAIN.fullmatch(name) or not member or "(" in qualified:
        return None
    key = "".join(f"{len(p)}{p}" for p in name.split("::"))
    w = ida.width()
    out: dict[int, dict[int, Declaration]] = {}
    for vt in vts:
        for i, e in enumerate(vt.entries):
            dm = lin.method(e)
            if dm is not None and _named(dm, member) and (n := dm.renamed(key)) is not None:
                out.setdefault(i * w, {})[mangle.disc(n)] = Declaration(n, None, CERTAIN, key)
    return out or None


def _put(decl: dict[int, Declaration], d: Declaration) -> None:
    """`d` for its discriminator, unless one there is better attested."""
    k = mangle.disc(d.mangled)
    if k not in decl or decl[k].evidence < d.evidence:
        decl[k] = d


def _named(m: mangle.Method, member: str) -> bool:
    """`m`'s own name is `member` (`bootFirmware`; `~Foo`: a destructor)."""
    if member.startswith("~"):
        return re.fullmatch(r"D[0-2]", m.own) is not None
    name = m.own.lstrip("0123456789")
    return name != m.own and name == member


def _by_key(vts: list[Vtable]) -> dict[str, Vtable]:
    out: dict[str, Vtable] = {}
    for vt in vts:
        if vt.key is not None:
            out.setdefault(vt.key, vt)
    return out


class Index:
    """Every method's declaration candidates, for naming any call: by slot
    and discriminator (in a registered base without a vtable too), and for
    methods of another image whose slot is unknown here (libkern's, the
    imports), by discriminator at a slot some class inherits from another
    image. A slot's candidates are hashed in order, as far as a query
    needs: the first with a discriminator is the one for it."""

    def __init__(self, vts: list[Vtable], lin: Lineage):
        self.vts, self.lin = vts, lin
        self.w = ida.width()
        self.by_key = _by_key(vts)
        self.slots: dict[int, dict[int, Declaration]] = {}  # hashed so far
        self.pending: dict[int, Iterator[tuple[str, Vtable | None, str | None]]] = {}
        self.inherits: dict[int, bool] = {}  # _inherited(), by slot
        self._anywhere: dict[int, Declaration] | None = None

    def get(self, slot: int, disc: int) -> Declaration | None:
        found = self.slots.setdefault(slot, {})
        if disc not in found:
            more = self.pending.setdefault(slot, self._candidates(slot))
            for mangled, vt, key in more:
                k = mangle.disc(mangled)
                if k not in found:
                    found[k] = Declaration(mangled, vt, key=key)
                    if k == disc:
                        break
        d = found.get(disc)
        if d is None and self._inherited(slot):
            d = self.anywhere().get(disc)
        return d

    def _candidates(self, slot: int) -> Iterator[tuple[str, Vtable | None, str | None]]:
        """The slot's candidates in order: (mangled, its class's vtable, its
        class)."""
        i, lin = slot // self.w, self.lin
        here = [vt for vt in self.vts if i < len(vt.entries)]
        for vt in here:  # each implementation's own name
            if (m := lin.method(vt.entries[i])) is not None:
                yield m.name, self.by_key.get(m.cls), m.cls
        for vt in here:  # an open slot's method, named in its class
            if vt.key is None or not lin.open(vt.entries[i]):
                continue
            for d in self.lin.derived(vt):
                m = lin.method(d.entries[i]) if i < len(d.entries) else None
                if m is not None and (n := m.renamed(vt.key)) is not None:
                    yield n, vt, vt.key
        for vt in here:  # a method named in a base whose vtable the compiler left out: registered, or inherited
            m = lin.method(vt.entries[i])
            for b in (*lin.untabled(vt.key), *lin.inherited(vt)) if m is not None else ():
                if (n := m.renamed(b)) is not None:
                    yield n, None, b
        for vt in here:  # a method named in a base in another image
            m = lin.method(vt.entries[i])
            for b in lin.outside(vt.key) if m is not None else ():
                if (n := m.renamed(b)) is not None:
                    yield n, None, None

    def _inherited(self, slot: int) -> bool:
        """Some class's slot here holds an import or another image's method."""
        got = self.inherits.get(slot)
        if got is None:
            i = slot // self.w
            got = self.inherits[slot] = any(
                i < len(vt.entries) and (self.lin.open(vt.entries[i]) or vt.entries[i].imported is not None)
                for vt in self.vts
            )
        return got

    def anywhere(self) -> dict[int, Declaration]:
        if self._anywhere is None:
            self._anywhere = {}
            if self.lin.regs or self.lin.parents:
                for n in LIBKERN + tuple(i.name for ms in self.lin.imports.values() for i in ms):
                    self._anywhere.setdefault(mangle.disc(n), Declaration(n, None))
        return self._anywhere


def implementations(vts: list[Vtable], lin: Lineage, slot: int, decl: Declaration) -> list[int]:
    """The functions in the database a call to `decl`'s method may reach:
    what the classes that could derive from its class hold at `slot`.
    Without that class's vtable (another image's class, or an abstract one
    whose vtable the compiler left out), the same method in classes its
    registration does not rule out."""
    i = slot // ida.width()
    declared_m = mangle.method(decl.mangled)
    if declared_m is None:
        return []
    heirs = None
    if decl.vtable is None and declared_m.cls in lin.inherited_classes():
        heirs = {vt.start for vt in lin.heirs(declared_m.cls)}  # its derived classes, by their vtables
    out = set()
    for vt in [decl.vtable, *lin.derived(decl.vtable)] if decl.vtable is not None else vts:
        if i >= len(vt.entries) or vt.entries[i].target is None or (m := lin.method(vt.entries[i])) is None:
            continue
        if decl.vtable is None:
            if not lin.same(m, declared_m) or (heirs is not None and vt.start not in heirs):
                continue
            k = vt.key
            if declared_m.cls in lin.regs and k in lin.regs and declared_m.cls not in lin.ancestry(k):
                continue
        out.add(vt.entries[i].target)
    return sorted(out)


def keep(sites: list, decl: dict[int, dict[int, Declaration]]) -> tuple[list, dict[int, int], dict[int, int]]:
    """Of `sites` (through slots of one method), those that may call it.
    At a slot where some site's discriminator names one of its
    declarations, the best attested one named (several: a class shaped
    like a base that is not one) is the method's, and a site with another
    discriminator calls another method. At a slot where none does, the
    method may have been declared in another image, and every site stays.
    Also returns, by slot, how many sites were left out and how many sites
    with a discriminator named none of its declarations."""
    best: dict[int, int] = {}
    unnamed: dict[int, int] = {}
    for s in sites:
        d = decl.get(s.slot, {}).get(s.disc) if s.disc is not None else None
        if d is not None:
            best[s.slot] = max(best.get(s.slot, -1), d.evidence)
        elif s.disc is not None:
            unnamed[s.slot] = unnamed.get(s.slot, 0) + 1
    out, dropped = [], {}
    for s in sites:
        d = decl.get(s.slot, {}).get(s.disc) if s.disc is not None else None
        if s.disc is None or s.slot not in best or (d is not None and d.evidence == best[s.slot]):
            out.append(s)
        else:
            dropped[s.slot] = dropped.get(s.slot, 0) + 1
    return out, dropped, {k: v for k, v in unnamed.items() if k not in best}
