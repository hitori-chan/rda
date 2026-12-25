"""What the C++ analyses find, built once per revision of the database
(hooks.revision: a rename, a new function…) and queried by rda's commands."""

import collections
import hashlib
import json
import os
import time
from dataclasses import astuple, dataclass, field

from .. import hooks, ida, names, paths
from . import classes, lineage, mangle, rtti, sites, sizes, vtables
from .insn import Decoder
from .lineage import Declaration
from .sites import Site
from .vtables import Vtable

MAX_TARGETS = 16
"""A virtual call that may reach more functions (`OSObject::release` in a
kernelcache) is the call of a method in general: listings show it as one
row with the count, and the database gets no references for it (they
would bury every override's)."""


@dataclass(frozen=True)
class Call:
    """A virtual call site, and the method its discriminator names (None:
    no discriminator, or one naming no method known here); `signed`: a
    vtable slot here is signed with its discriminator (Model.signed)."""

    site: Site
    decl: Declaration | None
    signed: bool = False

    @property
    def settled(self) -> bool:
        """Its method is known: named, signed, or a qualified call's."""
        return self.decl is not None or self.signed or self.site.vtable is not None


@dataclass
class Calls:
    """The virtual calls that may reach a function or a method: kept, in
    address order; by slot, how many sites through it were left out
    because their discriminator names another method (`dropped`), and how
    many have a discriminator naming none of the method's declarations
    while none names it (`unnamed`: maybe a method first declared in
    another image)."""

    calls: list[Call] = field(default_factory=list)
    dropped: dict[int, int] = field(default_factory=dict)
    unnamed: dict[int, int] = field(default_factory=dict)
    guessed: bool = False  # the method of a class no vtable here shows, named by someone (lineage.guessed)


class Model:
    def __init__(self):
        t0 = time.monotonic()
        self.decode = Decoder()
        self.vtables: list[Vtable] = vtables.read()
        self.regs = classes.read(self.decode)  # IOKit's OSMetaClass registrations
        self.rtti = rtti.read()
        self.vtables += rtti.vtables_left(self.rtti, {vt.key for vt in self.vtables})
        known = dict(self.regs)  # the class tree: registrations, else RTTI's primary bases
        for key, ti in self.rtti.items():
            if key not in known and ti.bases:
                known[key] = classes.Registration(key, ti.bases[0], None, False)
        self.lin = lineage.Lineage.read(self.vtables, known)
        self._implementations: dict[tuple, tuple[int, ...]] = {}  # targets' memo, this revision's
        w = ida.width()
        self.by_start = {vt.start: vt for vt in self.vtables}
        self.by_class = {vt.cls: vt for vt in self.vtables}
        self.cells: dict[int, tuple[Vtable, int]] = {}
        self.holders: dict[int, set[int]] = collections.defaultdict(set)  # function → slots holding it
        for vt in self.vtables:
            for i, e in enumerate(vt.entries):
                self.cells[e.cell] = (vt, i * w)
                if e.target is not None and not vtables.open_slot(e):
                    self.holders[e.target].add(i * w)
        self._one: dict[int, Site | None] = {}
        self._reaching: tuple[list[Site], dict[int, list[Site]]] | None = None
        self._sizes: dict[str, int] | None = None
        self._signed: tuple[dict[int, int], dict[tuple[int, int], tuple[int, ...]], dict] | None = None
        self.index = lineage.Index(self.vtables, self.lin)
        self.seconds = time.monotonic() - t0

    def size(self, key: str | None, name: str) -> int | None:
        """A class's objects' size: its OSMetaClass registration's, else
        its kalloc_type view's (sizes.py); None when neither says."""
        reg = self.regs.get(key) if key else None
        if reg is not None and reg.size:
            return reg.size
        if self._sizes is None:
            self._sizes = sizes.read()
        return self._sizes.get(name)

    # -- sites and their methods

    @property
    def sites(self) -> list[Site]:
        """Every virtual call site (kept while the code doesn't change)."""
        rev = hooks.code_revision()
        if _sites.get("rev") != rev:
            found = _scan(self.decode)
            by_slot = collections.defaultdict(list)
            for s in found:
                by_slot[s.slot].append(s)
            _sites.update(rev=rev, sites=found, by_call={s.call: s for s in found}, by_slot=by_slot)
        return _sites["sites"]

    def through(self, slots) -> list[Site]:
        """The sites through any of `slots`, in address order."""
        self.sites  # noqa: B018 - builds the tables
        by_slot = _sites["by_slot"]
        return sorted((s for slot in slots for s in by_slot.get(slot, ())), key=lambda s: s.call)

    def site(self, ea: int) -> Site | None:
        """The virtual call at `ea`, if it is one (without scanning them all)."""
        if _sites.get("rev") == hooks.code_revision():
            return _sites["by_call"].get(ea)
        if ea not in self._one:
            self._one[ea] = sites.at(self.decode, ea)
        return self._one[ea]

    def name(self, s: Site) -> Declaration | None:
        """The method the call's discriminator names, among every method's."""
        return self.index.get(s.slot, s.disc) if s.disc is not None else None

    def reached(self, s: Site) -> int | None:
        """What a qualified call reaches: its vtable's function at the slot
        (None: a vtable or a function in another image)."""
        vt = self.by_start.get(s.vtable) if s.vtable is not None else None
        i = s.slot // ida.width()
        if vt is None or i >= len(vt.entries):
            return None
        e = vt.entries[i]
        return e.target if e.target is not None and not ida.foreign(e.target) else None

    def _signing(self) -> tuple[dict[int, int], dict[tuple[int, int], tuple[int, ...]], dict]:
        """The slots' discriminators (vtables.discriminators); by slot and
        discriminator, the functions held there signed with it; by
        function, its slots' discriminators."""
        if self._signed is None:
            discs = vtables.discriminators(self.vtables)
            by: dict[tuple[int, int], set[int]] = collections.defaultdict(set)
            own: dict[int, dict[int, set[int]]] = collections.defaultdict(lambda: collections.defaultdict(set))
            w = ida.width()
            for vt in self.vtables:
                for i, e in enumerate(vt.entries):
                    k = discs.get(e.cell)
                    if k is not None and e.target is not None and not vtables.open_slot(e):
                        by[(i * w, k)].add(e.target)
                        own[e.target][i * w].add(k)
            self._signed = (discs, {key: tuple(sorted(v)) for key, v in by.items()}, own)
        return self._signed

    @property
    def discriminators(self) -> dict[int, int]:
        """Each signed slot's discriminator, by cell."""
        return self._signing()[0]

    def signed(self, s: Site) -> tuple[int, ...] | None:
        """What a call reaches by its discriminator alone: the functions
        held at its slot signed with it (None: no slot here is). A
        stripped method, a template base's (`AGXAcceleratorRing<T>`), one
        template instance's and not its siblings'."""
        if s.vtable is not None or s.disc is None:
            return None
        return self._signing()[1].get((s.slot, s.disc))

    def reach(self, s: Site, d: Declaration | None) -> tuple[list[int], int]:
        """What a call may reach, as a listing shows it: the functions (none
        past MAX_TARGETS), and how many there are."""
        t = self.targets(s, d)
        return (t if len(t) <= MAX_TARGETS else [], len(t))

    def targets(self, s: Site, d: Declaration | None) -> list[int]:
        """The functions here a call may reach: a qualified call its
        vtable's function; a call through a slot signed with its
        discriminator what those slots hold; a call whose method is named
        every implementation of it."""
        if s.vtable is not None:
            r = self.reached(s)
            return [r] if r is not None else []
        if (t := self.signed(s)) is not None:
            return list(t)
        if d is None:
            return []
        # the same for every site of a method through one slot (thousands
        # of `release` calls): read once per revision, not per site
        key = (s.slot, d.mangled, d.vtable.start if d.vtable is not None else None)
        t = self._implementations.get(key)
        if t is None:
            t = self._implementations[key] = tuple(lineage.implementations(self.vtables, self.lin, s.slot, d))
        return list(t)

    def vtable_name(self, start: int) -> str:
        """A qualified call's vtable: `Class::vtable`, else its address."""
        from .. import fmt, names

        vt = self.by_start.get(start)
        if vt is not None:
            return f"{vt.cls}::vtable"
        n = names.qualified(start)
        return n if n and vtables.is_symbol(start) else fmt.addr(start)

    # -- the calls of a function, of a method, through a slot

    def function_calls(self, func: int, only: set[int] | None = None) -> Calls:
        """The virtual calls that may reach `func`: through each slot holding
        it (`only`: these slots), their discriminator the one its slot is
        signed with, else naming its method as first declared; and
        qualified calls reaching it."""
        slots = self.holders.get(func, set())
        if only is not None:
            slots = slots & only
        decl = lineage.declarations(self.vtables, self.lin, func, slots) if slots else {}
        own = self._signing()[2].get(func, {}) if slots else {}
        found = [s for s in self.through(slots) if s.vtable is None]
        out = self._keep([s for s in found if s.slot not in own], decl)
        self._keep_signed(out, [s for s in found if s.slot in own], own, decl)
        out.calls += [Call(s, self._declared(s, decl)) for s in self._qualified().get(func, ())]
        out.calls.sort(key=lambda c: c.site.call)
        return out

    def _qualified(self) -> dict[int, list[Site]]:
        """The qualified calls, by the function each reaches (kept with the
        sites they were read from)."""
        found = self.sites
        if self._reaching is None or self._reaching[0] is not found:
            by: dict[int, list[Site]] = collections.defaultdict(list)
            for s in found:
                if s.vtable is not None and (r := self.reached(s)) is not None:
                    by[r].append(s)
            self._reaching = (found, by)
        return self._reaching[1]

    def declared(self, qualified: str) -> bool:
        """`Class::member` is a virtual method no function is named for."""
        return lineage.named(self.vtables, self.lin, qualified) is not None

    def method_calls(self, qualified: str) -> Calls | None:
        """The virtual calls of the method `Class::member` where no function
        has that name (pure virtual there, inherited, or declared in a class
        whose vtable the compiler left out). For a class the database shows
        no trace of, the calls whose discriminator is that method's
        (lineage.guessed): only those. None: no such method."""
        decl = lineage.named(self.vtables, self.lin, qualified)
        if decl is not None:
            return self._keep([s for s in self.through(decl) if s.vtable is None], decl)
        decl = lineage.guessed(self.vtables, self.lin, qualified)
        if decl is None:
            return None
        out = Calls(guessed=True)
        for s in self.through(decl):
            d = self._declared(s, decl) if s.vtable is None else None
            if d is not None:
                out.calls.append(Call(s, d))
            else:
                out.dropped[s.slot] = out.dropped.get(s.slot, 0) + 1
        return out

    def slot_calls(self, cell: int) -> Calls:
        """The virtual calls through a vtable slot (`Foo::vtable+0x1a0`):
        those that may reach the method its class declares there."""
        vt, slot = self.cells[cell]
        i = slot // ida.width()
        e = vt.entries[i]
        if e.target is not None and not vtables.open_slot(e):
            out = self.function_calls(e.target, {slot})
            out.calls = [c for c in out.calls if c.site.vtable is None or c.site.vtable == vt.start]
            return out
        # pure virtual or another image's: the method as the classes deriving from it hold it
        decl: dict[int, Declaration] = {}
        for d in self.lin.derived(vt):
            m = self.lin.method(d.entries[i]) if i < len(d.entries) else None
            n = m.renamed(vt.key) if m is not None and vt.key is not None else None
            mm = mangle.method(n) if n is not None else None
            if mm is None:
                continue
            for k, c in lineage.candidates(self.vtables, self.lin, mm, i, [vt]).items():
                if k not in decl or decl[k].evidence < c.evidence:
                    decl[k] = c
        sel = [s for s in self.through({slot}) if s.vtable is None or s.vtable == vt.start]
        k = self.discriminators.get(cell)
        if k is not None:  # signed with its method's discriminator, pure virtual too
            out = Calls()
            self._keep_signed(out, sel, {slot: {k}}, {slot: decl})
            return out
        return self._keep(sel, {slot: decl} if decl else {})

    # -- another image's calls

    def keys(self, func: int | None, qualified: str | None = None) -> dict | None:
        """What another image's virtual calls of `func` (or of the method
        `Class::member` where no function has that name) carry, for
        `calls_of` there: at each slot holding it, the discriminators of the
        methods it may have been first declared as; its mangled name; the
        classes in other images its class is or derives from, as far as this
        image knows (None: its class has no registration here, so any; a
        class named but not here is one). None when it isn't a virtual
        method."""
        vts, lin = self.vtables, self.lin
        guessed = False  # a class this image shows no trace of: another image's
        if func is not None:
            slots = self.holders.get(func, set())
            decl = lineage.declarations(vts, lin, func, slots) if slots else {}
            m = mangle.method(names.raw(func))
        else:
            decl = lineage.named(vts, lin, qualified)
            if decl is None:
                decl, guessed = lineage.guessed(vts, lin, qualified), True
            first = next((d for ds in (decl or {}).values() for d in ds.values()), None)
            m = mangle.method(first.mangled) if first is not None else None
        if m is None or not decl:
            return None
        if guessed:
            bases = [m.cls]
        else:
            bases = list(lin.outside(m.cls)) if m.cls in lin.regs else None
        return {
            "method": m.name,
            "class": classes.printed(m.cls),
            "slots": sorted([slot, k, d.mangled] for slot, ds in decl.items() for k, d in ds.items()),
            "bases": bases,
        }

    def calls_of(self, keys: dict) -> tuple[Calls, dict[int, int], dict[str, int]]:
        """The virtual calls here of another image's method (`keys` from
        there): through one of its slots, with the discriminator of one of
        its declarations there, or of the same method as first declared in
        a class of this image its class may derive from (a base the other
        image knows nothing of). Calls with another method's discriminator
        are `dropped`, by slot; those whose discriminator names no method
        either image knows are `unnamed`. Also returns, by slot, how many
        calls have no discriminator (not arm64e: a slot alone doesn't say
        whose method another image's call is), and, by method, how many
        call a method of the same name in a class it can't derive from."""
        theirs: dict[int, dict[int, Declaration]] = collections.defaultdict(dict)
        for slot, k, mangled in keys["slots"]:
            theirs[slot][k] = Declaration(mangled, None)
        want = mangle.method(keys["method"])
        out, plain, alike = Calls(), collections.Counter(), collections.Counter()
        for s in self.through(theirs):
            if s.vtable is not None:
                continue  # qualified: through a vtable of this image's
            if s.disc is None:
                plain[s.slot] += 1
                continue
            d = theirs[s.slot].get(s.disc)
            if d is None and (mine := self.name(s)) is not None:
                mm = mangle.method(mine.mangled)
                if want is None or mm is None or not self.lin.same(mm, want):
                    out.dropped[s.slot] = out.dropped.get(s.slot, 0) + 1
                    continue
                if not self._above(mm.cls, keys["bases"]):
                    alike[mine.method] += 1
                    continue
                d = mine
            if d is None:
                out.unnamed[s.slot] = out.unnamed.get(s.slot, 0) + 1
            else:
                out.calls.append(Call(s, d))
        return out, dict(plain), dict(alike)

    def _above(self, key: str, bases: list[str] | None) -> bool:
        """Class `key` may be one of `bases` (another image's class's bases
        in other images; None: unknown) or a base of one, as far as the
        class tree here shows."""
        if bases is None:
            return True
        for b in bases:
            if key == b:
                return True
            if b in self.lin.regs:  # its bases are known here
                if key in classes.ancestors(self.lin.regs, b):
                    return True
            elif b not in classes.ancestors(self.lin.regs, key):  # not a class deriving from it
                return True
        return False

    def _keep_signed(self, out: Calls, found: list[Site], own: dict, decl: dict[int, dict[int, Declaration]]) -> None:
        """Of `found`, into `out`: the calls whose discriminator is the one
        their slot is signed with (`own`, by slot), and a call without one
        (maybe); the others call another method."""
        for s in found:
            if s.vtable is not None or s.disc is None or s.disc in own[s.slot]:
                out.calls.append(Call(s, self._declared(s, decl), s.vtable is None and s.disc is not None))
            else:
                out.dropped[s.slot] = out.dropped.get(s.slot, 0) + 1

    def _keep(self, found: list[Site], decl: dict[int, dict[int, Declaration]]) -> Calls:
        kept, dropped, unnamed = lineage.keep(found, decl)
        return Calls([Call(s, self._declared(s, decl)) for s in kept], dropped, unnamed)

    @staticmethod
    def _declared(s: Site, decl: dict[int, dict[int, Declaration]]) -> Declaration | None:
        return decl.get(s.slot, {}).get(s.disc) if s.disc is not None else None

    # -- classes

    def metaclasses(self) -> dict[str, int]:
        """A registered class's metaclass vtable (IOKit declares a
        `C::MetaClass` in each class), by class key."""
        out = {}
        for vt in self.vtables:
            outer = vt.key.removesuffix("9MetaClass") if vt.key is not None else None
            if outer is not None and outer != vt.key and outer in self.regs:
                out.setdefault(outer, vt.point)
        return out


_cache: dict = {}
_sites: dict = {}


def _scan(decode) -> list[Site]:
    """The sites, from the cache file when the indirect branches are the
    ones it was made for, by this package (`rda_<hash>`: the analysis that
    found them)."""
    branches = sites.indirect()
    key = hashlib.sha256(json.dumps([__name__.split(".")[0], branches]).encode()).hexdigest()
    path = paths.for_database("sites")
    try:
        with open(path) as f:
            cached = json.load(f)
        if cached.get("key") == key:
            return [Site(*row) for row in cached["sites"]]
    except (OSError, ValueError, TypeError, KeyError):
        pass
    found = sites.find(decode, branches)
    try:
        with open(path + ".tmp", "w") as f:
            json.dump({"key": key, "sites": [astuple(s) for s in found]}, f)
        os.replace(path + ".tmp", path)
    except OSError:
        pass
    return found


def current() -> Model:
    """The model of the database as it is now."""
    rev = hooks.revision()
    m = _cache.get("model")
    if m is None or _cache.get("rev") != rev:
        m = Model()
        _cache.update(model=m, rev=rev)
    return m


def drop() -> None:
    _cache.clear()
    _sites.clear()
