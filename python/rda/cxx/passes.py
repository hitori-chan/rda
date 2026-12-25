"""C++'s recovery passes, and the language object rda's commands ask
(lang): the virtual calls' references, the vtable types, the virtual
calls' prototypes."""

import ida_auto
import ida_xref

from .. import ida, lang
from . import types
from .model import current


def pass_virtual() -> dict:
    m = current()
    named = qualified = signed = added = taken = wide = 0
    for site in m.sites:
        d = m.name(site)
        held = m.signed(site)
        named += d is not None
        qualified += site.vtable is not None
        signed += d is None and held is not None
        targets, n = m.reach(site, d)
        wide += n > len(targets)
        if not targets:
            continue
        flow = (ida_xref.fl_JN if site.jump else ida_xref.fl_CN) | ida_xref.XREF_USER
        have, ours = set(), []
        for x in ida.refs_from(site.call, ida_xref.XREF_CODE):
            have.add(x.to)
            if x.user and held is not None and site.slot in m.holders.get(x.to, ()):
                ours.append(x.to)  # an implementation this pass named before the signatures settled it
        for t in targets:
            if t not in have and ida_xref.add_cref(site.call, t, flow):
                added += 1
        for t in ours:
            if t not in held:
                ida_xref.del_cref(site.call, t, False)  # True only when it deletes `t`'s code too
                taken += 1
    return {
        "virtual_calls": len(m.sites),
        "virtual_named": named,
        "virtual_signed": signed,
        "virtual_qualified": qualified,
        "virtual_xrefs": added,
        "virtual_xrefs_taken": taken,
        "virtual_wide": wide,
    }


def pass_types() -> dict:
    m = current()
    fixed = types.fix_this(m)  # first: the vtable types are made from the prototypes
    named = types.from_names(m)
    made = kept = 0
    refused = []
    mine = types.made()
    try:
        for vt in m.vtables:
            what = types.apply(m, vt, mine)
            if what.startswith(types.REFUSED):
                refused.append(f"{vt.cls}: {what.removeprefix(types.REFUSED)}")
            if what.startswith("kept"):
                kept += 1
            else:
                made += 1
        sized = types.size_abstract(m, mine)
        defined = types.define(m, mine)
        derived = types.derive(m, mine)
    finally:
        types.remember(mine)  # an error halfway: the types made are rda's all the same
    from ..decomp import forget

    forget()
    return {
        "vtable_types": made,
        "vtable_types_kept": kept,
        **({"vtable_types_refused": refused[:20]} if refused else {}),
        "class_types_sized": sized,
        "class_types_made": defined,
        "class_types_derived": derived,
        "this_fixed": fixed,
        "prototypes_from_names": named,
    }


def pass_calls() -> dict:
    typed = types.call_types(current())
    if typed:
        from ..decomp import forget

        forget()
    return {"virtual_calls_typed": typed}


class Cxx(lang.Language):
    """C++: its passes. Its class model (`current()`) is rda's own: the
    virtual calls `xref to`, `cg` and `dis` follow."""

    name = "cxx"
    shown = ("virtual_calls", "virtual_named")
    # virtual 2: slot offsets from registers; 3: bases without vtables; 4: a method whose parameters
    # name its class (`EPS_`) is its base's; 5: the vtables IDA 9.5 names (`Class::vtable`). types 2:
    # sized; 3: abstract too; 4: kalloc_type; 5: `this` everywhere; 6: as virtual 4; 7: prototypes
    # from the names IDA could not read; 8: as virtual 5; 9: a class's structure derives from its base's.
    # virtual 6: a vtable pointer read in a pair (`ldp`); 7: a call reaches the slots signed with its
    # discriminator (arm64e), named or not. calls 3: the return type of what those slots hold; 4: a
    # call no name settles typed by what they hold. virtual 8, types 10, calls 5: Microsoft's classes; the
    # slots of a class with virtual bases, and of a 32-bit one with several, where they are. virtual 9,
    # types 12, calls 6: std's classes, and those with an enumeration's value among their arguments.
    # virtual 10, types 13, calls 7: Thumb's methods, and the classes of one name
    passes = (
        ("virtual", 10, "virtual calls", pass_virtual, {"refs"}),
        # prototypes: `this`; 11: a vtable found by its typeinfo alone
        ("types", 13, "vtable types", pass_types, {"functions", "c", "types"}),
        ("calls", 7, "virtual calls' prototypes", pass_calls, {"c"}),  # 2: through a vtable the code names too
    )

    def final(self) -> dict:
        """A kernelcache's types' methods, typed late: `this` again."""
        from ..recover import recorded

        fixed = 0
        if "types" in recorded().get("passes", {}):
            m = current()
            fixed = types.fix_this(m) + types.from_names(m)
            ida_auto.auto_wait()  # what the new types queued: the database is left idle
            if fixed:
                from ..decomp import forget

                forget()
        return {"this_fixed": fixed}


language = Cxx()
