"""`xref to STRUCT.member`: the decompiled C's reads and writes of one
member of a structure (a class's field map pays off here).

IDA records no reference to a member, and decompiling every function takes
minutes, so only the functions that could touch it are read: those with an
instruction whose displacement or immediate is the member's offset
(`[X19,#0x550]`, `add x8, x0, #0x550`), and those taking a pointer to the
structure (its methods). Each is decompiled once while its C stays
(slices of a quarter second, a progress line), and the rows are those of
`fn mem` naming the member, or a member of it (`box.w.half.hi` for
`box.w`)."""

import re

import ida_nalt
import ida_typeinf

from . import codeindex, ctx, err, fmt, ida, names
from .decomp import OfC, decompile
from .refs import THROUGH, table

_FIELD = re.compile(r"^(?P<struct>[^\s.][^.]*)\.(?P<member>[A-Za-z_]\w*)$")
_GAP = re.compile(r"^gap[0-9A-Fa-f]+$")  # IDA's filler between members
_rows = OfC()  # function entry → its fn mem rows


def parse(t: str):
    """(structure name, member name, byte offset) when `t` names a
    structure's member: `AGXAccelerator.fw`."""
    m = _FIELD.match(t.strip())
    if m is None:
        return None
    st = ida_typeinf.tinfo_t()
    if not st.get_named_type(None, m["struct"]) or not (st.is_struct() or st.is_union()):
        return None
    from .ltypes import member_named

    found = member_named(st, m["member"]) if st.is_struct() else None
    if found is not None:  # its own or a base's (`struct D : B`): B's, as the C's accesses name it
        owner, at = found
        return st.get_type_name(), m["member"], at // 8, owner or st.get_type_name()
    udm = ida_typeinf.udm_t()
    udm.name = m["member"]
    if st.find_udm(udm, ida_typeinf.STRMEM_NAME) < 0:
        from .ltypes import member_names

        named = list(dict.fromkeys(x for x in member_names(st) if not _GAP.match(x)))
        gap = re.fullmatch(r"field_([0-9A-Fa-f]+)", m["member"])  # IDA's name for what is at an offset
        at = f"0x{int(gap[1], 16):x}" if gap else "OFFSET"
        raise err.not_found(
            f"{m['struct']} has no member {m['member']}"
            + (f" (its members: {', '.join(named)[:300]})" if named else ": it has no members yet"),
            f"`rda type field {fmt.word(m['struct'])} {at} NAME TYPE` names the one there",
        )
    return st.get_type_name(), udm.name, udm.offset // 8, st.get_type_name()


_INSIDE = 512  # offsets in a member that is a structure or an array, looked for


def _offsets(t: ida_typeinf.tinfo_t, base: int, out: set[int]) -> set[int]:
    """The offsets an access to a member of type `t` at `base` may have: its
    own, its members', its elements'."""
    out.add(base)
    if len(out) >= _INSIDE:
        return out
    if t.is_array():
        el = t.get_array_element()
        for i in range(max(1, t.get_array_nelems())):
            if len(out) >= _INSIDE:
                break
            _offsets(el, base + i * el.get_size(), out)
    elif t.is_struct() or t.is_union():
        udt = ida_typeinf.udt_type_data_t()
        if t.get_udt_details(udt):
            for m in udt:
                _offsets(m.type, base + m.offset // 8, out)
    return out


def _candidates(struct: str, owner: str, member: str, offset: int, image: str | None, sps: list) -> list[int]:
    """The functions that may touch the member: those using an offset it
    covers, and those taking a pointer to the structure."""
    st, udm = ida_typeinf.tinfo_t(), ida_typeinf.udm_t()
    udm.name = member
    at = {offset}
    if st.get_named_type(None, owner) and st.find_udm(udm, ida_typeinf.STRMEM_NAME) >= 0:
        at = _offsets(udm.type, offset, set())
        if len(at) >= _INSIDE:
            ctx.note(
                f"{struct}.{member} is large: accesses past its first {_INSIDE} members and elements may be missing"
            )
    found = set()
    for sp in sps:
        for off in at - {0}:
            for ea, kind, *_ in sp.operands.find(off, 8):
                f = ida.func_start(ea)
                if f is not None and kind != "case":  # a case value is no member's offset
                    found.add(f)
    takes = re.compile(rf"\b{re.escape(struct)}\s*\*")
    for f in ida.functions(image=image):
        if (si := ida.seg(f)) is not None and ida.is_extern(si):
            continue  # an import: no code here
        t = ida_typeinf.tinfo_t()
        if ida_nalt.get_tinfo(t, f) and takes.search(str(t)):
            found.add(f)
    return sorted(found)


def _refs(f: int) -> list[dict]:
    got = _rows.get(f)
    if got is None:
        try:
            got = _rows[f] = table(decompile(f), through=True)
        except err.Err as e:
            got = []
            _rows.failed(f, got, e)
    return got


def xref_to(spec, args: dict) -> dict:
    struct, member, offset, owner = spec  # owner: the structure declaring it (a base's member is its)
    cands = args.get("field_cands")
    if not _rows.current(cands is not None):
        cands = None  # another command's write meanwhile: from the start
    if cands is None:
        # the operands, indexed first (slice by slice), say which functions may
        sps = codeindex.spans("operands", args.get("image"), keep=bool(args.get("indexing")))
        going = codeindex.build(sps, "operands")
        if going is not None:
            return {"continue": {"indexing": True}, "progress": going}
        cands = _candidates(struct, owner, member, offset, args.get("image"), sps)  # -f 'image = X': its code only
    c = ctx.current()
    for f in cands:
        if f in _rows:
            continue
        if c.over():
            done = sum(1 for g in cands if g in _rows)
            return {
                "continue": {"field_cands": cands},
                "progress": f"decompiling the functions that may touch {struct}.{member}: {done} of {len(cands)}",
            }
        _refs(f)
    _rows.note_failed(cands)
    want = f"{owner}.{member}"
    rows = []
    for f in cands:
        for r in _refs(f):
            field = r.get("field") or ""
            # its members' too: `w.half` of it, or those of the structures an array of them holds
            at = [field, *r.get(THROUGH, ())]
            if any(x == want or x.startswith(want + ".") for x in at) and r.get("address"):
                ea = int(r["address"], 16)
                rows.append(
                    fmt.row(
                        {
                            "from": r["address"],
                            "image": ida.image(ea),
                            "function": names.qualified(f),
                            "loc": names.loc(ea),
                            "kind": "write" if r.get("kind") == "store" else "read",
                            "field": field if field != want else None,  # a member of it: which
                            "element": r.get("element"),
                            "line": r.get("line"),
                            "expr": r.get("expr"),
                            "value": r.get("value"),
                        }
                    )
                )
    if apart := sum("element" in r for r in rows):
        ctx.note(
            f"{apart} of these {'is' if apart == 1 else 'are'} not at the pointer but `element`s away: in an array, "
            f"or in a structure around it (container_of), where the member isn't {member}"
        )
    if not offset:
        ctx.note(
            f"{struct}.{member} is at offset 0: only functions taking a {struct} * were read "
            "(no instruction offset singles out the others)"
        )
    rows.sort(key=lambda r: r["from"])
    return fmt.rows(rows, args, field="loc")
