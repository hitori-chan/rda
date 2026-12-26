"""Pointers in data, and what they lead to.

- `run`: every aligned pointer-sized word in data whose value lands in a
  segment becomes an offset, so a vtable slot is a reference to its method
  (`xref to` finds it).
- `imports`: a GOT cell or a vtable slot holding another image's address (a
  thinned kext's) gets an extern segment like the calls', and the name `ext_…`.
- `slots`: a call through a pointer slot (`LDR X16, [X17]; BLRAA X16, X17`, a
  dyld cache's to other images) gets a reference to the slot's target, and the
  slot its prototype (the stack probe's, by name).
- `rodata`: read-only data the code writes (XNU's late constants) is
  `volatile`, so Hex-Rays doesn't take the file's value for a constant.
- `strings`: a UTF-32 string (`U"…"`, and `L"…"` where `wchar_t` has 32 bits,
  as on Apple's platforms) that IDA made one-character UTF-16 strings of
  (`w\0\0\0` reads as "w" and its end) is one UTF-32 string."""

import array
import bisect
import re

import ida_auto
import ida_bytes
import ida_funcs
import ida_ida
import ida_nalt
import ida_name
import ida_offset
import ida_segment
import ida_typeinf
import ida_ua
import ida_xref

from .. import ida
from . import flow, memory, noreturn

_SKIP_SEGS = (
    "HEADER",
    "__cstring",
    "__os_log",
    "__LINKEDIT",
    ".rodata.str",
    ".eh_frame",
    ".gcc_except_table",
    # a dyld shared cache's header, and libobjc's tables of every selector
    # and class in the cache (124 MB in macOS 27's)
    "DYLD_CACHE_HEADER",
    "__OBJC_RO",
    "__OBJC_RW",
)


_WORDS = 1 << 20
"""Bytes of data the pointers pass reads at a time."""


def _pointers(start: int, end: int, w: int):
    """The aligned words in [start, end) that hold an address in the
    database (ida.loaded, ida.word, ida.mapped), read in bulk: most data
    holds none, and a kernelcache's is millions of words, three calls into
    IDA each."""
    spans = sorted((si.start_ea, si.end_ea, si.get_name() == ida.EXTERN_CALLS) for si in ida.segments())
    if not spans:
        return
    lo, hi = spans[0][0], spans[-1][1]
    starts = [s for s, _, _ in spans]
    big = ida_ida.inf_is_be()
    for at in range(start, end, _WORDS):
        n = min(_WORDS, end - at)
        got = ida_bytes.get_bytes_and_mask(at, n)
        if got is None or len(got[0]) != n:  # unreadable here: word by word
            for x in range(at, at + n, w):
                if ida.loaded(x) and (v := ida.word(x)) and ida.mapped(v):
                    yield x
            continue
        b, mask = got
        words = array.array("Q" if w == 8 else "I", b)
        if big:
            words.byteswap()
        for k, v in enumerate(words):
            if not v or not lo <= v < hi:
                continue
            i = bisect.bisect_right(starts, v) - 1
            if i < 0 or v >= spans[i][1]:
                continue
            if spans[i][2] and not ida_bytes.has_name(ida_bytes.get_flags(v)):
                continue  # in EXTERN_CALLS, only a call target is mapped
            o = k * w
            if mask[o >> 3] >> (o & 7) & 1:  # the word's first byte is loaded
                yield at + o


def run() -> dict:
    w = ida.width()
    made = 0
    for si in ida.segments():
        if (
            ida.is_code_seg(si)
            or si.get_type() in (ida_segment.SEG_XTRN, ida_segment.SEG_BSS)
            or si.get_sclass() in ("XTRN", "CODE", "BSS")
        ):
            continue
        if ida.section(si).startswith(_SKIP_SEGS) or si.get_name().endswith(".__LINKEDIT"):
            continue  # `….26.dyldreadonly.__LINKEDIT`: a dyld shared cache's, no image's
        start = (si.start_ea + w - 1) & ~(w - 1)
        end = start + max(0, si.end_ea - start) // w * w  # past the last whole word
        for x in _pointers(start, end, w):
            fl = ida_bytes.get_flags(x)
            if ida_bytes.is_off0(fl):
                continue
            head = ida_bytes.get_item_head(x)
            if not (
                ida_bytes.is_unknown(fl)
                or (
                    head == x
                    and ida_bytes.get_item_size(x) == w
                    and not ida_bytes.is_strlit(fl)
                    and not ida_bytes.is_struct(fl)
                )
            ):
                continue
            ida_bytes.del_items(x, ida_bytes.DELIT_SIMPLE, w)
            ok = (
                ida_bytes.create_qword(x, 8) if w == 8 else ida_bytes.create_dword(x, 4)
            ) and ida_offset.op_plain_offset(x, 0, 0)
            made += bool(ok)
    ida_auto.auto_wait()
    return {"pointers": made}


_GOTS = ("__got", "__auth_got")


def strings() -> dict:
    """A UTF-32 string IDA's analysis made one UTF-16 string a character:
    `w\0\0\0` reads as UTF-16 "w" and its terminator. Three such strings
    in a row or more, nothing referring to any but the first, and a 32-bit
    zero after them: one UTF-32 string again (`str ls`, `find str` and the
    C see its text)."""
    from ..syms import string_heads

    be = ida_ida.inf_is_be()
    run: list[int] = []
    made = 0

    def one(h: int) -> bool:
        """A one-character UTF-16 string that is a UTF-32 character (of the
        basic plane: its UTF-16 unit, then a zero one)."""
        st = ida_nalt.get_str_type(h)
        if ida_bytes.get_item_size(h) != 4 or st is None or st & ida_nalt.STRWIDTH_MASK != ida_nalt.STRWIDTH_2B:
            return False
        b = ida.read(h, 4)
        return bool(b) and 0 < int.from_bytes(b, "big" if be else "little") < 0x10000

    def close() -> None:
        nonlocal made
        if len(run) >= 3 and all(not _has_ref(h) for h in run[1:]) and ida.read(run[-1] + 4, 4) == b"\0" * 4:
            n = 4 * len(run) + 4
            ida_bytes.del_items(run[0], ida_bytes.DELIT_SIMPLE, n)
            if ida_bytes.create_strlit(run[0], n, ida_nalt.STRTYPE_C_32):
                made += 1
        run.clear()

    for h in string_heads():
        if one(h) and (not run or h == run[-1] + 4):
            run.append(h)
            continue
        close()
        if one(h):
            run.append(h)
    close()
    return {"utf32_strings": made}


def _has_ref(ea: int) -> bool:
    """Anything refers to `ea`."""
    x = ida_xref.xrefblk_t()
    return bool(x.first_to(ea, ida_xref.XREF_NOFLOW))


# A call through a register: BLRAA/BLRAB Xn, Xm; BLRAAZ/BLRABZ Xn; BLR Xn
_REG_CALLS = ((0xD73F0800, 0xFFFFF800), (0xD63F081F, 0xFFFFF81F), (0xD63F0000, 0xFFFFFC1F))


_CHKSTK = "void __usercall __spoils<X16,X17> chkstk(unsigned __int64 size@<X9>);"


_CHKSTK_NAMES = ("__chkstk_darwin", "thread_chkstk_darwin")


def _slot_held(name: str) -> str:
    """The symbol a slot's name says it holds: a cache's
    `_thread_chkstk_darwin_ptr_0`, `_swift_retain$lazyAuthGOT_IA_ad_0`."""
    return re.sub(r"_ptr(?:_\d+)?$", "", name.split("$", 1)[0])


def _slot_base(name: str) -> str:
    return _slot_held(name).lstrip("_")


def slots() -> dict:
    """Calls through a pointer slot: the slot's address in X17 (ADRP/ADD),
    `LDR X16, [X17]`, then `BLRAA X16, X17`, the slot's address the
    modifier, as clang calls through an address-diversified pointer (a dyld
    cache's code calls other images' `___chkstk_darwin` so). IDA gives the
    call no reference, and Hex-Rays no prototype: it reads the stack probe
    as returning a value and spoiling the arguments, and the function
    calling it loses its own. Each such call gets a call reference to the
    slot's target where something maps it, and the slot the target's
    prototype: the stack probe's (its size in X9, spoiling X16 and X17
    alone) by the slot's or the target's name, else the target's own; a
    slot a user typed as a function pointer with parameters stays."""
    if ida_ida.inf_get_procname() != "ARM" or ida.width() != 8:
        return {"slot_calls": 0}
    from ..search import search

    slots: dict[int, list[int]] = {}
    for si in flow.code_segments():
        for pat, mask in _REG_CALLS:
            for ea in search(pat.to_bytes(4, "little"), mask.to_bytes(4, "little"), si.start_ea, si.end_ea):
                if ea % 4 or ida_bytes.get_item_head(ea) != ea or not ida_bytes.is_code(ida_bytes.get_flags(ea)):
                    continue
                slot = _slot_loaded(ea)
                if slot is not None:
                    slots.setdefault(slot, []).append(ea)
    chk = ida_typeinf.tinfo_t()
    ida_typeinf.parse_decl(chk, None, _CHKSTK, ida_typeinf.PT_SIL)
    refs = typed = named = 0
    for slot, sites in slots.items():
        t = ida.word(slot)
        mapped = ida.seg(t) is not None
        for c in sites:
            if mapped and ida_xref.add_cref(c, t, ida_xref.fl_CN):
                refs += 1
        held = _slot_held(ida_name.get_name(slot) or "")
        if (
            mapped
            and held
            and (ida_name.get_name(t) or "").startswith("ext_")
            and ida_name.get_name_ea(ida.BADADDR, held) == ida.BADADDR
        ):
            ida_name.set_name(t, held, ida_name.SN_NOWARN)  # the imports pass's `ext_…`: the name the slot says
            named += 1
        names = {held.lstrip("_")}
        if mapped:
            names.add(_slot_base(ida_name.get_name(t) or ""))
        proto = None
        if names & set(_CHKSTK_NAMES):
            proto = chk
            if mapped:  # Hex-Rays takes a call reference's target's type over the slot's
                ida_typeinf.apply_tinfo(t, chk, ida_typeinf.TINFO_DEFINITE)
        elif mapped:
            own = ida_typeinf.tinfo_t()
            if ida_nalt.get_tinfo(own, t) and own.is_func():
                proto = own
        if proto is None or _typed_by_hand(slot):
            continue
        p = ida_typeinf.tinfo_t()
        p.create_ptr(proto)
        if ida_typeinf.apply_tinfo(slot, p, ida_typeinf.TINFO_DEFINITE):
            typed += 1
    if typed:
        from ..decomp import forget

        forget()
    return {
        "slot_calls": sum(map(len, slots.values())),
        "slot_call_refs": refs,
        "slots_typed": typed,
        "slot_targets_named": named,
    }


def _slot_loaded(call: int) -> int | None:
    """The slot the instruction before `call` loads its register from (`LDR
    X16, [X17]`, IDA knowing X17's value), when it is data."""
    insn, prev = ida_ua.insn_t(), ida_ua.insn_t()
    p = ida_bytes.prev_head(call, 0)
    if not ida_ua.decode_insn(insn, call) or p == ida.BADADDR or not ida_ua.decode_insn(prev, p):
        return None
    if prev.get_canon_mnem() != "LDR" or prev.Op1.reg != insn.Op1.reg:
        return None
    for x in ida.refs_from(p, ida_xref.XREF_DATA):
        if x.type == ida_xref.dr_R and not ida_bytes.is_code(ida_bytes.get_flags(x.to)):
            return x.to
    return None


def _typed_by_hand(slot: int) -> bool:
    """A slot typed as a pointer to a function taking parameters (the
    loader's own `__int64 (*)(void)` is a guess)."""
    t = ida_typeinf.tinfo_t()
    if not ida_nalt.get_tinfo(t, slot) or not t.is_funcptr():
        return False
    f = t.get_pointed_object()
    return f.get_nargs() > 0


def imports() -> dict:
    """The addresses in other images a GOT cell or a vtable slot holds: a
    kext thinned out of a kernelcache reaches the kernel through stubs
    (`ADRL x17, cell; LDR x16, [x17]; BRAA x16, x17`) whose cells the
    thinning rebased, and its vtables keep the kernel's methods its classes
    inherit. Each is in an EXTERN_CALLS segment, named `ext_…` (`sym copy`
    names them), and its cell is an offset to it. A cell whose value is in
    another terabyte of the address space holds no such address. A
    cache's database has none: its GOTs point into the images it didn't
    load, which `kc`/`dsc` name (a dyld cache's map them by the
    hundred thousand)."""
    from ..cxx import vtables

    if ida.is_cache():
        return {"import_targets": 0}
    w = ida.width()
    cells = []
    for si in ida.segments():
        if ida.section(si) in _GOTS:
            cells.extend(range(si.start_ea, si.end_ea - w + 1, w))
    for vt in vtables.read():
        cells.extend(e.cell for e in vt.entries if e.target is not None)
    found = {}
    for c in cells:
        t = ida.word(c)
        if t and t >> 40 == c >> 40 and (ida.seg(t) is None or ida.seg(t).get_name() == ida.EXTERN_CALLS):
            found.setdefault(t, []).append(c)
    unheld = sorted(t for t in found if ida.seg(t) is None)
    segs = memory.extern_segments(unheld) if unheld else 0
    for t, cs in found.items():
        if not ida_name.get_name(t):
            ida_name.set_name(t, f"ext_{t:x}", ida_name.SN_NOCHECK | ida_name.SN_NOWARN | ida_name.SN_AUTO)
        for c in cs:
            if not ida_bytes.is_off0(ida_bytes.get_flags(c)):
                ida_bytes.del_items(c, ida_bytes.DELIT_SIMPLE, w)
                (ida_bytes.create_qword(c, 8) if w == 8 else ida_bytes.create_dword(c, 4))
                ida_offset.op_plain_offset(c, 0, 0)
    ida_auto.auto_wait()
    return {"import_targets": len(found), "import_segments": segs}


def rodata() -> dict:
    """A value in read-only data that code writes is no constant: XNU
    writes its `SECURITY_READ_ONLY_LATE` variables at boot, then locks
    them. Hex-Rays reads such a value as the file has it and drops the
    code it decides is unreachable (arm_init_cpu's whole second half, after
    a panic a 0xFFFFFFFF made certain); typed `volatile`, it is read."""
    marked, readers = 0, set()
    for si in ida.segments():
        if (
            ida.is_code_seg(si)
            or ida.is_extern(si)
            or si.get_type() == ida_segment.SEG_BSS
            or si.get_perm() & ida_segment.SEGPERM_WRITE
            or not si.get_perm()
        ):
            continue
        for ea in _written(si.start_ea, si.end_ea):
            if _volatile(ea):
                marked += 1
                readers.update(_readers(ea))
    for f in readers:  # a decompile before took the value, and saved what it guessed of them
        if noreturn.way_out(f) and not noreturn.said(f):
            if ida.is_noret(f):
                ida_funcs.set_func_flag(f, ida_funcs.FUNC_NORET, False)
            if ida_nalt.is_userti(f):
                noreturn.returning_prototype(f)
            else:
                ida_nalt.del_tinfo(f)
    if marked:
        from ..decomp import forget

        forget()
    return {"volatile": marked}


def _readers(ea: int) -> set[int]:
    """The functions reading `ea`."""
    out = set()
    for x in ida.refs_to(ea, ida_xref.XREF_DATA):
        if x.type == ida_xref.dr_R and (f := ida.func_start(x.frm)) is not None:
            out.add(f)
    return out


def _written(start: int, end: int):
    """The items in [start, end) an instruction writes."""
    x = ida_xref.xrefblk_t()
    for h in ida.heads(start, end):
        ok = x.first_to(h, ida_xref.XREF_DATA)
        while ok:
            if x.type == ida_xref.dr_W:
                yield h
                break
            ok = x.next_to()


_SIZED = {1: ida_typeinf.BT_INT8, 2: ida_typeinf.BT_INT16, 4: ida_typeinf.BT_INT32, 8: ida_typeinf.BT_INT64}


def _volatile(ea: int) -> bool:
    """Type the scalar at `ea` `volatile`: its type, else an unsigned
    integer of its size (a pointer if it is an offset)."""
    f = ida_bytes.get_flags(ea)
    size = ida_bytes.get_item_size(ea)
    if size not in _SIZED or ida_bytes.is_strlit(f) or ida_bytes.is_struct(f):
        return False
    t = ida_typeinf.tinfo_t()
    if not ida_nalt.get_tinfo(t, ea) or t.get_size() != size:
        t = ida_typeinf.tinfo_t(_SIZED[size] | ida_typeinf.BTMT_UNSIGNED)
        if ida_bytes.is_off0(f):
            t.create_ptr(ida_typeinf.tinfo_t(ida_typeinf.BT_VOID))
    if t.is_volatile():
        return False
    t.set_volatile()
    return bool(ida_typeinf.apply_tinfo(ea, t, ida_typeinf.TINFO_DEFINITE))
