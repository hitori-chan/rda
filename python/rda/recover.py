"""The passes `rda open` runs after IDA's analysis. Each is idempotent; the
database records the version of each pass it ran, so reopening runs only
the ones that are new or changed.

0. Relocations (relocs.py): what IDA leaves of an object file's.
   Chained fixups: a firmware linked with them (`__TEXT,__chain_starts`)
   keeps every pointer as the linker encoded it, which IDA's loader
   leaves; each is written as its target and made an offset, and a target
   in code no function holds gets one.
   BSS: a raw image wrapped in an ELF declares no memory past its bytes;
   what its functions' ADRPs reach just past its end is mapped.
   Code in executable segments IDA classed as data (execs.py): a
   protected Mach-O's functions and import stubs.
1. Calls that never return. A kext calls the kernel at addresses it doesn't
   map, so IDA can't know a panic doesn't return and lets execution flow
   into the jump table after it. Sparse extern segments cover those
   targets; a callee whose call sites are followed by data, a function
   start or a trap (at least 2, and 20 % of its sites) is marked noreturn,
   in the database too; the sites are reanalysed. A function IDA marked
   noreturn that has a way out (a return, a tail jump to code not known
   to stop) is not: IDA marks one whose tail jump lands in another
   image's code, which it has no function for (`B ext_…`). The C
   runtime's `exit` and Go's `gopanic` have a return nothing gets to:
   those are known by name.
2. Functions at the symbols still sitting on code outside any function
   (switch labels `def_`/`jpt_` excluded), and at the PACIBSPs that open
   code no function holds. Then the functions IDA ran
   together: a function holding a call's target past its entry (IDA took
   a branch to code it hadn't made a function yet for a jump of its own,
   and the code between) is made again as the functions its code is
   (`funcs.split`); the passes that read functions run again after it.
   An ELF's or a Windows program's unwind table says where functions
   start and end, and which calls never return.
3. Pointers: every aligned pointer-sized word in data whose value lands in
   a segment becomes an offset, so a vtable slot is a reference to its
   method (`xref to` finds it). Then the functions only such a pointer
   refers to, and those others end with a jump to (uncalled.py).
   Imports: a GOT cell or a vtable slot holding another image's address
   (a thinned kext's) gets one like the calls' (1.), named `ext_…`.
   Calls through a pointer slot (`LDR X16, [X17]; BLRAA X16, X17`, a dyld
   cache's to other images) get a reference to the slot's target and the
   slot its prototype (the stack probe's, by name).
   Read-only data the code writes (XNU's late constants) is `volatile`, so
   Hex-Rays doesn't take the file's value for a constant.
   Wide strings: a UTF-32 string (`U"…"`, and `L"…"` where `wchar_t` has
   32 bits, as on Apple's platforms) IDA made one-character UTF-16
   strings of (`w\0\0\0` reads as "w" and its end) is one UTF-32 string.
4. Virtual calls (cxx/passes.py, as each language's passes: lang): a call whose arm64e discriminator names its
   method becomes a call reference to every implementation it may reach,
   so IDA's cross-references (the GUI's too) and the call graph see it.
5. Vtable types (cxx/passes.py, cxx/types.py): each method's prototype with its `this` a
   pointer to its own class, from its mangled name where IDA has none or
   typed `this` as another class (a kernelcache's); then `Class_vtbl`
   structures linked to their vtables, typed from those prototypes, and
   `__vftable` in each class's structure, so the decompiler prints
   `this->__vftable->bootFirmware(this)` (IDA's own vtable types, from its
   type libraries, stay).
6. Virtual calls' prototypes: a call whose discriminator names its method
   is typed with the method's prototype, so the C passes its arguments;
   so is a call through a vtable the code names (a super call).
   External methods (dispatch.py): a stripped user client's handlers named
   by the table its `externalMethod` hands `dispatchExternalMethod`.
7. Comments: those IDA left (a header's field notes) are recorded, so
   `cmt ls` lists the ones added since.
"""

import array
import bisect
import collections
import functools
import json
import os
import re
import time
import traceback
from typing import NamedTuple

import ida_auto
import ida_bytes
import ida_diskio
import ida_funcs
import ida_gdl
import ida_ida
import ida_idp
import ida_nalt
import ida_name
import ida_netnode
import ida_offset
import ida_segment
import ida_typeinf
import ida_ua
import ida_xref

from . import ctx, hooks, ida, keeper, lang, linux, linuxtypes, origin, variadic, worker
from .registry import command

NODE = "$ rda"
_TRAPS = {"PACIBSP", "BRK", "UDF", "HLT", "ud2", "int3", "hlt", "endbr64", "endbr32"}


def _node() -> ida_netnode.netnode:
    return ida_netnode.netnode(NODE, 0, True)


def _record(d: dict) -> None:
    """In a blob: a hash value holds 1024 bytes, which the stats outgrow."""
    n = _node()
    n.delblob(0, _BLOB)
    n.setblob(json.dumps(d).encode(), 0, _BLOB)


_BLOB = "R"


def _code_segments():
    return [si for si in ida.segments() if ida.is_code_seg(si) and si.get_type() != ida_segment.SEG_XTRN]


def _code_sections() -> list:
    """The segments that hold code alone (`.text.hot`, `.init.text`,
    `__text`): a Mach-O's `__const` and `__cstring` are executable as its
    `__text` is, and so is all of a program without sections, or a raw
    image."""
    if ida_ida.inf_get_filetype() == ida_ida.f_PE:
        return [si for si in _code_segments() if si.get_type() == ida_segment.SEG_CODE]
    return [si for si in _code_segments() if re.search(r"(^|[._])text\b", ida.section(si))]


def _is_branch(insn) -> bool:
    if ida_idp.is_call_insn(insn):
        return True
    return insn.get_canon_mnem() in ("B", "JMP", "jmp")


def _outside_sites():
    """Direct calls and jumps from functions to addresses no segment of the
    image maps (none, or rda's EXTERN_CALLS), by target. Code no function
    holds may be data IDA decoded (a firmware's tables in `__text`, whose
    "branches" land anywhere in the address space)."""
    proc = ida_ida.inf_get_procname()
    if _arm64():
        found = _arm64_branches()
    elif proc == "metapc":
        found = _x86_branches()
    else:
        found = _decoded_branches()
    # rda's own EXTERN_CALLS segments count as outside: a rerun adds what is new
    ranges = sorted((si.start_ea, si.end_ea) for si in ida.segments() if si.get_name() != ida.EXTERN_CALLS)
    starts = [r[0] for r in ranges]
    sites = collections.defaultdict(list)
    for h, t in found:
        if ida.func_start(h) is None:
            continue
        i = bisect.bisect_right(starts, t) - 1
        if i < 0 or not ranges[i][0] <= t < ranges[i][1]:
            sites[t].append(h)
    return sites


def _search(pattern: bytes, mask: bytes):
    from .search import search

    for si in _code_segments():
        yield from search(pattern, mask, si.start_ea, si.end_ea)


_B_BL = bytes(1 if b & 0x7C == 0x14 else 0 for b in range(256))
"""An instruction word's top byte that makes it a B or a BL."""
_READ = 1 << 24


def _arm64_branches():
    """(site, target) of every B and BL in code, found by their encoding:
    each code segment's bytes read at once and every word's top byte
    looked up in C (a kernelcache has millions; a search stopping at each
    took 3 times as long)."""
    for si in _code_segments():
        ea, end = (si.start_ea + 3) & ~3, si.end_ea
        while ea + 4 <= end:
            n = min(_READ, (end - ea) & ~3)
            b = ida_bytes.get_bytes(ea, n) or b""
            top = b[3::4].translate(_B_BL)
            i = top.find(1)
            while i >= 0:
                at = ea + 4 * i
                if ida_bytes.is_code(ida_bytes.get_flags(at)):
                    imm = int.from_bytes(b[4 * i : 4 * i + 4], "little") & 0x3FFFFFF
                    yield at, (at + ((imm - (1 << 26) if imm >> 25 else imm) << 2)) & ((1 << 64) - 1)
                i = top.find(1, i + 1)
            ea += n


def _x86_branches():
    """(site, target) of every `call rel32` and `jmp rel32`."""
    for op in (0xE8, 0xE9):
        for ea in _search(bytes([op]), b"\xff"):
            f = ida_bytes.get_flags(ea)
            if not ida_bytes.is_code(f) or not ida_bytes.is_head(f):
                continue
            rel = int.from_bytes(ida_bytes.get_bytes(ea + 1, 4), "little", signed=True)
            yield ea, (ea + 5 + rel) & ((1 << 64) - 1)


def _decoded_branches():
    insn = ida_ua.insn_t()
    for si in _code_segments():
        for h in ida.heads(si.start_ea, si.end_ea):
            if not ida_bytes.is_code(ida_bytes.get_flags(h)) or not ida_ua.decode_insn(insn, h):
                continue
            if insn.Op1.type in (ida_ua.o_near, ida_ua.o_far) and _is_branch(insn):
                yield h, insn.Op1.addr


_CLUSTER = 1 << 24
"""Targets further apart than this get extern segments of their own."""


def _extern_segments(targets: list[int]) -> int:
    """Sparse extern segments over targets, page-aligned around them: one
    per run of targets in a gap between segments, a run ending where the
    next target is more than _CLUSTER away."""
    segs = sorted((si.start_ea, si.end_ea) for si in ida.segments())
    gaps = (
        [(0, segs[0][0])] + [(a[1], b[0]) for a, b in zip(segs, segs[1:], strict=False)] + [(segs[-1][1], ida.BADADDR)]
    )
    runs = []
    for g0, g1 in gaps:
        ts = [t for t in targets if g0 <= t < g1]
        for t in ts:
            if runs and runs[-1][0] == (g0, g1) and t - runs[-1][2] <= _CLUSTER:
                runs[-1][2] = t
            else:
                runs.append([(g0, g1), t, t])
    made = 0
    for (g0, g1), first, last in runs:
        si = ida_segment.segment_info_t()
        si.start_ea = max(g0, first & ~0xFFF)
        si.end_ea = min(g1, (last + 0x1000) & ~0xFFF)
        si.set_name("EXTERN_CALLS")
        si.set_sclass("XTRN")
        si.set_type(ida_segment.SEG_XTRN)
        si.set_bitness(2 if ida_ida.inf_is_64bit() else 1)
        if ida_segment.add_segment_ex(
            si, ida_segment.ADDSEG_NOSREG | ida_segment.ADDSEG_QUIET | ida_segment.ADDSEG_SPARSE
        ):
            made += 1
    return made


def _stops_after(site: int) -> bool:
    """What follows a call can't be where it returns to: data, a function
    start, a trap or a prologue."""
    nxt = ida_bytes.next_head(site, ida.BADADDR)
    if nxt == ida.BADADDR:
        return True
    if linux.goes_on(nxt):
        return False
    if not ida_bytes.is_code(ida_bytes.get_flags(nxt)):
        return True
    if ida.func_start(nxt) == nxt:
        return True
    insn = ida_ua.insn_t()
    return bool(ida_ua.decode_insn(insn, nxt)) and insn.get_canon_mnem() in _TRAPS


def _never_returns(calls: list[int]) -> bool:
    bad = sum(1 for c in calls if _stops_after(c))
    return bad >= 2 and bad >= 0.2 * len(calls)


def _calls_only(sites: list[int]) -> list[int]:
    insn = ida_ua.insn_t()
    return [s for s in sites if ida_ua.decode_insn(insn, s) and ida_idp.is_call_insn(insn)]


# -- chained fixups a firmware lists in `__TEXT,__chain_starts`

# pointer_format: (stride, a 32-bit image, unauthenticated targets are offsets
# from the image's base, the bit width of `next`) (dyld's fixup-chains.h)
_CHAINS = {
    1: (8, False, False, 11),  # ARM64E
    2: (4, False, False, 12),  # 64
    3: (4, True, False, 5),  # 32
    5: (4, True, False, 6),  # 32_FIRMWARE
    6: (4, False, True, 12),  # 64_OFFSET
    7: (4, False, True, 11),  # ARM64E_KERNEL
    9: (8, False, True, 11),  # ARM64E_USERLAND
    10: (4, False, False, 11),  # ARM64E_FIRMWARE
    12: (8, False, True, 11),  # ARM64E_USERLAND24
}
_ARM64E = {1, 7, 9, 10, 12}


def _chain_starts():
    """The chains a `__chain_starts` section lists (a static image's, as
    `ld -static -fixup_chains` writes: dyld_chained_starts_offsets): its
    pointer format and each chain's first pointer, as offsets from the
    image's base."""
    for si in ida.segments():
        if ida.section(si) != "__chain_starts" or si.end_ea - si.start_ea < 8:
            continue
        fmt = ida_bytes.get_original_dword(si.start_ea)
        n = ida_bytes.get_original_dword(si.start_ea + 4)
        if n > (si.end_ea - si.start_ea - 8) // 4:
            continue
        yield fmt, [ida_bytes.get_original_dword(si.start_ea + 8 + 4 * i) for i in range(n)]


def _fixup(fmt: int, v: int, base: int) -> tuple[int | None, int]:
    """A chained pointer's (target, distance to the next in strides): no
    target for a bind (a static image has no imports)."""
    stride, narrow, offsets, bits = _CHAINS[fmt]
    if narrow:  # 32: target:26 next:5 bind:1; 32_FIRMWARE: target:26 next:6
        nxt = (v >> 26) & ((1 << bits) - 1)
        return (None if fmt == 3 and v >> 31 else v & 0x3FFFFFF), nxt
    nxt = (v >> 51) & ((1 << bits) - 1)
    if fmt in _ARM64E:
        if v >> 62 & 1:  # a bind
            return None, nxt
        if v >> 63:  # authenticated: a 32-bit offset; the signature is the CPU's
            return base + (v & 0xFFFFFFFF), nxt
        t = v & ((1 << 43) - 1)
        high = (v >> 43) & 0xFF
    else:  # 64: target:36 high8:8 reserved:7 next:12 bind:1
        if v >> 63:
            return None, nxt
        t = v & ((1 << 36) - 1)
        high = (v >> 36) & 0xFF
    return ((base + t) if offsets else t) | (high << 56), nxt


def pass_fixups() -> dict:
    """Write each pointer a firmware's chained fixups describe, which IDA's
    loader leaves as the linker's encoded words (macOS 27's DCP firmware:
    every vtable slot), as an offset; and a function at each code target no
    function holds (a method reached only through its vtable)."""
    from . import annot

    base = ida_nalt.get_imagebase()
    fixed = outside = 0
    made = []
    for fmt, starts in _chain_starts():
        if fmt not in _CHAINS:
            continue
        stride, narrow = _CHAINS[fmt][:2]
        size = 4 if narrow else 8
        get = ida_bytes.get_original_dword if narrow else ida_bytes.get_original_qword
        for start in starts:
            ea, seen = base + start, 0
            while ida.loaded(ea) and seen < 1 << 24:
                seen += 1
                t, nxt = _fixup(fmt, get(ea), base)
                if t is not None:
                    if not ida.mapped(t & ((1 << 56) - 1)):
                        outside += 1
                    else:
                        if (ida_bytes.get_dword(ea) if narrow else ida_bytes.get_qword(ea)) != t:
                            (ida_bytes.patch_dword if narrow else ida_bytes.patch_qword)(ea, t)
                        ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, size)
                        (ida_bytes.create_dword if narrow else ida_bytes.create_qword)(ea, size)
                        ida_offset.op_plain_offset(ea, 0, 0)
                        fixed += 1
                        t &= (1 << 56) - 1
                        si = ida.seg(t)
                        if si is not None and si.get_type() == ida_segment.SEG_CODE and ida.func_start(t) is None:
                            made.append(t)
                if not nxt:
                    break
                ea += nxt * stride
    functions = 0
    for t in sorted(set(made)):
        if ida.func_start(t) is not None or annot.removed(t):
            continue
        if ida_bytes.is_code(ida_bytes.get_flags(t)) or ida_ua.create_insn(t):
            functions += bool(ida_funcs.add_func(t))
    ida_auto.auto_wait()
    out = {"fixups": fixed, "fixup_functions": functions}
    if outside:
        out["fixups_outside"] = outside
    return out


# -- memory a raw image's code reaches past its end

_BSS_GAP = 1 << 20
"""Pages further apart than this are no one region: the holes in iBoot's BSS
are 76 KB at most."""
_BSS_SITES = 4
"""ADRPs it takes to call what follows the image memory of its own."""
_LOADER_SEGS = ("abs", ".prgend")
"""What IDA's ELF loader puts right after the image: `abs` holds the file's
absolute symbols at addresses of IDA's choosing, where the BSS is."""
_ADRP = bytes(1 if b & 0x9F == 0x90 else 0 for b in range(256))
"""An instruction word's top byte that makes it an ADRP."""


def _adrp_pages(past: int) -> collections.Counter:
    """The pages at or after `past` that functions' ADRPs reach, no segment
    mapping them, with how many reach each. Only ADRPs IDA paired with
    their low bits, in functions: data decoded as code reaches anywhere."""
    pages = collections.Counter()
    for si in _code_segments():
        ea, end = (si.start_ea + 3) & ~3, si.end_ea
        while ea + 4 <= end:
            n = min(_READ, (end - ea) & ~3)
            b = ida_bytes.get_bytes(ea, n) or b""
            top = b[3::4].translate(_ADRP)
            i = top.find(1)
            while i >= 0:
                at = ea + 4 * i
                w = int.from_bytes(b[4 * i : 4 * i + 4], "little")
                imm = (w >> 29 & 3) | (w >> 5 & 0x7FFFF) << 2
                page = (at & ~0xFFF) + ((imm - (1 << 21) if imm >> 20 else imm) << 12) & ((1 << 64) - 1)
                f = ida_bytes.get_flags(at)
                if page >= past and ida_bytes.is_code(f) and ida_bytes.is_off(f, 1):
                    if ida.seg(page) is None and ida.func_start(at) is not None:
                        pages[page] += 1
                i = top.find(1, i + 1)
            ea += n
    return pages


def pass_bss() -> dict:
    """Map the memory the code reaches just past the image's end, when the
    file declares none (a raw image wrapped in an ELF, `ld -b binary`): one
    run of pages from the end, as far as its functions' ADRPs go. IDA's
    `abs` segment, which it put there, goes: the C named a global of the
    BSS after an absolute symbol (`BYTE2(_binary_x_size)`). A Mach-O
    declares its memory, and a cache's addresses past an image are other
    images'."""
    if not _arm64() or ida.is_cache() or ida_ida.inf_get_filetype() != ida_ida.f_ELF:
        return {}
    from . import fmt

    every = ida.segments()
    loader = [si for si in every if si.get_name() in _LOADER_SEGS]
    image = [si for si in every if si.get_name() not in _LOADER_SEGS and not ida.is_extern(si)]
    if not image or any(si.get_type() == ida_segment.SEG_BSS for si in image):
        return {}
    end = max(si.end_ea for si in image)
    limit = min(
        (si.start_ea for si in every if si.start_ea >= end and si.get_name() not in _LOADER_SEGS), default=ida.BADADDR
    )
    pages = _adrp_pages((end + 0xFFF) & ~0xFFF)
    last, sites = end, 0
    for p in sorted(pages):
        if p >= limit or p - last > _BSS_GAP:
            break
        last, sites = p, sites + pages[p]
    if sites < _BSS_SITES:
        return {}
    stop = min(limit, max([last + 0x1000] + [(si.end_ea + 0xFFF) & ~0xFFF for si in loader]))
    for si in loader:
        ida_segment.del_segm(si.start_ea, ida_segment.SEGMOD_KILL | ida_segment.SEGMOD_SILENT)
    si = ida_segment.segment_info_t()
    si.start_ea, si.end_ea = end, stop
    si.set_name(".bss")
    si.set_sclass("BSS")
    si.set_type(ida_segment.SEG_BSS)
    si.set_bitness(2)
    si.set_perm(ida_segment.SEGPERM_READ | ida_segment.SEGPERM_WRITE)
    if not ida_segment.add_segment_ex(
        si, ida_segment.ADDSEG_NOSREG | ida_segment.ADDSEG_QUIET | ida_segment.ADDSEG_SPARSE
    ):
        return {}
    for c in _code_segments():  # the code's references to it, and the ADRLs IDA merges now
        ida_auto.plan_range(c.start_ea, c.end_ea)
    ida_auto.auto_wait()
    return {"bss_start": fmt.addr(end), "bss_bytes": stop - end, "bss_references": sites}


def pass_noreturn() -> dict:
    imports = _mark(_library_marks())
    sites = _outside_sites()
    unheld = sorted(t for t in sites if ida.seg(t) is None)
    segs = _extern_segments(unheld) if unheld else 0
    marked = []
    insn = ida_ua.insn_t()
    for t, cs in sites.items():
        if not ida_name.get_name(t):
            ida_name.set_name(t, f"ext_{t:x}", ida_name.SN_NOCHECK | ida_name.SN_NOWARN | ida_name.SN_AUTO)
        for c in cs:  # IDA made no reference to an address no segment held
            if ida_ua.decode_insn(insn, c):
                ida_xref.add_cref(c, t, ida_xref.fl_CN if ida_idp.is_call_insn(insn) else ida_xref.fl_JN)
        if _never_returns(_calls_only(cs)):
            ida_nalt.set_noret(t)
            marked.append(t)
    # Functions in the database with the same evidence (a trap's clones)
    for f in list(ida.functions()):
        if ida.is_noret(f):
            continue
        cs = _call_sites(f)
        if len(cs) >= 2 and _never_returns(cs) and (not _elf_import(f) or _never({f}, set())):
            ida_funcs.set_func_flag(f, ida_funcs.FUNC_NORET, True)
            marked.append(f)
            sites[f] = cs
    affected = set()
    for t in marked:
        for c in sites[t]:
            ida_auto.auto_recreate_insn(c)
            if (f := ida.func_start(c)) is not None:
                affected.add(f)
    ida_auto.auto_wait()
    for f in sorted(affected):  # the functions holding the calls: they end there now
        ida_funcs.reanalyze_function_ea(f)
    ida_auto.auto_wait()
    return {
        "extern_segments": segs,
        "extern_targets": len([t for t in sites if ida.func_start(t) != t]),
        "noreturn": len(marked) + imports,
        "returning": _unmark_returning(),
    }


def _library_marks() -> set[int]:
    """The imports whose library declares that they never return, and the
    library's functions IDA lists, that aren't marked."""
    from . import annot

    out = set()
    for si in ida.segments():
        if ida.is_extern(si):
            for f in ida.functions(si.start_ea, si.end_ea):
                if not ida.is_noret(f) and not annot.retyped(f) and _library_noreturn(f):
                    out.add(f)
    return out | {f for f in ida.functions() if not ida.is_noret(f) and _librarys(f) and not annot.retyped(f)}


def _librarys(f: int) -> bool:
    """`f` is a library's function in the program (IDA knows it by its
    code), or one of Go's runtime (by its name), that is known never to
    return: the C runtime's `exit`, or Go's `gopanic`, was compiled
    without that being said, and has a `ret` nothing gets to."""
    from . import annot, golang

    name = ida_name.get_name(f) or ""
    if golang.is_go() and (got := golang.runtime_name(name)):
        return got in golang.STOPS or got in _noreturn_names()
    if not ida.func_flags(f) & ida_funcs.FUNC_LIB:
        return False
    return name.strip("._") in _noreturn_names() or annot.first_name(f) in _noreturn_crcs()


def _elf_import(f: int) -> bool:
    return ida_ida.inf_get_filetype() == ida_ida.f_ELF and ida.is_extern(ida.seg(f))


def _library_noreturn(f: int) -> bool | None:
    """Whether the import `f` never returns: IDA lists its name
    (`noret.cfg`), the Linux kernel's source says so of it, or how IDA's
    type libraries declare it; None: no import, or none says."""
    si = ida.seg(f)
    if si is None or not ida.is_extern(si):
        return None
    name = (ida_name.get_name(f) or "").removeprefix("__imp_").split("@")[0]
    if ida_ida.inf_get_filetype() == ida_ida.f_MACHO:
        name = name.removeprefix("_")
    if name.strip("._") in _noreturn_names() or name in linux.STOPS and linux.is_module():
        return True
    says = _declared_noreturn(name)
    # a library that doesn't say so of `abort` (i386's) says it of none
    return None if says is False and not _declared_noreturn("abort") else says


@functools.cache
def _noreturn_names() -> frozenset[str]:
    """The names IDA marks by itself, without the `_` and `.` around them."""
    path = ida_diskio.getsysfile("noret.cfg", ida_diskio.CFG_SUBDIR)
    if not path:
        return frozenset()
    with open(path, encoding="utf-8", errors="replace") as f:
        return frozenset(name for line in f if (name := line.partition(";")[0].strip().strip("._")))


@functools.cache
def _noreturn_crcs() -> frozenset[int]:
    """Those names as a baseline has them, with the `_` before them too."""
    from .origin import crc

    return frozenset(crc("_" * n + name) for name in _noreturn_names() for n in range(4))


def _declared_noreturn(name: str) -> bool | None:
    """How IDA's type libraries declare `name`; None: they don't have it."""
    got = ida_typeinf.get_named_type(None, name, ida_typeinf.NTF_SYMU) if name else None
    t, ftd = ida_typeinf.tinfo_t(), ida_typeinf.func_type_data_t()
    if not got or not t.deserialize(None, got[1], got[2]) or not t.get_func_details(ftd, ida_typeinf.GTD_NO_ARGLOCS):
        return None
    return bool(ftd.flags & ida_typeinf.FTI_NORET)


def _unmark_returning() -> int:
    """Clear noreturn from the functions with a way out (an import has no
    code to tell by, and a library's are known), and from their prototypes (IDA's guess, or the types
    pass's copy of it, says `__noreturn`); their callers are reanalysed, so
    a caller that only ended at such a call gets its way out in the next
    round."""
    cleared = 0
    for _ in range(8):
        found = [
            f
            for f in ida.functions()
            if ida.is_noret(f)
            and not ida.is_extern(ida.seg(f))
            and not _librarys(f)
            and not _said_noreturn(f)
            and _way_out(f)
        ]
        for f in found:
            _unmark(f)
        cleared += len(found)
        ida_auto.auto_wait()
        if not found:
            break
    return cleared


def _unmark(f: int) -> None:
    ida_funcs.set_func_flag(f, ida_funcs.FUNC_NORET, False)
    _returning_prototype(f)
    for c in _call_sites(f):
        _rejoin(c)
    ida_auto.reanalyze_callers(f, False)


def callers_go_on(functions: set[int]) -> None:
    """Of `functions`, which IDA may have taken for never returning, those
    that have a way out: the callers it ended at a call of one go on there,
    where IDA has cleared the mark by itself too; and then theirs."""
    done: set[int] = set()  # one with no way out yet may get it in a later round
    while functions := functions - done:
        functions = _callers_go_on(functions, done)


def lengthen(ea: int) -> None:
    """The function that ends at `ea` has the code behind it too, as far as
    that goes on from there or from the function, and is in none. Not one a
    person gave its bounds."""
    from . import annot

    f, first = ida.func_start(ea), ida_bytes.get_item_end(ea)
    if f is None or f in annot.functions()[0]:
        return
    behind, at = [], first
    while ida_bytes.is_code(ida_bytes.get_flags(at)) and ida.func_start(at) is None:
        behind.append(at)
        at = ida_bytes.get_item_end(at)
    if not behind:
        return
    todo = [first, *(h for h in behind if any(x.iscode and ida.func_start(x.frm) == f for x in ida.refs_to(h)))]
    free, end = set(behind), first
    while todo:
        at = todo.pop()
        while at in free:
            free.discard(at)
            nxt = ida_bytes.get_item_end(at)
            end = max(end, nxt)
            todo += [x.to for x in ida.refs_from(at) if x.iscode and x.type in (ida_xref.fl_JN, ida_xref.fl_JF)]
            if not ida_bytes.is_flow(ida_bytes.get_flags(nxt)):
                break
            at = nxt
    if ida_funcs.set_func_end(ea, end):
        ida_funcs.reanalyze_function_ea(f)


def _callers_go_on(functions: set[int], done: set[int]) -> set[int]:
    ended, jump = [], []
    for f in sorted(functions):
        if _said_noreturn(f) or not _way_out(f):
            continue
        done.add(f)
        jump += [x.frm for x in ida.refs_to(f) if x.iscode and x.type in (ida_xref.fl_JN, ida_xref.fl_JF)]
        sites = [c for c in _call_sites(f) if ida.func_start(ida_bytes.get_item_end(c)) != ida.func_start(c)]
        if sites or ida.is_noret(f):
            _unmark(f)
            ended += sites
    ida_auto.auto_wait()
    for c in ended:
        if _goes_past(c):
            lengthen(c)
    ida_auto.auto_wait()
    return {f for f in map(ida.func_start, ended + jump) if f is not None}


def _said_noreturn(f: int) -> bool:
    """A person's prototype for `f` says `__noreturn` (`annot.retyped`): it
    stays so."""
    from . import annot

    t = ida_typeinf.tinfo_t()
    ftd = ida_typeinf.func_type_data_t()
    return (
        ida_nalt.is_userti(f)  # not Hex-Rays' guess
        and annot.retyped(f)
        and ida_nalt.get_tinfo(t, f)
        and t.get_func_details(ftd, ida_typeinf.GTD_NO_ARGLOCS)
        and bool(ftd.flags & ida_typeinf.FTI_NORET)
    )


def _rejoin(site: int) -> None:
    """The code after a call IDA took for noreturn, made a function of its
    own (`sub_…`) that nothing calls, jumps to or points at: back in the
    caller, which goes on there. Not a person's, nor to one they gave its
    bounds."""
    from . import annot

    caller = ida_funcs.get_func(site)
    after = ida_bytes.next_head(site, ida.BADADDR)
    if caller is None or after == ida.BADADDR or ida.func_start(after) != after or caller.start_ea == after:
        return
    if not ida_bytes.has_dummy_name(ida_bytes.get_flags(after)):
        return
    for x in ida.refs_to(after, ida_xref.XREF_ALL):
        if not (x.iscode and x.type == ida_xref.fl_F):
            return
    if annot.persons(after) or caller.start_ea in annot.functions()[0]:
        return
    tails = ida.chunks(after)
    ida_funcs.del_func(after)
    for start, end in tails:
        ida_funcs.append_func_tail(caller, start, end)
    ida_funcs.reanalyze_function_ea(caller.start_ea)


_RETS = [w.to_bytes(4, "little") for w in (0xD65F03C0, 0xD65F0BFF, 0xD65F0FFF)]
"""AArch64's RET, RETAA and RETAB."""


def _way_out(f: int) -> bool:
    """`f` has an exit that returns (`_returns`). A return ends a block
    with no way on, so on AArch64 one found by its encoding answers
    without the flow chart (a tenth of the time, on 3,000 of a
    kernelcache's functions)."""
    return linux.returns(f) or (_arm64() and _has_ret(f)) or any(_returns(f, ea) for ea in _exits(f))


def _arm64() -> bool:
    return ida_ida.inf_get_procname() == "ARM" and ida.width() == 8


def _has_ret(f: int) -> bool:
    for s, e in ida.chunks(f):
        b = ida_bytes.get_bytes(s, e - s) or b""
        for p in _RETS:
            i = b.find(p)
            while i >= 0:
                if (s + i) % 4 == 0 and ida_bytes.is_code(ida_bytes.get_flags(s + i)):
                    return True
                i = b.find(p, i + 1)
    return False


def _exits(f: int):
    """The last instruction of each of `f`'s blocks that leads out of it."""
    fn = ida_funcs.get_func(f)
    if fn is None:
        return
    fc = ida_gdl.qflow_chart_t("", fn, ida.BADADDR, ida.BADADDR, ida_gdl.FC_NOEXT | ida_gdl.FC_NOPREDS)
    for i in range(fc.size()):
        if fc.nsucc(i) == 0:
            b = fc[i]
            if b.end_ea > b.start_ea:
                yield ida_bytes.prev_head(b.end_ea, b.start_ea)


def _returns(f: int, ea: int) -> bool:
    """The exit at `ea` returns: a return, a jump out of `f` to code not
    known to stop, a jump through a register that is no switch."""
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea) or ida_idp.is_call_insn(insn) or insn.get_canon_mnem() in _TRAPS:
        return False
    if ida_idp.is_ret_insn(insn):
        return True
    targets = []
    for x in ida.refs_from(ea):
        if x.iscode:
            targets.append(x.to)
    if not targets:
        return ida_idp.is_indirect_jump_insn(insn) and ida_nalt.get_switch_info(ea) is None
    return any(ida.func_start(t) != f and not _stops(t) for t in targets)


def _stops(t: int) -> bool:
    return ida.is_noret(t) if ida.func_start(t) == t else ida_nalt.is_noret(t)


def _returning_prototype(f: int) -> None:
    """`f`'s prototype without `__noreturn`, returning what IDA now
    guesses where it had `void` for it."""
    t = ida_typeinf.tinfo_t()
    ftd = ida_typeinf.func_type_data_t()
    if (
        not ida_nalt.get_tinfo(t, f)
        or not t.get_func_details(ftd, ida_typeinf.GTD_NO_ARGLOCS)
        or not ftd.flags & ida_typeinf.FTI_NORET
    ):
        return
    ftd.flags &= ~ida_typeinf.FTI_NORET
    g = ida_typeinf.tinfo_t()
    gtd = ida_typeinf.func_type_data_t()
    if (
        ftd.rettype.is_void()
        and ida_typeinf.guess_tinfo(g, f) == ida_typeinf.GUESS_FUNC_OK
        and g.get_func_details(gtd, ida_typeinf.GTD_NO_ARGLOCS)
    ):
        ftd.rettype = gtd.rettype
    nt = ida_typeinf.tinfo_t()
    if nt.create_func(ftd):
        ida_typeinf.apply_tinfo(
            f, nt, ida_typeinf.TINFO_DEFINITE if ida_nalt.is_userti(f) else ida_typeinf.TINFO_GUESSED
        )


def _call_sites(f: int) -> list[int]:
    out = []
    insn = ida_ua.insn_t()
    for x in ida.refs_to(f):
        if (
            x.iscode
            and x.type in (ida_xref.fl_CN, ida_xref.fl_CF)
            and ida_ua.decode_insn(insn, x.frm)
            and ida_idp.is_call_insn(insn)
        ):
            out.append(x.frm)
    return out


def pass_symbols() -> dict:
    from . import annot

    made = 0
    # the names once, not once per segment: a dyld shared cache's database
    # names a million selectors
    named = sorted(
        ida_name.get_nlist_ea(i)
        for i in range(ida_name.get_nlist_size())
        if not ida_name.get_nlist_name(i).startswith(("def_", "jpt_"))
    )
    for si in _code_segments():
        starts = sorted(ida.functions(si.start_ea, si.end_ea))
        syms = named[bisect.bisect_left(named, si.start_ea) : bisect.bisect_left(named, si.end_ea)]
        for ea in syms:
            if ida.func_start(ea) is not None or not ida_bytes.is_code(ida_bytes.get_flags(ea)) or annot.removed(ea):
                continue
            if ida_funcs.add_func(ea):
                made += 1
                continue
            i = bisect.bisect_right(starts, ea)
            j = bisect.bisect_right(syms, ea)
            end = min(starts[i] if i < len(starts) else si.end_ea, syms[j] if j < len(syms) else si.end_ea)
            if ida_funcs.add_func(ea, end):
                made += 1
    ida_auto.auto_wait()
    return {"functions_made": made}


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

_PACIBSP = bytes.fromhex("7f2303d5")


def pass_relocs() -> dict:
    from . import relocs

    return relocs.run()


def pass_execs() -> dict:
    from . import execs

    return execs.run()


def pass_prologues() -> dict:
    """A function at each PACIBSP in code no function holds that nothing
    runs into: arm64e code opens a function with it, and IDA's analysis
    leaves some out (iBoot's system call dispatcher, 15 KB). Not in a cache:
    its images' functions are named, and it found none in the ones measured,
    while one made would run four passes again over the whole cache."""
    if not _arm64() or ida.is_cache():
        return {}
    from . import funcs

    found = []
    for si in _code_segments():
        ea, end = (si.start_ea + 3) & ~3, si.end_ea
        while ea + 4 <= end:
            n = min(_READ, (end - ea) & ~3)
            b = ida_bytes.get_bytes(ea, n) or b""
            i = b.find(_PACIBSP)
            while i >= 0:
                f = ida_bytes.get_flags(ea + i)
                if not i & 3 and ida_bytes.is_code(f) and not ida_bytes.is_flow(f) and ida.func_start(ea + i) is None:
                    found.append(ea + i)
                i = b.find(_PACIBSP, i + 1)
            ea += n
    refused = funcs.make(found)
    ida_auto.auto_wait()
    return {"functions_at_prologues": len(found) - len(refused)}


def pass_unwind() -> dict:
    """What the unwind table (ehframe.py) knows and IDA doesn't: where each
    function ends, so IDA doesn't run on into the next; and that each
    address it names is a function, one that only code's or data's pointers
    refer to (911 of libcrypto's 12,222, up to 8 in a small program), or
    that IDA took for a tail, or several's, because functions end with a
    jump to it (18 of libssl's, libcurl's and libstdc++'s 8,000). A part
    the compiler moved out of a function is a tail of that; one nothing
    jumps to (a C++ cleanup) is left a function, or no function has it."""
    if ida.is_cache():
        return {}
    from . import funcs, moved

    table = _unwound()
    if not table:
        return {}
    back = moved.give_back(table, _veneers()) if table[0].sure else 0
    _cut(table)
    made = 0
    for parts in (False, True):  # functions first: IDA gives them the parts they jump to
        found = []
        for r in table:
            f = ida.func_start(r.ea)
            if f == r.ea:
                continue
            if f is not None:
                if not r.moved and any(s == r.ea for s, _ in ida.chunks(f)) and _is_entry(r):
                    found.append(r.ea)
            elif not parts and (r.moved or _awaited(r.ea)):
                continue
            elif (of := _part_of(r)) is not None:
                ida_funcs.append_func_tail(ida_funcs.get_func(of), r.ea, r.end)
            else:
                found.append(r.ea)
        funcs.make(found)
        ida_auto.auto_wait()
        made += sum(1 for ea in found if ida.func_start(ea) == ea)
        if found:
            _cut(table)
    ended = _ended(table)
    if ended:
        _cut(table)
    if table[0].sure:
        moved.whole(table)
    return {"functions_unwound": made, "noreturn_unwound": ended, "parts_moved": back}


class _Record(NamedTuple):
    """What a record of the unwind table describes: from `ea` to `end`.
    `moved`: a part a compiler moved out of its function; `before`: what
    the record before it in the table starts at, unless that ends here;
    `sure`: a Windows table, that says of each whether it is a part, and
    on x64 (`of`) of what."""

    ea: int
    end: int
    moved: bool
    before: int | None = None
    sure: bool = False
    of: int | None = None


def _unwound() -> list[_Record]:
    """What the unwind table describes in the database's code, but the
    linker's stubs (one record for all), by address; and what an object
    file's symbols do."""
    from . import ehframe, relocs

    if table := _windows():
        return table
    every = {}
    for si in ida.segments():
        if ida.section(si) in (".eh_frame", "__eh_frame"):
            b = ida_bytes.get_bytes(si.start_ea, si.end_ea - si.start_ea) or b""
            at = end = None
            for ea, size, moved in ehframe.functions(b, si.start_ea, ida.width(), ida_ida.inf_is_be()):
                next_to = end is not None and end <= ea < end + 64  # over padding
                every[ea] = ea + size, moved, None if next_to else at
                at, end = ea, ea + size
    for ea, end, name in relocs.functions():
        if ea not in every:
            every[ea] = end, ".cold" in name, None  # GCC's part of another
    out = []
    for ea, (end, moved, before) in every.items():
        si = ida.seg(ea)
        if si is not None and ida.is_code_seg(si) and not ida.is_extern(si) and not si.get_name().startswith(".plt"):
            out.append(_Record(_past_padding(ea), end, moved, before))
    return sorted(out)


def _windows() -> list[_Record]:
    """What a Windows program's table describes. Records that one stretch
    of a function's code has are one here."""
    from . import pdata

    base, b, arm = ida_nalt.get_imagebase(), _pdata(), _arm64()
    out = []
    for at, size, part in (pdata.arm64 if arm else pdata.x64)(b, lambda at, n: ida.read(base + at, n) or b""):
        r = _Record(
            base + at,
            base + at + size,
            part not in (None, False),
            sure=True,
            of=None if arm or part is None else base + part,
        )
        last = out[-1] if out else None
        on = ida_bytes.is_flow(ida_bytes.get_flags(r.ea)) if arm else last and r.of in (last.ea, last.of)
        if last and r.moved and last.end == r.ea and on:
            out[-1] = last._replace(end=r.end)
        elif (s := ida.seg(r.ea)) is not None and ida.is_code_seg(s):
            out.append(r)
    return out


def _pdata() -> bytes:
    """A 64-bit Windows program's unwind table."""
    from . import pdata

    if ida_ida.inf_get_filetype() != ida_ida.f_PE or not ida_ida.inf_is_64bit():
        return b""
    at = pdata.place(ida_netnode.netnode("$ PE header").valobj() or b"", _arm64())
    return at and ida.read(ida_nalt.get_imagebase() + at[0], at[1]) or b""


def _veneers() -> list[int]:
    from . import pdata

    return [ida_nalt.get_imagebase() + at for at in pdata.veneers(_pdata())] if _arm64() else []


def _ended(table: list[_Record]) -> int:
    """Mark noreturn the callees of the calls that are the last instruction
    of one of `table`, where IDA goes on after it: a compiler ends a
    function with a call only where that never returns (`log(); trap();`
    ends with the trap). That is one call: only those of which `_never`
    says it of every call."""
    sure = table[0].sure  # Windows: a trap follows, that IDA doesn't go on to
    last_of = _before_trap if sure else _last
    calls = _calls_only([last for r in table if (last := last_of(r)) is not None])
    ends = {r.end for r in table}
    marked: set[int] = set()
    for _ in range(8):  # what only calls those never returns either
        found = _never({t for call in calls if (t := _callee_past(call, sure)) is not None}, ends, sure)
        if not found - marked:
            break
        marked |= found
        _mark(found)
    return len(marked)


def _never(some: set[int], ends: set[int], sure: bool = False) -> set[int]:
    """Those of `some` that no call returns from, as what a compiler wrote
    after each shows (`_no_way_on`): `error(1, …)` ends a function, and
    `error(0, …)` doesn't. In doubt one returns: marked wrongly, it hides
    the code after its calls. `ends`: where records end. `sure`: on Windows
    a trap follows such a call, and it may be the program's (`trace();
    __debugbreak();`, an assertion's): what an import does isn't here to
    see, so only one that is known for it."""
    sites = {}
    for t in some:
        known = _library_noreturn(t)
        if known is False or known is None and sure and ida.is_extern(ida.seg(t)):
            continue
        refs = [
            (x.frm, x.type)
            for s in _with_stubs(t)
            for x in ida.refs_to(s, ida_xref.XREF_NOFLOW)
            if x.iscode and not ((f := ida.func_start(x.frm)) is not None and _is_stub(f))
        ]
        # a compiler makes a jump of a function's last call only when that returns
        if any(how in (ida_xref.fl_JN, ida_xref.fl_JF) for _, how in refs):
            continue
        sites[t] = [frm for frm, _ in refs]
    found = set(sites)
    while out := {t for t in found if not all(_no_way_on(c, ends, found) for c in sites[t])}:
        found -= out
    return found


def _no_way_on(call: int, ends: set[int], never: set[int]) -> bool:
    """What follows the call at `call` shows that it doesn't return: its
    function's end, a trap; or a block something else leads to that ends so
    too, or with a call of one of `never`. A compiler puts what an `if`
    does before such a call behind the function's code, one after the
    other; a block that goes back there, or returns, may be where an `if`
    around the call joins."""
    ea = ida_bytes.get_item_end(call)
    apart = False  # something else than the call leads here
    for _ in range(256):
        if ea in ends or ida.func_start(ea) == ea or not ida_bytes.is_code(ida_bytes.get_flags(ea)):
            return True
        apart = apart or any(True for _ in ida.refs_to(ea, ida_xref.XREF_NOFLOW))
        mnem = ida_ua.ua_mnem(ea)
        if (mnem in _TRAPS or mnem == "int") and not linux.goes_on(ea):
            return True
        if not apart and mnem not in ("nop", "NOP", "xchg"):  # those align what follows
            return False
        refs = [(x.to, x.type) for x in ida.refs_from(ea) if x.iscode]
        if any(how in (ida_xref.fl_CN, ida_xref.fl_CF) and _behind(to) in never for to, how in refs):
            return True
        if not _goes_past(ea):
            return bool(_calls_only([ea]))  # of one IDA knows never returns
        if any(how in (ida_xref.fl_JN, ida_xref.fl_JF) for _, how in refs):
            return False
        ea = ida_bytes.get_item_end(ea)
    return False


def _mark(found: set[int]) -> int:
    """The functions and imports `found` never return: so marked, and the
    linker's stubs to them, their callers analysed again. How many."""
    callers = set()
    for t in set().union(*map(_with_stubs, found)):
        if ida.func_start(t) == t:  # an import too, where IDA made it one
            ida_funcs.set_func_flag(t, ida_funcs.FUNC_NORET, True)
        else:
            ida_nalt.set_noret(t)
        for site in _call_sites(t):
            if _goes_past(site):  # not those IDA has right: a library has thousands
                ida_auto.auto_recreate_insn(site)
                callers.add(ida.func_start(site))
    ida_auto.auto_wait()
    for f in sorted(callers - {None}):
        ida_funcs.reanalyze_function_ea(f)
    ida_auto.auto_wait()
    return len(found)


def _with_stubs(t: int) -> set[int]:
    """`t`, and the linker's stubs that jump to it."""
    # a Windows one reads the import's slot: no code reference
    slot = ida.is_extern(ida.seg(t)) and ida.func_start(t) is None
    from_ = {ida.func_start(x.frm) for x in ida.refs_to(t, ida_xref.XREF_NOFLOW) if x.iscode or slot}
    return {t} | {s for s in from_ - {None} if _is_stub(s)}


def _is_stub(f: int) -> bool:
    """A linker's: IDA calls a function a thunk too that a compiler ended
    with a jump at once (`void f(void) { g(); }`). A Windows one is among the
    code: `jmp [g]` where a compiler writes `rex.w jmp [g]` on x64, and a jump
    through X16 on ARM64."""
    if not ida.is_thunk(f):
        return False
    if ida_ida.inf_get_filetype() != ida_ida.f_PE:
        return ida.section(ida.seg(f)).startswith((".plt", "__stubs"))
    b = ida.read(f, 12) or b""
    return b[8:] == b"\x00\x02\x1f\xd6" if _arm64() else b[:2] == b"\xff\x25" and ida.width() == 8


def _cut(table: list[_Record]) -> None:
    """End each function where its record ends, when that goes nowhere on,
    or with a call: that one doesn't return, whatever others do. IDA keeps
    the padding after it, or runs on into the next function, and keeps a
    function that follows one jumping to it. Not where the function jumps
    to what follows: a part of it with no record, or one with its own that
    is no function (`_is_entry`). Nor one a person gave its end."""
    from . import annot

    for r, after in zip(table, [*table[1:], None], strict=True):
        last, end = _last(r), r.end
        f = None if last is None else ida.func_start(last)
        if f is None or f in annot.functions()[0] or _goes_past(last) and not _calls_only([last]):
            continue
        stop = next(e for s, e in ida.chunks(f) if s <= last < e)
        to = stop if after is None else after.ea
        if stop <= end or stop > to and (after.moved or _jumps_to(f, to) and not _is_entry(after)):
            continue
        h = end
        while h < min(stop, to) and not _jumps_to(f, h):
            h = ida_bytes.get_item_end(h)
        if h >= min(stop, to):
            ida_funcs.set_func_end(last, end)


def _jumps_to(f: int, ea: int) -> bool:
    """A jump of `f` leads to `ea`."""
    return any(x.iscode and ida.func_start(x.frm) == f for x in ida.refs_to(ea, ida_xref.XREF_NOFLOW))


def _goes_past(ea: int) -> bool:
    """IDA goes on from the instruction at `ea` to the next."""
    return ida_bytes.is_flow(ida_bytes.get_flags(ida_bytes.get_item_end(ea)))


def _callee_past(call: int, last: bool = False) -> int | None:
    """What the call at `call` calls, past a stub, where IDA goes on after
    it (`last`: or it is a function's last) and the callee has no way out."""
    if not last and not _goes_past(call):
        return None
    to = [x.to for x in ida.refs_from(call) if x.iscode and x.type in (ida_xref.fl_CN, ida_xref.fl_CF)]
    if len(to) != 1:
        return None
    t = _behind(to[0])
    here = ida.func_start(t) == t and not ida.is_extern(ida.seg(t))
    return None if here and _way_out(t) or last and _stops(t) else t


def _behind(t: int) -> int:
    """What the linker's stub at `t` jumps to (`.f`: the import `f`), else `t`."""
    if ida.func_start(t) != t or not _is_stub(t):
        return t
    to = ida_funcs.calc_thunk_func_target(ida_funcs.get_func(t))
    to = to[0] if isinstance(to, (tuple, list)) else to
    return t if to == ida.BADADDR else to


def _last(r: _Record) -> int | None:
    """The last instruction of what `r` describes."""
    at = ida_bytes.prev_head(r.end, r.ea)
    if at == ida.BADADDR or not ida_bytes.is_code(ida_bytes.get_flags(at)) or ida_bytes.get_item_end(at) != r.end:
        return None
    return at


def _before_trap(r: _Record) -> int | None:
    """The last instruction of `r` but the trap a Windows compiler puts after
    a call that never returns: `int3`, on ARM64 `BRK #0xF000` (Clang's is
    the `BRK #1` of any trap, and says nothing)."""
    trap = b"\x00\x00\x3e\xd4" if _arm64() else b"\xcc"
    at = r.end
    while (at := ida_bytes.prev_head(at, r.ea)) != ida.BADADDR:
        b = ida.read(at, min(ida_bytes.get_item_end(at), r.end) - at) or b""
        if b.replace(trap, b""):
            return at if ida_bytes.is_code(ida_bytes.get_flags(at)) else None
    return None


def _past_padding(ea: int) -> int:
    """The function an unwind record at `ea` is of: glibc starts some at the
    `nop` before their function, for a debugger that looks up a return
    address less one. Not past a `nop` something refers to, or one where
    functions start (16 bytes): a kernel's, kept there to be patched."""
    from . import funcs

    if ea % 16 == 0 or ida.func_start(ea) == ea or next(ida.refs_to(ea, ida_xref.XREF_NOFLOW), None) is not None:
        return ea
    at = ea
    while at % 16 and at - ea < 16:
        fl = ida_bytes.get_flags(at)
        if not ida_bytes.is_align(fl) and not (ida_bytes.is_code(fl) and funcs.padding([at])):
            return ea
        at = ida_bytes.get_item_end(at)
    return at if at % 16 == 0 else ea


def _pointed(ea: int) -> bool:
    """A pointer in data refers to `ea`."""
    return any(not ida_bytes.is_code(ida_bytes.get_flags(x.frm)) for x in ida.refs_to(ea, ida_xref.XREF_DATA))


def _is_entry(r: _Record) -> bool:
    """A function starts at `r`: a call or a pointer in data refers to it,
    or a function jumps to it that it is no moved part of (`_part_of`)."""
    by = _jumpers(r.ea)
    return by is not None and (_pointed(r.ea) or by == {CALL} or bool(by) and _part_of(r) is None)


def _part_of(r: _Record) -> int | None:
    """The function `r` is a part of, moved elsewhere: its jumps alone lead
    there, and its record is the one before. (Such a record starts with a
    frame, `moved`, but where the function had none yet.)"""
    if r.of is not None:
        return ida.func_start(r.of)
    by = _jumpers(r.ea)
    if by is None or not r.sure and _pointed(r.ea) or len(by) != 1 or by == {CALL}:
        return None
    f = next(iter(by))
    if r.sure:
        return f if r.moved else None
    return f if r.before is not None and ida.func_start(r.before) == f else None


CALL = -1


def _awaited(ea: int) -> bool:
    """Code no function holds yet jumps to `ea`."""
    return any(
        x.iscode and x.type in (ida_xref.fl_JN, ida_xref.fl_JF) and ida.func_start(x.frm) is None
        for x in ida.refs_to(ea, ida_xref.XREF_NOFLOW)
    )


def _jumpers(ea: int) -> set[int] | None:
    """The functions jumping to `ea`; {CALL}: it is called; None: a
    `switch` goes there."""
    out = set()
    for x in ida.refs_to(ea, ida_xref.XREF_NOFLOW):
        if x.iscode and x.type in (ida_xref.fl_CN, ida_xref.fl_CF):
            return {CALL}
        if x.iscode and ida_nalt.get_switch_info(x.frm) is not None:
            return None
        if x.iscode and (f := ida.func_start(x.frm)) is not None:
            out.add(f)
    return out


def pass_uncalled() -> dict:
    """The functions no call says of where they are (uncalled.py). Not in a
    cache, whose images' functions are named."""
    if ida.is_cache() or not (_arm64() or ida_idp.ph_get_id() == ida_idp.PLFM_386):
        return {}
    from . import annot, funcs, uncalled

    records = uncalled.Records([(r.ea, r.end) for r in _unwound()])
    parts = uncalled.shared(_arm64_branches() if _arm64() else _x86_branches(), records)
    parts = [(ea, end) for ea, end in parts if ida.func_start(ea) not in annot.functions()[0]]
    for ea, _ in parts:
        c = ida_funcs.get_fchunk(ea)
        if c.start_ea != ea:  # right behind one that jumps to it
            f = ida.func_start(ea)
            ida_funcs.set_func_end(c.start_ea, uncalled.before(c.start_ea, ea))
            ida_funcs.reanalyze_function_ea(f)
    refused = funcs.make([ea for ea, _ in parts])
    ida_auto.auto_wait()
    made = [ea for ea, _ in parts if ea not in refused]
    alone = True
    for _ in range(16):  # one may end with a jump to another, no function yet
        found, waits = uncalled.pointed(_code_sections(), records, alone)
        found = [(ea, end) for ea, end in found if not annot.removed(ea)]
        for ea, end in found:
            if not all(ida_bytes.is_code(ida_bytes.get_flags(h)) for h in ida.heads(ea, end)):
                ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, end - ea)
        refused = funcs.make([ea for ea, _ in found])
        ida_auto.auto_wait()
        made += (new := [ea for ea, _ in found if ea not in refused])
        if not new and not (alone and waits):
            break
        alone = alone and bool(new)
    return {"functions_uncalled": len(made)}


def pass_split() -> dict:
    """The functions IDA ran together (`funcs.inside`, calls only: a
    public symbol inside a function may be a second entry), each made
    again as the functions its code is (`funcs.split`), but for one a
    person gave its bounds, or whose C they worked on."""
    from . import annot, fmt, funcs

    held = [f for f in ida.functions() if not ida.foreign(f) and funcs.inside(f, symbols=False)]
    held = [f for f in held if not annot.persons(f, kept=True)]
    split, made, refused = 0, 0, []
    for f in held:
        h = funcs.inside(f, symbols=False) if ida.func_start(f) == f else []
        if not h:  # a piece of one split before
            continue
        split += 1
        ok, no = funcs.split(f, h)
        made += len(ok)
        refused += no  # code no function holds (`fn gaps`)
    out = {"functions_split": split, "functions_made_of_them": made}
    if refused:
        out["functions_refused"] = [fmt.addr(ea) for ea in refused[:8]]
    return out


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


def pass_pointers() -> dict:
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


def pass_strings() -> dict:
    """A UTF-32 string IDA's analysis made one UTF-16 string a character:
    `w\0\0\0` reads as UTF-16 "w" and its terminator. Three such strings
    in a row or more, nothing referring to any but the first, and a 32-bit
    zero after them: one UTF-32 string again (`str ls`, `find str` and the
    C see its text)."""
    from .syms import string_heads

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


def pass_slots() -> dict:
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
    from .search import search

    slots: dict[int, list[int]] = {}
    for si in _code_segments():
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
        from .decomp import forget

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


def pass_imports() -> dict:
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
    from .cxx import vtables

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
    segs = _extern_segments(unheld) if unheld else 0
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


def pass_rodata() -> dict:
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
        if _way_out(f) and not _said_noreturn(f):
            if ida.is_noret(f):
                ida_funcs.set_func_flag(f, ida_funcs.FUNC_NORET, False)
            if ida_nalt.is_userti(f):
                _returning_prototype(f)
            else:
                ida_nalt.del_tinfo(f)
    if marked:
        from .decomp import forget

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


def pass_dispatch() -> dict:
    from . import dispatch, systables

    return {**dispatch.run(), **systables.run()}


def pass_comments() -> dict:
    """The comments IDA's loader and analysis left (an ELF header's field
    notes): `cmt ls` shows the ones added since."""
    from .edit import loader_comments

    found = loader_comments(record=True)
    return {"comments_from_ida": found}


PASSES = [  # rda's own: name, version, what it does (progress), the pass; the languages' come before dispatch
    ("relocs", 2, "an object file's relocations", pass_relocs),  # 2: no patch written over
    # linux 3: the name `split` took from the return thunk; 4: what a warning's message asks for;
    # 5: functions with a variable number of arguments have a pass of their own
    ("linux", 5, "Linux's static keys and warnings", linux.run),
    ("fixups", 1, "chained fixups", pass_fixups),
    ("bss", 1, "memory past the image", pass_bss),
    ("execs", 1, "code in segments classed as data", pass_execs),
    (
        "noreturn",
        9,
        "calls that never return",
        pass_noreturn,
    ),  # 2: references to other images' code; 3: tail jumps to them return; 4: from functions only;
    # 5: AArch64's B and BL read in bulk, a return found by its encoding (the same);
    # 6: an import is as its library declares it; 9: a Linux module's, by name
    ("symbols", 1, "functions at symbols", pass_symbols),
    ("prologues", 1, "functions at prologues", pass_prologues),
    (
        "unwind",
        4,
        "functions of the unwind table",
        pass_unwind,
    ),  # 2: calls that end one; tails; no moved parts; 3: Windows'; 4: an object file's symbols
    # split 2: a thunk with `endbr64` made whole; 3: not where IDA guesses that a call goes
    ("split", 3, "functions IDA ran together", pass_split),
    ("variadic", 1, "functions with a variable number of arguments", variadic.run),
    ("btf", 1, "a Linux kernel's types", linuxtypes.run),
    # pointers 2: not in a kernelcache's headers and strings; 3: a dyld cache's; 4: read in bulk (the same)
    ("pointers", 4, "pointers", pass_pointers),
    ("uncalled", 1, "functions nothing calls", pass_uncalled),
    ("imports", 1, "other images' addresses", pass_imports),
    ("slots", 1, "calls through pointer slots", pass_slots),
    ("rodata", 2, "read-only data the code writes", pass_rodata),  # 2: a return found by its encoding (the same)
    ("strings", 1, "wide strings", pass_strings),
    # dispatch 3: the older IOExternalMethodDispatch; 4: a kernel's system calls, traps and MIG routines;
    # 5: their names searched in C strings alone (the same)
    ("dispatch", 5, "dispatch tables' names", pass_dispatch),
    ("comments", 1, "IDA's comments", pass_comments),
]

CHANGES = {  # what each of rda's own passes changes of what commands answer (rda.READS)
    "relocs": {"functions", "code", "refs", "c", "bytes", "segments"},
    "linux": {"functions", "code", "refs", "c"},
    "fixups": {"functions", "code", "refs", "c", "bytes"},
    "bss": {"functions", "code", "refs", "c", "bytes", "segments"},
    "execs": {"functions", "code", "refs", "c", "segments"},
    "noreturn": {"functions", "code", "refs", "c", "segments"},  # EXTERN_CALLS
    "symbols": {"functions", "code", "refs", "c"},
    "prologues": {"functions", "code", "refs", "c"},
    "unwind": {"functions", "code", "refs", "c"},
    "split": {"functions", "code", "refs", "c"},
    "variadic": {"functions", "c"},
    "btf": {"functions", "types", "refs", "c"},
    "pointers": {"refs", "c"},
    "uncalled": {"functions", "code", "refs", "c"},
    "imports": {"refs", "c", "segments"},
    "slots": {"refs", "functions", "c"},
    "rodata": {"c"},
    "strings": {"strings", "refs", "c"},
    "dispatch": {"functions", "code", "refs", "c"},
    "comments": {"code", "c"},
}


def passes() -> list:
    """Every pass in the order they run: rda's own (PASSES), each
    language's (lang.passes) before dispatch, which names their methods."""
    out = []
    for p in PASSES:
        if p[0] == "dispatch":
            out += [lp[:4] for lp in lang.passes()]
        out.append(p)
    return out


SHOWN = (
    "functions_split",
    "relocations",
    "static_keys",
    "warnings",
    "variadic",
    "btf_types",
    "btf_prototypes",
    "fixups",
    "bss_bytes",
    "segments_classed",
)  # what of rda's own passes' stats `rda open` prints


def shown(stats: dict | None) -> list[list]:
    """What `rda open` prints of the passes' stats, in order, each found:
    the functions they added, then rda's own (SHOWN) and each language's
    (`shown`)."""
    if not stats:
        return []
    out = []
    added = stats.get("functions", 0) - stats.get("functions_before", 0)
    if "functions" in stats and added > 0:
        out.append(["functions_added", added])
    keys = [*SHOWN, *(k for la in lang.languages() for k in la.shown)]
    return out + [[k, stats[k]] for k in keys if isinstance(stats.get(k), int) and stats[k] > 0]


def changes() -> dict:
    """What each pass changes of what commands answer: rda's own (CHANGES)
    and the languages'."""
    return {**CHANGES, **{lp[0]: lp[4] for lp in lang.passes()}}


def drain(over) -> bool:
    """Run what IDA's analysis queued since the database was analysed (a
    write's reanalysis, the decompiler's, `rda py`'s) until `over()`: in a
    process without a GUI nothing else runs it, and every answer after it
    would wait on it. False while some is left to run. A GUI runs its own;
    a database whose first analysis goes on (an `rda open` out of time) is
    left to ida-nexus, which goes on with it: its answers say so. A
    script's runs in any database (`origin.by_script`)."""
    from .decomp import gui

    if ida_auto.auto_is_ok() or gui() or not (recorded().get("passes") or origin.by_script()):
        return True
    was = ida_auto.enable_auto(True)
    try:
        with hooks.analysis():
            while ida_auto.auto_make_step(0, ida.BADADDR):
                if over():
                    break
    finally:
        ida_auto.enable_auto(was)
    return ida_auto.auto_is_ok()


def recorded() -> dict:
    """What the database records: `{passes: {name: version}, stats}`."""
    b = _node().getblob(0, _BLOB)
    try:
        return json.loads(b) if b else {}
    except ValueError:
        return {}


def due(force: bool = False) -> list[str]:
    """The passes to run: new or changed ones (all with `force`; none when
    `rda open --no-recover` made the database)."""
    rec = recorded()
    if rec.get("declined") and not force:
        return []
    done = rec.get("passes", {})
    every = passes()
    todo = {name for name, version, *_ in every if force or done.get(name) != version}
    todo |= {name for name, f in rec.get("failed", {}).items() if f["by"] != _ME}
    if done:  # analysed: a language's passes only where it is (a new rda's, on every database there is)
        todo -= lang.absent()
    if "fixups" in todo and done and any(starts for _, starts in _chain_starts()):
        todo |= set(_AFTER_FIXUPS)  # they read the vtables the fixups write
    return [name for name, *_ in every if name in todo]


_ME = __name__.split(".")[0]  # this rda's package


def _failed(name: str, title: str, e: Exception) -> dict:
    """A pass that raised costs its own finds, not the analysis or the
    other passes: the note, and what the database records. This rda
    doesn't run it again by itself (it would fail again), another does."""
    at = traceback.extract_tb(e.__traceback__)[-1]
    why = f"{type(e).__name__}: {e} ({os.path.basename(at.filename)}:{at.lineno})"
    ctx.note(
        f"the recovery pass {name} ({title}) stopped on an error, so what it finds is missing here: {why}; "
        "`rda open --recover` runs it again, as a newer rda does by itself"
        + ("\n" + "".join(traceback.format_exception(e)) if ctx.current().verbose else "")
    )
    return {"why": why, "by": _ME}


_AFTER_FIXUPS = ("pointers", "virtual", "types", "calls")
"""The passes that ran on a database's encoded pointers, before `fixups`."""

_AFTER_UNCALLED = ("slots", "virtual", "types", "calls")
_AFTER_SPLIT = ("variadic", *_AFTER_UNCALLED)
"""The passes that read the functions a `split` made again: a method in
one IDA ran into another had no function, no prototype, no `this`."""

_AGAIN = {
    "relocs": ("relocations", ("noreturn", "symbols", "unwind", "split", "pointers", *_AFTER_SPLIT)),
    "linux": ("linux_ways", ("noreturn", "unwind", "split", *_AFTER_SPLIT)),
    "bss": ("bss_bytes", ("pointers", *_AFTER_SPLIT)),
    "execs": ("segments_classed", ("noreturn", "symbols", "prologues", "unwind", "split", "pointers", *_AFTER_SPLIT)),
    "prologues": ("functions_at_prologues", _AFTER_SPLIT),
    "unwind": ("functions_unwound", _AFTER_SPLIT),
    "split": ("functions_split", _AFTER_SPLIT),
    "uncalled": ("functions_uncalled", _AFTER_UNCALLED),
}
"""What a pass that found something (its stat) makes run again on a database
that ran the others before: `bss` maps memory words in data may point at,
and IDA's analysis of the code again makes functions; `execs` makes a
program's functions, which the others never read."""


def forget() -> None:
    """Images were loaded into a copy of a database that ran the passes,
    maybe: all of them are to run."""
    _record({})


ENDED: set[int] = set()
"""The background processes that ran the passes to their end (`final`)."""

_said: list[str] = []
_told = [False]  # nothing is left to tell


def tell_later(notes: list[str], ended: bool) -> None:
    """What the passes said in a background process (their command was
    stopped): kept in the database once they ended, for the next command
    that prints notes (`untold`)."""
    _said.extend(notes)
    if ended and _said:
        rec = recorded()
        _record({**rec, "untold": [*rec.get("untold", []), *_said]})
        _said.clear()
        _told[0] = False


def untold() -> list[str]:
    """`tell_later`'s notes, once."""
    if _told[0]:
        return []
    _told[0] = True
    rec = recorded()
    if said := rec.pop("untold", []):
        keeper.changed()
        _record(rec)
    return said


@command("recover")
def recover(args: dict) -> dict:
    """One pass per call (`step`: its index in the due list): returns
    `continue` until done. `waited`: the background process the CLI
    waited for, which was to run the same."""
    if args.get("waited") in ENDED:
        return {"data": {"recovered": recorded().get("stats", {}), "ended": True}}
    if args.get("final"):  # after IDA's last analysis: a kernelcache's types methods late
        from . import annot

        try:
            done = lang.final()
            if annot.is_running() and (table := _windows()):  # that analysis ended some at a call again
                from . import moved

                moved.whole(table)
        except Exception as e:  # noqa: BLE001 - as a pass's
            _failed("final", "types IDA gave late", e)
            done = {}
        annot.settle()  # what `rda export` compares with
        return {"data": done}
    if args.get("decline"):  # `rda open --no-recover`: plain IDA, and no reminders
        from . import annot

        if not recorded().get("passes"):
            _record({"passes": {}, "declined": True})
        ida_auto.auto_wait()
        annot.settle()
        return {"data": {"recovered": {}, "declined": True}}
    todo = args.get("todo")
    if todo is None:
        todo = due(bool(args.get("force")))
        if kernel := args.get("btf"):
            linuxtypes.name_kernel(kernel["path"], kernel.get("crc"))
            todo = [name for name, *_ in passes() if name in {*todo, "btf"}]
        if not todo:
            return {"data": {"recovered": recorded().get("stats", {}), "skipped": True}}
    step = int(args.get("step") or 0)
    stats = dict(args.get("stats") or {})
    from . import annot

    if step == 0:
        stats["functions_before"] = ida_funcs.get_func_qty()
    annot.before_passes()
    t0 = time.monotonic()
    every = passes()
    each = {name: (version, title, fn) for name, version, title, fn in every}
    worker.doing(f"the recovery pass {todo[step]}")
    ida_auto.auto_wait()  # IDA's analysis first (a kernelcache's types its methods late)
    failed = dict(args.get("failed") or {})
    try:
        stats.update(each[todo[step]][2]())
    except Exception as e:  # noqa: BLE001 - one item a pass can't take is not the database's end
        failed[todo[step]] = _failed(todo[step], each[todo[step]][1], e)
    ida_auto.auto_wait()  # what the pass queued
    stat, again = _AGAIN.get(todo[step], (None, ()))
    if stats.get(stat):
        order = [name for name, *_ in every]
        todo = sorted(set(todo) | set(again), key=order.index)
    worker.doing(None)
    took = time.monotonic() - t0
    stats["seconds"] = round(stats.get("seconds", 0) + took, 2)
    stats.setdefault("pass_seconds", {})[todo[step]] = round(took, 2)
    if step + 1 < len(todo):
        go_on = {"todo": todo, "step": step + 1, "stats": stats, "failed": failed}
        return {"continue": go_on, "progress": each[todo[step + 1]][1]}
    stats["functions"] = ida_funcs.get_func_qty()
    rec = recorded()
    done = dict(rec.get("passes", {}))
    done.update({name: each[name][0] for name in todo})
    merged = {**rec.get("stats", {}), **stats}
    merged["pass_seconds"] = {**rec.get("stats", {}).get("pass_seconds", {}), **stats["pass_seconds"]}  # a rerun's few
    if "functions_before" in rec.get("stats", {}):  # before the first passes, not this rerun
        merged["functions_before"] = rec["stats"]["functions_before"]
    failed = {**{k: v for k, v in rec.get("failed", {}).items() if k not in todo}, **failed}
    left = {"declined": True} if rec.get("declined") and len(todo) < len(every) else {}  # `--btf` alone: still so
    _record({"passes": done, "stats": merged, **({"failed": failed} if failed else {}), **left})
    return {"data": {"recovered": stats, "passes": todo}}
