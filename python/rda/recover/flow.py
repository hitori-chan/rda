"""How code goes on: its branches and calls, read in bulk, what jumps to an
address, and the linker's stubs between. What the passes share."""

import bisect
import collections
import re

import ida_bytes
import ida_funcs
import ida_ida
import ida_idp
import ida_nalt
import ida_segment
import ida_ua
import ida_xref

from .. import ida

TRAPS = {"PACIBSP", "BRK", "UDF", "HLT", "ud2", "int3", "hlt", "endbr64", "endbr32"}


def code_segments():
    return [si for si in ida.segments() if ida.is_code_seg(si) and si.get_type() != ida_segment.SEG_XTRN]


def code_sections() -> list:
    """The segments that hold code alone (`.text.hot`, `.init.text`,
    `__text`): a Mach-O's `__const` and `__cstring` are executable as its
    `__text` is, and so is all of a program without sections, or a raw
    image."""
    if ida_ida.inf_get_filetype() == ida_ida.f_PE:
        return [si for si in code_segments() if si.get_type() == ida_segment.SEG_CODE]
    return [si for si in code_segments() if re.search(r"(^|[._])text\b", ida.section(si))]


def _is_branch(insn) -> bool:
    if ida_idp.is_call_insn(insn):
        return True
    return insn.get_canon_mnem() in ("B", "JMP", "jmp")


def _search(pattern: bytes, mask: bytes):
    from ..search import search

    for si in code_segments():
        yield from search(pattern, mask, si.start_ea, si.end_ea)


_B_BL = bytes(1 if b & 0x7C == 0x14 else 0 for b in range(256))
"""An instruction word's top byte that makes it a B or a BL."""


READ = 1 << 24


def arm64_branches():
    """(site, target) of every B and BL in code, found by their encoding:
    each code segment's bytes read at once and every word's top byte
    looked up in C (a kernelcache has millions; a search stopping at each
    took 3 times as long)."""
    for si in code_segments():
        ea, end = (si.start_ea + 3) & ~3, si.end_ea
        while ea + 4 <= end:
            n = min(READ, (end - ea) & ~3)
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


def x86_branches():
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
    for si in code_segments():
        for h in ida.heads(si.start_ea, si.end_ea):
            if not ida_bytes.is_code(ida_bytes.get_flags(h)) or not ida_ua.decode_insn(insn, h):
                continue
            if insn.Op1.type in (ida_ua.o_near, ida_ua.o_far) and _is_branch(insn):
                yield h, insn.Op1.addr


def outside_sites():
    """Direct calls and jumps from functions to addresses no segment of the
    image maps (none, or rda's EXTERN_CALLS), by target. Code no function
    holds may be data IDA decoded (a firmware's tables in `__text`, whose
    "branches" land anywhere in the address space)."""
    proc = ida_ida.inf_get_procname()
    if arm64():
        found = arm64_branches()
    elif proc == "metapc":
        found = x86_branches()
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


def calls_only(sites: list[int]) -> list[int]:
    insn = ida_ua.insn_t()
    return [s for s in sites if ida_ua.decode_insn(insn, s) and ida_idp.is_call_insn(insn)]


def call_sites(f: int) -> list[int]:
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


def arm64() -> bool:
    return ida_ida.inf_get_procname() == "ARM" and ida.width() == 8


def goes_past(ea: int) -> bool:
    """IDA goes on from the instruction at `ea` to the next."""
    return ida_bytes.is_flow(ida_bytes.get_flags(ida_bytes.get_item_end(ea)))


def jumps_to(f: int, ea: int) -> bool:
    """A jump of `f` leads to `ea`."""
    return any(x.iscode and ida.func_start(x.frm) == f for x in ida.refs_to(ea, ida_xref.XREF_NOFLOW))


def jumpers(ea: int) -> set[int] | None:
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


CALL = -1


def awaited(ea: int) -> bool:
    """Code no function holds yet jumps to `ea`."""
    return any(
        x.iscode and x.type in (ida_xref.fl_JN, ida_xref.fl_JF) and ida.func_start(x.frm) is None
        for x in ida.refs_to(ea, ida_xref.XREF_NOFLOW)
    )


def with_stubs(t: int) -> set[int]:
    """`t`, and the linker's stubs that jump to it."""
    # a Windows one reads the import's slot: no code reference
    slot = ida.is_extern(ida.seg(t)) and ida.func_start(t) is None
    from_ = {ida.func_start(x.frm) for x in ida.refs_to(t, ida_xref.XREF_NOFLOW) if x.iscode or slot}
    return {t} | {s for s in from_ - {None} if is_stub(s)}


def is_stub(f: int) -> bool:
    """A linker's: IDA calls a function a thunk too that a compiler ended
    with a jump at once (`void f(void) { g(); }`). A Windows one is among the
    code: `jmp [g]` where a compiler writes `rex.w jmp [g]` on x64, and a jump
    through X16 on ARM64."""
    if not ida.is_thunk(f):
        return False
    if ida_ida.inf_get_filetype() != ida_ida.f_PE:
        return ida.section(ida.seg(f)).startswith((".plt", "__stubs"))
    b = ida.read(f, 12) or b""
    return b[8:] == b"\x00\x02\x1f\xd6" if arm64() else b[:2] == b"\xff\x25" and ida.width() == 8


def behind(t: int) -> int:
    """What the linker's stub at `t` jumps to (`.f`: the import `f`), else `t`."""
    if ida.func_start(t) != t or not is_stub(t):
        return t
    to = ida_funcs.calc_thunk_func_target(ida_funcs.get_func(t))
    to = to[0] if isinstance(to, (tuple, list)) else to
    return t if to == ida.BADADDR else to
