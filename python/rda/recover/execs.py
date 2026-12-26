"""Code IDA took for data in a Mach-O: the `execs` recovery pass.

IDA's loader classes a section by its attributes, and an executable
segment that has no section, or whose sections don't say they hold
instructions, as DATA (`__CODE_hidden`) or as nothing. It decodes only
what something it analysed reaches there: a protector moves a program's
functions and its import stubs into such segments, and what they export
listed as data. Each is classed CODE, with a function at

- each symbol,
- each address a cell of data holds (a table of functions, or of stubs),
- each `jmp [pointer]` through an import's pointer (x86-64): IDA names it
  for its import, as it does a stub in `__stubs`, and gives the calls
  through a table of them their reference,
- each prologue,

where the bytes there run as code (`_runs`): data among the code stays."""

import re
import struct

import ida_allins
import ida_auto
import ida_bytes
import ida_ida
import ida_idp
import ida_nalt
import ida_name
import ida_segment
import ida_ua

from .. import funcs, ida
from ..search import search

_MOST = 512  # instructions `_runs` follows
_EXEC = 4  # VM_PROT_EXECUTE
_SEGMENTS = {0x1: "<16sIIIIiiII", 0x19: "<16sQQQQiiII"}  # LC_SEGMENT, LC_SEGMENT_64
_IMAGES = {2, 6, 8, 11}  # MH_EXECUTE, MH_DYLIB, MH_BUNDLE, MH_KEXT_BUNDLE

_PROLOGUES = {
    "metapc": (
        ("554889e5", None),  # push rbp; mov rbp, rsp
        ("55488bec", None),
    ),
    "ARM": (
        ("7f2303d5", None),  # PACIBSP
        ("fd7b80a9", "ff7fc0ff"),  # STP X29, X30, [SP,#-N]!
    ),
}


_NO_CODE = re.compile(rb"\0\0|[\t\n\r -~]{4,}(?:\0|$)")  # x86 decodes zeros, and text


def _executable() -> list[tuple[int, int, int]]:
    """The image's executable Mach-O segments, each with how many sections
    it has, but the one holding its header (`__TEXT`: its constants and
    strings are data)."""
    base = ida_nalt.get_imagebase()
    head = ida_bytes.get_bytes(base, 32) or b""
    if len(head) < 32 or head[:4] not in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return []
    kind, n, size = struct.unpack_from("<III", head, 12)
    if kind not in _IMAGES:
        return []
    at = 32 if head[0] == 0xCF else 28
    cmds = ida_bytes.get_bytes(base + at, size) or b""
    out, o = [], 0
    for _ in range(n):
        if o + 8 > len(cmds):
            break
        cmd, length = struct.unpack_from("<II", cmds, o)
        fmt = _SEGMENTS.get(cmd)
        if fmt and o + 8 + struct.calcsize(fmt) <= len(cmds):
            _, start, vsize, off, fsize, _, prot, sections, _ = struct.unpack_from(fmt, cmds, o + 8)
            if prot & _EXEC and off and fsize:
                out.append((start, start + vsize, sections))
        if length < 8:
            break
        o += length
    return out


def _runs(ea: int) -> bool:
    """The bytes at `ea` read as code: each instruction decodes, through
    direct jumps, to a return, an indirect jump, or a call that doesn't
    come back (nothing decodes after it)."""
    x86 = ida_idp.ph_get_id() == ida_idp.PLFM_386
    if x86 and _NO_CODE.match(ida_bytes.get_bytes(ea, 64) or b"\0\0"):
        return False
    insn, called, seen = ida_ua.insn_t(), False, set()
    while ea not in seen and len(seen) < _MOST:
        seen.add(ea)
        if not ida.loaded(ea) or ida_ua.decode_insn(insn, ea) <= 0:
            return called
        if ida_idp.is_ret_insn(insn) or ida_idp.is_indirect_jump_insn(insn):
            return True
        called = ida_idp.is_call_insn(insn)
        ea = _jumps_to(insn) or ea + insn.size
    return ea in seen  # a loop


def _jumps_to(insn) -> int | None:
    """Where a direct jump that is always taken goes."""
    if ida_idp.ph_get_id() == ida_idp.PLFM_ARM:
        return insn.ops[0].addr if ida_bytes.get_dword(insn.ea) >> 26 == 0b000101 else None
    return insn.ops[0].addr if insn.itype in (ida_allins.NN_jmp, ida_allins.NN_jmpshort) else None


def _stubs(start: int, end: int):
    """The `jmp [pointer]`s in [start, end) whose pointer is an import's."""
    for ea in search(b"\xff\x25", None, start, end):
        cell = ea + 6 + struct.unpack("<i", ida_bytes.get_bytes(ea + 2, 4) or b"\0\0\0\0")[0]
        if ida.mapped(cell) and (si := ida.seg(ida.word(cell))) is not None and ida.is_extern(si):
            yield ea


def _held(ranges: list[tuple[int, int]]):
    """The addresses in `ranges` that an aligned word of data holds."""
    w = ida.width()
    for si in ida.segments():
        if ida.is_code_seg(si) or ida.is_extern(si) or si.get_type() == ida_segment.SEG_BSS:
            continue
        start = (si.start_ea + w - 1) & -w
        b = ida_bytes.get_bytes(start, max(0, si.end_ea - start) & -w) or b""
        for (v,) in struct.iter_unpack("<Q" if w == 8 else "<I", b):
            if any(s <= v < e for s, e in ranges):
                yield v


def run() -> dict:
    if ida_ida.inf_get_filetype() != ida_ida.f_MACHO or ida.is_cache():
        return {}
    execs = _executable()

    def missed(si) -> bool:
        """Nothing says what it is (a section IDA knows for data, as
        `__const`, says it)."""
        n = next((n for s, e, n in execs if s <= si.start_ea < e), None)
        return n is not None and (
            si.get_type() == ida_segment.SEG_NORM or (si.get_type() == ida_segment.SEG_DATA and not n)
        )

    segs = [si for si in ida.segments() if missed(si)]
    if not segs:
        return {}
    for si in segs:
        si.set_type(ida_segment.SEG_CODE)
        si.set_sclass("CODE")
        ida_segment.set_segment_info(si)
    ranges = [(si.start_ea, si.end_ea) for si in segs]
    proc = ida_ida.inf_get_procname()
    x64 = proc == "metapc" and ida.width() == 8

    named = [ida_name.get_nlist_ea(i) for i in range(ida_name.get_nlist_size())]
    found = [ea for ea in named if any(s <= ea < e for s, e in ranges)]
    found += _held(ranges)
    if x64:
        found += [ea for s, e in ranges for ea in _stubs(s, e)]
    made = _make(found)
    if x64 or proc == "ARM":  # last: the code found so far may run through one
        pats = [(bytes.fromhex(p), bytes.fromhex(m) if m else None) for p, m in _PROLOGUES[proc]]
        made += _make([ea for s, e in ranges for p, m in pats for ea in search(p, m, s, e)])
    return {"segments_classed": len(segs), "functions_in_them": made}


def _make(eas: list[int]) -> int:
    """A function at each of `eas` that no function holds, whose bytes run
    as code and are no item's inside: how many."""
    eas = [
        ea
        for ea in dict.fromkeys(eas)
        if ida.func_start(ea) is None and ida_bytes.get_item_head(ea) == ea and _runs(ea)
    ]
    for ea in eas:
        if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
            ida_bytes.del_items(ea)
            ida_ua.create_insn(ea)
    refused = funcs.make(eas)
    ida_auto.auto_wait()
    return len(eas) - len(refused)
