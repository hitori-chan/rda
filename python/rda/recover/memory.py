"""Memory IDA's loader leaves out or as it is encoded.

- **Chained fixups** (`fixups`): a firmware linked with them
  (`__TEXT,__chain_starts`) keeps every pointer as the linker encoded it.
  Each is written as its target and made an offset, and a target in code no
  function holds gets a function.
- **BSS** (`bss`): a raw image wrapped in an ELF declares no memory past its
  bytes. What its functions' ADRPs reach just past its end is mapped.
- **Other images' code** (`extern_segments`): sparse segments over what an
  image calls and doesn't map."""

import collections

import ida_auto
import ida_bytes
import ida_funcs
import ida_ida
import ida_nalt
import ida_offset
import ida_segment
import ida_ua

from .. import ida
from . import flow

_CLUSTER = 1 << 24
"""Targets further apart than this get extern segments of their own."""


def extern_segments(targets: list[int]) -> int:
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


def chain_starts():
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


def fixups() -> dict:
    """Write each pointer a firmware's chained fixups describe, which IDA's
    loader leaves as the linker's encoded words (macOS 27's DCP firmware:
    every vtable slot), as an offset; and a function at each code target no
    function holds (a method reached only through its vtable)."""
    from .. import annot

    base = ida_nalt.get_imagebase()
    fixed = outside = 0
    made = []
    for fmt, starts in chain_starts():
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
    for si in flow.code_segments():
        ea, end = (si.start_ea + 3) & ~3, si.end_ea
        while ea + 4 <= end:
            n = min(flow.READ, (end - ea) & ~3)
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


def bss() -> dict:
    """Map the memory the code reaches just past the image's end, when the
    file declares none (a raw image wrapped in an ELF, `ld -b binary`): one
    run of pages from the end, as far as its functions' ADRPs go. IDA's
    `abs` segment, which it put there, goes: the C named a global of the
    BSS after an absolute symbol (`BYTE2(_binary_x_size)`). A Mach-O
    declares its memory, and a cache's addresses past an image are other
    images'."""
    if not flow.arm64() or ida.is_cache() or ida_ida.inf_get_filetype() != ida_ida.f_ELF:
        return {}
    from .. import fmt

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
    for c in flow.code_segments():  # the code's references to it, and the ADRLs IDA merges now
        ida_auto.plan_range(c.start_ea, c.end_ea)
    ida_auto.auto_wait()
    return {"bss_start": fmt.addr(end), "bss_bytes": stop - end, "bss_references": sites}
