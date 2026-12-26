"""The program's data at an address its code computes: where that is, and
what it holds where that is part of the code."""

import ida_bytes
import ida_idp
import ida_segment
import ida_ua

from .. import affine, ida
from .abi import abi

BELOW = 0x610  # how far below a table x86's code starts: `table[c - 'a']`, of 16 bytes each
# before a program's own data, no tables of it: "LOAD" is what IDA has no section of (`.dynamic`)
_LINKERS = (".got", ".dynamic", ".init_array", ".fini_array", ".plt", "LOAD")


def after(at: int) -> int | None:
    """Where the program's data at `at` is: there, or, for x86's
    `table[c - 'a']`, in the first segment after the gap it is in.
    None: nothing is."""
    if ida.seg(at) is not None or not abi().x86:
        return at if ida.seg(at) is not None else None
    near = [si for si in ida.segments() if at < si.start_ea <= at + BELOW]
    near.sort(key=lambda si: si.get_name().startswith(_LINKERS))  # those only where nothing else is
    return near[0].start_ea if near else None


def fixed(ea: int, cell: int):
    """What a cell that is part of the code holds, for the instruction
    at `ea`: a literal pool's number, the address in a global offset
    table. Any other's is a value the program loaded."""
    si = ida.seg(cell)
    if si is None:
        return None
    if ida.is_extern(si):
        return affine.named(cell)  # the loader's: the import itself
    if ida.is_got(si):
        return affine.named(v) if (v := ida.pointed(cell)) is not None else None
    pool = si.get_perm() & (ida_segment.SEGPERM_WRITE | ida_segment.SEGPERM_EXEC) == ida_segment.SEGPERM_EXEC
    if not (pool or _literal(ea, cell)) or not ida_bytes.is_loaded(cell):
        return None
    v = ida.word(cell)
    if ida_bytes.is_off0(ida_bytes.get_flags(cell)) and ida.counts_from(cell) is None:
        return affine.named(v) if v and ida.seg(v) is not None else None
    return affine.const(affine.signed(v, 8 * abi().ptr))


def _literal(ea: int, cell: int) -> bool:
    """Whether 32-bit ARM's instruction at `ea` reads the cell by its own
    place (`LDR R3, =g`): a literal pool's, whatever the segment allows."""
    insn = ida_ua.insn_t()
    if ida_idp.ph_get_id() != ida_idp.PLFM_ARM or not ida_ua.decode_insn(insn, ea):
        return False
    return any(o.type == ida_ua.o_mem and o.addr == cell for o in insn.ops)
