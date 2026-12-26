"""What IDA has of the instruction that a step of microcode is of: the
addresses in it, the data it names, the memory it accesses. In microcode
they are numbers, and not every number is an address."""

import re

import ida_allins
import ida_bytes
import ida_fixup
import ida_ida
import ida_idp
import ida_loader
import ida_ua

from .. import affine, ida
from .abi import abi

LOW = 0x10000  # a number below is no address by itself
GOT = "_GLOBAL_OFFSET_TABLE_"  # what 32-bit x86's code counts its data from
_MAXOP = 8  # IDA's UA_MAXOP: an instruction's operand slots
_NUMBERS = ("lui", "c.lui", "lis", "mov", "movw", "movt")
_COMPOUND = {"or": "|=", "and": "&=", "xor": "^=", "add": "+=", "sub": "-="}
_GET_PC = re.compile(rb"\x8b([\x04\x0c\x14\x1c\x24\x2c\x34\x3c])\x24\xc3")  # `mov reg, [esp]`, `ret`
_thunks: dict = {}  # a function's address → the register it returns its caller's address in
_loaded: list = []  # moves, once


class Names:
    """What a function's instructions name, each looked up once."""

    def __init__(self, x86: bool, ptr: int):
        self.x86, self.ptr = x86, ptr
        self.has: dict[int, set[int]] = {}  # an instruction → the addresses in it (places)
        self.named: dict[int, list] = {}  # an instruction → the data it refers to, as IDA has it

    def places(self, ea: int) -> set[int]:
        """The addresses the x86 instruction at `ea` has in it (`addresses`)."""
        got = self.has.get(ea)
        if got is None:
            insn = ida_ua.insn_t()
            got = self.has[ea] = addresses(insn, self.ptr) if ida_ua.decode_insn(insn, ea) else set()
        return got

    def plain(self, ea: int, to: int | None = None) -> bool:
        """Whether `to`, an address IDA has at `ea` (None: any), is a number
        in the code of a program that moves: a structure's offset, x86's
        `mov eax, [rdi+18040h]`, another's `lui a1, 3`."""
        if not moves() or any(ida.counts_from(ea, n) for n in range(3)):
            return False
        if self.x86:
            return not self.places(ea) if to is None else to not in self.places(ea)
        return is_number(ea)

    def symbol(self, ea: int, v, whole: bool = False):
        """An address as IDA names it in the instruction at `ea` that
        completes it: the second half of one (`lui`, `addiu`), an array's,
        or (not `whole`) a place in what it names (`gr+4`)."""
        at = (v.base + v.off) & ((1 << 8 * self.ptr) - 1)
        if (refs := self.named.get(ea)) is None:
            refs = sorted({x.to for x in ida.refs_from(ea) if not x.iscode}, reverse=True)
            refs = [] if refs and self.plain(ea) else refs
            self.named[ea] = refs
        near = next((r for r in refs if r <= at), None)
        if near is None:  # `theirs-104h`, of `theirs[c - 'A']`
            near = next((r for r in refs if (si := ida.seg(r)) is not None and ida.is_extern(si)), None)
        if near is None or near != at and (whole or v.base or not together(near, at)):
            return v
        return v._replace(base=near, off=at - near)

    def whole(self, ea: int, at):
        """The address of an access, a number: from what IDA names there
        (`lw a0, two+8`: not the symbol 8 bytes after it)."""
        return self.symbol(ea, at) if affine.is_const(at) else at

    def address(self, ea: int, v):
        """A number that is where something with a name is (`mov edi,
        403940h`, `add rax, 403940h`), or that a relocation makes an
        address: x86's, where IDA may leave it a number."""
        fits = affine.is_const(v) and self.x86 and v.off >= LOW and v.off in self.places(ea)
        return affine.named(v.off) if fits and (moves() or has_name(v.off)) else v


def addresses(insn, ptr: int) -> set[int]:
    """The addresses an x86 instruction has in it: a memory operand's; a
    number's or a displacement's (`mov edi, 403940h`) only in a program
    that is always loaded at one place, or where a relocation is."""
    out, mask, fixed = set(), (1 << 8 * ptr) - 1, not moves()
    for o in insn.ops:
        if o.type == ida_ua.o_void:
            break
        if o.type == ida_ua.o_mem:
            out.add(o.addr & mask)
        elif o.type in (ida_ua.o_displ, ida_ua.o_imm) and (
            fixed or o.offb and ida_fixup.exists_fixup(insn.ea + o.offb)
        ):
            out.add((o.value if o.type == ida_ua.o_imm else o.addr) & mask)
    return out


def moves() -> bool:
    """Whether the program may be loaded at another place than here: a PIE,
    a library, an object file, a Windows program with relocations."""
    if not _loaded:
        if ida_ida.inf_get_filetype() == ida_ida.f_ELF:
            _loaded.append("(Executable)" not in ida_loader.get_file_type_name())
        else:
            code = [s for s in ida.segments() if ida.is_code_seg(s)]
            _loaded.append(any(ida_fixup.contains_fixups(s.start_ea, s.end_ea - s.start_ea) for s in code))
    return _loaded[0]


def is_number(ea: int) -> bool:
    """Whether a RISC processor's instruction puts a number in a register,
    or its upper half, and no relocation makes it an address."""
    insn = ida_ua.insn_t()
    size = ida_ua.decode_insn(insn, ea)
    return insn.get_canon_mnem().lower() in _NUMBERS and not ida_fixup.contains_fixups(ea, size)


def has_name(ea: int) -> bool:
    """Whether the address Hex-Rays reads in a number is one: something is
    there with a name (PowerPC's `lis r4, 1` is no address)."""
    return ida_bytes.has_any_name(ida_bytes.get_flags(ea))


def is_distance(ea: int, v: int) -> bool:
    """Whether the instruction at `ea` has `v` as the distance between two
    addresses, `#(g - table)`: Hex-Rays reads a small one as the address of
    what lies there."""
    of = {at + v for n in range(_MAXOP) if (at := ida.counts_from(ea, n)) is not None}
    return bool(of) and any(x.to in of for x in ida.refs_from(ea))


def together(name: int, at: int) -> bool:
    """Whether `at` may be a part of what IDA names in the same instruction:
    `gr+4`, where it refers to `gr`; any place, for an object file's
    undefined symbol, which IDA gives 8 bytes."""
    si = ida.seg(name)
    return si is not None and (si.start_ea <= at < si.end_ea or ida.is_extern(si))


def memory(ea: int) -> tuple[int, bool, bool] | None:
    """What IDA has of the memory the instruction at `ea` names, where it
    names one: its size, whether it is read, whether written."""
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea):
        return None
    mem = [n for n, o in enumerate(insn.ops) if o.type in (ida_ua.o_mem, ida_ua.o_displ, ida_ua.o_phrase)]
    if len(mem) != 1:  # `movsb` has two
        return None
    n, feature = mem[0], insn.get_canon_feature()
    reads, writes = ida_idp.has_cf_use(feature, n), ida_idp.has_cf_chg(feature, n)
    name = insn.get_canon_mnem()
    if n == 0 and name.startswith(("mov", "vmov", "vpcompress", "vcompress")):
        reads = False  # `movss [rdi], xmm0`: IDA has it as one that keeps a part of what was there
    size = ida_ua.get_dtype_size(insn.ops[n].dtype)
    return 512 if name.startswith(("fxsave", "fxrstor")) else size, reads, writes


def takes(frm: int, to: int) -> bool:
    """Whether the code at `frm` takes the address `to`, to compute another
    from, rather than reads or writes there (IDA's own reference). In a
    relocatable file one to `g+0x10` is to `g`."""
    if not abi().x86:
        return True
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, frm):
        return True
    for o in insn.ops:
        if o.type in (ida_ua.o_displ, ida_ua.o_phrase):
            return True
        if o.type == ida_ua.o_mem and insn.itype != ida_allins.NN_lea:
            return o.addr != to or bool(o.specflag1) and o.specflag2 >> 3 & 7 != 4  # `g[rax*4]`: an index
    return True


def stored(ea: int) -> str | None:
    """What an instruction that changes memory in place does to it: `|= 0x8`."""
    if not abi().x86:
        return None
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea) or insn.ops[1].type != ida_ua.o_imm:
        return None
    how = _COMPOUND.get(insn.get_canon_mnem())
    size = ida_ua.get_dtype_size(insn.ops[0].dtype)
    return f"{how} {hex(insn.ops[1].value & ((1 << 8 * size) - 1))}" if how else None


def returns_pc(f: int) -> int | None:
    """The register `f` returns its caller's address in: 32-bit x86's
    `__x86.get_pc_thunk.bx`, `mov ebx, [esp]` and `ret`."""
    if f not in _thunks:
        m = _GET_PC.match(ida_bytes.get_bytes(f, 4) or b"")
        _thunks[f] = m[1][0] >> 3 if m else None
    return _thunks[f]
