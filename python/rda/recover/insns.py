"""Where code goes on from an instruction, and what it does to the stack:
IDA says all of it for x86 alone. For code no function holds, of which IDA
knows little else."""

import ida_bytes
import ida_ida
import ida_idp
import ida_segregs
import ida_ua

ARM, MIPS, PPC, X86 = ida_idp.PLFM_ARM, ida_idp.PLFM_MIPS, ida_idp.PLFM_PPC, ida_idp.PLFM_386
KNOWN = {ARM, MIPS, PPC, X86, ida_idp.PLFM_RISCV}
"""The processors whose code is read here; another's may have a slot, or a
stop, that nothing here knows."""

_ALWAYS = 14  # `segpref` of ARM's instructions without a condition
_WRITTEN_BACK = 0x20 | 0x80  # `auxpref` of ARM's: `[SP,#-16]!`, `[SP],#16`

_JUMPS = {
    ARM: {"B", "BRK", "UDF"},
    MIPS: {"j", "b", "bc"},
    PPC: {"b", "ba", "trap"},  # `bctr` and `blr` too are `b`
}
"""The jumps, and traps, of which IDA doesn't say that they stop."""

_NO_SLOT = {"break", "bc", "balc", "jic", "jialc", "jrc", "jr16", "eret", "eretnc", "deret"}

_FILLER = {
    ARM: {0, 0xE7F000F0, 0xE320F000, 0xE1A00000, 0xD4D4D4D4},
    MIPS: {0, 0x0000000D, 0x04170001, 0xEFEFEFEF},
    PPC: {0, 0x60000000, 0x7FE00008},
    ida_idp.PLFM_RISCV: {0, 0x00000013, 0x00010001, 0xC0001073},
}
"""Words between two functions: zeros, `nop`s, the linkers' traps."""

_NOT_COMPILED = frozenset(
    "aaa aad aam aas arpl bound cmc daa das enter icebp ins insb insd into jcxz jecxz jrcxz lahf lds les loop loope"
    " loopne outs outsb outsd retf sahf salc setalc xlat xlatb".split()
)
"""x86's one-byte leftovers, which numbers read as and code hardly has: not
those a driver or an interrupt's handler does (`in`, `cli`, `iret`, …)."""


def name(insn) -> str:
    """`insn`'s mnemonic, without RISC-V's mark of a short one."""
    return insn.get_canon_mnem().removeprefix("c.")


def is_arm64() -> bool:
    return ida_idp.ph_get_id() == ARM and ida_ida.inf_is_64bit()


def compiled(insn) -> bool:
    """`insn` may be code: not one of x86's leftovers, nor ARM64's `UDF`, as
    any number under 0x10000 reads."""
    n = name(insn)
    return n not in _NOT_COMPILED if ida_idp.ph_get_id() == X86 else n != "UDF" or not is_arm64()


def step(ea: int) -> int:
    """What the address of an instruction at `ea` is a multiple of."""
    cpu = ida_idp.ph_get_id()
    if cpu == X86:
        return 1
    short = {ARM: "T", MIPS: "mips16"}.get(cpu)  # Thumb; MIPS16 and microMIPS
    if short and not is_arm64() and ida_segregs.get_sreg(ea, ida_idp.str2reg(short)) == 1:
        return 2
    return 2 if cpu == ida_idp.PLFM_RISCV else 4


def target(op) -> int:
    """Where a jump or a call to `op` leads: a Thumb one's address may have the
    lowest bit."""
    return op.addr & ~1 if ida_idp.ph_get_id() == ARM else op.addr


def targets(insn) -> list[int]:
    return [target(op) for op in insn.ops if op.type in (ida_ua.o_near, ida_ua.o_far)]


def _indirect(insn) -> bool:
    """It jumps to what a register or memory says: IDA says so of ARM64's
    `TBNZ` too, which names where."""
    return ida_idp.is_indirect_jump_insn(insn) and not targets(insn)


def stops(insn) -> bool:
    """Nothing goes on from `insn` to the next, but MIPS's `slot`."""
    cpu, n = ida_idp.ph_get_id(), name(insn)
    if cpu == ARM and insn.segpref != _ALWAYS:
        return False
    if ida_idp.is_ret_insn(insn):
        return cpu != PPC or n == "b" or n.startswith("rfi")  # `blr` is one, and none on a condition
    if insn.get_canon_feature() & ida_idp.CF_STOP:
        return True
    if ida_idp.is_call_insn(insn):
        return False
    return n in _JUMPS.get(cpu, ()) or cpu in (ARM, MIPS) and _indirect(insn)


def conditional(insn) -> int:
    """How many of the instructions behind `insn` run on a condition: a Thumb
    `IT` says so, and IDA marks them only where it made code."""
    if ida_idp.ph_get_id() != ARM or name(insn) != "IT":
        return 0
    b = ida_bytes.get_bytes(insn.ea, 2)  # a big-endian program's code is little-endian too
    mask = b[b[0] == 0xBF] & 15
    return 4 - (mask & -mask).bit_length() + 1


def has_slot(insn) -> bool:
    """MIPS runs the instruction behind `insn` before it goes where `insn`
    says."""
    if ida_idp.ph_get_id() != MIPS or name(insn) in _NO_SLOT:
        return False
    jumps = insn.get_canon_feature() & ida_idp.CF_JUMP or targets(insn)
    return bool(jumps) or stops(insn) or ida_idp.is_call_insn(insn)


def anywhere(insn) -> bool:
    """It jumps to what a register holds, or a table; not to an import, whose
    one slot x86's `jmp [g]` names."""
    slot = insn.Op1.type == ida_ua.o_mem and not insn.Op1.specflag1  # an index's byte (SIB)
    return _indirect(insn) and not ida_idp.is_ret_insn(insn) and not slot


def _indexed(insn, op) -> bool:
    """`op` is memory at a register times something."""
    if ida_idp.ph_get_id() != X86:
        return op.type == ida_ua.o_phrase or name(insn).endswith("x")  # ARM's `[R1,R0,LSL#2]`; PowerPC's `lwzx`
    memory = op.type in (ida_ua.o_mem, ida_ua.o_phrase, ida_ua.o_displ)
    return memory and bool(op.specflag1) and (op.specflag2 >> 3 & 7 != 4 or bool(insn.insnpref & 2))


def by_table(insn, earlier) -> bool:
    """It jumps where a table says, as a `switch` does: to an address read at
    an index, or a sum. Not through a pointer alone, as a call at a
    function's end may. `earlier`: the instructions before it, the last
    first."""
    n, cpu, op = name(insn), ida_idp.ph_get_id(), insn.Op1
    if n in ("TBB", "TBH"):
        return True
    if ida_idp.is_ret_insn(insn) or ida_idp.is_call_insn(insn):
        return False
    if cpu == ARM and op.type == ida_ua.o_reg and op.reg == 15 and n in ("LDR", "ADD"):
        return n == "ADD" or _indexed(insn, insn.Op2)
    if not _indirect(insn):
        return False
    if op.type not in (ida_ua.o_reg, ida_ua.o_void):
        return cpu == X86 and _indexed(insn, op)
    reg = op.reg if op.type == ida_ua.o_reg else None  # PowerPC's names none: `mtctr` does
    if cpu == ARM and n == "MOV":
        reg = insn.Op2.reg
    loaded = False
    for was in earlier:
        n, to, by = name(was).lower(), was.Op1, was.Op2
        if reg is None:
            reg = to.reg if n == "mtctr" else None
            continue
        if to.type != ida_ua.o_reg or to.reg != reg or not ida_idp.has_cf_chg(was.get_canon_feature(), 0):
            continue
        if n in ("add", "addu", "daddu", "sub", "subu", "subf") and ida_ua.o_imm not in (by.type, was.Op3.type):
            return True
        if by.type in (ida_ua.o_mem, ida_ua.o_displ, ida_ua.o_phrase):
            if loaded or _indexed(was, by):
                return not loaded
            reg, loaded = by.phrase, True
        elif n in ("mv", "move", "mr", "mov"):
            reg = by.reg
        elif n not in ("addi", "addiu", "daddiu"):
            return False
    return False


def takes_stack(insn) -> bool | None:
    """`insn` makes a frame, or a push (True), or gives stack back (False);
    None: neither."""
    cpu, n, op = ida_idp.ph_get_id(), name(insn).upper(), insn.Op1
    sp = {ARM: 13, MIPS: 29, PPC: 1, X86: 4}.get(cpu, 2)
    if is_arm64():
        sp = ida_idp.str2reg("SP")
    if cpu in (ARM, X86) and n in ("PUSH", "POP", "LEAVE"):
        return n == "PUSH"
    if cpu == ARM and insn.auxpref & _WRITTEN_BACK and n[:2] in ("ST", "LD"):
        many = n[:3] in ("STM", "LDM") and op.type == ida_ua.o_reg and op.reg == sp
        if many or any(o.type in (ida_ua.o_displ, ida_ua.o_phrase) and o.reg == sp for o in insn.ops):
            return n[:2] == "ST"
    if cpu == PPC and n in ("STWU", "STDU", "STWUX", "STDUX"):
        return True
    if op.type != ida_ua.o_reg or op.reg != sp or not ida_idp.has_cf_chg(insn.get_canon_feature(), 0):
        return None
    if insn.Op2.type in (ida_ua.o_displ, ida_ua.o_phrase):  # `lea rsp, [rbp-8]`, `ld r1, 0(r1)`
        return insn.Op2.reg == sp and _signed(insn.Op2.addr) < 0
    others = [o.reg for o in insn.ops if o.type == ida_ua.o_reg][1:]
    if others and sp not in others:
        return False  # from a frame's register
    n_bytes = next((_signed(o.value) for o in insn.ops if o.type == ida_ua.o_imm), None)
    if n_bytes is None or n == "AND":
        return True
    return n_bytes > 0 if n.startswith("SUB") else n_bytes < 0


def _signed(v: int) -> int:
    return v - (1 << 64) if v >> 63 else v - (1 << 32) if v >> 31 == 1 else v


def nop(ea: int) -> int:
    """The size of the instruction at `ea` when it does nothing: x86 has
    `xchg ax, ax` for it too, 32-bit code `lea esi, [esi+0]`, and ARM's
    `MOV R0, R0`."""
    insn = ida_ua.insn_t()
    size = max(ida_ua.decode_insn(insn, ea), 0)
    n, a, b = name(insn).lower() if size else "", insn.Op1, insn.Op2
    if n in ("nop", "nop.w"):
        return size
    if a.type != ida_ua.o_reg or a.reg != b.reg:
        return 0
    if ida_idp.ph_get_id() != X86:
        plain = b.type == ida_ua.o_reg and insn.segpref == _ALWAYS
        return size if n == "mov" and ida_idp.ph_get_id() == ARM and plain and not is_arm64() else 0
    same = n == "xchg" and b.type == ida_ua.o_reg
    adds = n == "lea" and b.type in (ida_ua.o_displ, ida_ua.o_phrase) and b.addr == 0 and not _indexed(insn, b)
    return size if same or adds and not ida_ida.inf_is_64bit() else 0


def filler(ea: int, end: int) -> int:
    """The size of what compilers and linkers put between two functions at
    `ea`: traps, `nop`s, zeros. 0: none is there."""
    if ida_bytes.is_align(ida_bytes.get_flags(ea)):
        return ida_bytes.get_item_size(ea)
    cpu = ida_idp.ph_get_id()
    if cpu == X86:
        size = 1 if ida_bytes.get_byte(ea) == 0xCC else nop(ea)
        return size if size <= end - ea else 0
    word = ida_bytes.get_dword(ea) if ea % 4 == 0 and ea + 4 <= end else None
    if is_arm64():  # a big-endian program's code is little-endian too: IDA's `word` isn't
        insn = ida_ua.insn_t()
        trap = word is not None and ida_ua.decode_insn(insn, ea) == 4 and name(insn) == "BRK"
        return 4 if word == 0 or trap or word is not None and nop(ea) else 0
    if word in _FILLER.get(cpu, ()):
        return 4
    if 0 < (size := nop(ea)) <= end - ea:
        return size
    if step(ea) == 2 and ea + 2 <= end:
        half = ida_bytes.get_word(ea)
        return 2 if half in ((0, 0xBF00, 0x46C0, 0xD4D4) if cpu == ARM else (0, 1)) else 0
    return 0
