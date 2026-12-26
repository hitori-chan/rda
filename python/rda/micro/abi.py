"""The registers a call uses, as microcode numbers them, and those a
function keeps its stack in."""

import ida_hexrays as hr
import ida_ida
import ida_idp
import ida_typeinf

_SP = {ida_idp.PLFM_386: 4, ida_idp.PLFM_ARM: 13, ida_idp.PLFM_MIPS: 29, ida_idp.PLFM_PPC: 1, ida_idp.PLFM_RISCV: 2}
# those a function keeps its frame's address in: no variable's
_FRAME = {ida_idp.PLFM_386: (5,), ida_idp.PLFM_ARM: (7, 11), ida_idp.PLFM_MIPS: (30,), ida_idp.PLFM_PPC: (31,)}
_FRAME[ida_idp.PLFM_RISCV] = (8,)
_abis: dict = {}  # `Abi`, once for a processor and a pointer's size


class Abi:
    """The registers a call uses here, as microcode numbers them."""

    def __init__(self):
        self.ptr = p = 8 if ida_ida.inf_is_64bit() else 4
        self.x86 = ida_idp.ph_get_id() == ida_idp.PLFM_386
        t, fd = ida_typeinf.tinfo_t(), ida_typeinf.func_type_data_t()
        decl = "void *f(void *, void *, void *, void *, void *, void *, void *, void *);"
        ida_typeinf.parse_decl(t, None, decl, ida_typeinf.PT_SIL)
        t.get_func_details(fd)
        self.args = []  # a register's key, or an offset from the stack pointer
        for a in fd:
            loc = a.argloc
            if loc.is_reg1():
                self.args.append((hr.reg2mreg(loc.reg1()), p))
            elif loc.is_stkoff():
                self.args.append(loc.stkoff())
        self.ret = fd.retloc.reg1() if fd.retloc.is_reg1() else 0
        self.ret_key = (hr.reg2mreg(self.ret), p)
        sp = _SP.get(ida_idp.ph_get_id()) if ida_idp.ph_get_id() != ida_idp.PLFM_ARM or p == 4 else None
        if sp is None:
            sp = max(ida_idp.str2reg("SP"), 0)
        self.sp = (hr.reg2mreg(sp), p)
        self.frames = {self.sp, *((hr.reg2mreg(r), p) for r in _FRAME.get(ida_idp.ph_get_id(), ()))}
        self.small = p == 8 and ida_ida.inf_get_max_ea() <= 1 << 32  # 4 bytes hold an address: `mov ebx, offset g`
        self.first = p if self.x86 else 0  # where the arguments on the stack start, on entry: past the return address
        self.far = {hr.reg2mreg(ida_idp.str2reg(n)) for n in ("fs", "gs")} if self.x86 else set()
        self.near = {hr.reg2mreg(ida_idp.str2reg(n)) for n in ("cs", "ds", "es", "ss")} if self.x86 else set()


def abi() -> Abi:
    key = ida_idp.ph_get_id(), ida_ida.inf_is_64bit()
    if key not in _abis:
        _abis[key] = Abi()
    return _abis[key]
