"""AArch64 instructions as the C++ analyses read them: decoded once,
followed back along the code that reaches them, registers by their 64-bit
name."""

import itertools

import ida_bytes
import ida_funcs
import ida_idaapi
import ida_idp
import ida_ua
import idautils

BADADDR = ida_idaapi.BADADDR


class Decoder:
    """Decoded instructions, each decoded once while it is among the last
    KEEP decoded: the analyses read code near where they are, and a
    kernelcache's scan decodes millions."""

    KEEP = 1 << 16

    def __init__(self):
        self.cache: dict[int, ida_ua.insn_t | None] = {}

    def __call__(self, ea: int) -> ida_ua.insn_t | None:
        got = self.cache.get(ea, _NONE)
        if got is _NONE:
            if len(self.cache) >= self.KEEP:  # the older half goes (a dict keeps the order they came in)
                for k in list(itertools.islice(self.cache, self.KEEP // 2)):
                    del self.cache[k]
            insn = ida_ua.insn_t()
            got = self.cache[ea] = insn if ida_ua.decode_insn(insn, ea) > 0 else None
        return got


_NONE = object()


def before(func: int, ea: int) -> int | None:
    """The instruction control reaches `ea` from: the previous one when it
    falls through, else the one jump to `ea`; None when there is none or
    several, or it is in another function than `func` (BADADDR: code IDA
    made no function of)."""
    if ida_bytes.is_flow(ida_bytes.get_flags(ea)):
        prev = ida_bytes.prev_head(ea, 0)
        ok = prev != BADADDR and ida_funcs.get_func_start(prev) == func and ida_bytes.is_code(ida_bytes.get_flags(prev))
        return prev if ok else None
    jumps = list(idautils.CodeRefsTo(ea, False))
    if len(jumps) != 1 or ida_funcs.get_func_start(jumps[0]) != func:
        return None
    return jumps[0]


_REGS: dict[int, str] = {}


def reg(op: ida_ua.op_t) -> str:
    """The register's 64-bit name (`w17` is `X17`, `eax` is `RAX`)."""
    return regname(op.reg)


def regname(n: int) -> str:
    name = _REGS.get(n)
    if name is None:
        name = (ida_idp.get_reg_name(n, 8) or "").upper()
        name = _REGS[n] = "X" + name[1:] if name[:1] == "W" and name[1:].isdigit() else name
    return name


def signed(v: int) -> int:
    return v - (1 << 64) if v >= 1 << 63 else v


ARGUMENTS = tuple(f"X{i}" for i in range(8))
_CLOBBERED = frozenset(f"X{i}" for i in range(18))  # what a call leaves undefined


def arguments(func: int, decode: Decoder | None = None) -> set[str]:
    """The argument registers (`X0`–`X7`) the function at `func` reads before
    it writes them on some path from its entry: those it takes (what it
    passes on untouched to a call it makes isn't seen). A register is read
    by an operand IDA says the instruction uses, or as a memory operand's
    base; a call leaves `X0`–`X17` written."""
    import ida_gdl

    fn = ida_funcs.get_func(func)
    if fn is None or fn.start_ea != func:
        return set()
    decode = decode or Decoder()
    blocks = list(ida_gdl.FlowChart(fn, None, ida_gdl.FC_PREDS | ida_gdl.FC_NOEXT))
    gen, kill = {}, {}
    for b in blocks:
        read, wrote = set(), set()
        ea = b.start_ea
        while ea < b.end_ea:
            insn = decode(ea)
            if insn is None:
                break
            feature = insn.get_canon_feature()
            for i, op in enumerate(insn.ops):
                if op.type == ida_ua.o_void:
                    break
                if op.type == ida_ua.o_reg:
                    r = regname(op.reg)
                    if r in ARGUMENTS and ida_idp.has_cf_use(feature, i) and r not in wrote:
                        read.add(r)
                elif op.type in (ida_ua.o_displ, ida_ua.o_phrase):
                    r = regname(op.reg)
                    if r in ARGUMENTS and r not in wrote:
                        read.add(r)
            for i, op in enumerate(insn.ops):
                if op.type == ida_ua.o_void:
                    break
                if op.type == ida_ua.o_reg and ida_idp.has_cf_chg(feature, i):
                    wrote.add(regname(op.reg))
            if ida_idp.is_call_insn(insn):
                wrote |= _CLOBBERED
            ea += insn.size
        gen[b.id], kill[b.id] = read, wrote
    # The registers each block starts with written on every path to it.
    full = frozenset(ARGUMENTS) | _CLOBBERED
    into = {b.id: (frozenset() if b.start_ea == func else full) for b in blocks}
    changed = True
    while changed:
        changed = False
        for b in blocks:
            if b.start_ea == func:
                continue
            preds = [into[p.id] | kill[p.id] for p in b.preds()]
            new = frozenset.intersection(*preds) if preds else frozenset()
            if new != into[b.id]:
                into[b.id], changed = new, True
    return {r for b in blocks for r in gen[b.id] - into[b.id]}
