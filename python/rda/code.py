"""Disassembly: `dis`."""

import re

import ida_allins
import ida_bytes
import ida_ida
import ida_lines
import ida_ua
import idc

from . import codeindex, ctx, err, fmt, ida, names, target
from .registry import command

MAX_OPS = 8
PREFIXES = {"rep", "repe", "repne", "repz", "repnz", "lock", "bnd", "notrack", "xacquire", "xrelease", "ht", "hnt"}
"""x86's, as IDA has them before the mnemonic."""


def instruction(ea: int) -> tuple[str, str, list[str]]:
    """An instruction's prefixes (`lock`), mnemonic and operands as `dis`
    prints them."""
    words, ops = idc.print_insn_mnem(ea).split(" "), []
    while len(words) > 1 and words[0].lower() in PREFIXES:  # a branch hint is in it: `ht jz`
        words.pop(0)
    mnemonic = " ".join(words)
    for i in range(MAX_OPS):
        o = idc.print_operand(ea, i)
        if not o:
            if idc.get_operand_type(ea, i) == ida_ua.o_void:
                break
            continue
        if o.startswith("="):
            o = codeindex.variable(ea, i) or o  # `LDR X8, =0` loading a variable: its name
        ops.append(_hex(fmt.text(names.unmangled(o))))
    line, prefixes = codeindex.text(ea), []
    head, _, rest = line.partition(" ")
    while head.lower() in PREFIXES and head.lower() != mnemonic.lower():
        prefixes.append(head)
        line = rest
        head, _, rest = line.partition(" ")
    if head.lower() == mnemonic.lower() and codeindex.normal(line) != codeindex.normal(" ".join([head, *ops])):
        # IDA's line names what its operands don't (a system register),
        # and leaves out what they add (`RET X30`): `find insn` reads it
        ops = [fmt.text(o) for o in _split(rest)]
    return " ".join(prefixes), mnemonic, ops


def insn_row(ea: int) -> dict:
    """One item as `dis` prints it: an instruction (IDA's macros merged:
    `ADRL X2, powerStates`, `MOV X1, #0x4750555F53570000`), or a data item
    inside code (a jump table, a literal pool)."""
    size = ida_bytes.get_item_size(ea) or 1
    raw = ida.read(ea, min(size, 16)) or b""
    flags = ida_bytes.get_flags(ea)
    r = {"address": fmt.addr(ea)}
    if names.has_symbol(ea) or ida.func_start(ea) == ea:
        r["label"] = names.qualified(ea)
    r["bytes"] = raw.hex() + ("…" if size > 16 else "")
    if ida_bytes.is_code(flags):
        prefix, mnemonic, ops = instruction(ea)
        if prefix:
            r["prefix"] = prefix
        r["mnemonic"] = mnemonic
        r["operands"] = ops
        refs = _refs(ea, ops)
        v = _virtual(ea)
        if v is not None:
            refs.insert(0, v)
        if refs:
            r["refs"] = refs
    else:
        line = ida_lines.tag_remove(ida_lines.generate_disasm_line(ea, ida_lines.GENDSM_REMOVE_TAGS) or "")
        line = line.split(";", 1)[0].strip()
        mnem, _, rest = line.partition(" ")
        r["mnemonic"] = mnem
        r["operands"] = [fmt.text(names.unmangled(rest.strip()))] if rest.strip() else []
    cmt = idc.get_cmt(ea, 0) or idc.get_cmt(ea, 1)
    if cmt:
        r["comment"] = fmt.text(cmt)
    return r


def _split(ops: str) -> list[str]:
    """Operands as a line prints them, split at the commas outside
    brackets (`[X0,#8]`, `{V0.16B, V1.16B}`)."""
    out, depth, start = [], 0, 0
    for i, c in enumerate(ops):
        depth += c in "[{("
        depth -= c in "]})"
        if c == "," and depth == 0:
            out.append(ops[start:i].strip())
            start = i + 1
    if ops[start:].strip():
        out.append(ops[start:].strip())
    return out


_MASM_HEX = re.compile(r"\b([0-9][0-9A-Fa-f]*)h\b")


def _hex(op: str) -> str:
    """x86 operands as `0x10`, not the MASM `10h` IDA prints."""
    if ida_ida.inf_get_procname() != "metapc":
        return op
    return _MASM_HEX.sub(lambda m: hex(int(m.group(1), 16)), op)


def _refs(ea: int, ops: list[str]) -> list[dict]:
    """What the operands reference that they don't show: a string's text."""
    out = []
    for i in range(MAX_OPS):
        t = idc.get_operand_type(ea, i)
        if t == ida_ua.o_void:
            break
        v = idc.get_operand_value(ea, i)
        if t in (ida_ua.o_mem, ida_ua.o_imm, ida_ua.o_displ) and v and ida.mapped(v):
            text = ida.string_at(v)
            if text is not None:
                out.append({"name": f'"{text}"'})
    return out


_INDIRECT = (ida_allins.ARM_br, ida_allins.ARM_blr)


def indirect_call(ea: int) -> bool:
    """An indirect call or jump that may be a virtual call (cxx/sites.py)."""
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea):
        return False
    proc = ida_ida.inf_get_procname()
    if proc == "ARM":
        return insn.itype in _INDIRECT and insn.Op1.type == ida_ua.o_reg
    return proc == "metapc" and insn.itype in (ida_allins.NN_callni, ida_allins.NN_jmpni)


def _virtual(ea: int) -> dict | None:
    """A virtual call's method (cxx/): `{name, slot, disc}`."""
    if not indirect_call(ea):
        return None
    from . import cxx

    m = cxx.current()
    site = m.site(ea)
    if site is None:
        return None
    d = m.name(site)
    reached = m.reached(site) if site.vtable is not None else None
    name = d.method if d is not None else names.qualified(reached) if reached is not None else None
    if name is None:
        return None
    return fmt.row(
        {"name": name, "slot": fmt.hx(site.slot), "disc": fmt.hx(site.disc) if site.disc is not None else None}
    )


def _code_heads_back(ea: int, n: int) -> int:
    """The item `n` heads before `ea`."""
    for _ in range(n):
        p = ida_bytes.prev_head(ea, 0)
        if p == ida.BADADDR:
            break
        ea = p
    return ea


def _heads_after(ea: int, n: int) -> list[int]:
    """The `n` items from `ea` on, in mapped memory."""
    out = []
    while ea != ida.BADADDR and len(out) < n and ida.mapped(ea):
        out.append(ea)
        ea = ida_bytes.next_head(ea, ida.BADADDR)
    return out


@command("dis")
def dis(args: dict) -> dict:
    t = args["target"]
    ea = target.must_map(target.resolve(t), t)
    n = args.get("n")
    ctx_n = args.get("context")
    end = args.get("end")
    out = []
    f = ida.func_start(ea)  # a function's entry, by name or address: the function
    if ctx_n is not None and f == ea:  # N before it, all of it, N after
        chunks = sorted(ida.chunks(f))
        first = chunks[0][0]
        heads = _heads_after(_code_heads_back(first, int(ctx_n)), int(ctx_n))
        out = [insn_row(h) for h in heads if h < first]
        for s, e in chunks:
            out += [insn_row(h) for h in ida.heads(s, e)]
        last = ida_bytes.next_head(chunks[-1][1] - 1, ida.BADADDR)
        out += [insn_row(h) for h in _heads_after(last, int(ctx_n))]
        return {"rows": out, "total": len(out)}
    if ctx_n is not None:
        head = ida_bytes.get_item_head(ea)
        start = _code_heads_back(head, int(ctx_n))
        ea = start
        for _ in range(2 * int(ctx_n) + 1):
            if ea == ida.BADADDR or not ida.mapped(ea):
                break
            out.append(insn_row(ea))
            ea = ida_bytes.next_head(ea, ida.BADADDR)
        for r in out:
            if r["address"] == fmt.addr(head):
                r["at"] = True
        return {"rows": out, "total": len(out)}
    if end is not None:
        stop = target.resolve(end)
        if stop < ea:
            raise err.bad_args(f"--end {target.shown(end, stop)} is before {target.shown(t, ea)}")
        cur = ida_bytes.get_item_head(ea)
        while cur != ida.BADADDR and cur <= stop:
            out.append(insn_row(cur))
            cur = _next(cur, out, stop + 1)
        _note_gaps(out)
        return {"rows": out, "total": len(out)}
    if n is None and f == ea:
        for s, e in sorted(ida.chunks(f)):
            for h in ida.heads(s, e):
                out.append(insn_row(h))
        return {"rows": out, "total": len(out)}
    count = int(n) if n is not None else int(args.get("few") or 20)
    cur = ida_bytes.get_item_head(ea)
    shown = 0
    while cur != ida.BADADDR and shown < count and ida.mapped(cur):
        out.append(insn_row(cur))
        shown += 1
        cur = _next(cur, out, None if shown < count else cur)
    _note_gaps(out)
    return {"rows": out, "total": len(out)}


def _next(cur: int, out: list, stop: int | None) -> int:
    """The item after `cur`, with a row for the bytes between them IDA left
    undefined (no instruction, no data: next_head passes over them), up to
    `stop` (past it, none: the listing ends there)."""
    nxt = ida_bytes.next_head(cur, ida.BADADDR)
    start = cur + (ida_bytes.get_item_size(cur) or 1)
    end = nxt if nxt != ida.BADADDR else start
    if stop is not None:
        end = min(end, stop)
    s = ida.seg(start)
    if s is not None:
        end = min(end, s.end_ea)  # the next segment's start: no gap across segments
    if end > start and ida.mapped(start):
        out.append({"address": fmt.addr(start), "undefined": end - start})
    return nxt


def _note_gaps(out: list) -> None:
    """What to do with the undefined bytes `dis` passed over: the first run,
    from the item before it when that one is undefined too (`db 55h`)."""
    for i, r in enumerate(out):
        if "undefined" not in r:
            continue
        start, n = int(r["address"], 16), r["undefined"]
        if i and ida_bytes.is_unknown(ida_bytes.get_flags(int(out[i - 1]["address"], 16))):
            start, n = start - 1, n + 1
        si = ida.seg(start)
        code = si is not None and (ida.is_code_seg(si) or not si.get_perm())  # no permissions given: it may be
        f = ida.func_start(start)
        if f is not None:
            tip = f", inside {names.qualified(f)}"
        elif code:
            tip = f"; `rda fn create {fmt.addr(start)}` makes a function there if it is code"
        else:
            tip = ""
        ctx.note(f"{fmt.addr(start)}: {fmt.hx(n)} bytes IDA left undefined (no instruction, no data){tip}")
        return
