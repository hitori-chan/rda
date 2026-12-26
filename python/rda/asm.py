"""`patch asm`: instructions as llvm-mc takes them, which the CLI runs. What only
IDA knows, a name's address or a page's, is put in as the number it stands for."""

import re

import ida_bytes
import ida_fixup
import ida_ida
import ida_idp
import idc

from . import ctx, err, fmt, frames, ida, imports, names, patch, target
from .edit import exact
from .registry import command

# AArch64 instructions whose operand is a target, and which (b.cond, bc.cond,
# and a literal load's second, are found by their form)
_TARGETS = {"b": 0, "bl": 0, "cbz": 1, "cbnz": 1, "tbz": 2, "tbnz": 2, "adr": 1, "adrp": 1}
_LITERAL = {"ldr", "ldrsw", "prfm"}
_PAGE = re.compile(r"#?([^\s,\[\]#]+)@PAGE(OFF)?\b")  # IDA's `#_gFoo@PAGE`, `#_gFoo@PAGEOFF`


def instructions(code: str) -> list[str]:
    """The instructions of `patch asm`'s CODE: `;` or a new line between."""
    return [x.strip() for x in re.split(r"[;\n]", code) if x.strip()]


def _operands(text: str) -> list[str]:
    out, depth, cur = [], 0, ""
    for ch in text:
        depth += (ch in "[{") - (ch in "]}")
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    return [*out, cur.strip()] if cur.strip() or out else out


def _to(text: str, line: str, jumps: bool = False, pc: int | None = None) -> int:
    """The address `text` is, for an instruction that `jumps` there or not.
    What another file has is at no address the file could use: a jump goes to
    its stub here, or, in an object file, where the instruction at `pc` does,
    as the linker writes that one's target (`_linked` checks where)."""
    try:
        to = target.must_map(target.resolve(text, fuzzy=False), text)
    except err.Err as e:
        raise err.bad_args(f"patch asm: `{line}`: {e.msg}", e.hint) from None
    if not _elsewhere(to):
        return to
    if pc is not None and ida.is_object_file() and any(x.to == to for x in ida.refs_from(pc)):
        return to
    if jumps and (stubs := imports.stubs_of(to)):
        return stubs[0]
    cell = next((names.raw(c) for c in imports.cells(to) if names.raw(c)), None)
    raise err.bad_args(
        f"patch asm: `{line}`: {text} is in another file, and this one has no stub of it"
        if jumps
        else f"patch asm: `{line}`: {text} is in another file: this one has no address of it",
        f"its pointer is {cell}" if cell else None,
    )


def _linked(ea: int, data: bytes) -> None:
    """Refuses `data` for the instruction at `ea` of an object file unless it
    has all that the linker writes there in the same place."""
    d, at = ida_fixup.fixup_data_t(), ida_fixup.get_next_fixup_ea(ea - 1)
    while at < ida_bytes.get_item_end(ea) and ida_fixup.get_fixup(d, at):
        if data[at - ea :][: d.calc_size()] != ida_bytes.get_bytes(at, d.calc_size()):
            raise err.bad_args(
                f"patch asm: the linker writes an address at {fmt.addr(at)}, for the instruction that is there: this one "
                "has it elsewhere",
                "one of the same form, or a name of this file",
            )
        at = ida_fixup.get_next_fixup_ea(at)


def _elsewhere(ea: int) -> bool:
    """What is at `ea` is an import, which IDA has a made-up address for. A
    PE file's is its pointer, in the file; a kext's calls of the kernel
    (EXTERN_CALLS) go to where it is."""
    si = ida.seg(ea)
    return ida.is_extern(si) and si.get_name() != ida.EXTERN_CALLS and patch.file_offset(ea) < 0


def _a64(ea: int, lines: list[str]) -> list[str]:
    """The instructions as llvm-mc takes them: a target named or given as an
    address (as `dis` prints it) made the offset from its instruction, a
    page's (`ADRP`) from its page, `@PAGEOFF` the low 12 bits."""
    out = []
    for i, line in enumerate(lines):
        pc = ea + 4 * i
        mn, _, rest = line.partition(" ")
        m, ops = mn.lower(), _operands(rest)
        if any(o.startswith("=") for o in ops):
            raise err.bad_args(
                f"patch asm: `{line}`: a literal pool needs room rda doesn't know of",
                "build the value with MOV and MOVK",
            )
        same = pc if m == idc.print_insn_mnem(pc).lower() else None  # what the linker writes is for this one
        for j, o in enumerate(ops):  # name@PAGEOFF: the low 12 bits
            ops[j] = _PAGE.sub(
                lambda g, line=line, pc=same: f"#{_to(g[1], line, pc=pc) & 0xFFF:#x}" if g[2] else g[0], o
            )
        k = _TARGETS.get(m)
        if k is None and m.startswith(("b.", "bc.")):
            k = 0
        if k is None and m in _LITERAL and len(ops) == 2 and not ops[1].startswith(("[", "#")):
            k = 1
        if k is not None and k < len(ops):
            o = ops[k]
            g = _PAGE.fullmatch(o)
            if g is not None or not o.startswith("#"):
                jumps = m not in _LITERAL and not m.startswith("adr")
                to = _to(g[1] if g is not None else o, line, jumps, pc if m in ("b", "bl") else same)
                off = (to & ~0xFFF) - (pc & ~0xFFF) if m == "adrp" else to - pc
                ops[k] = f"#{off}"
        out.append(f"{mn} {', '.join(ops)}".strip())
    return out


_X86_REGISTER = re.compile(
    r"[re]?[abcd]x|[abcd][lh]|[re]?(?:si|di|bp|sp|ip)|(?:si|di|bp|sp)l|r\d+[dwb]?|[c-gs]s"
    r"|[xyzt]?mm\d+|st(?:\(\d\))?|k[0-7]|[cd]r\d+|bnd[0-3]",
    re.IGNORECASE,
)
_X86_SEGMENT = re.compile(r"[c-gs]s", re.IGNORECASE)
_X86_SIZE = r"(?:(?:byte|word|dword|fword|qword|tbyte|oword|xmmword|ymmword|zmmword)\s+ptr\s+)?"
_X86_OPERAND = re.compile(rf"(?:large\s+)?({_X86_SIZE})(?:([c-gs]s):)?\s*(.*)", re.IGNORECASE)
_X86_FROM = re.compile(r"\((?:offset )?([^()\[\]\s]+) - (?:offset )?([^()\[\]\s]+)\)")  # `(table - base)`
_X86_TABLE = re.compile(r"([^\s\[\]()]+)\[(.+)\]")  # IDA's `table[rax*8]`
_X86_NUMBER = re.compile(r"(?<![\w.@$?])([0-9][0-9a-f]*)h(?![\w.@$?])", re.IGNORECASE)
_X86_DECIMAL = re.compile(r"(?<![\w.@$?])[0-9]+(?![\w.@$?])")
_X86_HERE = re.compile(r"\$\s*([+-]\s*(?:0x[0-9a-f]+|[0-9]+))?", re.IGNORECASE)  # `$+5`: from the instruction itself
_X86_TERM = re.compile(r"[^\s\[\]+*-]+")
# where LLVM has another name for IDA's, or the name for another one
_X86_MNEMONIC = {
    (b, name): of for b in (32, 64) for name, of in (("retn", "ret"), ("retnw", "data16 ret"), ("iretw", "iret"))
} | {
    (32, "pushf"): "pushfd",
    (32, "popf"): "popfd",
    (32, "iret"): "iretd",
    (64, "iret"): "iretd",
    (64, "pushf"): "pushfw",
    (64, "popf"): "popfw",
}
_X86_PREFIX = {"bnd": ".byte 0xf2;", "hnt": ".byte 0x2e;", "ht": ".byte 0x3e;"}  # no words of LLVM's
_X86_DATA = {"db": ".byte", "dw": ".short", "dd": ".long", "dq": ".quad"}
HERE = ".Lrda"  # the label of the first instruction


def _x86(ea: int, lines: list[str], imports_: list[int] | None = None) -> list[str]:
    """The instructions as llvm-mc takes them, for the mode the code at `ea`
    runs in: what a name or an address stands for made its offset from
    `HERE` where the instruction has it relative (a branch, 64-bit data), its
    number elsewhere. A name may stand where `dis` prints one. `imports_`
    gets those named that a linker writes the address of."""
    from . import code

    bits = 16 << ida.seg(ea).get_bitness()
    f = ida.func_start(ea)
    frame = {} if f is None else frames.shown(f)

    def printed(text: str) -> bool:
        """An address as rda prints one: `00401174`."""
        if (
            not re.fullmatch(r"[0-9a-f]{8,16}", text)
            or text != fmt.addr(int(text, 16))
            or not ida.mapped(int(text, 16))
        ):
            return False
        if text.isdigit() and text[0] != "0":  # one with a 0 before it is no number of anyone's
            ctx.note(f"took {text} for the address; the number is {int(text):#x}")
        return True

    def number(text: str, line: str) -> str:
        if printed(text):
            return text
        if len(text) >= 8 and text[0] == "0":
            raise err.bad_args(
                f"patch asm: `{line}`: {text} looks like an address, and the database has none such",
                f"for the number: {int(text)}, or 0x{text.lstrip('0') or 0}",
            )
        return str(int(text))  # to LLVM `010` is 8

    def to_(text: str, line: str, jumps: bool = False) -> int:
        to = _to(text, line, jumps, pc)
        if imports_ is not None and _elsewhere(to):
            imports_.append(to)
        return to

    def at(text: str, line: str) -> int:
        return int(text, 0) if re.fullmatch(r"0x[0-9a-f]+", text, re.IGNORECASE) else to_(text, line)

    def near(to: int) -> str:
        off = to - ea
        if bits != 64:  # it wraps around
            off = (off + (1 << 31)) % (1 << 32) - (1 << 31)
        return f"{HERE}{off:+#x}"

    def pointer(text: str) -> bool:
        """A name of data, which a call or a jump goes through."""
        to = target.lookup(text) if is_name(text) else None
        return to is not None and ida_bytes.is_data(ida_bytes.get_flags(to)) and not _elsewhere(to)

    def is_name(text: str) -> bool:
        return not re.match(r"[+-]?\d", text) and not _X86_REGISTER.fullmatch(text)

    def data(op: str, line: str) -> str:
        op = _X86_DECIMAL.sub(lambda g: number(g[0], line), op)
        size, seg, rest = _X86_OPERAND.fullmatch(op).groups()
        if not rest or "{" in rest or _X86_REGISTER.fullmatch(rest):
            return op
        if rest.lower().startswith("offset "):
            return size + f"{to_(rest[7:].strip(), line):#x}"
        flat = seg is None or seg.lower() not in ("fs", "gs")
        if seg is None and printed(rest):
            return size + f"{int(rest, 16):#x}"
        rest = _X86_FROM.sub(lambda g: f"{at(g[1], line) - at(g[2], line):#x}", rest)
        rest = _X86_TABLE.sub(r"[\2+\1]", rest)
        if rest.startswith("[") and rest.endswith("]"):
            terms = _X86_TERM.findall(rest)
            regs = [x.lower() for x in terms if _X86_REGISTER.fullmatch(x)]
            here = bits == 64 and flat and (not regs or "rip" in regs)
            stack = any(x[-2:] in ("sp", "bp") for x in regs)

            def term(g: re.Match) -> str:
                if not is_name(g[0]) and not printed(g[0]):
                    return g[0]
                if stack and g[0] in frame:
                    return f"({frame[g[0]]:#x})"
                return near(to_(g[0], line)) if here else f"{to_(g[0], line):#x}"

            rest = _X86_TERM.sub(term, rest)
            if here and not regs and HERE in rest:
                rest = f"[rip+{rest[1:]}"
        elif (
            is_name(rest) or printed(rest) or (bits == 64 and (seg or "").lower() == "cs")
        ):  # what is there, as `dis` prints it
            rest = f"[rip+{near(at(rest, line))}]" if bits == 64 and flat else f"[{to_(rest, line):#x}]"
        elif seg is not None:  # fs:0x28
            rest = f"[{rest}]"
        else:
            return size + rest
        # `cs:` and `ds:` are how IDA shows a plain address
        shown = HERE in rest or (seg or "").lower() == "ds" and not re.search(r"[bs]p\b", rest, re.IGNORECASE)
        return size + (f"{seg}:" if seg is not None and not (flat and shown) else "") + rest

    out = [f".code{bits}", f"{HERE}:"]
    for i, line in enumerate(lines):
        pc = None if i else ea  # where the next ones are is LLVM's to say
        words, rest = [], _X86_NUMBER.sub(r"0x\1", line)
        while not words or words[-1].lower() in code.PREFIXES or words[-1].endswith(";"):
            w, _, rest = rest.partition(" ")
            words.append(_X86_PREFIX.get(w.lower(), w))
            rest = rest.strip()
            if not rest:
                break
        m = words[-1] = _X86_MNEMONIC.get((bits, words[-1].lower()), words[-1])
        ops = _operands(rest)
        if m.lower() in _X86_DATA:
            words, ops = [_X86_DATA[m.lower()]], [data(o, line) for o in ops]
        elif m[0] in "jJ" or m.lower() == "call" or m.lower().startswith("loop"):
            to = re.sub(r"^(?:short\s+)?(?:near\s+(?:ptr\s+)?)?", "", rest, flags=re.IGNORECASE)
            direct = to != rest  # `near ptr`: IDA writes it before data that is called
            plain = _X86_OPERAND.fullmatch(to)[3] == to and "[" not in to and not to.lower().startswith("far ")
            if g := _X86_HERE.fullmatch(to):
                words[0] = f"{HERE}{i}: {words[0]}"
                ops = [HERE + str(i) + _X86_DECIMAL.sub(lambda g: str(int(g[0])), g[1] or "")]
            elif plain and not _X86_REGISTER.fullmatch(to) and (direct or not pointer(to)):
                ops = [near(to_(to, line, True))] if to else []
            else:
                ops = [data(to, line)]
        else:
            ops = [data(o, line) for o in ops]
        if m.lower() in ("push", "pop") and _X86_SEGMENT.fullmatch(rest) and bits != 16:
            # in LLVM's Intel syntax this moves the stack by 2 bytes
            words.append(f"{words.pop()}{'q' if bits == 64 else 'l'} %{rest}; .intel_syntax noprefix")
            words, ops = [".att_syntax prefix;", *words], []
        out.append(f"{' '.join(words)} {', '.join(ops)}".strip())
    return out


def _code(ea: int, size: int) -> str:
    """The instructions at [ea, ea+size), as `dis` prints them."""
    from . import code

    out = []
    for h in ida.heads(ea, ea + size):
        prefix, mnemonic, ops = code.instruction(h)
        out.append(f"{prefix} {mnemonic} {', '.join(ops)}".strip())
    return "; ".join(out)


@command("patch_asm")
def patch_asm(args: dict) -> dict:
    """`assemble`: the instructions for llvm-mc, which the CLI runs; then
    `hex`, the bytes it made. IDA's own assembler is for 32-bit x86, and
    writes other instructions than those it was given."""
    ea = exact(args["target"])
    lines = instructions(args["code"])
    if not lines:
        raise err.bad_args("patch asm: no instructions", "`rda patch asm ADDR 'MOV X0, #0; RET'`")
    label = f"patch asm {names.loc(ea)} {'; '.join(lines)}"
    ph = ida_idp.ph_get_id()
    if args.get("hex") is not None:
        data = bytes.fromhex(args["hex"])
        if ph == ida_idp.PLFM_386 and ida.is_object_file():
            _x86(ea, lines, named := [])
            if named:
                _linked(ea, data)
    elif ph == ida_idp.PLFM_386 and ida.seg(ea).get_bitness():
        return {"data": {"assemble": {"triple": "x86_64", "head": 2, "lines": _x86(ea, lines)}}}
    elif ph == ida_idp.PLFM_ARM and ida_ida.inf_is_64bit():
        triple = "aarch64_be" if ida_ida.inf_is_be() else "arm64e-apple-darwin"
        return {"data": {"assemble": {"triple": triple, "head": 0, "lines": _a64(ea, lines)}}}
    else:
        raise err.bad_args(
            "patch asm assembles x86, but no 16-bit code, and AArch64",
            'write the bytes: `rda patch bytes ADDR "…"`',
        )
    end = ea + len(data)
    pad = b""
    if ida_bytes.is_code(ida_bytes.get_flags(ida_bytes.get_item_head(end - 1))):  # ends inside an instruction
        tail = ida_bytes.get_item_end(end - 1)
        if tail > end and ph == ida_idp.PLFM_386:
            pad = patch.nop(end, tail - end)
    r = patch.write(ea, data + pad, label)
    r["data"]["code"] = _code(ea, len(data))
    if pad:
        r["data"]["padded"] = len(pad)
    return r
