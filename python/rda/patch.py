"""Patched bytes: `patch bytes`, `patch nop`, `patch asm`, `patch ls`,
`patch rm`, and what `patch export` writes into a copy of the input.

rda keeps its own journal of the bytes it patched, each with the value it
had before (netnode `$ rda patches`; `rda undo` reverts it with the
bytes): IDA's list of patched bytes holds what its loader did too (a
kernelcache's chained fixups: 700,000 bytes), and its originals are the
file's, not what a patch replaced. Code under a patch is decoded again;
`before.py` has what that changes around it."""

import json
import re

import ida_auto
import ida_bytes
import ida_fixup
import ida_frame
import ida_funcs
import ida_ida
import ida_idp
import ida_loader
import ida_nalt
import ida_name
import ida_regfinder
import ida_segregs
import ida_typeinf
import ida_ua
import ida_xref
import idc

from . import before, ctx, err, fmt, frames, hooks, ida, imports, names, relocs, target
from .before import NODE
from .decomp import forget
from .edit import exact, point
from .registry import command
from .search import parse_hex

MAX = 1 << 16  # bytes one patch may write


def _runs() -> dict[int, dict]:
    """The journal: {start: {"was": hex, "now": hex, "noted": before.py has
    its notes, which one that 0.56 made lacks}}."""
    n = ida.node(NODE)
    if n is None:
        return {}
    return {int(ea, 16): d for ea, d in json.loads(n.getblob(0, _BLOB) or b"{}").items()}


_BLOB = "J"
_LOST = "C"  # by address: a patch took an instruction away there, and left none


def runs() -> list[tuple[int, bytes, bytes]]:
    """(address, before, now) of each run rda patched, in address order."""
    return [(ea, bytes.fromhex(d["was"]), bytes.fromhex(d["now"])) for ea, d in sorted(_runs().items())]


def _record(ea: int, was: bytes, now: bytes) -> None:
    """Journal [ea, ea+len(now)): runs it overlaps or touches merge into
    one, each byte keeping the value it had before rda first patched it."""
    lo, hi, noted = ea, ea + len(now), True
    first = {ea + i: b for i, b in enumerate(was)}
    kept = _runs()
    for start, w, _ in runs():
        if start <= hi and start + len(w) >= lo:
            for i, b in enumerate(w):
                first[start + i] = b  # the first value wins: the original
            lo, hi = min(lo, start), max(hi, start + len(w))
            noted = kept.pop(start).get("noted", False) and noted
    was = bytes(first.get(a, ida_bytes.get_byte(a)) for a in range(lo, hi))
    kept[lo] = _run(was, ida.read(lo, hi - lo) or b"", noted)
    _keep(kept)


def _run(was: bytes, now: bytes, noted: bool) -> dict:
    return {"was": was.hex(), "now": now.hex()} | ({"noted": True} if noted else {})


def _keep(found: dict[int, dict]) -> None:
    """The journal: these runs."""
    n = ida.node(NODE, create=True)
    n.delblob(0, _BLOB)
    if found:
        n.setblob(json.dumps({f"{ea:x}": d for ea, d in found.items()}).encode(), 0, _BLOB)


PAST = 64
"""How far past a patch code is decoded again, until it meets an
instruction that is there: new bytes may make a longer one."""


def _undefined(ea: int, was: set[int]) -> bool:
    """A byte that is no instruction's now, nor data, in a function or where
    a patch took code away (`was`, or an earlier one's)."""
    if not ida_bytes.is_unknown(ida_bytes.get_flags(ea)):
        return False
    return ea in was or ida.func_start(ea) is not None or _lost(ea)


def _lost(ea: int) -> bool:
    n = ida.node(NODE)
    return n is not None and bool(n.altval(ea, _LOST))


def _readable(ea: int, was: set[int]) -> bool:
    return ida_bytes.is_code(ida_bytes.get_flags(ea)) or _undefined(ea, was)


def _redo_code(ea: int, size: int, back: bool = False, noted: bool = True) -> None:
    """Code under new bytes: decoded again, and the decompiler told. Its
    function stays, and what people wrote beside it. IDA's own analysis
    would stop at the first of several NOPs. `back`: the bytes are those
    from before a patch, one with notes or not (`noted`)."""
    try:
        _redo(ea, size, back, noted)
    finally:
        before.now[0] = None


def _redo(ea: int, size: int, back: bool, noted: bool) -> None:
    end, was = ea + size, set()
    h = ida_bytes.get_item_head(ea)
    while h > ea - 16 and _undefined(h, was) and _undefined(h - 1, was):
        h -= 1  # to the start of what a patch before left undefined
    f, after, seg = ida.func_start(ea), ida_bytes.get_item_end(end - 1), ida.seg(ea)
    stack, frame = _stack(f, after), frames.variables(f) if f is not None else {}
    near = {g for g in (f, *ida.functions(ea, end + 16), ida.func_start(after)) if g is not None}
    patches = [(at, at + len(now)) for at, _, now in runs()]
    in_c = {g: before.in_c(g) for g in near}
    there = before.now[0] = before.Before(ea, end, near, patches, back, noted)
    with there, hooks.analysis():
        code = there.items(was) if back else []
        start = h = min([h, *(at for at, stop in code if at < h < stop)])  # the instruction the patch cut
        said = {g: _Said(g) for g in ida.functions(ea + 1, end)}
        while h < end:
            h = _decode(h, end, was, back) if _readable(h, was) else ida_bytes.get_item_end(h)
        code = [(at, stop) for at, stop in code if not start <= at < h]
        for at, stop in code:
            _decode(at, stop, was, back)
        if back:
            there.make_functions()
        for at, stop in ((start, max(h, end)), *code):  # what goes on to it, and what is behind
            for i in (ida_bytes.prev_head(at, seg.start_ea), ida_bytes.next_head(stop - 1, seg.end_ea)):
                if i != ida.BADADDR and ida_bytes.is_code(ida_bytes.get_flags(i)):
                    ida_auto.plan_range(i, i + 1)
        ida_regfinder.invalidate_regfinder_cache()  # it has what registers hold from the code before
        ida_auto.auto_wait()
        if back:
            there.flow()
        for g in near:
            if ida.func_start(g) == g:  # else Hex-Rays may take a register saved at its start for a variable
                ida_idp._processor_t.analyze_prolog(g)
        for g in sorted(there.dropped & said.keys()):  # what runs on into one makes IDA drop it
            if ida.func_start(g) is None and ida_funcs.add_func(g):
                said[g].again(g, True)
        ida_auto.auto_wait()
        now = _stack(f, after)
        if now != stack and None not in (stack, now):
            frames.moved(f, frame, now - stack)
        if f is not None and before.guessed(f):  # from the code before
            before.by_name(f)
        right = there.functions_again() if back else set()
        if back:
            there.by_hexrays()
        there.shown(h)
        ida_auto.auto_wait()
        if back:
            there.data_again()
        if f is not None and ida.func_start(f) == f and f not in right:  # last: any analysis may call it far again
            _right_frame(f, frame, there.facts)
        if back and ida_idp.ph_get_id() == ida_idp.PLFM_386:
            before.far_no_more(there.near)
        for g, what in in_c.items():  # Hex-Rays forgets the names of variables that leave the frame meanwhile
            if ida.func_start(g) == g:
                before.say_in_c(g, what)
        there.whose()
    there.comments()
    there.note()
    there.say()
    _say_lost(start, h, was)
    forget()


def _decode(at: int, end: int, was: set[int], back: bool) -> int:
    """The code at `at`, instruction by instruction, up to `end` and the
    next one that is there already, or to data; where it stopped. Past
    `end`, a patch's only while it runs on: what a jump leaves of an
    instruction would take the next function's code for its own. `was` gets
    the bytes that were code."""
    insn, h = ida_ua.insn_t(), at
    while _readable(h, was) and (h < end or h < end + PAST and _undefined(h, was) and (back or _runs_to(h))):
        n = max(ida_ua.decode_insn(insn, h), 0)
        old = h
        while old < h + max(n, 1) and _readable(old, was):  # what lies under it
            stop = ida_bytes.get_item_end(old)
            if ida_bytes.is_code(ida_bytes.get_flags(old)):
                was.update(range(old, stop))
            old = stop
        if n:
            _split(insn)
        if ida.func_start(h) == h and n not in (0, ida_bytes.get_item_end(h) - h):
            _new_start(h, old)
        else:
            if ida.func_start(h) == h and not n:  # IDA would, as soon as someone looks at it
                ida_funcs.del_func(h)
            before.undefine(h, old - h)
        h += ida_ua.create_insn(h) or 1
    ida_auto.plan_range(at, h)
    return h


def _split(insn: ida_ua.insn_t) -> None:
    """The two instructions that IDA shows as one (`ADRL`, `RET.EQ`) are two again
    where `insn` jumps to the second. IDA would do so too, and drop the
    function that starts with them, with all people said of it. It leaves
    one that really is one, whatever jumps into its middle."""
    first = ida_ua.insn_t()
    for op in insn.ops:
        if op.type not in (ida_ua.o_near, ida_ua.o_far) or not ida_bytes.is_tail(ida_bytes.get_flags(op.addr)):
            continue
        head = ida_bytes.get_item_head(op.addr)
        if not ida_bytes.is_code(ida_bytes.get_flags(head)):
            continue
        size = ida_ua.decode_insn(first, head)
        if not first.is_macro() and not (ida_idp.ph_get_id() == ida_idp.PLFM_ARM and size > 4):
            continue
        after = ida_bytes.get_item_end(head)
        frm = insn.ea if ida_bytes.is_code(ida_bytes.get_flags(insn.ea)) else after
        before.now[0].see(head)
        if ida.func_start(head) == head:
            _new_start(head, after, (frm, op.addr))
        else:
            before.undefine(head, after - head)
            _two(head, (frm, op.addr))


def _two(ea: int, jump: tuple[int, int]) -> None:
    """The bytes at `ea`, undefined, as the instruction there and the one
    that `jump` goes to: (from code, to)."""
    ida_xref.add_cref(*jump, ida_xref.fl_JN | ida_xref.XREF_USER)  # without it IDA makes them one again
    ida_ua.create_insn(jump[1])
    ida_ua.create_insn(ea)
    ida_xref.del_cref(*jump, False)  # the new code gets its own


def _runs_to(ea: int) -> bool:
    """The instruction before `ea` goes on to it, or one jumps there."""
    return ida_xref.get_first_cref_to(ea) != ida.BADADDR


def _say_lost(start: int, end: int, was: set[int]) -> None:
    """Marks the bytes of [start, end) that were code and are none now, for
    a later patch or `patch rm` to read again, and says so."""
    n = ida.node(NODE, create=True)
    lost = []
    for b in range(start, end):
        gone = ida_bytes.is_unknown(ida_bytes.get_flags(b))
        if gone and (b in was or n.altval(b, _LOST)):
            n.altset(b, 1, _LOST)
            lost.append(b)
        elif not gone:
            n.altdel(b, _LOST)
    if lost:
        count = "1 byte" if len(lost) == 1 else f"{len(lost)} bytes"
        ctx.note(f"{count} of what was code there: no instruction now, from {fmt.addr(lost[0])} on")


def _stack(f: int | None, ea: int) -> int | None:
    """What the function at `f` has on the stack at `ea`, where that names
    its variables: with a frame pointer it doesn't."""
    if f is None or ida.func_start(ea) != f or ida_funcs.get_func_flags(f) & ida_funcs.FUNC_FRAME:
        return None
    return ida_frame.get_func_spd(f, ea)


def _right_frame(f: int, old: dict[int, frames.Variable], was: dict) -> None:
    """The function at `f` far only if it was (by its facts, `was`), or has a
    far return now: IDA may call it so as its start moves. The return
    address in its frame is as long as that says: Hex-Rays gives no C with
    another."""
    far, sizes = ida_funcs.FUNC_FAR, was[before.FRAME, f]
    if sizes is None:
        return
    if (ida_funcs.get_func_flags(f) ^ was[before.FLAGS, f]) & far:
        frames.make(f, sizes, was[before.FLAGS, f])
        frames.named(f, old)
    if frames.return_size(f) not in (0, ida_frame.get_frame_retsize_ea(f)):
        frames.make(f, sizes, ida_funcs.get_func_flags(f))
        frames.named(f, old)
    frames.not_empty(f)


class _Said:
    """What was said of the function at `f`, to say again as it is made anew:
    its prototype (the decompiler's guess was from the code before), its
    comments, and what people said in its C. Hex-Rays has that by the
    function's start, and drops it as that moves."""

    def __init__(self, f: int):
        self.type = ida_typeinf.tinfo_t()
        self.guessed = before.guessed(f)
        self.typed = not self.guessed and ida_nalt.get_tinfo(self.type, f)
        self.whose = ida_nalt.get_aflags(f) & before.TYPED
        self.comments = {rep: c for rep in (False, True) if (c := ida_funcs.get_func_cmt_ea(f, rep))}
        self.in_c = before.in_c(f)

    def again(self, f: int, new: bool) -> None:
        """Said of the function at `f`; `new`: it was dropped, and made."""
        if self.typed:
            before.give_type(f, self.type, self.whose)
        elif new or self.guessed:
            before.by_name(f)
        else:
            ida_nalt.del_tinfo(f)
        for rep, c in self.comments.items() if new else ():
            ida_funcs.set_func_cmt_ea(f, c, rep)
        before.say_in_c(f, self.in_c)


def _new_start(start: int, after: int, jump: tuple[int, int] | None = None) -> None:
    """The first instruction of the function at `start` made anew, of
    another length: IDA keeps the one a function starts with. So the
    function starts at `after` meanwhile, and its name goes there with it.
    One that has no more than this, or that IDA drops as it has no more
    left, is made again. `jump`: one that makes two of it (`_two`)."""
    end = max(ida.func_end(start) or after, after)
    named = [_name(ea) for ea in (start, after) if ida_bytes.has_name(ida_bytes.get_flags(ea))]
    said, typed = _Said(start), ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), after)
    more = ida.func_start(after) == start  # else `after` may be the next function's
    if more:
        before.now[0].moved[after] = start
        ida_funcs.set_func_start(start, after)
    ida_bytes.del_items(start, ida_bytes.DELIT_SIMPLE, after - start)
    if jump is not None:
        _two(start, jump)
    else:
        ida_ua.create_insn(start)
    if more and ida.func_start(after) == after:
        ida_funcs.set_func_start(after, start)
    gone = ida.func_start(start) != start
    if gone:
        ida_funcs.add_func(start, end)
    if any(_name(was[0]) != was for was in named):
        for ea in (start, after):
            ida_name.set_name(ea, "", ida_name.SN_NOWARN)
        for ea, name, public, auto in named:
            flags = ida_name.SN_NOWARN | ida_name.SN_NOCHECK | (ida_name.SN_AUTO if auto else 0)
            ida_name.set_name(ea, name, flags | (ida_name.SN_PUBLIC if public else 0))
    said.again(start, gone)  # last: IDA has a prototype of its own for `main`, wherever that name goes
    if not typed:
        ida_nalt.del_tinfo(after)


def _name(ea: int) -> tuple[int, str, bool, bool]:
    """Where, the name there, whether it is public, whether it is IDA's own."""
    auto = ida_bytes.has_auto_name(ida_bytes.get_flags(ea))
    return ea, ida_name.get_name(ea), ida_name.is_public_name(ea), auto


def _file_offset(ea: int) -> int:
    off = ida_loader.get_fileregion_offset(ea)
    return off if off is not None and off >= 0 else -1


def _in_file(start: int, end: int) -> list[tuple[int, int, int]]:
    """[start, end) as the file has it: [(start, end, offset, or -1)]. Two
    segments that meet in memory may be far from each other there."""
    out: list[tuple[int, int, int]] = []
    for ea in range(start, end):
        off = _file_offset(ea)
        if out and off == (out[-1][2] + ea - out[-1][0] if out[-1][2] >= 0 else -1):
            out[-1] = out[-1][0], ea + 1, out[-1][2]
        else:
            out.append((ea, ea + 1, off))
    return out


def _write(ea: int, data: bytes, label: str) -> dict:
    if not data or len(data) > MAX:
        raise err.bad_args(f"a patch writes 1 to {MAX} bytes, not {len(data)}")
    if not all(ida_bytes.is_loaded(ea + i) for i in range(len(data))):
        raise err.bad_args(f"{fmt.addr(ea)}+{len(data)} is not all loaded bytes", "`rda mem map` lists the segments")
    orig = ida.read(ea, len(data)) or b""
    point(label)
    ida_bytes.patch_bytes(ea, data)
    _record(ea, orig, data)
    _redo_code(ea, len(data))
    return {
        "data": fmt.row(
            {"address": fmt.addr(ea), "loc": names.loc(ea), "size": len(data), "was": orig.hex(), "now": data.hex()}
        )
    }


@command("patch_bytes")
def patch_bytes(args: dict) -> dict:
    ea = exact(args["target"])
    data, mask = parse_hex(args["hex"])
    if not all(m == 0xFF for m in mask):
        raise err.bad_args("a patch writes whole bytes: no ?? in it")
    return _write(ea, data, f"patch bytes {names.loc(ea)} {data.hex()}")


def _nop(ea: int, size: int) -> bytes:
    """NOPs filling the `size` bytes at `ea`, for this processor and what it
    runs there (ARM or Thumb: IDA's T register)."""
    ph = ida_idp.ph_get_id()
    if ph == ida_idp.PLFM_386:
        return b"\x90" * size
    if ph != ida_idp.PLFM_ARM:
        raise err.bad_args("patch nop knows x86 and ARM", 'write the bytes with `rda patch bytes ADDR "…"`')
    if ida_ida.inf_is_64bit():
        word = b"\x1f\x20\x03\xd5"  # A64's instructions are little-endian, whatever the data is
    else:
        thumb = ida_segregs.get_sreg(ea, ida_idp.str2reg("T")) == 1
        word = b"\x00\xbf" if thumb else b"\x00\xf0\x20\xe3"
        if ida_ida.inf_is_be():
            word = word[::-1]
    if size % len(word):
        raise err.bad_args(f"{size} bytes is no whole number of {len(word)}-byte NOPs")
    return word * (size // len(word))


@command("patch_nop")
def patch_nop(args: dict) -> dict:
    ea = exact(args["target"])
    n = int(args.get("num") or 1)
    if n < 1:
        raise err.bad_args("-n must be at least 1")
    cur, insn, out = ea, ida_ua.insn_t(), b""
    for _ in range(n):
        if not ida_bytes.is_code(ida_bytes.get_flags(cur)) or not ida_ua.decode_insn(insn, cur):
            raise err.bad_args(f"{fmt.addr(cur)} is no instruction", f"`rda dis {fmt.addr(ea)}` shows the code")
        out += _nop(cur, insn.size)
        cur += insn.size
    return _write(ea, out, f"patch nop {names.loc(ea)} -n {n}")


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
    return ida.is_extern(si) and si.get_name() != ida.EXTERN_CALLS and _file_offset(ea) < 0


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
            pad = _nop(end, tail - end)
    r = _write(ea, data + pad, label)
    r["data"]["code"] = _code(ea, len(data))
    if pad:
        r["data"]["padded"] = len(pad)
    return r


@command("patch_ls")
def patch_ls(args: dict) -> dict:
    def row(a: int, was: bytes, now: bytes) -> dict:
        off = _file_offset(a)
        return fmt.row(
            {
                "address": fmt.addr(a),
                "loc": names.loc(a),
                "size": len(now),
                "original": was.hex(),
                "patched": now.hex(),
                "file_offset": fmt.hx(off) if off >= 0 else None,
            }
        )

    return fmt.rows([row(*r) for r in runs()], args, field="loc")


@command("patch_rm")
def patch_rm(args: dict) -> dict:
    """Put back what rda's patch at ADDR replaced: the whole run, or `len`
    bytes from ADDR."""
    ea = exact(args["target"])
    hit = next((r for r in runs() if r[0] <= ea < r[0] + len(r[2])), None)
    if hit is None:
        raise err.not_found(f"rda patched no byte at {fmt.addr(ea)}", "`rda patch ls` lists its patches")
    start, was, now = hit
    end = start + len(now)
    lo, hi = (ea, min(ea + int(args["len"]), end)) if args.get("len") else (start, end)
    point(f"patch rm {names.loc(lo)}")
    for a in range(lo, hi):
        b = was[a - start]
        if ida_bytes.get_original_byte(a) == b:
            ida_bytes.revert_byte(a)  # IDA's own value: no patch left
        else:
            ida_bytes.patch_byte(a, b)  # what IDA's loader put there
    kept = _runs()
    noted = kept.pop(start).get("noted", False)
    for s, e in ((start, lo), (hi, end)):  # what stays patched
        if s < e:
            kept[s] = _run(was[s - start : e - start], now[s - start : e - start], noted)
    _keep(kept)
    _redo_code(lo, hi - lo, back=True, noted=noted)
    return {"data": {"address": fmt.addr(lo), "loc": names.loc(lo), "reverted": hi - lo}}


@command("patch_runs")
def patch_runs(args: dict) -> dict:
    """For `patch export`: rda's patches (`runs`: how many), in the parts
    that the file has them in, with their offsets; and the input file IDA
    loaded, with its hash."""
    patches = runs()
    if over := sorted(relocs.over([(a, a + len(p)) for a, _, p in patches])):
        some = ", ".join(map(fmt.addr, over[:3])) + (", …" if len(over) > 3 else "")
        ctx.note(
            f"{len(over)} of the {len(patches)} patches ({some}) lie over a relocation, which the file still has: "
            "what links or loads it writes an address there again"
        )
    return {
        "data": {
            "input": ida_nalt.get_input_file_path() or "",
            "sha256": (ida_nalt.retrieve_input_file_sha256() or b"").hex(),
            "runs": len(patches),
            "parts": [
                {"address": fmt.addr(start), "file_offset": off, "bytes": p[start - a : end - a].hex()}
                for a, _, p in patches
                for start, end, off in _in_file(a, a + len(p))
            ],
        }
    }
