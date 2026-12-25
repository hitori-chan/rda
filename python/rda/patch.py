"""Patched bytes: `patch bytes`, `patch nop`, `patch asm`, `patch ls`,
`patch rm`, and what `patch export` writes into a copy of the input.

rda keeps its own journal of the bytes it patched, each with the value it
had before (netnode `$ rda patches`; `rda undo` reverts it with the
bytes): IDA's list of patched bytes holds what its loader did too (a
kernelcache's chained fixups: 700,000 bytes), and its originals are the
file's, not what a patch replaced. Code under a patch is decoded again."""

import json
import re

import ida_auto
import ida_bytes
import ida_frame
import ida_funcs
import ida_hexrays
import ida_ida
import ida_idp
import ida_lines
import ida_loader
import ida_nalt
import ida_name
import ida_segregs
import ida_typeinf
import ida_ua
import ida_xref
import idautils

from . import ctx, err, fmt, hooks, ida, names, relocs, target
from .decomp import forget
from .edit import comments_at, exact, peoples, point
from .registry import command
from .search import parse_hex

MAX = 1 << 16  # bytes one patch may write
NODE = "$ rda patches"


def _runs() -> dict[int, dict]:
    """The journal: {start: {"was": hex, "now": hex}}."""
    n = ida.node(NODE)
    if n is None:
        return {}
    return {int(ea, 16): d for ea, d in json.loads(n.getblob(0, _BLOB) or b"{}").items()}


_BLOB = "J"
_PLACED = re.compile(r"(var|arg)_[0-9A-F]+$")  # a stack variable IDA names by its place
_LOST = "C"  # by address: a patch took an instruction away there, and left none
_END = "E"  # by a function's start: where it ended before a patch moved that


def runs() -> list[tuple[int, bytes, bytes]]:
    """(address, before, now) of each run rda patched, in address order."""
    return [(ea, bytes.fromhex(d["was"]), bytes.fromhex(d["now"])) for ea, d in sorted(_runs().items())]


def _record(ea: int, was: bytes, now: bytes) -> None:
    """Journal [ea, ea+len(now)): runs it overlaps or touches merge into
    one, each byte keeping the value it had before rda first patched it."""
    lo, hi = ea, ea + len(now)
    before = {ea + i: b for i, b in enumerate(was)}
    kept = {}
    for start, w, n in runs():
        if start <= hi and start + len(w) >= lo:
            for i, b in enumerate(w):
                before[start + i] = b  # the first value wins: the original
            lo, hi = min(lo, start), max(hi, start + len(w))
        else:
            kept[start] = (w, n)
    kept[lo] = (bytes(before.get(a, ida_bytes.get_byte(a)) for a in range(lo, hi)), ida.read(lo, hi - lo) or b"")
    _keep(kept)


def _keep(found: dict[int, tuple[bytes, bytes]]) -> None:
    """The journal: these runs."""
    n = ida.node(NODE, create=True)
    n.delblob(0, _BLOB)
    if found:
        text = json.dumps({f"{ea:x}": {"was": w.hex(), "now": now.hex()} for ea, (w, now) in found.items()})
        n.setblob(text.encode(), 0, _BLOB)


KEEP = ida_bytes.DELIT_KEEPFUNC | ida_bytes.DELIT_NOTRUNC
"""The function that starts or runs through bytes made undefined stays."""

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


class _Dropped(ida_idp.IDB_Hooks):
    """The functions IDA drops meanwhile: {start: someone, or the file, said
    something of it}."""

    def __init__(self):
        super().__init__()
        self.starts = {}
        self.moved = {}  # a function's start meanwhile (`_new_start`): its own
        self.said = {}  # of those a patch goes over the start of

    def deleting_func(self, pfn):
        ea = pfn.start_ea
        known = ida_bytes.has_name(ida_bytes.get_flags(ea)) or ida_nalt.is_userti(ea)
        known = known or any(ida_funcs.get_func_cmt_ea(ea, rep) for rep in (False, True))
        self.starts[self.moved.get(ea, ea)] = known
        return 0

    def make_again(self) -> None:
        """Those that start in the patch, past its first instruction: what
        runs on into one makes IDA drop it."""
        for f in sorted(self.starts.keys() & self.said.keys()):
            if ida.func_start(f) is None and ida_funcs.add_func(f):
                self.said[f].again(f, True)
        ida_auto.auto_wait()

    def say(self, back: bool) -> None:
        """Says which are gone. As a patch goes, one with nothing said of it
        was the patch's own."""
        gone = sorted(f for f, known in self.starts.items() if ida.func_start(f) != f and (known or not back))
        if gone:
            which = ", ".join(f"{names.loc(f)} ({fmt.addr(f)})" for f in gone)
            ctx.note(
                f"no function now, nor what was said of it: {which}; `rda undo` brings it back, `patch rm` doesn't"
            )


_dropped: list[_Dropped] = []  # the running patch's


def _ends(ends: dict[int, int], back: bool) -> None:
    """The functions of `ends`, where each ended before: IDA moves the end
    as new code runs on into what is behind, and not back with the code. So
    a patch notes it, and `patch rm` of the last one in the function sets it."""
    n = ida.node(NODE, create=True)
    for f, before in ends.items():
        was, now = n.altval(f, _END), ida.func_end(f)
        if now is None:
            continue
        if not back:
            if now != before and not was:
                n.altset(f, before, _END)
        elif was and not any(f <= at < max(was, now) for at, _, _ in runs()):
            if now != was:
                ida_funcs.set_func_end(f, was)
            n.altdel(f, _END)


def _redo_code(ea: int, size: int, back: bool = False) -> None:
    """Code under new bytes: decoded again, and the decompiler told. Its
    function stays, and what people wrote beside it. IDA's own analysis
    would stop at the first of several NOPs. `back`: the bytes are those
    from before a patch."""
    end, was, noted = ea + size, set(), []
    h = ida_bytes.get_item_head(ea)
    while h > ea - 16 and _undefined(h, was) and _undefined(h - 1, was):
        h -= 1  # to the start of what a patch before left undefined
    start = h
    f, after = ida.func_start(ea), ida_bytes.get_item_end(end - 1)
    stack, frame = _stack(f, after), _frame(f)[1] if f is not None else {}
    far = _is_far(f)
    ends = {g: ida.func_end(g) for g in (f, *ida.functions(ea, end), ida.func_start(after)) if g is not None}
    dropped = _Dropped()
    _dropped[:] = [dropped]
    dropped.hook()
    with hooks.analysis():
        for g in list(ida.functions(ea + 1, end)):
            dropped.said[g] = _Said(g)
        while h < end:
            h = _decode(h, end, was, noted, back) if _readable(h, was) else ida_bytes.get_item_end(h)
        ida_auto.auto_wait()
        dropped.make_again()
        now = _stack(f, after)
        if now != stack and None not in (stack, now):
            _new_frame(f, frame, now - stack)
        if f is not None and ida.func_start(f) == f:
            _right_frame(f, frame, far)
        if f is not None and _guessed(f):  # from the code before
            ida_nalt.del_tinfo(f)
        _ends(ends, back)
    dropped.unhook()
    dropped.say(back)
    for b, kind, text in noted:
        ida_bytes.set_cmt(b, text, kind == "repeatable")
    _say_lost(start, h, was)
    forget()


def _decode(at: int, end: int, was: set[int], noted: list, back: bool) -> int:
    """The code at `at`, instruction by instruction, up to `end` and the
    next one that is there already, or to data; where it stopped. Past
    `end`, a patch's only while it runs on: what a jump leaves of an
    instruction would take the next function's code for its own. `was` gets
    the bytes that were code, `noted` people's comments on them."""
    insn, h = ida_ua.insn_t(), at
    while _readable(h, was) and (h < end or h < end + PAST and _undefined(h, was) and (back or _runs_to(h))):
        n = max(ida_ua.decode_insn(insn, h), 0)
        old = h
        while old < h + max(n, 1) and _readable(old, was):  # what lies under it
            stop = ida_bytes.get_item_end(old)
            if ida_bytes.is_code(ida_bytes.get_flags(old)):
                was.update(range(old, stop))
            old = stop
        if found := [c for b in range(h, old) for c in comments_at(b)]:
            noted += peoples(found)
        if n:
            _split(insn)
        if ida.func_start(h) == h and n not in (0, ida_bytes.get_item_end(h) - h):
            _new_start(h, old)
        else:
            ida_bytes.del_items(h, KEEP, old - h)
        h += ida_ua.create_insn(h) or 1
    ida_auto.plan_range(at, h)
    return h


def _split(insn: ida_ua.insn_t) -> None:
    """The instruction that `insn` jumps into the middle of (`ADRL` is two)
    is read again as two. IDA would do so too, and drop the function that
    starts with it, with all people said of it."""
    for op in insn.ops:
        if op.type not in (ida_ua.o_near, ida_ua.o_far) or not ida_bytes.is_tail(ida_bytes.get_flags(op.addr)):
            continue
        head = ida_bytes.get_item_head(op.addr)
        if not ida_bytes.is_code(ida_bytes.get_flags(head)):
            continue
        after = ida_bytes.get_item_end(head)
        frm = insn.ea if ida_bytes.is_code(ida_bytes.get_flags(insn.ea)) else after
        if ida.func_start(head) == head:
            _new_start(head, after, (frm, op.addr))
        else:
            ida_bytes.del_items(head, KEEP, after - head)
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


def _is_far(f: int | None) -> bool:
    """The function at `f` returns to another code segment, by its flags."""
    return f is not None and ida.func_start(f) == f and bool(ida_funcs.get_func_flags(f) & ida_funcs.FUNC_FAR)


def _guessed(f: int) -> bool:
    """The function at `f` has the prototype the decompiler gave it."""
    return bool(ida_nalt.get_aflags(f) & ida_nalt.AFL_HR_GUESSED_FUNC) and not ida_nalt.is_userti(f)


def _frame(f: int) -> tuple[ida_typeinf.tinfo_t, dict[int, tuple[int, str]]]:
    """The frame of the function at `f`, and its variables: {where from the
    return address: (index, name)}."""
    t, d = ida_typeinf.tinfo_t(), ida_typeinf.udt_type_data_t()
    if not ida_frame.get_func_frame_ea(t, f) or not t.get_udt_details(d):
        return t, {}
    base = ida_frame.frame_off_retaddr_ea(f)
    special = ida_frame.is_special_frame_member
    return t, {m.offset // 8 - base: (i, m.name) for i, m in enumerate(d) if not special(t.get_udm_tid(i))}


def _new_frame(f: int, old: dict[int, tuple[int, str]], moved: int) -> None:
    """The frame of the function at `f` made anew, where a patch left the
    stack `moved` bytes from where it was: IDA names no variable again in one
    it emptied. A name of the frame before (`old`) that IDA doesn't find by
    itself goes where it was."""
    ida_frame.del_frame_ea(f)
    ida_funcs.reanalyze_function_ea(f)
    ida_auto.auto_wait()
    t, new = _frame(f)
    there = {name for _, name in new.values()}
    for at, (_, name) in old.items():
        if name in there or _PLACED.match(name):
            continue
        for i, given in (new[x] for x in (at + moved, at) if x in new):
            if _PLACED.match(given):
                t.rename_udm(i, name)
                break


def _right_frame(f: int, old: dict[int, tuple[int, str]], far: bool) -> None:
    """The function at `f` far only if it was: IDA may call it so as its
    start moves, and its frame has another return address then, or there is
    nothing in it. Hex-Rays gives no C with such a frame."""
    if _is_far(f) != far:
        ida_funcs.set_func_flag(f, ida_funcs.FUNC_FAR, far)
        _new_frame(f, old, 0)
        ida_funcs.set_func_flag(f, ida_funcs.FUNC_FAR, far)  # the analysis may say it again
    if not ida_frame.get_func_frame_ea(ida_typeinf.tinfo_t(), f):
        ida_frame.del_frame_ea(f)


class _Said:
    """What was said of the function at `f`, to say again as it is made anew:
    its prototype (the decompiler's guess was from the code before), its
    comments, and what people said in its C. Hex-Rays has that by the
    function's start, and drops it as that moves."""

    def __init__(self, f: int):
        self.type = ida_typeinf.tinfo_t()
        self.typed = not _guessed(f) and ida_nalt.get_tinfo(self.type, f)
        self.sure = ida_typeinf.TINFO_DEFINITE if ida_nalt.is_userti(f) else ida_typeinf.TINFO_GUESSED
        self.comments = {rep: c for rep in (False, True) if (c := ida_funcs.get_func_cmt_ea(f, rep))}
        self.in_c = []
        if not ida_hexrays.init_hexrays_plugin():
            return
        lvars = ida_hexrays.lvar_uservec_t()
        if ida_hexrays.restore_user_lvar_settings(lvars, f):
            self.in_c.append((ida_hexrays.save_user_lvar_settings, lvars))
        for what in ("cmts", "numforms", "iflags", "unions", "labels"):
            if (said := getattr(ida_hexrays, f"restore_user_{what}")(f)) is not None:
                self.in_c.append((getattr(ida_hexrays, f"save_user_{what}"), said))

    def again(self, f: int, new: bool) -> None:
        """Said of the function at `f`; `new`: it was dropped, and made."""
        if new and self.typed:
            ida_typeinf.apply_tinfo(f, self.type, self.sure)
        for rep, c in self.comments.items() if new else ():
            ida_funcs.set_func_cmt_ea(f, c, rep)
        for save, what in self.in_c:
            save(f, what)


def _new_start(start: int, after: int, jump: tuple[int, int] | None = None) -> None:
    """The first instruction of the function at `start` made anew, of
    another length: IDA keeps the one a function starts with. So the
    function starts at `after` meanwhile, and its name goes there with it.
    One that has no more than this, or that IDA drops as it has no more
    left, is made again. `jump`: one that makes two of it (`_two`)."""
    end = max(ida.func_end(start) or after, after)
    named = [
        (ea, ida_name.get_name(ea), ida_name.is_public_name(ea))
        for ea in (start, after)
        if ida_bytes.has_name(ida_bytes.get_flags(ea))
    ]
    said = _Said(start)
    more = ida.func_start(after) == start  # else `after` may be the next function's
    if more:
        _dropped[0].moved[after] = start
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
    said.again(start, gone)
    if any((ida_name.get_name(ea), ida_name.is_public_name(ea)) != (name, public) for ea, name, public in named):
        for ea in (start, after):
            ida_name.set_name(ea, "", ida_name.SN_NOWARN)
        for ea, name, public in named:
            flags = ida_name.SN_NOWARN | ida_name.SN_NOCHECK
            ida_name.set_name(ea, name, flags | (ida_name.SN_PUBLIC if public else 0))


def _file_offset(ea: int) -> int:
    off = ida_loader.get_fileregion_offset(ea)
    return off if off is not None and off >= 0 else -1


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


def _to(text: str, line: str) -> int:
    try:
        return target.must_map(target.resolve(text, fuzzy=False), text)
    except err.Err as e:
        raise err.bad_args(f"patch asm: `{line}`: {e.msg}", e.hint) from None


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
        for j, o in enumerate(ops):  # name@PAGEOFF: the low 12 bits
            ops[j] = _PAGE.sub(lambda g, line=line: f"#{_to(g[1], line) & 0xFFF:#x}" if g[2] else g[0], o)
        k = _TARGETS.get(m)
        if k is None and m.startswith(("b.", "bc.")):
            k = 0
        if k is None and m in _LITERAL and len(ops) == 2 and not ops[1].startswith(("[", "#")):
            k = 1
        if k is not None and k < len(ops):
            o = ops[k]
            g = _PAGE.fullmatch(o)
            if g is not None or not o.startswith("#"):
                to = _to(g[1] if g is not None else o, line)
                off = (to & ~0xFFF) - (pc & ~0xFFF) if m == "adrp" else to - pc
                ops[k] = f"#{off}"
        out.append(f"{mn} {', '.join(ops)}".strip())
    return out


def _code(ea: int, size: int) -> str:
    """The instructions at [ea, ea+size), as `dis` prints them."""
    out = []
    for h in idautils.Heads(ea, ea + size):
        out.append(ida_lines.tag_remove(ida_lines.generate_disasm_line(h, ida_lines.GENDSM_FORCE_CODE) or ""))
    return "; ".join(" ".join(x.split()) for x in out)


@command("patch_asm")
def patch_asm(args: dict) -> dict:
    """x86: IDA's assembler. AArch64: `assemble` the instructions for
    llvm-mc (the CLI runs it), then `hex` the bytes it made."""
    ea = exact(args["target"])
    lines = instructions(args["code"])
    if not lines:
        raise err.bad_args("patch asm: no instructions", "`rda patch asm ADDR 'MOV X0, #0; RET'`")
    label = f"patch asm {names.loc(ea)} {'; '.join(lines)}"
    ph = ida_idp.ph_get_id()
    if args.get("hex") is not None:
        data = bytes.fromhex(args["hex"])
    elif ph == ida_idp.PLFM_386:
        data = b""
        for line in lines:
            ok, b = idautils.Assemble(ea + len(data), line)
            if not ok:
                raise err.bad_args(
                    f"patch asm: IDA's assembler takes no `{line}`",
                    "on x86 it reads 16- and 32-bit instructions, numbers as `10h`; `rda patch bytes` writes any code",
                )
            data += b
    elif ph == ida_idp.PLFM_ARM and ida_ida.inf_is_64bit():
        triple = "aarch64_be" if ida_ida.inf_is_be() else "arm64e-apple-darwin"
        return {"data": {"assemble": {"triple": triple, "lines": _a64(ea, lines)}}}
    else:
        raise err.bad_args(
            "patch asm assembles x86 (IDA's assembler) and AArch64 (llvm-mc)",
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
    kept = {a: (w, p) for a, w, p in runs() if a != start}
    for s, e in ((start, lo), (hi, end)):  # what stays patched
        if s < e:
            kept[s] = (was[s - start : e - start], now[s - start : e - start])
    _keep(kept)
    _redo_code(lo, hi - lo, back=True)
    return {"data": {"address": fmt.addr(lo), "loc": names.loc(lo), "reverted": hi - lo}}


@command("patch_runs")
def patch_runs(args: dict) -> dict:
    """For `patch export`: rda's patches with their file offsets, and the
    input file IDA loaded, with its hash."""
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
            "runs": [{"address": fmt.addr(a), "file_offset": _file_offset(a), "bytes": p.hex()} for a, _, p in patches],
        }
    }
