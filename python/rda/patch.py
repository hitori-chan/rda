"""Patched bytes: `patch bytes`, `patch nop`, `patch ls`, `patch rm`, and what
`patch export` writes into a copy of the input.

rda keeps its own journal of the bytes it patched, each with the value it
had before (netnode `$ rda patches`; `rda undo` reverts it with the
bytes): IDA's list of patched bytes holds what its loader did too (a
kernelcache's chained fixups: 700,000 bytes), and its originals are the
file's, not what a patch replaced. Code under a patch is decoded again;
`before.py` has what that changes around it."""

import json

import ida_auto
import ida_bytes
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

from . import before, ctx, err, fact, fmt, frames, giveback, hooks, ida, names, patchnotes, relocs
from .decomp import forget
from .edit import exact, point
from .registry import command
from .search import parse_hex

MAX = 1 << 16  # bytes one patch may write


def _runs() -> dict[int, dict]:
    """The journal: {start: {"was": hex, "now": hex, "noted": before.py has
    its notes, which one that 0.56 made lacks}}."""
    n = ida.node(patchnotes.NODE)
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
    n = ida.node(patchnotes.NODE, create=True)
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
    n = ida.node(patchnotes.NODE)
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
        patchnotes.now[0] = None


def _redo(ea: int, size: int, back: bool, noted: bool) -> None:
    end, was = ea + size, set()
    h = ida_bytes.get_item_head(ea)
    while h > ea - 16 and _undefined(h, was) and _undefined(h - 1, was):
        h -= 1  # to the start of what a patch before left undefined
    f, after, seg = ida.func_start(ea), ida_bytes.get_item_end(end - 1), ida.seg(ea)
    stack, frame = _stack(f, after), frames.variables(f) if f is not None else {}
    near = {g for g in (f, *ida.functions(ea, end + 16), ida.func_start(after)) if g is not None}
    patches = [(at, at + len(now)) for at, _, now in runs()]
    in_c = {g: fact.in_c(g) for g in near}
    of = ea, end, near, patches
    there = patchnotes.now[0] = giveback.GiveBack(*of, noted) if back else before.Before(*of)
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
        if f is not None and fact.guessed(f):  # from the code before
            fact.by_name(f)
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
            fact.far_no_more(there.near)
        for g, what in in_c.items():  # Hex-Rays forgets the names of variables that leave the frame meanwhile
            if ida.func_start(g) == g:
                fact.say_in_c(g, what)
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
            fact.undefine(h, old - h)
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
        patchnotes.now[0].see(head)
        if ida.func_start(head) == head:
            _new_start(head, after, (frm, op.addr))
        else:
            fact.undefine(head, after - head)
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
    n = ida.node(patchnotes.NODE, create=True)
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
    far, sizes = ida_funcs.FUNC_FAR, was[fact.FRAME, f]
    if sizes is None:
        return
    if (ida_funcs.get_func_flags(f) ^ was[fact.FLAGS, f]) & far:
        frames.make(f, sizes, was[fact.FLAGS, f])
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
        self.guessed = fact.guessed(f)
        self.typed = not self.guessed and ida_nalt.get_tinfo(self.type, f)
        self.whose = ida_nalt.get_aflags(f) & fact.TYPED
        self.comments = {rep: c for rep in (False, True) if (c := ida_funcs.get_func_cmt_ea(f, rep))}
        self.in_c = fact.in_c(f)

    def again(self, f: int, new: bool) -> None:
        """Said of the function at `f`; `new`: it was dropped, and made."""
        if self.typed:
            fact.give_type(f, self.type, self.whose)
        elif new or self.guessed:
            fact.by_name(f)
        else:
            ida_nalt.del_tinfo(f)
        for rep, c in self.comments.items() if new else ():
            ida_funcs.set_func_cmt_ea(f, c, rep)
        fact.say_in_c(f, self.in_c)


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
        patchnotes.now[0].moved[after] = start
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


def file_offset(ea: int) -> int:
    off = ida_loader.get_fileregion_offset(ea)
    return off if off is not None and off >= 0 else -1


def _in_file(start: int, end: int) -> list[tuple[int, int, int]]:
    """[start, end) as the file has it: [(start, end, offset, or -1)]. Two
    segments that meet in memory may be far from each other there."""
    out: list[tuple[int, int, int]] = []
    for ea in range(start, end):
        off = file_offset(ea)
        if out and off == (out[-1][2] + ea - out[-1][0] if out[-1][2] >= 0 else -1):
            out[-1] = out[-1][0], ea + 1, out[-1][2]
        else:
            out.append((ea, ea + 1, off))
    return out


def write(ea: int, data: bytes, label: str) -> dict:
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
    return write(ea, data, f"patch bytes {names.loc(ea)} {data.hex()}")


def nop(ea: int, size: int) -> bytes:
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
        out += nop(cur, insn.size)
        cur += insn.size
    return write(ea, out, f"patch nop {names.loc(ea)} -n {n}")


@command("patch_ls")
def patch_ls(args: dict) -> dict:
    def row(a: int, was: bytes, now: bytes) -> dict:
        off = file_offset(a)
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
