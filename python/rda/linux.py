"""Ways of Linux's code that only its own tables have, in the kernel and in
each module: the `linux` recovery pass, and what the C has of them.

- **A static key**, `if (static_branch_unlikely(&key))`, is a `nop` that
  the kernel makes a jump while the key is on; or a jump that it makes a
  `nop`. `__jump_table` has where each is, where its jump goes, and its key.
  To IDA no way leads to what is behind it: it is in no function, and the C
  is without it.
- **A warning**, `WARN_ON(…)`, is a trap the code goes on after. On x86 it
  is the `ud2` of a `BUG()`, which it doesn't: `__bug_table` tells them
  apart. IDA ends the code at both, and at the `ud1` of `__WARN_trap`.
- **`call __fentry__`** starts each function that can be traced, on x86,
  and is a `nop` unless it is. To Hex-Rays it is a call like any other,
  which leaves nothing in the registers the parameters came in.
- **`jmp __x86_return_thunk`** is a return, and `call
  __x86_indirect_thunk_rax` a call of what `rax` has. Hex-Rays knows them
  by these names alone. In a linked kernel each address has two or three
  names, of which IDA took another; in a module it gives the first to a
  jump there that it takes for a function: one after a warning.

- **`_printk(…)`** and others with a variable number of arguments
  (`variadic.py`) are functions like any other to Hex-Rays, which knows one
  by the SSE or SIMD registers it keeps, and the kernel uses none. On x86 it
  counts up to 26 parameters, and finds no C for a function that gives
  fewer; on AArch64 nine, or eight `double` before the `...`.

The pass gives each such instruction a reference to where the code goes on,
and to the key. What that isn't enough for, `before` and `_Hook` do as a
function is decompiled: the second way of a jump, which IDA forgets when it
analyses that again; a key's jump, as the read of the key that the source
has; and a trap that returns, `__WARN()`."""

import bisect
import contextlib
import json
import mmap
import re
import struct
from typing import NamedTuple

import ida_auto
import ida_bytes
import ida_funcs
import ida_hexrays as hr
import ida_ida
import ida_idp
import ida_loader
import ida_nalt
import ida_name
import ida_netnode
import ida_segment
import ida_typeinf
import ida_ua
import ida_xref

from . import annot, ctx, elf, err, fmt, hooks, ida, names, origin, relocs, variadic

_NODE = "$ rda linux"
_BLOB = "L"
_VARIADIC = "V"
_KEYS, _BUGS = "__jump_table", "__bug_table"
_NOPS = {"nop", "NOP", "HINT", "c.nop"}
_NOP_BYTES = b"\x66\x90", b"\x3e\x8d\x74\x26\x00"  # `xchg ax, ax` and 32-bit x86's `lea`, to IDA
_TRAPS = {"ud2", "BRK", "ebreak", "c.ebreak"}
_REGS = "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", *(f"r{n}" for n in range(8, 16))
# those of the kernel's functions a module may call that never return (its tools/objtool/noreturns.h, and an older
# kernel's names); not `BUG_func`, over whose calls the kernel writes others as it starts
STOPS = frozenset(
    "__fortify_panic fortify_panic usercopy_abort do_exit make_task_dead kthread_exit kthread_complete_and_exit "
    "__module_put_and_kthread_exit panic vpanic __kunit_abort kunit_try_catch_throw rust_helper_BUG".split()
)
_WARNS = "void f(const void *bug, ...);"  # `__WARN_trap`, and what is called for it
# what a format asks for: flags, width, precision (`*`: an argument too), length, kind
_ASKED = re.compile(rb"%[-+ #0]*(\*|\d*)(?:\.(\*|\d*))?(hh|h|ll|l|L|q|j|z|t|)([%a-zA-Z])")
_LONG = {b"l": "long", b"z": "long", b"t": "long", b"ll": "long long", b"L": "long long", b"q": "long long"}
_BETWEEN = 24  # instructions at most from a warning's entry to its call
_START = 5  # blocks of microcode a function's `call __fentry__` is in


class Key(NamedTuple):
    """The instruction at `ea` jumps `to` there while the key, `by` bytes
    into the variable at `of`, is on (`off`: while it is off)."""

    ea: int
    to: int
    of: int
    by: int
    off: bool


class _Ways(NamedTuple):
    keys: dict[int, Key]
    warnings: set[int]
    tracer: int | None  # `__fentry__`
    thunks: set[int]  # `__x86_indirect_thunk_rax` and its like
    all: list[int]  # keys and warnings, in order
    variadic: dict[int, str]  # a function that takes a variable number of arguments → its prototype

    def within(self, ranges: list[tuple[int, int]]) -> list[int]:
        return [
            ea for s, e in ranges for ea in self.all[bisect.bisect_left(self.all, s) : bisect.bisect_left(self.all, e)]
        ]


def run() -> dict:
    from . import recover

    if ida_ida.inf_get_filetype() != ida_ida.f_ELF:
        return {}
    thunks = _thunks()
    _return_thunk()
    keys, unread = _keys()
    read = []
    for k in keys:
        if _give(k):
            read.append(k)
        else:
            unread.append(k.ea)
    if unread and not read:
        ctx.note(
            f"{_KEYS} ({fmt.addr(min(unread))}) isn't read: rda knows no such layout, "
            "so the C lacks the code behind static keys"
        )
    elif unread:
        ctx.note(
            f"{len(unread)} of the {len(read) + len(unread)} static keys in {_KEYS} aren't read, the first at "
            f"{fmt.addr(min(unread))}: no `nop` or jump of theirs is there, or no address IDA has, "
            "so the C lacks the code behind them"
        )
    warnings, calls = _warnings()
    warnings = [ea for ea in warnings if _goes_on(ea)]
    on = warnings + [ea for ea in _reporter(list(calls)) if _goes_on(ea)]
    base = ida_nalt.get_imagebase()
    tracer = ida_name.get_name_ea(ida.BADADDR, "__fentry__")
    kept = [
        [(k.ea - base, k.to - base, k.of - base, k.by, k.off) for k in read],
        [ea - base for ea in on],
        None if tracer == ida.BADADDR else tracer - base,
        [ea - base for ea in thunks],
    ]
    node = ida_netnode.netnode(_NODE, 0, True)
    node.delblob(0, _BLOB)
    node.setblob(json.dumps(kept).encode(), 0, _BLOB)
    _known.clear()
    ida_auto.auto_wait()
    recover.callers_go_on({f for f in map(ida.func_start, [*on, *thunks]) if f is not None})
    _return_thunk()
    ida_auto.auto_wait()
    given = _variadic(tracer) if _x86_64() and (keys or warnings or tracer != ida.BADADDR) or variadic.arm64() else {}
    node.delblob(0, _VARIADIC)
    kept = given | _tell(calls)
    node.setblob(json.dumps([(f - base, c) for f, c in kept.items()]).encode(), 0, _VARIADIC)
    _known.clear()
    found = {
        "static_keys": len(read),
        "warnings": len(warnings),
        "variadic": len(given),
        "linux_ways": len(read) + len(on),
    }
    return {k: v for k, v in found.items() if v}


def _x86_64() -> bool:
    return ida_idp.ph_get_id() == ida_idp.PLFM_386 and ida.width() == 8


def _variadic(tracer: int) -> dict[int, str]:
    """The functions that take a variable number of arguments, each given
    its prototype."""
    out = {}
    for f, n in variadic.find(tracer).items():
        kinds = ["const char *" if variadic.takes_text(f, i) else "__int64" for i in range(n)]
        out[f] = f"__int64 f({', '.join(f'{k} a{i}' for i, k in enumerate(kinds, 1))}, ...);"
        _keep(f, out[f])
    return out


def _tell(calls: dict[int, bytes | None]) -> dict[int, str]:
    """What `calls`, the warnings with a message, call, with its prototype;
    each call is typed with what its message asks for. By their code alone
    Hex-Rays gives most fewer: which arguments one has, only its format
    says."""
    out = {}
    for call, message in calls.items():
        f = _target(call)
        if f is None or f not in out and not _keep(f, _WARNS):
            continue
        out[f] = _WARNS
        t, p = ida_typeinf.tinfo_t(), ida_typeinf.tinfo_t()
        if message is None or ida_nalt.get_op_tinfo(t, call, 0):  # typed by hand, or by a run before
            continue
        c = f"void f({', '.join(['const void *bug', *_asked(message)])});"
        if ida_typeinf.parse_decl(t, None, c, ida_typeinf.PT_SIL) is not None and p.create_ptr(t):
            ida_nalt.set_op_tinfo(call, 0, p)
    return out


def _asked(message: bytes) -> list[str]:
    """The types of the arguments a format asks for, in C."""
    out = []
    for width, precision, length, kind in _ASKED.findall(message):
        if kind == b"%":
            continue
        out += ["int"] * (width == b"*") + ["int"] * (precision == b"*")
        if kind in b"sp":  # `%pM` and its like: how to print what is there
            out.append("const char *" if kind == b"s" else "const void *")
        else:
            out.append(("unsigned " if kind in b"ouxX" else "") + _LONG.get(length, "int"))
    return out


def _target(call: int) -> int | None:
    return next((x.to for x in ida.refs_from(call) if x.iscode and x.type != ida_xref.fl_F), None)


def _keep(f: int, c: str) -> bool:
    """`f` has the prototype `c`, or another with `...`; not so if a person
    gave it one."""
    if ida_nalt.is_userti(f):
        return False
    t = ida_typeinf.tinfo_t()
    if not (ida_nalt.get_tinfo(t, f) and ida_typeinf.is_vararg_cc(t.get_cc())):
        if ida_typeinf.parse_decl(t, None, c, ida_typeinf.PT_SIL) is None:
            return False
        ida_typeinf.apply_tinfo(f, t, ida_typeinf.TINFO_GUESSED)
    return True


def _thunks() -> list[int]:
    """The kernel's functions that stand for one instruction, `call rax` or
    `jmp rax`, each given the name Hex-Rays knows, as the return's is."""
    _named_as("__x86_return_thunk", "__pi___x86_return_thunk")
    found = []
    for way in ("", "_call", "_jump"):
        for r in _REGS:
            name = f"__x86_indirect{way}_thunk_{r}"
            others = [f"__pi_{name}"] + [f"__x86_indirect{way}_thunk_array"] * (r == "rax")  # it is the array's first
            if (ea := _named_as(name, *others)) is not None:
                found.append(ea)
    return found


def _named_as(name: str, *others: str) -> int | None:
    """Where `name` is, given to the address if one of `others` is there."""
    if (ea := ida_name.get_name_ea(ida.BADADDR, name)) != ida.BADADDR:
        return ea
    for other in others:
        if (ea := ida_name.get_name_ea(ida.BADADDR, other)) != ida.BADADDR:
            ida_name.set_name(ea, name, ida_name.SN_NOWARN)
            return ea
    return None


def _return_thunk() -> None:
    """Gives `__x86_return_thunk` its name again, where IDA gave it to a jump
    there: that is no function, but the end of one."""
    from . import recover

    name = "__x86_return_thunk"
    jump, thunk = (ida_name.get_name_ea(ida.BADADDR, n) for n in (name, f"__imp_{name}"))
    if ida.BADADDR in (jump, thunk) or not ida.is_extern(ida.seg(thunk)):
        return
    if annot.persons(jump):
        ctx.note(
            f"IDA has the name {name} on a function of its own at {fmt.addr(jump)}, which stays since you worked on it: "
            f"the C of the others lacks what they return (`rda fn rm {fmt.addr(jump)}`, then `rda open --recover`)"
        )
        return
    if [x.to for x in ida.refs_from(jump) if x.iscode and x.type != ida_xref.fl_F] == [thunk]:
        ida_funcs.del_func(jump)  # as long as it is one, IDA gives it the name
        ida_name.set_name(jump, "", ida_name.SN_NOWARN)
        ida_name.set_name(thunk, name, ida_name.SN_NOWARN)
        recover.lengthen(ida_bytes.prev_head(jump, 0))


def _table(name: str) -> tuple[int, int] | None:
    """Where the table is: its section, or in a linked kernel the part of
    another between two symbols, by the file's (`elf.between`)."""
    for si in ida.segments():
        if ida.section(si) == name:
            return si.start_ea, si.end_ea
    ends = f"__start_{name}", f"__stop_{name}"
    try:
        with open(ida_nalt.get_input_file_path(), "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
            part = elf.between(b, *ends)
    except (OSError, ValueError) as e:
        if all(ida_name.get_name_ea(ida.BADADDR, end) == ida.BADADDR for end in ends):
            return None
        raise err.not_found(f"the input file, whose symbols say where {name} is: {e}") from e
    if part is None:
        return None
    start = ida_loader.get_fileregion_ea(part[0])  # wherever the program is now
    if start == ida.BADADDR:
        raise err.not_found(f"{name}, which the file has at {part[0]:#x}: IDA didn't load it")
    return start, start + part[1]


def is_module() -> bool:
    return any(ida.section(si) == ".modinfo" for si in ida.segments())


def _bytes(name: str, start: int, end: int) -> bytes:
    if (b := ida.read(start, end - start)) is None:
        raise err.not_found(f"the bytes of {name} at {fmt.addr(start)}")
    return b


def _keys() -> tuple[list[Key], list[int]]:
    """The table's keys; and where an entry is that lacks an address."""
    if (table := _table(_KEYS)) is None:
        if not relocs.is_object() and any(ida.section(si) == _BUGS for si in ida.segments()):
            text = f"no symbol says where {_KEYS} is, as in a stripped kernel: the C lacks the code behind static keys"
            gives = {"__fentry__": "traced functions' parameters", "__x86_return_thunk": "what functions return"}
            lost = [n for n in gives if ida_name.get_name_ea(ida.BADADDR, n) == ida.BADADDR]
            if lost and ida_idp.ph_get_id() == ida_idp.PLFM_386:
                text += (
                    f"; and {' and '.join(gives[n] for n in lost)}, until you name {' and '.join(f'`{n}`' for n in lost)} "
                    "(`rda sym rename`) and run `rda open --recover`"
                )
            ctx.note(text)
        return [], []
    start, end = table
    form = struct.Struct(_order() + ("iiq" if ida.width() == 8 else "iii"))  # each from where it is
    out, unread = [], []
    if placed := relocs.placed(start):  # IDA leaves x86-64's to the key (`R_X86_64_PC64`)
        for i in range(0, (end - start) // form.size * form.size, form.size):
            parts = [placed.get(i + by) for by in (0, 4, 8)]
            if None in parts:
                unread.append(start + i)
                continue
            (ea, a), (to, b), (of, by) = parts
            flags = of + by & 3  # a key is aligned
            out.append(Key(ea + a, to + b, of if by else of - flags, by - flags if by else 0, bool(flags & 1)))
        return out, unread
    b = _bytes(_KEYS, start, end)
    for i, (code, to, key) in enumerate(form.iter_unpack(b[: len(b) // form.size * form.size])):
        at = start + i * form.size
        out.append(Key(at + code, at + 4 + to, (at + 8 + key) & ~3, 0, bool(at + 8 + key & 1)))
    return out, unread


def _order() -> str:
    return ">" if ida_ida.inf_is_be() else "<"


def _warnings() -> tuple[list[int], dict[int, bytes | None]]:
    """The traps of `__bug_table` that are warnings, and the calls that are
    warnings with a message, each with that. An entry is where that is, then
    the source's file, line and flags, with the message or the text of the
    condition before them since 6.19: 16 bytes, 12, or 8 without a file."""
    if (table := _table(_BUGS)) is None:
        return [], {}
    start, end = table
    b = _bytes(_BUGS, start, end)
    if placed := relocs.placed(start):
        at = {i: ea + by for i, (ea, by) in placed.items()}
    else:
        at = {i: start + i + struct.unpack_from(_order() + "i", b, i)[0] for i in range(0, len(b) - 3, 4)}
    traps = {i for i, ea in at.items() if _is_trap(ea)}
    # a smaller size than the table's finds the same traps, a larger one fewer
    size = max((16, 12, 8), key=lambda n: sum(i in traps for i in range(0, len(b) // n * n, n)))
    if not traps:
        sizes = [n for n in (16, 12, 8) if len(b) % n == 0]
        size = next((n for n in sizes if all(_is_code(at.get(i, 0)) for i in range(0, len(b), n))), 0)
    entries = range(0, len(b) // size * size, size) if size else ()
    calls: dict[int, bytes | None] = {}
    for i in entries:
        if i in traps or i not in at or (led := _report(at[i])) is None:
            continue
        call, alone = led
        calls[call] = _message(at.get(i + 4)) if alone and size > 8 and call not in calls else None
    if not traps:
        if not size or entries and not calls:
            ctx.note(
                f"{_BUGS} ({fmt.addr(start)}) isn't read: rda knows no such layout or trap, "
                "so the C may end at a warning whose code goes on"
            )
        return [], calls

    def flags(by: int) -> dict[int, int]:
        return {i: struct.unpack_from(_order() + "H", b, i + by)[0] for i in entries}

    found = flags(4 if size == 8 else size - 2)
    if size == 12 and not any(found.values()) and not any(_is_file(at.get(i + 4)) for i in entries):
        found = flags(8)  # the condition's text and no file (no CONFIG_DEBUG_BUGVERBOSE): those were padding
    return [at[i] for i in entries if i in traps and found[i] & 1], calls  # BUGFLAG_WARNING


def _report(ea: int) -> tuple[int, bool] | None:
    """The call of a warning with a message, whose entry has `ea`: past the
    instruction that takes the entry's address, with the arguments' own
    before the call. And whether it is this warning's alone: no code comes
    in from elsewhere on the way."""
    insn, alone = ida_ua.insn_t(), True
    for _ in range(_BETWEEN):
        if not ida_ua.decode_insn(insn, ea):
            return None
        alone = alone and not any(x.iscode for x in ida.refs_to(ea))
        if ida_idp.is_call_insn(insn):
            f = _target(ea)
            return (ea, alone) if f is not None and _reports(f) else None
        # not `is_basic_block_end`, which is so before any address data refers to
        if insn.get_canon_feature() & ida_idp.CF_STOP or _target(ea) is not None:
            return None
        ea += insn.size
    return None


def _reports(f: int) -> bool:
    """`f` is what a warning with a message calls: `__WARN_trap`, or the
    jump there that is a static call."""
    if ida_name.get_name(f) in ("__SCT__WARN_trap", "__WARN_trap") or _mnem(f) == "ud1":
        return True
    return _mnem(f) == "jmp" and (to := _target(f)) is not None and _mnem(to) == "ud1"


def _message(ea: int | None) -> bytes | None:
    return None if ea is None or _is_file(ea) else ida_bytes.get_strlit_contents(ea, -1, 0)


def _is_file(ea: int | None) -> bool:
    """A source file's name is at `ea`."""
    return ea is not None and (ida_bytes.get_strlit_contents(ea, -1, 0) or b"").endswith((b".c", b".h", b".S"))


def _is_trap(ea: int) -> bool:
    return _is_code(ea) and _mnem(ea) in _TRAPS


def _reporter(calls: list[int]) -> list[int]:
    """The trap of `__WARN_trap`, which a warning with a message calls on x86
    since 6.19 and which returns: a `ud1`, where IDA ends the code too. By its
    name, or from one of `calls` through the jump that is a static call."""
    ea = ida_name.get_name_ea(ida.BADADDR, "__WARN_trap")
    if ea == ida.BADADDR and calls:
        ea = calls[0]
        for _ in range(2):
            ea = _target(ea) or ida.BADADDR
    si = ida.seg(ea)
    if si is None or ida.is_extern(si):
        return []
    return [ea] if _mnem(ea) == "ud1" else []


def _mnem(ea: int) -> str:
    """The instruction the bytes at `ea` are, whatever IDA took them for."""
    insn = ida_ua.insn_t()
    return insn.get_canon_mnem() if ida_ua.decode_insn(insn, ea) else ""


def _is_code(ea: int) -> bool:
    si = ida.seg(ea)  # by its type: all of an object file's may be executable
    return si is not None and si.get_type() == ida_segment.SEG_CODE


def _give(k: Key) -> bool:
    """The references of `k`, if there is a `nop` or that jump."""
    if not all(map(_is_code, (k.ea, k.to))) or ida.seg(k.of) is None:
        return False
    jumps = _jumps(k)
    if not jumps and not is_nop(k.ea) or not all(map(_decoded, (k.ea, k.to))):
        return False
    _leads(k.ea, k.to)
    # past its 8 bytes another file's variable is the next one, to IDA
    has = not k.by or (room := ida.room(k.of)) is not None and k.of + k.by < room[1]
    ida_xref.add_dref(k.ea, k.of + k.by if has else k.of, ida_xref.dr_R | ida_xref.XREF_USER)
    if jumps and _decoded(after := ida_bytes.get_item_end(k.ea)):
        _leads(k.ea, after)
    return True


def _goes_on(trap: int) -> bool:
    """The code goes on after `trap`: IDA ends it there on x86."""
    from . import recover

    if not _decoded(trap):
        return False
    after = ida_bytes.get_item_end(trap)
    flags = ida_bytes.get_flags(after)
    if ida_bytes.is_flow(flags) and ida_bytes.is_code(flags):
        return True
    if not _is_code(after) or ida_bytes.is_align(flags):
        return False
    if _named(after) or not _decoded(after):
        return False
    _leads(trap, after)
    recover.lengthen(trap)  # now: IDA's analysis makes a lone `ret` a function again
    return True


def _named(ea: int) -> bool:
    """The file has a function there, by its name: IDA's own is `nullsub_1`."""
    return ida.func_start(ea) == ea and ida_bytes.has_user_name(ida_bytes.get_flags(ea))


def _leads(ea: int, to: int) -> None:
    """Code goes on from `ea` to `to`, in one function: IDA made another of
    what nothing led to."""
    f = ida.func_start(ea)
    apart = f != to == ida.func_start(to) and not _named(to)
    if f is not None and apart and not annot.persons(to) and not any(x.iscode for x in ida.refs_to(to)):
        ida_funcs.del_func(to)
        ida_funcs.reanalyze_function_ea(f)
    ida_xref.add_cref(ea, to, ida_xref.fl_JN | ida_xref.XREF_USER)


def _decoded(ea: int) -> bool:
    """Makes code from `ea` on, over what IDA took it for: padding before an
    aligned address, or instructions it began at a wrong byte, as far as
    they differ. Not over data a person typed."""
    insn, at = ida_ua.insn_t(), ea
    while not ida_bytes.is_code(ida_bytes.get_flags(at)):
        n = ida_ua.decode_insn(insn, at)
        if not n or any(map(_typed, {ida_bytes.get_item_head(i) for i in range(at, at + n)})):
            break
        ida_bytes.del_items(at, ida_bytes.DELIT_SIMPLE, n)
        if not ida_ua.create_insn(at) or insn.get_canon_feature() & ida_idp.CF_STOP:
            break
        at += n
    return ida_bytes.is_code(ida_bytes.get_flags(ea))


def _typed(head: int) -> bool:
    return origin.claimed("data", f"{head:x}") or annot.applied(head) is not None


def is_nop(ea: int) -> bool:
    return _mnem(ea) in _NOPS or any(ida.read(ea, len(b)) == b for b in _NOP_BYTES)


def _jumps(k: Key) -> bool:
    insn = ida_ua.insn_t()
    return bool(ida_ua.decode_insn(insn, k.ea)) and any(
        o.type == ida_ua.o_near and o.addr == k.to for o in (insn.Op1, insn.Op2, insn.Op3)
    )


_known: dict[tuple, _Ways] = {}  # after how many undos, and from what image base → the database's


def _ways() -> _Ways:
    base = ida_nalt.get_imagebase()
    if (at := (hooks.undos(), base)) not in _known:
        n = ida.node(_NODE)
        b = n.getblob(0, _BLOB) if n is not None else None
        keys, warnings, tracer, thunks = json.loads(b) if b else ([], [], None, [])
        given = n.getblob(0, _VARIADIC) if n is not None else None
        known = {ea + base: Key(ea + base, to + base, of + base, by, off) for ea, to, of, by, off in keys}
        on = {ea + base for ea in warnings}
        _known.clear()
        _known[at] = _Ways(
            known,
            on,
            None if tracer is None else tracer + base,
            {ea + base for ea in thunks},
            sorted([*known, *on]),
            {f + base: c for f, c in (json.loads(given) if given else ())},
        )
    return _known[at]


def goes_on(trap: int) -> bool:
    """The code goes on after `trap`, a warning's."""
    return trap in _ways().warnings


def returns(f: int) -> bool:
    """`f` goes to what a register has, which returns to its caller: its own
    code is a call and a trap."""
    return f in _ways().thunks


def unseen(callee: int) -> bool:
    """The C has no call of `callee`: `__fentry__`, or one that stands for
    a call of what a register has."""
    ways = _ways()
    return callee == ways.tracer or callee in ways.thunks


def hook() -> bool:
    """This is a Linux kernel or module: Hex-Rays' microcode is rewritten."""
    ways = _ways()
    if not ways.all and ways.tracer is None and not ways.variadic:
        return False
    if not _hooked:
        _hooked.append(_Hook())
        _hooked[0].hook()
        with hooks.hexrays():  # IDA's window may have decompiled one since
            for f, c in ways.variadic.items():
                _keep(f, c)
    return True


def before(f: int) -> None:
    """Before Hex-Rays reads `f`: its jumps and traps go on."""
    if not hook():
        return
    ways = _ways()
    for ea in ways.within(ida.chunks(f)):
        after = ida_bytes.get_item_end(ea)
        if ea in ways.keys and not _jumps(ways.keys[ea]):
            continue  # a `nop`: it goes on
        if ida_bytes.is_code(ida_bytes.get_flags(after)):
            ida_xref.add_cref(ea, after, ida_xref.fl_F)


@contextlib.contextmanager
def held(functions: list[int]):
    """Around a decompile of `functions`: their jumps and traps go on, and
    one that takes a variable number of arguments keeps its prototype, over
    which Hex-Rays saves a guess of its own unless it is a person's."""
    mine = []
    for f in functions:
        before(f)
        c = _ways().variadic.get(f)
        if c is not None and _keep(f, c):
            ida_nalt.set_userti(f)
            mine.append(f)
    try:
        yield
    finally:
        for f in mine:
            ida_nalt.clr_userti(f)


def note(f: int) -> str | None:
    """What of the C of `f` is no instruction of it."""
    ways = _ways()
    mine = [
        ea
        for ea in (ways.within(ida.chunks(f)) if ways.keys else [])
        if ea in ways.keys and ways.keys[ea].to != ida_bytes.get_item_end(ea)  # both ways are one: no `if`
    ]
    if e := _failed.get(f):
        return f"{names.qualified(f)}: its static keys and warnings aren't in the C, which lacks code ({e})"
    if not mine:
        return None
    if gone := [ea for ea in mine if ea in _unplaced.get(f, ())]:
        return (
            f"{names.qualified(f)} tests {len(mine)} static keys, and {len(gone)} of them, the first at "
            f"{fmt.addr(gone[0])}, aren't in its C, which lacks the code behind them"
        )
    at = ", ".join(map(fmt.addr, mine[:3])) + (", …" if len(mine) > 3 else "")
    return (
        f"{names.qualified(f)} tests {'a static key' if len(mine) == 1 else f'{len(mine)} static keys'} ({at}): "
        "a `nop` or a jump there, which the kernel makes the other as the key changes; the C has it as an `if`"
    )


_hooked: list = []
_unplaced: dict[int, set[int]] = {}  # a function → its keys the microcode had no place for
_failed: dict[int, str] = {}  # a function → why its microcode is as Hex-Rays made it


def unhook() -> None:
    while _hooked:
        _hooked.pop().unhook()


class _Hook(hr.Hexrays_Hooks):
    def microcode(self, mba) -> int:
        _failed.pop(mba.entry_ea, None)
        try:
            _rewrite(mba)
        except Exception as e:  # noqa: BLE001 - IDA would only print it
            _failed[mba.entry_ea] = f"{type(e).__name__}: {e}"
        return 0


def _rewrite(mba) -> None:
    ways = _ways()
    ranges = [(r.start_ea, r.end_ea) for r in mba.mbr.ranges]
    if not mba.mbr.is_snippet():  # a function's have those outlined from it alone
        ranges += ida.chunks(mba.entry_ea)
    mine = sorted(set(ways.within(ranges)))
    for b in (mba.get_mblock(n) for n in range(min(mba.qty, _START)) if ways.tracer is not None):
        if (t := b.tail) is not None and t.opcode == hr.m_call and t.l.t == hr.mop_v and t.l.g == ways.tracer:
            b.make_nop(t)
    ends = {ida_bytes.get_item_end(ea): ways.keys[ea] for ea in mine if ea in ways.keys}
    placed: set[int] = set()
    for b in (mba.get_mblock(n) for n in range(mba.qty) if mine):
        if (k := ends.get(b.end)) is not None and b.start <= k.ea:
            _jump(mba, b, k)
            placed.add(k.ea)
        elif b.tail is not None and b.tail.ea in ways.warnings:
            _return(b.tail)
    _unplaced[mba.entry_ea] = {k.ea for k in ends.values()} - placed


def _return(trap) -> None:
    """`trap`, a call of a helper, returns."""
    if trap.opcode == hr.m_call and trap.l.t == hr.mop_h and trap.d.t == hr.mop_f:
        trap.d.f.flags &= ~hr.FCI_NORET
        trap.l.make_helper("__WARN")


def _jump(mba, b, k: Key) -> None:
    """At the block's end: `if (*(int *)key != 0) goto to`."""
    if b.tail is not None and b.tail.ea == k.ea and b.tail.opcode in (hr.m_jz, hr.m_jnz):
        return  # there already
    if b.tail is not None and b.tail.opcode == hr.m_goto:
        b.remove_from_block(b.tail)
    if k.by:  # another file's variable: IDA has a name for its first bytes alone
        value = _loaded(mba, b, k)
    else:
        value = hr.mop_t()
        value.make_gvar(k.of)
        value.size = 4
    jump = hr.minsn_t(k.ea)
    jump.opcode = hr.m_jz if k.off else hr.m_jnz
    jump.l = value
    jump.r.make_number(0, 4, k.ea)
    jump.d.make_gvar(k.to)
    b.insert_into_block(jump, b.tail)
    if k.by:
        mba.free_kreg(value.r, 4)


def _loaded(mba, b, k: Key):
    """The key's value, read through a register: at `by` bytes from the
    variable's address."""
    wide = ida.width()
    at, value = mba.alloc_kreg(wide), mba.alloc_kreg(4)
    if hr.mr_none in (at, value):
        raise RuntimeError("no register is free for a key")
    whole = hr.mop_t()
    whole.make_gvar(k.of)
    whole.size = hr.NOSIZE  # INTERR 50756 with one
    add = hr.minsn_t(k.ea)
    add.opcode = hr.m_add
    add.l.t, add.l.size, add.l.a = hr.mop_a, wide, hr.mop_addr_t(whole, 1, wide)
    add.r.make_number(k.by, wide, k.ea)
    add.d.make_reg(at, wide)
    b.insert_into_block(add, b.tail)
    load = hr.minsn_t(k.ea)
    load.opcode = hr.m_ldx
    segment = "ds" if ida_idp.ph_get_id() == ida_idp.PLFM_386 else "CS"
    load.l.make_reg(hr.reg2mreg(ida_idp.str2reg(segment)), 2)
    load.r.make_reg(at, wide)
    load.d.make_reg(value, 4)
    b.insert_into_block(load, b.tail)
    mba.free_kreg(at, wide)
    out = hr.mop_t()
    out.make_reg(value, 4)
    return out
