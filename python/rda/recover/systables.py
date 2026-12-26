"""A kernel's tables of system calls, named from the names it keeps
itself: XNU's `syscallnames` (each BSD system call's name, by number:
"syscall", "exit", "fork", …) and `mach_syscall_name_table` (each mach
trap's: "kern_invalid", …, "_kernelrpc_mach_vm_allocate_trap" at 10).

- `sysent` holds each system call's handler, then (0x18 bytes) its 32-bit
  argument munger, its return type, its arguments' count and bytes; 0x10
  without the munger (arm64's). It is the run of entries, as many as
  names, whose handlers are functions and whose counts are a call's.
- `mach_trap_table` holds each trap's arguments' count, its 32-bit words
  and whether it returns a port, then (at 8) its handler: the run of
  entries, as many as names, whose handlers are alike where the names are
  (every `kern_invalid`).

Each handler IDA has no name for is named as XNU's symbol for it (`_read`,
`_mach_reply_port`), unless the numbers it serves have names that differ
(`nosys`'s "old creat", "21"); its comment says the numbers.

MIG subsystems (a server routine, the first message ID and the one past
the last, the biggest reply, then per ID a routine: its work, its stub,
the argument words, the descriptors, the biggest reply) are found by that
layout. A kernel keeps no MIG names: each routine's stub and
work are commented with its message ID."""

import bisect
import re

import ida_bytes
import ida_funcs
import ida_name
import ida_segment
import ida_xref

from .. import ida
from ..search import search

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_MAX_MIG = 1024  # message IDs a subsystem has, at most


def _cstr(ea: int, cap: int = 80) -> str | None:
    """The printable C string at `ea`."""
    if not ea or ida.seg(ea) is None:
        return None
    b = ida_bytes.get_bytes(ea, cap) or b""
    end = b.find(0)
    if end <= 0:
        return None
    try:
        s = b[:end].decode("ascii")
    except UnicodeDecodeError:
        return None
    return s if s.isprintable() else None


def _names(first: str, then: dict[int, str]) -> tuple[int, list[str]] | None:
    """The table of pointers to names whose entry 0 points to `first` and
    entry i to `then[i]`: its address, and its names (while its entries
    point to names)."""
    hits = (h for si in _strings() for h in search(first.encode() + b"\0", start=si.start_ea, end=si.end_ea))
    for hit in hits:
        if hit > ida.seg(hit).start_ea and ida_bytes.get_byte(hit - 1) != 0:  # the end of a longer one
            continue
        for x in ida.refs_to(hit, ida_xref.XREF_DATA):
            t = x.frm
            if ida.word(t) == hit and all(_cstr(ida.word(t + 8 * i)) == n for i, n in then.items()):
                out: list[str] = []
                while len(out) < 4096 and (n := _cstr(ida.word(t + 8 * len(out)))) is not None:
                    out.append(n)
                return t, out
    return None


def _strings() -> list:
    """The segments of C strings (`__cstring`, a kernelcache's
    `com.apple.kernel:__TEXT.__cstring`): the names' literals are there,
    and searching only them spares a database with no kernel the rest (2 s
    of a dyld cache image's)."""
    return [si for si in ida.segments() if "cstring" in si.get_name()]


def _data() -> list[tuple[int, memoryview]]:
    """Segments of data, with their words read at once: (address of the
    first word, the words)."""
    out = []
    for si in ida.segments():
        if si.get_type() in (
            ida_segment.SEG_CODE,
            ida_segment.SEG_XTRN,
            ida_segment.SEG_BSS,
        ):  # an object file's are all rwx
            continue
        start = (si.start_ea + 7) & ~7
        n = (si.end_ea - start) // 8
        b = ida_bytes.get_bytes(start, n * 8) if n > 0 else None
        if b:
            out.append((start, memoryview(b).cast("Q")))
    return out


class _Code:
    """Whether a word is the address of an instruction (a handler IDA made
    no function of, or made part of another's, too)."""

    def __init__(self):
        segs = sorted((si.start_ea, si.end_ea) for si in ida.segments() if ida.is_code_seg(si))
        self.starts = [a for a, _ in segs]
        self.ends = [b for _, b in segs]
        self.seen: dict[int, bool] = {}

    def __call__(self, w: int) -> bool:
        got = self.seen.get(w)
        if got is None:
            i = bisect.bisect_right(self.starts, w) - 1
            got = i >= 0 and w < self.ends[i] and ida_bytes.is_code(ida_bytes.get_flags(w))
            self.seen[w] = got
        return got


def _tables(count: int, stride: int, at: int, code: _Code, data: list):
    """Each address where `count` entries of `stride` bytes hold code's
    address at `at` (any of a longer run's)."""
    step, off = stride // 8, at // 8
    for start, words in data:
        n = len(words)
        run = [0] * (n + step)
        for i in range(n - off - 1, -1, -1):
            if code(words[i + off]):
                run[i] = run[i + step] + 1
        for i in range(n):
            if run[i] >= count:
                yield start + 8 * i


_ARGS = {"exit": 1, "fork": 0, "read": 3}  # what XNU's first system calls take


def _sysent(names: list[str], code: _Code, data: list) -> tuple[int, int] | None:
    """`sysent`: its address and its entries' size."""
    count = len(names)
    known = [(i, _ARGS[n]) for i, n in enumerate(names[:4]) if n in _ARGS]
    for stride in (0x18, 0x10):
        o = stride - 8  # the return type, count and bytes after the handler (and munger)
        for t in _tables(count, stride, 0, code, data):
            ok = True
            for i in range(count):
                e = t + i * stride
                ret, narg, nbytes = (
                    ida_bytes.get_dword(e + o),
                    ida_bytes.get_word(e + o + 4),
                    ida_bytes.get_word(e + o + 6),
                )
                munge = ida.word(e + 8) if stride == 0x18 else 0
                if ret > 7 or narg > 16 or nbytes > 128 or nbytes % 4 or (munge and not code(munge)):
                    ok = False
                    break
            if ok and all(ida_bytes.get_word(t + i * stride + o + 4) == n for i, n in known):
                return t, stride
    return None


def _traps(names: list[str], code: _Code, data: list) -> tuple[int, int] | None:
    """`mach_trap_table`: its address and its entries' size."""
    alike: dict[str, list[int]] = {}
    for i, n in enumerate(names):
        alike.setdefault(n, []).append(i)
    shared = [v for v in alike.values() if len(v) > 1]
    if not shared:
        return None
    for stride in (0x10, 0x18, 0x20):
        for t in _tables(len(names), stride, 8, code, data):
            if any(ida_bytes.get_byte(t + i * stride) > 16 for i in range(len(names))):  # the arguments' count
                continue
            fn = [ida.word(t + i * stride + 8) for i in range(len(names))]
            if all(len({fn[i] for i in v}) == 1 for v in shared) and len(set(fn)) >= len(alike) // 2:
                return t, stride
    return None


def _subsystems(code: _Code, data: list):
    """Each MIG subsystem: (address, first message ID, routines). A
    routine is 0x20 bytes (its work, its stub, then 32 bits each: the
    argument words, the descriptors, the reply's, the biggest reply) or,
    in an older kernel, 0x28 (a pointer to the descriptors before the
    biggest reply)."""
    for start, words in data:
        n = len(words)
        for i in range(n - 4):
            if words[i + 3] or not code(words[i]):  # a server routine, then the reserved word 0
                continue
            ea = start + 8 * i
            first, end, biggest = (ida_bytes.get_dword(ea + o) for o in (8, 0xC, 0x10))
            if not 0 < end - first <= _MAX_MIG or not 0 < biggest <= 0x100000 or first == 0:
                continue
            k = end - first
            for size in (4, 5):  # words a routine takes
                if i + 4 + k * size > n:
                    continue
                routines = []
                for r in range(k):
                    j = i + 4 + r * size
                    work, stub, argc, descr = words[j], words[j + 1], words[j + 2] & 0xFFFFFFFF, words[j + 2] >> 32
                    reply = words[j + 3] >> 32 if size == 4 else words[j + 4] & 0xFFFFFFFF
                    if (work and not code(work)) or (stub and not code(stub)) or argc > 256 or descr > 64:
                        break
                    if reply > biggest or (stub and not reply):
                        break
                    routines.append((work, stub, argc, reply))
                else:
                    if sum(1 for r in routines if r[1]) * 2 >= k:
                        yield ea, first, routines
                        break


def _note(f: int, text: str) -> None:
    """`f`'s comment, where it starts a function with none."""
    if ida.func_start(f) == f and not ida_funcs.get_func_cmt_ea(f, True):
        ida_funcs.set_func_cmt_ea(f, text, True)


def _numbers(ns: list[int]) -> str:
    from .dispatch import _selectors

    return _selectors(ns) if len(ns) <= 12 else f"{_selectors(ns[:12])}, … ({len(ns)} in all)"


def _name(f: int, names: set[str]) -> bool:
    """`f` named as XNU's symbol for the one name it serves."""
    if len(names) != 1:
        return False
    (n,) = names
    fl = ida_bytes.get_flags(f)
    if not _IDENT.match(n) or ida.func_start(f) != f or (ida_bytes.has_name(fl) and not ida_bytes.has_dummy_name(fl)):
        return False
    return bool(ida_name.set_name(f, "_" + n, ida_name.SN_NOCHECK | ida_name.SN_NOWARN))


def _handlers(kind: str, where: int, entries: list[tuple[int, int, str, str]]) -> int:
    """Name and comment each handler: (number, handler, name, what)."""
    by: dict[int, list[tuple[int, str, str]]] = {}
    for num, h, n, what in entries:
        if h:
            by.setdefault(h, []).append((num, n, what))
    named = 0
    for h, rows in by.items():
        ns = [r[0] for r in rows]
        names = {r[1] for r in rows}
        named += _name(h, names)
        if len(rows) == 1:
            num, n, what = rows[0]
            text = f"{kind} {num}, {n} (the table at {where:#x}): {what}"
        else:
            text = f"{kind}s {_numbers(ns)} (the table at {where:#x})" + (
                f", each {next(iter(names))}" if len(names) == 1 else ""
            )
        _note(h, text)
    return named


def _args(n: int, size: int | None = None) -> str:
    text = f"{n} argument{'s' if n != 1 else ''}"
    return text + (f" ({size} bytes)" if size is not None else "")


def run() -> dict:
    """Part of the `dispatch` pass: a kernel's system calls, traps and MIG
    routines."""
    if ida.width() != 8:
        return {}
    sysnames = _names("syscall", {1: "exit", 2: "fork"})
    if sysnames is None:  # no kernel here
        return {}
    code, data = _Code(), _data()
    out = {"syscalls_named": 0, "mach_traps_named": 0, "mig_subsystems": 0}
    _, names = sysnames
    found = _sysent(names, code, data)
    if found is not None:
        t, stride = found
        o = stride - 8
        rows = [
            (
                i,
                ida.word(t + i * stride),
                names[i],
                _args(ida_bytes.get_word(t + i * stride + o + 4), ida_bytes.get_word(t + i * stride + o + 6)),
            )
            for i in range(len(names))
        ]
        out["syscalls_named"] = _handlers("BSD system call", t, rows)
    trapnames = _names("kern_invalid", {10: "_kernelrpc_mach_vm_allocate_trap"})
    if trapnames is not None and (found := _traps(trapnames[1], code, data)) is not None:
        t, stride = found
        rows = [
            (i, ida.word(t + i * stride + 8), n, _args(ida_bytes.get_byte(t + i * stride)))
            for i, n in enumerate(trapnames[1])
        ]
        out["mach_traps_named"] = _handlers("mach trap", t, rows)
    for ea, first, routines in _subsystems(code, data):
        out["mig_subsystems"] += 1
        _note(ida.word(ea), f"the server routine of the MIG subsystem {first}–{first + len(routines) - 1} at {ea:#x}")
        for r, (work, stub, argc, reply) in enumerate(routines):
            what = f"MIG routine {first + r} (the subsystem {first}–{first + len(routines) - 1} at {ea:#x})"
            detail = f"{argc} argument words, a reply of at most {reply:#x} bytes"
            if stub:
                _note(stub, f"{what}: {detail}")
            if work:
                _note(work, f"the work of {what}")
    return out
