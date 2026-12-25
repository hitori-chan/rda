"""The types of a Linux kernel and its modules: the `btf` recovery pass.

The kernel keeps its types in itself, stripped or not, as BTF (`btf.py`),
and so does each module: nearly every function's prototype, and every
structure. IDA 9.5 doesn't read them. A module's go on from its kernel's,
so they need that very build's: the file `rda open --btf` names, else the
running kernel's or an installed one's, if the module is of that release.
Of one built outside the kernel's tree too, whose own list of the kernel's
types (`.BTF.base`) is short.

A function written in assembly has the prototype `void f(void)`, whatever
it takes: its code or a call of it tells (`_untrue`), and it keeps the one
IDA has."""

import bisect
import contextlib
import json
import mmap
import os
import re
import zlib
from typing import NamedTuple

import ida_auto
import ida_bytes
import ida_ida
import ida_idp
import ida_loader
import ida_nalt
import ida_name
import ida_offset
import ida_typeinf
import ida_ua
import ida_xref

from . import annot, btf, btftypes, ctx, elf, err, fmt, ida, linux, names, origin, relocs

_NODE = "$ rda btf"
_BLOB = "T"
_RELEASED = "/sys/kernel/btf/vmlinux", "/usr/lib/modules/{}/build/vmlinux", "/usr/lib/debug/lib/modules/{}/vmlinux"
_BANNER = re.compile(rb"Linux version (\d\S*) \(")
_READ, _WRITTEN = 2, 1  # reg_access_t's
_REP, _COUNT = 2 | 4, 1  # `rep stosd`: IDA doesn't say that it reads ecx
_LOOKED = 16  # instructions looked at, before a call and at a function's start
_CALLS = 64
_INLINE = ".altinstr_replacement"  # what the kernel writes over other code as it starts


def run() -> dict:
    from . import decomp

    kept = _kept()
    given = _given.pop() if _given else None
    if ida_ida.inf_get_filetype() != ida_ida.f_ELF or not _may_have() and not os.path.isfile(_input()):
        return {}
    with _file() as f:
        if elf.section(f, ".debug_info") is not None:
            return {}  # IDA read more from there
        own, module = _own(f), elf.section(f, ".modinfo")
        if module is None and own is None:
            return {}
        few, release = elf.section(f, ".BTF.base"), _release(module or b"")
        symbols = None if relocs.is_object() else elf.symbols(f)
    b, kernel = _whole(own, few, module is not None, release, given, kept)
    if b is None:
        return {}
    mine = b.functions() if own else {}
    theirs = (b.base.functions() if b.base else {}) if own else b.functions()
    found: dict[int, tuple[str, int]] = {}  # where a function is → its name, and its prototype
    for ea, name in _here(symbols):
        if i := mine.get(name):
            found.setdefault(ea, (name, i))
    for ea, name in _elsewhere():
        if i := theirs.get(name):
            found[ea] = name, i
    # with a person's among the roots, so that what they name keeps its name
    try:
        types = btftypes.Types(b, {i for _, i in found.values()}, set(kept.get("types", ())))
    except ValueError as e:
        ctx.note(f"its BTF is broken, {e}: nothing of it was read")
        return {}
    ours, at = kept.get("ours", {}), {}
    record = {"kernel": kernel, "types": sorted({*kept.get("types", ()), *types.names}), "ours": ours}
    if kernel:
        record["crc"] = (b.base or b).crc()
    _keep(record)  # before there is one: if this ends here, the next run knows them for its own
    types.make()
    if types.refused:
        ctx.note(f"IDA has no layout as that of {', '.join(types.refused)}: there they have their size, and no members")
    for ea, (name, i) in found.items():
        if not _is_persons(ea, name, ours) and not (b.type(i)[3:] == (0, ()) and _untrue(ea)):
            at[ea] = types.asmlinkage(i) if types.regparm and _on_stack(ea, types.of(i)) else types.of(i)
    with _misplaced(symbols):
        done = [ea for ea, t in at.items() if _apply(ea, t)]
        ida_auto.auto_wait()  # the calls of each, and what they pass
    now = {f"{ea:x}": crc for ea in done if not _is_known(ea) and (crc := _crc(ea)) is not None}
    _keep({**record, "types": sorted(types.names), "ours": {**ours, **now}})
    decomp.forget()
    return {"btf_types": len(types.names), "btf_prototypes": len(done)}


def _input() -> str:
    return ida_nalt.get_input_file_path() or ""


def _may_have() -> bool:
    """The database is of a kernel or a module, by its segments."""
    return any(ida.section(si) in (".modinfo", ".BTF") for si in ida.segments())


def _is_known(ea: int) -> bool:
    """rda's baseline tells whose prototype the function at `ea` has: not so
    of an import only data refers to, which IDA has as data, nor of what was
    there before rda first opened the database."""
    return ida.func_start(ea) == ea and not annot.unsure(ea)


def _is_persons(ea: int, name: str, ours: dict[str, int]) -> bool:
    """A person gave what is at `ea` its prototype. Where the baseline
    doesn't tell, one that is marked so, which neither this pass gave
    (`ours`) nor a library of IDA's, that has its own `timer_delete`."""
    if _is_known(ea):
        return annot.retyped(ea)
    t = ida_typeinf.tinfo_t()
    if not ida_nalt.is_userti(ea) or not ida_nalt.get_tinfo(t, ea) or _crc(ea) == ours.get(f"{ea:x}"):
        return False
    got = ida_typeinf.get_named_type(None, name, ida_typeinf.NTF_SYMU)
    of = ida_typeinf.tinfo_t()
    return not (got and of.deserialize(None, got[1], got[2]) and annot.type_text(of) == annot.type_text(t))


def _crc(ea: int) -> int | None:
    t = ida_typeinf.tinfo_t()
    return origin.crc(annot.type_text(t)) if ida_nalt.get_tinfo(t, ea) else None


def _on_stack(ea: int, t: ida_typeinf.tinfo_t | None) -> bool:
    """32-bit x86: the function at `ea` reads arguments from the stack,
    where `t` has all in registers: an `asmlinkage` one."""
    f = ida_typeinf.func_type_data_t()
    if t is None or not t.get_func_details(f) or any(a.argloc.is_stkoff() for a in f):
        return False
    return any(at > 0 for at, _ in ida.frame_vars(ea))


def _kept() -> dict:
    """What the last run read: `kernel`, its file, and the `types` it made."""
    n = ida.node(_NODE)
    b = n.getblob(0, _BLOB) if n is not None else None
    return json.loads(zlib.decompress(b)) if b else {}


def _keep(record: dict) -> None:
    node = ida.node(_NODE, create=True)
    node.delblob(0, _BLOB)
    node.setblob(zlib.compress(json.dumps(record).encode()), 0, _BLOB)


def kernel() -> str | None:
    """The file of the kernel whose types a module's go with."""
    return _kept().get("kernel")


def kernel_crc() -> int | None:
    return _kept().get("crc")


_given: list[str] = []  # the kernel `rda open --btf` names, for the run to come


def name_kernel(path: str, crc: int | None = None) -> None:
    """The next run is to read this module's types with those of the kernel
    in `path`; an error if they don't go together, or it isn't the build
    that `crc` is of."""
    file = ida_nalt.get_root_filename()
    if ida_ida.inf_get_filetype() != ida_ida.f_ELF:
        raise err.bad_args(f"{file} is no Linux module: --btf is for one", "`rda open FILE` without --btf")
    with _file() as f:
        own, few, module = _own(f), elf.section(f, ".BTF.base"), elf.section(f, ".modinfo")
        debug = elf.section(f, ".debug_info") is not None
    if module is None:
        raise err.bad_args(f"{file} is no Linux module: --btf is for one", "`rda open FILE` without --btf")
    if debug:
        ctx.note(f"{file} has debug information, which says more than BTF: --btf isn't needed")
        return
    kernel, of = _kernel(path)
    release = _release(module)
    others = _reads(own, few, kernel) is None if own is not None else bool(of and release) and of != release
    if others:
        what = (
            f"{file} is a module of {release or 'another kernel'}, not of the one in {path}{f' ({of})' if of else ''}"
        )
        if of == release:
            what = f"{file} and the kernel in {path} are both of {release}, but not of one build"
        raise err.bad_args(what, "--btf takes the very build it was made with")
    if crc is not None and crc != kernel.crc():
        raise err.bad_args(f"{path} has another kernel's types")
    _given[:] = [path]


@contextlib.contextmanager
def _file():
    try:
        with open(_input(), "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
            yield b
    except (OSError, ValueError) as e:
        raise err.not_found(f"the input file, whose types IDA doesn't keep: {e}") from e


def _own(f) -> bytes | None:
    """The file's BTF: its section, or in a kernel put together from its
    symbols alone what they say."""
    if (b := elf.section(f, ".BTF")) is not None:
        return b
    part = elf.between(f, "__start_BTF", "__stop_BTF")
    return bytes(f[part[0] : part[0] + part[1]]) if part else None


def _release(modinfo: bytes) -> str:
    """The kernel's a module is of: `7.3.10-arch1-1`."""
    for field in modinfo.split(b"\0"):
        if field.startswith(b"vermagic="):
            return field[9:].split(b" ")[0].decode(errors="replace")
    return ""


def _kernel(path: str) -> tuple[btf.Btf, str | None]:
    """A kernel's, from its vmlinux or its BTF alone; and its release, if
    that says."""
    release = os.uname().release if os.path.realpath(path).startswith("/sys/kernel/btf/") else None
    try:
        with open(path, "rb") as f:
            head = f.read(4)
            if head[:2] in (b"\x9f\xeb", b"\xeb\x9f"):
                b = head + f.read()
            else:
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
                    b = _own(m)
                    if says := _BANNER.search(m):
                        release = says[1].decode()
        if b is None:
            raise err.bad_args(
                f"{path} has no BTF",
                "--btf takes a kernel's vmlinux, not the packed vmlinuz, or /sys/kernel/btf/vmlinux",
            )
        kernel = btf.Btf(b)
    except (OSError, ValueError) as e:
        raise err.bad_args(f"{path}: {e}") from e
    if not kernel.whole():
        raise err.bad_args(f"{path} has a module's BTF, not a kernel's")
    return kernel, release


def _reads(own: bytes, few: bytes | None, kernel: btf.Btf) -> btf.Btf | None:
    """A module's with its kernel's; None if they don't go together."""
    if few is None:
        b = btf.Btf(own, kernel)
    else:
        try:
            b = btf.rebased(own, few, kernel)
        except ValueError:
            return None
    return b if b.whole() else None


def _whole(own: bytes | None, few: bytes | None, module: bool, release: str, given: str | None, kept: dict):
    """The BTF to read, and the kernel's file that is in it: for a module
    without one, the kernel's alone. None: there is none. `kept`: what the
    last run read."""
    file = ida_nalt.get_root_filename()
    try:
        if own is not None and (alone := btf.Btf(own)).whole() and few is None:
            return alone, None
    except ValueError as e:
        ctx.note(f"the types of {file} (BTF) aren't read: {e}")
        return None, None
    if not module:
        ctx.note(f"the types of {file} (BTF) aren't read: they name others that aren't in it")
        return None, None
    installed = [p.format(release) for p in _RELEASED] if release and "/" not in release else []
    if release != os.uname().release:
        installed = installed[1:]
    was = kept.get("kernel")
    for path in dict.fromkeys(p for p in (given, was, *installed) if p):
        if path != given and not os.path.isfile(path):
            continue
        try:
            kernel, _ = _kernel(path)
        except err.Err:
            if path == given:
                raise
            continue
        if own is not None:
            if (b := _reads(own, few, kernel)) is not None:
                return b, path
        elif path == given or path != was or kernel.crc() == kept.get("crc"):  # nothing in the module tells
            return kernel, path
    if was:
        ctx.note(f"the kernel {file} is of isn't in {was} any more: what was read from there stays")
        return None, None
    of = f" ({release})" if release else ""
    ctx.note(
        f"the prototypes and types of {file} go with those of its kernel{of}, which isn't here: "
        f"`rda open {fmt.word(file)} --btf VMLINUX` reads them, from the vmlinux of that build or a copy of its /sys/kernel/btf/vmlinux"
    )
    return None, None


def _here(symbols: list[tuple[int | None, elf.Symbol]] | None):
    """This file's functions, each by all the names it has there."""
    odd = 1 if ida_idp.ph_get_id() == ida_idp.PLFM_ARM and ida.width() == 4 else 0  # Thumb's mark
    if symbols is None:
        found = ((ea, name) for ea, _, name in relocs.functions())
    else:
        found = (
            (ida_loader.get_fileregion_ea(at & ~odd), s.name) for at, s in symbols if s.function and at is not None
        )
    for ea, name in found:
        if ea != ida.BADADDR and ida.section(ida.seg(ea)) == ".opd":  # 64-bit PowerPC's descriptor of it
            ea = ida.word(ea)
        if ida.func_start(ea) == ea:
            yield ea, name


def _variables(symbols: list[tuple[int | None, elf.Symbol]] | None) -> list[tuple[int, int]]:
    """From where to where each is."""
    if symbols is None:
        return relocs.variables()
    placed = [
        (ida_loader.get_fileregion_ea(at) if at is not None else None, s)
        for at, s in symbols
        if s.size and not s.function
    ]
    # `.bss` has no place in the file: as far from its address there as the rest is
    moved = next((ea - s.value for ea, s in placed if ea not in (None, ida.BADADDR)), 0)
    at = ((s.value + moved if ea is None else ea, s.size) for ea, s in placed)
    return sorted((ea, ea + size) for ea, size in at if ea != ida.BADADDR)


class _Item(NamedTuple):
    ea: int
    size: int
    flags: int
    info: ida_nalt.opinfo_t | None  # of a string, an offset or a structure
    type: ida_typeinf.tinfo_t | None
    name: str  # none if it only says where it is


def _items(start: int, size: int) -> list[_Item]:
    """What there is from `start` on, as far as IDA may lay something: to the
    first instruction, or the segment's end."""
    out, ea, end = [], start, min(start + size, ida.seg(start).end_ea)
    while ea < end and ea != ida.BADADDR:
        flags, info, t = ida_bytes.get_flags(ea), ida_nalt.opinfo_t(), ida_typeinf.tinfo_t()
        if ida_bytes.is_code(flags) and out:
            break
        named = ida_bytes.has_name(flags)
        out.append(
            _Item(
                ea,
                ida_bytes.get_item_size(ea),
                flags,
                info if ida_bytes.get_opinfo(info, ea, 0, flags) else None,
                t if ida_nalt.get_tinfo(t, ea) else None,
                ida_name.get_name(ea) if named else "",
            )
        )
        ea = ida_bytes.next_head(ea, end)
    return out


class _Laid(ida_idp.IDB_Hooks):
    """IDA lays the structure a prototype has a pointer to on what a call
    passes, and may take what an earlier call was given for that, or a number
    for an address: over the strings, or a table of the kernel's. This keeps
    what is there where the file's symbols have no such variable. Nor is a
    variable one of no size (`struct lock_class_key {}`): the kernel's have
    the address of the next."""

    def __init__(self, variables: list[tuple[int, int]]):
        super().__init__()
        self._variables = variables
        self.covered: dict[int, list[_Item]] = {}  # where one is laid → what was there
        self.right: set[int] = set()  # those of `covered` where one that belongs there was laid since

    def changing_ti(self, ea: int, kind: bytes, names: bytes) -> int:
        t = ida_typeinf.tinfo_t()
        if ida_bytes.is_loaded(ea) and not ida.is_extern(ida.seg(ea)) and t.deserialize(None, kind, names):
            if t.is_udt():
                size = t.get_size()
                self._laying(ea, 0 if size == 1 and not t.get_udt_nmembers() else size)  # C++'s empty one has 1
        return 0

    def _laying(self, ea: int, size: int) -> None:
        k = bisect.bisect_right(self._variables, (ea, ida.BADADDR)) - 1
        if size and k >= 0 and ea + size <= self._variables[k][1]:
            self.right.add(ea)
        elif ea not in self.covered or ea in self.right:
            here = _items(ea, max(1, size))
            behind = [i for i in self.covered.pop(ea, ()) if i.ea > here[-1].ea]
            self.covered[ea] = here + behind
            self.right.discard(ea)


@contextlib.contextmanager
def _misplaced(symbols: list[tuple[int | None, elf.Symbol]] | None):
    """Takes back the structures IDA lays in the block where there is none."""
    if not (variables := _variables(symbols)):
        yield
        return
    laid = _Laid(variables)
    laid.hook()
    try:
        yield
    finally:
        laid.unhook()
        for ea, items in reversed(laid.covered.items()):
            _put_back(items[1:] if ea in laid.right else items, ea not in laid.right)


def _put_back(items: list[_Item], laid: bool) -> None:
    """What was there before a structure was laid at the first of `items`
    (`laid`: it is still there), but for what IDA has laid on a part of it
    since: a variable of the file's."""
    if laid:
        first = items[0]
        if not ida_bytes.is_code(first.flags):
            if ida_bytes.get_item_head(first.ea) == first.ea:
                ida_bytes.del_items(first.ea, ida_bytes.DELIT_SIMPLE, ida_bytes.get_item_size(first.ea))
            ida_name.set_name(first.ea, "", ida_name.SN_NOWARN)
        ida_nalt.del_tinfo(first.ea)
    for k, i in enumerate(items):
        if (k or not laid) and _is_taken(i):
            continue
        if ida_bytes.is_strlit(i.flags):
            ida_bytes.create_strlit(i.ea, i.size, i.info.strtype if i.info else ida_nalt.STRTYPE_C)
        elif ida_bytes.is_data(i.flags):
            of = i.info.tid if i.info and ida_bytes.is_struct(i.flags) else ida.BADADDR
            ida_bytes.create_data(i.ea, i.flags & (ida_bytes.DT_TYPE | ida_bytes.MS_CLS), i.size, of)
            if i.info and ida_bytes.is_off0(i.flags):
                ida_offset.op_offset_ex(i.ea, 0, i.info.ri)
        if i.type:
            ida_nalt.set_tinfo(i.ea, i.type)
        if i.name and ida_name.get_name(i.ea) != i.name:
            auto = ida_name.SN_AUTO if ida_bytes.has_auto_name(i.flags) else 0
            ida_name.set_name(i.ea, i.name, ida_name.SN_NOWARN | ida_name.SN_NOCHECK | auto)


def _is_taken(i: _Item) -> bool:
    if not ida_bytes.is_unknown(ida_bytes.get_flags(i.ea)):
        return True
    return ida_bytes.next_head(i.ea, i.ea + i.size) != ida.BADADDR


def _elsewhere():
    """What a module calls of its kernel, and its own jumps there, which IDA
    calls the same."""
    for i in range(ida_name.get_nlist_size()):
        ea, name = ida_name.get_nlist_ea(i), ida_name.get_nlist_name(i)
        si = ida.seg(ea)
        if si is None:
            continue
        if ida.is_extern(si):
            yield ea, name.removeprefix("__imp_")
        elif ida.func_start(ea) == ea and (to := ida.thunk_target(ea)) is not None and ida.is_extern(ida.seg(to)):
            yield ea, names.undeduplicated(name)


def _apply(ea: int, t: ida_typeinf.tinfo_t | None) -> bool:
    if t is None:
        return False
    if ida.func_start(ea) == ea and ida.is_noret(ea):  # BTF doesn't say
        f = ida_typeinf.func_type_data_t()
        t.get_func_details(f)
        f.flags |= ida_typeinf.FTI_NORET
        t = ida_typeinf.tinfo_t()
        t.create_func(f)
    return bool(ida_typeinf.apply_tinfo(ea, t, ida_typeinf.TINFO_DEFINITE))


def _untrue(ea: int) -> bool:
    """The function at `ea` isn't `void f(void)`: its code reads what a
    caller left in a register, or a call of it has just put an argument in
    one, or reads one it was free to change. No compiler does so without a
    reason. Of one that inline assembly calls (`alternative_call`) nothing
    tells."""
    given, result = _registers()
    if not given:
        return True
    free = {*given, result}
    if not ida.is_extern(ida.seg(ea)) and _reads_first(ea, free):
        return True
    calls = [x.frm for x in ida.refs_to(ea) if x.iscode]
    if any((si := ida.seg(c)) is not None and ida.section(si) == _INLINE for c in calls):
        return True
    return any(_passes(c, set(given)) or _reads_next(c, free) for c in calls[:_CALLS])


def _registers() -> tuple[list[int], int]:
    """Those that arguments come in, and the one a result does, as IDA
    numbers them; none if they come on the stack."""
    if ida_ida.inf_get_procname() == "metapc" and ida.width() == 4:
        return [0, 2, 1], 0
    t, f = ida_typeinf.tinfo_t(), ida_typeinf.func_type_data_t()
    ida_typeinf.parse_decl(t, None, "__int64 f(void *, void *, void *, void *);", ida_typeinf.PT_SIL)
    if not t.get_func_details(f):
        return [], 0
    return [a.argloc.reg1() for a in f if a.argloc.is_reg1()], f.retloc.reg1()


def _accesses(ea: int) -> tuple[int, set[int], set[int], bool]:
    """The instruction at `ea`: its size, the registers it reads and writes,
    and whether another than the next may follow it."""
    insn, found = ida_ua.insn_t(), ida_idp.reg_accesses_t()
    if not ida_bytes.is_code(ida_bytes.get_flags(ea)) or not (size := ida_ua.decode_insn(insn, ea)):
        return 0, set(), set(), True
    if linux.is_nop(ea):  # one of several bytes names a register
        return size, set(), set(), False
    away = ida_idp.is_call_insn(insn) or ida_idp.is_basic_block_end(insn, True)
    if not ida_idp.ph_get_reg_accesses(found, insn, 0):
        return size, set(), set(), True
    read = {a.regnum for a in found if a.access_type & _READ}
    if insn.get_canon_mnem() == "push":  # to keep it, or for the room
        read = set()
    elif ida_ida.inf_get_procname() == "metapc" and insn.auxpref & _REP:
        read.add(_COUNT)
    return size, read, {a.regnum for a in found if a.access_type & _WRITTEN}, away


def _reads_first(ea: int, regs: set[int]) -> bool:
    """The code from `ea` on reads one of `regs` before it writes it."""
    left = set(regs)
    for _ in range(_LOOKED):
        size, read, written, away = _accesses(ea)
        if read & left:
            return True
        if away:
            to = [x.to for x in ida.refs_from(ea) if x.type in (ida_xref.fl_JN, ida_xref.fl_JF)]
            if len(to) != 1 or ida_bytes.is_flow(ida_bytes.get_flags(ea + size)):
                return False
            ea = to[0]
            continue
        left -= written
        ea += size
    return False


def _passes(call: int, regs: set[int]) -> bool:
    """One of `regs` is written before `call`, and not read in between."""
    ea, left = call, set(regs)
    for _ in range(_LOOKED):
        if not ida_bytes.is_flow(ida_bytes.get_flags(ea)) or any(x.iscode for x in ida.refs_to(ea)) and ea != call:
            return False
        ea = ida_bytes.prev_head(ea, 0)
        _, read, written, away = _accesses(ea)
        if away:
            return False
        left -= read
        if ida_ua.ua_mnem(ea) == "pop":  # what was kept, or the room it was for
            left -= written
        if written & left:
            return True
    return False


def _reads_next(call: int, regs: set[int]) -> bool:
    """One of `regs` is read behind `call` before it is written."""
    size, *_ = _accesses(call)
    ea = call + size
    if not ida_bytes.is_flow(ida_bytes.get_flags(ea)):
        return False
    left = set(regs)
    for _ in range(_LOOKED):
        size, read, written, away = _accesses(ea)
        if read & left:
            return True
        left -= written
        if away or not left:
            return False
        ea += size
    return False
