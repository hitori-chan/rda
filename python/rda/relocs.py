"""An object file's relocations: the `relocs` recovery pass.

A linker puts addresses where an object file (`.o`, a kernel module) has
relocations, and IDA's loader does so too, but leaves three things wrong:

- **RISC-V's jumps.** A compiler leaves even a loop's branch to the linker,
  which may shorten the code between (`R_RISCV_BRANCH`, `JAL`,
  `RVC_BRANCH`, `RVC_JUMP`). IDA ignores those, so each jumps to itself: a
  loop never ends, and the code after it is another function's.
- **RISC-V's loads from the GOT.** IDA makes none in an object file, and
  has the `ld` read the variable itself: its value for its address.
- **Other files' variables** are 8 bytes apart, for nothing says how large
  one is. On AArch64 and RISC-V the C has `theirs.field` as whichever
  variable lies there. One used past its 8 bytes gets the room it needs, at
  the end of the segment. A relocation has the offset, but on RISC-V also
  the load after it, which Hex-Rays adds to the address: there each gets
  what such a load reaches.

No patched instruction is written, and a variable one uses stays. A
function of another file that code only jumps to is made one here too, and
the `unwind` pass asks for the file's own (`functions`)."""

import bisect
from typing import NamedTuple

import ida_auto
import ida_bytes
import ida_fixup
import ida_funcs
import ida_ida
import ida_loader
import ida_nalt
import ida_name
import ida_netnode
import ida_regfinder
import ida_segment
import ida_typeinf
import ida_xref

from . import annot, elf, err, hooks, ida, origin

_SLOT = 8  # bytes IDA gives another file's variable
_REACH = 0x7F8  # how far a RISC-V load or store goes from an address, in words of 8 bytes
_PAGE = 0x1000  # where one starts on RISC-V: from the upper half of a page `%lo` is below 0, and the C loses the name
_OPERANDS = 8  # an instruction's, at most


def _object() -> elf.Object | None:
    if ida_ida.inf_get_filetype() != ida_ida.f_ELF:
        return None
    path = ida_nalt.get_input_file_path() or ""
    try:
        with open(path, "rb") as f:
            if f.read(18)[16:] not in (b"\1\0", b"\0\1"):  # ET_REL
                return None
            f.seek(0)
            return elf.read(f.read())
    except OSError as e:
        if any(ida.is_extern(si) for si in ida.segments()) and ida.seg(0) is not None:
            raise err.not_found(f"the input file, whose relocations IDA doesn't keep: {e}") from e
        return None


def is_object() -> bool:
    return _object() is not None


def _starts(o: elf.Object) -> dict[int, int]:
    """Where IDA has each section, by its number: by its bytes in the file,
    or its name if it has none there (`.bss`)."""
    out = {i: ida_loader.get_fileregion_ea(s.offset) for i, s in enumerate(o.sections) if s.held}
    named: dict[str, list[int]] = {}
    for si in ida.segments():
        named.setdefault(si.get_name(), []).append(si.start_ea)
    for i, s in enumerate(o.sections):
        if s.placed and not s.held and len(at := named.get(s.name, [])) == 1:
            out[i] = at[0]
    return out


def functions() -> list[tuple[int, int, str]]:
    """Each function an object file's symbols describe: from where to where,
    and its name. None of a linked program's."""
    o = _object()
    return [] if o is None else _functions(o, _starts(o))


def variables() -> list[tuple[int, int]]:
    """From where to where each variable is that an object file's symbols
    describe."""
    o = _object()
    if o is None:
        return []
    starts = _starts(o)
    return sorted(
        (at := starts[s.section] + s.value, at + s.size)
        for s in o.symbols
        if s.size and not s.function and s.section in starts
    )


def _functions(o: elf.Object, starts: dict[int, int]) -> list[tuple[int, int, str]]:
    odd = 1 if o.machine == elf.ARM else 0  # Thumb's mark
    return sorted(
        (starts[s.section] + (s.value & ~odd), starts[s.section] + (s.value & ~odd) + s.size, s.name)
        for s in o.symbols
        if s.function and s.size and s.section in starts
    )


def placed(section: int) -> dict[int, tuple[int, int]]:
    """The relocations of an object file's section at `section`: where each
    is in it → of what: an address and how far into it, 0 for a place in
    this file. Without those whose symbol IDA has nowhere."""
    o = _object()
    if o is None:
        return {}
    starts, out = _starts(o), {}
    for s in o.sites:
        if starts.get(s.section) != section or s.at in out or o.machine == elf.RISCV and s.type in elf.LESS:
            continue
        if s.symbol.section in starts:
            out[s.at] = starts[s.symbol.section] + s.symbol.value + s.addend, 0
        elif s.symbol.name and (ea := ida_name.get_name_ea(ida.BADADDR, s.symbol.name)) != ida.BADADDR:
            out[s.at] = ea, s.addend
    return out


def over(ranges: list[tuple[int, int]]) -> set[int]:
    """The starts of those of `ranges` a linker or loader writes into: by
    IDA's fixups, and by an object file's relocations, some of which IDA
    leaves."""
    out = {s for s, e in ranges if ida_fixup.contains_fixups(s, e - s) or _into(s)}
    if (o := _object()) is None:
        return out
    starts, wide = _starts(o), elf.EIGHT.get(o.machine, ())
    sites = sorted((starts[s.section] + s.at, 8 if s.type in wide else 4) for s in o.sites if s.section in starts)
    for s, e in ranges:
        near = sites[bisect.bisect_left(sites, (s - 8, 0)) : bisect.bisect_left(sites, (e, 0))]
        if any(at + n > s for at, n in near):
            out.add(s)
    return out


def _into(ea: int) -> bool:
    """A fixup before `ea` reaches past it."""
    at, d = ida_fixup.get_prev_fixup_ea(ea), ida_fixup.fixup_data_t()
    return at != ida.BADADDR and ida_fixup.get_fixup(d, at) and at + d.calc_size() > ea


def run() -> dict:
    o = _object()
    if o is None:
        return {}
    starts, out = _starts(o), {}
    if o.machine == elf.RISCV:
        jumps = _jumps(o, starts)
        out["relocations"] = len(jumps) + _addresses(o, starts)
        hooks.rewritten()
        if jumps:
            _whole({start: end for start, end, _ in _functions(o, starts)}, sorted(jumps))
    if o.machine in (elf.AARCH64, elf.RISCV) and (moved := _room(o, starts)):
        out["externs_moved"] = moved
    _jumped_to(o)
    ida_auto.auto_wait()
    return out


def _jumped_to(o: elf.Object) -> None:
    """Makes a function of another file's that code only jumps to, as IDA
    does of those it calls."""
    for name in {s.name for s in o.symbols if s.section == 0 and s.name}:
        ea = ida_name.get_name_ea(ida.BADADDR, name)
        si = ida.seg(ea)
        if si is None or not ida.is_extern(si) or ida.func_start(ea) is not None:
            continue
        if any(x.iscode for x in ida.refs_to(ea)):
            ida_funcs.add_func(ea, ida_bytes.get_item_end(ea))


def _write(ea: int, b: bytes) -> None:
    """As IDA's loader does: no patch (`run` tells the hooks)."""
    ida_bytes.put_bytes(ea, b)
    ida_auto.plan_range(ea, ea + len(b))


def _jumps(o: elf.Object, starts: dict[int, int]) -> list[int]:
    """Where a jump goes where its relocation says now."""
    out = []
    for s in o.sites:
        if s.type not in elf.JUMPS:
            continue
        ea = starts[s.section] + s.at
        if s.symbol.section in starts:
            to = starts[s.symbol.section] + s.symbol.value + s.addend
        elif (to := ida_name.get_name_ea(ida.BADADDR, s.symbol.name)) == ida.BADADDR:
            continue
        was = ida.read(ea, elf.JUMPS[s.type])
        if was is None or _patched(ea, len(was)):
            continue
        now = elf.jump(s.type, was, to - ea)
        if now is not None and now != was:
            _write(ea, now)
            out.append(ea)
    return out


def _patched(ea: int, n: int) -> bool:
    """Whether someone changed any of the `n` bytes at `ea`."""
    return any(ida_bytes.get_original_byte(i) != ida_bytes.get_byte(i) for i in range(ea, ea + n))


def _addresses(o: elf.Object, starts: dict[int, int]) -> int:
    """Makes each load from the GOT the address IDA has in its place."""
    high = {(s.section, s.at) for s in o.sites if s.type == elf.GOT_HI20}
    done = 0
    for s in o.sites:
        if s.type != elf.PCREL_LO12_I or (s.symbol.section, s.symbol.value) not in high:
            continue
        ea = starts[s.section] + s.at
        now = elf.address_of(ida_bytes.get_dword(ea))
        if now is not None and not _patched(ea, 4):
            _write(ea, now.to_bytes(4, "little"))
            done += 1
    return done


def _whole(bounds: dict[int, int], jumps: list[int]) -> None:
    """Each function whole again, as its symbol has it (`bounds`): IDA ended
    one at a jump to itself, made others of its rest, and data of what
    nothing came to. Not those a person made. One it took for never
    returning is the `noreturn` pass's, which runs after."""
    for start, end in bounds.items():
        for h in list(ida.heads(start, end)):
            if ida_bytes.is_data(ida_bytes.get_flags(h)):
                ida_bytes.del_items(h, ida_bytes.DELIT_SIMPLE, ida_bytes.get_item_size(h))
    made = annot.functions()[0]
    for _ in range(4):  # its analysis makes one of a label again, until something jumps there
        ida_auto.auto_wait()
        cut = [
            f for f, end in bounds.items() if ida.func_start(f) == f and ida.chunks(f) != [(f, end)] and f not in made
        ]
        if not cut:
            break
        for start in cut:
            _clear(bounds, start)
            fn = ida_funcs.get_func(start)
            for at, _ in ida.chunks(start):
                if start < at < bounds[start]:
                    ida_funcs.remove_func_tail(fn, at)
            ida_funcs.set_func_end(start, bounds[start])
            ida_funcs.reanalyze_function_ea(start)
    # made anew, now that IDA knows its switches: a frame has what it took for
    # arguments where it didn't know how deep the stack was
    for start, end in bounds.items():
        i = bisect.bisect_left(jumps, start)
        if i < len(jumps) and jumps[i] < end and ida.func_start(start) == start and not annot.persons(start, kept=True):
            ida_funcs.del_func(start)
            ida_funcs.add_func(start, end)
    ida_auto.auto_wait()


def _clear(bounds: dict[int, int], start: int) -> None:
    """Deletes the functions IDA made of parts of the one at `start`."""
    for f in list(ida.functions(start + 1, bounds[start])):
        if f not in bounds and not annot.persons(f):
            ida_funcs.del_func(f)


# -- room for other files' variables


class _Variable(NamedTuple):
    old: int
    new: int
    end: int
    name: str
    sites: list[int]
    past: bool  # a relocation reaches past its slot


def _room(o: elf.Object, starts: dict[int, int]) -> int:
    """Moves each variable of another file that code may reach past its 8
    bytes in to where nothing else is."""
    sites: dict[str, list[elf.Site]] = {}
    for s in o.sites:
        if s.symbol.section == 0 and s.symbol.name:
            sites.setdefault(s.symbol.name, []).append(s)
    last = next((si for si in reversed(ida.segments()) if ida.is_extern(si)), None)
    if last is None:
        return 0
    # RISC-V: the second of two instructions names the first, whose place IDA writes in both
    seconds: dict[tuple[int, int], list[int]] = {}
    for s in o.sites:
        if o.machine == elf.RISCV and s.type in (elf.PCREL_LO12_I, elf.PCREL_LO12_S):
            seconds.setdefault((s.symbol.section, s.symbol.value), []).append(starts[s.section] + s.at)
    todo, end = [], last.end_ea + 15 & ~15
    for name, uses in sites.items():
        low, high = min(0, *(s.addend for s in uses)), max(s.addend for s in uses)
        past = low < 0 or high >= _SLOT
        folds = o.machine == elf.RISCV and not any(s.type in elf.CALLS for s in uses)
        old = ida_name.get_name_ea(ida.BADADDR, name)
        if not (past or folds) or not last.start_ea <= old < last.end_ea or _stays(old):
            continue
        high = max(high, _REACH if folds else 0)
        if low == 0 and (room := ida.room(old)) and room[0] == old and high < room[1] - old:
            continue  # it has it
        eas = [starts[s.section] + s.at for s in uses]
        written = [*eas, *(ea for s in uses for ea in seconds.get((s.section, s.at), ()))]
        if all(ida_fixup.exists_fixup(ea) for ea in eas) and not any(_patched(ea, 4) for ea in written):
            page = _PAGE if o.machine == elf.RISCV else 16
            new = (end - low + page - 1) // page * page
            end = new + (high // 16 + 2) * 16
            todo.append(_Variable(old, new, end, name, eas, past))
    if not todo:
        return 0
    if any(si.start_ea >= last.end_ea for si in ida.segments()):
        raise RuntimeError("memory follows the extern segment: no room for the variables used past their 8 bytes")
    sites_of = {ea for v in todo for ea in v.sites}
    counted = _counted(last.start_ea, last.end_ea + _REACH) - sites_of
    ida_segment.set_segm_end(last.start_ea, end, ida_segment.SEGMOD_KEEP | ida_segment.SEGMOD_SILENT)
    slots = _slots(sites_of, {v.old for v in todo})
    for v in todo:
        _move(v)
        for ea in [*v.sites, *slots.get(v.old, ())]:
            _shift(ea, v.new - v.old)
    hooks.rewritten()
    ida_regfinder.invalidate_regfinder_cache()  # it has the old addresses in registers
    for ea in counted:
        for n in range(_OPERANDS):
            if ida_bytes.is_off(ida_bytes.get_flags(ea), n):
                ida_bytes.clr_op_type(ea, n)
        ida_auto.plan_range(ea, ea + 1)
    ida_auto.auto_wait()
    for v in todo:
        _shape(v)
    return len(todo)


def _stays(ea: int) -> bool:
    """A function, or a variable a person gave a comment or a type."""
    t = ida_typeinf.tinfo_t()
    return (
        ida.func_start(ea) is not None
        or ida_nalt.get_tinfo(t, ea)
        and t.is_func()
        or ida_bytes.has_cmt(ida_bytes.get_flags(ea))
        or origin.claimed("data", f"{ea:x}")
    )


def _counted(start: int, end: int) -> set[int]:
    """The instructions with a place in [start, end) IDA worked out from a
    register (`c.lw a0, 0x40(a0)` after `la a0, theirs`): their operand
    counts from where the variable was."""
    return {
        x.frm
        for ea in range(start, end)
        for x in ida.refs_to(ea, ida_xref.XREF_DATA)
        if ida_bytes.is_code(ida_bytes.get_flags(x.frm))
    }


def _slots(known: set[int], olds: set[int]) -> dict[int, list[int]]:
    """The pointers IDA made to each of `olds`, which no relocation is at:
    a GOT's."""
    out: dict[int, list[int]] = {}
    d = ida_fixup.fixup_data_t()
    ea = ida_fixup.get_first_fixup_ea()
    while ea != ida.BADADDR:
        if ea not in known and ida_fixup.get_fixup(d, ea) and (to := d.get_base() + d.off) in olds:
            out.setdefault(to, []).append(ea)
        ea = ida_fixup.get_next_fixup_ea(ea)
    return out


def _shift(ea: int, by: int) -> None:
    """The relocation at `ea` is for a place `by` bytes on."""
    d = ida_fixup.fixup_data_t()
    ida_fixup.get_fixup(d, ea)
    d.off = d.off + by & (1 << 64) - 1
    ida_fixup.set_fixup(ea, d)
    if not ida_fixup.patch_fixup_value(ea, d):
        raise RuntimeError(f"IDA can't write the relocation at {ea:#x}")
    ida_auto.plan_range(ea, ea + 4)


def _move(v: _Variable) -> None:
    public, weak = ida_name.is_public_name(v.old), ida_name.is_weak_name(v.old)
    t = ida_typeinf.tinfo_t()
    typed = ida_nalt.get_tinfo(t, v.old)  # a type library's
    ida_name.set_name(v.old, "", ida_name.SN_NOWARN)
    ida_name.set_name(v.new, v.name, ida_name.SN_NOWARN)
    if public:
        ida_name.make_name_public(v.new)
    if weak:
        ida_name.make_name_weak(v.new)
    if typed:
        ida_typeinf.apply_tinfo(v.new, t, ida_typeinf.TINFO_GUESSED)
    root = ida_netnode.netnode("$ imports")
    for i in range(ida_nalt.get_import_module_qty()):
        module = ida_netnode.netnode(root.altval(i))
        if module.supstr(v.old) == v.name:
            module.supdel(v.old)
            module.supset(v.new, v.name)


def _shape(v: _Variable) -> None:
    """An array where the code goes past the variable's first 8 bytes, so
    the C and the disassembly have each place by its name. Of what IDA saw
    read at its start: it takes one of anything else apart again."""
    flags, size = ida_bytes.get_flags(v.new), ida_bytes.get_item_size(v.new)
    if not ida_bytes.is_data(flags):
        flags, size = ida_bytes.byte_flag(), 1
    after = [ea for ea in range(v.new + _SLOT, v.end) if next(ida.refs_to(ea), None) is not None]
    if not v.past and not after:
        return
    end = v.end if v.past else after[-1] + 16 & ~15
    ida_bytes.del_items(v.new + size, ida_bytes.DELIT_SIMPLE, end - v.new - size)
    ida_bytes.create_data(v.new, flags & ida_bytes.DT_TYPE, (end - v.new) // size * size, ida.BADADDR)
